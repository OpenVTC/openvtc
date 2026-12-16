//! Pure protocol logic for inbound DIDComm message handling.
//!
//! These functions are the testable heart of the message-dispatch state
//! machine: they operate only over core domain types (`Account`, `Message`,
//! `Relationships`, `Tasks`, `DTGCredential`, `TDK`) and perform no async
//! I/O orchestration. The TUI's `process_inbound_message` orchestrator
//! imports and calls them.

use std::collections::{HashMap, HashSet, VecDeque};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use affinidi_tdk::{TDK, didcomm::Message};
use dtg_credentials::DTGCredential;
use serde_json::{Value, json};
use tracing::{debug, info, warn};
use uuid::Uuid;
use vta_sdk::protocols::join_requests::{
    JoinRequestStatusResponseBody, JoinRequestSubmitReceiptBody, VerdictEffect, VerdictResponse,
};
use vta_sdk::protocols::members::{RemovalCode, RemovalNoticeBody};

use crate::config::Config;
use crate::config::account::{Account, DecisionEvidence, PersonaId, RelationshipIdentifierDefault};
use crate::issued_credential::VerifiedIssuedCredential;
use crate::relationships::{RelationshipState, Relationships};
use crate::tasks::{TaskType, Tasks};

/// Reject inbound messages whose `created_time` is older than this. The
/// outbound side stamps a 48-hour expiry, so a 48-hour replay window is
/// the same horizon — anything older is either a replay or a clock skew
/// pathology and is safer to drop.
pub const MAX_MESSAGE_AGE_SECS: u64 = 48 * 60 * 60;

/// How far in the future a `created_time` may be before we treat it as
/// invalid (clock skew tolerance).
pub const MAX_FUTURE_SKEW_SECS: u64 = 5 * 60;

/// Maximum number of tasks allowed before rejecting new inbound messages.
pub const MAX_TASKS: usize = 10_000;

/// Standard message expiry: 48 hours.
pub const MESSAGE_EXPIRY_SECS: u64 = 60 * 60 * 48;

/// Build a timestamped DIDComm message with standard 48-hour expiry.
pub fn build_didcomm_message(
    type_url: &str,
    body: serde_json::Value,
    from: &str,
    to: &str,
    thid: Option<&str>,
) -> Result<Message, anyhow::Error> {
    let now = SystemTime::now().duration_since(UNIX_EPOCH)?.as_secs();
    let mut builder = Message::build(Uuid::new_v4().to_string(), type_url.to_string(), body)
        .from(from.to_string())
        .to(to.to_string())
        .created_time(now)
        .expires_time(now + MESSAGE_EXPIRY_SECS);
    if let Some(t) = thid {
        builder = builder.thid(t.to_string());
    }
    Ok(builder.finalize())
}

/// How long an inbound message ID is remembered: the replay window plus the
/// clock-skew allowance, so a message is refused as a replay for as long as
/// [`check_message_age`] would still accept it as fresh.
pub const SEEN_MESSAGE_TTL_SECS: u64 = MAX_MESSAGE_AGE_SECS + MAX_FUTURE_SKEW_SECS;

/// How many message IDs are remembered per sender. A sender that sends more
/// inside the replay window forgets its own oldest; it cannot push out anyone
/// else's.
pub const SEEN_PER_SENDER_CAP: usize = 1024;

/// How many message IDs are remembered in all. Reached only when many senders
/// are busy at once; then expired entries go first, and after them the oldest
/// entry of whichever sender holds the most.
pub const SEEN_TOTAL_CAP: usize = 8192;

/// One remembered inbound message ID, as persisted in the protected config.
///
/// The ID is stored as a digest, not verbatim: the persisted size is fixed
/// whatever a sender puts in its `id`, and the config does not keep a list of
/// the IDs it has received or of who sent them.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct SeenMessageId {
    /// Hex SHA-256 (first 16 bytes) of the sender and the message ID
    /// together; for an entry written before entries were kept per sender
    /// (`sender` absent), of the message ID alone.
    pub digest: String,
    /// Unix seconds after which the entry may be forgotten.
    pub until: u64,
    /// Hex SHA-256 (first 16 bytes) of the authenticated sender's DID. Absent
    /// on entries written before entries were kept per sender.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sender: Option<String>,
}

/// Bounded, TTL-bounded cache of recently-seen inbound message IDs, used to
/// drop replays.
///
/// Keyed by (authenticated sender, message ID) and bounded per sender
/// (SEC-4254): a sender's IDs can only push out that sender's own older IDs,
/// so an authenticated party flooding us with fresh IDs cannot make us forget
/// someone else's message and accept its replay, and an ID one sender uses
/// does not mark the same ID from another sender as a replay. At most
/// [`SEEN_PER_SENDER_CAP`] entries per sender and [`SEEN_TOTAL_CAP`] in all;
/// expired entries are always dropped before a live one is evicted.
///
/// Persisted across restarts (SEC-4254, OVT-B009): the runtime restores it from
/// [`crate::config::protected_config::ProtectedConfig::seen_message_ids`] and
/// writes it back through [`SeenMessages::take_changes`], so a message
/// re-sent after a restart — including one with no `created_time`, which the
/// age gate cannot judge — is still refused for [`SEEN_MESSAGE_TTL_SECS`].
/// Entries persisted before the per-sender keying (ID digest only) are kept
/// until they expire and still refuse that ID from anyone.
pub struct SeenMessages {
    per_sender_cap: usize,
    total_cap: usize,
    /// Sender digest → (entry digest, until), oldest first.
    senders: HashMap<String, VecDeque<(String, u64)>>,
    /// Every entry digest held in `senders`.
    keys: HashSet<String>,
    /// Entries across all of `senders`.
    len: usize,
    /// No entry in `senders` expires before this (a lower bound).
    next_expiry: u64,
    /// Entries restored from before the per-sender keying: (ID digest,
    /// until), oldest first. Never added to.
    legacy: VecDeque<(String, u64)>,
    legacy_keys: HashSet<String>,
    changed: bool,
}

fn hex16(bytes: &[u8]) -> String {
    bytes[..16].iter().map(|b| format!("{b:02x}")).collect()
}

/// The pre-per-sender digest: of the message ID alone.
fn seen_digest(id: &str) -> String {
    use sha2::{Digest, Sha256};
    hex16(&Sha256::digest(id.as_bytes()))
}

fn sender_digest(sender: &str) -> String {
    use sha2::{Digest, Sha256};
    hex16(&Sha256::digest(sender.as_bytes()))
}

/// Digest of (sender, ID), length-prefixed so no two pairs collide by
/// concatenation.
fn entry_digest(sender: &str, id: &str) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update((sender.len() as u64).to_be_bytes());
    h.update(sender.as_bytes());
    h.update(id.as_bytes());
    hex16(&h.finalize())
}

fn is_digest(s: &str) -> bool {
    s.len() == 32 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

impl SeenMessages {
    /// New cache with the default limits ([`SEEN_PER_SENDER_CAP`],
    /// [`SEEN_TOTAL_CAP`]).
    pub fn new() -> Self {
        Self::with_limits(SEEN_PER_SENDER_CAP, SEEN_TOTAL_CAP)
    }

    /// New cache holding at most `per_sender` entries for any one sender and
    /// `total` in all (each at least 1).
    pub fn with_limits(per_sender: usize, total: usize) -> Self {
        Self {
            per_sender_cap: per_sender.max(1),
            total_cap: total.max(1),
            senders: HashMap::new(),
            keys: HashSet::new(),
            len: 0,
            next_expiry: u64::MAX,
            legacy: VecDeque::new(),
            legacy_keys: HashSet::new(),
            changed: false,
        }
    }

    /// A default-limits cache seeded with persisted entries, dropping the
    /// expired ones (and, past the limits, the oldest).
    pub fn restore(entries: &[SeenMessageId]) -> Self {
        Self::restore_at(entries, unix_now())
    }

    fn restore_at(entries: &[SeenMessageId], now: u64) -> Self {
        Self::restore_with(Self::new(), entries, now)
    }

    fn restore_with(mut seen: Self, entries: &[SeenMessageId], now: u64) -> Self {
        let mut live: Vec<&SeenMessageId> = entries.iter().filter(|e| e.until > now).collect();
        live.sort_by_key(|e| e.until);
        // A digest that is not ours (hand-edited, corrupt) is not remembered;
        // it would never match anyway.
        for e in live.into_iter().filter(|e| is_digest(&e.digest)) {
            match &e.sender {
                Some(sender) if is_digest(sender) => {
                    if !seen.keys.contains(&e.digest) {
                        seen.insert(sender.clone(), e.digest.clone(), e.until);
                    }
                }
                Some(_) => {}
                None => {
                    if seen.legacy_keys.insert(e.digest.clone()) {
                        seen.legacy.push_back((e.digest.clone(), e.until));
                    }
                }
            }
        }
        // The old cache held at most this many; keep the newest.
        while seen.legacy.len() > SEEN_PER_SENDER_CAP {
            if let Some((d, _)) = seen.legacy.pop_front() {
                seen.legacy_keys.remove(&d);
            }
        }
        seen.changed = false;
        seen
    }

    /// Returns `true` if `id` from `sender` (the transport-authenticated
    /// sender) was already seen, i.e. the caller should reject it as a
    /// replay. Otherwise records it and returns `false`.
    pub fn observe(&mut self, sender: &str, id: &str) -> bool {
        self.observe_at(sender, id, unix_now())
    }

    fn observe_at(&mut self, sender: &str, id: &str, now: u64) -> bool {
        self.purge_expired(now);
        if !self.legacy_keys.is_empty() && self.legacy_keys.contains(&seen_digest(id)) {
            return true;
        }
        let digest = entry_digest(sender, id);
        if self.keys.contains(&digest) {
            return true;
        }
        self.insert(
            sender_digest(sender),
            digest,
            now.saturating_add(SEEN_MESSAGE_TTL_SECS),
        );
        false
    }

    /// Record a new entry, making room within the limits first.
    fn insert(&mut self, sender: String, digest: String, until: u64) {
        let bucket = self.senders.entry(sender.clone()).or_default();
        // A sender at its own limit forgets its own oldest.
        while bucket.len() >= self.per_sender_cap {
            match bucket.pop_front() {
                Some((old, _)) => {
                    self.keys.remove(&old);
                    self.len -= 1;
                }
                None => break,
            }
        }
        bucket.push_back((digest.clone(), until));
        self.keys.insert(digest);
        self.len += 1;
        self.next_expiry = self.next_expiry.min(until);
        self.changed = true;
        // Over the total only once nothing expired is left to drop (expired
        // entries went in `purge_expired`): evict from the busiest sender.
        while self.len > self.total_cap {
            if !self.evict_from_busiest(&sender) {
                break;
            }
        }
    }

    /// Drop the oldest entry of the sender holding the most (ties: the one
    /// whose oldest entry is oldest), never the entry `just_added` has just
    /// recorded. `false` when there is nothing to drop.
    fn evict_from_busiest(&mut self, just_added: &str) -> bool {
        let Some(busiest) = self
            .senders
            .iter()
            .filter(|(k, b)| b.len() > usize::from(k.as_str() == just_added))
            .max_by(|(_, a), (_, b)| {
                a.len().cmp(&b.len()).then_with(|| {
                    // Older front first: reverse the `until` order.
                    let fa = a.front().map_or(u64::MAX, |e| e.1);
                    let fb = b.front().map_or(u64::MAX, |e| e.1);
                    fb.cmp(&fa)
                })
            })
            .map(|(k, _)| k.clone())
        else {
            return false;
        };
        let Some(bucket) = self.senders.get_mut(&busiest) else {
            return false;
        };
        let Some((old, _)) = bucket.pop_front() else {
            return false;
        };
        if bucket.is_empty() {
            self.senders.remove(&busiest);
        }
        self.keys.remove(&old);
        self.len -= 1;
        true
    }

    /// Forget every entry whose window has passed.
    fn purge_expired(&mut self, now: u64) {
        while let Some((_, until)) = self.legacy.front()
            && *until <= now
        {
            if let Some((digest, _)) = self.legacy.pop_front() {
                self.legacy_keys.remove(&digest);
                self.changed = true;
            }
        }
        if now < self.next_expiry {
            return;
        }
        let mut next = u64::MAX;
        let (keys, len, changed) = (&mut self.keys, &mut self.len, &mut self.changed);
        self.senders.retain(|_, bucket| {
            while let Some((_, until)) = bucket.front()
                && *until <= now
            {
                if let Some((digest, _)) = bucket.pop_front() {
                    keys.remove(&digest);
                    *len -= 1;
                    *changed = true;
                }
            }
            if let Some((_, until)) = bucket.front() {
                next = next.min(*until);
            }
            !bucket.is_empty()
        });
        self.next_expiry = next;
    }

    /// The entries to persist, if anything changed since the last call.
    pub fn take_changes(&mut self) -> Option<Vec<SeenMessageId>> {
        if !std::mem::take(&mut self.changed) {
            return None;
        }
        let mut out: Vec<SeenMessageId> = self
            .legacy
            .iter()
            .map(|(digest, until)| SeenMessageId {
                digest: digest.clone(),
                until: *until,
                sender: None,
            })
            .chain(self.senders.iter().flat_map(|(sender, bucket)| {
                bucket.iter().map(move |(digest, until)| SeenMessageId {
                    digest: digest.clone(),
                    until: *until,
                    sender: Some(sender.clone()),
                })
            }))
            .collect();
        out.sort_by(|a, b| a.until.cmp(&b.until).then_with(|| a.digest.cmp(&b.digest)));
        Some(out)
    }
}

impl Default for SeenMessages {
    fn default() -> Self {
        Self::new()
    }
}

/// The current time in seconds since the Unix epoch; 0 if the clock is before it.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// Validate the message timestamps. Returns `Err(reason)` if the message
/// should be dropped as too old, expired, or implausibly future-dated.
pub fn check_message_age(message: &Message) -> Result<(), &'static str> {
    let now = unix_now();
    if let Some(created) = message.created_time {
        if created > now.saturating_add(MAX_FUTURE_SKEW_SECS) {
            return Err("created_time too far in future");
        }
        if now.saturating_sub(created) > MAX_MESSAGE_AGE_SECS {
            return Err("created_time older than replay window");
        }
    }
    if let Some(expires) = message.expires_time
        && expires < now
    {
        return Err("message already expired");
    }
    Ok(())
}

/// Check that a new task can be created: no ID collision and under capacity limits.
/// Returns Ok(()) or logs a warning and returns Err(()).
///
/// The `Result<(), ()>` shape is intentional — the only failure signal the
/// caller needs is "don't create the task"; the reason is already logged here.
/// Preserved verbatim from the pre-R17 TUI helper (now `pub` for the
/// orchestrator), so an `allow` keeps the signature unchanged.
#[allow(clippy::result_unit_err)]
pub fn check_task_capacity(
    config: &Config,
    task_id: &Arc<String>,
    from_did: &Arc<String>,
) -> Result<(), ()> {
    if config.private.tasks.get_by_id(task_id).is_some() {
        warn!(task_id = %task_id, from = %from_did, "rejecting duplicate task ID");
        return Err(());
    }
    if config.private.tasks.tasks.len() >= MAX_TASKS {
        warn!(
            "task limit reached ({}) — rejecting inbound message",
            MAX_TASKS
        );
        return Err(());
    }
    Ok(())
}

/// Reconcile a VTC `join-requests/submit-receipt` onto the matching Pending
/// community record: replace the placeholder request id (our submit message id,
/// echoed back as the receipt's `thid`) with the VTC's authoritative
/// `requestId`. The receipt must come from the community's own VTC DID
/// (anti-spoof) and match the placeholder we stored at submit time.
///
/// Returns `true` if a record was updated (Config needs saving).
pub fn handle_join_submit_receipt(
    account: &mut Account,
    message: &Message,
    from_did: &str,
) -> bool {
    let Some(thid) = message.thid.as_deref() else {
        warn!("join submit-receipt without thid — cannot correlate; ignoring");
        return false;
    };
    let placeholder = match Uuid::parse_str(thid) {
        Ok(u) => u,
        Err(e) => {
            warn!(thid, error = %e, "join submit-receipt thid is not a uuid — ignoring");
            return false;
        }
    };
    let body: JoinRequestSubmitReceiptBody =
        match serde_json::from_value(trust_task_reply_payload(&message.body)) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, "malformed join submit-receipt body — ignoring");
                return false;
            }
        };

    // Correlate to the specific pending membership (a community may now hold
    // several, one per persona) by the placeholder = our submit id.
    let Some(record) = account.membership_by_pending_request(from_did, placeholder) else {
        warn!(
            vtc = %from_did,
            thid,
            "join submit-receipt did not match a pending join with that id — ignoring",
        );
        return false;
    };
    // Adopt the VTC's id in place of our placeholder — and record that it *is*
    // the VTC's, which is what makes this join askable-about later.
    record.confirm_request_id(body.request_id);
    // The receipt is the VTC's acknowledgement that the submit arrived.
    record.mark_acknowledged(SystemTime::now());
    info!(
        vtc = %from_did,
        vtc_request_id = %body.request_id,
        receipt_status = %body.status,
        "reconciled join request id from VTC submit-receipt",
    );
    true
}

/// What a `credential-exchange/issue` did, beyond mutating the account.
///
/// A `bool` could not carry the one thing the caller needs: membership between
/// a persona and a VTC is a *pair* of credentials, and receiving the
/// community's half is the moment the member owes theirs back. Closing the
/// join that way is what `vtc/members/vmc/0.1`'s `requestId` is for.
///
/// The id has to be reported from here because activation destroys it —
/// `activate` replaces `Pending { request_id }` with `Active`, so by the time
/// the caller looks, there is nothing to read. That is why every reciprocal
/// VMC this client has ever sent carried `requestId: None`, leaving the
/// community's join request sitting `Approved` forever.
///
/// Modelled on [`StatusOutcome`], for the same reason it exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CredentialIssueOutcome {
    /// A record changed and the config needs saving.
    pub changed: bool,
    /// The membership just went Active, closing this join request — the
    /// persona that owes the community its reciprocal VMC, and the request id
    /// that delivery should name. `None` when this credential did not admit
    /// anyone (a role VEC on an already-active membership, say).
    pub closed_join: Option<(PersonaId, uuid::Uuid)>,
}

impl CredentialIssueOutcome {
    /// Nothing changed and no join closed.
    pub const NONE: CredentialIssueOutcome = CredentialIssueOutcome {
        changed: false,
        closed_join: None,
    };
}

/// What an inbound DIDComm problem-report says, read — never acted on.
///
/// A problem-report is a DIDComm message with no Data Integrity proof, so it
/// cannot show that the community wrote it. It therefore changes nothing: a
/// join is rejected only by the community's signed `trust-task-error` or
/// verdict. A report from a community we hold a record with is surfaced (so a
/// refusal is not invisible); from anyone else it is dropped without a trace.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProblemReportNote {
    /// The report's `code`.
    pub code: String,
    /// Its free-text `comment` (possibly empty).
    pub comment: String,
    /// Whether it threads on a join of ours that is still pending.
    pub on_pending_join: bool,
}

/// Outcome of applying a VTC `join-requests/status-response` to a community.
pub struct StatusOutcome {
    /// The community record changed and the config needs saving.
    pub changed: bool,
    /// When the membership transitioned to an inactive (read-only) status, the
    /// persona whose session for this community must be deregistered (R-S-3 /
    /// D15) — `None` when nothing inactivated. Carrying the persona (not just a
    /// bool) is required for multi-membership: the VTC alone does not identify
    /// which session to tear down.
    pub inactivated: Option<PersonaId>,
}

impl StatusOutcome {
    const NONE: StatusOutcome = StatusOutcome {
        changed: false,
        inactivated: None,
    };
}

/// Extract the task-specific *payload* from a VTC Trust Task reply body.
///
/// The VTC replies to a Trust Task in one of two shapes, and which one you get
/// depends on how the reply was built, not on the message type:
///
/// - Anything dispatched through `dispatch_trust_task_core` is returned by
///   `vtc-service`'s `tt_didcomm_reply`, which sets the DIDComm body to the
///   **whole `#response` document** — `{id, threadId, type, issuer, …,
///   payload}` — with the task-specific members nested under `payload`. The
///   join verdict and the status response arrive this way.
/// - Replies the VTC hand-builds as a `Reply` carry the **bare body** with no
///   document around it. `join-requests/submit-receipt` arrives this way.
///
/// So a handler cannot deserialize the body directly and be right for both.
/// Prefer `payload` when present, else take the body whole: none of the bare
/// reply bodies has a `payload` member, so the test is unambiguous.
///
/// This also makes the handlers transport-agnostic. A TSP frame carries the
/// response document raw, with no DIDComm envelope around it, so it normalises
/// into exactly the document shape this already accepts (#185).
fn trust_task_reply_payload(body: &Value) -> Value {
    match body.get("payload") {
        Some(payload) => payload.clone(),
        None => body.clone(),
    }
}

/// Record what an `approved` reply says about delivering the credentials
/// (trust-tasks-tf #709). Returns whether the record changed.
///
/// A reply carrying no `credentialsDelivered` comes from a community that does
/// not report delivery, and leaves the record alone: we only ask a community
/// for re-delivery once it has said it offers it
/// ([`CommunityRecord::wants_credential_resend`]).
///
/// A reply with no `credentialResend` keeps the last answer. Nothing here can
/// tell whether *this* poll carried the flag — the decision was taken at send
/// time against a clock that has moved on — so absence is not read as a
/// refusal; the poller's own per-record cap bounds a community that never
/// answers.
///
/// [`CommunityRecord::wants_credential_resend`]: crate::config::account::CommunityRecord::wants_credential_resend
fn record_credential_delivery(
    record: &mut crate::config::account::CommunityRecord,
    body: &JoinRequestStatusResponseBody,
    now: SystemTime,
) -> bool {
    use crate::config::account::{CredentialDelivery, CredentialResendAnswer};
    use vta_sdk::protocols::join_requests::CredentialResend;

    let Some(delivered) = body.credentials_delivered else {
        return false;
    };
    let previous = record.credential_delivery.clone();
    let last_answer = match body.credential_resend {
        Some(CredentialResend::Queued) => Some(CredentialResendAnswer::Queued { at: now }),
        Some(CredentialResend::RateLimited) => Some(CredentialResendAnswer::RateLimited {
            retry_after: body.retry_after,
        }),
        Some(CredentialResend::NotNeeded) => Some(CredentialResendAnswer::NotNeeded),
        None => previous.as_ref().and_then(|d| d.last_answer.clone()),
    };
    let next = CredentialDelivery {
        delivered,
        last_answer,
    };
    if previous.as_ref() == Some(&next) {
        return false;
    }
    record.credential_delivery = Some(next);
    true
}

/// Apply a VTC `join-requests/status-response` to the matching Pending community
/// (R-B-8). Correlated by the body's `request_id` against the Pending record's
/// stored id — or, when none matches, to the join still holding our placeholder
/// (the one an id-less poll asked about), whose id is then adopted — and gated
/// on the sender being the community's own VTC (anti-spoof). Maps the protocol
/// status onto the membership lifecycle:
///
/// - `approved` → stays `Pending`, acknowledged. Admission is the verified
///   membership credential landing in [`handle_credential_issue`], never this
///   unsigned status: a reply only the transport vouches for cannot make
///   anyone a member.
/// - `rejected` → `Rejected` (inactive — the caller deregisters the session).
/// - `deferred` → stays `Pending` ("more info required"); the content handling
///   (evaluating `needs` / presenting the DCQL) is a **D4 stub**, and a Pending
///   record already raises actions-required (R-S-2).
/// - `pending` → stays `Pending`, acknowledged: the VTC knows the request.
/// - `withdrawn` → `Withdrawn` (cancelled, perhaps from another client).
/// - unknown → no transition.
pub fn handle_join_status_response(
    account: &mut Account,
    message: &Message,
    from_did: &str,
) -> StatusOutcome {
    let body: JoinRequestStatusResponseBody =
        match serde_json::from_value(trust_task_reply_payload(&message.body)) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, "malformed join status-response body — ignoring");
                return StatusOutcome::NONE;
            }
        };
    // Correlate to the specific pending membership by the authoritative
    // request id (a community may hold several memberships). Failing that, this
    // is the answer to an id-less poll — sent because the join never got a
    // reply and we hold only our placeholder — so it quotes an id we have never
    // seen. Match it to the join still awaiting one and adopt the id; without
    // this, the poll that exists for that join could never resolve it.
    let found = if account
        .membership_by_pending_request(from_did, body.request_id)
        .is_some()
    {
        account.membership_by_pending_request(from_did, body.request_id)
    } else {
        let recipients = message.to.clone().unwrap_or_default();
        account
            .membership_awaiting_request_id(from_did, &recipients)
            .inspect(|_| {
                info!(
                    vtc = %from_did,
                    vtc_request_id = %body.request_id,
                    "status-response answers an id-less poll — adopting the community's request id"
                );
            })
    };
    let Some(record) = found else {
        warn!(vtc = %from_did, "status-response did not match a pending request id — ignoring");
        return StatusOutcome::NONE;
    };
    let adopted = record.confirm_request_id(body.request_id);
    let persona = record.persona_ref;

    let mut outcome = match body.status.as_str() {
        "approved" => {
            // Not `activate`: the membership becomes Active when its credential
            // arrives and verifies, which is also what closes the join and
            // sends our reciprocal VMC.
            let now = SystemTime::now();
            // Both stamps: `receipt_at` says the VTC answered at all, and
            // `approved_at` says it decided in our favour — which is what lets
            // a lost credential read as a delivery problem rather than a
            // request nobody received, and what lets the member renew.
            let acknowledged = record.mark_acknowledged(now);
            let approved = record.mark_approved(now);
            let delivery = record_credential_delivery(record, &body, now);
            let changed = acknowledged || approved || delivery;
            info!(vtc = %from_did, "join approved by VTC — awaiting the membership credential");
            StatusOutcome {
                changed,
                inactivated: None,
            }
        }
        "rejected" => {
            // The poll is the recovery path for a rejection whose correlated
            // verdict was missed (dropped socket, decision taken while offline).
            // It carries the decision's own code/reason/time — so a
            // re-fetched rejection persists the same evidence a live verdict
            // would have (issue #240). A rejection decided before the VTC
            // exposed these leaves them absent → "no reason given".
            record.reject(DecisionEvidence {
                code: body.code.clone(),
                reason: body.reason.clone(),
                decided_by: None,
                decided_at: body.decided_at,
                disposition: None,
            });
            info!(
                vtc = %from_did,
                code = body.code.as_deref().unwrap_or(""),
                "join rejected by VTC"
            );
            StatusOutcome {
                changed: true,
                inactivated: Some(persona),
            }
        }
        "withdrawn" => {
            // The VTC reports the request withdrawn — reconcile our local record
            // (it may have been cancelled from another client). `withdraw` is a
            // no-op unless still Pending.
            let changed = record.withdraw();
            info!(vtc = %from_did, "join withdrawn — reconciled to Withdrawn");
            StatusOutcome {
                changed,
                inactivated: changed.then_some(persona),
            }
        }
        "deferred" => {
            // "More info required" — stays Pending (still raises actions-required);
            // evaluating `needs` / presenting the DCQL is deferred to D4. The VTC
            // responded, so the submit was acknowledged (not dropped).
            let changed = record.mark_acknowledged(SystemTime::now());
            info!(
                vtc = %from_did,
                needs = ?body.needs,
                "join deferred — more information required (handling deferred to D4)"
            );
            StatusOutcome {
                changed,
                inactivated: None,
            }
        }
        "pending" => {
            // Still undecided, but the VTC knows the request — so the submit
            // arrived, and the "no response" warning no longer applies.
            let changed = record.mark_acknowledged(SystemTime::now());
            debug!(vtc = %from_did, "status-response: still pending at the VTC");
            StatusOutcome {
                changed,
                inactivated: None,
            }
        }
        other => {
            debug!(vtc = %from_did, status = %other, "status-response: no transition");
            StatusOutcome::NONE
        }
    };
    // An adopted id is itself worth persisting: it is what every later poll
    // quotes, whatever this answer said.
    outcome.changed |= adopted;
    outcome
}

/// Handle a VTC join-request `submit/#response` carrying a [`VerdictResponse`] —
/// the synchronous admission decision in the trust-task join model (it replaces
/// the old submit-receipt → status-response path). Correlate by `thid` = our
/// submit message id (the placeholder held on the `Pending` record), then map
/// the verdict effect: `allow` → stays Pending, acknowledged, until the verified
/// membership credential activates it (see [`handle_join_status_response`]);
/// `deny` → Rejected; `refer` /
/// `request_more` leave the record Pending (logged — they still raise the
/// actions-required indicator). Mirrors [`handle_join_status_response`].
pub fn handle_join_verdict(
    account: &mut Account,
    message: &Message,
    from_did: &str,
) -> StatusOutcome {
    let Some(thid) = message.thid.as_deref() else {
        warn!("join verdict without thid — cannot correlate; ignoring");
        return StatusOutcome::NONE;
    };
    let Ok(placeholder) = Uuid::parse_str(thid) else {
        warn!(thid = %thid, "join verdict thid is not a uuid — ignoring");
        return StatusOutcome::NONE;
    };
    let body: VerdictResponse =
        match serde_json::from_value(trust_task_reply_payload(&message.body)) {
            Ok(b) => b,
            Err(e) => {
                warn!(error = %e, "malformed join verdict body — ignoring");
                return StatusOutcome::NONE;
            }
        };
    let Some(record) = account.membership_by_pending_request(from_did, placeholder) else {
        warn!(vtc = %from_did, "verdict did not match a pending request id — ignoring");
        return StatusOutcome::NONE;
    };
    let persona = record.persona_ref;

    match body.verdict.effect {
        VerdictEffect::Allow => {
            // Not `activate`: only the verified membership credential admits.
            let changed = record.confirm_request_id(body.request_id)
                | record.mark_acknowledged(SystemTime::now());
            info!(vtc = %from_did, "join allowed by VTC — awaiting the membership credential");
            StatusOutcome {
                changed,
                inactivated: None,
            }
        }
        VerdictEffect::Deny => {
            // Adopt the VTC's request id and stamp acknowledgement, as the
            // Refer/RequestMore arms do — a denial is just as much a correlated
            // response, and with `receipt_at` unset it would read like a
            // dropped submit. Persist the policy's own code + reason as the
            // decision evidence (issue #240). No decision time on the verdict
            // wire, so `decided_at` stays absent here.
            record.confirm_request_id(body.request_id);
            record.mark_acknowledged(SystemTime::now());
            record.reject(DecisionEvidence {
                code: body.verdict.with.code.clone(),
                reason: body.verdict.with.reason.clone(),
                decided_by: None,
                decided_at: None,
                disposition: None,
            });
            info!(
                vtc = %from_did,
                code = body.verdict.with.code.as_deref().unwrap_or(""),
                reason = body.verdict.with.reason.as_deref().unwrap_or(""),
                "join denied by VTC policy — now Rejected"
            );
            StatusOutcome {
                changed: true,
                inactivated: Some(persona),
            }
        }
        VerdictEffect::Refer => {
            // The VTC responded — submit acknowledged — but the decision is
            // deferred to human review; stays Pending.
            //
            // The verdict envelope carries the VTC's own `requestId`. Correlation
            // is by `thid`, so the exchange itself does not need it, but a
            // referred join is precisely the one that then sits Pending for as
            // long as a human takes, and without adopting the id here there is
            // no handle to ask about it with — the answer arrives only if the
            // VTC volunteers it.
            let changed = record.confirm_request_id(body.request_id)
                | record.mark_acknowledged(SystemTime::now());
            info!(
                vtc = %from_did,
                queue = body.verdict.with.queue.as_deref().unwrap_or(""),
                "join referred for human review — stays Pending"
            );
            StatusOutcome {
                changed,
                inactivated: None,
            }
        }
        VerdictEffect::RequestMore => {
            // The VTC responded — submit acknowledged — but needs more evidence;
            // stays Pending. Adopt its request id for the same reason `Refer`
            // does: this join outlives the exchange that produced it.
            let changed = record.confirm_request_id(body.request_id)
                | record.mark_acknowledged(SystemTime::now());
            info!(
                vtc = %from_did,
                needs = ?body.verdict.with.needs,
                "join needs more evidence — stays Pending"
            );
            StatusOutcome {
                changed,
                inactivated: None,
            }
        }
    }
}

/// What a `requestMore` verdict says the join still lacks, as the tokens the
/// community sent (`credentials`, `invitation`, `vetting:*`, …). `None` for any
/// other verdict, or one that does not parse — [`handle_join_verdict`] has
/// already logged that.
#[must_use]
pub fn join_verdict_needs(message: &Message) -> Option<Vec<String>> {
    let body: VerdictResponse =
        serde_json::from_value(trust_task_reply_payload(&message.body)).ok()?;
    matches!(body.verdict.effect, VerdictEffect::RequestMore).then_some(body.verdict.with.needs)
}

/// What a join's `requestMore` needs mean for the member, in one sentence.
///
/// The tokens are the community's (`submit/0.3`): what the criterion the
/// request was decided under still lacks. An unknown token is shown as it
/// came rather than dropped — the member is better served by a word they can
/// ask about than by a sentence that leaves something out.
///
/// `hidden` says the join was made under a hidden-vetting (PCS ZKP) criterion.
/// There the applicant presented a proof, not statements, so a count of
/// "statements" is the named path's wording and the wrong thing to say: the
/// sentence is about the proof, and carries the community's reasons
/// (`vetting:hidden:<code>`) when it sent them.
#[must_use]
pub fn describe_join_needs(needs: &[String], hidden: bool) -> String {
    if needs.is_empty() {
        return "it needs more evidence, but did not say what".to_string();
    }
    let hidden_reasons: Vec<String> = needs
        .iter()
        .filter_map(|n| n.strip_prefix(HIDDEN_NEED_PREFIX))
        .map(describe_hidden_reason)
        .collect();
    let hidden = hidden || !hidden_reasons.is_empty();
    // Under hidden vetting the count is the proof's shortfall, said with it below.
    let proof_shortfall = needs
        .iter()
        .find_map(|n| n.strip_prefix("vetting:statements:"))
        .filter(|_| hidden);
    let words: Vec<String> = needs
        .iter()
        .filter(|n| !n.starts_with(HIDDEN_NEED_PREFIX))
        .filter(|n| !(hidden && n.starts_with("vetting:statements:")))
        .map(|need| match need.as_str() {
            "credentials" => "a credential it recognises".to_string(),
            "invitation" => "an invitation".to_string(),
            "vetting:consistency" => "vetting statements that agree on who you are".to_string(),
            "vetting:independence" => {
                "vetting statements from vetters independent of you and of each other".to_string()
            }
            other => match other.strip_prefix("vetting:") {
                Some(what) => format!("more vetting ({what})"),
                None => other.to_string(),
            },
        })
        .collect();
    let mut sentences = Vec::new();
    if hidden && (proof_shortfall.is_some() || !hidden_reasons.is_empty()) {
        let reason = if hidden_reasons.is_empty() {
            // A community that predates the reasons sends only the count.
            "it gave no reason".to_string()
        } else {
            hidden_reasons.join("; ")
        };
        let count = match proof_shortfall {
            Some("1") => " (it still needs 1 more vetter)".to_string(),
            Some(n) => format!(" (it still needs {n} more vetters)"),
            None => String::new(),
        };
        sentences.push(format!(
            "the community did not count your PCS ZKP proof{count}: {reason}"
        ));
    }
    if !words.is_empty() {
        sentences.push(format!("it still needs {}", words.join(", ")));
    }
    sentences.join("; and ")
}

/// The `needs` prefix a community gives the reasons a hidden-vetting proof did
/// not count under: `vetting:hidden:<code>`.
const HIDDEN_NEED_PREFIX: &str = "vetting:hidden:";

/// One `vetting:hidden:<code>` reason, as the member reads it. An unknown code
/// is shown as it came.
fn describe_hidden_reason(code: &str) -> String {
    match code {
        "requirements-digest-mismatch" => {
            "a vetter's attestation was made under an earlier version of the community's \
             criterion (its hidden-vetting parameters changed since) — ask the vetter to attest \
             again"
        }
        "token-label-not-live" => {
            "a vetter's attestation spends a token under a label the community no longer \
             accepts — ask the vetter to attest again"
        }
        "no-token" => "a vetter's attestation carries a token the community did not issue",
        "token-mismatch" => "a vetter's attestation does not match the token it spends",
        "token-double-spend" => "a vetter's attestation spends a token already spent",
        "expired" => "a vetter's attestation has expired — ask the vetter to attest again",
        "no-proof" => "no proof arrived with the request — join again",
        "unsupported" => "the community cannot verify PCS ZKP proofs",
        "issuer-not-vetter" => "a vetter's attestation is not from an eligible vetter",
        "revoked" => "a vetter withdrew their attestation",
        "wrong-community" => "a vetter's attestation is for another community",
        "method-not-accepted" => "a vetter used a vetting method this criterion does not accept",
        "claim-not-verified" => "a vetter did not verify a claim this criterion asks for",
        "too-old" => "a vetter's attestation is older than this criterion accepts",
        "same-vetter" => "two attestations are from the same vetter",
        other => return other.to_string(),
    }
    .to_string()
}

/// Read a DIDComm problem-report from `from_did`. `None` when the sender is
/// not a community we hold any record with. See [`ProblemReportNote`] for why
/// this never changes a record.
#[must_use]
pub fn read_problem_report(
    account: &Account,
    message: &Message,
    from_did: &str,
) -> Option<ProblemReportNote> {
    if account.memberships_for(from_did).is_empty() {
        return None;
    }
    let (code, comment) = vta_sdk::protocols::extract_problem_report(&message.body);
    let on_pending_join = message
        .thid
        .as_deref()
        .and_then(|t| Uuid::parse_str(t).ok())
        .is_some_and(|id| {
            account
                .memberships_for(from_did)
                .iter()
                .any(|m| matches!(m.status, crate::config::account::CommunityStatus::Pending { request_id } if request_id == id))
        });
    Some(ProblemReportNote {
        code,
        comment,
        on_pending_join,
    })
}

/// Type-URI prefix of a framework `trust-task-error` document, version-agnostic
/// (`…/trust-task-error/0.1`, `/0.2`, …). Trust Task ceremony *failures* arrive
/// as these documents — never DIDComm problem-reports — so the dispatcher routes
/// any inbound message whose type starts with this prefix to
/// [`handle_join_trust_task_error`].
pub const TRUST_TASK_ERROR_TYPE_PREFIX: &str = "https://trusttasks.org/spec/trust-task-error/";

/// Whether `typ` is a framework `trust-task-error` document type (any version).
pub fn is_trust_task_error_type(typ: &str) -> bool {
    typ.starts_with(TRUST_TASK_ERROR_TYPE_PREFIX)
}

/// Whether a `trust-task-error` `code` is a definitive authorization denial of
/// the join (→ terminal `Rejected`) rather than a recoverable client / transient
/// failure (→ stays `Pending`). Denials won't succeed on a plain retry; the user
/// must act (different invitation, different identity, request access).
fn is_join_denial_code(code: &str) -> bool {
    matches!(code, "permissionDenied" | "forbidden" | "identityMismatch")
        || join_refusal_reason(code).is_some()
}

/// What to tell the member about a `submit/0.3` refusal that ends the join,
/// in place of the community's own message when it gave none.
///
/// Both are non-retryable, and neither leaves a request open at the community
/// — so a join left `Pending` on them would wait for a decision nobody is
/// taking.
fn join_refusal_reason(code: &str) -> Option<&'static str> {
    use crate::specs::vtc::join_requests::submit::v0_3::error_codes;
    use vta_sdk::protocols::join_requests as jr;
    // A hidden-vetting submission is bound to a single-use challenge, and the
    // community refuses the whole submission when that binding fails — no
    // request stays open. Each says what went wrong; joining again asks for a
    // fresh challenge on its own, so that is the remedy for all four.
    if code == jr::JOIN_REQUEST_SUBMIT_ERR_CHALLENGE_EXPIRED {
        return Some(
            "the community's challenge for your zero-knowledge proof had expired before the \
             request arrived — join again; a fresh challenge is asked for automatically",
        );
    }
    if code == jr::JOIN_REQUEST_SUBMIT_ERR_CHALLENGE_ALREADY_USED {
        return Some(
            "the challenge your zero-knowledge proof was bound to had already been used by an \
             earlier submission — join again for a fresh one",
        );
    }
    if code == jr::JOIN_REQUEST_SUBMIT_ERR_CHALLENGE_NOT_ISSUED {
        return Some(
            "the community holds no challenge for this identity — it was never issued, or it \
             lapsed and was cleared — join again for a fresh one",
        );
    }
    if code == jr::JOIN_REQUEST_SUBMIT_ERR_CHALLENGE_MISMATCH {
        return Some(
            "your zero-knowledge proof was bound to a different challenge from the one the \
             community issued — likely an OpenVTC fault, not yours; join again, and report it if \
             it repeats",
        );
    }
    if code == error_codes::NOT_ACCEPTING.code {
        Some("the community is not accepting applications right now")
    } else if code == error_codes::CRITERION_UNKNOWN.code {
        Some(
            "the community no longer publishes the criterion this join was made under — \
             join again to apply under its current requirements",
        )
    } else {
        None
    }
}

/// Handle a framework `trust-task-error` document threaded to our join submit —
/// the Trust Task ceremony failure path (malformed request, denied, internal, …)
/// that replaces the DIDComm problem-report for Trust Tasks. Without this, a
/// failed ceremony was an unknown message type and silently dropped, leaving the
/// membership stuck `Pending` forever.
///
/// Correlate by `thid` = our submit message id (the placeholder on the `Pending`
/// record), then branch on the error `code`:
///
/// - A definitive authorization denial (`permissionDenied` / `forbidden` /
///   `identityMismatch`) → `Rejected` (terminal; inactivates the session so the
///   loop deregisters it). Mirrors the `forbidden` branch of
///   [`read_problem_report`], which never acts on it.
/// - Any other code (malformed / unsupported / internal / unavailable / …) is a
///   client or transient failure, not a policy decision: surface the detail and
///   leave the record `Pending` so a corrected retry can still succeed.
pub fn handle_join_trust_task_error(
    account: &mut Account,
    message: &Message,
    from_did: &str,
) -> StatusOutcome {
    let Some(thid) = message.thid.as_deref() else {
        warn!("join trust-task-error without thid — cannot correlate; ignoring");
        return StatusOutcome::NONE;
    };
    let Ok(placeholder) = Uuid::parse_str(thid) else {
        warn!(thid = %thid, "join trust-task-error thid is not a uuid — ignoring");
        return StatusOutcome::NONE;
    };
    // Read the failure detail straight from the document body rather than parsing
    // a typed `TrustTask<ErrorPayload>`: the typed payload has required members
    // (e.g. `retryable`) that vary across framework versions, and a strict parse
    // would silently drop a failure we specifically want to surface. The
    // dispatcher already gated on the trust-task-error type; `from_did` + `thid`
    // are the anti-spoof / correlation gates below.
    let code = message
        .body
        .pointer("/payload/code")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let detail = message
        .body
        .pointer("/payload/message")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let Some(record) = account.membership_by_pending_request(from_did, placeholder) else {
        warn!(vtc = %from_did, code = %code, "trust-task-error did not match a pending request id — ignoring");
        return StatusOutcome::NONE;
    };

    if is_join_denial_code(&code) {
        // Persist the ceremony error's code + human `message` as the decision
        // evidence (issue #240). No decision time on this document.
        let reason = if detail.is_empty() {
            join_refusal_reason(&code).map(str::to_string)
        } else {
            Some(detail.clone())
        };
        record.reject(DecisionEvidence {
            code: (!code.is_empty()).then(|| code.clone()),
            reason,
            decided_by: None,
            decided_at: None,
            disposition: None,
        });
        info!(
            vtc = %from_did,
            code = %code,
            detail = %detail,
            "join denied by VTC (trust-task-error) — now Rejected"
        );
        StatusOutcome {
            changed: true,
            inactivated: Some(record.persona_ref),
        }
    } else {
        // Not a policy denial — a malformed / unsupported / internal / transient
        // failure. Surface it, but keep the join recoverable (stays Pending) so a
        // corrected retry can still succeed. The VTC did respond, so the submit
        // was acknowledged (not silently dropped).
        let changed = record.mark_acknowledged(SystemTime::now());
        warn!(
            vtc = %from_did,
            code = %code,
            detail = %detail,
            "join submit failed (trust-task-error) — left Pending (recoverable)"
        );
        StatusOutcome {
            changed,
            inactivated: None,
        }
    }
}

/// Why a removal notice was not acted on. Names what failed, never the
/// notice's contents or a DID.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RemovalNoticeError {
    /// The notice failed the operational-document checks.
    #[error("the notice {0}")]
    Document(#[from] crate::operational::OperationalError),
    /// The notice's payload does not parse.
    #[error("the notice's payload is malformed")]
    Malformed,
    /// The notice is addressed to one persona but names another.
    #[error("the notice is addressed to one persona but names another")]
    WrongRecipient,
    /// No membership with that community is held for the persona named.
    #[error("the notice is for a membership we do not hold with that community")]
    NoMembership,
}

/// A removal notice whose proof by the sending community verified
/// ([`verify_removal_notice`]). The only way to obtain one outside tests.
#[derive(Debug, Clone)]
pub struct VerifiedRemovalNotice(RemovalNoticeBody);

impl VerifiedRemovalNotice {
    /// Wrap a payload without verifying it. Tests only: the transition logic
    /// downstream of verification is tested separately from it.
    #[cfg(test)]
    pub(crate) fn assume_verified(body: RemovalNoticeBody) -> Self {
        Self(body)
    }
}

/// Verify a removal notice before anything acts on it.
///
/// Removal ends a membership, so it is taken only as the community's signed
/// operational document ([`crate::operational`]): `issuer` is `from_did`, the
/// proof is by the community's `authentication` key (VTI-KEY-106), it names a
/// `recipient` that is one of `our_dids` and is the persona the payload
/// removes, its `issuedAt` is inside the notice's delivery window, and its id
/// has not been acted on before (VTI-KEY-107). A bare or unsigned notice is
/// refused.
///
/// # Errors
///
/// [`RemovalNoticeError`] naming the check that failed.
pub async fn verify_removal_notice(
    message: &Message,
    from_did: &str,
    account: &Account,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
    seen: &mut crate::operational::SeenDocuments,
    now: SystemTime,
) -> Result<VerifiedRemovalNotice, RemovalNoticeError> {
    let ours: Vec<&str> = account.personas.values().map(|p| p.did.as_str()).collect();
    let verified = crate::operational::verify_operational(
        &message.body,
        from_did,
        &ours,
        vta_sdk::protocols::members::MEMBER_REMOVAL_NOTICE_TYPE,
        resolver,
        seen,
        now,
    )
    .await;
    bind_removal_notice(message, from_did, account, seen, verified, now)
}

/// The local half of [`verify_removal_notice`]: given the result of
/// verifying the document (which may have run elsewhere — the network-bound
/// half runs off the dispatch loop), bind it to a membership we hold and
/// record it. Nothing is recorded unless every check passes.
///
/// # Errors
///
/// As [`verify_removal_notice`].
pub fn bind_removal_notice(
    message: &Message,
    from_did: &str,
    account: &Account,
    seen: &mut crate::operational::SeenDocuments,
    verified: Result<crate::operational::VerifiedOperational, crate::operational::OperationalError>,
    now: SystemTime,
) -> Result<VerifiedRemovalNotice, RemovalNoticeError> {
    let document = &message.body;
    let body: RemovalNoticeBody = document
        .get("payload")
        .cloned()
        .map(serde_json::from_value)
        .transpose()
        .map_err(|_| RemovalNoticeError::Malformed)?
        .ok_or(crate::operational::OperationalError::NotADocument)?;
    if let Some(recipient) = document.get("recipient").and_then(Value::as_str)
        && recipient != body.did
    {
        return Err(RemovalNoticeError::WrongRecipient);
    }
    let verified = verified?;
    // Bound before it is recorded: the sender is a community the named
    // persona holds a membership with. A party with no standing — however
    // well it signs with its own key — never reaches the replay set.
    let bound = account
        .persona_id_for_did(&body.did)
        .is_some_and(|persona| account.membership(from_did, persona).is_some());
    if !bound {
        return Err(RemovalNoticeError::NoMembership);
    }
    verified.check(seen, now)?;
    verified.commit(seen, now)?;
    Ok(VerifiedRemovalNotice(body))
}

/// Handle a VTC → member **removal notice** (`vtc/members/removal-notice/0.1`)
/// that [`verify_removal_notice`] accepted: the community telling a member it
/// removed them (issue #240). Unlike every join-decision path above it is
/// *unsolicited* — not threaded on any request we sent — so it is correlated
/// by its two named parties instead: the community (`from_did`, whose proof
/// verified) and the removed member's persona (`body.did`, which must be one of
/// ours).
///
/// Transitions the matching **Active** membership to `Removed`, persisting the
/// notice's authority (`decided_by`), reason, decision time (`decided_at`) and
/// disposition as [`DecisionEvidence`]. `inactivated` names the persona so the
/// loop tears down its now-defunct session, as a rejection does.
///
/// Ignored (no transition) when it names no persona of ours, no membership of
/// that community as that persona, or a membership that is not Active — a stale
/// or duplicate notice must not clobber a `Left` the member chose, and the
/// removed member can no longer authenticate to the community to be told twice.
pub fn handle_member_removal_notice(
    account: &mut Account,
    notice: VerifiedRemovalNotice,
    from_did: &str,
) -> StatusOutcome {
    let body = notice.0;
    let Some(persona) = account.persona_id_for_did(&body.did) else {
        warn!(
            vtc = %from_did,
            "removal-notice names a DID that is not one of our personas — ignoring"
        );
        return StatusOutcome::NONE;
    };
    let Some(record) = account.membership_mut(from_did, persona) else {
        warn!(
            vtc = %from_did,
            "removal-notice for a community we hold no membership of as that persona — ignoring"
        );
        return StatusOutcome::NONE;
    };
    if !record.status.is_active() {
        // A removal only applies to an active member. A notice arriving for a
        // membership already terminal (a Left the member chose, an earlier
        // Removed) is stale or duplicate; applying it would overwrite the
        // member's own account of how it ended.
        info!(
            vtc = %from_did,
            status = ?record.status,
            "removal-notice for a non-active membership — ignoring"
        );
        return StatusOutcome::NONE;
    }
    // `decided_at` is RFC 3339 on the wire; keep the rest of the evidence even if
    // it fails to parse rather than dropping the whole notice.
    let decided_at = affinidi_time::parse_rfc3339(&body.decided_at).ok();
    let code = match body.code {
        RemovalCode::AdminRemoved => "adminRemoved",
        RemovalCode::Purged => "purged",
        // `RemovalCode` is non-exhaustive (vta-sdk #2196): a code this build
        // does not know is still a removal, and is recorded as such.
        _ => "unknown",
    };
    record.remove(DecisionEvidence {
        code: Some(code.to_string()),
        reason: body.reason.clone(),
        decided_by: Some(body.decided_by.clone()),
        decided_at,
        disposition: Some(body.disposition.clone()),
    });
    info!(
        vtc = %from_did,
        code = %code,
        disposition = %body.disposition,
        decided_by = %body.decided_by,
        "removed from community by VTC — now Removed"
    );
    StatusOutcome {
        changed: true,
        inactivated: Some(persona),
    }
}

/// Handle a VTC `community/profile/show` `#response` — record the community's
/// declared `relationshipIdentifierDefault` (issue #241).
///
/// The value is community-level, identical for every persona joined there, so it
/// is written to every membership of the sending VTC. Read via a JSON pointer
/// rather than a strict `CommunityProfileView` parse: the view is
/// `deny_unknown_fields` + `non_exhaustive` with required members this consumer
/// does not need, so a strict parse would drop a valid response over a field it
/// never reads.
///
/// **Anti-spoof:** the caller passes only the community's signed answer to a
/// profile question we asked it; and only a community we actually hold a
/// membership with may set this. A declared `attributed` is never recorded —
/// it would weaken the pairwise default, which is the member's choice. An absent or
/// unrecognised value stores `None`, which reads as "default to pairwise" (the
/// field is a declaration, not an enforcement); it does not fail the message.
///
/// Returns whether any record changed (for the caller's persist decision).
pub fn handle_community_profile_show_response(
    account: &mut Account,
    message: &Message,
    from_did: &str,
) -> bool {
    let payload = trust_task_reply_payload(&message.body);
    let declared = match payload
        .pointer("/profile/relationshipIdentifierDefault")
        .and_then(Value::as_str)
    {
        Some("attributed") => Some(RelationshipIdentifierDefault::Attributed),
        Some("pairwise") => Some(RelationshipIdentifierDefault::Pairwise),
        // Undeclared — the community published no preference; pairwise stands.
        None => None,
        // A value this build does not know. Treat as undeclared rather than
        // guessing; a newer form is not a reason to fail the read.
        Some(other) => {
            warn!(
                vtc = %from_did,
                value = %other,
                "community profile: unrecognised relationshipIdentifierDefault — treating as undeclared"
            );
            None
        }
    };

    let mut records = account
        .memberships_mut()
        .filter(|c| c.vtc_did == from_did)
        .peekable();
    if records.peek().is_none() {
        warn!(
            vtc = %from_did,
            "community profile response from a VTC we hold no membership with — ignoring"
        );
        return false;
    }
    let mut changed = false;
    for record in records {
        // Never weaken pairwise to attributed on the community's say-so: an
        // attributed edge links the member's persona DID into a legible graph,
        // which is the member's choice to make. The declaration is logged; the
        // form's toggle is where the member makes it. A move towards pairwise
        // (or back to undeclared) is taken.
        if declared == Some(RelationshipIdentifierDefault::Attributed)
            && record.relationship_identifier_default
                != Some(RelationshipIdentifierDefault::Attributed)
        {
            info!(
                "community declares attributed relationship identifiers — kept pairwise; \
                 choose attributed per relationship if you want it"
            );
            continue;
        }
        if record.relationship_identifier_default != declared {
            record.relationship_identifier_default = declared;
            changed = true;
        }
    }
    debug!(
        vtc = %from_did,
        default = ?declared,
        "recorded community relationship-identifier default"
    );
    changed
}

/// The credential a VTC `credential-exchange/issue` carries, unverified.
///
/// The known-holder delivery carries the VC at `credential_response.credential`
/// of the task's payload. A VTC pushes every `issue` as a signed Trust Task
/// document, so this reads only a document whose `issuer` is the party that
/// delivered it; a bare body, or a document naming anyone else, carries
/// nothing this client will act on. Reading here is not verifying: pass the
/// document to [`crate::issued_credential::verify_issued_delivery`], and only
/// what that returns can be stored.
///
/// `sealed` issues (invite / air-gap) are not handled here.
#[must_use]
pub fn credential_in_issue(message: &Message) -> Option<Value> {
    let issuer = message.body.get("issuer").and_then(Value::as_str)?;
    if Some(issuer) != message.from.as_deref() {
        return None;
    }
    message
        .body
        .pointer("/payload/credential_response/credential")
        .cloned()
}

/// Whether a `credential-exchange/issue` from `from_did` carrying
/// `credential` (unverified) could be stored at all: issued by the sender, to
/// one of our personas, of a known kind, for a membership that persona holds
/// with the sender and that is still live (Pending or Active).
///
/// Local and cheap — no resolve, no fetch. It runs **before** the credential
/// is verified, so a party we hold no membership with cannot make this client
/// resolve DIDs or fetch status lists on its behalf, and again when the
/// verified credential is stored ([`handle_credential_issue`]).
///
/// # Errors
///
/// Why it could not be stored; the text names no DID.
pub fn credential_issue_admissible(
    account: &Account,
    credential: &Value,
    from_did: &str,
) -> Result<(crate::config::account::PersonaId, crate::CredentialKind), &'static str> {
    // Anti-misdelivery: issuer must be this community's VTC. The credential's
    // subject (a persona DID) also selects WHICH membership it is for — a
    // community may hold several, one per persona.
    if crate::issued_credential::issuer_of(credential) != Some(from_did) {
        return Err("its issuer is not the community that sent it");
    }
    let subject = credential
        .get("credentialSubject")
        .and_then(|s| s.get("id"))
        .and_then(Value::as_str)
        .ok_or("it has no subject")?;
    let persona_id = account
        .persona_id_for_did(subject)
        .ok_or("its subject is not one of our personas")?;
    // Classified against the typed registry — the one place that knows
    // credential kinds, so a new kind is handled here without edits.
    let kind =
        crate::CredentialKind::from_credential(credential).ok_or("it is of no known kind")?;
    let record = account
        .membership(from_did, persona_id)
        .ok_or("we hold no membership with that community for its subject")?;
    // A credential lands only on a live membership: one waiting on our join
    // (Pending) or already Active. A membership that ended — Left, Withdrawn,
    // Rejected, Removed, Expired — is not revived by a credential arriving,
    // however well signed: re-joining is a new join the member starts.
    let pending = matches!(
        record.status,
        crate::config::account::CommunityStatus::Pending { .. }
    );
    if !pending && !record.status.is_active() {
        return Err("it is for a membership that has ended");
    }
    Ok((persona_id, kind))
}

/// Handle a VTC `credential-exchange/issue` whose credential has been verified
/// ([`crate::issued_credential::verify_issued_credential`]): store it on the
/// matching community and, for the membership credential (VMC), flip the
/// membership to `Active`. The issuing VTC is the authcrypt sender; the
/// credential must be issued by that VTC and to the community's own persona
/// (anti-misdelivery).
///
/// Taking a [`VerifiedIssuedCredential`] rather than the message is the point:
/// the proof check cannot be skipped by a caller, because nothing else
/// produces one.
///
/// See [`CredentialIssueOutcome`] for why this reports the join request it
/// closed rather than just whether anything changed.
pub fn handle_credential_issue(
    account: &mut Account,
    credential: VerifiedIssuedCredential,
    from_did: &str,
) -> CredentialIssueOutcome {
    let credential = credential.into_value();

    // Checked again, although the caller ran the same checks before verifying,
    // so this function stands on its own.
    let (persona_id, kind) = match credential_issue_admissible(account, &credential, from_did) {
        Ok(target) => target,
        Err(reason) => {
            warn!(vtc = %from_did, "issued credential ignored: {reason}");
            return CredentialIssueOutcome::NONE;
        }
    };
    let Some(record) = account.membership_mut(from_did, persona_id) else {
        return CredentialIssueOutcome::NONE;
    };
    record.credentials.insert(kind, credential);
    // A conformant replacement answers a pre-v1 one set aside on load.
    record.clear_retired(kind.config_key());

    // Capture the join request id *before* activating. `activate` replaces
    // `Pending { request_id }` with `Active`, so this is the last moment the
    // id exists — which is why a caller could not simply read it back
    // afterwards and why the reciprocal VMC has always gone out with
    // `requestId: None`.
    // Only a Pending membership — our outstanding join — is activated.
    let closed_join = match record.status {
        crate::config::account::CommunityStatus::Pending { request_id }
            if kind.activates_membership() =>
        {
            record.activate(SystemTime::now());
            Some((persona_id, request_id))
        }
        _ => None,
    };
    info!(
        vtc = %from_did,
        credential_kind = %kind.config_key(),
        // Whether this kind activates membership — distinct from the record's
        // resulting `status`, which may already have been active.
        activates_membership = kind.activates_membership(),
        "stored issued credential",
    );
    CredentialIssueOutcome {
        changed: true,
        closed_join,
    }
}

/// Vet an inbound `VRCIssued` message against local state (task R2).
///
/// Gates enforced:
/// 1. the authenticated DIDComm sender must map to an `Established`
///    relationship (same gate as the `VRCRequest` arm);
/// 2. the credential's `issuer` must be that relationship's remote persona
///    DID. VRCs are signed with the issuer's persona DID while the DIDComm
///    envelope may be sent from a relationship R-DID, so the binding goes
///    through the relationship record rather than naive `issuer == from`
///    string equality — this still pins the issuer to the authenticated
///    sender and rejects forged issuer strings;
/// 3. the message `thid` only resolves a pending task when that task is our
///    *own* outbound VRC request to this same sender. An attacker-chosen
///    `thid` must not be able to delete unrelated tasks;
/// 4. the credential's subject (`credentialSubject.id`) must be the DID *we*
///    use in this relationship — a credential about someone else is not a
///    relationship credential for us, whoever signed it.
///
/// The proof, validity window and status are checked off the loop by
/// [`verify_inbound_vrc`].
///
/// Returns the task id of our pending outbound VRC request when the `thid`
/// legitimately resolves one, `Ok(None)` when there is no (matching) `thid`,
/// and `Err(reason)` when the message must be dropped.
pub fn vet_vrc_issued(
    relationships: &Relationships,
    tasks: &Tasks,
    vrc: &DTGCredential,
    from_did: &Arc<String>,
    thid: Option<&str>,
) -> Result<Option<Arc<String>>, String> {
    // Gate 1: sender must be an established relationship.
    let relationship = relationships
        .find_by_remote_did(from_did)
        .ok_or_else(|| "no relationship with sender".to_string())?;
    if relationship.state != RelationshipState::Established {
        return Err(format!(
            "relationship with sender is not established (state: {})",
            relationship.state
        ));
    }
    let remote_p_did = Arc::clone(&relationship.remote_p_did);

    // Gate 2: the issuer must be the identity the sender uses *in this
    // relationship* — their R-DID, or their persona DID for a relationship
    // established without one (`remote_did` equals `remote_p_did` there).
    //
    // Demanding the persona DID would force the durable credential to name an
    // identity shared across every one of the sender's relationships. Binding
    // it to `remote_did` is also strictly tighter: Gate 1 matched `from_did` —
    // the authenticated DIDComm sender — against this same field, so the
    // credential is pinned to the channel it arrived on rather than to a
    // persona that could have issued it anywhere.
    if !vta_sdk::did_scid::same_reference(vrc.issuer(), &relationship.remote_did) {
        return Err(format!(
            "credential issuer ({}) is not the DID the sender uses in this \
             relationship ({})",
            vrc.issuer(),
            relationship.remote_did
        ));
    }

    // Gate 4: the subject must be us — the DID we use in this relationship,
    // which is the DID the peer issues to (`prepare_accept_vrc_request` on
    // their side sets the subject to its `remote_did`, our `our_did`).
    if !vta_sdk::did_scid::same_reference(vrc.subject(), &relationship.our_did) {
        return Err(format!(
            "credential subject ({}) is not the DID we use in this relationship ({})",
            vrc.subject(),
            relationship.our_did
        ));
    }

    // Gate 3: the thid may only resolve our own pending outbound VRC
    // request to this sender; anything else is ignored.
    let pending_request = thid.and_then(|thid| {
        let id = Arc::new(thid.to_string());
        let task = tasks.get_by_id(&id)?;
        let TaskType::VRCRequestOutbound {
            remote_p_did: task_remote_p_did,
        } = &task.type_
        else {
            return None;
        };
        (*task_remote_p_did == remote_p_did).then(|| Arc::clone(&id))
    });

    Ok(pending_request)
}

/// Cryptographically verify an inbound VRC's data-integrity proof (task R2).
///
/// Checked by the same rules as every other signed document this client acts
/// on ([`crate::proof_check`]): every proof verifies, by a method whose DID is
/// exactly the credential's issuer, that the issuer's DID document lists under
/// `assertionMethod` and whose controller is the issuer — without which an
/// attacker could present a proof made with *their own* key over a credential
/// naming someone else as issuer, or with a key the issuer publishes for
/// another purpose.
///
/// # Errors
///
/// What failed, naming no DID.
pub async fn verify_vrc_proof(tdk: &TDK, vrc: &DTGCredential) -> Result<(), String> {
    let document = serde_json::to_value(vrc)
        .map_err(|e| format!("the credential could not be read for verification: {e}"))?;
    crate::proof_check::verify_signed(
        &document,
        vrc.issuer(),
        tdk.did_resolver(),
        &[crate::proof_check::Purpose::AssertionMethod],
    )
    .await
    .map_err(|e| format!("proof verification failed: {e}"))
}

/// Check an inbound VRC before it may be stored: inside its validity window
/// (`validFrom` / `validUntil`), its data-integrity proof by the issuer
/// ([`verify_vrc_proof`]), and — where it names a `credentialStatus` — not
/// revoked or suspended by the issuer's status list.
///
/// The same rules a community-issued credential is held to
/// ([`crate::issued_credential`]), and failing closed the same way: a status
/// that cannot be established (an unreachable or unverifiable list) refuses
/// the credential. A VRC with no `credentialStatus` names nothing to check.
///
/// # Errors
///
/// What failed, naming no DID.
pub async fn verify_inbound_vrc(
    tdk: &TDK,
    vrc: &DTGCredential,
    now: SystemTime,
) -> Result<(), String> {
    use crate::issued_credential::{IssuedCredentialError, check_status, check_validity_window};

    let document = serde_json::to_value(vrc)
        .map_err(|e| format!("the credential could not be read for verification: {e}"))?;
    // Cheap, local check first: nothing is resolved for a credential that is
    // out of date.
    check_validity_window(&document, now).map_err(|e| e.to_string())?;
    verify_vrc_proof(tdk, vrc).await?;
    if let Some(status) = document.get("credentialStatus").filter(|s| !s.is_null()) {
        check_status(status, vrc.issuer(), tdk.did_resolver(), now)
            .await
            .map_err(|e| match e {
                IssuedCredentialError::Revoked => {
                    "the issuer has revoked or suspended the credential".to_string()
                }
                IssuedCredentialError::StatusUnknown(why) => format!(
                    "the credential's revocation status could not be checked ({why}); ask \
                     the issuer to send it again once its status list is reachable"
                ),
                other => other.to_string(),
            })?;
    }
    Ok(())
}

/// Whether a stored-or-about-to-be-stored VRC is inside its validity window
/// at `now`. Local only — the proof and status were checked on arrival
/// ([`verify_inbound_vrc`]); this catches one that lapsed while it waited in
/// the inbox.
///
/// # Errors
///
/// What is wrong with its window.
pub fn vrc_in_validity_window(vrc: &DTGCredential, now: SystemTime) -> Result<(), String> {
    let document =
        serde_json::to_value(vrc).map_err(|e| format!("the credential could not be read: {e}"))?;
    crate::issued_credential::check_validity_window(&document, now).map_err(|e| e.to_string())
}

/// Verify a VRC's data-integrity proof against an **explicitly supplied** issuer
/// verifying key (raw public-key bytes), with no live [`TDK`] / DID resolution
/// and no network. Applies the same issuer ⇄ verification-method binding check
/// as [`verify_vrc_proof`], then verifies the proof via `dtg-credentials`'
/// key-based path. Lets callers (and fuzz harnesses) drive the proof verifier
/// directly by injecting the key instead of resolving it from the issuer DID.
pub fn verify_vrc_proof_with_key(
    vrc: &DTGCredential,
    public_key_bytes: &[u8],
) -> Result<(), String> {
    check_vrc_issuer_binding(vrc)?;
    vrc.verify_proof_with_public_key(public_key_bytes)
        .map_err(|e| format!("proof verification failed: {e}"))
}

/// Guard for the key-injected VRC verifier: the credential must carry a
/// data-integrity proof and its `verification_method` must belong to the named
/// issuer (no "issuer signs with their own key over a credential naming someone
/// else"). Returns the proof on success.
fn check_vrc_issuer_binding(
    vrc: &DTGCredential,
) -> Result<affinidi_data_integrity::DataIntegrityProof, String> {
    let Some(proof) = vrc.credential().proof.clone() else {
        return Err("credential has no data-integrity proof".to_string());
    };
    let vm_did = proof
        .verification_method
        .split_once('#')
        .map_or(proof.verification_method.as_str(), |(did, _)| did);
    // By DID: a did:scid issuer may name itself, or its key, with the `?src=`
    // locator it is resolved through (VTI-KEY-163). A did:webvh and a did:scid
    // are never the same issuer (VTI-KEY-164).
    if !vta_sdk::did_scid::same_reference(vm_did, vrc.issuer()) {
        return Err(format!(
            "proof verification method ({}) does not belong to the issuer ({})",
            proof.verification_method,
            vrc.issuer()
        ));
    }
    Ok(proof)
}

/// Extract the thread ID (`thid`) from a message, returning an error if missing.
pub fn require_thid(message: &Message) -> Result<Arc<String>, anyhow::Error> {
    message
        .thid
        .as_ref()
        .map(|s| Arc::new(s.to_string()))
        .ok_or_else(|| anyhow::anyhow!("message missing required 'thid' header"))
}

/// Validate that a string conforms to the DID Core 1.0 syntax.
///
///   did = "did:" method-name ":" method-specific-id
///   method-name = 1*( %x61-7A / DIGIT )
///   method-specific-id = *( *idchar ":" ) 1*idchar
///   idchar = ALPHA / DIGIT / "." / "-" / "_" / pct-encoded
///
/// The previous version was a `did:` prefix check, which let through
/// strings like `did:` followed by anything — including newlines and
/// zero-width characters that downstream code treated as routing
/// identities. We don't ship the full DID resolver here, but a strict
/// syntactic gate is cheap insurance against malformed payloads.
pub fn validate_did(did: &str) -> Result<(), anyhow::Error> {
    // Character-aligned truncation, not `&did[..64]`: this runs on unvalidated
    // inbound DIDs, and a byte cut inside a multi-byte scalar panics — turning
    // the rejection path into a remote crash (OVTC-01).
    let bail = || -> anyhow::Error {
        anyhow::anyhow!(
            "invalid DID format: '{}'",
            crate::display::truncate_chars(did, 64)
        )
    };

    // A did:scid DID URL with its `?src=` locator is a DID with a query, which
    // the method-specific-id grammar below does not admit. Its identity is the
    // DID without `src` (VTI-KEY-160): validate that, and the locator as a
    // host and path. No other query, and no other method's, is admitted.
    if let Some(src) = vta_sdk::did_scid::src(did) {
        if did.contains('#')
            || !src
                .chars()
                .all(|c| is_did_msi_char(c) || c == '/' || c == ':')
        {
            return Err(bail());
        }
        return validate_did(&vta_sdk::did_scid::strip_src(did));
    }

    let rest = did.strip_prefix("did:").ok_or_else(bail)?;
    let (method, msi) = rest.split_once(':').ok_or_else(bail)?;
    if method.is_empty()
        || !method
            .chars()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit())
    {
        return Err(bail());
    }
    if msi.is_empty() {
        return Err(bail());
    }
    // method-specific-id segments separated by `:`; each segment must
    // contain only idchar (ALPHA / DIGIT / "." / "-" / "_") or
    // pct-encoded triplets, and the final segment must be non-empty.
    let mut segments = msi.split(':');
    let last_segment_nonempty = msi.split(':').next_back().is_some_and(|s| !s.is_empty());
    if !last_segment_nonempty {
        return Err(bail());
    }
    if !segments.all(|seg| seg.chars().all(is_did_msi_char)) {
        return Err(bail());
    }
    Ok(())
}

/// Returns true for any character allowed in a DID method-specific-id.
/// Pct-encoded triplets (`%XX`) are accepted as `%`+hex+hex sequences,
/// validated character-by-character — a bad sequence shows up as a `%`
/// followed by a non-hex char and gets rejected at the boundary check.
pub fn is_did_msi_char(c: char) -> bool {
    matches!(c, 'a'..='z' | 'A'..='Z' | '0'..='9' | '.' | '-' | '_' | '%')
}

/// Build a DIDComm finalize message for relationship establishment.
pub fn create_finalize_message(
    from: &str,
    to: &str,
    task_id: &Arc<String>,
) -> Result<Message, anyhow::Error> {
    build_didcomm_message(
        crate::protocol_urls::RELATIONSHIP_REQUEST_FINALIZE,
        json!({}),
        from,
        to,
        Some(task_id.as_str()),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    // Asserted on throughout, but not named by the handlers themselves:
    // they go through `CommunityRecord`'s transitions rather than assigning a
    // status directly.
    use crate::config::account::CommunityStatus;

    fn msg(id: &str, created: Option<u64>, expires: Option<u64>) -> Message {
        let mut m =
            Message::build(id.to_string(), "test".to_string(), serde_json::json!({})).finalize();
        m.created_time = created;
        m.expires_time = expires;
        m
    }

    const ALICE: &str = "did:example:alice";
    const MALLORY: &str = "did:example:mallory";

    #[test]
    fn seen_messages_marks_first_observation_unseen() {
        let mut seen = SeenMessages::with_limits(4, 16);
        assert!(!seen.observe(ALICE, "a"));
    }

    #[test]
    fn seen_messages_detects_replay() {
        let mut seen = SeenMessages::with_limits(4, 16);
        assert!(!seen.observe(ALICE, "a"));
        assert!(seen.observe(ALICE, "a"));
    }

    /// SEC-4254: the same id from another sender is a different message, so
    /// one sender cannot burn an id another sender will use.
    #[test]
    fn seen_messages_are_keyed_by_sender() {
        let mut seen = SeenMessages::with_limits(4, 16);
        assert!(!seen.observe(MALLORY, "a"));
        assert!(
            !seen.observe(ALICE, "a"),
            "Alice's message is not Mallory's"
        );
        assert!(seen.observe(ALICE, "a"));
        assert!(seen.observe(MALLORY, "a"));
    }

    /// A sender over its own limit forgets its own oldest id.
    #[test]
    fn seen_messages_evict_a_senders_own_oldest_at_its_limit() {
        let mut seen = SeenMessages::with_limits(2, 16);
        assert!(!seen.observe(ALICE, "a"));
        assert!(!seen.observe(ALICE, "b"));
        assert!(seen.observe(ALICE, "b"));
        // "c" pushes Alice's "a" out.
        assert!(!seen.observe(ALICE, "c"));
        assert!(!seen.observe(ALICE, "a"), "Alice's oldest was forgotten");
    }

    /// SEC-4254: an authenticated sender flooding fresh ids cannot make us
    /// forget another sender's message and accept its replay — neither at
    /// its own limit nor at the total one.
    #[test]
    fn a_flooding_sender_cannot_evict_another_senders_ids() {
        // Per-sender limit.
        let mut seen = SeenMessages::with_limits(4, 1_000);
        assert!(!seen.observe(ALICE, "genuine"));
        for i in 0..500 {
            assert!(!seen.observe(MALLORY, &format!("f{i}")));
        }
        assert!(seen.observe(ALICE, "genuine"), "replay still refused");

        // Total limit: Mallory is always the busiest sender, so it is
        // Mallory's entries that go.
        let mut seen = SeenMessages::with_limits(64, 8);
        assert!(!seen.observe(ALICE, "one"));
        assert!(!seen.observe(ALICE, "two"));
        for i in 0..500 {
            assert!(!seen.observe(MALLORY, &format!("f{i}")));
        }
        assert!(seen.len <= 8, "bounded in total: {}", seen.len);
        assert!(seen.observe(ALICE, "one"), "replay still refused");
        assert!(seen.observe(ALICE, "two"), "replay still refused");
    }

    /// SEC-4254: at the total limit, expired entries go before any live one.
    #[test]
    fn expired_entries_are_evicted_before_live_ones() {
        let t0 = 1_000;
        let mut seen = SeenMessages::with_limits(8, 4);
        // Alice's entry will have expired by `later`...
        assert!(!seen.observe_at(ALICE, "old", t0));
        // ...Mallory's three will not.
        let soon = t0 + SEEN_MESSAGE_TTL_SECS - 1;
        for id in ["m1", "m2", "m3"] {
            assert!(!seen.observe_at(MALLORY, id, soon));
        }
        // At the limit: the new entry makes room by dropping the expired one,
        // not by evicting a live one.
        let later = t0 + SEEN_MESSAGE_TTL_SECS;
        assert!(!seen.observe_at("did:example:bob", "new", later));
        for id in ["m1", "m2", "m3"] {
            assert!(seen.observe_at(MALLORY, id, later), "{id} still live");
        }
        assert!(
            !seen.observe_at(ALICE, "old", later + 1),
            "the expired entry is forgotten"
        );
    }

    /// OVT-B009: the cache survives a restart through its persisted form, so
    /// a replay after a restart is still refused — by sender.
    #[test]
    fn seen_messages_survive_a_restart() {
        let mut seen = SeenMessages::with_limits(4, 16);
        assert!(!seen.observe_at(ALICE, "a", 1_000));
        let persisted = seen.take_changes().expect("changed");
        assert!(
            seen.take_changes().is_none(),
            "no change, nothing to persist"
        );
        assert_eq!(
            persisted[0].digest.len(),
            32,
            "stored as a digest, not the id"
        );
        let sender = persisted[0].sender.as_deref().expect("per-sender entry");
        assert_eq!(sender.len(), 32, "the sender is stored as a digest too");
        assert!(!sender.contains("alice"));

        let mut restarted = SeenMessages::restore_at(&persisted, 2_000);
        assert!(
            restarted.observe_at(ALICE, "a", 2_000),
            "replay after restart refused"
        );
        assert!(!restarted.observe_at(MALLORY, "a", 2_000));
    }

    /// Entries persisted before the per-sender keying (an id digest only)
    /// still refuse that id, from anyone, until they expire.
    #[test]
    fn entries_from_before_per_sender_keying_still_refuse_replays() {
        let legacy = [SeenMessageId {
            digest: seen_digest("a"),
            until: 5_000,
            sender: None,
        }];
        let mut seen = SeenMessages::restore_at(&legacy, 1_000);
        assert!(seen.observe_at(ALICE, "a", 1_000));
        assert!(seen.observe_at(MALLORY, "a", 1_000));
        assert!(!seen.observe_at(ALICE, "b", 1_000));
        // Written back as it was, beside the new entry.
        let persisted = seen.take_changes().expect("changed");
        assert!(
            persisted
                .iter()
                .any(|e| e.sender.is_none() && e.digest == seen_digest("a"))
        );
        // Gone once its window has passed.
        assert!(!seen.observe_at(ALICE, "a", 5_000));
        let persisted = seen.take_changes().expect("changed");
        assert!(persisted.iter().all(|e| e.sender.is_some()));
    }

    /// Persisted entries over the limits are cut back, keeping the newest.
    #[test]
    fn a_restore_keeps_within_the_limits() {
        let mut big = SeenMessages::with_limits(10_000, 10_000);
        for i in 0..(SEEN_PER_SENDER_CAP + 10) {
            big.observe_at(MALLORY, &format!("m{i}"), 1_000 + i as u64);
        }
        let persisted = big.take_changes().expect("changed");
        let restored = SeenMessages::restore_at(&persisted, 1_000);
        assert_eq!(restored.len, SEEN_PER_SENDER_CAP);
        let mut restored = restored;
        assert!(restored.observe_at(MALLORY, &format!("m{}", SEEN_PER_SENDER_CAP + 9), 1_000));
        assert!(
            !restored.observe_at(MALLORY, "m0", 1_000),
            "the oldest went"
        );
    }

    /// Entries are forgotten once the replay window has passed, on restore and
    /// while running, so the persisted set stays bounded in time as well as size.
    #[test]
    fn seen_messages_expire_after_the_window() {
        let mut seen = SeenMessages::with_limits(4, 16);
        assert!(!seen.observe_at(ALICE, "a", 1_000));
        let persisted = seen.take_changes().expect("changed");
        let later = 1_000 + SEEN_MESSAGE_TTL_SECS;
        assert_eq!(SeenMessages::restore_at(&persisted, later).len, 0);
        assert!(
            !seen.observe_at(ALICE, "a", later),
            "expired entry is forgotten"
        );
    }

    #[test]
    fn check_message_age_accepts_message_with_no_timestamps() {
        assert!(check_message_age(&msg("id", None, None)).is_ok());
    }

    #[test]
    fn check_message_age_rejects_old_messages() {
        let now = unix_now();
        let too_old = now - MAX_MESSAGE_AGE_SECS - 60;
        assert!(check_message_age(&msg("id", Some(too_old), None)).is_err());
    }

    #[test]
    fn check_message_age_rejects_future_messages() {
        let now = unix_now();
        let too_future = now + MAX_FUTURE_SKEW_SECS + 60;
        assert!(check_message_age(&msg("id", Some(too_future), None)).is_err());
    }

    #[test]
    fn check_message_age_accepts_within_skew() {
        let now = unix_now();
        // 1 minute in the future is fine.
        assert!(check_message_age(&msg("id", Some(now + 60), None)).is_ok());
    }

    #[test]
    fn check_message_age_rejects_expired_messages() {
        let now = unix_now();
        // expires_time in the past
        assert!(check_message_age(&msg("id", Some(now), Some(now - 60))).is_err());
    }

    // --- join submit-receipt reconciliation ---

    use crate::config::account::{Account, CommunityRecord, PersonaId, PersonaRecord};
    use std::time::SystemTime;
    use vta_sdk::protocols::credential_exchange::ISSUE as CREDENTIAL_ISSUE_TYPE;
    use vta_sdk::protocols::join_requests::{
        JOIN_REQUEST_STATUS_RESPONSE_TYPE, JOIN_REQUEST_SUBMIT_RECEIPT_TYPE,
    };

    /// The (single) membership a test set up for `vtc`.
    fn only<'a>(acct: &'a Account, vtc: &str) -> &'a CommunityRecord {
        acct.memberships()
            .find(|c| c.vtc_did == vtc)
            .expect("membership present")
    }

    fn pending_account(vtc: &str, placeholder: Uuid) -> Account {
        let mut acct = Account::default();
        acct.add_membership(CommunityRecord::new_pending(
            vtc.to_string(),
            None,
            "openvtc/x".to_string(),
            PersonaId::new(),
            placeholder,
            SystemTime::now(),
        ));
        acct
    }

    fn receipt(thid: &str, from: &str, request_id: Uuid, status: &str) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            JOIN_REQUEST_SUBMIT_RECEIPT_TYPE.to_string(),
            serde_json::json!({ "requestId": request_id, "status": status }),
        )
        .from(from.to_string())
        .thid(thid.to_string())
        .finalize()
    }

    #[test]
    fn submit_receipt_reconciles_the_authoritative_request_id() {
        let vtc = "did:webvh:example:vtc";
        let placeholder = Uuid::new_v4();
        let mut acct = pending_account(vtc, placeholder);

        let real = Uuid::new_v4();
        let m = receipt(&placeholder.to_string(), vtc, real, "pending");
        assert!(handle_join_submit_receipt(&mut acct, &m, vtc));

        match &only(&acct, vtc).status {
            CommunityStatus::Pending { request_id } => assert_eq!(*request_id, real),
            other => panic!("expected Pending, got {other:?}"),
        }
    }

    #[test]
    fn submit_receipt_from_a_different_did_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let placeholder = Uuid::new_v4();
        let mut acct = pending_account(vtc, placeholder);

        // A receipt whose sender is not the community's VTC must not reconcile.
        let m = receipt(
            &placeholder.to_string(),
            "did:webvh:evil",
            Uuid::new_v4(),
            "pending",
        );
        assert!(!handle_join_submit_receipt(&mut acct, &m, "did:webvh:evil"));
        match &only(&acct, vtc).status {
            CommunityStatus::Pending { request_id } => assert_eq!(*request_id, placeholder),
            other => panic!("expected unchanged Pending, got {other:?}"),
        }
    }

    #[test]
    fn submit_receipt_with_mismatched_thid_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let placeholder = Uuid::new_v4();
        let mut acct = pending_account(vtc, placeholder);

        // thid does not match the stored placeholder.
        let m = receipt(&Uuid::new_v4().to_string(), vtc, Uuid::new_v4(), "pending");
        assert!(!handle_join_submit_receipt(&mut acct, &m, vtc));
        match &only(&acct, vtc).status {
            CommunityStatus::Pending { request_id } => assert_eq!(*request_id, placeholder),
            other => panic!("expected unchanged Pending, got {other:?}"),
        }
    }

    // --- status-response lifecycle resolution (R-B-8) ---

    fn status_response(from: &str, request_id: Uuid, status: &str) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            JOIN_REQUEST_STATUS_RESPONSE_TYPE.to_string(),
            serde_json::json!({ "requestId": request_id, "status": status }),
        )
        .from(from.to_string())
        .finalize()
    }

    /// The status response in its wire form — the `#response` document, payload
    /// nested — as `tt_didcomm_reply` sends it.
    fn status_response_document(from: &str, request_id: Uuid, status: &str) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            JOIN_REQUEST_STATUS_RESPONSE_TYPE.to_string(),
            serde_json::json!({
                "id": format!("urn:uuid:{}", Uuid::new_v4()),
                "threadId": format!("urn:uuid:{}", Uuid::new_v4()),
                "type": JOIN_REQUEST_STATUS_RESPONSE_TYPE,
                "issuer": from,
                "payload": { "requestId": request_id, "status": status },
            }),
        )
        .from(from.to_string())
        .finalize()
    }

    // ----- community profile show (relationshipIdentifierDefault, #241) ------

    /// A profile-show `#response`, payload nested as the VTC sends it.
    fn profile_response(from: &str, relationship_identifier_default: Option<&str>) -> Message {
        let mut profile = serde_json::json!({
            "communityDid": from,
            "name": "Acme",
            "language": "en",
        });
        if let Some(v) = relationship_identifier_default {
            profile["relationshipIdentifierDefault"] = serde_json::json!(v);
        }
        Message::build(
            Uuid::new_v4().to_string(),
            crate::join::COMMUNITY_PROFILE_SHOW_RESPONSE_TYPE.to_string(),
            serde_json::json!({
                "id": format!("urn:uuid:{}", Uuid::new_v4()),
                "type": crate::join::COMMUNITY_PROFILE_SHOW_RESPONSE_TYPE,
                "issuer": from,
                "payload": { "profile": profile },
            }),
        )
        .from(from.to_string())
        .finalize()
    }

    /// Pairwise is recorded; attributed is not — the community declaring it
    /// never weakens the member's pairwise default without their say.
    #[test]
    fn profile_response_records_pairwise_but_never_weakens_to_attributed() {
        let vtc = "did:webvh:example:vtc";

        let mut acct = pending_account(vtc, Uuid::new_v4());
        assert!(!handle_community_profile_show_response(
            &mut acct,
            &profile_response(vtc, Some("attributed")),
            vtc,
        ));
        assert_eq!(only(&acct, vtc).relationship_identifier_default, None);

        let mut acct = pending_account(vtc, Uuid::new_v4());
        assert!(handle_community_profile_show_response(
            &mut acct,
            &profile_response(vtc, Some("pairwise")),
            vtc,
        ));
        assert_eq!(
            only(&acct, vtc).relationship_identifier_default,
            Some(RelationshipIdentifierDefault::Pairwise)
        );
    }

    /// A community that declares nothing leaves the value `None` (pairwise
    /// default), and an unrecognised form is treated the same rather than failing.
    #[test]
    fn profile_response_undeclared_or_unknown_stays_none() {
        let vtc = "did:webvh:example:vtc";

        let mut acct = pending_account(vtc, Uuid::new_v4());
        handle_community_profile_show_response(&mut acct, &profile_response(vtc, None), vtc);
        assert_eq!(only(&acct, vtc).relationship_identifier_default, None);

        let mut acct = pending_account(vtc, Uuid::new_v4());
        handle_community_profile_show_response(
            &mut acct,
            &profile_response(vtc, Some("someFutureForm")),
            vtc,
        );
        assert_eq!(only(&acct, vtc).relationship_identifier_default, None);
    }

    /// A profile response from a VTC we hold no membership with is ignored
    /// (anti-spoof: only our own communities may set this).
    #[test]
    fn profile_response_from_a_stranger_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let mut acct = pending_account(vtc, Uuid::new_v4());
        let changed = handle_community_profile_show_response(
            &mut acct,
            &profile_response("did:webvh:example:other", Some("attributed")),
            "did:webvh:example:other",
        );
        assert!(!changed);
        assert_eq!(only(&acct, vtc).relationship_identifier_default, None);
    }

    #[test]
    fn status_response_approved_is_read_from_response_document() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out = handle_join_status_response(
            &mut acct,
            &status_response_document(vtc, rid, "approved"),
            vtc,
        );
        assert!(
            out.changed,
            "an approved status response in its wire form is read (and acknowledged)"
        );
        assert!(matches!(
            only(&acct, vtc).status,
            CommunityStatus::Pending { .. }
        ));
    }

    /// Both reply shapes reach the same payload, and a bare body is left alone.
    #[test]
    fn reply_payload_accepts_document_and_bare_shapes() {
        let bare = serde_json::json!({ "requestId": "r", "status": "approved" });
        assert_eq!(trust_task_reply_payload(&bare), bare);

        let document = serde_json::json!({
            "id": "urn:uuid:1",
            "type": "https://example.org/x/1.0#response",
            "payload": bare.clone(),
        });
        assert_eq!(trust_task_reply_payload(&document), bare);
    }

    /// An approval is not an admission. The status reply is unsigned, so it
    /// acknowledges the join and waits for the membership credential, whose
    /// verified arrival is what activates (and closes the join).
    #[test]
    fn status_response_approved_awaits_the_credential() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out =
            handle_join_status_response(&mut acct, &status_response(vtc, rid, "approved"), vtc);
        assert!(out.changed, "the approval is acknowledged");
        assert!(out.inactivated.is_none(), "approval keeps the live session");
        let rec = only(&acct, vtc);
        assert!(!rec.status.is_active(), "no credential yet, so not Active");
        assert!(rec.member_since.is_none());
        // Recorded as an approval, not merely a reply: what the panel and the
        // renew rescue read.
        assert!(rec.approved_at.is_some());
        assert!(rec.approved_awaiting_credential() && rec.can_renew());
        assert!(!rec.pending_unacknowledged(SystemTime::now() + crate::time_fmt::days(1)));

        // A repeat poll changes nothing.
        let again =
            handle_join_status_response(&mut acct, &status_response(vtc, rid, "approved"), vtc);
        assert!(!again.changed);
    }

    fn approved_reply(vtc: &str, rid: Uuid, extra: serde_json::Value) -> Message {
        let mut body = serde_json::json!({ "requestId": rid, "status": "approved" });
        body.as_object_mut()
            .unwrap()
            .extend(extra.as_object().unwrap().clone());
        Message::build(
            Uuid::new_v4().to_string(),
            JOIN_REQUEST_STATUS_RESPONSE_TYPE.to_string(),
            body,
        )
        .from(vtc.to_string())
        .finalize()
    }

    /// What an approved reply says about delivery is recorded: whether the
    /// community holds our acknowledgement and its answer to a re-send. A reply
    /// without the delivery members (an older community) records nothing, and
    /// one without an answer keeps the last.
    #[test]
    fn status_response_approved_records_credential_delivery() {
        use crate::config::account::{CredentialDelivery, CredentialResendAnswer};
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        handle_join_status_response(&mut acct, &approved_reply(vtc, rid, json!({})), vtc);
        assert_eq!(
            only(&acct, vtc).credential_delivery,
            None,
            "an older community"
        );

        let out = handle_join_status_response(
            &mut acct,
            &approved_reply(vtc, rid, json!({ "credentialsDelivered": false })),
            vtc,
        );
        assert!(out.changed);
        assert_eq!(
            only(&acct, vtc).credential_delivery,
            Some(CredentialDelivery {
                delivered: false,
                last_answer: None
            })
        );

        let retry = "2026-10-02T12:00:00Z";
        handle_join_status_response(
            &mut acct,
            &approved_reply(
                vtc,
                rid,
                json!({ "credentialsDelivered": false, "credentialResend": "rateLimited", "retryAfter": retry }),
            ),
            vtc,
        );
        let expected = Some(CredentialResendAnswer::RateLimited {
            retry_after: Some(affinidi_time::parse_rfc3339(retry).unwrap()),
        });
        assert_eq!(
            only(&acct, vtc)
                .credential_delivery
                .as_ref()
                .unwrap()
                .last_answer,
            expected
        );

        // A later plain poll's reply keeps the answer.
        let again = handle_join_status_response(
            &mut acct,
            &approved_reply(vtc, rid, json!({ "credentialsDelivered": false })),
            vtc,
        );
        assert!(!again.changed);
        assert_eq!(
            only(&acct, vtc)
                .credential_delivery
                .as_ref()
                .unwrap()
                .last_answer,
            expected
        );

        handle_join_status_response(
            &mut acct,
            &approved_reply(
                vtc,
                rid,
                json!({ "credentialsDelivered": false, "credentialResend": "queued" }),
            ),
            vtc,
        );
        assert!(matches!(
            only(&acct, vtc)
                .credential_delivery
                .as_ref()
                .unwrap()
                .last_answer,
            Some(CredentialResendAnswer::Queued { .. })
        ));
    }

    #[test]
    fn status_response_rejected_inactivates_and_raises_badge() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out =
            handle_join_status_response(&mut acct, &status_response(vtc, rid, "rejected"), vtc);
        assert!(out.changed);
        assert!(
            out.inactivated.is_some(),
            "a rejection must deregister the session (R-S-3)"
        );
        let rec = only(&acct, vtc);
        assert!(matches!(rec.status, CommunityStatus::Rejected));
        assert!(
            rec.needs_attention(),
            "an unacknowledged rejection nags (R-S-2)"
        );
    }

    // ----- decision evidence on the four reject paths (issue #240) -----------

    /// A polled rejection carries code/reason/decidedAt (VTI #1058); the
    /// recovery path must persist them, so a rejection whose live verdict was
    /// missed is still explained.
    #[test]
    fn status_response_rejected_persists_decision_evidence() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let message = Message::build(
            Uuid::new_v4().to_string(),
            JOIN_REQUEST_STATUS_RESPONSE_TYPE.to_string(),
            serde_json::json!({
                "requestId": rid,
                "status": "rejected",
                "code": "admin-reject",
                "reason": "not this time",
                "decidedAt": "2026-08-23T09:14:02Z",
            }),
        )
        .from(vtc.to_string())
        .finalize();

        assert!(handle_join_status_response(&mut acct, &message, vtc).changed);
        let d = only(&acct, vtc)
            .decision
            .clone()
            .expect("a rejection records decision evidence");
        assert_eq!(d.code.as_deref(), Some("admin-reject"));
        assert_eq!(d.reason.as_deref(), Some("not this time"));
        assert!(d.decided_at.is_some(), "the decision time is persisted");
        assert!(
            d.decided_by.is_none(),
            "a join rejection names no verifiable authority"
        );
    }

    /// The oldest poll shape carries no evidence. It must still land as a
    /// *present but empty* decision, which the UI reads as "no reason given" —
    /// an explicit absence, distinct from a record predating the field.
    #[test]
    fn status_response_rejected_without_evidence_is_empty_not_absent() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        assert!(
            handle_join_status_response(&mut acct, &status_response(vtc, rid, "rejected"), vtc)
                .changed
        );
        let d = only(&acct, vtc)
            .decision
            .clone()
            .expect("even an evidence-free rejection records a (empty) decision");
        assert!(d.is_empty(), "no fields travelled — 'no reason given'");
    }

    /// The `deny` verdict must persist code + reason, and — the bug the issue
    /// flagged — also acknowledge (stamp receipt_at) and adopt the VTC's request
    /// id, as the refer/request_more arms already do.
    #[test]
    fn verdict_deny_persists_evidence_and_acknowledges() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let with = serde_json::json!({ "code": "policy.denied", "reason": "membership full" });
        let out = handle_join_verdict(
            &mut acct,
            &verdict(&rid.to_string(), vtc, "deny", with),
            vtc,
        );
        assert!(out.changed);

        let rec = only(&acct, vtc);
        assert!(matches!(rec.status, CommunityStatus::Rejected));
        assert!(
            rec.receipt_at.is_some(),
            "a denial is a correlated response — it must stamp receipt_at, \
             not read like a dropped submit"
        );
        assert!(
            rec.request_id_confirmed,
            "the deny arm adopts the VTC's request id, like refer/request_more"
        );
        let d = rec.decision.clone().expect("deny records evidence");
        assert_eq!(d.code.as_deref(), Some("policy.denied"));
        assert_eq!(d.reason.as_deref(), Some("membership full"));
    }

    /// A denial trust-task-error persists its code and human `message`.
    #[test]
    fn trust_task_error_denial_persists_code_and_detail() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out = handle_join_trust_task_error(
            &mut acct,
            &trust_task_error(&rid.to_string(), vtc, "permissionDenied", "not on the list"),
            vtc,
        );
        assert!(out.changed);
        let d = only(&acct, vtc)
            .decision
            .clone()
            .expect("denial records evidence");
        assert_eq!(d.code.as_deref(), Some("permissionDenied"));
        assert_eq!(d.reason.as_deref(), Some("not on the list"));
    }

    // ----- removal notice (issue #240) --------------------------------------

    /// A removal-notice payload, treated as verified — these tests cover the
    /// transition after verification (see `verify_removal_notice` tests for
    /// the proof).
    fn removal_notice(_from: &str, body: serde_json::Value) -> VerifiedRemovalNotice {
        VerifiedRemovalNotice::assume_verified(serde_json::from_value(body).expect("a payload"))
    }

    fn did_key_secret(seed: u8) -> affinidi_tdk::secrets_resolver::secrets::Secret {
        let mut secret = affinidi_tdk::secrets_resolver::secrets::Secret::generate_ed25519(
            None,
            Some(&[seed; 32]),
        );
        let public = secret.get_public_keymultibase().unwrap();
        secret.id = format!("did:key:{public}#{public}");
        secret
    }

    fn did_of_secret(secret: &affinidi_tdk::secrets_resolver::secrets::Secret) -> String {
        secret.id.split('#').next().unwrap().to_string()
    }

    /// The Trust Task document a VTC sends as a removal notice, unsigned.
    fn notice_document(vtc: &str, persona: &str) -> serde_json::Value {
        serde_json::json!({
            "id": format!("urn:uuid:{}", Uuid::new_v4()),
            "type": vta_sdk::protocols::members::MEMBER_REMOVAL_NOTICE_TYPE,
            "issuer": vtc,
            "recipient": persona,
            "issuedAt": crate::time_fmt::rfc3339_offset(SystemTime::now()),
            "payload": {
                "did": persona,
                "code": "adminRemoved",
                "disposition": "tombstone",
                "decidedAt": "2026-08-23T09:14:02Z",
                "decidedBy": "did:key:z6MkAdmin",
            },
        })
    }

    fn notice_message(from: &str, body: serde_json::Value) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            vta_sdk::protocols::members::MEMBER_REMOVAL_NOTICE_TYPE.to_string(),
            body,
        )
        .from(from.to_string())
        .finalize()
    }

    async fn test_resolver() -> affinidi_did_resolver_cache_sdk::DIDCacheClient {
        affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
            affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
        )
        .await
        .expect("resolver")
    }

    /// A removal ends a membership, so it is acted on only as the community's
    /// signed operational document — authentication key, addressed, fresh,
    /// once — not on who the transport says sent it.
    #[tokio::test]
    async fn a_removal_notice_needs_the_communitys_operational_proof() {
        use crate::operational::{OperationalError, SeenDocuments};
        use crate::proof_check::{ProofError, Purpose, test_support::sign_for};
        let resolver = test_resolver().await;
        let vtc_key = did_key_secret(0x51);
        let vtc = did_of_secret(&vtc_key);
        let persona = "did:webvh:example:persona";
        let acct = account_with_persona(&vtc, persona);
        let mut seen = SeenDocuments::default();
        let signers = [&vtc_key];
        let auth = |doc| sign_for(doc, &signers, Purpose::Authentication);
        macro_rules! run {
            ($m:expr, $from:expr) => {
                verify_removal_notice(&$m, &$from, &acct, &resolver, &mut seen, SystemTime::now())
                    .await
            };
        }

        // Signed with the community's authentication key: accepted, once.
        let signed = auth(notice_document(&vtc, persona)).await;
        assert!(run!(notice_message(&vtc, signed.clone()), vtc).is_ok());
        assert_eq!(
            run!(notice_message(&vtc, signed.clone()), vtc).unwrap_err(),
            RemovalNoticeError::Document(OperationalError::Replayed)
        );

        // A stranger signing its own notice with its own key: it has no
        // membership, so it is refused and records nothing.
        let stranger_key = did_key_secret(0x5a);
        let stranger = did_of_secret(&stranger_key);
        let theirs = sign_for(
            notice_document(&stranger, persona),
            &[&stranger_key],
            Purpose::Authentication,
        )
        .await;
        let rev = seen.revision();
        assert_eq!(
            run!(notice_message(&stranger, theirs), stranger).unwrap_err(),
            RemovalNoticeError::NoMembership
        );
        assert_eq!(seen.revision(), rev, "nothing recorded for a stranger");

        // Signed under assertionMethod (VTI-KEY-106): refused.
        let asserted = sign_for(
            notice_document(&vtc, persona),
            &[&vtc_key],
            Purpose::AssertionMethod,
        )
        .await;
        assert_eq!(
            run!(notice_message(&vtc, asserted), vtc).unwrap_err(),
            RemovalNoticeError::Document(OperationalError::Proof(ProofError::WrongPurpose(0)))
        );

        // Unsigned: refused.
        assert_eq!(
            run!(notice_message(&vtc, notice_document(&vtc, persona)), vtc).unwrap_err(),
            RemovalNoticeError::Document(OperationalError::Proof(ProofError::NoProof))
        );

        // A bare payload (no document): refused.
        let bare = notice_document(&vtc, persona)["payload"].clone();
        assert!(run!(notice_message(&vtc, bare), vtc).is_err());

        // Changed after signing: refused.
        let mut tampered = auth(notice_document(&vtc, persona)).await;
        tampered["payload"]["code"] = serde_json::json!("purged");
        assert_eq!(
            run!(notice_message(&vtc, tampered), vtc).unwrap_err(),
            RemovalNoticeError::Document(OperationalError::Proof(ProofError::Invalid(0)))
        );

        // Claimed as the community's but signed by somebody else: refused.
        let other = did_key_secret(0x52);
        let forged = sign_for(
            notice_document(&vtc, persona),
            &[&other],
            Purpose::Authentication,
        )
        .await;
        assert_eq!(
            run!(notice_message(&vtc, forged), vtc).unwrap_err(),
            RemovalNoticeError::Document(OperationalError::Proof(
                ProofError::ForeignVerificationMethod(0)
            ))
        );

        // A genuine notice arriving as another sender's: refused.
        let elsewhere = did_of_secret(&other);
        let fresh = auth(notice_document(&vtc, persona)).await;
        assert_eq!(
            run!(notice_message(&elsewhere, fresh), elsewhere).unwrap_err(),
            RemovalNoticeError::Document(OperationalError::IssuerNotSender)
        );

        // No recipient, or one naming another persona than the payload: refused.
        let mut unaddressed = notice_document(&vtc, persona);
        unaddressed.as_object_mut().unwrap().remove("recipient");
        let unaddressed = auth(unaddressed).await;
        assert_eq!(
            run!(notice_message(&vtc, unaddressed), vtc).unwrap_err(),
            RemovalNoticeError::Document(OperationalError::NoRecipient)
        );
        let mut misaddressed = notice_document(&vtc, persona);
        misaddressed["recipient"] = serde_json::json!("did:webvh:example:someone-else");
        let misaddressed = auth(misaddressed).await;
        assert_eq!(
            run!(notice_message(&vtc, misaddressed), vtc).unwrap_err(),
            RemovalNoticeError::WrongRecipient
        );

        // Too old for the delivery window: refused.
        let mut stale = notice_document(&vtc, persona);
        stale["issuedAt"] = serde_json::json!(crate::time_fmt::rfc3339_offset(
            SystemTime::now() - crate::time_fmt::days(40)
        ));
        let stale = auth(stale).await;
        assert_eq!(
            run!(notice_message(&vtc, stale), vtc).unwrap_err(),
            RemovalNoticeError::Document(OperationalError::TooOld)
        );
    }

    /// A removal notice for an active member transitions it to Removed, persists
    /// the full evidence (authority, reason, time, disposition), and deregisters
    /// the session.
    #[test]
    fn removal_notice_removes_active_member_with_evidence() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);
        acct.memberships_mut()
            .next()
            .unwrap()
            .activate(SystemTime::now());

        let out = handle_member_removal_notice(
            &mut acct,
            removal_notice(
                vtc,
                serde_json::json!({
                    "did": persona,
                    "code": "adminRemoved",
                    "disposition": "tombstone",
                    "reason": "code of conduct",
                    "decidedAt": "2026-08-23T09:14:02Z",
                    "decidedBy": "did:key:z6MkAdmin",
                }),
            ),
            vtc,
        );
        assert!(out.changed);
        assert!(
            out.inactivated.is_some(),
            "a removal deregisters the session, like a rejection"
        );
        let rec = only(&acct, vtc);
        assert!(matches!(rec.status, CommunityStatus::Removed));
        assert!(rec.needs_attention(), "a fresh Removed nags (R-S-2)");
        let d = rec.decision.clone().expect("removal records evidence");
        assert_eq!(d.code.as_deref(), Some("adminRemoved"));
        assert_eq!(d.reason.as_deref(), Some("code of conduct"));
        assert_eq!(d.decided_by.as_deref(), Some("did:key:z6MkAdmin"));
        assert_eq!(d.disposition.as_deref(), Some("tombstone"));
        assert!(d.decided_at.is_some());
    }

    /// A purge with no reason keeps `reason` absent (not empty) — the member's
    /// only account of why says, truthfully, that none was given.
    #[test]
    fn removal_notice_without_reason_stays_absent() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);
        acct.memberships_mut()
            .next()
            .unwrap()
            .activate(SystemTime::now());

        handle_member_removal_notice(
            &mut acct,
            removal_notice(
                vtc,
                serde_json::json!({
                    "did": persona,
                    "code": "purged",
                    "disposition": "purge",
                    "decidedAt": "2026-08-23T11:02:41Z",
                    "decidedBy": "did:key:z6MkSuperAdmin",
                }),
            ),
            vtc,
        );
        let d = only(&acct, vtc).decision.clone().expect("records evidence");
        assert!(d.reason.is_none(), "an omitted reason stays absent");
        assert_eq!(d.code.as_deref(), Some("purged"));
    }

    /// A removal notice naming a DID that is not one of our personas is ignored.
    #[test]
    fn removal_notice_for_unknown_persona_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let mut acct = account_with_persona(vtc, "did:webvh:example:persona");
        acct.memberships_mut()
            .next()
            .unwrap()
            .activate(SystemTime::now());

        let out = handle_member_removal_notice(
            &mut acct,
            removal_notice(
                vtc,
                serde_json::json!({
                    "did": "did:webvh:example:someone-else",
                    "code": "adminRemoved",
                    "disposition": "tombstone",
                    "decidedAt": "2026-08-23T09:14:02Z",
                    "decidedBy": "did:key:z6MkAdmin",
                }),
            ),
            vtc,
        );
        assert!(!out.changed);
        assert!(matches!(only(&acct, vtc).status, CommunityStatus::Active));
    }

    /// A stale/duplicate removal notice must not clobber a terminal state the
    /// member reached another way (e.g. a Left they chose).
    #[test]
    fn removal_notice_for_non_active_membership_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);
        acct.memberships_mut().next().unwrap().leave();

        let out = handle_member_removal_notice(
            &mut acct,
            removal_notice(
                vtc,
                serde_json::json!({
                    "did": persona,
                    "code": "adminRemoved",
                    "disposition": "tombstone",
                    "decidedAt": "2026-08-23T09:14:02Z",
                    "decidedBy": "did:key:z6MkAdmin",
                }),
            ),
            vtc,
        );
        assert!(!out.changed);
        assert!(
            matches!(only(&acct, vtc).status, CommunityStatus::Left),
            "the member's own Left is not overwritten"
        );
    }

    #[test]
    fn status_response_withdrawn_inactivates_without_badge() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out =
            handle_join_status_response(&mut acct, &status_response(vtc, rid, "withdrawn"), vtc);
        assert!(out.changed);
        assert!(
            out.inactivated.is_some(),
            "a withdrawal must deregister the session (R-S-3)"
        );
        let rec = only(&acct, vtc);
        assert!(matches!(rec.status, CommunityStatus::Withdrawn));
        assert!(
            !rec.needs_attention(),
            "a voluntary withdrawal never nags (like Left)"
        );
    }

    #[test]
    fn status_response_deferred_stays_pending() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out =
            handle_join_status_response(&mut acct, &status_response(vtc, rid, "deferred"), vtc);
        assert!(
            out.changed,
            "deferred is an acknowledgement — stamps receipt_at, needs persisting"
        );
        assert!(out.inactivated.is_none());
        assert!(
            only(&acct, vtc).receipt_at.is_some(),
            "the VTC responded — acknowledged"
        );
        assert!(matches!(
            only(&acct, vtc).status,
            CommunityStatus::Pending { .. }
        ));
    }

    // ----- Verdict-model join (trust-task) -----------------------------------

    fn verdict(thid: &str, from: &str, effect: &str, with: serde_json::Value) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_RESPONSE_TYPE.to_string(),
            serde_json::json!({
                "requestId": Uuid::new_v4(),
                "verdict": { "effect": effect, "with": with },
            }),
        )
        .from(from.to_string())
        .thid(thid.to_string())
        .finalize()
    }

    /// The verdict as the VTC actually puts it on the wire: the whole
    /// `#response` Trust Task *document*, with the [`VerdictResponse`] nested
    /// under `payload`. `vtc-service`'s `tt_didcomm_reply` sets the DIDComm body
    /// to the parsed reply document, so this — not the bare payload the
    /// `verdict` helper builds — is what arrives.
    fn verdict_document(thid: &str, from: &str, effect: &str, with: serde_json::Value) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_RESPONSE_TYPE.to_string(),
            serde_json::json!({
                "id": format!("urn:uuid:{}", Uuid::new_v4()),
                "threadId": thid,
                "type": vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_RESPONSE_TYPE,
                "issuer": from,
                "payload": {
                    "requestId": Uuid::new_v4(),
                    "verdict": { "effect": effect, "with": with },
                },
            }),
        )
        .from(from.to_string())
        .thid(thid.to_string())
        .finalize()
    }

    #[test]
    fn verdict_allow_is_read_from_response_document() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out = handle_join_verdict(
            &mut acct,
            &verdict_document(&rid.to_string(), vtc, "allow", serde_json::json!({})),
            vtc,
        );
        assert!(
            out.changed,
            "an allow verdict in its wire form (payload nested in the #response \
             document) is read and acknowledged"
        );
        assert!(matches!(
            only(&acct, vtc).status,
            CommunityStatus::Pending { .. }
        ));
    }

    /// Like an approved status: an allow verdict is unsigned, so it does not
    /// admit — the verified membership credential does.
    #[test]
    fn verdict_allow_awaits_the_credential() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out = handle_join_verdict(
            &mut acct,
            &verdict(&rid.to_string(), vtc, "allow", serde_json::json!({})),
            vtc,
        );
        assert!(out.changed);
        assert!(out.inactivated.is_none());
        assert!(!only(&acct, vtc).status.is_active());
    }

    #[test]
    fn verdict_deny_rejects_and_inactivates() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let with = serde_json::json!({ "code": "policy.denied", "reason": "no" });
        let out = handle_join_verdict(
            &mut acct,
            &verdict(&rid.to_string(), vtc, "deny", with),
            vtc,
        );
        assert!(out.changed);
        assert!(out.inactivated.is_some(), "a deny deregisters the session");
        assert!(matches!(only(&acct, vtc).status, CommunityStatus::Rejected));
    }

    #[test]
    fn verdict_request_more_stays_pending() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let with = serde_json::json!({ "needs": ["proof-of-age"] });
        let out = handle_join_verdict(
            &mut acct,
            &verdict(&rid.to_string(), vtc, "request_more", with),
            vtc,
        );
        assert!(out.changed, "request_more acknowledges — stamps receipt_at");
        let rec = only(&acct, vtc);
        assert!(matches!(rec.status, CommunityStatus::Pending { .. }));
        assert!(rec.receipt_at.is_some(), "the VTC responded — acknowledged");
    }

    /// A verdict that leaves the join `Pending` is the one case where the
    /// community's own request id matters later: the join outlives the exchange
    /// that produced it, and the id is the only handle
    /// `join-requests/status` can name it by. Correlation here is by `thid`, so
    /// nothing else *needs* the id, which makes it easy to read past.
    #[test]
    fn a_verdict_that_stays_pending_adopts_the_communitys_request_id() {
        for effect in ["refer", "request_more"] {
            let vtc = "did:webvh:example:vtc";
            let placeholder = Uuid::new_v4();
            let vtc_request_id = Uuid::new_v4();
            let mut acct = pending_account(vtc, placeholder);
            assert!(
                !only(&acct, vtc).request_id_confirmed,
                "{effect}: before any reply we hold our own id, which the VTC has never seen"
            );
            // Askable regardless — it just cannot quote an id yet, so it asks
            // "what is my open request?". Adopting the id below is what lets
            // every later poll name the join the way the community does.
            assert!(only(&acct, vtc).is_pollable_pending());

            let message = Message::build(
                Uuid::new_v4().to_string(),
                vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_RESPONSE_TYPE.to_string(),
                serde_json::json!({
                    "requestId": vtc_request_id,
                    "verdict": { "effect": effect, "with": {} },
                }),
            )
            .from(vtc.to_string())
            .thid(placeholder.to_string())
            .finalize();

            let out = handle_join_verdict(&mut acct, &message, vtc);
            assert!(
                out.changed,
                "{effect}: adopting the id is a change to persist"
            );

            let rec = only(&acct, vtc);
            match &rec.status {
                CommunityStatus::Pending { request_id } => assert_eq!(
                    *request_id, vtc_request_id,
                    "{effect}: the record now names the join the way the community does"
                ),
                other => panic!("{effect}: expected still-Pending, got {other:?}"),
            }
            assert!(
                rec.is_pollable_pending(),
                "{effect}: with the community's id, this join can now be asked about"
            );
        }
    }

    /// The submit-receipt path already adopted the id; what is new is recording
    /// that it *is* the community's, which is what the poll gates on.
    #[test]
    fn a_submit_receipt_makes_the_join_pollable() {
        let vtc = "did:webvh:example:vtc";
        let placeholder = Uuid::new_v4();
        let real = Uuid::new_v4();
        let mut acct = pending_account(vtc, placeholder);

        let message = Message::build(
            Uuid::new_v4().to_string(),
            vta_sdk::protocols::join_requests::JOIN_REQUEST_SUBMIT_RECEIPT_TYPE.to_string(),
            serde_json::json!({ "requestId": real, "status": "pending" }),
        )
        .from(vtc.to_string())
        .thid(placeholder.to_string())
        .finalize();

        assert!(handle_join_submit_receipt(&mut acct, &message, vtc));
        assert!(only(&acct, vtc).is_pollable_pending());
    }

    #[test]
    fn verdict_with_mismatched_thid_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let mut acct = pending_account(vtc, Uuid::new_v4());
        // thid is a *different* uuid than the pending placeholder.
        let out = handle_join_verdict(
            &mut acct,
            &verdict(
                &Uuid::new_v4().to_string(),
                vtc,
                "deny",
                serde_json::json!({}),
            ),
            vtc,
        );
        assert!(!out.changed);
        assert!(matches!(
            only(&acct, vtc).status,
            CommunityStatus::Pending { .. }
        ));
    }

    #[test]
    fn reply_routes_to_the_matching_membership_only() {
        // Two personas joined the SAME community; each Pending submit has its own
        // request id. A verdict threaded on one must transition only that one.
        let vtc = "did:webvh:example:vtc";
        let (rid_a, rid_b) = (Uuid::new_v4(), Uuid::new_v4());
        let (pa, pb) = (PersonaId::new(), PersonaId::new());
        let mut acct = Account::default();
        acct.add_membership(CommunityRecord::new_pending(
            vtc.into(),
            None,
            "openvtc/x".into(),
            pa,
            rid_a,
            SystemTime::now(),
        ));
        acct.add_membership(CommunityRecord::new_pending(
            vtc.into(),
            None,
            "openvtc/x".into(),
            pb,
            rid_b,
            SystemTime::now(),
        ));

        let out = handle_join_verdict(
            &mut acct,
            &verdict(&rid_a.to_string(), vtc, "deny", serde_json::json!({})),
            vtc,
        );
        assert!(out.changed);
        assert!(
            matches!(
                acct.membership(vtc, pa).unwrap().status,
                CommunityStatus::Rejected
            ),
            "the membership whose request id matched is transitioned"
        );
        assert!(
            matches!(
                acct.membership(vtc, pb).unwrap().status,
                CommunityStatus::Pending { .. }
            ),
            "the other persona's membership is untouched"
        );
    }

    /// A framework `trust-task-error/0.2` document threaded on `thid`, carrying
    /// `code` (+ optional message) — the shape the VTC sends on a join failure.
    fn trust_task_error(thid: &str, from: &str, code: &str, message: &str) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            format!("{}0.2", TRUST_TASK_ERROR_TYPE_PREFIX),
            serde_json::json!({
                "id": format!("urn:uuid:{}", Uuid::new_v4()),
                "type": format!("{}0.2", TRUST_TASK_ERROR_TYPE_PREFIX),
                "payload": { "code": code, "message": message },
            }),
        )
        .from(from.to_string())
        .thid(thid.to_string())
        .finalize()
    }

    #[test]
    fn trust_task_error_type_matches_any_version() {
        assert!(is_trust_task_error_type(
            "https://trusttasks.org/spec/trust-task-error/0.1"
        ));
        assert!(is_trust_task_error_type(
            "https://trusttasks.org/spec/trust-task-error/0.2"
        ));
        assert!(!is_trust_task_error_type(
            "https://trusttasks.org/spec/vtc/join-requests/submit/0.1"
        ));
    }

    #[test]
    fn trust_task_error_denial_rejects_and_inactivates() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out = handle_join_trust_task_error(
            &mut acct,
            &trust_task_error(&rid.to_string(), vtc, "permissionDenied", "not allowed"),
            vtc,
        );
        assert!(out.changed);
        assert!(
            out.inactivated.is_some(),
            "a denial deregisters the session"
        );
        assert!(matches!(only(&acct, vtc).status, CommunityStatus::Rejected));
    }

    /// `submit/0.3`'s refusals end the join — none leaves a request open at the
    /// community — and say why when the community gave no message. That
    /// includes the four ways a hidden-vetting challenge is refused: left
    /// `Pending`, such a join waited for a decision nobody was taking.
    #[test]
    fn a_v0_3_submit_refusal_ends_the_join_with_a_reason() {
        use crate::specs::vtc::join_requests::submit::v0_3::error_codes;
        use vta_sdk::protocols::join_requests as jr;
        for (code, says) in [
            (
                error_codes::NOT_ACCEPTING.code,
                "not accepting applications",
            ),
            (error_codes::CRITERION_UNKNOWN.code, "join again"),
            (jr::JOIN_REQUEST_SUBMIT_ERR_CHALLENGE_EXPIRED, "had expired"),
            (
                jr::JOIN_REQUEST_SUBMIT_ERR_CHALLENGE_ALREADY_USED,
                "already been used",
            ),
            (
                jr::JOIN_REQUEST_SUBMIT_ERR_CHALLENGE_NOT_ISSUED,
                "holds no challenge",
            ),
            (
                jr::JOIN_REQUEST_SUBMIT_ERR_CHALLENGE_MISMATCH,
                "likely an OpenVTC fault",
            ),
        ] {
            let vtc = "did:webvh:example:vtc";
            let rid = Uuid::new_v4();
            let mut acct = pending_account(vtc, rid);
            let out = handle_join_trust_task_error(
                &mut acct,
                &trust_task_error(&rid.to_string(), vtc, code, ""),
                vtc,
            );
            assert!(out.inactivated.is_some(), "{code} ends the join");
            let rec = only(&acct, vtc);
            assert!(matches!(rec.status, CommunityStatus::Rejected), "{code}");
            let reason = rec
                .decision
                .as_ref()
                .and_then(|d| d.reason.clone())
                .unwrap_or_default();
            assert!(reason.contains(says), "{code}: {reason}");
        }
    }

    /// The needs a `requestMore` names read as what the member must bring,
    /// and an unknown one is kept rather than dropped.
    #[test]
    fn a_request_more_says_what_the_join_lacks() {
        let said = describe_join_needs(
            &[
                "invitation".to_string(),
                "vetting:independence".to_string(),
                "vetting:minStatements".to_string(),
                "somethingNew".to_string(),
            ],
            false,
        );
        assert!(said.contains("an invitation"), "{said}");
        assert!(said.contains("independent"), "{said}");
        assert!(said.contains("more vetting (minStatements)"), "{said}");
        assert!(said.contains("somethingNew"), "{said}");
        assert!(describe_join_needs(&[], false).contains("did not say"));
    }

    /// Under hidden vetting the join carried a PCS ZKP proof, so the sentence is
    /// about the proof — with the community's reason when it sent one — and
    /// never the named path's "statements" count.
    #[test]
    fn a_hidden_request_more_is_about_the_proof_and_says_why() {
        let said = describe_join_needs(
            &[
                "vetting:statements:1".to_string(),
                "vetting:hidden:requirements-digest-mismatch".to_string(),
            ],
            true,
        );
        assert!(
            said.starts_with("the community did not count your PCS ZKP proof"),
            "{said}"
        );
        assert!(said.contains("1 more vetter"), "{said}");
        assert!(said.contains("earlier version"), "{said}");
        assert!(said.contains("attest again"), "{said}");
        assert!(!said.contains("statements"), "{said}");

        // The reason alone marks the join hidden, whatever the caller knew.
        let said = describe_join_needs(&["vetting:hidden:token-label-not-live".to_string()], false);
        assert!(said.contains("PCS ZKP proof"), "{said}");
        assert!(said.contains("no longer accepts"), "{said}");

        // A community that sends only the count still reads as the proof's.
        let said = describe_join_needs(&["vetting:statements:2".to_string()], true);
        assert!(said.contains("PCS ZKP proof"), "{said}");
        assert!(said.contains("2 more vetters"), "{said}");
        assert!(said.contains("gave no reason"), "{said}");

        // An unknown code is kept, and other needs still follow.
        let said = describe_join_needs(
            &[
                "vetting:hidden:somethingNew".to_string(),
                "invitation".to_string(),
            ],
            true,
        );
        assert!(said.contains("somethingNew"), "{said}");
        assert!(said.contains("an invitation"), "{said}");

        // The named path is unchanged.
        let said = describe_join_needs(&["vetting:statements:1".to_string()], false);
        assert_eq!(said, "it still needs more vetting (statements:1)");
    }

    /// The needs come out of a `requestMore` verdict, and out of nothing else.
    #[test]
    fn only_a_request_more_verdict_has_needs() {
        let vtc = "did:webvh:example:vtc";
        let more = verdict(
            "t",
            vtc,
            "request_more",
            json!({ "needs": ["invitation"], "presentationDefinition": {} }),
        );
        assert_eq!(
            join_verdict_needs(&more),
            Some(vec!["invitation".to_string()])
        );
        assert_eq!(
            join_verdict_needs(&verdict("t", vtc, "allow", json!({}))),
            None
        );
    }

    #[test]
    fn trust_task_error_malformed_stays_pending_recoverable() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        let out = handle_join_trust_task_error(
            &mut acct,
            &trust_task_error(
                &rid.to_string(),
                vtc,
                "malformedRequest",
                "missing field `id`",
            ),
            vtc,
        );
        assert!(
            out.changed,
            "the VTC responded — stamps receipt_at, needs persisting"
        );
        assert!(
            out.inactivated.is_none(),
            "recoverable — no terminal transition"
        );
        let rec = only(&acct, vtc);
        assert!(
            matches!(rec.status, CommunityStatus::Pending { .. }),
            "stays Pending so a corrected retry can succeed"
        );
        assert!(
            rec.receipt_at.is_some(),
            "a trust-task-error is still an acknowledgement the submit arrived"
        );
    }

    #[test]
    fn trust_task_error_with_mismatched_thid_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let mut acct = pending_account(vtc, Uuid::new_v4());
        let out = handle_join_trust_task_error(
            &mut acct,
            &trust_task_error(&Uuid::new_v4().to_string(), vtc, "permissionDenied", ""),
            vtc,
        );
        assert!(!out.changed);
        assert!(matches!(
            only(&acct, vtc).status,
            CommunityStatus::Pending { .. }
        ));
    }

    fn problem_report(thid: &str, from: &str, code: &str, comment: &str) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            vta_sdk::protocols::PROBLEM_REPORT_TYPE.to_string(),
            serde_json::json!({ "code": code, "comment": comment }),
        )
        .from(from.to_string())
        .thid(thid.to_string())
        .finalize()
    }

    /// A problem-report carries no proof, so it never changes a record — even a
    /// `forbidden` threaded on our pending join. It is read, so the refusal is
    /// visible, with the community's own words.
    #[test]
    fn a_problem_report_is_read_but_never_acted_on() {
        let vtc = "did:webvh:example:vtc";
        let rid = Uuid::new_v4();
        let acct = pending_account(vtc, rid);
        let note = read_problem_report(
            &acct,
            &problem_report(
                &rid.to_string(),
                vtc,
                "e.p.msg.forbidden",
                "invitation rejected",
            ),
            vtc,
        )
        .expect("our community's report is read");
        assert_eq!(note.code, "e.p.msg.forbidden");
        assert_eq!(note.comment, "invitation rejected");
        assert!(note.on_pending_join);
        assert!(matches!(
            only(&acct, vtc).status,
            CommunityStatus::Pending { .. }
        ));

        let unrelated = read_problem_report(
            &acct,
            &problem_report(&Uuid::new_v4().to_string(), vtc, "e.p.msg.bad-request", "x"),
            vtc,
        )
        .unwrap();
        assert!(!unrelated.on_pending_join);
    }

    /// A join failure is heard only from the community the join was sent to:
    /// a problem-report or trust-task-error from anyone else, even threaded on
    /// the real request id, changes nothing.
    #[test]
    fn join_failures_from_another_party_change_nothing() {
        let vtc = "did:webvh:example:vtc";
        let mallory = "did:webvh:example:mallory";
        let rid = Uuid::new_v4();
        let mut acct = pending_account(vtc, rid);

        assert!(
            read_problem_report(
                &acct,
                &problem_report(&rid.to_string(), mallory, "e.p.msg.forbidden", "no"),
                mallory,
            )
            .is_none(),
            "a stranger's report is not even read"
        );
        let out = handle_join_trust_task_error(
            &mut acct,
            &trust_task_error(&rid.to_string(), mallory, "permissionDenied", "no"),
            mallory,
        );
        assert!(!out.changed && out.inactivated.is_none());
        assert!(!handle_join_submit_receipt(
            &mut acct,
            &receipt(&rid.to_string(), mallory, Uuid::new_v4(), "received"),
            mallory,
        ));
        let rec = only(&acct, vtc);
        assert!(matches!(rec.status, CommunityStatus::Pending { .. }));
        assert!(rec.receipt_at.is_none(), "not even acknowledged");
    }

    #[test]
    fn status_response_with_mismatched_request_id_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let mut acct = pending_account(vtc, Uuid::new_v4());
        // Holding the community's own id: a reply naming another id is about a
        // different request, not an answer to an id-less poll.
        let held = Uuid::new_v4();
        acct.memberships_mut().for_each(|c| {
            c.confirm_request_id(held);
        });

        // A reply correlated to a different request id must not transition us.
        let out = handle_join_status_response(
            &mut acct,
            &status_response(vtc, Uuid::new_v4(), "rejected"),
            vtc,
        );
        assert!(!out.changed);
        assert!(out.inactivated.is_none());
        assert!(matches!(
            only(&acct, vtc).status,
            CommunityStatus::Pending { .. }
        ));
    }

    /// The stuck join (#221 / #226): the submit's replies were all lost, so we
    /// hold only our placeholder and poll id-less. The VTC answers with its own
    /// id, which matches nothing we hold; dropped, the join would sit Pending
    /// for good while the community already counts a member. It must land,
    /// adopt the id, and set the record up to ask for its credentials.
    #[test]
    fn an_id_less_poll_answer_resolves_the_join_that_never_got_a_reply() {
        let vtc = "did:webvh:example:vtc";
        let placeholder = Uuid::new_v4();
        let vtc_request_id = Uuid::new_v4();
        let mut acct = pending_account(vtc, placeholder);
        assert_eq!(
            acct.pollable_pending(SystemTime::now())[0].request_id,
            None,
            "unconfirmed: the poll goes out id-less"
        );

        let out = handle_join_status_response(
            &mut acct,
            &approved_reply(
                vtc,
                vtc_request_id,
                json!({ "credentialsDelivered": false }),
            ),
            vtc,
        );
        assert!(out.changed);
        let rec = only(&acct, vtc);
        assert!(
            matches!(rec.status, CommunityStatus::Pending { request_id } if request_id == vtc_request_id),
            "the community's id replaces the placeholder"
        );
        assert!(rec.request_id_confirmed);
        assert!(rec.receipt_at.is_some(), "no longer reads as unanswered");
        assert!(rec.approved_awaiting_credential());
        assert!(
            rec.wants_credential_resend(
                SystemTime::now()
                    + Duration::from_secs(crate::config::account::CREDENTIAL_RESEND_GRACE_SECS + 1)
            ),
            "a later poll asks for the credentials that never arrived"
        );
        assert_eq!(
            acct.pollable_pending(SystemTime::now())[0].request_id,
            Some(vtc_request_id),
            "and quotes the community's id from now on"
        );
    }

    /// An id-less answer that the VTC is still deciding on is still an answer:
    /// the request arrived, and the id is worth keeping.
    #[test]
    fn an_id_less_poll_answer_still_pending_acknowledges_and_adopts() {
        let vtc = "did:webvh:example:vtc";
        let vtc_request_id = Uuid::new_v4();
        let mut acct = pending_account(vtc, Uuid::new_v4());

        let out = handle_join_status_response(
            &mut acct,
            &status_response(vtc, vtc_request_id, "pending"),
            vtc,
        );
        assert!(out.changed);
        let rec = only(&acct, vtc);
        assert!(rec.request_id_confirmed);
        assert!(rec.receipt_at.is_some());
    }

    /// Two personas each waiting on the same community: the reply's recipient
    /// decides which join it answers, and a reply that names neither resolves
    /// nothing rather than guessing.
    #[test]
    fn an_id_less_poll_answer_goes_to_the_persona_it_was_sent_to() {
        let vtc = "did:webvh:example:vtc";
        let (alice, bob) = ("did:example:alice", "did:example:bob");
        let mut acct = account_with_persona(vtc, alice);
        let bob_id = PersonaId::new();
        acct.personas.insert(
            bob_id,
            PersonaRecord {
                extra: serde_json::Map::new(),
                persona_id: bob_id,
                did: bob.to_string(),
                did_document: None,
                did_locator: None,
                key_refs: Vec::new(),
                mediator_did: None,
                origin_context_id: String::new(),
                created_at: SystemTime::now(),
                label: None,
            },
        );
        acct.add_membership(CommunityRecord::new_pending(
            vtc.to_string(),
            None,
            "openvtc/y".to_string(),
            bob_id,
            Uuid::new_v4(),
            SystemTime::now(),
        ));
        let to = |m: Message, who: Option<&str>| Message {
            to: who.map(|d| vec![d.to_string()]),
            ..m
        };

        let unaddressed = to(status_response(vtc, Uuid::new_v4(), "approved"), None);
        assert!(!handle_join_status_response(&mut acct, &unaddressed, vtc).changed);

        let vtc_request_id = Uuid::new_v4();
        let to_bob = to(status_response(vtc, vtc_request_id, "approved"), Some(bob));
        assert!(handle_join_status_response(&mut acct, &to_bob, vtc).changed);
        let bob_rec = acct
            .memberships()
            .find(|c| c.persona_ref == bob_id)
            .unwrap();
        assert!(bob_rec.request_id_confirmed && bob_rec.approved_at.is_some());
        let alice_rec = acct
            .memberships()
            .find(|c| c.persona_ref != bob_id)
            .unwrap();
        assert!(!alice_rec.request_id_confirmed && alice_rec.approved_at.is_none());
    }

    #[test]
    fn status_response_from_unknown_community_is_ignored() {
        let mut acct = pending_account("did:webvh:example:vtc", Uuid::new_v4());
        let out = handle_join_status_response(
            &mut acct,
            &status_response("did:webvh:example:other", Uuid::new_v4(), "approved"),
            "did:webvh:example:other",
        );
        assert!(!out.changed);
    }

    // --- credential-issue outcome handling ---

    fn account_with_persona(vtc: &str, persona_did: &str) -> Account {
        let mut acct = Account::default();
        let pid = PersonaId::new();
        acct.personas.insert(
            pid,
            PersonaRecord {
                extra: serde_json::Map::new(),
                persona_id: pid,
                did: persona_did.to_string(),
                did_document: None,
                did_locator: None,
                key_refs: Vec::new(),
                mediator_did: None,
                origin_context_id: String::new(),
                created_at: SystemTime::now(),
                label: None,
            },
        );
        acct.add_membership(CommunityRecord::new_pending(
            vtc.to_string(),
            None,
            "openvtc/x".to_string(),
            pid,
            Uuid::new_v4(),
            SystemTime::now(),
        ));
        acct
    }

    /// An `issue` as a VTC pushes it: a Trust Task document from `from`. Not
    /// signed — these tests start after verification.
    fn issue(from: &str, credential: serde_json::Value) -> Message {
        enveloped_issue_message(from, from, &credential)
    }

    /// A VTC pushes `issue` as a signed Trust Task document in the binding
    /// envelope; opened, the message body is the document and the credential
    /// sits under its `payload`.
    fn enveloped_issue_message(
        from: &str,
        issuer: &str,
        credential: &serde_json::Value,
    ) -> Message {
        Message::build(
            Uuid::new_v4().to_string(),
            CREDENTIAL_ISSUE_TYPE.to_string(),
            serde_json::json!({
                "id": format!("urn:uuid:{}", Uuid::new_v4()),
                "type": CREDENTIAL_ISSUE_TYPE,
                "issuer": issuer,
                "recipient": "did:example:persona",
                "payload": { "credential_response": { "credential": credential } },
                "proof": { "type": "DataIntegrityProof" },
            }),
        )
        .from(from.to_string())
        .finalize()
    }

    #[test]
    fn the_credential_is_read_from_a_pushed_issue_document() {
        let credential = vc(
            &["VerifiableCredential"],
            "did:example:vtc",
            "did:example:p",
        );
        let m = enveloped_issue_message("did:example:vtc", "did:example:vtc", &credential);
        assert_eq!(credential_in_issue(&m), Some(credential));
    }

    /// A document delivered by one party naming another as its issuer is not
    /// read at all: nothing downstream is asked to verify a credential whose
    /// delivery already contradicts itself.
    #[test]
    fn an_issue_document_from_someone_other_than_its_issuer_is_not_read() {
        let credential = vc(
            &["VerifiableCredential"],
            "did:example:vtc",
            "did:example:p",
        );
        let m = enveloped_issue_message("did:example:relay", "did:example:vtc", &credential);
        assert_eq!(credential_in_issue(&m), None);
    }

    /// A bare body — the shape a VTC sent before every `issue` was a signed
    /// document — carries nothing this client acts on.
    #[test]
    fn a_bare_issue_body_is_not_read() {
        let credential = vc(
            &["VerifiableCredential"],
            "did:example:vtc",
            "did:example:p",
        );
        let m = Message::build(
            Uuid::new_v4().to_string(),
            CREDENTIAL_ISSUE_TYPE.to_string(),
            serde_json::json!({ "credential_response": { "credential": credential } }),
        )
        .from("did:example:vtc".to_string())
        .finalize();
        assert_eq!(credential_in_issue(&m), None);
    }

    /// The message's credential, treated as verified — these tests cover what
    /// happens after verification (see `issued_credential` for the proof
    /// checks themselves).
    fn verified(m: &Message) -> VerifiedIssuedCredential {
        VerifiedIssuedCredential::assume_verified(credential_in_issue(m).expect("a credential"))
    }

    /// A conformant, unsigned credential of the kind `types` names — built through
    /// `dtg-credentials` so the fixture is what a v1 community actually issues.
    fn vc(types: &[&str], issuer: &str, subject: &str) -> serde_json::Value {
        match types.last().copied() {
            Some("MembershipCredential") => crate::dtg::fixtures::grant(issuer, subject),
            Some("AuthorityCredential") => {
                crate::dtg::fixtures::role_vac(issuer, subject, "member")
            }
            Some("StatementCredential") => crate::dtg::fixtures::community_vetting(issuer, subject),
            _ => serde_json::json!({
                "type": types,
                "issuer": issuer,
                "credentialSubject": { "id": subject },
            }),
        }
    }

    /// Admission must report the join request it closed.
    ///
    /// This is the whole reason the handler returns a struct rather than a
    /// bool: `activate` replaces `Pending { request_id }` with `Active`, so the
    /// id is destroyed by the very call that makes it relevant. A caller
    /// looking afterwards finds nothing — which is why every reciprocal VMC
    /// this client ever sent carried `requestId: None`, leaving the community's
    /// join request `Approved` forever.
    #[test]
    fn admission_reports_the_join_request_it_closed() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);

        // The id the fixture's pending membership is waiting on.
        let pending_id = match only(&acct, vtc).status {
            crate::config::account::CommunityStatus::Pending { request_id } => request_id,
            ref other => panic!("fixture should start Pending, got {other:?}"),
        };
        let persona_id = only(&acct, vtc).persona_ref;

        let m = issue(
            vtc,
            vc(
                &["VerifiableCredential", "MembershipCredential"],
                vtc,
                persona,
            ),
        );
        let outcome = handle_credential_issue(&mut acct, verified(&m), vtc);

        assert_eq!(
            outcome.closed_join,
            Some((persona_id, pending_id)),
            "the outcome must carry the request id and the persona that owes the reciprocal"
        );
        // And the id really is gone from the record by now — the point of
        // capturing it rather than reading it back.
        assert!(only(&acct, vtc).status.is_active());
    }

    /// A credential that does not admit anyone closes no join. A role VAC
    /// landing on an already-active membership must not re-send a reciprocal
    /// VMC naming a request that was closed long ago.
    #[test]
    fn a_credential_that_admits_nobody_closes_no_join() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);

        // Admit first, so the membership is already Active.
        let vmc = issue(
            vtc,
            vc(
                &["VerifiableCredential", "MembershipCredential"],
                vtc,
                persona,
            ),
        );
        assert!(
            handle_credential_issue(&mut acct, verified(&vmc), vtc)
                .closed_join
                .is_some()
        );

        // A second membership credential on an active membership: stored, but
        // it admits nobody, so there is no join to close.
        let again = issue(
            vtc,
            vc(
                &["VerifiableCredential", "MembershipCredential"],
                vtc,
                persona,
            ),
        );
        let outcome = handle_credential_issue(&mut acct, verified(&again), vtc);
        assert!(outcome.changed, "the credential is still stored");
        assert_eq!(
            outcome.closed_join, None,
            "an already-active membership has no open join to close"
        );
    }

    #[test]
    fn credential_issue_vmc_activates_and_stores() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);

        let m = issue(
            vtc,
            vc(
                &["VerifiableCredential", "MembershipCredential"],
                vtc,
                persona,
            ),
        );
        assert!(handle_credential_issue(&mut acct, verified(&m), vtc).changed);

        let rec = only(&acct, vtc);
        assert!(rec.status.is_active());
        assert!(
            rec.credentials
                .contains_key(&crate::CredentialKind::Membership)
        );
    }

    #[test]
    fn credential_issue_role_vac_stores_without_activating() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);

        let m = issue(
            vtc,
            vc(
                &["VerifiableCredential", "AuthorityCredential"],
                vtc,
                persona,
            ),
        );
        assert!(handle_credential_issue(&mut acct, verified(&m), vtc).changed);

        let rec = only(&acct, vtc);
        assert!(
            !rec.status.is_active(),
            "role VAC must not activate on its own"
        );
        assert!(rec.credentials.contains_key(&crate::CredentialKind::Role));
    }

    /// The role credential retired with DTG Credentials v1 — a role
    /// endorsement credential under the old context — is of no known kind now,
    /// so a community still issuing it is refused rather than stored.
    #[test]
    fn a_pre_v1_role_endorsement_is_not_stored() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);
        let m = issue(
            vtc,
            crate::dtg::fixtures::retired_role_endorsement(vtc, persona),
        );
        assert!(!handle_credential_issue(&mut acct, verified(&m), vtc).changed);
        assert!(only(&acct, vtc).credentials.is_empty());
    }

    /// The dispatch path is purely registry-driven: every kind in
    /// `CredentialKind::ALL` is classified and stored by `handle_credential_issue`
    /// with no per-kind branching, so adding a kind to the registry is the only
    /// change needed for it to be handled here (R19 acceptance criterion).
    #[test]
    fn credential_issue_handles_every_registered_kind() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";

        for kind in crate::CredentialKind::ALL {
            let mut acct = account_with_persona(vtc, persona);
            let m = issue(
                vtc,
                vc(&["VerifiableCredential", kind.vc_type()], vtc, persona),
            );
            assert!(
                handle_credential_issue(&mut acct, verified(&m), vtc).changed,
                "kind {kind:?} should be accepted",
            );
            let rec = only(&acct, vtc);
            assert!(
                rec.credentials.contains_key(kind),
                "kind {kind:?} should be stored under its registry key",
            );
            assert_eq!(
                rec.status.is_active(),
                kind.activates_membership(),
                "activation for {kind:?} must match the registry",
            );
        }
    }

    /// The community's own `vetted/1` identity check is stored on the
    /// membership — that is what a personhood assertion offers as identity
    /// evidence — and does not activate it. A `vetted/1` with the vetter-only
    /// members, or one about another community, is no stored kind.
    #[test]
    fn the_communitys_own_vetting_statement_is_stored_and_does_not_activate() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);
        let own = crate::dtg::fixtures::community_vetting(vtc, persona);
        assert!(
            handle_credential_issue(&mut acct, verified(&issue(vtc, own.clone())), vtc).changed
        );
        let rec = only(&acct, vtc);
        assert_eq!(
            rec.credentials
                .get(&crate::CredentialKind::CommunityVetting),
            Some(&own)
        );
        assert!(
            !rec.status.is_active(),
            "an identity check is not admission"
        );

        for (label, other) in [
            (
                "a vetter's value",
                crate::dtg::fixtures::vetted_statement(
                    vtc,
                    dtg_credentials::IssuerScope::Public,
                    persona,
                    vtc,
                    true,
                ),
            ),
            (
                "another community's check",
                crate::dtg::fixtures::vetted_statement(
                    vtc,
                    dtg_credentials::IssuerScope::Public,
                    persona,
                    "did:webvh:example:elsewhere",
                    false,
                ),
            ),
        ] {
            assert_eq!(
                credential_issue_admissible(&acct, &other, vtc).map(|(_, k)| k),
                Err("it is of no known kind"),
                "{label}"
            );
        }
    }

    /// A membership that ended is not revived by a credential arriving: only a
    /// Pending join is activated.
    #[test]
    fn a_credential_does_not_revive_an_ended_membership() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        for end in ["left", "removed", "rejected", "withdrawn"] {
            let mut acct = account_with_persona(vtc, persona);
            {
                let rec = acct.memberships_mut().next().unwrap();
                match end {
                    "left" => {
                        rec.activate(SystemTime::now());
                        rec.leave();
                    }
                    "removed" => {
                        rec.activate(SystemTime::now());
                        rec.remove(DecisionEvidence::default());
                    }
                    "rejected" => rec.reject(DecisionEvidence::default()),
                    _ => {
                        rec.withdraw();
                    }
                }
            }
            let before = only(&acct, vtc).status.clone();
            let m = issue(
                vtc,
                vc(
                    &["VerifiableCredential", "MembershipCredential"],
                    vtc,
                    persona,
                ),
            );
            let out = handle_credential_issue(&mut acct, verified(&m), vtc);
            assert!(!out.changed && out.closed_join.is_none(), "{end}");
            let rec = only(&acct, vtc);
            assert_eq!(rec.status, before, "{end}: status unchanged");
            assert!(rec.credentials.is_empty(), "{end}: nothing stored");
        }
    }

    #[test]
    fn credential_issue_from_wrong_issuer_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);

        // Issuer is not the community's VTC.
        let m = issue(
            vtc,
            vc(
                &["VerifiableCredential", "MembershipCredential"],
                "did:webvh:evil",
                persona,
            ),
        );
        assert!(!handle_credential_issue(&mut acct, verified(&m), vtc).changed);
        assert!(!only(&acct, vtc).status.is_active());
    }

    #[test]
    fn credential_issue_for_wrong_subject_is_ignored() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let mut acct = account_with_persona(vtc, persona);

        // Subject is not our persona.
        let m = issue(
            vtc,
            vc(
                &["VerifiableCredential", "MembershipCredential"],
                vtc,
                "did:webvh:someone-else",
            ),
        );
        assert!(!handle_credential_issue(&mut acct, verified(&m), vtc).changed);
        assert!(!only(&acct, vtc).status.is_active());
    }

    /// The cheap local checks run before any proof or status work: a
    /// credential from a party we hold no membership with (or otherwise not
    /// storable) is refused without resolving or fetching anything.
    #[test]
    fn a_credential_is_admissible_only_for_a_live_membership_with_its_sender() {
        let vtc = "did:webvh:example:vtc";
        let persona = "did:webvh:example:persona";
        let acct = account_with_persona(vtc, persona);
        let vmc = |issuer: &str, subject: &str| {
            vc(
                &["VerifiableCredential", "MembershipCredential"],
                issuer,
                subject,
            )
        };

        assert!(credential_issue_admissible(&acct, &vmc(vtc, persona), vtc).is_ok());
        // A stranger issuing about itself: no membership with it.
        let stranger = "did:webvh:example:stranger";
        assert!(
            credential_issue_admissible(&acct, &vmc(stranger, persona), stranger)
                .unwrap_err()
                .contains("no membership")
        );
        // Issued by someone other than the sender.
        assert!(credential_issue_admissible(&acct, &vmc(stranger, persona), vtc).is_err());
        // For someone else.
        assert!(credential_issue_admissible(&acct, &vmc(vtc, "did:webvh:other"), vtc).is_err());
        // Of no known kind.
        assert!(
            credential_issue_admissible(&acct, &vc(&["VerifiableCredential"], vtc, persona), vtc)
                .is_err()
        );
    }

    #[test]
    fn validate_did_accepts_well_formed_dids() {
        assert!(validate_did("did:web:example.com").is_ok());
        assert!(validate_did("did:webvh:abcdef0123:example.com").is_ok());
        assert!(validate_did("did:peer:2.Vz6Mk-something").is_ok());
        assert!(validate_did("did:key:z6MkpzExampleKey").is_ok());
        assert!(validate_did("did:web:example.com%3A8080:path").is_ok());
    }

    /// A did:scid is valid bare or as a DID URL with its `?src=` locator, and
    /// with no other query (VTI-KEY-160). Nothing else gains a query.
    #[test]
    fn validate_did_accepts_a_did_scid_with_its_locator_only() {
        assert!(validate_did("did:scid:vh:1:QmScid").is_ok());
        assert!(validate_did("did:scid:vh:1:QmScid?src=example.com/alice").is_ok());
        assert!(validate_did("did:scid:vh:1:QmScid?src=localhost%3A8000/a").is_ok());
        assert!(validate_did("did:scid:vh:1:QmScid?src=example.com&x=1").is_err());
        assert!(validate_did("did:scid:vh:1:QmScid?versionId=1").is_err());
        assert!(validate_did("did:scid:vh:1:QmScid?src=exam ple.com").is_err());
        assert!(validate_did("did:scid:vh:1:QmScid?src=example.com#key-1").is_err());
        assert!(validate_did("did:webvh:Qm:example.com?src=example.com").is_err());
    }

    #[test]
    fn validate_did_rejects_old_prefix_loophole() {
        // The previous validator accepted these — current one must not.
        assert!(validate_did("did:").is_err());
        assert!(validate_did("did:abc").is_err()); // no msi
        assert!(validate_did("did::abc").is_err()); // empty method
        assert!(validate_did("not-a-did").is_err());
        assert!(validate_did("").is_err());
    }

    #[test]
    fn validate_did_rejects_uppercase_method() {
        assert!(validate_did("did:WEB:example.com").is_err());
    }

    #[test]
    fn validate_did_rejects_msi_with_invalid_chars() {
        assert!(validate_did("did:web:exam ple.com").is_err()); // space
        assert!(validate_did("did:web:exam\u{200E}ple.com").is_err()); // LRM
    }

    /// OVTC-01: the error path truncates the rejected input. Done with a
    /// *byte* slice, an invalid DID longer than the cap whose cut lands inside
    /// a multi-byte scalar panics instead of returning `Err`. The input here is
    /// attacker-controlled (an inbound `RelationshipRequest` body), so such a
    /// panic is a remote crash of the whole client.
    #[test]
    fn validate_did_rejects_oversized_multibyte_input_without_panicking() {
        // Each case puts a 2-, 3- and 4-byte scalar across the 64-byte cut.
        for (label, filler, scalar) in [
            ("2-byte", 63, '\u{0281}'),  // ʁ  — bytes 63..65
            ("3-byte", 62, '\u{20AC}'),  // €  — bytes 62..65
            ("4-byte", 61, '\u{1F600}'), // 😀 — bytes 61..65
        ] {
            let did = format!("{}{scalar}", "x".repeat(filler));
            assert!(did.len() > 64, "{label}: case must exceed the cap");
            assert!(
                validate_did(&did).is_err(),
                "{label}: must reject, not panic"
            );
        }
        // Same shape, but past the `did:` prefix so a later gate does the
        // rejecting — the truncation runs for every bail arm.
        let msi = format!("did:web:{}\u{1F600}", "x".repeat(60));
        assert!(validate_did(&msi).is_err());
    }

    // --- inbound VRC-issued vetting (task R2) ---

    use crate::relationships::Relationship;
    use affinidi_tdk::common::config::TDKConfig;
    use affinidi_tdk::dids::{DID, KeyType};

    fn relationship(remote_p: &str, remote_r: &str, state: RelationshipState) -> Relationship {
        Relationship {
            task_id: Arc::new(Uuid::new_v4().to_string()),
            our_did: Arc::new("did:webvh:example:us".to_string()),
            remote_did: Arc::new(remote_r.to_string()),
            remote_p_did: Arc::new(remote_p.to_string()),
            created: SystemTime::now(),
            state,
            our_persona: None,
            needs_reestablishment: false,
        }
    }

    fn relationships_with(rel: &Relationship) -> Relationships {
        let mut rels = Relationships::default();
        let key = Arc::clone(&rel.remote_p_did);
        rels.relationships.insert(key, rel.clone());
        rels
    }

    fn unsigned_vrc(issuer: &str) -> DTGCredential {
        DTGCredential::new_vrc(
            issuer.to_string(),
            dtg_credentials::IssuerScope::Pairwise,
            // The DID `relationship()` says we use.
            "did:webvh:example:us".to_string(),
            SystemTime::now().into(),
            None,
        )
    }

    /// A credential about someone other than us is not a relationship
    /// credential for us, whoever in the relationship signed it.
    #[test]
    fn vrc_issued_about_a_third_party_is_refused() {
        let sender = "did:webvh:example:sender";
        let from = Arc::new(sender.to_string());
        let rel = relationship(sender, sender, RelationshipState::Established);
        let rels = relationships_with(&rel);

        let vrc = DTGCredential::new_vrc(
            sender.to_string(),
            dtg_credentials::IssuerScope::Pairwise,
            "did:webvh:example:someone-else".to_string(),
            SystemTime::now().into(),
            None,
        );
        let err = vet_vrc_issued(&rels, &Tasks::default(), &vrc, &from, None)
            .expect_err("a VRC about a third party must not pass vetting");
        assert!(
            err.contains("subject"),
            "unexpected rejection reason: {err}"
        );

        // The same credential about us passes.
        vet_vrc_issued(&rels, &Tasks::default(), &unsigned_vrc(sender), &from, None)
            .expect("a VRC about us passes");
    }

    #[tokio::test]
    async fn inbound_vrc_in_its_window_and_validly_signed_is_accepted() {
        let tdk = test_tdk().await;
        let (issuer_did, issuer_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");
        let mut vrc = unsigned_vrc(&issuer_did);
        vrc.sign(&issuer_secret, None).await.expect("signs");
        verify_inbound_vrc(&tdk, &vrc, SystemTime::now())
            .await
            .expect("a current, signed VRC with no status passes");
    }

    /// An expired VRC is refused even with a valid proof — and before its
    /// issuer is resolved.
    #[tokio::test]
    async fn inbound_vrc_outside_its_window_is_refused() {
        let tdk = test_tdk().await;
        let (issuer_did, issuer_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");
        let now = SystemTime::now();
        let mut expired = DTGCredential::new_vrc(
            issuer_did.clone(),
            dtg_credentials::IssuerScope::Pairwise,
            "did:webvh:example:us".to_string(),
            (now - crate::time_fmt::days(30)).into(),
            Some((now - crate::time_fmt::days(1)).into()),
        );
        expired.sign(&issuer_secret, None).await.expect("signs");
        let err = verify_inbound_vrc(&tdk, &expired, now).await.unwrap_err();
        assert!(err.contains("expired"), "{err}");
        assert!(vrc_in_validity_window(&expired, now).is_err());

        let mut future = DTGCredential::new_vrc(
            issuer_did,
            dtg_credentials::IssuerScope::Pairwise,
            "did:webvh:example:us".to_string(),
            (now + crate::time_fmt::days(30)).into(),
            None,
        );
        future.sign(&issuer_secret, None).await.expect("signs");
        let err = verify_inbound_vrc(&tdk, &future, now).await.unwrap_err();
        assert!(err.contains("not valid yet"), "{err}");
    }

    /// A VRC naming a status list that cannot be read is refused: its status
    /// is not established, so it fails closed.
    #[tokio::test]
    async fn inbound_vrc_whose_status_cannot_be_checked_is_refused() {
        let tdk = test_tdk().await;
        let (issuer_did, issuer_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");
        let mut vrc = unsigned_vrc(&issuer_did);
        vrc.credential_mut().credential_status = Some(json!({
            "type": "BitstringStatusListEntry",
            "statusPurpose": "revocation",
            "statusListIndex": "7",
            "statusListCredential": "https://127.0.0.1:1/status/revocation",
        }));
        vrc.sign(&issuer_secret, None).await.expect("signs");
        let err = verify_inbound_vrc(&tdk, &vrc, SystemTime::now())
            .await
            .unwrap_err();
        assert!(
            err.contains("revocation status could not be checked"),
            "{err}"
        );
    }

    #[test]
    fn vrc_issued_with_forged_issuer_is_dropped_and_tasks_untouched() {
        let sender = Arc::new("did:webvh:example:honest-sender".to_string());
        let rel = relationship(&sender, &sender, RelationshipState::Established);
        let rels = relationships_with(&rel);

        // A pending task whose id the attacker guesses as the thid.
        let mut tasks = Tasks::default();
        let pending = Arc::new(Uuid::new_v4().to_string());
        tasks.new_task(
            &pending,
            TaskType::VRCRequestOutbound {
                remote_p_did: Arc::clone(&rel.remote_p_did),
            },
        );

        let vrc = unsigned_vrc("did:web:ATTACKER_FORGED");
        let result = vet_vrc_issued(&rels, &tasks, &vrc, &sender, Some(pending.as_str()));
        assert!(result.is_err(), "forged issuer must be rejected");
        assert!(
            tasks.get_by_id(&pending).is_some(),
            "pending task must survive a rejected VRC"
        );
    }

    #[test]
    fn vrc_issued_without_relationship_is_dropped() {
        let sender = Arc::new("did:webvh:example:stranger".to_string());
        let rels = Relationships::default();
        let tasks = Tasks::default();

        let vrc = unsigned_vrc(sender.as_str());
        assert!(vet_vrc_issued(&rels, &tasks, &vrc, &sender, None).is_err());
    }

    #[test]
    fn vrc_issued_from_non_established_relationship_is_dropped() {
        let sender = Arc::new("did:webvh:example:half-shaken".to_string());
        let rel = relationship(&sender, &sender, RelationshipState::RequestSent);
        let rels = relationships_with(&rel);
        let tasks = Tasks::default();

        let vrc = unsigned_vrc(sender.as_str());
        assert!(vet_vrc_issued(&rels, &tasks, &vrc, &sender, None).is_err());
    }

    #[test]
    fn vrc_issued_thid_matching_unrelated_task_is_ignored() {
        let sender = Arc::new("did:webvh:example:sender".to_string());
        let rel = relationship(&sender, &sender, RelationshipState::Established);
        let rels = relationships_with(&rel);

        let mut tasks = Tasks::default();
        // An unrelated pending task (not an outbound VRC request).
        let unrelated = Arc::new(Uuid::new_v4().to_string());
        tasks.new_task(
            &unrelated,
            TaskType::RelationshipRequestOutbound {
                to: Arc::new("did:webvh:example:third-party".to_string()),
            },
        );
        // An outbound VRC request — but to a *different* sender.
        let other_rel = relationship(
            "did:webvh:example:other",
            "did:webvh:example:other",
            RelationshipState::Established,
        );
        let other_request = Arc::new(Uuid::new_v4().to_string());
        tasks.new_task(
            &other_request,
            TaskType::VRCRequestOutbound {
                remote_p_did: Arc::clone(&other_rel.remote_p_did),
            },
        );

        let vrc = unsigned_vrc(sender.as_str());
        for thid in [unrelated.as_str(), other_request.as_str()] {
            let resolved = vet_vrc_issued(&rels, &tasks, &vrc, &sender, Some(thid))
                .expect("message itself is acceptable");
            assert!(
                resolved.is_none(),
                "thid pointing at an unrelated task must not resolve it"
            );
        }
        assert!(tasks.get_by_id(&unrelated).is_some());
        assert!(tasks.get_by_id(&other_request).is_some());
    }

    #[test]
    fn vrc_issued_thid_resolves_our_matching_outbound_request() {
        let sender_p = "did:webvh:example:sender";
        let sender_r = "did:webvh:example:sender-rdid";
        // Envelope arrives from the sender's R-DID; issuer is their P-DID.
        let from = Arc::new(sender_r.to_string());
        let rel = relationship(sender_p, sender_r, RelationshipState::Established);
        let rels = relationships_with(&rel);

        let mut tasks = Tasks::default();
        let request = Arc::new(Uuid::new_v4().to_string());
        tasks.new_task(
            &request,
            TaskType::VRCRequestOutbound {
                remote_p_did: Arc::clone(&rel.remote_p_did),
            },
        );

        // Issued under the sender's relationship DID — the pairwise form.
        let vrc = unsigned_vrc(sender_r);
        let resolved = vet_vrc_issued(&rels, &tasks, &vrc, &from, Some(request.as_str()))
            .expect("legitimate VRC must pass vetting");
        assert_eq!(resolved, Some(request));
    }

    /// A VRC issued under the sender's *persona* DID, on a relationship that
    /// uses a relationship DID, is refused.
    ///
    /// This is the behaviour change: the persona-issued credential is exactly
    /// what correlated every relationship a persona had, because the VRC is the
    /// durable artifact both parties keep and may publish to the trust graph.
    /// Accepting it would leave the pairwise channel leading straight back to
    /// the persona.
    #[test]
    fn vrc_issued_under_the_senders_persona_did_is_refused() {
        let sender_p = "did:webvh:example:sender-persona";
        let sender_r = "did:peer:2.SENDER_RELATIONSHIP";
        let from = Arc::new(sender_r.to_string());
        let rel = relationship(sender_p, sender_r, RelationshipState::Established);
        let rels = relationships_with(&rel);

        let vrc = unsigned_vrc(sender_p);
        let err = vet_vrc_issued(&rels, &Tasks::default(), &vrc, &from, None)
            .expect_err("a persona-issued VRC must not pass vetting");
        assert!(
            err.contains("is not the DID the sender uses in this relationship"),
            "unexpected rejection reason: {err}"
        );
    }

    /// A relationship established without a dedicated relationship DID has
    /// `remote_did == remote_p_did`, so the persona-issued VRC still passes.
    /// The gate binds to the identity used in the relationship, whichever it is.
    #[test]
    fn vrc_issued_under_the_persona_passes_when_that_is_the_relationship_did() {
        let sender_p = "did:webvh:example:sender-persona";
        let from = Arc::new(sender_p.to_string());
        let rel = relationship(sender_p, sender_p, RelationshipState::Established);
        let rels = relationships_with(&rel);

        let vrc = unsigned_vrc(sender_p);
        vet_vrc_issued(&rels, &Tasks::default(), &vrc, &from, None)
            .expect("a relationship with no R-DID must still accept its persona-issued VRC");
    }

    // --- inbound VRC-issued proof verification (task R2 gate 4) ---

    async fn test_tdk() -> TDK {
        TDK::new(
            TDKConfig::builder()
                .with_load_environment(false)
                .build()
                .expect("TDK config builds"),
            None,
        )
        .await
        .expect("TDK builds")
    }

    #[tokio::test]
    async fn vrc_proof_validly_signed_credential_is_accepted() {
        let tdk = test_tdk().await;
        let (issuer_did, issuer_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");

        let mut vrc = unsigned_vrc(&issuer_did);
        vrc.sign(&issuer_secret, None).await.expect("signs");

        assert!(verify_vrc_proof(&tdk, &vrc).await.is_ok());
    }

    #[tokio::test]
    async fn vrc_proof_tampered_credential_is_rejected() {
        let tdk = test_tdk().await;
        let (issuer_did, issuer_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");

        let mut vrc = unsigned_vrc(&issuer_did);
        vrc.sign(&issuer_secret, None).await.expect("signs");

        // Tamper with the signed payload — the proof must no longer verify.
        vrc.credential_mut()
            .context
            .push("https://attacker.example/context/v1".to_string());
        assert!(verify_vrc_proof(&tdk, &vrc).await.is_err());
    }

    #[tokio::test]
    async fn vrc_proof_signed_by_non_issuer_key_is_rejected() {
        let tdk = test_tdk().await;
        let (_attacker_did, attacker_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");
        let (victim_did, _victim_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");

        // Attacker signs with their own key but names the victim as issuer:
        // the proof's verificationMethod won't belong to the issuer DID.
        let mut vrc = unsigned_vrc(&victim_did);
        vrc.sign(&attacker_secret, None).await.expect("signs");

        assert!(verify_vrc_proof(&tdk, &vrc).await.is_err());
    }

    /// A VRC is an assertion: a proof made for another purpose (here
    /// `authentication`) does not stand for it, whoever made it.
    #[tokio::test]
    async fn vrc_proof_for_another_purpose_is_rejected() {
        let tdk = test_tdk().await;
        let (issuer_did, issuer_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");
        let mut vrc = unsigned_vrc(&issuer_did);
        vrc.sign(&issuer_secret, None).await.expect("signs");
        if let Some(proof) = vrc.credential_mut().proof.as_mut() {
            proof.proof_purpose = "authentication".to_string();
        }
        let error = verify_vrc_proof(&tdk, &vrc).await.unwrap_err();
        assert!(error.contains("purpose"), "{error}");
    }

    #[tokio::test]
    async fn vrc_proof_unsigned_credential_is_rejected() {
        let tdk = test_tdk().await;
        let vrc = unsigned_vrc("did:webvh:example:issuer");
        assert!(verify_vrc_proof(&tdk, &vrc).await.is_err());
    }

    /// Raw Ed25519 public-key bytes embedded in a `did:key` (multibase
    /// `z`-base58btc of `0xed01 || pubkey`; strip the 2-byte multicodec prefix).
    fn did_key_pubkey_bytes(did_key: &str) -> Vec<u8> {
        let mb = did_key.strip_prefix("did:key:").expect("did:key prefix");
        let (_base, decoded) = multibase::decode(mb).expect("multibase decode");
        decoded[2..].to_vec()
    }

    #[tokio::test]
    async fn vrc_proof_with_key_accepts_matching_key_rejects_others() {
        let (issuer_did, issuer_secret) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");
        let mut vrc = unsigned_vrc(&issuer_did);
        vrc.sign(&issuer_secret, None).await.expect("signs");

        // The injected issuer key verifies — no TDK / DID resolution involved.
        assert!(verify_vrc_proof_with_key(&vrc, &did_key_pubkey_bytes(&issuer_did)).is_ok());

        // A different key must not verify the same proof.
        let (other_did, _) = DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");
        assert!(verify_vrc_proof_with_key(&vrc, &did_key_pubkey_bytes(&other_did)).is_err());
    }

    #[test]
    fn vrc_proof_with_key_rejects_unsigned() {
        // The issuer-binding guard fires before any key verification.
        let vrc = unsigned_vrc("did:webvh:example:issuer");
        assert!(verify_vrc_proof_with_key(&vrc, &[0u8; 32]).is_err());
    }
}
