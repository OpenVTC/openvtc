//! Git namespaces — the member side of the `git-ns/*` Trust Task family.
//!
//! A community can govern repositories on the forges it has bound: who may
//! create them, who owns each, whose commits the CI check accepts. The VTC is
//! the source of truth; this module is how a member reads and changes it.
//!
//! # What lives here
//!
//! - [`Request`]: one variant per task a member sends — `view`,
//!   `repo/create`, `right/grant`, `right/revoke`, `repo/transfer`,
//!   `repo/archive`, `drift/resolve`, `account/link`, `account/link-status`. Every payload is
//!   built through the generated `crate::specs::git_ns` types, so a
//!   value the schema refuses (a DID without a method, an uppercase resource,
//!   a reason over 1024 characters) fails here, before anything is sent.
//! - [`build_signed`]: the addressed, dated, **signed** document. Seven of the
//!   nine tasks declare the proof REQUIRED; `view` and `account/link-status`
//!   declare it RECOMMENDED. The VTC reads the actor from the verified
//!   signer, never from the payload, so every document is signed — for the
//!   two reads that is what the specification recommends, and it keeps the
//!   actor the same whichever transport carried the document.
//! - [`parse_reply`] and [`Reply`]: the VTC's answer, typed, or a
//!   [`Refusal`] whose [`Refusal::explain`] says what to do about it.
//! - Pure readings of a `git-ns/view` answer the panel renders from:
//!   [`my_repos`], [`creatable_namespaces`], [`people_on`], [`RepoStatus`],
//!   and for drift [`DriftRef`], [`adoptable_right`], [`revert_weighs_as`].
//!   Break-glass records (`git-ns/right/break-glass`) read as
//!   [`unratified_break_glass`] for the panel's banner and as each
//!   [`Person`]'s [`BreakGlassState`] flag.
//!
//! # Carriage
//!
//! Documents go to the VTC in the DIDComm Trust Task binding envelope over
//! the persona's mediator, exactly like the capability tasks
//! ([`crate::capabilities::send_capability_document`]); the VTC's
//! `git-ns/*` dispatcher is reached through its ordinary Trust Task spine
//! (VTI #1694), which verifies the proof before a handler runs.

use crate::specs::git_ns::account::{link::v0_1 as link, link_status::v0_1 as link_status};
use crate::specs::git_ns::drift::resolve::v0_4 as resolve;
use crate::specs::git_ns::repo::{
    archive::v0_3 as archive, create::v0_4 as create, transfer::v0_3 as transfer,
};
use crate::specs::git_ns::right::{grant::v0_4 as grant, revoke::v0_4 as revoke};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::Value;
use std::time::SystemTime;
use trust_tasks_rs::TrustTask;
use uuid::Uuid;

use crate::errors::OpenVTCError;

/// The generated `git-ns/view/0.6` types, which the panel renders from. They
/// carry each right record's `breakGlass` record (stamped `recordedAt`), and show
/// every unratified break-glass record to the administrators it concerns.
pub use crate::specs::git_ns::view::v0_6 as view;
/// The generated `git-ns/account/link-status/0.1` types.
pub use link_status::ResponseState as LinkState;

/// Every `git-ns` task URI starts with this.
pub const TYPE_PREFIX: &str = "https://trusttasks.org/spec/git-ns/";

/// The forge whose account link is a device flow — a code the member types
/// at a fixed URL. Every other forge the bridge serves (Forgejo) uses an
/// authorisation-code URL the member opens instead.
pub const DEVICE_FLOW_FORGE: &str = "github.com";

/// How often `account/link-status` may be polled. The specification says a
/// client **SHOULD** poll no faster than every five seconds.
pub const LINK_POLL_INTERVAL: std::time::Duration = std::time::Duration::from_secs(5);

/// Longest peer-supplied sentence kept for display.
const MAX_PEER_TEXT: usize = 1024;

fn conversion(what: &str, e: impl std::fmt::Display) -> OpenVTCError {
    OpenVTCError::Config(format!("{what}: {e}"))
}

// ****************************************************************************
// Rights
// ****************************************************************************

/// One of the five git rights. The strings are carried verbatim: each is also
/// the TRQP `action` the VTC publishes the right under.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum GitRight {
    /// Author commits the CI check accepts.
    CommitSign,
    /// Merge and triage on the forge.
    RepoMaintain,
    /// Grant and revoke rights on the repository; transfer; archive.
    RepoOwn,
    /// Create a repository in the namespace.
    RepoCreate,
    /// Everything, on every repository in the namespace.
    NsAdmin,
}

impl GitRight {
    /// The three rights a person can be given on one repository, weakest
    /// first — the order the add-person form offers them in.
    pub const REPO_RIGHTS: [GitRight; 3] = [
        GitRight::CommitSign,
        GitRight::RepoMaintain,
        GitRight::RepoOwn,
    ];

    /// The wire string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            GitRight::NsAdmin => "git.ns.admin",
            GitRight::RepoCreate => "git.repo.create",
            GitRight::RepoOwn => "git.repo.own",
            GitRight::RepoMaintain => "git.repo.maintain",
            GitRight::CommitSign => "git.commit.sign",
        }
    }

    /// Parse the wire string.
    #[must_use]
    pub fn parse(s: &str) -> Option<Self> {
        Some(match s {
            "git.ns.admin" => GitRight::NsAdmin,
            "git.repo.create" => GitRight::RepoCreate,
            "git.repo.own" => GitRight::RepoOwn,
            "git.repo.maintain" => GitRight::RepoMaintain,
            "git.commit.sign" => GitRight::CommitSign,
            _ => return None,
        })
    }

    /// What a member calls it.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            GitRight::NsAdmin => "namespace admin",
            GitRight::RepoCreate => "repo creator",
            GitRight::RepoOwn => "owner",
            GitRight::RepoMaintain => "maintainer",
            GitRight::CommitSign => "committer",
        }
    }

    /// One line on what holding it means, for the add-person form.
    #[must_use]
    pub fn meaning(self) -> &'static str {
        match self {
            GitRight::CommitSign => "can land signed commits; no forge role",
            GitRight::RepoMaintain => "also merges pull requests; forge `maintain`",
            GitRight::RepoOwn => "also grants rights here; forge `admin`",
            GitRight::RepoCreate => "creates repositories in the namespace",
            GitRight::NsAdmin => "governs every repository in the namespace",
        }
    }

    /// Whether the right applies to a namespace rather than one repository.
    #[must_use]
    pub fn is_namespace_level(self) -> bool {
        matches!(self, GitRight::NsAdmin | GitRight::RepoCreate)
    }

    fn from_view(right: &view::Right) -> Option<Self> {
        Self::parse(&right.to_string())
    }
}

/// How much confirmation a change warrants — the design's consent classes
/// (`vtc-git-namespaces-design.md` §6), which the VTC applies too.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum ConsentClass {
    /// Grant or revoke `commit.sign` or `maintain`; create; link.
    Normal,
    /// Grant or revoke `own` or `repo.create`; transfer; archive.
    Elevated,
    /// Grant or revoke `ns.admin`.
    Destructive,
}

impl ConsentClass {
    /// Whether the member must confirm before it is sent.
    #[must_use]
    pub fn needs_confirmation(self) -> bool {
        self != ConsentClass::Normal
    }

    /// What the confirmation says about it.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            ConsentClass::Normal => "normal",
            ConsentClass::Elevated => "elevated",
            ConsentClass::Destructive => "destructive",
        }
    }
}

// ****************************************************************************
// Requests
// ****************************************************************************

/// Repository visibility on the forge.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum Visibility {
    /// Visible to everyone.
    #[default]
    Public,
    /// Visible only to those given access on the forge.
    Private,
}

impl Visibility {
    /// The wire string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Visibility::Public => "public",
            Visibility::Private => "private",
        }
    }
}

/// One `git-ns/*` task a member sends to their community.
#[derive(Clone, Debug, PartialEq)]
pub enum Request {
    /// `git-ns/view/0.6` — what the caller may see, optionally narrowed.
    View {
        /// Narrow the answer to this namespace or repository resource.
        resource: Option<String>,
    },
    /// `git-ns/repo/create/0.4`.
    Create {
        /// The namespace to create the repository in.
        namespace: String,
        /// The repository name; sent lowercased.
        name: String,
        /// Its visibility on the forge.
        visibility: Visibility,
        /// A description for the forge; blank sends none.
        description: Option<String>,
        /// Who owns the new repository: other members' DIDs. Absent, the
        /// requester alone — which the VTC accepts only when the requester
        /// holds `git.repo.create` by explicit record; a namespace admin
        /// whose `git.repo.create` is only implied is refused
        /// `git-ns:selfGrantNotAllowed` and must name someone else here.
        /// Naming anyone is a grant of `git.repo.own`, and needs the
        /// authority to grant it (`git-ns:escalation` otherwise).
        owners: Option<Vec<String>>,
    },
    /// `git-ns/right/grant/0.4`.
    Grant {
        /// The DID to hold the right.
        subject: String,
        /// The right granted.
        right: GitRight,
        /// The namespace or repository resource it is granted on.
        resource: String,
        /// When the grant lapses; `None` for never.
        expires_at: Option<SystemTime>,
        /// Why, for the record; blank sends none.
        reason: Option<String>,
    },
    /// `git-ns/right/revoke/0.4`.
    Revoke {
        /// The DID whose right is revoked.
        subject: String,
        /// The right revoked.
        right: GitRight,
        /// The namespace or repository resource it was granted on.
        resource: String,
        /// Why, for the record; blank sends none.
        reason: Option<String>,
    },
    /// `git-ns/repo/transfer/0.3` — hand the caller's ownership to `to`.
    Transfer {
        /// The repository to transfer.
        resource: String,
        /// The DID of the new owner.
        to: String,
    },
    /// `git-ns/repo/archive/0.3`.
    Archive {
        /// The repository to archive.
        resource: String,
    },
    /// `git-ns/drift/resolve/0.4` — answer one drift item the bridge
    /// reported on a repository: adopt the forge-side role as a right, or
    /// have the bridge revert the forge to the VTC's projection.
    DriftResolve {
        /// The repository the drift item is on.
        resource: String,
        /// Adopt the forge-side state or revert it.
        action: DriftAction,
        /// The item, as the view reported it.
        item: DriftRef,
        /// Why, for the record.
        reason: Option<String>,
        /// The right whose grant (adopt) or revocation (revert) the VTC gates
        /// this as, which is what its consent class follows — from
        /// [`adoptable_right`] or [`revert_weighs_as`].
        weighs_as: GitRight,
    },
    /// `git-ns/account/link/0.1` — begin linking a forge account.
    Link {
        /// The forge host whose account to link.
        forge: String,
    },
    /// `git-ns/account/link-status/0.1`.
    LinkStatus {
        /// The `linkId` `account/link` answered with.
        link_id: String,
    },
}

fn opt_text(s: Option<&String>) -> Option<&str> {
    s.map(|s| s.trim()).filter(|s| !s.is_empty())
}

impl Request {
    /// The task's type URI.
    #[must_use]
    pub fn type_uri(&self) -> &'static str {
        use trust_tasks_rs::Payload as _;
        match self {
            Request::View { .. } => view::Payload::TYPE_URI,
            Request::Create { .. } => create::Payload::TYPE_URI,
            Request::Grant { .. } => grant::Payload::TYPE_URI,
            Request::Revoke { .. } => revoke::Payload::TYPE_URI,
            Request::Transfer { .. } => transfer::Payload::TYPE_URI,
            Request::Archive { .. } => archive::Payload::TYPE_URI,
            Request::DriftResolve { .. } => resolve::Payload::TYPE_URI,
            Request::Link { .. } => link::Payload::TYPE_URI,
            Request::LinkStatus { .. } => link_status::Payload::TYPE_URI,
        }
    }

    /// Whether the task's specification declares the proof REQUIRED. Every
    /// document is signed regardless (see the module docs); this is what the
    /// specification says, for tests and diagnostics.
    #[must_use]
    pub fn proof_required(&self) -> bool {
        use trust_tasks_rs::Payload as _;
        match self {
            Request::View { .. } => view::Payload::IS_PROOF_REQUIRED,
            Request::Create { .. } => create::Payload::IS_PROOF_REQUIRED,
            Request::Grant { .. } => grant::Payload::IS_PROOF_REQUIRED,
            Request::Revoke { .. } => revoke::Payload::IS_PROOF_REQUIRED,
            Request::Transfer { .. } => transfer::Payload::IS_PROOF_REQUIRED,
            Request::Archive { .. } => archive::Payload::IS_PROOF_REQUIRED,
            Request::DriftResolve { .. } => resolve::Payload::IS_PROOF_REQUIRED,
            Request::Link { .. } => link::Payload::IS_PROOF_REQUIRED,
            Request::LinkStatus { .. } => link_status::Payload::IS_PROOF_REQUIRED,
        }
    }

    /// The consent class of this change. Resolving drift is classed as the
    /// grant (adopt) or revocation (revert) the VTC gates it as.
    #[must_use]
    pub fn consent_class(&self) -> ConsentClass {
        match self {
            Request::Grant { right, .. }
            | Request::Revoke { right, .. }
            | Request::DriftResolve {
                weighs_as: right, ..
            } => match right {
                GitRight::NsAdmin => ConsentClass::Destructive,
                GitRight::RepoOwn | GitRight::RepoCreate => ConsentClass::Elevated,
                GitRight::RepoMaintain | GitRight::CommitSign => ConsentClass::Normal,
            },
            Request::Transfer { .. } | Request::Archive { .. } => ConsentClass::Elevated,
            // Naming owners is a grant of `git.repo.own` (0.3): elevated,
            // like any other `own` grant. Absent (or empty) `owners` is the
            // ordinary, unelevated path — the requester alone, as before.
            Request::Create { owners, .. } => {
                if owners.as_ref().is_some_and(|o| !o.is_empty()) {
                    ConsentClass::Elevated
                } else {
                    ConsentClass::Normal
                }
            }
            Request::View { .. } | Request::Link { .. } | Request::LinkStatus { .. } => {
                ConsentClass::Normal
            }
        }
    }

    /// The payload, built through the generated types.
    ///
    /// # Errors
    ///
    /// A value the task's schema refuses — named, so the form can say which.
    pub fn payload(&self) -> Result<Value, OpenVTCError> {
        let value = match self {
            Request::View { resource } => {
                let resource = resource
                    .as_deref()
                    .map(view::Resource::try_from)
                    .transpose()
                    .map_err(|e| conversion("resource", e))?;
                let p: view::Payload = view::Payload::builder()
                    .resource(resource)
                    .try_into()
                    .map_err(|e| conversion("git-ns/view payload", e))?;
                serde_json::to_value(p)
            }
            Request::Create {
                namespace,
                name,
                visibility,
                description,
                owners,
            } => {
                let visibility = create::RepoVisibility::try_from(visibility.as_str())
                    .map_err(|e| conversion("visibility", e))?;
                let description = opt_text(description.as_ref())
                    .map(create::PayloadDescription::try_from)
                    .transpose()
                    .map_err(|e| conversion("description", e))?;
                let owners = owners
                    .as_ref()
                    .map(|dids| {
                        dids.iter()
                            .map(|d| create::Did::try_from(d.trim()))
                            .collect::<Result<Vec<_>, _>>()
                    })
                    .transpose()
                    .map_err(|e| conversion("owners", e))?;
                let p: create::Payload = create::Payload::builder()
                    .namespace(namespace.as_str())
                    .name(name.trim().to_lowercase())
                    .visibility(visibility)
                    .description(description)
                    .owners(owners)
                    .try_into()
                    .map_err(|e| conversion("repository", e))?;
                serde_json::to_value(p)
            }
            Request::Grant {
                subject,
                right,
                resource,
                expires_at,
                reason,
            } => {
                let reason = opt_text(reason.as_ref())
                    .map(grant::PayloadReason::try_from)
                    .transpose()
                    .map_err(|e| conversion("reason", e))?;
                let p: grant::Payload = grant::Payload::builder()
                    .subject(subject.trim())
                    .right(right.as_str())
                    .resource(resource.as_str())
                    .expires_at(
                        expires_at
                            .map(crate::time_fmt::timestamp)
                            .transpose()
                            .map_err(|e| conversion("expiresAt", e))?,
                    )
                    .reason(reason)
                    .try_into()
                    .map_err(|e| conversion("grant", e))?;
                serde_json::to_value(p)
            }
            Request::Revoke {
                subject,
                right,
                resource,
                reason,
            } => {
                let reason = opt_text(reason.as_ref())
                    .map(revoke::PayloadReason::try_from)
                    .transpose()
                    .map_err(|e| conversion("reason", e))?;
                let p: revoke::Payload = revoke::Payload::builder()
                    .subject(subject.trim())
                    .right(right.as_str())
                    .resource(resource.as_str())
                    .reason(reason)
                    .try_into()
                    .map_err(|e| conversion("revoke", e))?;
                serde_json::to_value(p)
            }
            Request::Transfer { resource, to } => {
                let p: transfer::Payload = transfer::Payload::builder()
                    .resource(resource.as_str())
                    .to(to.trim())
                    .try_into()
                    .map_err(|e| conversion("transfer", e))?;
                serde_json::to_value(p)
            }
            Request::Archive { resource } => {
                let p: archive::Payload = archive::Payload::builder()
                    .resource(resource.as_str())
                    .try_into()
                    .map_err(|e| conversion("archive", e))?;
                serde_json::to_value(p)
            }
            Request::DriftResolve {
                resource,
                action,
                item,
                reason,
                ..
            } => {
                // Through the generated type, so the selector's rules the
                // schema states (an account only on a role item, `observed`
                // at most 256 characters, a reason at most 1024) are checked
                // here, before anything is sent.
                let mut drift = serde_json::json!({ "type": item.kind });
                if let Some(a) = &item.account {
                    drift["account"] =
                        serde_json::json!({ "forge": a.forge, "id": a.id, "login": a.login });
                }
                if let Some(o) = &item.observed {
                    drift["observed"] = Value::String(o.clone());
                }
                let mut v = serde_json::json!({
                    "resource": resource,
                    "action": action.as_str(),
                    "drift": drift,
                });
                if let Some(r) = opt_text(reason.as_ref()) {
                    v["reason"] = Value::String(r.to_string());
                }
                let p: resolve::Payload =
                    serde_json::from_value(v).map_err(|e| conversion("drift/resolve", e))?;
                // This client speaks drift/resolve 0.1, whose adopt names no
                // recipient: the VTC would grant to whoever holds the
                // account's link when it runs. It is never built here (and a
                // VTC serving 0.3 refuses one); adopt names its member in 0.3.
                if action == &DriftAction::Adopt {
                    return Err(conversion(
                        "drift/resolve",
                        "an adoption must name the member who receives the right \
                         (git-ns/drift/resolve 0.3), which this client cannot see; adopt from \
                         the admin console or cnm",
                    ));
                }
                serde_json::to_value(p)
            }
            Request::Link { forge } => {
                let p: link::Payload = link::Payload::builder()
                    .forge(forge.as_str())
                    .try_into()
                    .map_err(|e| conversion("forge", e))?;
                serde_json::to_value(p)
            }
            Request::LinkStatus { link_id } => {
                let p: link_status::Payload = link_status::Payload::builder()
                    .link_id(link_id.as_str())
                    .try_into()
                    .map_err(|e| conversion("link id", e))?;
                serde_json::to_value(p)
            }
        };
        value.map_err(|e| conversion("serialise git-ns payload", e))
    }
}

/// Build the request as an addressed, dated Trust Task document, unsigned.
///
/// The document id is fresh; it opens the exchange, so it is the `threadId`
/// the reply carries (SPEC §4.9) and what the caller correlates on. Split from
/// [`build_signed`] so a caller can learn that id — and start waiting on it —
/// before handing the signing and the send to another task: the reply can
/// arrive before that task reports back.
///
/// # Errors
///
/// A payload the schema refuses.
pub fn build(
    request: &Request,
    issuer_did: &str,
    vtc_did: &str,
) -> Result<TrustTask<Value>, OpenVTCError> {
    let payload = request.payload()?;
    crate::trust_task_doc::build(
        request.type_uri(),
        issuer_did,
        vtc_did,
        format!("urn:uuid:{}", Uuid::new_v4()),
        payload,
    )
}

/// Build the request as an addressed, dated, signed Trust Task document.
///
/// # Errors
///
/// A payload the schema refuses, or a signing failure.
pub async fn build_signed(
    request: &Request,
    issuer_did: &str,
    vtc_did: &str,
    signer: &Secret,
) -> Result<TrustTask<Value>, OpenVTCError> {
    let mut doc = build(request, issuer_did, vtc_did)?;
    crate::capabilities::sign_document(&mut doc, signer).await?;
    Ok(doc)
}

// ****************************************************************************
// Replies
// ****************************************************************************

/// The VTC's answer to one request.
#[derive(Clone, Debug)]
pub enum Reply {
    /// Answer to `view`.
    View(Box<view::Response>),
    /// Answer to `repo/create`.
    Created(Box<create::Response>),
    /// Answer to `right/grant`.
    Granted(Box<grant::Response>),
    /// Answer to `right/revoke`.
    Revoked(Box<revoke::Response>),
    /// Answer to `repo/transfer`.
    Transferred(Box<transfer::Response>),
    /// Answer to `repo/archive`.
    Archived(Box<archive::Response>),
    /// Answer to `drift/resolve`.
    DriftResolved(Box<resolve::Response>),
    /// Answer to `account/link`.
    LinkStarted(Box<link::Response>),
    /// Answer to `account/link-status`.
    LinkStatus(Box<link_status::Response>),
    /// A `trust-task-error`.
    Refused(Refusal),
    /// A `git-ns` response whose payload does not match the schema this client
    /// was built against — a contract mismatch between client and VTC, which
    /// is neither a refusal nor a transport failure (R6.4).
    Unreadable {
        /// The task whose response could not be read.
        task: String,
        /// What the schema refused, sanitised for display.
        detail: String,
    },
}

/// Whether an inbound document type may be a `git-ns` reply.
#[must_use]
pub fn is_reply_type(typ: &str) -> bool {
    typ.starts_with(TYPE_PREFIX) || crate::messaging::is_trust_task_error_type(typ)
}

/// Classify a reply document, keyed by the thread it answers.
///
/// `None` when the document is neither a `git-ns` response nor a
/// `trust-task-error`, or carries no `threadId`. The thread is a dispatch key,
/// not a check: the caller correlates it against the request it has
/// outstanding and drops anything else.
#[must_use]
pub fn parse_reply(doc: &TrustTask<Value>) -> Option<(String, Reply)> {
    use trust_tasks_rs::Payload as _;
    let thid = doc.thread_id.clone()?;
    if doc.type_uri.slug() == "trust-task-error" {
        return Some((
            thid,
            Reply::Refused(Refusal::from_error_payload(&doc.payload)),
        ));
    }
    if !doc.type_uri.is_response() {
        return None;
    }
    let uri = doc.type_uri.to_string();
    fn read<T: serde::de::DeserializeOwned>(
        payload: &Value,
        wrap: impl FnOnce(Box<T>) -> Reply,
        task: &str,
    ) -> Reply {
        match serde_json::from_value::<T>(payload.clone()) {
            Ok(r) => wrap(Box::new(r)),
            // serde echoes the offending value, which the peer chose.
            Err(e) => Reply::Unreadable {
                task: task.to_string(),
                detail: crate::display::sanitize_display(&e.to_string(), MAX_PEER_TEXT),
            },
        }
    }
    let p = &doc.payload;
    let reply = match uri.as_str() {
        u if u == view::Response::TYPE_URI => read(p, Reply::View, "git-ns/view"),
        u if u == create::Response::TYPE_URI => read(p, Reply::Created, "git-ns/repo/create"),
        u if u == grant::Response::TYPE_URI => read(p, Reply::Granted, "git-ns/right/grant"),
        u if u == revoke::Response::TYPE_URI => read(p, Reply::Revoked, "git-ns/right/revoke"),
        u if u == transfer::Response::TYPE_URI => {
            read(p, Reply::Transferred, "git-ns/repo/transfer")
        }
        u if u == archive::Response::TYPE_URI => read(p, Reply::Archived, "git-ns/repo/archive"),
        u if u == resolve::Response::TYPE_URI => {
            read(p, Reply::DriftResolved, "git-ns/drift/resolve")
        }
        u if u == link::Response::TYPE_URI => read(p, Reply::LinkStarted, "git-ns/account/link"),
        u if u == link_status::Response::TYPE_URI => {
            read(p, Reply::LinkStatus, "git-ns/account/link-status")
        }
        _ => return None,
    };
    Some((thid, reply))
}

/// A `trust-task-error` from the VTC.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Refusal {
    /// The wire code: a framework code (`permissionDenied`) or a declared one
    /// (`git-ns:policyDenied`, `git-ns/right/grant:expiryInPast`).
    pub code: String,
    /// The VTC's own sentence, when it gave one.
    pub message: Option<String>,
}

impl Refusal {
    fn from_error_payload(payload: &Value) -> Self {
        Refusal {
            code: payload.get("code").and_then(Value::as_str).map_or_else(
                || "unknown".to_string(),
                |c| crate::display::sanitize_display(c, 128),
            ),
            // The VTC's own sentence is shown to the member, so it is cleaned
            // of anything that could restyle or reorder the terminal (bidi
            // overrides, zero-width characters, escapes) before it is kept.
            message: payload
                .get("message")
                .and_then(Value::as_str)
                .map(|m| crate::display::sanitize_display(m.trim(), MAX_PEER_TEXT))
                .filter(|m| !m.is_empty()),
        }
    }

    /// Whether the right the member asked to remove is already gone. The
    /// revoke specification says a client that only needs the right gone
    /// **MAY** treat `notGranted` as success.
    #[must_use]
    pub fn is_already_gone(&self) -> bool {
        self.code == revoke::error_codes::NOT_GRANTED.code
    }

    /// Whether the community's own policy refused — the one refusal that is a
    /// community decision rather than a rule, and the one the add-person form
    /// shows in place, not as a passing status.
    #[must_use]
    pub fn is_policy_denied(&self) -> bool {
        self.code == grant::error_codes::POLICY_DENIED.code
    }

    /// What happened and what to do about it, for an operator.
    ///
    /// Each declared code gets the fix it implies; the VTC's own sentence is
    /// kept where it carries detail the code does not (which policy rule,
    /// which right). Framework codes are split the way R6.4 asks: an
    /// authorisation refusal, a proof problem and a contract mismatch each
    /// read differently.
    #[must_use]
    pub fn explain(&self) -> String {
        let detail = self
            .message
            .as_deref()
            .map(|m| format!(" ({m})"))
            .unwrap_or_default();
        let code = self.code.as_str();
        match code {
            c if c == grant::error_codes::UNKNOWN_NAMESPACE.code => {
                "No namespace bound to this community covers that. Refresh (r) — an \
                 administrator may have unbound it."
                    .to_string()
            }
            c if c == grant::error_codes::NAMESPACE_NOT_BOUND.code => {
                "That namespace is still being bound. Nothing can be created or granted in it \
                 until an administrator finishes binding it."
                    .to_string()
            }
            c if c == grant::error_codes::UNKNOWN_REPO.code => {
                "The community does not record that repository. Refresh (r) — it may have been \
                 renamed on the forge."
                    .to_string()
            }
            c if c == grant::error_codes::REPO_NOT_ACTIVE.code => {
                "The repository is not active (still being created, archived or detached). \
                 Refresh (r) to see its state; a repository still being created takes changes \
                 once it is."
                    .to_string()
            }
            c if c == grant::error_codes::SCOPE_VIOLATION.code => {
                "That right does not fit that resource, or reaches outside what you govern: \
                 owner and maintainer apply to one repository; namespace admin and repo creator \
                 to a namespace."
                    .to_string()
            }
            c if c == grant::error_codes::ESCALATION.code => {
                "None of your rights here lets you grant or revoke that right. Ask an owner of \
                 the repository or a namespace admin."
                    .to_string()
            }
            c if c == grant::error_codes::MEMBERS_ONLY.code => {
                "Namespace admin and repo creator go only to current members, and that DID is \
                 not one. Repository rights for outside contributors are the community's policy."
                    .to_string()
            }
            c if c == grant::error_codes::POLICY_DENIED.code => format!(
                "The community's git policy refused this{detail}. It is the community's \
                 decision (git_ns.rego) — for example whether outside contributors may sign \
                 commits, or which visibilities are allowed. Ask a community administrator."
            ),
            // A grant and a repo/create refuse a self-grant with the same
            // code, so one text serves both.
            c if c == grant::error_codes::SELF_GRANT_NOT_ALLOWED.code
                || c == create::error_codes::SELF_GRANT_NOT_ALLOWED.code =>
            {
                "Separation of duties: nobody gives themselves an elevated right (own, \
                 repo.create or ns.admin) on their own authority. Ask another community \
                 administrator to do it. If nobody else can, break the glass (`cnm git \
                 break-glass`, or from the admin console): it is announced to every \
                 administrator and flagged until another one ratifies or revokes it."
                    .to_string()
            }
            c if c == grant::error_codes::EXPIRY_IN_PAST.code => {
                "The expiry is not in the future. Choose a later one, or none.".to_string()
            }
            c if c == revoke::error_codes::LAST_OWNER.code => {
                "That would leave the repository with no owner. Add another owner first (a, \
                 owner), then try again."
                    .to_string()
            }
            c if c == revoke::error_codes::LAST_ADMIN.code => {
                "That would leave the namespace with no admin. Make someone else namespace \
                 admin first."
                    .to_string()
            }
            c if c == revoke::error_codes::NOT_GRANTED.code => {
                "No such right is recorded — it may already be gone, and an implied right \
                 (an owner's commit right) cannot be revoked on its own. Refresh (r)."
                    .to_string()
            }
            c if c == create::error_codes::NAME_TAKEN.code => {
                "The community already records a repository with that name. Choose another."
                    .to_string()
            }
            c if c == transfer::error_codes::NOT_OWNER.code => {
                "You hold no owner record of your own on this repository to hand over. A \
                 namespace admin's ownership is implied — grant owner to them instead (a)."
                    .to_string()
            }
            c if c == transfer::error_codes::SELF_TRANSFER.code => {
                "You already own it. Choose someone else to hand it to.".to_string()
            }
            c if c == resolve::error_codes::DRIFT_NOT_FOUND.code => {
                "That drift is no longer outstanding as you read it: resolved already, or the \
                 forge has changed since. Refresh (r) and look again."
                    .to_string()
            }
            c if c == resolve::error_codes::NOT_ADOPTABLE.code => format!(
                "That drift cannot be adopted{detail}. Revert it (v) instead, or — to accept a \
                 lowered role — revoke the right (x)."
            ),
            c if c == resolve::error_codes::SUBJECT_CHANGED.code => {
                "That forge account is now linked to a different member than when you read it, \
                 so nothing was adopted. Refresh (r) and decide about the member it names now."
                    .to_string()
            }
            c if c == resolve::error_codes::ACCOUNT_NOT_LINKED.code => {
                "That forge account is not linked to a current member, so there is nobody to \
                 grant the role to. Revert it (v), or have the person link their account first."
                    .to_string()
            }
            c if c == resolve::error_codes::NO_MATCHING_RIGHT.code => format!(
                "No git right corresponds to that forge role{detail}. Revert it (v), or grant a \
                 right (a) and then revert the role."
            ),
            c if c == resolve::error_codes::NOT_REVERTIBLE.code => format!(
                "The community cannot revert that on the forge{detail}. Fix it on the forge by \
                 hand, or ask a namespace admin."
            ),
            c if c == link::error_codes::UNSUPPORTED_FORGE.code => {
                "No bridge serves that forge for this community, so there is nothing to link \
                 an account to. An administrator binds a namespace with the community's app \
                 first."
                    .to_string()
            }
            c if c == link_status::error_codes::UNKNOWN_LINK.code => {
                "The community no longer knows that link attempt — it expired or finished. \
                 Start linking again (l)."
                    .to_string()
            }
            "permissionDenied" if self.is_elevated_gate() => format!(
                "This is an elevated action. Until the community can ask a member to step up, \
                 only a community administrator may perform it{detail}. Ask one to do it, or \
                 to grant it through the admin console."
            ),
            "permissionDenied" => format!(
                "The community refused{detail}. You need a right on or above this resource \
                 (git-ns rights are separate from community roles), and to be a current member."
            ),
            "proofRequired" | "proofInvalid" | "identityMismatch" => format!(
                "The community could not verify this persona's signature{detail}. Check the \
                 persona's signing key under My Identity, then try again."
            ),
            "unsupportedVersion" if detail.contains("drift/resolve 0.3") => format!(
                "The community no longer accepts an adoption that does not name who receives the \
                 right{detail}. Adopt from the admin console or cnm; revert (v) works here."
            ),
            "unsupportedType" | "unsupportedVersion" => format!(
                "This community does not serve git namespaces (git-ns 0.1){detail}. Its VTC \
                 may predate them."
            ),
            "malformedRequest" => format!(
                "The community could not read the request{detail}. This client and the VTC \
                 disagree on the git-ns contract — update openvtc, or tell the community's \
                 operator."
            ),
            "unavailable" => {
                format!("The community's bridge did not answer in time{detail}. Try again shortly.")
            }
            _ => format!("The community refused with {code}{detail}."),
        }
    }

    /// The VTC's stand-in for a member step-up: it admits elevated and
    /// destructive changes only from a community administrator
    /// (`[git_ns] elevated_requires_admin`, VTI #1694).
    fn is_elevated_gate(&self) -> bool {
        self.message.as_deref().is_some_and(|m| {
            m.contains("elevated_requires_admin")
                || m.contains("step-up")
                || m.contains("elevated action")
                || m.contains("destructive action")
        })
    }
}

// ****************************************************************************
// Reading a view
// ****************************************************************************

/// Whether `outer` contains `inner` — `github.com/acme` contains
/// `github.com/acme/widgets` and itself, and not `github.com/acme-labs/x`.
/// Only a namespace, `<forge>/<owner>`, contains anything but itself: a
/// repository in a nested GitLab group is not inside the repository whose
/// path is a prefix of its own.
#[must_use]
pub fn contains(outer: &str, inner: &str) -> bool {
    inner == outer
        || (outer.matches('/').count() == 1
            && inner
                .strip_prefix(outer)
                .is_some_and(|rest| rest.starts_with('/')))
}

/// A namespace's resource, `<forge>/<owner>`.
#[must_use]
pub fn namespace_resource(ns: &view::GitNamespace) -> String {
    format!("{}/{}", *ns.forge, *ns.owner)
}

/// Whether nobody but a person can create repositories in this namespace: a
/// manual-mode namespace, or a personal account (design §8).
#[must_use]
pub fn is_manual(ns: &view::GitNamespace) -> bool {
    matches!(ns.mode, view::GitNamespaceMode::Manual)
        || matches!(ns.kind, Some(view::GitNamespaceKind::User))
}

/// A repository resource without its forge, `owner/name`, for display.
#[must_use]
pub fn short_resource(resource: &str) -> &str {
    resource.split_once('/').map_or(resource, |(_, rest)| rest)
}

// ****************************************************************************
// Drift
// ****************************************************************************

/// How a drift item is resolved (`git-ns/drift/resolve`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DriftAction {
    /// Record the forge-side role as a VTC right, so the projection comes to
    /// match the forge.
    Adopt,
    /// Have the bridge make the forge match the projection again. No right
    /// changes.
    Revert,
}

impl DriftAction {
    /// The wire string.
    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            DriftAction::Adopt => "adopt",
            DriftAction::Revert => "revert",
        }
    }
}

/// A forge account as a drift item names it: `id` is authoritative, `login`
/// display only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftAccount {
    /// The forge host.
    pub forge: String,
    /// The account's forge id — authoritative.
    pub id: String,
    /// The account's login, as last seen — display only.
    pub login: String,
}

/// One drift item as the view reported it, kept as the selector that picks
/// it out again: its type, its account for the role types, and the observed
/// value the member read — so a decision made about one forge state is
/// refused (`driftNotFound`) rather than applied to another.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DriftRef {
    /// `roleAdded`, `roleRemoved`, `roleChanged`, `requiredCheckMissing`,
    /// `protectionWeakened` or `bootstrapMissing`.
    pub kind: String,
    /// The account, for the role types.
    pub account: Option<DriftAccount>,
    /// What the forge shows, in its own vocabulary; `None` when nothing is there.
    pub observed: Option<String>,
    /// What the projection calls for; `None` when it calls for nothing.
    pub expected: Option<String>,
}

impl DriftRef {
    /// The selector for a reported item.
    #[must_use]
    pub fn of(item: &view::DriftItem) -> Self {
        DriftRef {
            kind: serde_json::to_value(item.type_)
                .ok()
                .and_then(|v| v.as_str().map(str::to_string))
                .unwrap_or_default(),
            account: item.account.as_ref().map(|a| DriftAccount {
                forge: a.forge.to_string(),
                id: a.id.to_string(),
                login: a.login.to_string(),
            }),
            observed: item.observed.as_ref().map(|o| o.to_string()),
            expected: item.expected.as_ref().map(|e| e.to_string()),
        }
    }

    /// Whether it is about one account's role.
    #[must_use]
    pub fn is_role(&self) -> bool {
        matches!(
            self.kind.as_str(),
            "roleAdded" | "roleRemoved" | "roleChanged"
        )
    }

    /// The item in words, for a confirmation or a status line.
    #[must_use]
    pub fn describe(&self) -> String {
        let what = match self.kind.as_str() {
            "roleAdded" => "role added on the forge",
            "roleRemoved" => "projected role missing",
            "roleChanged" => "role changed on the forge",
            "requiredCheckMissing" => "required check no longer required",
            "protectionWeakened" => "protection weakened",
            "bootstrapMissing" => "bootstrap file or variable gone",
            other => other,
        };
        let who = self
            .account
            .as_ref()
            .map(|a| format!(" for @{}", crate::display::sanitize_display(&a.login, 100)))
            .unwrap_or_default();
        format!("{what}{who}")
    }

    /// What reverting it has the bridge do.
    #[must_use]
    pub fn revert_effect(&self) -> &'static str {
        match self.kind.as_str() {
            "roleAdded" => "the bridge takes the forge role off the account",
            "roleRemoved" | "roleChanged" => {
                "the bridge re-applies the roles the community's rights call for"
            }
            "requiredCheckMissing" | "protectionWeakened" => {
                "the bridge re-applies the ruleset, so the commit-trust check is required again"
            }
            _ => "the bridge re-runs the bootstrap plan, restoring only what is missing",
        }
    }
}

/// The right the namespace's forge adapter projects to `role` — the VTC's
/// `git_ns::drift::projected_right`. On an organisation `admin` projects
/// owner and `maintain` maintainer; on a personal account collaborator
/// `write` is the one level, and projects maintainer. Nothing else projects
/// a right.
#[must_use]
pub fn projected_right(kind: Option<view::GitNamespaceKind>, role: &str) -> Option<GitRight> {
    match (kind, role) {
        (Some(view::GitNamespaceKind::User), "write") => Some(GitRight::RepoMaintain),
        (Some(view::GitNamespaceKind::User), _) => None,
        (_, "admin") => Some(GitRight::RepoOwn),
        (_, "maintain") => Some(GitRight::RepoMaintain),
        _ => None,
    }
}

/// The right adopting `item` would record, if it can be adopted at all: only
/// a role added or raised on the forge, to a level a right projects to.
/// Whether the account is linked to a member the VTC decides.
#[must_use]
pub fn adoptable_right(ns: &view::GitNamespace, item: &DriftRef) -> Option<GitRight> {
    if item.kind != "roleAdded" && item.kind != "roleChanged" {
        return None;
    }
    projected_right(ns.kind, item.observed.as_deref()?)
}

/// The revocation reverting `item` weighs as, which the VTC gates it as
/// (`git_ns::drift::revert`): taking off or lowering a forge role that
/// projects owner weighs as revoking owner; any other revert at most as
/// revoking maintainer.
#[must_use]
pub fn revert_weighs_as(ns: &view::GitNamespace, item: &DriftRef) -> GitRight {
    if item.is_role()
        && item.kind != "roleRemoved"
        && item
            .observed
            .as_deref()
            .and_then(|o| projected_right(ns.kind, o))
            == Some(GitRight::RepoOwn)
    {
        GitRight::RepoOwn
    } else {
        GitRight::RepoMaintain
    }
}

/// Whether a bridge acts on the forge for this namespace — without one
/// nothing can revert a forge-side change (`notRevertible`).
#[must_use]
pub fn has_bridge(ns: &view::GitNamespace) -> bool {
    matches!(ns.mode, view::GitNamespaceMode::Bridge)
}

/// Where a repository is, for its row.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RepoStatus {
    /// Reserved; the bridge (or a person) is still creating it.
    /// `done` of `total` steps.
    Creating {
        /// Steps complete.
        done: usize,
        /// Steps in all.
        total: usize,
    },
    /// Active and matching the forge.
    Ok,
    /// Active, and the forge differs from the record in `count` ways.
    Drift {
        /// How many drift items the view reported.
        count: usize,
    },
    /// Active; not yet compared with the forge.
    Checking,
    /// Archived through `git-ns/repo/archive`; commit rights on it are revoked.
    Archived,
    /// No longer governed: its namespace was unbound, or it moved outside it.
    Detached,
    /// Its last owner left; namespace admins hold it until they name one.
    Orphaned,
    /// On the forge, not governed.
    Unmanaged,
}

impl RepoStatus {
    /// Read a repository record.
    #[must_use]
    pub fn of(repo: &view::RepoSummary) -> Self {
        match repo.state {
            view::RepoSummaryState::PendingCreate => {
                let steps = creation_steps(repo);
                RepoStatus::Creating {
                    done: steps.iter().filter(|(_, done)| *done).count(),
                    total: steps.len(),
                }
            }
            view::RepoSummaryState::Archived => RepoStatus::Archived,
            view::RepoSummaryState::Detached => RepoStatus::Detached,
            view::RepoSummaryState::Orphaned => RepoStatus::Orphaned,
            view::RepoSummaryState::Unmanaged => RepoStatus::Unmanaged,
            _ => match repo.sync.state {
                view::SyncState::Drift => RepoStatus::Drift {
                    count: repo.sync.drift.len(),
                },
                view::SyncState::InSync => RepoStatus::Ok,
                _ => RepoStatus::Checking,
            },
        }
    }

    /// The word on the row.
    #[must_use]
    pub fn label(&self) -> String {
        match self {
            RepoStatus::Creating { done, total } => format!("creating {done}/{total}"),
            RepoStatus::Ok => "ok".into(),
            RepoStatus::Drift { count } => format!("drift ({count})"),
            RepoStatus::Checking => "checking".into(),
            RepoStatus::Archived => "archived".into(),
            RepoStatus::Detached => "detached".into(),
            RepoStatus::Orphaned => "orphaned".into(),
            RepoStatus::Unmanaged => "unmanaged".into(),
        }
    }
}

/// The steps of creating a repository (design §5.3), each with whether the
/// record says it is done. The name is reserved by the time the record exists;
/// the forge id arrives when the forge has created it; the four bootstrap
/// flags are what turns commit trust on.
#[must_use]
pub fn creation_steps(repo: &view::RepoSummary) -> Vec<(&'static str, bool)> {
    let b = &repo.bootstrap;
    vec![
        ("Name reserved in the community", true),
        ("Repository created on the forge", repo.forge_id.is_some()),
        ("verify-trust workflow committed", b.workflow),
        ("Platform keyring committed", b.keyring),
        ("TRUST_REGISTRY_DID and VTC_DID set", b.variables),
        (
            "\"Verify commit trust\" required, no bypass",
            b.required_check,
        ),
    ]
}

/// One of the caller's repositories, for the *My repos* list.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MyRepo {
    /// The repository's resource, `<forge>/<owner>/<name>`.
    pub resource: String,
    /// The strongest right the caller holds on it, explicitly or by
    /// implication.
    pub right: GitRight,
    /// Where it is, for the row.
    pub status: RepoStatus,
}

/// The strongest right `me` holds on a repository, explicitly or by
/// implication: a namespace admin owns every repository in the namespace, a
/// namespace-wide `commit.sign` covers each one, and being listed as an owner
/// is ownership.
#[must_use]
pub fn my_right_on(resp: &view::Response, me: &str, repo: &view::RepoSummary) -> Option<GitRight> {
    let resource: &str = &repo.resource;
    let mut best = repo
        .owners
        .iter()
        .any(|o| **o == *me)
        .then_some(GitRight::RepoOwn);
    for r in resp.rights.iter().filter(|r| *r.subject == *me) {
        let Some(right) = GitRight::from_view(&r.right) else {
            continue;
        };
        if !contains(&r.resource, resource) {
            continue;
        }
        let effective = match right {
            GitRight::NsAdmin => GitRight::NsAdmin,
            // `repo.create` on the namespace says nothing about this repo.
            GitRight::RepoCreate => continue,
            other => other,
        };
        best = best.max(Some(effective));
    }
    best
}

/// The repositories `me` holds any right on, strongest first then by name.
#[must_use]
pub fn my_repos(resp: &view::Response, me: &str) -> Vec<MyRepo> {
    let mut out: Vec<MyRepo> = resp
        .repos
        .iter()
        .filter_map(|repo| {
            Some(MyRepo {
                resource: repo.resource.to_string(),
                right: my_right_on(resp, me, repo)?,
                status: RepoStatus::of(repo),
            })
        })
        .collect();
    out.sort_by(|a, b| {
        b.right
            .cmp(&a.right)
            .then_with(|| a.resource.cmp(&b.resource))
    });
    out
}

/// A namespace `me` may create repositories in, and who said so.
#[derive(Clone, Debug)]
pub struct Creatable {
    /// The namespace.
    pub namespace: view::GitNamespace,
    /// `grantedBy` of the right that allows it.
    pub granted_by: String,
    /// `grantedAt` of the right that allows it.
    pub granted_at: SystemTime,
}

/// The bound namespaces `me` holds `repo.create` or `ns.admin` on.
#[must_use]
pub fn creatable_namespaces(resp: &view::Response, me: &str) -> Vec<Creatable> {
    resp.namespaces
        .iter()
        .filter(|ns| matches!(ns.state, view::GitNamespaceState::Bound))
        .filter_map(|ns| {
            let res = namespace_resource(ns);
            let right = resp.rights.iter().find(|r| {
                *r.subject == *me
                    && *r.resource == res
                    && matches!(
                        GitRight::from_view(&r.right),
                        Some(GitRight::RepoCreate | GitRight::NsAdmin)
                    )
            })?;
            Some(Creatable {
                namespace: ns.clone(),
                granted_by: right.granted_by.to_string(),
                granted_at: right.granted_at.system_time(),
            })
        })
        .collect()
}

/// The namespace a repository lives in.
#[must_use]
pub fn namespace_of<'a>(
    resp: &'a view::Response,
    resource: &str,
) -> Option<&'a view::GitNamespace> {
    resp.namespaces
        .iter()
        .find(|ns| contains(&namespace_resource(ns), resource))
}

/// One person's right on a repository, as the repository view lists it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Person {
    /// The DID holding the right.
    pub did: String,
    /// The right held.
    pub right: GitRight,
    /// `None` for an owner the view names without a record the caller may
    /// see (owners are visible to every member; their records are not).
    pub granted_by: Option<String>,
    /// When it was granted; `None` when no record is visible.
    pub granted_at: Option<SystemTime>,
    /// When it lapses; `None` for never, or when no record is visible.
    pub expires_at: Option<SystemTime>,
    /// The reason recorded with the grant, if any.
    pub reason: Option<String>,
    /// Whether the record is on the namespace rather than the repository —
    /// a namespace-wide committer, shown but not revocable from here.
    pub namespace_wide: bool,
    /// Where the subject gave themselves this right with
    /// `git-ns/right/break-glass`: whether another administrator has ratified
    /// it yet. `None` for an ordinary grant.
    pub break_glass: Option<BreakGlassState>,
}

/// Everyone the caller may see holding a right on `resource`: its owners, and
/// every record on it or on its namespace. Strongest right first.
#[must_use]
pub fn people_on(resp: &view::Response, resource: &str) -> Vec<Person> {
    let mut people: Vec<Person> = resp
        .rights
        .iter()
        .filter(|r| contains(&r.resource, resource))
        .filter_map(|r| {
            let right = GitRight::from_view(&r.right)?;
            if right == GitRight::RepoCreate {
                return None;
            }
            Some(Person {
                did: r.subject.to_string(),
                right,
                granted_by: Some(r.granted_by.to_string()),
                granted_at: Some(r.granted_at.system_time()),
                expires_at: r
                    .expires_at
                    .as_ref()
                    .map(crate::time_fmt::Rfc3339Timestamp::system_time),
                reason: r.reason.as_ref().map(|s| s.to_string()),
                namespace_wide: *r.resource != *resource,
                break_glass: r.break_glass.as_ref().map(BreakGlassState::of),
            })
        })
        .collect();
    if let Some(repo) = resp.repos.iter().find(|r| *r.resource == *resource) {
        for owner in &repo.owners {
            let listed = people
                .iter()
                .any(|p| p.did == **owner && p.right == GitRight::RepoOwn);
            if !listed {
                people.push(Person {
                    did: owner.to_string(),
                    right: GitRight::RepoOwn,
                    granted_by: None,
                    granted_at: None,
                    expires_at: None,
                    reason: None,
                    namespace_wide: false,
                    break_glass: None,
                });
            }
        }
    }
    people.sort_by(|a, b| b.right.cmp(&a.right).then_with(|| a.did.cmp(&b.did)));
    people
}

/// The distinct forges a bridge serves for this community — the ones an
/// account can be linked on.
#[must_use]
pub fn linkable_forges(resp: &view::Response) -> Vec<String> {
    let mut forges: Vec<String> = resp
        .namespaces
        .iter()
        .filter(|ns| matches!(ns.mode, view::GitNamespaceMode::Bridge))
        .map(|ns| ns.forge.to_string())
        .collect();
    forges.sort();
    forges.dedup();
    forges
}

/// Every DID the view names — owners, subjects, granters — for the member
/// picker. The community publishes no member directory to members, so these
/// are the people the caller can already see.
#[must_use]
pub fn known_dids(resp: &view::Response) -> Vec<String> {
    let mut dids: Vec<String> = resp
        .repos
        .iter()
        .flat_map(|r| r.owners.iter().map(|o| o.to_string()))
        .chain(
            resp.rights
                .iter()
                .flat_map(|r| [r.subject.to_string(), r.granted_by.to_string()]),
        )
        .collect();
    dids.sort();
    dids.dedup();
    dids
}

// ****************************************************************************
// Break-glass
// ****************************************************************************

/// Where a break-glass record stands (`git-ns/right/break-glass`,
/// `git-ns/right/ratify`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BreakGlassState {
    /// Recorded by its subject for themselves, and not yet ratified by anyone
    /// else. Live, published, and revocable by any other administrator.
    Unratified,
    /// Ratified by another administrator: an ordinary grant now, flagged only
    /// as its history.
    Ratified,
}

impl BreakGlassState {
    /// Read a break-glass record: ratified once anyone has ratified it.
    #[must_use]
    pub fn of(bg: &view::BreakGlass) -> Self {
        if bg.ratified_by.is_some() {
            BreakGlassState::Ratified
        } else {
            BreakGlassState::Unratified
        }
    }

    /// The flag drawn beside the right.
    #[must_use]
    pub fn label(self) -> &'static str {
        match self {
            BreakGlassState::Unratified => "BREAK-GLASS",
            BreakGlassState::Ratified => "break-glass, ratified",
        }
    }
}

/// One unratified break-glass record, as the banner shows it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BreakGlassAlert {
    /// The DID that gave itself the right.
    pub subject: String,
    /// The right's wire string, as recorded.
    pub right: String,
    /// The resource it is on.
    pub resource: String,
    /// `breakGlass.at` — what a ratification names (`breakGlassAt`).
    pub at: SystemTime,
    /// The justification recorded with it.
    pub justification: String,
    /// When a policy delay lets it take effect, if that is still ahead.
    pub pending_until: Option<SystemTime>,
    /// The viewer broke this glass themselves: they cannot ratify it, only
    /// wait for someone else to, or resign it.
    pub mine: bool,
}

impl BreakGlassAlert {
    /// The `cnm` command that ratifies it, every value quoted for sh, bash,
    /// zsh and fish alike.
    #[must_use]
    pub fn ratify_command(&self) -> String {
        format!(
            "cnm git ratify --subject={} --right={} --resource={} --break-glass-at={}",
            shell_word(&self.subject),
            shell_word(&self.right),
            shell_word(&self.resource),
            shell_word(&crate::time_fmt::rfc3339_secs(self.at)),
        )
    }

    /// The `cnm` command that revokes it.
    #[must_use]
    pub fn revoke_command(&self) -> String {
        format!(
            "cnm git revoke --subject={} --right={} --resource={}",
            shell_word(&self.subject),
            shell_word(&self.right),
            shell_word(&self.resource),
        )
    }
}

/// Every unratified break-glass record in the view, oldest first.
///
/// The VTC decides who receives these: `git-ns/view` 0.4 returns every
/// unratified break-glass record to every community administrator and every
/// namespace admin of its namespace — whether or not they could otherwise see
/// rights there — and to the resource's owners and the subject. So the panel
/// shows every one it is given: anyone holding such a record in their answer
/// is someone the record concerns, and a community administrator with no git
/// right of their own is identifiable to the VTC, not to this client.
#[must_use]
pub fn unratified_break_glass(
    resp: &view::Response,
    me: &str,
    now: SystemTime,
) -> Vec<BreakGlassAlert> {
    let mut out: Vec<BreakGlassAlert> = resp
        .rights
        .iter()
        .filter_map(|r| {
            let bg = r.break_glass.as_ref()?;
            if BreakGlassState::of(bg) != BreakGlassState::Unratified {
                return None;
            }
            Some(BreakGlassAlert {
                subject: r.subject.to_string(),
                right: to_wire_string(&r.right),
                resource: r.resource.to_string(),
                at: bg.recorded_at.system_time(),
                justification: bg.justification.to_string(),
                pending_until: bg
                    .effective_at
                    .as_ref()
                    .map(crate::time_fmt::Rfc3339Timestamp::system_time)
                    .filter(|e| *e > now),
                mine: *r.subject == *me,
            })
        })
        .collect();
    out.sort_by(|a, b| a.at.cmp(&b.at).then_with(|| a.resource.cmp(&b.resource)));
    out
}

fn to_wire_string<T: serde::Serialize>(v: &T) -> String {
    serde_json::to_value(v)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_default()
}

/// `s` as one shell word that sh, bash, zsh and fish all read back as `s`.
///
/// The same rule as `cnm`'s own `shell_word` (verifiable-trust-infrastructure
/// `cnm-cli/src/git.rs`), because the commands printed here are `cnm`
/// commands: unchanged when it holds nothing a shell interprets and does not
/// start with `-`, `=` or `%`; otherwise single-quoted, with each `'` written
/// `"'"` and each `\` `"\\"`. POSIX's `'\''` is not enough — fish reads `\'`
/// and `\\` as escapes even inside single quotes.
#[must_use]
pub fn shell_word(s: &str) -> String {
    let plain = !s.is_empty()
        && !s.starts_with(['-', '=', '%'])
        && s.bytes().all(|b| {
            b.is_ascii_alphanumeric()
                || matches!(
                    b,
                    b'.' | b'_' | b'-' | b'/' | b':' | b'@' | b'%' | b'+' | b'=' | b','
                )
        });
    if plain {
        return s.to_string();
    }
    if s.is_empty() {
        return "''".to_string();
    }
    let mut out = String::with_capacity(s.len() + 2);
    let mut run = String::new();
    let flush = |run: &mut String, out: &mut String| {
        if !run.is_empty() {
            out.push('\'');
            out.push_str(run);
            out.push('\'');
            run.clear();
        }
    };
    for c in s.chars() {
        match c {
            '\'' => {
                flush(&mut run, &mut out);
                out.push_str("\"'\"");
            }
            '\\' => {
                flush(&mut run, &mut out);
                out.push_str("\"\\\\\"");
            }
            c => run.push(c),
        }
    }
    flush(&mut run, &mut out);
    out
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use serde_json::json;

    const BOB: &str = "did:webvh:QmBobScid2:acme-vtc.example:bob";
    const ALICE: &str = "did:webvh:QmAliceScid1:acme-vtc.example:alice";
    const DAN: &str = "did:webvh:QmDanScid4:dan.example";
    const VTC: &str = "did:webvh:QmVtcScid7:acme-vtc.example";

    /// The specification's own "What Bob sees" answer.
    fn bob_view() -> view::Response {
        serde_json::from_value(json!({
            "accounts": [],
            "namespaces": [{
                "id": "ns_01J8Z6Q4M2", "forge": "github.com", "owner": "acme",
                "kind": "organization", "mode": "bridge", "state": "bound"
            }],
            "repos": [
                {
                    "resource": "github.com/acme/widgets", "forgeId": "812736451",
                    "visibility": "public", "state": "active",
                    "owners": [ALICE, "did:webvh:QmCarolScid3:acme-vtc.example:carol"],
                    "bootstrap": {"workflow": true, "keyring": true, "variables": true, "requiredCheck": true},
                    "sync": {"state": "drift", "checkedAt": "2026-09-23T09:58:00Z", "drift": [{
                        "type": "roleAdded", "resource": "github.com/acme/widgets",
                        "account": {"forge": "github.com", "id": "5550123", "login": "eve-dev"},
                        "observed": "write"
                    }]}
                },
                {
                    "resource": "github.com/acme/gadgets", "forgeId": "812736990",
                    "visibility": "public", "state": "active", "owners": [BOB],
                    "bootstrap": {"workflow": true, "keyring": true, "variables": true, "requiredCheck": true},
                    "sync": {"state": "inSync", "checkedAt": "2026-09-23T09:58:00Z", "drift": []}
                },
                {
                    "resource": "github.com/acme/sprockets",
                    "visibility": "private", "state": "pendingCreate", "owners": [BOB],
                    "bootstrap": {"workflow": true, "keyring": false, "variables": false, "requiredCheck": false},
                    "sync": {"state": "pending", "drift": []}
                }
            ],
            "rights": [
                {"subject": BOB, "right": "git.repo.create", "resource": "github.com/acme",
                 "grantedBy": ALICE, "grantedAt": "2026-09-23T10:00:01Z"},
                {"subject": BOB, "right": "git.repo.own", "resource": "github.com/acme/gadgets",
                 "grantedBy": BOB, "grantedAt": "2026-09-23T10:05:00Z"},
                {"subject": DAN, "right": "git.commit.sign", "resource": "github.com/acme/gadgets",
                 "grantedBy": BOB, "grantedAt": "2026-09-23T11:00:01Z",
                 "expiresAt": "2026-12-22T00:00:00Z", "reason": "External contributor for the 1.0 push"}
            ]
        }))
        .unwrap()
    }

    // --- payload construction ---------------------------------------------

    /// A grant is built through the generated type and matches the
    /// specification's own example payload member for member.
    #[test]
    fn a_grant_payload_matches_the_specification() {
        let req = Request::Grant {
            subject: DAN.into(),
            right: GitRight::CommitSign,
            resource: "github.com/acme/gadgets".into(),
            expires_at: Some(affinidi_time::parse_rfc3339("2026-12-22T00:00:00Z").unwrap()),
            reason: Some("External contributor for the 1.0 push".into()),
        };
        assert_eq!(
            req.payload().unwrap(),
            json!({
                "subject": DAN,
                "right": "git.commit.sign",
                "resource": "github.com/acme/gadgets",
                "expiresAt": "2026-12-22T00:00:00Z",
                "reason": "External contributor for the 1.0 push"
            })
        );
        assert_eq!(
            req.type_uri(),
            "https://trusttasks.org/spec/git-ns/right/grant/0.4"
        );
        assert!(req.proof_required());
    }

    /// Each request's payload validates against its own task's schema — the
    /// generated round trip is the proof — and names the right task.
    #[test]
    fn every_request_builds_a_payload_its_task_accepts() {
        // `git-ns/view` declares `proof` REQUIRED again as of trust-tasks-rs
        // 0.24 (0.1–0.3 always did; the 0.23 line's codegen had it relaxed).
        // The view is signed all the same either way, like every request
        // (`build_signed`), so this is a spec-generated constant this test
        // tracks rather than a behaviour this crate chooses.
        let cases = [
            (Request::View { resource: None }, "git-ns/view", true),
            (
                Request::View {
                    resource: Some("github.com/acme".into()),
                },
                "git-ns/view",
                true,
            ),
            (
                Request::Create {
                    namespace: "ns_01J8Z6Q4M2".into(),
                    name: "Gadgets".into(),
                    visibility: Visibility::Public,
                    description: Some("  ".into()),
                    owners: None,
                },
                "git-ns/repo/create",
                true,
            ),
            (
                Request::Revoke {
                    subject: DAN.into(),
                    right: GitRight::CommitSign,
                    resource: "github.com/acme/gadgets".into(),
                    reason: Some("1.0 shipped".into()),
                },
                "git-ns/right/revoke",
                true,
            ),
            (
                Request::Transfer {
                    resource: "github.com/acme/widgets".into(),
                    to: BOB.into(),
                },
                "git-ns/repo/transfer",
                true,
            ),
            (
                Request::Archive {
                    resource: "github.com/acme/widgets".into(),
                },
                "git-ns/repo/archive",
                true,
            ),
            (
                Request::Link {
                    forge: "codeberg.org".into(),
                },
                "git-ns/account/link",
                true,
            ),
            (
                Request::LinkStatus {
                    link_id: "lnk_4Tq9Xw2P".into(),
                },
                "git-ns/account/link-status",
                true,
            ),
        ];
        for (req, slug, proof) in cases {
            let payload = req.payload().unwrap_or_else(|e| panic!("{slug}: {e}"));
            assert!(req.type_uri().contains(slug), "{slug}");
            assert_eq!(req.proof_required(), proof, "{slug}");
            assert!(payload.is_object(), "{slug}");
        }
        // The name is lowercased and a blank description left out.
        let create = Request::Create {
            namespace: "ns_1".into(),
            name: "Gadgets".into(),
            visibility: Visibility::Private,
            description: Some("  ".into()),
            owners: None,
        };
        assert_eq!(
            create.payload().unwrap(),
            json!({"namespace": "ns_1", "name": "gadgets", "visibility": "private"})
        );
    }

    /// Naming owners sends them, each trimmed and unchanged — the VTC (not
    /// this client) decides who may hold `git.repo.own` there.
    #[test]
    fn create_sends_the_named_owners() {
        let create = Request::Create {
            namespace: "ns_1".into(),
            name: "sprockets".into(),
            visibility: Visibility::Public,
            description: None,
            owners: Some(vec![BOB.into()]),
        };
        assert_eq!(
            create.payload().unwrap(),
            json!({
                "namespace": "ns_1",
                "name": "sprockets",
                "visibility": "public",
                "owners": [BOB]
            })
        );
        assert_eq!(
            create.consent_class(),
            ConsentClass::Elevated,
            "naming owners grants git.repo.own"
        );
        let for_myself_only = Request::Create {
            namespace: "ns_1".into(),
            name: "sprockets".into(),
            visibility: Visibility::Public,
            description: None,
            owners: None,
        };
        assert_eq!(for_myself_only.consent_class(), ConsentClass::Normal);
    }

    /// What the schema refuses fails here, naming the field, before anything
    /// is sent.
    #[test]
    fn a_value_the_schema_refuses_fails_before_sending() {
        let not_a_did = Request::Grant {
            subject: "kai".into(),
            right: GitRight::CommitSign,
            resource: "github.com/acme/widgets".into(),
            expires_at: None,
            reason: None,
        };
        let err = not_a_did.payload().unwrap_err().to_string();
        assert!(err.contains("subject"), "names the field: {err}");
        let unqualified = Request::Archive {
            resource: "acme/widgets".into(),
        };
        let err = unqualified.payload().unwrap_err().to_string();
        assert!(
            err.contains("resource"),
            "the forge is never implied: {err}"
        );
        let bad_name = Request::Create {
            namespace: "ns_1".into(),
            name: "no spaces".into(),
            visibility: Visibility::Public,
            description: None,
            owners: None,
        };
        let err = bad_name.payload().unwrap_err().to_string();
        assert!(err.contains("name"), "names the field: {err}");
        // An owner is a bare DID, never a DID URL such as a verification-method id.
        let bad_owner = Request::Create {
            namespace: "ns_1".into(),
            name: "gadgets".into(),
            visibility: Visibility::Public,
            description: None,
            owners: Some(vec![format!("{BOB}#key-1")]),
        };
        let err = bad_owner.payload().unwrap_err().to_string();
        assert!(err.contains("owners"), "names the field: {err}");
        let long_reason = Request::Revoke {
            subject: DAN.into(),
            right: GitRight::CommitSign,
            resource: "github.com/acme/widgets".into(),
            reason: Some("x".repeat(1025)),
        };
        assert!(
            long_reason
                .payload()
                .unwrap_err()
                .to_string()
                .contains("reason")
        );
    }

    /// The document is addressed, dated and signed by the issuer's key —
    /// for the reads too, whose proof is only RECOMMENDED.
    #[tokio::test]
    async fn every_document_is_signed_and_addressed() {
        use affinidi_tdk::dids::{DID, KeyType};
        let (me, signer) = DID::generate_did_key(KeyType::Ed25519).unwrap();
        for req in [
            Request::View { resource: None },
            Request::Archive {
                resource: "github.com/acme/widgets".into(),
            },
        ] {
            let doc = build_signed(&req, &me, VTC, &signer).await.unwrap();
            assert_eq!(doc.issuer.as_deref(), Some(me.as_str()));
            assert_eq!(doc.recipient.as_deref(), Some(VTC));
            assert!(doc.issued_at.is_some());
            assert!(doc.id.starts_with("urn:uuid:"));
            let proof_value = serde_json::to_value(doc.proof.as_ref().unwrap()).unwrap();
            assert!(
                proof_value["verificationMethod"]
                    .as_str()
                    .unwrap()
                    .starts_with(&me)
            );
            assert_eq!(proof_value["proofPurpose"], "authentication");
            assert_eq!(proof_value["cryptosuite"], "eddsa-jcs-2022");
            assert_eq!(doc.type_uri.to_string(), req.type_uri());

            // The proof verifies against the signer's key over the document
            // without its proof, and stops verifying if the payload changes.
            let proof: affinidi_data_integrity::DataIntegrityProof =
                serde_json::from_value(proof_value).unwrap();
            let mut unsigned = serde_json::to_value(&doc).unwrap();
            unsigned.as_object_mut().unwrap().remove("proof");
            let key = signer.get_public_bytes().to_vec();
            assert!(
                proof
                    .verify_with_public_key(
                        &unsigned,
                        &key,
                        affinidi_data_integrity::VerifyOptions::new()
                    )
                    .is_ok(),
                "the proof verifies"
            );
            unsigned["payload"] = json!({"resource": "github.com/evil/x"});
            assert!(
                proof
                    .verify_with_public_key(
                        &unsigned,
                        &key,
                        affinidi_data_integrity::VerifyOptions::new()
                    )
                    .is_err(),
                "a changed payload no longer verifies"
            );
        }
    }

    #[test]
    fn consent_classes_follow_the_design() {
        let grant = |right| Request::Grant {
            subject: DAN.into(),
            right,
            resource: "github.com/acme/x".into(),
            expires_at: None,
            reason: None,
        };
        assert_eq!(
            grant(GitRight::CommitSign).consent_class(),
            ConsentClass::Normal
        );
        assert_eq!(
            grant(GitRight::RepoMaintain).consent_class(),
            ConsentClass::Normal
        );
        assert_eq!(
            grant(GitRight::RepoOwn).consent_class(),
            ConsentClass::Elevated
        );
        assert_eq!(
            grant(GitRight::RepoCreate).consent_class(),
            ConsentClass::Elevated
        );
        assert_eq!(
            grant(GitRight::NsAdmin).consent_class(),
            ConsentClass::Destructive
        );
        assert_eq!(
            Request::Archive {
                resource: "github.com/acme/x".into()
            }
            .consent_class(),
            ConsentClass::Elevated
        );
        assert!(!ConsentClass::Normal.needs_confirmation());
        assert!(ConsentClass::Elevated.needs_confirmation());
    }

    // --- drift -------------------------------------------------------------

    fn eve_role() -> DriftRef {
        DriftRef::of(&bob_view().repos[0].sync.drift[0])
    }

    /// The selector is the item as read: type, account, observed.
    #[test]
    fn a_drift_item_reads_as_its_selector() {
        let item = eve_role();
        assert_eq!(item.kind, "roleAdded");
        assert!(item.is_role());
        assert_eq!(
            item.account,
            Some(DriftAccount {
                forge: "github.com".into(),
                id: "5550123".into(),
                login: "eve-dev".into(),
            })
        );
        assert_eq!(item.observed.as_deref(), Some("write"));
        assert_eq!(item.describe(), "role added on the forge for @eve-dev");
    }

    /// A revert and an adopt are built through the generated type, selecting
    /// the item exactly as the specification does.
    #[test]
    fn a_drift_resolve_payload_matches_the_specification() {
        let revert = Request::DriftResolve {
            resource: "github.com/acme/widgets".into(),
            action: DriftAction::Revert,
            item: eve_role(),
            reason: Some("  not granted in the VTC ".into()),
            weighs_as: GitRight::RepoMaintain,
        };
        assert_eq!(
            revert.payload().unwrap(),
            json!({
                "resource": "github.com/acme/widgets",
                "action": "revert",
                "drift": {
                    "type": "roleAdded",
                    "account": {"forge": "github.com", "id": "5550123", "login": "eve-dev"},
                    "observed": "write"
                },
                "reason": "not granted in the VTC"
            })
        );
        assert_eq!(
            revert.type_uri(),
            "https://trusttasks.org/spec/git-ns/drift/resolve/0.4"
        );
        assert!(revert.proof_required());

        // A ruleset item has no account, and a blank reason is left out.
        let check = Request::DriftResolve {
            resource: "github.com/acme/widgets".into(),
            action: DriftAction::Revert,
            item: DriftRef {
                kind: "requiredCheckMissing".into(),
                account: None,
                observed: None,
                expected: None,
            },
            reason: Some(" ".into()),
            weighs_as: GitRight::RepoMaintain,
        };
        assert_eq!(
            check.payload().unwrap(),
            json!({
                "resource": "github.com/acme/widgets",
                "action": "revert",
                "drift": {"type": "requiredCheckMissing"}
            })
        );

        // An adoption over 0.1 names no recipient, so it is never built:
        // even with everything the 0.1 schema asks for.
        let adopt = Request::DriftResolve {
            resource: "github.com/acme/widgets".into(),
            action: DriftAction::Adopt,
            item: eve_role(),
            reason: None,
            weighs_as: GitRight::RepoMaintain,
        };
        let err = adopt.payload().unwrap_err().to_string();
        assert!(err.contains("must name the member"), "{err}");
    }

    /// What adopting records and what a revert weighs as, as the VTC's own
    /// `projected_right` has them.
    #[test]
    fn drift_is_weighed_as_the_right_it_projects() {
        let view = bob_view();
        let org = &view.namespaces[0];
        let mut personal = org.clone();
        personal.kind = Some(view::GitNamespaceKind::User);
        let role = |kind: &str, observed: &str| DriftRef {
            kind: kind.into(),
            account: eve_role().account,
            observed: Some(observed.into()),
            expected: None,
        };

        assert_eq!(
            adoptable_right(org, &role("roleAdded", "admin")),
            Some(GitRight::RepoOwn)
        );
        assert_eq!(
            adoptable_right(org, &role("roleChanged", "maintain")),
            Some(GitRight::RepoMaintain)
        );
        // Collaborator `write` projects nothing on an organisation, and
        // maintainer on a personal account.
        assert_eq!(adoptable_right(org, &role("roleAdded", "write")), None);
        assert_eq!(
            adoptable_right(&personal, &role("roleAdded", "write")),
            Some(GitRight::RepoMaintain)
        );
        // A missing projected role has nothing to adopt.
        assert_eq!(adoptable_right(org, &role("roleRemoved", "admin")), None);

        assert_eq!(
            revert_weighs_as(org, &role("roleAdded", "admin")),
            GitRight::RepoOwn
        );
        assert_eq!(
            revert_weighs_as(org, &role("roleRemoved", "admin")),
            GitRight::RepoMaintain
        );
        assert_eq!(
            revert_weighs_as(&personal, &role("roleAdded", "admin")),
            GitRight::RepoMaintain
        );

        let weighed = |weighs_as| Request::DriftResolve {
            resource: "github.com/acme/widgets".into(),
            action: DriftAction::Revert,
            item: eve_role(),
            reason: None,
            weighs_as,
        };
        assert_eq!(
            weighed(GitRight::RepoOwn).consent_class(),
            ConsentClass::Elevated
        );
        assert_eq!(
            weighed(GitRight::RepoMaintain).consent_class(),
            ConsentClass::Normal
        );
        assert!(has_bridge(org));
    }

    #[test]
    fn a_drift_resolve_response_is_read_typed() {
        let doc = reply_doc(
            "https://trusttasks.org/spec/git-ns/drift/resolve/0.4#response",
            json!({"action": "revert", "sync": {"state": "pending", "drift": []}}),
        );
        let (thid, reply) = parse_reply(&doc).unwrap();
        assert_eq!(thid, "urn:uuid:req-1");
        let Reply::DriftResolved(r) = reply else {
            panic!("expected DriftResolved, got {reply:?}");
        };
        assert!(r.right.is_none());
        assert!(r.sync.drift.is_empty());
    }

    // --- replies -----------------------------------------------------------

    fn reply_doc(type_uri: &str, payload: Value) -> TrustTask<Value> {
        serde_json::from_value(json!({
            "id": "urn:uuid:ba0c0a3a-f777-47e9-af0c-75522e86cb02",
            "type": type_uri,
            "threadId": "urn:uuid:req-1",
            "issuer": VTC,
            "recipient": BOB,
            "issuedAt": "2026-09-24T08:00:01Z",
            "payload": payload,
        }))
        .unwrap()
    }

    #[test]
    fn a_view_response_is_read_typed() {
        let payload = serde_json::to_value(bob_view()).unwrap();
        let (thid, reply) = parse_reply(&reply_doc(
            "https://trusttasks.org/spec/git-ns/view/0.6#response",
            payload,
        ))
        .unwrap();
        assert_eq!(thid, "urn:uuid:req-1");
        assert!(matches!(reply, Reply::View(v) if v.repos.len() == 3));
    }

    #[test]
    fn a_link_response_carries_the_device_code() {
        let (_, reply) = parse_reply(&reply_doc(
            "https://trusttasks.org/spec/git-ns/account/link/0.1#response",
            json!({"linkId": "lnk_4Tq9Xw2P", "url": "https://github.com/login/device",
                   "userCode": "WDJB-MJHT", "expiresAt": "2026-09-23T10:15:00Z"}),
        ))
        .unwrap();
        let Reply::LinkStarted(r) = reply else {
            panic!("expected a link response");
        };
        assert_eq!(
            r.user_code.as_deref().map(|c| c.as_str()),
            Some("WDJB-MJHT")
        );
    }

    /// A response the schema does not accept is a contract mismatch, not a
    /// refusal and not silence.
    #[test]
    fn a_response_off_contract_is_unreadable_not_dropped() {
        let (_, reply) = parse_reply(&reply_doc(
            "https://trusttasks.org/spec/git-ns/right/grant/0.4#response",
            json!({"right": {"subject": "nobody"}}),
        ))
        .unwrap();
        assert!(matches!(reply, Reply::Unreadable { task, .. } if task == "git-ns/right/grant"));
    }

    #[test]
    fn a_request_or_a_foreign_family_is_not_a_reply() {
        assert!(
            parse_reply(&reply_doc(
                "https://trusttasks.org/spec/git-ns/view/0.6",
                json!({})
            ))
            .is_none()
        );
        assert!(
            parse_reply(&reply_doc(
                "https://trusttasks.org/spec/governance/capability/list/0.1#response",
                json!({})
            ))
            .is_none()
        );
        assert!(is_reply_type(
            "https://trusttasks.org/spec/git-ns/view/0.6#response"
        ));
        assert!(!is_reply_type(
            "https://trusttasks.org/spec/governance/capability/list/0.1"
        ));
    }

    #[test]
    fn an_error_is_a_refusal_with_its_code() {
        let (_, reply) = parse_reply(&reply_doc(
            "https://trusttasks.org/spec/trust-task-error/0.1",
            json!({"code": "git-ns:policyDenied", "message": "external signers are not allowed here"}),
        ))
        .unwrap();
        let Reply::Refused(refusal) = reply else {
            panic!("expected a refusal");
        };
        assert!(refusal.is_policy_denied());
        let text = refusal.explain();
        assert!(
            text.contains("external signers are not allowed here"),
            "{text}"
        );
        assert!(text.contains("community administrator"), "{text}");
    }

    /// A refusal's sentence is the peer's text: it is cleaned before it is
    /// kept, so it cannot reorder or hide what the member reads.
    #[test]
    fn a_refusals_message_is_sanitised() {
        let (_, reply) = parse_reply(&reply_doc(
            "https://trusttasks.org/spec/trust-task-error/0.1",
            json!({"code": "git-ns:policyDenied",
                   "message": "ok\u{202E}lanretxe\u{200B} \u{1b}[31mred"}),
        ))
        .unwrap();
        let Reply::Refused(r) = reply else {
            panic!("expected a refusal");
        };
        let m = r.message.unwrap();
        assert!(!m.contains('\u{202E}') && !m.contains('\u{200B}') && !m.contains('\u{1b}'));
        assert!(m.contains("lanretxe"), "{m}");
    }

    // --- error mapping -----------------------------------------------------

    fn refusal(code: &str, message: Option<&str>) -> Refusal {
        Refusal {
            code: code.into(),
            message: message.map(str::to_string),
        }
    }

    /// Every code the member-side tasks declare has its own explanation, and
    /// each suggests something to do.
    #[test]
    fn every_declared_code_is_explained() {
        let declared = grant::ERROR_CODES
            .iter()
            .chain(revoke::ERROR_CODES)
            .chain(create::ERROR_CODES)
            .chain(transfer::ERROR_CODES)
            .chain(archive::ERROR_CODES)
            .chain(link::ERROR_CODES)
            .chain(link_status::ERROR_CODES)
            .chain(resolve::ERROR_CODES);
        for code in declared {
            let text = refusal(code.code, None).explain();
            assert!(
                !text.starts_with("The community refused with"),
                "{} has no explanation",
                code.code
            );
        }
    }

    #[test]
    fn a_recipientless_adopt_refusal_says_where_to_adopt() {
        let text = refusal(
            "unsupportedVersion",
            Some("an adoption over git-ns/drift/resolve 0.1 names no recipient … Adopt with git-ns/drift/resolve 0.3"),
        )
        .explain();
        assert!(text.contains("admin console or cnm"), "{text}");
        // Other version refusals still read as before.
        assert!(
            refusal("unsupportedVersion", None)
                .explain()
                .contains("does not serve git namespaces")
        );
    }

    #[test]
    fn specific_codes_suggest_their_fix() {
        assert!(
            refusal("git-ns:lastOwner", None)
                .explain()
                .contains("Add another owner")
        );
        assert!(
            refusal("git-ns/repo/create:nameTaken", None)
                .explain()
                .contains("Choose another")
        );
        assert!(
            refusal("git-ns/account/link-status:unknownLink", None)
                .explain()
                .contains("again")
        );
        assert!(refusal("git-ns/right/revoke:notGranted", None).is_already_gone());
    }

    /// A namespace admin whose `git.repo.create` is only implied sees this
    /// text exactly — it names break-glass, the way out that does not need
    /// another administrator.
    #[test]
    fn self_grant_not_allowed_names_break_glass() {
        assert_eq!(
            refusal("git-ns:selfGrantNotAllowed", None).explain(),
            "Separation of duties: nobody gives themselves an elevated right (own, repo.create \
             or ns.admin) on their own authority. Ask another community administrator to do \
             it. If nobody else can, break the glass (`cnm git break-glass`, or from the admin \
             console): it is announced to every administrator and flagged until another one \
             ratifies or revokes it."
        );
    }

    /// R6.4: an authorisation refusal, a proof problem, a contract mismatch
    /// and an unavailable bridge each read differently.
    #[test]
    fn framework_codes_are_told_apart() {
        let denied = refusal("permissionDenied", Some("not a member")).explain();
        let proof = refusal("proofInvalid", None).explain();
        let contract = refusal("malformedRequest", Some("unknown field")).explain();
        let unsupported = refusal("unsupportedType", None).explain();
        let unavailable = refusal("unavailable", None).explain();
        let all = [&denied, &proof, &contract, &unsupported, &unavailable];
        for (i, a) in all.iter().enumerate() {
            for b in &all[i + 1..] {
                assert_ne!(a, b);
            }
        }
        assert!(proof.contains("signing key"));
        assert!(contract.contains("update openvtc"));
        assert!(unsupported.contains("does not serve git namespaces"));
    }

    /// The VTC's admin-only stand-in for step-up reads as that, not as a
    /// missing right.
    #[test]
    fn the_elevated_gate_says_who_can_do_it() {
        let gate = refusal(
            "permissionDenied",
            Some(
                "repo.transfer is a elevated action, which needs a step-up this community cannot \
                 yet ask a member for; until it can, only a community administrator may perform \
                 it (`[git_ns] elevated_requires_admin`)",
            ),
        );
        let text = gate.explain();
        assert!(text.starts_with("This is an elevated action"), "{text}");
    }

    // --- reading a view ----------------------------------------------------

    #[test]
    fn containment_is_by_whole_segment() {
        assert!(contains("github.com/acme", "github.com/acme/widgets"));
        assert!(contains("github.com/acme", "github.com/acme"));
        assert!(!contains("github.com/acme", "github.com/acme-labs/x"));
        assert!(!contains("github.com/acme", "codeberg.org/acme/widgets"));
        assert!(contains("gitlab.com/acme", "gitlab.com/acme/platform/cli"));
        assert!(!contains(
            "gitlab.com/acme/platform",
            "gitlab.com/acme/platform/cli"
        ));
    }

    /// Bob owns gadgets and sprockets; on widgets he holds nothing he can
    /// see, so it is not his.
    #[test]
    fn my_repos_are_the_ones_i_hold_a_right_on() {
        let mine = my_repos(&bob_view(), BOB);
        let names: Vec<_> = mine.iter().map(|r| r.resource.as_str()).collect();
        assert_eq!(
            names,
            ["github.com/acme/gadgets", "github.com/acme/sprockets"]
        );
        assert!(mine.iter().all(|r| r.right == GitRight::RepoOwn));
        assert_eq!(mine[0].status, RepoStatus::Ok);
        assert_eq!(mine[1].status, RepoStatus::Creating { done: 2, total: 6 });

        // Dan's namespace-less commit right shows as committer.
        // Strongest right first, then by name.
        let mut v = bob_view();
        v.rights.push(
            serde_json::from_value(json!({
                "subject": BOB, "right": "git.commit.sign", "resource": "github.com/acme/widgets",
                "grantedBy": ALICE, "grantedAt": "2026-09-23T09:00:00Z"
            }))
            .unwrap(),
        );
        let order: Vec<_> = my_repos(&v, BOB)
            .into_iter()
            .map(|r| (r.resource, r.right))
            .collect();
        assert_eq!(
            order,
            [
                ("github.com/acme/gadgets".to_string(), GitRight::RepoOwn),
                ("github.com/acme/sprockets".to_string(), GitRight::RepoOwn),
                ("github.com/acme/widgets".to_string(), GitRight::CommitSign),
            ]
        );

        let dans = my_repos(&bob_view(), DAN);
        assert_eq!(dans.len(), 1);
        assert_eq!(dans[0].right, GitRight::CommitSign);
    }

    /// A namespace admin's ownership of every repository is implied.
    #[test]
    fn a_namespace_admin_holds_every_repo() {
        let mut v = bob_view();
        v.rights.push(
            serde_json::from_value(json!({
                "subject": ALICE, "right": "git.ns.admin", "resource": "github.com/acme",
                "grantedBy": ALICE, "grantedAt": "2026-09-23T09:00:00Z"
            }))
            .unwrap(),
        );
        let mine = my_repos(&v, ALICE);
        assert_eq!(mine.len(), 3);
        assert!(mine.iter().all(|r| r.right == GitRight::NsAdmin));
    }

    #[test]
    fn drift_is_a_status_of_its_own() {
        let v = bob_view();
        assert_eq!(RepoStatus::of(&v.repos[0]), RepoStatus::Drift { count: 1 });
        assert_eq!(RepoStatus::Drift { count: 1 }.label(), "drift (1)");
    }

    #[test]
    fn bob_may_create_in_acme_and_says_who_allowed_it() {
        let c = creatable_namespaces(&bob_view(), BOB);
        assert_eq!(c.len(), 1);
        assert_eq!(c[0].granted_by, ALICE);
        assert!(!is_manual(&c[0].namespace));
        assert!(creatable_namespaces(&bob_view(), DAN).is_empty());
    }

    /// Owners come first, and an owner the caller has no record for is still
    /// listed — owners are public to members.
    #[test]
    fn people_on_a_repo_include_every_visible_owner() {
        let v = bob_view();
        let gadgets = people_on(&v, "github.com/acme/gadgets");
        assert_eq!(gadgets[0].did, BOB);
        assert_eq!(gadgets[0].right, GitRight::RepoOwn);
        assert_eq!(gadgets[1].did, DAN);
        assert_eq!(
            gadgets[1].reason.as_deref(),
            Some("External contributor for the 1.0 push")
        );

        let widgets = people_on(&v, "github.com/acme/widgets");
        assert_eq!(widgets.len(), 2);
        assert!(widgets.iter().all(|p| p.granted_by.is_none()));
    }

    #[test]
    fn forges_and_known_people_come_from_the_view() {
        let v = bob_view();
        assert_eq!(linkable_forges(&v), ["github.com"]);
        let known = known_dids(&v);
        assert!(known.contains(&DAN.to_string()));
        assert!(known.contains(&ALICE.to_string()));
        assert_eq!(short_resource("github.com/acme/widgets"), "acme/widgets");
    }

    const CAROL: &str = "did:webvh:QmCarolScid3:acme-vtc.example:carol";

    /// Bob's view, plus Carol's break-glass ownership of `widgets` (the
    /// break-glass specification's own example) and an older one of Dan's,
    /// since ratified.
    fn view_with_break_glass() -> view::Response {
        let mut v = serde_json::to_value(bob_view()).unwrap();
        let rights = v["rights"].as_array_mut().unwrap();
        rights.push(json!({
            "subject": CAROL, "right": "git.repo.own", "resource": "github.com/acme/widgets",
            "grantedBy": CAROL, "grantedAt": "2026-09-25T02:10:31Z",
            "breakGlass": {
                "by": CAROL, "recordedAt": "2026-09-25T02:10:31Z",
                "justification": "CVE-2026-4411 fix must ship tonight; both owners unreachable."
            }
        }));
        rights.push(json!({
            "subject": BOB, "right": "git.ns.admin", "resource": "github.com/acme",
            "grantedBy": BOB, "grantedAt": "2026-09-20T08:00:00Z",
            "breakGlass": {
                "by": BOB, "recordedAt": "2026-09-20T08:00:00Z", "justification": "Namespace was headless",
                "ratifiedBy": ALICE, "ratifiedAt": "2026-09-21T09:00:00Z"
            }
        }));
        serde_json::from_value(v).unwrap()
    }

    #[test]
    fn only_unratified_break_glass_records_raise_the_banner() {
        let now: SystemTime = affinidi_time::parse_rfc3339("2026-09-25T03:00:00Z").unwrap();
        assert!(unratified_break_glass(&bob_view(), BOB, now).is_empty());

        let alerts = unratified_break_glass(&view_with_break_glass(), BOB, now);
        assert_eq!(alerts.len(), 1, "the ratified one is history, not an alert");
        let a = &alerts[0];
        assert_eq!(a.subject, CAROL);
        assert_eq!(a.right, "git.repo.own");
        assert_eq!(a.resource, "github.com/acme/widgets");
        assert!(!a.mine);
        assert!(a.pending_until.is_none());

        // Carol sees her own, marked as hers: she cannot ratify it.
        assert!(unratified_break_glass(&view_with_break_glass(), CAROL, now)[0].mine);
    }

    #[test]
    fn a_delayed_break_glass_says_when_it_takes_effect() {
        let mut v = serde_json::to_value(view_with_break_glass()).unwrap();
        v["rights"][3]["breakGlass"]["effectiveAt"] = json!("2026-09-25T04:10:31Z");
        let v: view::Response = serde_json::from_value(v).unwrap();
        let before: SystemTime = affinidi_time::parse_rfc3339("2026-09-25T03:00:00Z").unwrap();
        let after: SystemTime = affinidi_time::parse_rfc3339("2026-09-25T05:00:00Z").unwrap();
        assert_eq!(
            unratified_break_glass(&v, BOB, before)[0].pending_until,
            Some(affinidi_time::parse_rfc3339("2026-09-25T04:10:31Z").unwrap())
        );
        assert!(
            unratified_break_glass(&v, BOB, after)[0]
                .pending_until
                .is_none()
        );
    }

    #[test]
    fn people_carry_the_break_glass_flag() {
        let v = view_with_break_glass();
        let widgets = people_on(&v, "github.com/acme/widgets");
        let carol = widgets.iter().find(|p| p.did == CAROL).unwrap();
        assert_eq!(carol.break_glass, Some(BreakGlassState::Unratified));
        assert_eq!(carol.break_glass.unwrap().label(), "BREAK-GLASS");
        let gadgets = people_on(&v, "github.com/acme/gadgets");
        let bob_admin = gadgets
            .iter()
            .find(|p| p.did == BOB && p.right == GitRight::NsAdmin)
            .unwrap();
        assert_eq!(bob_admin.break_glass, Some(BreakGlassState::Ratified));
        assert!(
            gadgets
                .iter()
                .any(|p| p.did == DAN && p.break_glass.is_none())
        );
    }

    #[test]
    fn printed_commands_name_the_record_and_are_quoted() {
        let now: SystemTime = affinidi_time::parse_rfc3339("2026-09-25T03:00:00Z").unwrap();
        let a = &unratified_break_glass(&view_with_break_glass(), BOB, now)[0];
        assert_eq!(
            a.ratify_command(),
            format!(
                "cnm git ratify --subject={CAROL} --right=git.repo.own \
                 --resource=github.com/acme/widgets --break-glass-at=2026-09-25T02:10:31Z"
            )
        );
        assert_eq!(
            a.revoke_command(),
            format!(
                "cnm git revoke --subject={CAROL} --right=git.repo.own \
                 --resource=github.com/acme/widgets"
            )
        );
    }

    #[test]
    fn shell_words_survive_sh_bash_zsh_and_fish() {
        assert_eq!(
            shell_word("did:webvh:QmScid:acme.example"),
            "did:webvh:QmScid:acme.example"
        );
        assert_eq!(shell_word("a b"), "'a b'");
        assert_eq!(shell_word("it's"), r#"'it'"'"'s'"#);
        assert_eq!(shell_word("\\"), r#""\\""#);
        assert_eq!(shell_word(""), "''");
        assert_eq!(shell_word("-x"), "'-x'");
        assert_eq!(shell_word("%self"), "'%self'");
        let hostile = [
            r"x\' ; echo INJECTED ; echo \",
            "it's",
            "$(id)",
            "$fish_pid",
            "",
            "-rf",
        ];
        let words = hostile
            .iter()
            .map(|v| shell_word(v))
            .collect::<Vec<_>>()
            .join(" ");
        let mut ran = 0;
        for shell in ["sh", "bash", "zsh", "fish"] {
            let Ok(out) = std::process::Command::new(shell)
                .arg("-c")
                .arg(format!(r"env printf '%s\0' {words}"))
                .env_clear()
                .env("PATH", std::env::var_os("PATH").unwrap_or_default())
                .env("HOME", std::env::temp_dir())
                .stderr(std::process::Stdio::null())
                .output()
            else {
                assert_ne!(shell, "sh", "sh must be runnable");
                continue;
            };
            let text = String::from_utf8(out.stdout).unwrap();
            let mut argv: Vec<&str> = text.split('\0').collect();
            argv.pop();
            assert_eq!(argv, hostile, "{shell}");
            ran += 1;
        }
        assert!(ran >= 1);
    }
}
