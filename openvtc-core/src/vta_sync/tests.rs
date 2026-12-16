//! Two devices, one in-memory app-state store with the VTA's version,
//! precondition and tombstone semantics.

use std::collections::{BTreeMap, HashMap};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::Value;
use std::time::SystemTime;
use uuid::Uuid;
use vta_sdk::protocols::app_state::{
    AppStateListResponse, AppStateRecord, AppStateWrite, WriteResult,
};

use super::*;
use crate::config::KeyTypes;
use crate::config::account::{
    Account, CommunityRecord, DecisionEvidence, KeyRef, PersonaId, PersonaRecord,
};
use crate::config::protected_config::{Contact, ProtectedConfig};
use crate::config::secured_config::{KeyInfoConfig, KeySourceMaterial};

const CTX: &str = "openvtc-acct";
const VTC: &str = "did:webvh:scid:vtc.example.com";

#[derive(Default)]
struct Inner {
    counter: u64,
    /// key -> (version, deleted, value)
    records: BTreeMap<String, (u64, bool, Option<Value>)>,
    reaped_through: u64,
    max_bytes: Option<usize>,
    unsupported: bool,
}

/// The store, behind a lock so both "devices" share it.
#[derive(Clone, Default)]
struct MemStore(Arc<Mutex<Inner>>);

/// Records per page, small so paging is exercised.
const MEM_PAGE: usize = 2;

fn record(key: &str, version: u64, deleted: bool, value: Option<Value>) -> AppStateRecord {
    serde_json::from_value(json!({
        "contextId": CTX, "namespace": NAMESPACE, "key": key, "version": version,
        "deleted": deleted, "value": value, "updatedAt": "2026-10-11T00:00:00Z",
    }))
    .map(|mut r: AppStateRecord| {
        // `value: null` on a tombstone must read as absent.
        if deleted {
            r.value = None;
        }
        r
    })
    .expect("record")
}

fn page(
    mut all: Vec<AppStateRecord>,
    cursor: Option<&str>,
    high_watermark: u64,
) -> AppStateListResponse {
    let start: usize = cursor.map_or(0, |c| c.parse().expect("cursor"));
    let rest = all.split_off(start.min(all.len()));
    let more = rest.len() > MEM_PAGE;
    let records: Vec<_> = rest.into_iter().take(MEM_PAGE).collect();
    serde_json::from_value(json!({
        "records": records,
        "nextCursor": more.then(|| (start + MEM_PAGE).to_string()),
        "highWatermark": high_watermark,
    }))
    .expect("page")
}

impl MemStore {
    fn check(&self) -> Result<(), SyncError> {
        if self.0.lock().unwrap().unsupported {
            Err(SyncError::Unsupported)
        } else {
            Ok(())
        }
    }

    fn live(&self, key: &str) -> Option<Value> {
        let inner = self.0.lock().unwrap();
        inner
            .records
            .get(key)
            .filter(|(_, deleted, _)| !deleted)
            .and_then(|(_, _, v)| v.clone())
    }

    /// Drop every tombstone, as the VTA's retention sweep does.
    fn reap(&self) {
        let mut inner = self.0.lock().unwrap();
        inner.reaped_through = inner.counter;
        inner.records.retain(|_, (_, deleted, _)| !*deleted);
    }
}

impl AppStateStore for MemStore {
    async fn changes_since(
        &self,
        _context_id: &str,
        since: u64,
        cursor: Option<&str>,
    ) -> Result<AppStateListResponse, SyncError> {
        self.check()?;
        let inner = self.0.lock().unwrap();
        if since < inner.reaped_through {
            return Err(SyncError::WatermarkTooOld);
        }
        let mut all: Vec<_> = inner
            .records
            .iter()
            .filter(|(_, (v, _, _))| *v > since)
            .map(|(k, (v, d, val))| record(k, *v, *d, val.clone()))
            .collect();
        all.sort_by_key(|r| r.version);
        Ok(page(all, cursor, inner.counter))
    }

    async fn snapshot(
        &self,
        _context_id: &str,
        cursor: Option<&str>,
    ) -> Result<AppStateListResponse, SyncError> {
        self.check()?;
        let inner = self.0.lock().unwrap();
        let all: Vec<_> = inner
            .records
            .iter()
            .filter(|(_, (_, d, _))| !d)
            .map(|(k, (v, d, val))| record(k, *v, *d, val.clone()))
            .collect();
        Ok(page(all, cursor, inner.counter))
    }

    async fn put_many(
        &self,
        _context_id: &str,
        writes: Vec<AppStateWrite>,
    ) -> Result<Vec<WriteResult>, SyncError> {
        self.check()?;
        let mut inner = self.0.lock().unwrap();
        let mut out = Vec::new();
        for w in writes {
            let current = inner.records.get(&w.key).cloned();
            let live_version = current
                .as_ref()
                .filter(|(_, d, _)| !d)
                .map_or(0, |(v, _, _)| *v);
            let result = |outcome: &str, extra: Value| -> WriteResult {
                let mut v = json!({ "key": w.key, "outcome": outcome });
                v.as_object_mut()
                    .unwrap()
                    .extend(extra.as_object().cloned().unwrap_or_default());
                serde_json::from_value(v).expect("result")
            };
            if let Some(expected) = w.expected_version
                && expected != live_version
            {
                let (cv, cd, cval) = current.unwrap_or((0, true, None));
                out.push(result(
                    "conflict",
                    json!({ "currentVersion": cv, "currentDeleted": cd, "currentValue": cval }),
                ));
                continue;
            }
            let value = w.value.clone().expect("whole-value writes only");
            if let Some(max) = inner.max_bytes {
                let size = value.to_string().len();
                if size > max {
                    out.push(result(
                        "tooLarge",
                        json!({ "limitBytes": max, "actualBytes": size }),
                    ));
                    continue;
                }
            }
            inner.counter += 1;
            let version = inner.counter;
            inner
                .records
                .insert(w.key.clone(), (version, false, Some(value)));
            out.push(result("written", json!({ "version": version })));
        }
        Ok(out)
    }

    async fn delete(
        &self,
        _context_id: &str,
        key: &str,
        expected_version: u64,
    ) -> Result<DeleteOutcome, SyncError> {
        self.check()?;
        let mut inner = self.0.lock().unwrap();
        match inner.records.get(key).cloned() {
            Some((v, false, _)) if v != expected_version => Ok(DeleteOutcome::Conflict),
            Some((_, false, _)) => {
                inner.counter += 1;
                let version = inner.counter;
                inner.records.insert(key.to_string(), (version, true, None));
                Ok(DeleteOutcome::Deleted)
            }
            _ => Ok(DeleteOutcome::Deleted),
        }
    }
}

/// One install: the synced parts of its config, and its sync bookkeeping.
#[derive(Default)]
struct Device {
    account: Account,
    private: ProtectedConfig,
    key_info: HashMap<String, KeyInfoConfig>,
    state: SyncState,
}

impl Device {
    fn parts(&mut self) -> (SyncParts<'_>, &mut SyncState) {
        (
            SyncParts {
                account: &mut self.account,
                private: &mut self.private,
                key_info: &mut self.key_info,
            },
            &mut self.state,
        )
    }

    async fn load(&mut self, store: &MemStore) -> SyncReport {
        let (mut parts, state) = self.parts();
        sync_at_load(store, &mut parts, state, CTX).await
    }

    /// One runtime cycle: plan on the "loop", exchange, absorb.
    async fn live(&mut self, store: &MemStore) -> SyncReport {
        let mut report = SyncReport::default();
        let (mut parts, state) = self.parts();
        let out = outgoing(&parts.view(), state);
        let ex = exchange(store, CTX, state.watermark, out).await;
        absorb(&mut parts, state, ex, ApplyMode::Live, &mut report);
        report
    }

    fn pending(&self) -> Outgoing {
        let view = SyncView {
            account: &self.account,
            private: &self.private,
            key_info: &self.key_info,
        };
        outgoing(&view, &self.state)
    }

    fn membership(&self) -> &CommunityRecord {
        self.account.memberships().next().expect("a membership")
    }

    fn membership_mut(&mut self) -> &mut CommunityRecord {
        self.account.memberships_mut().next().expect("a membership")
    }
}

fn persona(label: &str) -> PersonaRecord {
    PersonaRecord {
        extra: serde_json::Map::new(),
        persona_id: PersonaId::new(),
        did: format!("did:webvh:scid:example.com:{label}"),
        did_document: None,
        did_locator: None,
        key_refs: vec![KeyRef {
            key_id: format!("key-{label}"),
            purpose: KeyTypes::PersonaSigning,
            created_at: SystemTime::now(),
        }],
        mediator_did: None,
        origin_context_id: format!("{CTX}/{label}"),
        created_at: SystemTime::now(),
        label: Some(label.to_string()),
    }
}

/// A device holding one persona and one membership that has ended (so it may
/// be archived), with one VTA-managed key and one contact.
fn seeded() -> Device {
    let mut d = Device::default();
    d.account.top_context_id = CTX.to_string();
    let p = persona("alice");
    let mut c = CommunityRecord::new_pending(
        VTC.to_string(),
        Some("Example".to_string()),
        format!("{CTX}/example"),
        p.persona_id,
        Uuid::new_v4(),
        SystemTime::now(),
    );
    c.reject(DecisionEvidence::default());
    d.account.personas.insert(p.persona_id, p);
    d.account.add_membership(c);
    d.key_info.insert(
        "did:webvh:scid:example.com:alice#key-1".to_string(),
        KeyInfoConfig {
            path: KeySourceMaterial::VtaManaged {
                key_id: "vta-key-1".to_string(),
            },
            create_time: SystemTime::now(),
            purpose: KeyTypes::PersonaSigning,
        },
    );
    let did = Arc::new("did:key:z6Mkbob".to_string());
    let bob = Arc::new(Contact {
        did: did.clone(),
        alias: Some("bob".to_string()),
    });
    d.private.contacts.contacts.insert(did, bob.clone());
    d.private.contacts.aliases.insert("bob".to_string(), bob);
    d
}

#[tokio::test]
async fn a_fresh_device_pulls_the_whole_account_at_load() {
    let store = MemStore::default();
    let mut a = seeded();
    let report = a.load(&store).await;
    assert!(report.error.is_none(), "{:?}", report.error);
    assert_eq!(report.pushed, 4, "persona, membership, key and contact");

    let mut b = Device::default();
    let report = b.load(&store).await;
    assert!(report.error.is_none());
    assert_eq!(report.pulled, 4);
    assert_eq!(b.account.personas.len(), 1);
    assert_eq!(b.membership().vtc_did, VTC);
    assert_eq!(b.key_info.len(), 1);
    assert!(
        b.private.contacts.find_contact("bob").is_some(),
        "alias index rebuilt"
    );

    // Nothing left to say on either side.
    assert!(b.pending().is_empty());
    assert!(a.pending().is_empty());
}

#[tokio::test]
async fn archiving_on_one_device_reaches_a_running_other() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;

    let persona = a.membership().persona_ref;
    a.account
        .archive_membership(VTC, persona)
        .expect("an ended membership may be archived");
    let report = a.live(&store).await;
    assert_eq!(report.pushed, 1);

    let report = b.live(&store).await;
    assert_eq!(report.pulled, 1);
    assert!(report.changed.contains(&RecordKind::Membership));
    assert!(b.membership().archived, "the archive crossed devices");
    assert!(report.conflicts.is_empty());
}

#[tokio::test]
async fn edits_to_different_fields_on_two_devices_both_survive() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;

    a.membership_mut().archived = true;
    b.membership_mut().favourite = true;
    a.live(&store).await;
    // B's push loses the race, comes back with A's archive, and merges it.
    let report = b.live(&store).await;
    assert!(b.membership().archived && b.membership().favourite);
    assert!(report.conflicts.is_empty());
    // The merged record goes up on B's next cycle, and A takes it.
    b.live(&store).await;
    a.live(&store).await;
    assert!(a.membership().archived && a.membership().favourite);
}

#[tokio::test]
async fn the_same_field_edited_on_both_is_reported_and_converges() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;

    a.membership_mut().display_name = Some("From A".to_string());
    b.membership_mut().display_name = Some("From B".to_string());
    a.live(&store).await;
    let report = b.live(&store).await;
    assert_eq!(report.conflicts.len(), 1, "{:?}", report.conflicts);
    assert_eq!(b.membership().display_name.as_deref(), Some("From A"));
}

#[tokio::test]
async fn a_new_persona_waits_for_the_next_launch_on_a_running_device() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;

    let p = persona("carol");
    let id = p.persona_id;
    a.account.personas.insert(id, p);
    a.live(&store).await;

    let report = b.live(&store).await;
    assert_eq!(report.deferred, 1);
    assert!(
        !b.account.personas.contains_key(&id),
        "not under a running session"
    );
    assert!(
        b.pending().is_empty(),
        "a deferred record is not pushed back as a deletion"
    );

    let report = b.load(&store).await;
    assert!(b.account.personas.contains_key(&id), "applied at launch");
    assert!(b.state.deferred.is_empty());
    assert!(report.error.is_none());
}

#[tokio::test]
async fn a_deletion_propagates() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;

    let mut logs = crate::logs::Logs::default();
    a.private.contacts.remove_contact(&mut logs, "bob");
    let report = a.live(&store).await;
    assert_eq!(report.removed, 1);

    b.live(&store).await;
    assert!(b.private.contacts.find_contact("bob").is_none());
    assert!(b.private.contacts.aliases.is_empty());
}

#[tokio::test]
async fn reaped_tombstones_fall_back_to_a_snapshot() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;

    let mut logs = crate::logs::Logs::default();
    a.private.contacts.remove_contact(&mut logs, "bob");
    a.live(&store).await;
    // B was away long enough for the tombstone to be reaped.
    store.reap();

    let report = b.load(&store).await;
    assert!(report.error.is_none(), "{:?}", report.error);
    assert!(
        b.private.contacts.find_contact("bob").is_none(),
        "the snapshot's absence of the record reads as its deletion"
    );
    assert_eq!(b.account.personas.len(), 1, "live records are untouched");
}

#[tokio::test]
async fn a_locally_held_key_never_leaves_the_device() {
    use secrecy::SecretString;
    let store = MemStore::default();
    let mut a = seeded();
    a.key_info.insert(
        "imported".to_string(),
        KeyInfoConfig {
            path: KeySourceMaterial::Imported {
                seed: SecretString::from("z-secret".to_string()),
            },
            create_time: SystemTime::now(),
            purpose: KeyTypes::PersonaSigning,
        },
    );
    a.load(&store).await;
    let inner = store.0.lock().unwrap();
    let text = serde_json::to_string(&inner.records.values().collect::<Vec<_>>()).unwrap();
    assert!(!text.contains("z-secret"));
    assert!(!text.contains("Imported"));
}

/// `a` with one hidden-vetting application whose engine the VTA holds as `id`.
fn with_hidden_application(mut d: Device, id: &str) -> Device {
    let persona = *d.account.personas.keys().next().expect("a persona");
    let mut application = crate::vetting::applicant::Application::new(
        VTC,
        persona,
        "did:key:z6Mkjoin",
        SystemTime::now(),
    )
    .unwrap();
    application.hidden_app = Some(crate::vetting::pcs_vta::ApplicationView {
        application_id: "app-on-this-device".to_string(),
        id: id.to_string(),
        attestations: Vec::new(),
    });
    d.private.vetting.applications.push(application);
    d
}

fn stored_text(store: &MemStore) -> String {
    let inner = store.0.lock().unwrap();
    serde_json::to_string(&inner.records.values().collect::<Vec<_>>()).unwrap()
}

/// Each install drives its hidden-vetting engines at the VTA on its own: what it knows of an
/// application's engine stays with it, and the rest of the application syncs.
#[tokio::test]
async fn an_applications_hidden_vetting_engine_stays_with_its_install() {
    let store = MemStore::default();
    let mut a = with_hidden_application(seeded(), "z3ApplicantId");
    a.load(&store).await;
    let text = stored_text(&store);
    assert!(!text.contains("z3ApplicantId"), "{text}");
    assert!(!text.contains("hidden_app"), "{text}");
    assert!(
        a.private.vetting.applications[0].hidden_app.is_some(),
        "syncing does not take it from the install that holds it"
    );

    let mut b = Device::default();
    b.load(&store).await;
    assert_eq!(
        b.private.vetting.applications.len(),
        1,
        "the application syncs"
    );
    assert!(b.private.vetting.applications[0].hidden_app.is_none());
}

/// A build that ran the applicant engine on the device and synced it left a PCS key at the VTA.
/// A device reading that record neither adopts the key nor takes it for its own upgrade, and the
/// next exchange overwrites the record with the stripped book.
#[tokio::test]
async fn a_synced_applicant_key_is_never_adopted_and_is_overwritten() {
    let store = MemStore::default();
    let mut a = with_hidden_application(seeded(), "z3ApplicantId");
    a.load(&store).await;
    {
        let mut inner = store.0.lock().unwrap();
        inner.counter += 1;
        let version = inner.counter;
        let (_, (v, _, value)) = inner
            .records
            .iter_mut()
            .find(|(k, _)| k.ends_with("vetting"))
            .expect("the vetting record");
        let data = &mut value.as_mut().unwrap()["data"];
        data["applications"][0]["hidden_state"] = serde_json::json!({
            "usk": "z-leaked-usk",
            "id": "zLeakedId",
            "joinDid": "did:key:z6Mkjoin",
        });
        *v = version;
    }

    let mut b = Device::default();
    b.load(&store).await;
    let application = &b.private.vetting.applications[0];
    assert!(application.hidden_app.is_none());
    assert!(
        !application.local_engine_dropped,
        "another install's key says nothing about this install's application"
    );
    assert!(
        !serde_json::to_string(application)
            .unwrap()
            .contains("z-leaked-usk")
    );

    // Vetting state is applied at launch, not into a running session.
    a.load(&store).await;
    assert_eq!(
        a.private.vetting.applications[0]
            .hidden_app
            .as_ref()
            .map(|s| s.id.as_str()),
        Some("z3ApplicantId"),
        "the install keeps its own"
    );
    // The book it holds now differs from the record it absorbed, so its next exchange
    // replaces that record.
    a.live(&store).await;
    assert!(!stored_text(&store).contains("z-leaked-usk"));
}

#[tokio::test]
async fn a_record_too_large_is_reported_once_and_not_reoffered() {
    let store = MemStore::default();
    store.0.lock().unwrap().max_bytes = Some(600);
    let mut a = seeded();
    a.membership_mut().display_name = Some("x".repeat(2_000));
    let report = a.load(&store).await;
    assert_eq!(report.rejected.len(), 1, "{:?}", report.rejected);
    assert!(store.live(&membership_key_of(&a)).is_none());

    let out = a.pending();
    assert!(
        out.puts
            .iter()
            .all(|(k, _, _)| !k.starts_with("v1/membership/"))
    );

    // A change to the record offers it again.
    a.membership_mut().display_name = Some("short".to_string());
    let out = a.pending();
    assert!(
        out.puts
            .iter()
            .any(|(k, _, _)| k.starts_with("v1/membership/"))
    );
}

fn membership_key_of(d: &Device) -> String {
    let local = records::project(&SyncView {
        account: &d.account,
        private: &d.private,
        key_info: &d.key_info,
    });
    local
        .keys()
        .find(|k| k.starts_with("v1/membership/"))
        .cloned()
        .expect("membership key")
}

#[tokio::test]
async fn a_vta_without_the_store_is_named_and_changes_nothing() {
    let store = MemStore::default();
    store.0.lock().unwrap().unsupported = true;
    let mut a = seeded();
    let report = a.load(&store).await;
    assert_eq!(report.error, Some(SyncError::Unsupported));
    assert_eq!(report.pushed, 0);
    assert!(!report.error.unwrap().is_transient());
}

#[tokio::test]
async fn a_record_from_a_newer_build_is_held_not_applied() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let key = membership_key_of(&a);
    {
        let mut inner = store.0.lock().unwrap();
        inner.counter += 1;
        let v = inner.counter;
        inner.records.insert(
            key.clone(),
            (
                v,
                false,
                Some(json!({ "schemaVersion": 99, "data": { "whatever": true } })),
            ),
        );
    }
    let report = a.live(&store).await;
    assert_eq!(report.unreadable.len(), 1);
    assert!(a.state.deferred.contains_key(&key));
    assert_eq!(a.membership().vtc_did, VTC, "local copy untouched");
}

// ─── witnessings ─────────────────────────────────────────────────────────────

const THEIRS: &str = "did:webvh:scid:example.com:bob-persona";

fn witnessing(session: &str, at: SystemTime) -> crate::witness::WitnessRecord {
    crate::witness::WitnessRecord {
        remote_p_did: THEIRS.to_string(),
        relationship_did: "did:peer:2.Vz6MkOurs".to_string(),
        witnessed_at: at,
        witnessed: crate::witness::Witnessed {
            session_id: session.to_string(),
            credential_id: format!("vwc-{session}"),
            witness: "did:webvh:scid:witness.example.com".to_string(),
            vwc_digest_multibase: "zQmDigest".to_string(),
            evidence: json!({
                "session": { "id": session },
                "outcome": { "payload": { "vwc": { "id": format!("urn:vwc:{session}") } } },
            }),
        },
    }
}

#[tokio::test]
async fn a_witnessing_reaches_the_other_device_with_its_evidence() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;

    let w = witnessing("urn:uuid:s1", SystemTime::now());
    a.private.witnessings.push(w.clone());
    let report = a.live(&store).await;
    assert_eq!(report.pushed, 1);

    let report = b.live(&store).await;
    assert!(report.changed.contains(&RecordKind::Witnessing));
    assert_eq!(
        b.private.witnessings.0,
        vec![w],
        "whole, evidence included: a personhood assertion presents it"
    );
}

#[tokio::test]
async fn witnessings_from_two_devices_merge_in_time_order() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;

    let earlier = witnessing(
        "urn:uuid:early",
        SystemTime::now() - Duration::from_hours(1),
    );
    let later = witnessing("urn:uuid:late", SystemTime::now());
    b.private.witnessings.push(later.clone());
    b.live(&store).await;
    a.private.witnessings.push(earlier.clone());
    a.live(&store).await;
    b.live(&store).await;

    let sessions = |d: &Device| {
        d.private
            .witnessings
            .0
            .iter()
            .map(|r| r.witnessed.session_id.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(sessions(&a), ["urn:uuid:early", "urn:uuid:late"]);
    assert_eq!(sessions(&b), sessions(&a));
}

#[tokio::test]
async fn removing_a_relationships_witnessings_removes_them_everywhere() {
    let store = MemStore::default();
    let mut a = seeded();
    a.private
        .witnessings
        .push(witnessing("urn:uuid:s1", SystemTime::now()));
    a.load(&store).await;
    let mut b = Device::default();
    b.load(&store).await;
    assert_eq!(b.private.witnessings.0.len(), 1);

    a.private.witnessings.remove_relationship(THEIRS);
    let report = a.live(&store).await;
    assert_eq!(report.removed, 1, "a tombstone, not a lingering record");

    b.live(&store).await;
    assert!(b.private.witnessings.is_empty());
}

/// The crash window: the VTA stored the VWC, the job recorded the witnessing at the VTA, and the
/// app died before it saved. The next launch lists it; a device that did save converges with it
/// without reporting a conflict.
#[tokio::test]
async fn a_witnessing_recorded_before_the_save_survives_a_crash() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let mut b = seeded();
    b.load(&store).await;

    let w = witnessing("urn:uuid:crash", SystemTime::now());
    let (key, value) = records::witnessing_record(&w).expect("record");
    let outcome = put_new(&store, CTX, &key, &value).await.expect("written");
    assert_eq!(outcome, WriteOutcome::Written);

    // Crashed before saving: the next launch pulls it.
    let report = a.load(&store).await;
    assert!(report.error.is_none(), "{:?}", report.error);
    assert_eq!(a.private.witnessings.0, vec![w.clone()]);
    assert!(a.pending().is_empty());

    // Saved after all: the same record, pushed create-only, merges as identical.
    b.private.witnessings.push(w.clone());
    let report = b.live(&store).await;
    assert!(report.conflicts.is_empty(), "{:?}", report.conflicts);
    b.live(&store).await;
    assert_eq!(b.private.witnessings.0, vec![w]);
    assert!(b.pending().is_empty());
}

/// The job records at the VTA, a running sync pulls it, then the job's outcome keeps it: still
/// one witnessing.
#[tokio::test]
async fn a_witnessing_pulled_before_its_outcome_is_kept_once() {
    let store = MemStore::default();
    let mut a = seeded();
    a.load(&store).await;
    let w = witnessing("urn:uuid:race", SystemTime::now());
    let (key, value) = records::witnessing_record(&w).unwrap();
    put_new(&store, CTX, &key, &value).await.unwrap();
    a.live(&store).await;
    a.private.witnessings.push(w.clone());
    assert_eq!(a.private.witnessings.0, vec![w]);
    assert!(a.pending().is_empty());
}

#[test]
fn a_witnessing_under_another_key_is_refused() {
    let mut d = Device::default();
    let (key, _) =
        records::witnessing_record(&witnessing("urn:uuid:a", SystemTime::now())).unwrap();
    let other = serde_json::to_value(witnessing("urn:uuid:b", SystemTime::now())).unwrap();
    let (mut parts, _) = d.parts();
    assert!(records::apply(&mut parts, &key, Some(&other)).is_err());
    assert!(d.private.witnessings.is_empty());
}

/// OVT-B011: a tombstone for a key reference a live relationship still signs
/// with is refused (and so deferred), not applied; once the relationship is
/// over the same tombstone removes it.
#[test]
fn a_key_tombstone_does_not_strand_a_live_relationship() {
    let ours = "did:peer:2.ours";
    let name = format!("{ours}#key-1");
    let mut d = Device::default();
    d.key_info.insert(
        name.clone(),
        KeyInfoConfig {
            path: KeySourceMaterial::VtaManaged {
                key_id: "vta-rel-key".to_string(),
            },
            create_time: SystemTime::now(),
            purpose: KeyTypes::PersonaSigning,
        },
    );
    let p_did = Arc::new("did:key:z6MkTheirPersona".to_string());
    d.private.relationships.relationships.insert(
        Arc::clone(&p_did),
        crate::relationships::Relationship {
            task_id: Arc::new("rel".to_string()),
            our_did: Arc::new(ours.to_string()),
            remote_did: Arc::new("did:key:z6MkTheirs".to_string()),
            remote_p_did: Arc::clone(&p_did),
            created: SystemTime::now(),
            state: crate::relationships::RelationshipState::Established,
            our_persona: None,
            needs_reestablishment: false,
        },
    );
    let key = records::simple_key(RecordKind::Key, &name);
    {
        let (mut parts, _) = d.parts();
        assert!(records::apply(&mut parts, &key, None).is_err());
    }
    assert!(
        d.key_info.contains_key(&name),
        "kept for the live relationship"
    );

    d.private.relationships.relationships.clear();
    {
        let (mut parts, _) = d.parts();
        records::apply(&mut parts, &key, None).unwrap();
    }
    assert!(!d.key_info.contains_key(&name));
}

/// A received VRC that a device on an older build filed under the peer's
/// relationship DID is re-filed under the relationship key when a running
/// device pulls it, not only at its next launch.
#[tokio::test]
async fn a_received_vrc_pulled_live_is_filed_under_the_relationship_key() {
    let store = MemStore::default();
    let p_did = Arc::new("did:key:z6MkTheirPersona".to_string());
    let r_did = Arc::new("did:key:z6MkTheirRelationshipDid".to_string());
    let with_relationship = || {
        let mut d = seeded();
        d.private.relationships.relationships.insert(
            Arc::clone(&p_did),
            crate::relationships::Relationship {
                task_id: Arc::new("rel".to_string()),
                our_did: Arc::new("did:key:z6MkOurs".to_string()),
                remote_did: Arc::clone(&r_did),
                remote_p_did: Arc::clone(&p_did),
                created: SystemTime::now(),
                state: crate::relationships::RelationshipState::Established,
                our_persona: None,
                needs_reestablishment: false,
            },
        );
        d
    };
    let mut a = with_relationship();
    a.load(&store).await;
    let mut b = with_relationship();
    b.load(&store).await;

    let (issuer, secret) =
        affinidi_tdk::dids::DID::generate_did_key(affinidi_tdk::dids::KeyType::Ed25519)
            .expect("did:key generates");
    let mut vrc = dtg_credentials::DTGCredential::new_vrc(
        issuer,
        dtg_credentials::IssuerScope::Pairwise,
        "did:key:z6MkOurs".to_string(),
        SystemTime::now().into(),
        None,
    );
    vrc.sign(&secret, None).await.expect("signs");
    // Filed the old way, as an older build on device A does.
    a.private
        .vrcs_received
        .insert(&r_did, Arc::new(vrc))
        .expect("stored");
    a.live(&store).await;

    let report = b.live(&store).await;
    assert!(report.changed.contains(&RecordKind::VrcReceived));
    assert!(b.private.vrcs_received.get(&r_did).is_none());
    assert_eq!(
        b.private.vrcs_received.get(&p_did).map(|m| m.len()),
        Some(1)
    );
}

/// A name another device verified arrives in the cache but is not shown here
/// until this device's own sweep has verified it (#571). The synced entry is
/// kept as it arrived, so it projects to the same record and is not pushed back.
#[test]
fn a_synced_agent_name_is_not_shown_until_verified_here() {
    use crate::agent_name::CachedAgentName;

    let did = "did:webvh:QmA:example.com:alice";
    let entry = CachedAgentName {
        name: Some("example.com/@alice".to_string()),
        checked_at: SystemTime::now(),
    };
    let value = serde_json::json!({ "did": did, "entry": serde_json::to_value(&entry).unwrap() });
    let key = records::simple_key(RecordKind::AgentName, did);

    let mut d = Device::default();
    {
        let (mut parts, _) = d.parts();
        records::apply(&mut parts, &key, Some(&value)).unwrap();
    }
    assert_eq!(d.private.cached_agent_name(did), None);
    assert!(d.private.agent_names_unverified.contains(did));

    // Unchanged by the apply, so nothing to push back.
    let (parts, _) = d.parts();
    assert_eq!(records::project(&parts.view()).get(&key), Some(&value));
}
