//! Every record openvtc stores (config, account, persona and community
//! records, caches, the vetting book) or reads off the wire with a time in it
//! must still read what earlier releases wrote (with their previous date
//! library), and write the
//! same text back.
//!
//! Each fixture below is in that older form: `DateTime<Utc>` fields as RFC
//! 3339 with `Z` and 0, 3, 6 or 9 fractional digits, `NaiveDate` fields as
//! `YYYY-MM-DD`. Each test reads the fixture, checks the instant or day it
//! names, and checks that writing it back reproduces the time fields byte for
//! byte (and that a second read/write is stable).

use std::collections::BTreeMap;
use std::time::SystemTime;

use serde::{Serialize, de::DeserializeOwned};
use serde_json::{Value, json};

use crate::config::account::{
    CommunityRecord, CommunityStatus, CredentialResendAnswer, DecisionEvidence, KeyRef,
    PersonaRecord, RetiredCredential,
};
use crate::config::integrity::DegradedPersona;
use crate::config::secured_config::KeyInfoConfig;
use crate::vetting::applicant::{
    Application, GrantStatus, HeldStatement, OpenSession, OutboundRequest, SentCard,
    VetterEligibility,
};
use crate::vetting::binding::{KeyCheck, ResetState};
use crate::vetting::book::{
    HiddenDraw, HiddenEventState, HiddenRefusal, HiddenVetterState, KnownCommunity, OverQuota,
    VettedRecord, VetterGrant,
};
use crate::vetting::mode::ModeRead;
use crate::vetting::vetter::{DeskEntry, DeskSession, IssuedStatement, ReceivedCard, Withdrawal};

/// The stored form of an instant with nanoseconds, as earlier releases wrote it.
const NANOS: &str = "2026-12-16T07:12:27.050624300Z";
/// … with microseconds.
const MICROS: &str = "2026-12-16T07:12:27.050624Z";
/// … with milliseconds.
const MILLIS: &str = "2026-12-16T07:12:27.050Z";
/// … on a whole second.
const SECS: &str = "2026-12-16T07:12:27Z";
const PERSONA: &str = "6f1c1f5e-58a3-4a4e-9d8c-2b1f3a4c5d6e";

fn at(text: &str) -> SystemTime {
    affinidi_time::parse_rfc3339(text).unwrap()
}

fn day(text: &str) -> time::Date {
    crate::time_fmt::parse_date(text).unwrap()
}

/// Read `fixture` as `T`, write it back, and check every pointer in `paths`
/// holds the same JSON it did in the fixture. Returns the value read.
fn reads_old_form<T: Serialize + DeserializeOwned>(fixture: Value, paths: &[&str]) -> T {
    let value: T = serde_json::from_value(fixture.clone())
        .unwrap_or_else(|e| panic!("reads the form earlier releases wrote: {e}\n{fixture:#}"));
    let written = serde_json::to_value(&value).unwrap();
    for path in paths {
        assert_eq!(
            written.pointer(path),
            fixture.pointer(path),
            "{path} is written back as it was read"
        );
        assert!(written.pointer(path).is_some(), "{path} is written");
    }
    let again: T = serde_json::from_value(written.clone()).unwrap();
    assert_eq!(
        serde_json::to_value(&again).unwrap(),
        written,
        "a second round trip is stable"
    );
    value
}

#[test]
fn account_records_read_their_old_form() {
    let key: KeyRef = reads_old_form(
        json!({ "key_id": "k1", "purpose": "PersonaSigning", "created_at": NANOS }),
        &["/created_at"],
    );
    assert_eq!(key.created_at, at(NANOS));

    let persona: PersonaRecord = reads_old_form(
        json!({
            "persona_id": PERSONA,
            "did": "did:key:z6Mk",
            "did_document": null,
            "key_refs": [{ "key_id": "k1", "purpose": "PersonaSigning", "created_at": MICROS }],
            "mediator_did": null,
            "origin_context_id": "ctx",
            "created_at": MILLIS,
            "label": null
        }),
        &["/created_at", "/key_refs/0/created_at"],
    );
    assert_eq!(persona.created_at, at(MILLIS));
    assert_eq!(persona.key_refs[0].created_at, at(MICROS));

    let decision: DecisionEvidence =
        reads_old_form(json!({ "code": "x", "decided_at": SECS }), &["/decided_at"]);
    assert_eq!(decision.decided_at, Some(at(SECS)));
    let none: DecisionEvidence = reads_old_form(json!({ "code": "x" }), &["/code"]);
    assert_eq!(none.decided_at, None);

    let retired: RetiredCredential = reads_old_form(
        json!({ "kind": "vmc", "reason": "renewed", "retired_at": NANOS }),
        &["/retired_at"],
    );
    assert_eq!(retired.retired_at, at(NANOS));

    let queued: CredentialResendAnswer =
        reads_old_form(json!({ "answer": "queued", "at": MILLIS }), &["/at"]);
    assert_eq!(queued, CredentialResendAnswer::Queued { at: at(MILLIS) });
    let limited: CredentialResendAnswer = reads_old_form(
        json!({ "answer": "rateLimited", "retryAfter": SECS }),
        &["/retryAfter"],
    );
    assert_eq!(
        limited,
        CredentialResendAnswer::RateLimited {
            retry_after: Some(at(SECS))
        }
    );
    // Earlier releases wrote `null` for a `None`, and a record may lack the key.
    let null: CredentialResendAnswer = reads_old_form(
        json!({ "answer": "rateLimited", "retryAfter": null }),
        &["/retryAfter"],
    );
    assert_eq!(
        null,
        CredentialResendAnswer::RateLimited { retry_after: None }
    );
    let missing: CredentialResendAnswer =
        serde_json::from_value(json!({ "answer": "rateLimited" })).unwrap();
    assert_eq!(
        missing,
        CredentialResendAnswer::RateLimited { retry_after: None }
    );
}

#[test]
fn a_community_record_reads_its_old_form() {
    let record: CommunityRecord = reads_old_form(
        json!({
            "vtc_did": "did:webvh:Qm:vtc.example.com",
            "display_name": null,
            "sub_context_id": "ctx",
            "persona_ref": PERSONA,
            "status": { "state": "active" },
            "favourite": false,
            "archived": false,
            "acknowledged": true,
            "member_since": NANOS,
            "requested_at": MICROS,
            "receipt_at": MILLIS,
            "approved_at": SECS,
            "decision": { "decided_at": NANOS },
            "retired_credentials": [{ "kind": "vmc", "reason": "r", "retired_at": SECS }]
        }),
        &[
            "/member_since",
            "/requested_at",
            "/receipt_at",
            "/approved_at",
            "/decision/decided_at",
            "/retired_credentials/0/retired_at",
        ],
    );
    assert!(matches!(record.status, CommunityStatus::Active));
    assert_eq!(record.member_since, Some(at(NANOS)));
    assert_eq!(record.requested_at, Some(at(MICROS)));
    assert_eq!(record.receipt_at, Some(at(MILLIS)));
    assert_eq!(record.approved_at, Some(at(SECS)));

    // Absent and `null` optional instants both read as none, as before.
    let pending: CommunityRecord = serde_json::from_value(json!({
        "vtc_did": "did:webvh:Qm:vtc.example.com",
        "display_name": null,
        "sub_context_id": "ctx",
        "persona_ref": PERSONA,
        "status": { "state": "expired" },
        "member_since": null
    }))
    .unwrap();
    assert_eq!(pending.member_since, None);
    assert_eq!(pending.requested_at, None);
}

#[test]
fn config_records_read_their_old_form() {
    let key: KeyInfoConfig = reads_old_form(
        json!({
            "path": { "VtaManaged": { "key_id": "k1" } },
            "create_time": NANOS,
            "purpose": "PersonaSigning"
        }),
        &["/create_time"],
    );
    assert_eq!(key.create_time, at(NANOS));
    // The Unix epoch, the placeholder some records hold.
    let epoch: KeyInfoConfig = reads_old_form(
        json!({ "path": { "VtaManaged": { "key_id": "k1" } }, "create_time": "1970-01-01T00:00:00Z" }),
        &["/create_time"],
    );
    assert_eq!(epoch.create_time, SystemTime::UNIX_EPOCH);

    let degraded: DegradedPersona = reads_old_form(
        json!({
            "persona_id": PERSONA,
            "did": "did:key:z6Mk",
            "label": null,
            "created_at": MICROS,
            "reason": { "MissingKeyInfo": { "key_id": "k1" } }
        }),
        &["/created_at"],
    );
    assert_eq!(degraded.created_at, at(MICROS));
}

#[test]
fn local_records_read_their_old_form() {
    let task: crate::tasks::Task = reads_old_form(
        json!({ "id": "t1", "type_": "TrustPong", "created": NANOS }),
        &["/created"],
    );
    assert_eq!(task.created, at(NANOS));

    let relationship: crate::relationships::Relationship = reads_old_form(
        json!({
            "task_id": "t1",
            "our_did": "did:key:a",
            "remote_did": "did:key:b",
            "remote_p_did": "did:key:c",
            "created": MILLIS,
            "state": "Established"
        }),
        &["/created"],
    );
    assert_eq!(relationship.created, at(MILLIS));

    let log: crate::logs::LogMessage = reads_old_form(
        json!({ "created": MICROS, "type_": "Config", "message": "m" }),
        &["/created"],
    );
    assert_eq!(log.created, at(MICROS));

    let name: crate::agent_name::CachedAgentName = reads_old_form(
        json!({ "name": "example.com/@a", "checked_at": SECS }),
        &["/checked_at"],
    );
    assert_eq!(name.checked_at, at(SECS));

    let candidate: crate::rebuild_apply::KeyCandidate = reads_old_form(
        json!({ "key_id": "k1", "label": null, "key_type": "Signing", "created_at": NANOS }),
        &["/created_at"],
    );
    assert_eq!(candidate.created_at, at(NANOS));

    let seen: crate::operational::SeenDocuments = reads_old_form(
        json!({ "entries": { "did:key:issuer": { "doc-1": NANOS, "doc-2": SECS } } }),
        &[
            "/entries/did:key:issuer/doc-1",
            "/entries/did:key:issuer/doc-2",
        ],
    );
    let written = serde_json::to_value(&seen).unwrap();
    assert_eq!(written["entries"]["did:key:issuer"]["doc-1"], NANOS);
}

#[cfg(feature = "embedded-vta")]
#[test]
fn a_move_record_reads_its_old_form() {
    let record: crate::embedded_vta::MoveRecord = reads_old_form(
        json!({
            "phase": "retired",
            "vtaDid": "did:webvh:Qm:vta.example.com",
            "exportedAt": NANOS,
            "backupPath": "/tmp/backup.json",
            "backupSha256": "00"
        }),
        &["/exportedAt"],
    );
    assert_eq!(record.exported_at, at(NANOS));
}

#[test]
fn a_witness_record_reads_its_old_form() {
    let fixture = json!({
        "remotePDid": "did:key:p",
        "relationshipDid": "did:key:r",
        "witnessedAt": MILLIS,
        "sessionId": "s1",
        "credentialId": "vwc-1",
        "witness": "did:key:w",
        "vwcDigestMultibase": "z",
        "evidence": {}
    });
    let record: crate::witness::WitnessRecord = reads_old_form(fixture, &["/witnessedAt"]);
    assert_eq!(record.witnessed_at, at(MILLIS));
}

#[test]
fn vetter_desk_records_read_their_old_form() {
    let session: DeskSession = reads_old_form(
        json!({
            "id": "s1",
            "challenge": "c",
            "method": "inPerson",
            "required_claims": [],
            "expires_at": NANOS,
            "match_code": "AB12-CD34"
        }),
        &["/expires_at"],
    );
    assert_eq!(session.expires_at, at(NANOS));

    let card: ReceivedCard = reads_old_form(
        json!({ "digest_multibase": "z", "identity_commitment": "c", "received_at": MICROS }),
        &["/received_at"],
    );
    assert_eq!(card.received_at, at(MICROS));

    let entry: DeskEntry = reads_old_form(
        json!({
            "request_id": "r1",
            "request_document_id": "d1",
            "applicant": "did:key:a",
            "community": "did:webvh:Qm:vtc.example.com",
            "persona": PERSONA,
            "request": { "community": "did:webvh:Qm:vtc.example.com", "joinDid": "did:key:j" },
            "state": {
                "state": "declined",
                "at": SECS,
                "card": { "digest_multibase": "z", "identity_commitment": "c", "received_at": MILLIS }
            },
            "received_at": NANOS,
            "updated_at": MICROS
        }),
        &[
            "/received_at",
            "/updated_at",
            "/state/at",
            "/state/card/received_at",
        ],
    );
    assert_eq!(entry.received_at, at(NANOS));
    assert_eq!(entry.updated_at, at(MICROS));

    let issued: IssuedStatement = reads_old_form(
        json!({
            "id": "st1",
            "digest_multibase": "z",
            "applicant": "did:key:a",
            "community": "did:webvh:Qm:vtc.example.com",
            "persona": PERSONA,
            "method": "inPerson",
            "issued_at": NANOS,
            "valid_until": SECS,
            "withdrawal": { "document_id": "w1", "sent_at": MILLIS, "recorded_at": MICROS }
        }),
        &[
            "/issued_at",
            "/valid_until",
            "/withdrawal/sent_at",
            "/withdrawal/recorded_at",
        ],
    );
    assert_eq!(issued.issued_at, at(NANOS));
    assert_eq!(issued.valid_until, at(SECS));
    let withdrawal: Withdrawal = issued.withdrawal.unwrap();
    assert_eq!(withdrawal.recorded_at, Some(at(MICROS)));
}

#[test]
fn applicant_records_read_their_old_form() {
    let session: OpenSession = reads_old_form(
        json!({
            "id": "s1",
            "challenge": "c",
            "domain": "d",
            "method": "inPerson",
            "required_claims": [],
            "expires_at": NANOS,
            "match_code": "AB12-CD34"
        }),
        &["/expires_at"],
    );
    assert_eq!(session.expires_at, at(NANOS));

    let card: SentCard = reads_old_form(
        json!({ "id": "c1", "digest_multibase": "z", "identity_commitment": "c", "sent_at": SECS }),
        &["/sent_at"],
    );
    assert_eq!(card.sent_at, at(SECS));

    let eligibility: VetterEligibility = reads_old_form(
        json!({ "result": "shown", "valid_until": MILLIS }),
        &["/valid_until"],
    );
    assert_eq!(
        eligibility,
        VetterEligibility::Shown {
            credential_id: None,
            valid_until: at(MILLIS)
        }
    );
    let grant: GrantStatus = reads_old_form(
        json!({ "result": "unknown", "reason": "r", "checked_at": MICROS }),
        &["/checked_at"],
    );
    assert_eq!(
        grant,
        GrantStatus::Unknown {
            reason: "r".into(),
            checked_at: at(MICROS)
        }
    );

    let request: OutboundRequest = reads_old_form(
        json!({
            "document_id": "d1",
            "vetter": "did:key:v",
            "state": { "state": "sent" },
            "grant_status": { "result": "checking", "since": NANOS },
            "sent_at": SECS,
            "updated_at": MILLIS
        }),
        &["/sent_at", "/updated_at", "/grant_status/since"],
    );
    assert_eq!(request.sent_at, at(SECS));
    assert_eq!(request.updated_at, at(MILLIS));

    let held: HeldStatement = reads_old_form(
        json!({
            "id": "st1",
            "vetter": "did:key:v",
            "method": "inPerson",
            "declared_relationship": "none",
            "claims_verified": [],
            "identity_commitment": "c",
            "valid_from": SECS,
            "valid_until": NANOS,
            "received_at": MICROS,
            "credential": {}
        }),
        &["/valid_from", "/valid_until", "/received_at"],
    );
    assert_eq!(held.valid_from, at(SECS));
    assert_eq!(held.valid_until, at(NANOS));
    assert_eq!(held.received_at, at(MICROS));

    let application: Application = reads_old_form(
        json!({
            "id": "a1",
            "community": "did:webvh:Qm:vtc.example.com",
            "persona": PERSONA,
            "join_did": "did:key:j",
            "commitment_salt": "s",
            "created_at": NANOS
        }),
        &["/created_at"],
    );
    assert_eq!(application.created_at, at(NANOS));
}

#[test]
fn vetting_book_records_read_their_old_form() {
    let vetted: VettedRecord = reads_old_form(
        json!({ "community": "did:webvh:Qm:vtc.example.com", "closed_at": NANOS, "outcome": "declined" }),
        &["/closed_at"],
    );
    assert_eq!(vetted.closed_at, at(NANOS));

    let grant: VetterGrant = reads_old_form(
        json!({
            "community": "did:webvh:Qm:vtc.example.com",
            "persona": PERSONA,
            "valid_until": SECS,
            "received_at": MILLIS,
            "credential": {}
        }),
        &["/valid_until", "/received_at"],
    );
    assert_eq!(grant.valid_until, Some(at(SECS)));
    assert_eq!(grant.received_at, at(MILLIS));

    let over: OverQuota =
        reads_old_form(json!({ "label": "l", "asked": 3, "at": MICROS }), &["/at"]);
    assert_eq!(over.at, at(MICROS));
    let draw: HiddenDraw = reads_old_form(
        json!({ "label": "l", "tick": 1, "taken": 2, "at": SECS }),
        &["/at"],
    );
    assert_eq!(draw.at, at(SECS));
    let refusal: HiddenRefusal =
        reads_old_form(json!({ "what": "w", "code": "c", "at": NANOS }), &["/at"]);
    assert_eq!(refusal.at, at(NANOS));

    let event: HiddenEventState = reads_old_form(
        json!({
            "eventId": "e1",
            "tier": "t",
            "state": "open",
            "groupSize": 1,
            "groupFloor": 1,
            "closesAfter": "2026-10-04",
            "answeredAt": MILLIS
        }),
        &["/closesAfter", "/answeredAt"],
    );
    assert_eq!(event.closes_after, Some(day("2026-10-04")));
    assert_eq!(event.answered_at, at(MILLIS));

    let state: HiddenVetterState = reads_old_form(
        json!({
            "community": "did:webvh:Qm:vtc.example.com",
            "persona": PERSONA,
            "params": { "suite": "s", "helperKey": "h", "tokenKey": "t", "vetterLabels": [], "tokenLabels": [] },
            "lastDrawnAt": NANOS,
            "enrolledAt": { "2026-10": MICROS, "2026-11": SECS },
            "retryAt": MILLIS,
            "rekeyedAt": SECS,
            "enrolAskedAt": NANOS,
            "paramsReadAt": MICROS,
            "lastDraw": { "label": "l", "tick": 1, "taken": 2, "at": SECS },
            "events": [{
                "eventId": "e1", "tier": "t", "state": "open", "groupSize": 1, "groupFloor": 1,
                "answeredAt": NANOS
            }],
            "key": { "phase": { "step": "checking" }, "since": MILLIS, "askedAt": SECS,
                     "reset": { "resetAt": NANOS, "open": true } }
        }),
        &[
            "/lastDrawnAt",
            "/enrolledAt/2026-10",
            "/enrolledAt/2026-11",
            "/retryAt",
            "/rekeyedAt",
            "/enrolAskedAt",
            "/paramsReadAt",
            "/lastDraw/at",
            "/events/0/answeredAt",
            "/key/since",
            "/key/askedAt",
            "/key/reset/resetAt",
        ],
    );
    assert_eq!(state.last_drawn_at, Some(at(NANOS)));
    assert_eq!(
        state.enrolled_at,
        BTreeMap::from([
            ("2026-10".to_string(), at(MICROS)),
            ("2026-11".to_string(), at(SECS))
        ])
    );
    let key: KeyCheck = state.key.unwrap();
    assert_eq!(key.since, at(MILLIS));
    assert_eq!(key.asked_at, Some(at(SECS)));
    let reset: ResetState = key.reset.unwrap();
    assert_eq!(reset.reset_at, at(NANOS));

    let read: ModeRead =
        reads_old_form(json!({ "mode": "pcsZkp", "readAt": MICROS }), &["/readAt"]);
    assert_eq!(read.read_at, at(MICROS));

    let known: KnownCommunity = reads_old_form(
        json!({
            "community": "did:webvh:Qm:vtc.example.com",
            "fetched_at": NANOS,
            "vetter_mode": { "mode": "named", "readAt": SECS }
        }),
        &["/fetched_at", "/vetter_mode/readAt"],
    );
    assert_eq!(known.fetched_at, at(NANOS));
}

#[test]
fn hidden_vetting_wire_dates_read_their_old_form() {
    let offer: crate::vetting::hidden::HiddenEventOffer = reads_old_form(
        json!({ "eventId": "e1", "startDate": "2026-09-18", "endDate": "2026-10-04" }),
        &["/startDate", "/endDate"],
    );
    assert_eq!(offer.start_date, day("2026-09-18"));
    assert_eq!(offer.end_date, day("2026-10-04"));
}

#[test]
fn hidden_vetting_wire_bodies_read_their_old_form() {
    use crate::vetting::wire::pcs::{ChallengeResponse, EventModeResponse};

    let event: EventModeResponse = reads_old_form(
        json!({
            "eventId": "e1",
            "state": "open",
            "tier": "t",
            "window": { "startDate": "2026-09-18", "endDate": "2026-09-20" },
            "groupSize": 1,
            "groupFloor": 1,
            "closesAfter": "2026-10-04"
        }),
        &["/window/startDate", "/window/endDate", "/closesAfter"],
    );
    assert_eq!(event.window.start_date, day("2026-09-18"));
    assert_eq!(event.closes_after, Some(day("2026-10-04")));

    let challenge: ChallengeResponse = reads_old_form(
        json!({ "challenge": "c", "expiresAt": NANOS }),
        &["/expiresAt"],
    );
    assert_eq!(challenge.expires_at, at(NANOS));

    let meta: crate::vetting::pcs_vta::AttestationMeta = reads_old_form(
        json!({
            "community": "did:webvh:Qm:vtc.example.com",
            "requirementsDigest": "d",
            "method": "inPerson",
            "claimsVerified": [],
            "livenessConfirmed": true,
            "declaredRelationship": "none",
            "identityCommitment": "c",
            "cardDigestMultibase": "z",
            "validFrom": "2026-09-18",
            "validUntil": "2027-09-18",
            "tokenLabel": "token/2026-09",
            "tokenSerial": "1"
        }),
        &["/validFrom", "/validUntil"],
    );
    assert_eq!(meta.valid_from, day("2026-09-18"));
    assert_eq!(meta.valid_until, day("2027-09-18"));
}

#[test]
fn tickets_and_profile_state_read_their_old_form() {
    use crate::vetting::registry::ProfileState;

    let ticket: crate::vetting::tickets::Ticket = reads_old_form(
        json!({
            "id": "t1",
            "code": "c",
            "secret": "s",
            "community": "did:webvh:Qm:vtc.example.com",
            "persona": PERSONA,
            "uses_left": 1,
            "created_at": NANOS,
            "expires_at": SECS
        }),
        &["/created_at", "/expires_at"],
    );
    assert_eq!(ticket.created_at, at(NANOS));
    assert_eq!(ticket.expires_at, at(SECS));

    let sent: ProfileState =
        reads_old_form(json!({ "state": "sent", "sent_at": MICROS }), &["/sent_at"]);
    assert_eq!(
        sent,
        ProfileState::Sent {
            sent_at: at(MICROS)
        }
    );
    let stored: ProfileState = reads_old_form(
        json!({ "state": "stored", "listed": true, "updated_at": MILLIS }),
        &["/updated_at"],
    );
    assert_eq!(
        stored,
        ProfileState::Stored {
            listed: true,
            updated_at: at(MILLIS)
        }
    );
}

/// The engine's `PublishedConfig` carries event days as `YYYY-MM-DD`, as it did when they were
/// earlier releases' dates — not the `time` crate's default tuple form.
#[test]
fn published_hidden_parameters_carry_event_days_as_text() {
    let params: crate::vetting::hidden::HiddenParams = serde_json::from_value(json!({
        "suite": "s",
        "helperKey": "h",
        "tokenKey": "t",
        "vetterLabels": [],
        "tokenLabels": [],
        "events": [{ "eventId": "e1", "startDate": "2026-09-18", "endDate": "2026-09-20" }]
    }))
    .unwrap();
    let published = crate::vetting::pcs_vta::parameters(&params);
    assert_eq!(published["events"][0]["startDate"], "2026-09-18");
    assert_eq!(published["events"][0]["endDate"], "2026-09-20");
}
