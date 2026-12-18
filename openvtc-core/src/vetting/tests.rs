//! The whole exchange between an applicant and a vetter, message by message,
//! through the same [`super::inbound::handle`] the TUI's dispatch calls.
//!
//! Each party keeps its own book and account; the only thing that passes
//! between them is a DIDComm `Message`, built and signed the way the client
//! sends it. Nothing here touches a network: every DID is a `did:key`.

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_tdk::didcomm::Message;
use affinidi_tdk::secrets_resolver::secrets::Secret;
use dtg_credentials::DTGCredential;
use serde_json::{Value, json};
use std::time::{Duration, SystemTime};
use trust_tasks_rs::TrustTask;
use uuid::Uuid;
use vta_sdk::protocols::join_requests::manifest;

/// The `manifest/0.4` `#response` type a community answers with.
const MANIFEST_RESPONSE_TYPE: &str =
    <crate::specs::vtc::join_requests::manifest::v0_4::Response as trust_tasks_rs::Payload>::TYPE_URI;
use vta_sdk::protocols::vetting::{
    VETTED_PREDICATE, VETTER_ROLE, VETTING_DECLINE_TYPE, VETTING_REQUEST_ERR_INVALID_TICKET,
    VETTING_REQUEST_ERR_NOT_ELIGIBLE, VETTING_REQUEST_TYPE, VETTING_SESSION_TYPE,
    VETTING_VETTER_PROFILE_ERR_NOT_ELIGIBLE, VETTING_VETTER_RESEND_ERR_NOT_GRANTED, VettingMethod,
    VettingRelationship, VettingRequirements, decline, request, revoke_statement, session, vetters,
};
use vta_sdk::trust_task_proof::TrustTaskVmResolver;
use vta_sdk::vetting::card::sign_card;
use vta_sdk::vetting::statement::sign_statement;
use vta_sdk::vetting::status::StatusCheck;

use super::VettingBook;
use super::applicant::{
    ApplicantError, Application, ChosenFace, GrantStatus, NextStep, RequestDraft, RequestState,
    TicketUriError, VetterEligibility,
};
use super::book::{Knowledge, VetterPolicy};
use super::inbound::{Context, Handled, Notice, Reply, handle};
use super::queries::{CommunityAnswer, CommunityQuery, QueryKind};
use super::registry::{ProfileDraft, ProfileState};
use super::tickets::{DEFAULT_VALIDITY, Ticket};
use super::vetter::{Attestation, DeskState};
use super::wire::{
    self,
    tests::{did, secret},
};
use crate::config::account::{Account, CommunityRecord, PersonaId};
use crate::persona::disclosure::ReleasedClaim;

/// The community is a `did:key` too, so the role credentials it signs verify
/// offline. [`the_community_is_its_key`] holds the two together.
const COMMUNITY: &str = "did:key:z6MkkckEJvRiDoUSv2KFGPFuUoNjJbWTZUvWThqshF7g1u4p";
const COMMUNITY_SEED: u8 = 0xC0;
/// A `requirementsDigest` the published criterion accepts: base58btc, at least
/// 16 characters.
const DIGEST: &str = "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR";

/// A listing request with no filters at all.
fn unfiltered_list() -> vetters::list::v0_1::Payload {
    vetters::list::v0_1::Payload::try_from(vetters::list::v0_1::Payload::builder()).unwrap()
}

/// A spoken ticket in the published form — upper-case Crockford base32.
fn code_ticket(code: &str) -> request::v0_1::Ticket {
    request::v0_1::Ticket::ShortCodeTicket(
        request::v0_1::ShortCodeTicket::try_from(
            request::v0_1::ShortCodeTicket::builder().code(code),
        )
        .expect("a Crockford code"),
    )
}

/// A credential-issue's credential, verified as the dispatcher's off-loop job
/// verifies it; `None` for any other message.
async fn verified_delivery(
    message: &Message,
    sender: &str,
    resolver: &affinidi_did_resolver_cache_sdk::DIDCacheClient,
) -> Option<
    Result<
        crate::issued_credential::VerifiedIssuedCredential,
        crate::issued_credential::IssuedCredentialError,
    >,
> {
    if message.typ != vta_sdk::protocols::credential_exchange::ISSUE {
        return None;
    }
    crate::messaging::credential_in_issue(message)?;
    Some(
        crate::issued_credential::verify_issued_delivery(
            &message.body,
            sender,
            resolver,
            SystemTime::now(),
        )
        .await,
    )
}

/// A DID resolver. Every DID here is a `did:key`, which resolves locally.
async fn did_resolver() -> affinidi_did_resolver_cache_sdk::DIDCacheClient {
    affinidi_did_resolver_cache_sdk::DIDCacheClient::new(
        affinidi_did_resolver_cache_sdk::config::DIDCacheConfigBuilder::default().build(),
    )
    .await
    .expect("a DID resolver")
}

#[test]
fn the_community_is_its_key() {
    assert_eq!(did(&secret(COMMUNITY_SEED)), COMMUNITY);
}

/// A community role credential — a VAC conferring `role:<role>` in
/// `community`'s scope, `issuerScope` public, `maxAttenuation` 0 — signed by
/// `issuer`. `issuer` other than `community` is a forgery: authority in a scope
/// the signer does not govern.
fn role_vac(issuer: &Secret, community: &str, subject: &str, role: &str) -> DTGCredential {
    let now = SystemTime::now();
    DTGCredential::new_vac(
        did(issuer),
        dtg_credentials::IssuerScope::Public,
        subject.to_string(),
        community.to_string(),
        vec![vta_sdk::protocols::vetting::role_action(role)],
        now - Duration::from_mins(1),
        now + crate::time_fmt::days(365),
    )
    .unwrap()
    .with_max_attenuation(0)
    .unwrap()
    .with_id(wire::new_id())
}

/// A community role credential, signed by `issuer`.
async fn role_credential(issuer: &Secret, community: &str, subject: &str, role: &str) -> Value {
    let mut credential = role_vac(issuer, community, subject, role);
    credential.sign(issuer, None).await.unwrap();
    serde_json::to_value(&credential).unwrap()
}

/// `credential-exchange/issue` from `from`, as a community delivers.
/// `credential-exchange/issue` as a community pushes it: a Trust Task document
/// signed by `issuer` under `authentication`.
async fn delivery(credential: &Value, issuer: &Secret) -> Message {
    let document: TrustTask<Value> = serde_json::from_value(json!({
        "id": format!("urn:uuid:{}", wire::new_id()),
        "type": vta_sdk::protocols::credential_exchange::ISSUE,
        "issuer": did(issuer),
        "recipient": "did:key:zTheMember",
        "issuedAt": crate::time_fmt::rfc3339_secs(SystemTime::now()),
        "payload": { "credential_response": { "credential": credential } },
    }))
    .expect("an issue document");
    signed(document, issuer).await
}

/// Sign a reply the way `wire::send_reply` does: presentation first.
async fn signed_reply(reply: Reply, signer: &Secret) -> Message {
    let mut document = reply.document;
    if let Some(eligibility) = reply.eligibility {
        wire::attach_eligibility(&mut document, signer, eligibility)
            .await
            .unwrap();
    }
    signed(document, signer).await
}

struct Party {
    secret: Secret,
    did: String,
    persona: PersonaId,
    book: VettingBook,
    account: Account,
    seen: crate::operational::SeenDocuments,
}

impl Party {
    fn new(seed: u8) -> Self {
        let secret = secret(seed);
        Self {
            did: did(&secret),
            secret,
            persona: PersonaId::new(),
            book: VettingBook::default(),
            account: Account::default(),
            seen: crate::operational::SeenDocuments::default(),
        }
    }

    fn member_of(mut self, community: &str) -> Self {
        let mut record = CommunityRecord::new_pending(
            community.to_string(),
            None,
            "openvtc/test".to_string(),
            self.persona,
            Uuid::new_v4(),
            SystemTime::now(),
        );
        record.activate(SystemTime::now());
        self.account.add_membership(record);
        self
    }

    /// The community names this party a vetter, and delivers the credential.
    async fn named_vetter(&mut self) {
        let credential = role_credential(
            &secret(COMMUNITY_SEED),
            COMMUNITY,
            &self.did.clone(),
            VETTER_ROLE,
        )
        .await;
        let handled = self
            .receive(
                &delivery(&credential, &secret(COMMUNITY_SEED)).await,
                COMMUNITY,
            )
            .await;
        assert!(matches!(handled.notice, Some(Notice::VetterGranted { .. })));
    }

    async fn receive(&mut self, message: &Message, sender: &str) -> Handled {
        self.try_receive(message, sender)
            .await
            .expect("a vetting message is claimed")
    }

    /// [`Self::receive`] for a message the vetting handler may not claim at all.
    async fn try_receive(&mut self, message: &Message, sender: &str) -> Option<Handled> {
        let resolver = TrustTaskVmResolver::did_key_only();
        let did_resolver = did_resolver().await;
        // As the dispatcher does off the loop: a delivered credential is
        // verified before the handler sees it.
        let issued = verified_delivery(message, sender, &did_resolver).await;
        let ctx = Context {
            account: &self.account,
            resolver: &resolver,
            did_resolver: &did_resolver,
            issued_credential: issued.as_ref(),
            community_answer: None,
            recipient: Some((self.persona, &self.did)),
            now: SystemTime::now(),
        };
        handle(&mut self.book, &ctx, &mut self.seen, message, sender).await
    }

    /// [`Self::receive`], with the community answer already checked off the
    /// loop, as the dispatcher passes it.
    async fn receive_checked(
        &mut self,
        message: &Message,
        sender: &str,
        answer: &Result<
            crate::operational::VerifiedOperational,
            crate::operational::OperationalError,
        >,
    ) -> Handled {
        let resolver = TrustTaskVmResolver::did_key_only();
        let did_resolver = did_resolver().await;
        let ctx = Context {
            account: &self.account,
            resolver: &resolver,
            did_resolver: &did_resolver,
            issued_credential: None,
            community_answer: Some(answer),
            recipient: Some((self.persona, &self.did)),
            now: SystemTime::now(),
        };
        handle(&mut self.book, &ctx, &mut self.seen, message, sender)
            .await
            .expect("a vetting message is claimed")
    }

    fn application(&mut self) -> &mut super::applicant::Application {
        self.book
            .application_mut(COMMUNITY, self.persona)
            .expect("application started")
    }
}

async fn signed(mut document: TrustTask<Value>, signer: &Secret) -> Message {
    wire::sign(&mut document, signer).await.unwrap();
    wire::to_message(&document).unwrap()
}

fn requirements() -> VettingRequirements {
    serde_json::from_value(json!({
        "version": "0.1",
        "statementType": VETTED_PREDICATE,
        "minStatements": 1,
        "minByMethod": { "inPerson": 1 },
        "acceptedMethods": ["inPerson", "video"],
        "requiredClaims": ["name.legal"],
        "eligibleVetters": { "role": "vetter" }
    }))
    .unwrap()
}

/// The community's manifest body.
fn manifest_body() -> super::protocol::Manifest {
    manifest_with(Some(requirements()), None)
}

/// A manifest body carrying `vetting` and `branding`.
fn manifest_with(
    vetting: Option<VettingRequirements>,
    branding: Option<manifest::v0_4::CommunityBranding>,
) -> super::protocol::Manifest {
    let criterion = manifest::v0_4::Criterion::try_from(
        manifest::v0_4::Criterion::builder()
            .id("vetted")
            .presentation_definition(serde_json::Map::new())
            .vetting(vetting)
            .admission(manifest::v0_4::CriterionAdmission::Review)
            .requirements_digest(manifest::v0_4::DigestMultibase::try_from(DIGEST).unwrap()),
    )
    .unwrap();
    super::protocol::Manifest::try_from(
        super::protocol::Manifest::builder()
            .community_did(COMMUNITY)
            .criteria(vec![criterion])
            .branding(branding),
    )
    .unwrap()
}

/// `body`, a manifest the client keeps, as `manifest/0.4` carries it.
fn on_the_wire(body: impl serde::Serialize) -> Value {
    serde_json::to_value(body).unwrap()
}

/// A manifest payload as the wire carries it, with `vetting.ext` / `vetting.extCritical`
/// added to the criterion — the members a generated type drops, so the test has to build them
/// on the raw JSON exactly as a community would send them.
fn manifest_raw_with_ext(ext: Value, critical: Option<Value>) -> Value {
    let mut raw = on_the_wire(manifest_body());
    let vetting = raw["criteria"][0]["vetting"].as_object_mut().unwrap();
    vetting.insert("ext".into(), ext);
    if let Some(c) = critical {
        vetting.insert("extCritical".into(), c);
    }
    raw
}

/// Published parameters, as a community writes them. Nothing on the client decodes the keys —
/// the VTA's engine does — so placeholders stand in for them.
fn hidden_params() -> Value {
    json!({
        "suite": super::hidden::SUITE,
        "helperKey": "z3HeLperKey",
        "tokenKey": "z3TokenKey",
        "vetterLabels": ["vetter/2026-10"],
        "tokenLabels": ["token/2026-10"],
        "tickLength": "P3D"
    })
}

/// What the VTA reports for a vetter engine holding a credential under each of `periods`.
fn engine_enrolled(periods: &[&str]) -> super::pcs_vta::VetterView {
    super::pcs_vta::VetterView {
        id: "z3Vetter".into(),
        enrolled_labels: periods.iter().map(|p| format!("vetter/{p}")).collect(),
        ..Default::default()
    }
}

/// A vetter's schedule at `COMMUNITY` under `params`, its engine as `engine`.
fn hidden_vetter(
    persona: PersonaId,
    params: super::hidden::HiddenParams,
    engine: super::pcs_vta::VetterView,
) -> super::book::HiddenVetterState {
    let mut held = super::book::HiddenVetterState::new(COMMUNITY, persona, params);
    held.take_engine(engine);
    held
}

#[tokio::test]
async fn an_application_adopts_the_hidden_vetting_parameters_a_community_publishes() {
    let mut party = Party::new(1);
    party
        .book
        .start_application(COMMUNITY, party.persona, &party.did, SystemTime::now())
        .expect("an application starts");
    let raw = manifest_raw_with_ext(
        json!({ super::hidden::HIDDEN_VETTING_NS: hidden_params() }),
        Some(json!([super::hidden::HIDDEN_VETTING_NS])),
    );
    let changed = party
        .application()
        .adopt_manifest(&manifest_body(), &raw)
        .expect("the criterion is one this build implements");
    assert!(changed);
    let hidden = party
        .application()
        .hidden
        .clone()
        .expect("the parameters were adopted");
    let published = hidden_params();
    assert_eq!(hidden.helper_key, published["helperKey"].as_str().unwrap());
    assert_eq!(hidden.token_key, published["tokenKey"].as_str().unwrap());
    assert_eq!(hidden.vetter_labels, vec!["vetter/2026-10".to_string()]);
    // Adopting a hidden criterion owes this application an engine of its own at the VTA — its
    // key is what a vetter attests and what the proof is built from — and the loop asks for it.
    assert!(party.application().hidden_app_owed());
    assert!(
        party.application().hidden_id().is_none(),
        "not until the VTA has made it"
    );
    // The named members are adopted exactly as before.
    assert!(party.application().requirements.is_some());
}

/// The challenge a community issues reaches the application and is answered to whoever asked —
/// by the question's own id, so a join waiting on it resumes on its answer and no other. And it
/// binds one submission only: once a proof bound to it has gone out, the community has spent it,
/// so it is not kept for the next attempt.
#[tokio::test]
async fn a_challenge_is_answered_to_its_question_and_spent_by_the_submit_it_binds() {
    let mut applicant = Party::new(1);
    applicant
        .book
        .start_application(
            COMMUNITY,
            applicant.persona,
            &applicant.did,
            SystemTime::now(),
        )
        .expect("an application starts");
    let raw = manifest_raw_with_ext(
        json!({ super::hidden::HIDDEN_VETTING_NS: hidden_params() }),
        Some(json!([super::hidden::HIDDEN_VETTING_NS])),
    );
    applicant
        .application()
        .adopt_manifest(&manifest_body(), &raw)
        .expect("a hidden criterion");

    let request = wire::pcs_challenge_request(&applicant.did, COMMUNITY, None).unwrap();
    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::PcsChallenge));
    let issued = wire::pcs::ChallengeResponse {
        challenge: "c0ffee".into(),
        expires_at: SystemTime::now() + Duration::from_mins(15),
        ext: None,
    };
    let handled = applicant
        .receive(&community_answer(&request, &issued).await, COMMUNITY)
        .await;
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::Challenge { ref query, ref community })
            if *query == request.id && community == COMMUNITY
    ));
    assert!(matches!(
        handled.notice,
        Some(Notice::ChallengeIssued { .. })
    ));
    assert_eq!(
        applicant.application().hidden_challenge.as_deref(),
        Some("c0ffee")
    );

    // A submit that carried no proof spends nothing.
    assert!(!applicant.application().hidden_submission_sent());
    assert_eq!(
        applicant.application().hidden_challenge.as_deref(),
        Some("c0ffee")
    );
    // One that did spends the challenge with it.
    applicant
        .application()
        .set_hidden_submission(json!({ "challenge": "c0ffee" }));
    assert!(applicant.application().hidden_submission_sent());
    assert_eq!(applicant.application().hidden_challenge, None);
    assert_eq!(applicant.application().hidden_submission, None);
}

#[tokio::test]
async fn a_critical_namespace_this_build_cannot_honour_stops_the_application() {
    let mut party = Party::new(1);
    party
        .book
        .start_application(COMMUNITY, party.persona, &party.did, SystemTime::now())
        .expect("an application starts");
    let raw = manifest_raw_with_ext(
        json!({ "com.example.some-scheme": { "a": 1 } }),
        Some(json!(["com.example.some-scheme"])),
    );
    let err = party
        .application()
        .adopt_manifest(&manifest_body(), &raw)
        .expect_err("a marked namespace we do not implement must refuse");
    assert!(matches!(
        err,
        super::applicant::ApplicantError::Hidden(super::hidden::HiddenError::UnsupportedExtension(
            _
        ))
    ));
    // Nothing was adopted: the application does not carry on against requirements whose
    // meaning it could not honour.
    assert!(party.application().hidden.is_none());
    assert!(party.application().requirements.is_none());
}

#[tokio::test]
async fn an_unmarked_namespace_this_build_does_not_implement_is_ignored() {
    let mut party = Party::new(1);
    party
        .book
        .start_application(COMMUNITY, party.persona, &party.did, SystemTime::now())
        .expect("an application starts");
    let raw = manifest_raw_with_ext(json!({ "com.example.hint": { "a": 1 } }), None);
    party
        .application()
        .adopt_manifest(&manifest_body(), &raw)
        .expect("an unmarked namespace is advisory");
    assert!(party.application().hidden.is_none());
    assert!(party.application().requirements.is_some());
}

/// The community's manifest answer to `to`, as a VTC sends an operational
/// document: signed with its authentication key, addressed, dated.
async fn manifest_reply(to: &str) -> Message {
    signed_manifest(to, manifest_body()).await
}

/// `body` as the community's signed manifest answer to `to`.
async fn signed_manifest(to: &str, body: impl serde::Serialize) -> Message {
    let document = crate::operational::test_support::sign(
        json!({
            "id": wire::new_id(),
            "type": MANIFEST_RESPONSE_TYPE,
            "issuer": COMMUNITY,
            "recipient": to,
            "issuedAt": crate::time_fmt::rfc3339_offset(SystemTime::now()),
            "payload": on_the_wire(body),
        }),
        &secret(COMMUNITY_SEED),
    )
    .await;
    Message::build(wire::new_id(), MANIFEST_RESPONSE_TYPE.to_string(), document)
        .from(COMMUNITY.to_string())
        .thid(wire::new_id())
        .finalize()
}

/// An applicant with requirements in hand, and a vetter with a ticket for them.
async fn ready() -> (Party, Party, request::v0_1::Ticket) {
    let mut applicant = Party::new(1);
    let mut vetter = Party::new(2).member_of(COMMUNITY);
    vetter.named_vetter().await;
    let now = SystemTime::now();
    applicant
        .book
        .start_application(COMMUNITY, applicant.persona, &applicant.did, now)
        .unwrap();
    let handled = applicant
        .receive(&manifest_reply(&applicant.did.clone()).await, COMMUNITY)
        .await;
    assert!(matches!(
        handled.notice,
        Some(Notice::RequirementsUpdated { .. })
    ));
    let ticket = Ticket::issue(COMMUNITY, vetter.persona, vec![], 1, DEFAULT_VALIDITY, now);
    let presented = ticket.code_presentation().unwrap();
    vetter.book.tickets.push(ticket);
    (applicant, vetter, presented)
}

async fn request(applicant: &mut Party, vetter: &Party, ticket: request::v0_1::Ticket) -> Message {
    let id = wire::new_id();
    let vetter_did = vetter.did.clone();
    let body = applicant
        .application()
        .prepare_request(
            &id,
            &vetter_did,
            ticket,
            RequestDraft::default(),
            SystemTime::now(),
        )
        .unwrap();
    let doc = wire::document(VETTING_REQUEST_TYPE, &applicant.did, &vetter.did, id, &body).unwrap();
    signed(doc, &applicant.secret).await
}

/// Request, accept and open a session. Returns the vetter's request id and the
/// session document.
async fn in_session(applicant: &mut Party, vetter: &mut Party) -> (String, TrustTask<Value>) {
    let ticket = vetter.book.tickets[0].code_presentation().unwrap();
    let message = request(applicant, vetter, ticket).await;
    let handled = vetter.receive(&message, &applicant.did).await;
    let Some(Notice::RequestAccepted { request_id, .. }) = handled.notice.clone() else {
        panic!("the request is accepted");
    };
    let reply = handled.reply.expect("an accepted request is answered");
    assert!(
        reply.eligibility.is_some(),
        "a named vetter presents the grant"
    );
    let message = signed_reply(reply, &vetter.secret).await;
    let handled = applicant.receive(&message, &vetter.did).await;
    assert!(matches!(
        handled.notice,
        Some(Notice::VetterAccepted {
            shown_eligible: true,
            ..
        })
    ));
    let accepted = applicant.application().requests.last().unwrap().clone();
    assert!(matches!(
        accepted.eligibility,
        Some(VetterEligibility::Shown { .. })
    ));

    let session_id = wire::new_id();
    let body = vetter
        .book
        .open_session(
            &request_id,
            VettingMethod::InPerson,
            vec!["name.legal".into()],
            vec![],
            &session_id,
            SystemTime::now(),
        )
        .unwrap();
    let doc = wire::document(
        VETTING_SESSION_TYPE,
        &vetter.did,
        &applicant.did,
        session_id,
        &body,
    )
    .unwrap();
    // The statement cites this document by task digest, which leaves out the
    // proof — so the unsigned document digests the same as the signed one the
    // applicant receives.
    vetter
        .book
        .record_session_document(&request_id, serde_json::to_value(&doc).unwrap())
        .unwrap();
    (request_id, doc)
}

#[tokio::test]
async fn an_applicant_is_vetted_end_to_end() {
    let (mut applicant, mut vetter, _) = ready().await;
    let resolver = TrustTaskVmResolver::did_key_only();
    let (request_id, session_doc) = in_session(&mut applicant, &mut vetter).await;

    // The session reaches the applicant; both screens show the same code.
    let message = signed(session_doc.clone(), &vetter.secret).await;
    let handled = applicant.receive(&message, &vetter.did).await;
    let Some(Notice::SessionOpened {
        session_id,
        match_code,
        ..
    }) = handled.notice.clone()
    else {
        panic!("the session opens");
    };
    assert_eq!(
        Some(match_code.as_str()),
        vetter.book.desk_entry(&request_id).unwrap().match_code()
    );
    assert!(
        handled.notice.unwrap().task().is_some(),
        "the applicant must act"
    );

    // The applicant signs a card and sends it back.
    let draft = applicant
        .application()
        .card_draft(
            &session_id,
            vec![
                session::v0_1::VettingCardClaim::try_from(
                    session::v0_1::VettingCardClaim::builder()
                        .type_("name.legal")
                        .value(json!("Alice Example"))
                        .provenance("selfAsserted"),
                )
                .unwrap(),
            ],
            SystemTime::now(),
        )
        .unwrap();
    let card = sign_card(draft, &applicant.secret).await.unwrap();
    applicant
        .application()
        .record_card(&session_id, &card, &resolver, SystemTime::now())
        .await
        .unwrap();
    // The card travels as it was signed: its digest is what the statement names.
    let doc = wire::response(&session_doc, &json!({ "card": card })).unwrap();
    let message = signed(doc, &applicant.secret).await;
    let handled = vetter.receive(&message, &applicant.did).await;
    assert!(matches!(handled.notice, Some(Notice::CardReceived { .. })));

    // The vetter checks the person and attests.
    let draft = vetter
        .book
        .statement_draft(
            &request_id,
            &vetter.did,
            Attestation {
                method: VettingMethod::InPerson,
                document_classes: vec!["passport".into()],
                claims_verified: vec!["name.legal".into()],
                liveness_confirmed: true,
                declared_relationship: VettingRelationship::None,
                attestation_text_digest: None,
            },
            SystemTime::now(),
        )
        .unwrap();
    let statement = sign_statement(draft, &vetter.secret).await.unwrap();
    let issued = vetter
        .book
        .record_statement(&request_id, &statement, &resolver, SystemTime::now())
        .await
        .unwrap();
    assert!(matches!(
        vetter.book.desk_entry(&request_id).unwrap().state,
        DeskState::Attested { .. }
    ));

    // The statement reaches the applicant, who now meets the requirements.
    let message = wire::credential_delivery(
        &vetter.did,
        &applicant.did,
        &statement,
        &session_id,
        &vetter.secret,
    )
    .await
    .unwrap();
    let handled = applicant.receive(&message, &vetter.did).await;
    assert!(matches!(
        handled.notice,
        Some(Notice::StatementReceived { .. })
    ));
    let application = applicant.application();
    assert!(
        application
            .checklist(SystemTime::now())
            .unwrap()
            .satisfied()
    );
    assert_eq!(
        application.presentable_statements(SystemTime::now()).len(),
        1
    );
    assert!(
        application
            .join_extensions()
            .get("requirementsDigest")
            .is_none(),
        "the submit names the criterion itself, not in extensions"
    );

    // Later, the vetter withdraws it.
    let notice_id = wire::new_id();
    let (body, _) = vetter
        .book
        .withdrawal(
            &issued.id,
            Some(revoke_statement::v0_1::PayloadReason::Mistake),
            &notice_id,
            SystemTime::now(),
        )
        .unwrap();
    assert_eq!(
        body.statement_digest_multibase.as_str(),
        issued.digest_multibase
    );
    assert!(
        vetter
            .book
            .on_withdrawal_recorded(COMMUNITY, &notice_id, SystemTime::now())
            .is_some()
    );
}

/// What the face released, as the disclosure reports it.
fn released(name: Option<&str>) -> Vec<ReleasedClaim> {
    vec![
        ReleasedClaim {
            claim_type: "name.legal".into(),
            value: name.map(|n| json!(n)),
            provenance: Some("selfAsserted".into()),
            stale: false,
        },
        ReleasedClaim {
            claim_type: "email.work".into(),
            value: Some(json!("alice@example.com")),
            provenance: Some("selfAsserted".into()),
            stale: false,
        },
    ]
}

/// A card's identity comes from the persona's face, and every later card has
/// to show what the first one did.
#[tokio::test]
async fn cards_come_from_the_face_and_keep_showing_the_same_identity() {
    let (mut applicant, mut vetter, _) = ready().await;
    let resolver = TrustTaskVmResolver::did_key_only();
    let (_, session_doc) = in_session(&mut applicant, &mut vetter).await;
    let message = signed(session_doc, &vetter.secret).await;
    let handled = applicant.receive(&message, &vetter.did).await;
    let Some(Notice::SessionOpened { session_id, .. }) = handled.notice else {
        panic!("the session opens");
    };
    let signer = applicant.secret.clone();
    let app = applicant.application();
    assert_eq!(app.requested_claims(&session_id), vec!["name.legal"]);

    // Only the session's claim types go on the card, and each needs a value a
    // vetter can read.
    let claims = app
        .card_claims(&session_id, &released(Some("Alice Example")))
        .unwrap();
    assert_eq!(claims.len(), 1);
    assert_eq!(claims[0].value, json!("Alice Example"));
    assert!(matches!(
        app.card_claims(&session_id, &released(None)),
        Err(ApplicantError::ValueWithheld(t)) if t == "name.legal"
    ));
    assert!(matches!(
        app.card_claims(&session_id, &[]),
        Err(ApplicantError::MissingClaim(_))
    ));

    let draft = app
        .card_draft(&session_id, claims.clone(), SystemTime::now())
        .unwrap();
    let card = sign_card(draft, &signer).await.unwrap();
    let sent = app
        .record_card(&session_id, &card, &resolver, SystemTime::now())
        .await
        .unwrap();
    app.record_sent_card(&session_id, sent, &claims, SystemTime::now())
        .unwrap();
    // The generated card claim has no `PartialEq`; what was kept is compared as
    // what it serialises to.
    assert_eq!(
        serde_json::to_value(&app.identity_claims).unwrap(),
        serde_json::to_value(&claims).unwrap()
    );

    // The face has changed since: the next card is refused before it is signed.
    assert!(matches!(
        app.card_claims(&session_id, &released(Some("Alicia Example"))),
        Err(ApplicantError::IdentityChanged(t)) if t == "name.legal"
    ));
}

#[tokio::test]
async fn without_a_ticket_there_is_no_answer_at_all() {
    let (mut applicant, mut vetter, _) = ready().await;
    let message = request(&mut applicant, &vetter, code_ticket("0000-0000")).await;
    let handled = vetter.receive(&message, &applicant.did).await;
    assert!(handled.reply.is_none() && handled.notice.is_none());
    assert!(vetter.book.desk.is_empty());
}

#[tokio::test]
async fn a_bad_scanned_ticket_is_refused_and_the_applicant_hears_why() {
    let (mut applicant, mut vetter, _) = ready().await;
    let ticket_id = vetter.book.tickets[0].id.clone();
    let scanned = request::v0_1::Ticket::QrTicket(
        request::v0_1::QrTicket::try_from(
            request::v0_1::QrTicket::builder()
                .ticket_id(ticket_id)
                .secret("A".repeat(43)),
        )
        .unwrap(),
    );
    let message = request(&mut applicant, &vetter, scanned).await;
    let handled = vetter.receive(&message, &applicant.did).await;
    let reply = handled.reply.expect("a scanned ticket is answered");
    assert_eq!(
        reply.document.payload["code"],
        VETTING_REQUEST_ERR_INVALID_TICKET
    );
    // The vetter hears about it too. A refusal that left nothing on their side
    // would show the one person who can issue a fresh ticket an empty desk and
    // no way to find out that anybody had tried.
    let Some(Notice::RequestRefused {
        applicant: who,
        code,
    }) = handled.notice
    else {
        panic!("the vetter is told a request was turned away");
    };
    assert_eq!(who, applicant.did);
    assert_eq!(code, VETTING_REQUEST_ERR_INVALID_TICKET);

    let message = signed(reply.document, &vetter.secret).await;
    let handled = applicant.receive(&message, &vetter.did).await;
    let refused = handled.notice.expect("the applicant is told");
    assert!(matches!(refused, Notice::VetterRefused { .. }));
    // In words, not just the wire code: "vetting/request:invalidTicket" under
    // a vetter's name reads as a fault in the software rather than as a ticket
    // that needs replacing.
    let said = refused.describe();
    assert!(said.contains(VETTING_REQUEST_ERR_INVALID_TICKET), "{said}");
    assert!(said.contains("Ask them for a fresh one"), "{said}");
    assert!(matches!(
        applicant.application().requests[0].state,
        RequestState::Refused { .. }
    ));
}

#[tokio::test]
async fn someone_who_is_not_a_member_cannot_vet() {
    let (mut applicant, _, _) = ready().await;
    let mut outsider = Party::new(3);
    let ticket = Ticket::issue(
        COMMUNITY,
        outsider.persona,
        vec![],
        1,
        DEFAULT_VALIDITY,
        SystemTime::now(),
    );
    let presented = ticket.code_presentation().unwrap();
    outsider.book.tickets.push(ticket);
    let message = request(&mut applicant, &outsider, presented).await;
    let handled = outsider.receive(&message, &applicant.did).await;
    assert_eq!(
        handled.reply.unwrap().document.payload["code"],
        VETTING_REQUEST_ERR_NOT_ELIGIBLE
    );
}

/// A vetter grant is taken only from the community's signed delivery. The
/// same grant, correctly signed by the community, in a bare `issue` body —
/// the shape a VTC sent before every `issue` was a document — makes nobody a
/// vetter.
#[tokio::test]
async fn a_bare_vetter_grant_delivery_is_refused() {
    let mut member = Party::new(6).member_of(COMMUNITY);
    let credential = role_credential(
        &secret(COMMUNITY_SEED),
        COMMUNITY,
        &member.did.clone(),
        VETTER_ROLE,
    )
    .await;
    let bare = Message::build(
        wire::new_id(),
        vta_sdk::protocols::credential_exchange::ISSUE.to_string(),
        json!({ "credential_response": { "credential": credential } }),
    )
    .from(COMMUNITY.to_string())
    .finalize();
    let resolver = TrustTaskVmResolver::did_key_only();
    let did_resolver = did_resolver().await;
    let ctx = Context {
        account: &member.account,
        resolver: &resolver,
        did_resolver: &did_resolver,
        issued_credential: None,
        community_answer: None,
        recipient: Some((member.persona, &member.did)),
        now: SystemTime::now(),
    };
    let handled = handle(
        &mut member.book,
        &ctx,
        &mut crate::operational::SeenDocuments::default(),
        &bare,
        COMMUNITY,
    )
    .await;
    assert!(
        handled.is_none_or(|h| h.notice.is_none()),
        "a bare delivery grants nothing"
    );
    assert!(member.book.vetter_grants.is_empty());
}

/// And a signed delivery by anyone but the community is refused before the
/// grant inside is looked at, even when the grant itself is the community's.
#[tokio::test]
async fn a_vetter_grant_relayed_by_another_party_is_refused() {
    let mut member = Party::new(7).member_of(COMMUNITY);
    let credential = role_credential(
        &secret(COMMUNITY_SEED),
        COMMUNITY,
        &member.did.clone(),
        VETTER_ROLE,
    )
    .await;
    let relay = secret(0xD7);
    let handled = member
        .receive(&delivery(&credential, &relay).await, &did(&relay))
        .await;
    assert!(handled.notice.is_none() && member.book.vetter_grants.is_empty());
}

/// Membership is not enough: the community has to have named the member a
/// vetter, or requests are refused before anything is recorded.
#[tokio::test]
async fn a_member_the_community_has_not_named_cannot_vet() {
    let (mut applicant, _, _) = ready().await;
    let mut member = Party::new(4).member_of(COMMUNITY);
    let ticket = Ticket::issue(
        COMMUNITY,
        member.persona,
        vec![],
        1,
        DEFAULT_VALIDITY,
        SystemTime::now(),
    );
    let presented = ticket.code_presentation().unwrap();
    member.book.tickets.push(ticket);
    let message = request(&mut applicant, &member, presented).await;
    let handled = member.receive(&message, &applicant.did).await;
    assert_eq!(
        handled.reply.unwrap().document.payload["code"],
        VETTING_REQUEST_ERR_NOT_ELIGIBLE
    );
    assert!(member.book.desk.is_empty());
}

/// Only the community a grant names can deliver it, and only to the persona
/// it names. A member's ordinary role credential is left for the join handler,
/// so it keeps its place.
#[tokio::test]
async fn a_vetter_grant_is_kept_only_from_its_community() {
    let mut member = Party::new(5).member_of(COMMUNITY);
    let impostor = secret(0xC1);
    // Authority in a scope the signer does not govern is not a community role
    // credential at all, so the vetting handler does not even claim it.
    let forged = role_credential(&impostor, COMMUNITY, &member.did.clone(), VETTER_ROLE).await;
    let handled = member
        .try_receive(&delivery(&forged, &impostor).await, &did(&impostor))
        .await;
    assert!(handled.is_none_or(|h| h.notice.is_none()) && member.book.vetter_grants.is_empty());

    let for_someone_else = role_credential(
        &secret(COMMUNITY_SEED),
        COMMUNITY,
        "did:key:zSomeoneElse",
        VETTER_ROLE,
    )
    .await;
    let handled = member
        .receive(
            &delivery(&for_someone_else, &secret(COMMUNITY_SEED)).await,
            COMMUNITY,
        )
        .await;
    assert!(member.book.vetter_grants.is_empty());
    assert!(
        matches!(&handled.notice, Some(Notice::GrantRefused { reason, .. }) if reason.contains("different identity")),
        "{:?}",
        handled.notice
    );

    let ordinary = role_credential(
        &secret(COMMUNITY_SEED),
        COMMUNITY,
        &member.did.clone(),
        "member",
    )
    .await;
    let resolver = TrustTaskVmResolver::did_key_only();
    let did_resolver = did_resolver().await;
    let issued: Option<
        Result<
            crate::issued_credential::VerifiedIssuedCredential,
            crate::issued_credential::IssuedCredentialError,
        >,
    > = None;
    let ctx = Context {
        account: &member.account,
        resolver: &resolver,
        did_resolver: &did_resolver,
        issued_credential: issued.as_ref(),
        community_answer: None,
        recipient: Some((member.persona, &member.did)),
        now: SystemTime::now(),
    };
    assert!(
        handle(
            &mut member.book,
            &ctx,
            &mut crate::operational::SeenDocuments::default(),
            &delivery(&ordinary, &secret(COMMUNITY_SEED)).await,
            COMMUNITY
        )
        .await
        .is_none(),
        "an ordinary role credential is not vetting's"
    );

    member.named_vetter().await;
    assert!(
        member
            .book
            .vetter_grant(COMMUNITY, member.persona, SystemTime::now())
            .is_some()
    );
}

/// An acceptance that shows nothing is still an acceptance — the check is
/// advisory — but the applicant is told.
#[tokio::test]
async fn an_acceptance_without_a_grant_shown_is_recorded_as_such() {
    let (mut applicant, mut vetter, ticket) = ready().await;
    let message = request(&mut applicant, &vetter, ticket).await;
    let handled = vetter.receive(&message, &applicant.did).await;
    let mut reply = handled.reply.unwrap();
    reply.eligibility = None;
    let message = signed_reply(reply, &vetter.secret).await;
    let handled = applicant.receive(&message, &vetter.did).await;
    assert!(matches!(
        handled.notice,
        Some(Notice::VetterAccepted {
            shown_eligible: false,
            ..
        })
    ));
    assert_eq!(
        applicant.application().requests[0].eligibility,
        Some(VetterEligibility::NotShown)
    );
}

#[tokio::test]
async fn a_vetter_can_decline_without_a_reason() {
    let (mut applicant, mut vetter, _) = ready().await;
    let (request_id, _) = in_session(&mut applicant, &mut vetter).await;
    let body = vetter
        .book
        .decline(
            &request_id,
            Some(decline::v0_1::PayloadCode::NotComfortable),
            None,
            SystemTime::now(),
        )
        .unwrap();
    let doc = wire::document(
        VETTING_DECLINE_TYPE,
        &vetter.did,
        &applicant.did,
        wire::new_id(),
        &body,
    )
    .unwrap();
    let message = signed(doc, &vetter.secret).await;
    let handled = applicant.receive(&message, &vetter.did).await;
    assert!(matches!(handled.notice, Some(Notice::Declined { .. })));
    assert!(
        applicant
            .application()
            .checklist(SystemTime::now())
            .is_some()
    );
}

#[tokio::test]
async fn a_membership_credential_is_left_for_the_join_handler() {
    let mut applicant = Party::new(1);
    let vmc = json!({ "credential_response": { "credential": {
        "type": ["VerifiableCredential", "MembershipCredential"],
        "issuer": COMMUNITY
    } } });
    let message = Message::build(
        wire::new_id(),
        vta_sdk::protocols::credential_exchange::ISSUE.to_string(),
        vmc,
    )
    .from(COMMUNITY.to_string())
    .finalize();
    let resolver = TrustTaskVmResolver::did_key_only();
    let did_resolver = did_resolver().await;
    let issued: Option<
        Result<
            crate::issued_credential::VerifiedIssuedCredential,
            crate::issued_credential::IssuedCredentialError,
        >,
    > = None;
    let ctx = Context {
        account: &applicant.account,
        resolver: &resolver,
        did_resolver: &did_resolver,
        issued_credential: issued.as_ref(),
        community_answer: None,
        recipient: Some((applicant.persona, &applicant.did)),
        now: SystemTime::now(),
    };
    assert!(
        handle(
            &mut applicant.book,
            &ctx,
            &mut crate::operational::SeenDocuments::default(),
            &message,
            COMMUNITY
        )
        .await
        .is_none()
    );
}

#[tokio::test]
async fn a_vetter_asks_for_the_claims_the_community_requires() {
    let mut vetter = Party::new(2).member_of(COMMUNITY);
    assert_eq!(
        vetter.book.required_claims_for(COMMUNITY, None),
        (vec!["name.legal".to_string()], false),
        "without the manifest, the fallback — and it says so"
    );
    let handled = vetter
        .receive(&manifest_reply(&vetter.did.clone()).await, COMMUNITY)
        .await;
    assert!(handled.changed, "the criteria are remembered");
    let (claims, known) = vetter.book.required_claims_for(COMMUNITY, Some(DIGEST));
    assert!(known);
    assert_eq!(
        claims,
        requirements()
            .required_claims
            .iter()
            .flatten()
            .map(|c| c.as_str().to_string())
            .collect::<Vec<_>>()
    );
    assert!(
        !vetter
            .receive(&manifest_reply(&vetter.did.clone()).await, COMMUNITY)
            .await
            .changed,
        "the same manifest again changes nothing"
    );
}

#[tokio::test]
async fn the_communitys_decision_sla_is_known_once_its_manifest_is() {
    let (applicant, _, _) = ready().await;
    let persona = applicant.persona;
    assert_eq!(applicant.book.decision_sla(COMMUNITY, persona), None);

    let mut with_sla = Party::new(4);
    with_sla
        .book
        .start_application(
            COMMUNITY,
            with_sla.persona,
            &with_sla.did,
            SystemTime::now(),
        )
        .unwrap();
    let mut requirements = requirements();
    requirements.decision_sla = Some("P21D".try_into().unwrap());
    let body = manifest_with(Some(requirements), None);
    let reply = signed_manifest(&with_sla.did.clone(), body).await;
    with_sla.receive(&reply, COMMUNITY).await;
    assert_eq!(
        with_sla.book.decision_sla(COMMUNITY, with_sla.persona),
        Some(crate::time_fmt::days(21))
    );
}

// ----------------------------------------------------------------------------
// Questions put to the community: the vetter registry, resends, the manifest
// ----------------------------------------------------------------------------

/// The community's answer to `request`, as its dispatcher sends it: unsigned
/// (transport authenticates it) and threaded on the request.
/// The community answering `request`, signed as a VTC signs its success
/// responses.
async fn community_answer<P: serde::Serialize>(request: &TrustTask<Value>, payload: &P) -> Message {
    let document = wire::response(request, payload).unwrap();
    let mut message = wire::to_message(&document).unwrap();
    message.body = crate::operational::test_support::sign(
        serde_json::to_value(&document).unwrap(),
        &secret(COMMUNITY_SEED),
    )
    .await;
    message
}

/// The community refusing `request` with `code`.
fn community_refusal(request: &TrustTask<Value>, code: &str) -> Message {
    wire::to_message(&wire::refusal(request, code, Some("because")).unwrap()).unwrap()
}

fn asked(request: &TrustTask<Value>, persona: PersonaId, kind: QueryKind) -> CommunityQuery {
    CommunityQuery {
        document_id: request.id.clone(),
        community: COMMUNITY.into(),
        persona,
        kind,
        sent_at: SystemTime::now(),
    }
}

fn listed_vetter() -> vetters::list::v0_1::ListedVetter {
    serde_json::from_value(json!({
        "vetterDid": "did:key:zCarol",
        "displayName": "Carol",
        "languages": ["en", "cs"],
        "location": { "country": "CZ", "city": "Prague" },
        "methods": ["inPerson", "video"],
        "acceptsDocumentation": ["passport"],
        "contactHint": "find me at the LPC vetting desk",
        "events": [{ "name": "LPC", "startDate": "2026-10-05", "endDate": "2026-10-07" }],
        "grantValidUntil": "2027-09-01T00:00:00Z",
        "updatedAt": "2026-09-01T00:00:00Z"
    }))
    .unwrap()
}

#[tokio::test]
async fn a_vetter_publishes_a_profile_and_hears_the_communitys_answer() {
    let mut vetter = Party::new(2).member_of(COMMUNITY);
    vetter.named_vetter().await;
    let now = SystemTime::now();
    let mut draft = ProfileDraft::new(&VetterPolicy::default());
    draft.listed = true;
    draft.languages = "en, cs".into();
    let body = draft.to_body().unwrap();

    // What the community receives is signed by the vetter, with the
    // authentication key and proofPurpose (trust-tasks 0.23: `proof`
    // REQUIRED, and this is the vetter acting on their own standing, not a
    // claim to be held to later — the same purpose a personhood challenge or
    // assertion is signed with), and opens as a profile.
    let mut request = wire::vetter_profile_request(&vetter.did, COMMUNITY, &body).unwrap();
    wire::sign(&mut request, &vetter.secret).await.unwrap();
    assert_eq!(
        request
            .proof
            .as_ref()
            .unwrap()
            .as_single()
            .unwrap()
            .proof_purpose,
        "authentication"
    );
    // It travels in the binding envelope; the community takes that off first.
    let sent = wire::to_message(&request).unwrap();
    assert_eq!(sent.typ, crate::capabilities::TRUST_TASK_ENVELOPE_TYPE);
    let opened: wire::Opened<vetters::profile::v0_1::Payload> = wire::open(
        &crate::didcomm::open_didcomm_envelope(&sent).unwrap(),
        &vetter.did,
        &TrustTaskVmResolver::did_key_only(),
    )
    .await
    .unwrap();
    // The generated payload has no `PartialEq`; what was sent is compared as
    // what it serialises to.
    assert_eq!(
        serde_json::to_value(&opened.payload).unwrap(),
        serde_json::to_value(&body).unwrap()
    );

    vetter
        .book
        .record_profile_sent(COMMUNITY, vetter.persona, &body, now);
    vetter
        .book
        .ask(asked(&request, vetter.persona, QueryKind::VetterProfile));
    let stored = vetters::profile::v0_1::Response::try_from(
        vetters::profile::v0_1::Response::builder()
            .listed(true)
            .updated_at(crate::time_fmt::timestamp(now).unwrap()),
    )
    .unwrap();
    let handled = vetter
        .receive(&community_answer(&request, &stored).await, COMMUNITY)
        .await;
    assert!(handled.changed, "the stored state is kept");
    assert!(matches!(
        handled.notice,
        Some(Notice::ProfilePublished { listed: true, .. })
    ));
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::ProfileStored { listed: true, .. })
    ));
    assert!(matches!(
        vetter
            .book
            .vetter_profile(COMMUNITY, vetter.persona)
            .unwrap()
            .state,
        ProfileState::Stored { listed: true, .. }
    ));

    // Published again, and refused: the community no longer counts the grant.
    let request = wire::vetter_profile_request(&vetter.did, COMMUNITY, &body).unwrap();
    vetter
        .book
        .record_profile_sent(COMMUNITY, vetter.persona, &body, now);
    vetter
        .book
        .ask(asked(&request, vetter.persona, QueryKind::VetterProfile));
    let handled = vetter
        .receive(
            &community_refusal(&request, VETTING_VETTER_PROFILE_ERR_NOT_ELIGIBLE),
            COMMUNITY,
        )
        .await;
    assert!(matches!(
        &handled.answer,
        Some(CommunityAnswer::Refused { kind: QueryKind::VetterProfile, code, .. })
            if code == VETTING_VETTER_PROFILE_ERR_NOT_ELIGIBLE
    ));
    let notice = handled.notice.expect("a refusal is explained");
    assert!(notice.describe().contains("live vetter credential"));
    assert!(matches!(
        vetter
            .book
            .vetter_profile(COMMUNITY, vetter.persona)
            .unwrap()
            .state,
        ProfileState::Refused { .. }
    ));
}

#[tokio::test]
async fn the_directory_answers_only_what_was_asked() {
    let mut applicant = Party::new(1);
    let page = vetters::list::v0_1::Response::try_from(
        vetters::list::v0_1::Response::builder()
            .vetters(vec![listed_vetter()])
            .next_cursor(Some(
                vetters::list::v0_1::ResponseNextCursor::try_from("page-2").unwrap(),
            )),
    )
    .unwrap();
    let request = wire::vetter_list_request(&applicant.did, COMMUNITY, &unfiltered_list()).unwrap();

    // Nobody asked: the page answers nothing.
    let handled = applicant
        .receive(&community_answer(&request, &page).await, COMMUNITY)
        .await;
    assert!(handled.answer.is_none());

    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::VetterList));
    // Another community cannot answer our question.
    let handled = applicant
        .receive(
            &community_answer(&request, &page).await,
            "did:key:zElsewhere",
        )
        .await;
    assert!(handled.answer.is_none());

    let handled = applicant
        .receive(&community_answer(&request, &page).await, COMMUNITY)
        .await;
    let Some(CommunityAnswer::Vetters {
        query, page: got, ..
    }) = handled.answer
    else {
        panic!("the page is handed to whoever asked");
    };
    assert_eq!(query, request.id);
    assert_eq!(
        serde_json::to_value(&got).unwrap(),
        serde_json::to_value(&page).unwrap()
    );
    assert!(!handled.changed, "a directory page is never saved");

    // Refused: the community would not answer this caller.
    let request = wire::vetter_list_request(&applicant.did, COMMUNITY, &unfiltered_list()).unwrap();
    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::VetterList));
    let handled = applicant
        .receive(&community_refusal(&request, "permissionDenied"), COMMUNITY)
        .await;
    assert!(matches!(
        &handled.answer,
        Some(CommunityAnswer::Refused { kind: QueryKind::VetterList, code, .. })
            if code == "permissionDenied"
    ));

    // An error that answers nothing we asked is left for the join handler.
    let stray = wire::vetter_list_request(&applicant.did, COMMUNITY, &unfiltered_list()).unwrap();
    let resolver = TrustTaskVmResolver::did_key_only();
    let did_resolver = did_resolver().await;
    let issued: Option<
        Result<
            crate::issued_credential::VerifiedIssuedCredential,
            crate::issued_credential::IssuedCredentialError,
        >,
    > = None;
    let ctx = Context {
        account: &applicant.account,
        resolver: &resolver,
        did_resolver: &did_resolver,
        issued_credential: issued.as_ref(),
        community_answer: None,
        recipient: Some((applicant.persona, &applicant.did)),
        now: SystemTime::now(),
    };
    assert!(
        handle(
            &mut applicant.book,
            &ctx,
            &mut crate::operational::SeenDocuments::default(),
            &community_refusal(&stray, "permissionDenied"),
            COMMUNITY
        )
        .await
        .is_none()
    );

    // An answer this client cannot read says so, rather than timing out.
    let request = wire::vetter_list_request(&applicant.did, COMMUNITY, &unfiltered_list()).unwrap();
    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::VetterList));
    let handled = applicant
        .receive(
            &community_answer(&request, &json!({ "vetters": "not a list" })).await,
            COMMUNITY,
        )
        .await;
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::Unreadable {
            kind: QueryKind::VetterList,
            ..
        })
    ));
    assert!(applicant.book.queries.is_empty());
}

/// `message` as a community that follows the DIDComm binding (§5) sends it:
/// typed as the envelope, with the same document as the body.
fn enveloped(message: &Message) -> Message {
    let mut enveloped = message.clone();
    enveloped.typ = crate::capabilities::TRUST_TASK_ENVELOPE_TYPE.to_string();
    enveloped
}

/// A community answers in the response document's own type today and in the
/// binding envelope once it follows §5 fully (the follow-up to VTI #1687). Both
/// must reach the same handler, or the switch silently drops every answer.
#[tokio::test]
async fn a_community_answer_is_read_in_either_carriage() {
    let mut applicant = Party::new(1);
    let page = vetters::list::v0_1::Response::try_from(
        vetters::list::v0_1::Response::builder().vetters(vec![listed_vetter()]),
    )
    .unwrap();
    for in_envelope in [false, true] {
        let request =
            wire::vetter_list_request(&applicant.did, COMMUNITY, &unfiltered_list()).unwrap();
        applicant
            .book
            .ask(asked(&request, applicant.persona, QueryKind::VetterList));
        let reply = community_answer(&request, &page).await;
        let reply = if in_envelope {
            crate::didcomm::open_didcomm_envelope(&enveloped(&reply))
                .expect("an enveloped document opens")
        } else {
            assert!(
                crate::didcomm::open_didcomm_envelope(&reply).is_none(),
                "a document-typed reply needs no opening"
            );
            reply
        };
        let handled = applicant.receive(&reply, COMMUNITY).await;
        assert!(
            matches!(&handled.answer, Some(CommunityAnswer::Vetters { query, .. }) if *query == request.id),
            "answered in the envelope: {in_envelope}"
        );

        // And a refusal, in the same carriage.
        let request =
            wire::vetter_list_request(&applicant.did, COMMUNITY, &unfiltered_list()).unwrap();
        applicant
            .book
            .ask(asked(&request, applicant.persona, QueryKind::VetterList));
        let refusal = community_refusal(&request, "permissionDenied");
        let refusal = if in_envelope {
            crate::didcomm::open_didcomm_envelope(&enveloped(&refusal)).unwrap()
        } else {
            refusal
        };
        let handled = applicant.receive(&refusal, COMMUNITY).await;
        assert!(matches!(
            &handled.answer,
            Some(CommunityAnswer::Refused { kind: QueryKind::VetterList, code, .. })
                if code == "permissionDenied"
        ));
    }
    assert!(applicant.book.queries.is_empty());
}

/// A community refusing at the DIDComm layer — a problem-report, as a VTC sends
/// for a Trust Task typed as its task URI (VTI #1687) — refuses the question it
/// threads on at once, instead of leaving it to time out.
#[tokio::test]
async fn a_problem_report_refuses_the_question_it_threads_on() {
    let mut applicant = Party::new(1);
    let request = wire::vetter_list_request(&applicant.did, COMMUNITY, &unfiltered_list()).unwrap();
    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::VetterList));
    let report = |thid: &str| {
        Message::build(
            wire::new_id(),
            vta_sdk::protocols::PROBLEM_REPORT_TYPE.to_string(),
            json!({
                "code": "e.p.msg.bad-request",
                "comment": "unsupported message type: … — Trust Tasks must be carried in the \
                            DIDComm binding envelope",
            }),
        )
        .from(COMMUNITY.to_string())
        .thid(thid.to_string())
        .finalize()
    };

    let handled = applicant.receive(&report(&request.id), COMMUNITY).await;
    let Some(CommunityAnswer::Refused {
        query,
        kind: QueryKind::VetterList,
        code,
        message,
        ..
    }) = handled.answer
    else {
        panic!("the question is refused");
    };
    assert_eq!(query, request.id);
    assert_eq!(code, "e.p.msg.bad-request");
    assert!(message.unwrap().contains("binding envelope"));
    assert!(applicant.book.queries.is_empty());

    // One threading on nothing of vetting's is left for the join handler.
    let resolver = TrustTaskVmResolver::did_key_only();
    let did_resolver = did_resolver().await;
    let issued: Option<
        Result<
            crate::issued_credential::VerifiedIssuedCredential,
            crate::issued_credential::IssuedCredentialError,
        >,
    > = None;
    let ctx = Context {
        account: &applicant.account,
        resolver: &resolver,
        did_resolver: &did_resolver,
        issued_credential: issued.as_ref(),
        community_answer: None,
        recipient: Some((applicant.persona, &applicant.did)),
        now: SystemTime::now(),
    };
    assert!(
        handle(
            &mut applicant.book,
            &ctx,
            &mut crate::operational::SeenDocuments::default(),
            &report("urn:uuid:not-ours"),
            COMMUNITY
        )
        .await
        .is_none()
    );
}

#[tokio::test]
async fn a_resend_is_answered_or_refused_in_plain_words() {
    let mut member = Party::new(5).member_of(COMMUNITY);
    let request = wire::vetter_resend_request(&member.did, COMMUNITY).unwrap();
    member
        .book
        .ask(asked(&request, member.persona, QueryKind::VetterResend));
    let resent = crate::specs::vtc::vetting::vetters::resend::v0_2::Response::try_from(
        crate::specs::vtc::vetting::vetters::resend::v0_2::Response::builder()
            .credential_id("urn:uuid:grant")
            .valid_until(
                crate::time_fmt::timestamp(SystemTime::now() + crate::time_fmt::days(300)).unwrap(),
            ),
    )
    .unwrap();
    let handled = member
        .receive(&community_answer(&request, &resent).await, COMMUNITY)
        .await;
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::Resent { .. })
    ));
    assert!(matches!(handled.notice, Some(Notice::GrantResent { .. })));

    let request = wire::vetter_resend_request(&member.did, COMMUNITY).unwrap();
    member
        .book
        .ask(asked(&request, member.persona, QueryKind::VetterResend));
    let handled = member
        .receive(
            &community_refusal(&request, VETTING_VETTER_RESEND_ERR_NOT_GRANTED),
            COMMUNITY,
        )
        .await;
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::Refused {
            kind: QueryKind::VetterResend,
            ..
        })
    ));
    let notice = handled.notice.expect("a refusal is explained");
    assert!(notice.describe().contains("has not named you a vetter"));
}

#[tokio::test]
async fn a_manifest_answers_whoever_asked_and_brings_the_communitys_branding() {
    let mut applicant = Party::new(1);
    let request = wire::manifest_request(
        &applicant.did,
        COMMUNITY,
        super::protocol::JoinProtocol::V0_4,
    )
    .unwrap();
    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::Manifest));
    let branding = manifest::v0_4::CommunityBranding::try_from(
        manifest::v0_4::CommunityBranding::builder()
            .display_name(Some(
                manifest::v0_4::CommunityBrandingDisplayName::try_from("Kernel Developers")
                    .unwrap(),
            ))
            .accent_color(Some(
                manifest::v0_4::CommunityBrandingAccentColor::try_from("#336699").unwrap(),
            )),
    )
    .unwrap();
    let body = manifest_with(Some(requirements()), Some(branding));
    let handled = applicant
        .receive(
            &community_answer(&request, &on_the_wire(&body)).await,
            COMMUNITY,
        )
        .await;
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::Manifest { .. })
    ));
    assert!(matches!(
        applicant.book.knowledge(COMMUNITY),
        Knowledge::Vetting(_)
    ));
    let branding = applicant.book.branding(COMMUNITY).unwrap();
    assert_eq!(branding.display_name.as_deref(), Some("Kernel Developers"));
    assert_eq!(branding.accent_rgb(), Some((0x33, 0x66, 0x99)));
    assert!(applicant.book.queries.is_empty());
}

/// A community role credential carrying a status list entry, signed by
/// `issuer`. Signed as JSON, as a community's own signer does.
async fn role_credential_with_status(issuer: &Secret, subject: &str) -> Value {
    let credential = role_vac(issuer, COMMUNITY, subject, VETTER_ROLE);
    let mut value = serde_json::to_value(&credential).unwrap();
    value.as_object_mut().unwrap().remove("proof");
    value["credentialStatus"] = json!({
        "id": "https://vtc.example.com/v1/status-lists/revocation#7",
        "type": "BitstringStatusListEntry",
        "statusPurpose": "revocation",
        "statusListIndex": "7",
        "statusListCredential": "https://vtc.example.com/v1/status-lists/revocation"
    });
    let proof = DataIntegrityProof::sign(
        &value,
        issuer,
        SignOptions::new().with_proof_purpose("assertionMethod"),
    )
    .await
    .unwrap();
    value["proof"] = serde_json::to_value(proof).unwrap();
    value
}

#[tokio::test]
async fn a_verified_grant_is_handed_on_for_a_revocation_check() {
    let (mut applicant, mut vetter, ticket) = ready().await;
    let credential =
        role_credential_with_status(&secret(COMMUNITY_SEED), &vetter.did.clone()).await;
    // Receiving this grant would read its status list, which fails closed
    // with no list to fetch (see `a_grant_whose_status_cannot_be_read_is_not_kept`);
    // this test is about the applicant's side, so the vetter is handed the grant.
    vetter.book.keep_vetter_grant(super::book::VetterGrant {
        community: COMMUNITY.to_string(),
        persona: vetter.persona,
        credential_id: credential["id"].as_str().map(str::to_string),
        valid_until: credential["validUntil"]
            .as_str()
            .and_then(|s| affinidi_time::parse_rfc3339(s).ok()),
        received_at: SystemTime::now(),
        credential: credential.clone(),
    });

    let message = request(&mut applicant, &vetter, ticket).await;
    let reply = vetter
        .receive(&message, &applicant.did)
        .await
        .reply
        .expect("accepted");
    let handled = applicant
        .receive(&signed_reply(reply, &vetter.secret).await, &vetter.did)
        .await;
    let check = handled
        .grant_check
        .expect("a verified grant with a status entry is checked");
    assert_eq!(check.issuer, COMMUNITY);
    assert_eq!(check.vetter, vetter.did);
    assert_eq!(check.credential_status["statusListIndex"], "7");
    let app = applicant.application();
    assert!(matches!(
        app.requests[0].grant_status,
        Some(GrantStatus::Checking { .. })
    ));

    app.record_grant_status(
        &check.request_document_id,
        &check.vetter,
        GrantStatus::from_check(StatusCheck::Revoked, SystemTime::now()),
    )
    .unwrap();
    assert!(matches!(
        app.requests[0].grant_status,
        Some(GrantStatus::Revoked { .. })
    ));
}

#[tokio::test]
async fn a_grant_that_names_no_status_list_is_not_called_unrevoked() {
    let (mut applicant, mut vetter, ticket) = ready().await;
    let message = request(&mut applicant, &vetter, ticket).await;
    let reply = vetter
        .receive(&message, &applicant.did)
        .await
        .reply
        .unwrap();
    let handled = applicant
        .receive(&signed_reply(reply, &vetter.secret).await, &vetter.did)
        .await;
    assert!(handled.grant_check.is_none());
    assert!(matches!(
        applicant.application().requests[0].grant_status,
        Some(GrantStatus::Unknown { .. })
    ));
}

#[tokio::test]
async fn a_scanned_ticket_link_is_enough_to_ask_and_another_communitys_is_refused() {
    let (mut applicant, mut vetter, _) = ready().await;
    let link = vetter.book.tickets[0].uri(&vetter.did).unwrap();
    let ticket = applicant.application().ticket_from_uri(&link).unwrap();
    assert_eq!(ticket.vetter, vetter.did);
    let message = request(&mut applicant, &vetter, ticket.presentation).await;
    let handled = vetter.receive(&message, &applicant.did).await;
    assert!(matches!(
        handled.notice,
        Some(Notice::RequestAccepted { .. })
    ));

    let elsewhere = Ticket::issue(
        "did:key:zOtherCommunity",
        vetter.persona,
        vec![],
        1,
        DEFAULT_VALIDITY,
        SystemTime::now(),
    );
    assert!(matches!(
        applicant
            .application()
            .ticket_from_uri(&elsewhere.uri(&vetter.did).unwrap()),
        Err(TicketUriError::OtherCommunity(c)) if c == "did:key:zOtherCommunity"
    ));
    assert!(matches!(
        applicant.application().ticket_from_uri("K7QF-2M9X"),
        Err(TicketUriError::Unreadable(_))
    ));
}

#[tokio::test]
async fn the_next_step_follows_the_application() {
    let fresh =
        Application::new(COMMUNITY, PersonaId::new(), "did:key:zA", SystemTime::now()).unwrap();
    assert_eq!(
        fresh.next_step(SystemTime::now()),
        NextStep::LearnRequirements
    );

    let (mut applicant, mut vetter, _) = ready().await;
    assert_eq!(
        applicant.application().next_step(SystemTime::now()),
        NextStep::ChooseFace
    );
    // Choosing one advances the step. The claims are only read from the face
    // when the first card goes out, so without `face` being recorded in its own
    // right the step still said "choose a face" right after one was chosen —
    // the screen told you to do the thing you had just done.
    applicant.application().face = Some(ChosenFace {
        profile_id: "p1".into(),
        name: "Work".into(),
    });
    assert_eq!(
        applicant.application().next_step(SystemTime::now()),
        NextStep::AskVetter
    );
    let (_, session_doc) = in_session(&mut applicant, &mut vetter).await;
    assert_eq!(
        applicant.application().next_step(SystemTime::now()),
        NextStep::WaitForVetters
    );
    let message = signed(session_doc.clone(), &vetter.secret).await;
    applicant.receive(&message, &vetter.did).await;
    assert_eq!(
        applicant.application().next_step(SystemTime::now()),
        NextStep::SendCard {
            session_id: session_doc.id.clone()
        }
    );
}

/// A community's answer is acted on only when the community signed it: an
/// unsigned manifest, or one whose content was changed after signing, is not
/// adopted — whoever the transport says sent it.
#[tokio::test]
async fn an_unsigned_or_altered_community_answer_is_not_acted_on() {
    let mut applicant = Party::new(1);
    applicant
        .book
        .start_application(
            COMMUNITY,
            applicant.persona,
            &applicant.did,
            SystemTime::now(),
        )
        .unwrap();

    let unsigned = Message::build(
        wire::new_id(),
        MANIFEST_RESPONSE_TYPE.to_string(),
        json!({
            "type": MANIFEST_RESPONSE_TYPE,
            "issuer": COMMUNITY,
            "payload": on_the_wire(manifest_body()),
        }),
    )
    .from(COMMUNITY.to_string())
    .finalize();
    let handled = applicant.receive(&unsigned, COMMUNITY).await;
    assert!(!handled.changed && handled.notice.is_none());

    let mut altered = manifest_reply(&applicant.did.clone()).await;
    altered.body["payload"]["tampered"] = json!(true);
    let handled = applicant.receive(&altered, COMMUNITY).await;
    assert!(!handled.changed && handled.notice.is_none());

    // Signed by the community, but arriving as another sender's answer.
    let handled = applicant
        .receive(
            &manifest_reply(&applicant.did.clone()).await,
            "did:key:zElsewhere",
        )
        .await;
    assert!(!handled.changed && handled.notice.is_none());

    // The genuine answer is adopted.
    let handled = applicant
        .receive(&manifest_reply(&applicant.did.clone()).await, COMMUNITY)
        .await;
    assert!(matches!(
        handled.notice,
        Some(Notice::RequirementsUpdated { .. })
    ));
}

/// A community answer checked off the loop is taken from that check — not
/// resolved again — and one whose check failed or never ran is refused.
#[tokio::test]
async fn a_community_answer_is_taken_from_its_off_loop_check() {
    let mut applicant = Party::new(1);
    applicant
        .book
        .start_application(
            COMMUNITY,
            applicant.persona,
            &applicant.did,
            SystemTime::now(),
        )
        .unwrap();
    let reply = manifest_reply(&applicant.did.clone()).await;

    let refused = Err(crate::operational::OperationalError::NotChecked);
    let handled = applicant.receive_checked(&reply, COMMUNITY, &refused).await;
    assert!(!handled.changed && handled.notice.is_none());

    let checked = crate::operational::verify_operational(
        &reply.body,
        COMMUNITY,
        &[applicant.did.as_str()],
        &reply.typ,
        &did_resolver().await,
        &applicant.seen,
        SystemTime::now(),
    )
    .await;
    let handled = applicant.receive_checked(&reply, COMMUNITY, &checked).await;
    assert!(matches!(
        handled.notice,
        Some(Notice::RequirementsUpdated { .. })
    ));
}

/// A vetter role credential whose proof does not verify is not kept — here, a
/// genuine grant with its role claim changed after the community signed it.
#[tokio::test]
async fn a_tampered_vetter_grant_is_not_kept() {
    let mut member = Party::new(2).member_of(COMMUNITY);
    let mut credential = role_credential(
        &secret(COMMUNITY_SEED),
        COMMUNITY,
        &member.did.clone(),
        VETTER_ROLE,
    )
    .await;
    credential["validUntil"] = json!("2999-01-01T00:00:00Z");
    let handled = member
        .receive(
            &delivery(&credential, &secret(COMMUNITY_SEED)).await,
            COMMUNITY,
        )
        .await;
    assert!(member.book.vetter_grants.is_empty());
    // Refused, and said: a refused grant otherwise reads as one never sent.
    assert!(
        matches!(&handled.notice, Some(Notice::GrantRefused { community, .. }) if community == COMMUNITY),
        "{:?}",
        handled.notice
    );
}

/// A vetter grant naming a status list that cannot be read is not kept:
/// revocation fails closed.
#[tokio::test]
async fn a_grant_whose_status_cannot_be_read_is_not_kept() {
    let mut vetter = Party::new(2).member_of(COMMUNITY);
    let credential =
        role_credential_with_status(&secret(COMMUNITY_SEED), &vetter.did.clone()).await;
    let handled = vetter
        .receive(
            &delivery(&credential, &secret(COMMUNITY_SEED)).await,
            COMMUNITY,
        )
        .await;
    assert!(vetter.book.vetter_grants.is_empty());
    // The activity log says why — the status check, not a missing delivery —
    // which is what tells a vetter to ask again once the community is fixed.
    let Some(Notice::GrantRefused { reason, .. }) = &handled.notice else {
        panic!("a refused grant is reported: {:?}", handled.notice);
    };
    assert!(reason.contains("revocation status"), "{reason}");
    assert!(
        handled
            .notice
            .as_ref()
            .unwrap()
            .describe()
            .starts_with("Refused the vetter credential from"),
    );
}

/// A community answer is operational: signed with the community's
/// authentication key, not its credential key, and taken once.
#[tokio::test]
async fn a_community_answer_is_taken_once_and_only_from_the_operational_key() {
    let mut applicant = Party::new(1);
    applicant
        .book
        .start_application(
            COMMUNITY,
            applicant.persona,
            &applicant.did,
            SystemTime::now(),
        )
        .unwrap();
    // `did:key` lists its one key under both relationships, so an
    // assertionMethod proof is refused for its purpose.
    let asserted = crate::proof_check::test_support::sign(
        json!({
            "id": wire::new_id(),
            "type": MANIFEST_RESPONSE_TYPE,
            "issuer": COMMUNITY,
            "recipient": applicant.did,
            "issuedAt": crate::time_fmt::rfc3339_offset(SystemTime::now()),
            "payload": on_the_wire(manifest_body()),
        }),
        &[&secret(COMMUNITY_SEED)],
    )
    .await;
    let message = Message::build(wire::new_id(), MANIFEST_RESPONSE_TYPE.to_string(), asserted)
        .from(COMMUNITY.to_string())
        .finalize();
    let handled = applicant.receive(&message, COMMUNITY).await;
    assert!(handled.notice.is_none());

    let reply = manifest_reply(&applicant.did.clone()).await;
    let handled = applicant.receive(&reply, COMMUNITY).await;
    assert!(matches!(
        handled.notice,
        Some(Notice::RequirementsUpdated { .. })
    ));
    let mut again = reply.clone();
    again.id = wire::new_id();
    let handled = applicant.receive(&again, COMMUNITY).await;
    assert!(
        !handled.changed && handled.notice.is_none(),
        "a replayed answer is refused"
    );

    // Addressed to somebody else.
    let other = manifest_reply("did:key:zSomeoneElse").await;
    let handled = applicant.receive(&other, COMMUNITY).await;
    assert!(!handled.changed && handled.notice.is_none());
}

/// A signed manifest nobody asked for — no query, no application, no
/// membership — is not learned, and nothing is written to the replay set.
#[tokio::test]
async fn an_unsolicited_manifest_writes_nothing() {
    let mut stranger = Party::new(7);
    let reply = manifest_reply(&stranger.did.clone()).await;
    let handled = stranger.receive(&reply, COMMUNITY).await;
    assert!(!handled.changed && handled.notice.is_none() && handled.answer.is_none());
    assert!(stranger.seen.is_empty(), "the replay set is untouched");
    assert!(matches!(
        stranger.book.knowledge(COMMUNITY),
        Knowledge::Unknown
    ));
}

impl Party {
    /// The account knows this party's persona, as a real account does — what
    /// a reply needs to sign as it.
    fn with_persona_record(mut self) -> Self {
        self.account.personas.insert(
            self.persona,
            crate::config::account::PersonaRecord {
                extra: serde_json::Map::new(),
                persona_id: self.persona,
                did: self.did.clone(),
                did_document: None,
                did_locator: None,
                key_refs: Vec::new(),
                mediator_did: None,
                origin_context_id: String::new(),
                created_at: SystemTime::now(),
                label: None,
            },
        );
        self
    }
}

/// A manifest answer is read into the book with its version and what each
/// criterion's admission is; a vetting criterion is still known as vetting.
#[tokio::test]
async fn a_manifest_is_learned_with_its_version_and_admission() {
    use super::protocol::{Admission, JoinProtocol};
    let mut applicant = Party::new(1);
    let request = wire::manifest_request(&applicant.did, COMMUNITY, JoinProtocol::V0_4).unwrap();
    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::Manifest));
    let body = json!({
        "communityDid": COMMUNITY,
        "criteria": [
            { "id": "invited", "admission": "automatic", "invitationRequired": true,
              "requirementsDigest": DIGEST },
            { "id": "vetted", "admission": "review", "requirementsDigest": DIGEST,
              "vetting": serde_json::to_value(requirements()).unwrap() },
        ],
    });
    let handled = applicant
        .receive(&community_answer(&request, &body).await, COMMUNITY)
        .await;
    assert!(
        matches!(handled.answer, Some(CommunityAnswer::Manifest { .. })),
        "{:?}",
        handled.answer
    );
    assert_eq!(applicant.book.protocol_for(COMMUNITY), JoinProtocol::V0_4);
    let routes = applicant.book.routes(COMMUNITY);
    assert_eq!(routes.len(), 2);
    assert_eq!(routes[0].admission, Some(Admission::Automatic));
    assert_eq!(routes[0].invitation_required, Some(true));
    assert!(routes[1].vetting && routes[1].admission == Some(Admission::Review));
    assert!(matches!(
        applicant.book.knowledge(COMMUNITY),
        Knowledge::Vetting(_)
    ));
}

/// A community that does not serve the version asked is answered with a
/// refusal, reported as one: there is no older version to ask in.
#[tokio::test]
async fn a_manifest_refused_as_an_unsupported_version_is_reported() {
    use super::protocol::JoinProtocol;
    let mut applicant = Party::new(1).with_persona_record();
    let request =
        wire::manifest_request(&applicant.did, COMMUNITY, JoinProtocol::default()).unwrap();
    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::Manifest));
    let handled = applicant
        .receive(
            &community_refusal(&request, "unsupportedVersion"),
            COMMUNITY,
        )
        .await;
    assert!(handled.reply.is_none(), "nothing older to ask in");
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::Refused {
            kind: QueryKind::Manifest,
            ..
        })
    ));
}

/// A manifest is learned with its directory statement kept beside it.
#[tokio::test]
async fn a_v0_4_manifest_is_learned_with_its_directory_statement() {
    use super::disclosure::DirectoryStatement;
    use super::protocol::JoinProtocol;
    let mut applicant = Party::new(1);
    let request = wire::manifest_request(&applicant.did, COMMUNITY, JoinProtocol::V0_4).unwrap();
    applicant
        .book
        .ask(asked(&request, applicant.persona, QueryKind::Manifest));
    let body = json!({
        "communityDid": COMMUNITY,
        "criteria": [
            { "id": "review", "admission": "review", "requirementsDigest": DIGEST },
        ],
        "directoryDisclosure": {
            "fields": [],
            "newCard": { "listing": "hidden", "search": "off" },
            "membershipIdentifiers": "admins",
            "adminNotes": false,
            "externalCards": false,
            "statementDigest": DIGEST,
        },
    });
    let handled = applicant
        .receive(&community_answer(&request, &body).await, COMMUNITY)
        .await;
    assert!(
        matches!(handled.answer, Some(CommunityAnswer::Manifest { .. })),
        "{:?}",
        handled.answer
    );
    assert_eq!(applicant.book.protocol_for(COMMUNITY), JoinProtocol::V0_4);
    assert!(matches!(
        applicant.book.directory(COMMUNITY),
        Some(DirectoryStatement::Stated(d)) if d.statement_digest.as_str() == DIGEST
    ));
}

/// Both journeys follow the real exchange: the applicant's moves on to the
/// session once a vetter opens one, and the vetter's waits on the card while
/// the code is read, then puts the person check in front of them.
#[tokio::test]
async fn the_journeys_follow_the_exchange() {
    use super::journey::{
        ApplicantStep, StepState, VetterStep, applicant_journey, current, vetter_journey,
    };
    let (mut applicant, mut vetter, _) = ready().await;
    let (request_id, _session) = in_session(&mut applicant, &mut vetter).await;

    let entry = vetter.book.desk_entry(&request_id).expect("on the desk");
    let (steps, ending) = vetter_journey(entry);
    assert_eq!(ending, None);
    assert_eq!(current(&steps), Some(VetterStep::Code));
    let card = steps.iter().find(|s| s.step == VetterStep::Card).unwrap();
    assert_eq!(card.state, StepState::Waiting, "the card is theirs to send");
    let code = steps.iter().find(|s| s.step == VetterStep::Code).unwrap();
    assert!(code.detail.is_some(), "the code is on the step");

    // The applicant's session arrives once the vetter's document is received;
    // before that it is waiting on the vetter, never the holder's to act on.
    let journey = applicant_journey(applicant.application(), SystemTime::now());
    let sessions = journey
        .iter()
        .find(|s| s.step == ApplicantStep::Sessions)
        .unwrap();
    assert_ne!(sessions.state, StepState::Todo, "{journey:?}");
}

/// A reason and a note sent with a decline reach the applicant's own record
/// of the request — which is what its page shows them — and go nowhere else.
#[tokio::test]
async fn a_declines_reason_and_note_reach_the_applicant() {
    let (mut applicant, mut vetter, _) = ready().await;
    let (request_id, _) = in_session(&mut applicant, &mut vetter).await;
    let body = vetter
        .book
        .decline(
            &request_id,
            Some(decline::v0_1::PayloadCode::DocumentMismatch),
            Some("The name on your passport was spelled differently.".into()),
            SystemTime::now(),
        )
        .unwrap();
    let doc = wire::document(
        VETTING_DECLINE_TYPE,
        &vetter.did,
        &applicant.did,
        wire::new_id(),
        &body,
    )
    .unwrap();
    let message = signed(doc, &vetter.secret).await;
    applicant.receive(&message, &vetter.did).await;
    let request = applicant.application().requests.last().unwrap().clone();
    match request.state {
        RequestState::Declined { code, message } => {
            assert_eq!(code, Some(decline::v0_1::PayloadCode::DocumentMismatch));
            assert_eq!(
                message.as_deref(),
                Some("The name on your passport was spelled differently.")
            );
        }
        other => panic!("declined, with its reason: {other:?}"),
    }
}

/// A finished request keeps nothing about the person: the card's values go at
/// the first prune after it closes, the request stays on the desk only through
/// the grace a failed send needs, and then it is a record of the community,
/// the date and the outcome — no card, no claims, no DID.
#[tokio::test]
async fn a_finished_request_forgets_the_person_and_leaves_the_desk() {
    use super::book::{CLOSED_GRACE, VettedOutcome};
    let (mut applicant, mut vetter, _) = ready().await;
    let resolver = TrustTaskVmResolver::did_key_only();
    let (request_id, session_doc) = in_session(&mut applicant, &mut vetter).await;
    let message = signed(session_doc.clone(), &vetter.secret).await;
    let handled = applicant.receive(&message, &vetter.did).await;
    let Some(Notice::SessionOpened { session_id, .. }) = handled.notice else {
        panic!("the session opens");
    };
    let draft = applicant
        .application()
        .card_draft(
            &session_id,
            vec![
                session::v0_1::VettingCardClaim::try_from(
                    session::v0_1::VettingCardClaim::builder()
                        .type_("name.legal")
                        .value(json!("Alice Example"))
                        .provenance("selfAsserted"),
                )
                .unwrap(),
            ],
            SystemTime::now(),
        )
        .unwrap();
    let card = sign_card(draft, &applicant.secret).await.unwrap();
    applicant
        .application()
        .record_card(&session_id, &card, &resolver, SystemTime::now())
        .await
        .unwrap();
    let doc = wire::response(&session_doc, &json!({ "card": card })).unwrap();
    vetter
        .receive(&signed(doc, &applicant.secret).await, &applicant.did)
        .await;

    let closed = SystemTime::now();
    vetter
        .book
        .decline(&request_id, None, None, closed)
        .unwrap();
    let held = |book: &VettingBook| {
        serde_json::to_string(book)
            .unwrap()
            .contains("Alice Example")
    };
    assert!(
        held(&vetter.book),
        "the card is there until the first prune"
    );

    // The first prune forgets the card; the request waits out the grace.
    assert!(vetter.book.prune(closed));
    assert!(!held(&vetter.book), "the legal name is gone at once");
    assert!(
        vetter.book.desk_entry(&request_id).is_some(),
        "a failed send must find it"
    );

    // After the grace, it is a record with nothing about the person.
    assert!(vetter.book.prune(closed + CLOSED_GRACE));
    assert!(vetter.book.desk_entry(&request_id).is_none());
    let record = vetter
        .book
        .vetted
        .last()
        .expect("a record that we vetted someone");
    assert_eq!(record.outcome, VettedOutcome::Declined);
    assert_eq!(record.community, COMMUNITY);
    let stored = serde_json::to_string(&vetter.book.vetted).unwrap();
    assert!(!stored.contains(&applicant.did), "no identifier: {stored}");
}

/// A vetter whose engine is enrolled with `COMMUNITY`, and one draw of the drip asked for and
/// in flight — what a pass leaves behind once it has sent what the VTA built.
fn vetter_with_a_draw_in_flight(label: &str, tick: u32) -> (Party, TrustTask<Value>) {
    let mut vetter = Party::new(7).member_of(COMMUNITY);
    let params: super::hidden::HiddenParams = serde_json::from_value(hidden_params()).unwrap();
    let engine = super::pcs_vta::VetterView {
        draws_in_flight: vec![super::pcs_vta::DrawView {
            label: label.to_string(),
            tick,
        }],
        ..engine_enrolled(&["2026-10"])
    };
    vetter
        .book
        .hidden_vetter
        .push(hidden_vetter(vetter.persona, params, engine));
    // What the VTA built for the draw: three blinded serials, carried as they are.
    let body = wire::pcs::TokensRequest {
        label: label.to_string(),
        tick,
        requests: (1..=3)
            .map(|i| wire::pcs::TokenRequest {
                commitment: format!("z3C{i}"),
                opening_proof: format!("z3P{i}"),
            })
            .collect(),
    };
    let request = wire::pcs_tokens_request(&vetter.did, COMMUNITY, &body).unwrap();
    vetter
        .book
        .ask(asked(&request, vetter.persona, QueryKind::PcsTokens));
    vetter
        .book
        .draws_in_flight
        .insert(request.id.clone(), (label.to_string(), tick));
    (vetter, request)
}

/// `tickNotYet` is "not yet": no notice, nothing recorded as served, the serials dropped and the
/// next pass held back until the community's clock has caught up. `alreadyServed` is "done":
/// recorded as served, so the tick is never asked for again. Neither is news.
#[tokio::test]
async fn a_tick_not_begun_is_waited_for_and_a_served_one_is_done() {
    let label = "token/2026-10";
    let (mut vetter, request) = vetter_with_a_draw_in_flight(label, 4);
    let handled = vetter
        .receive(
            &community_refusal(&request, super::hidden::TOKENS_TICK_NOT_YET),
            COMMUNITY,
        )
        .await;
    assert!(handled.notice.is_none(), "{:?}", handled.notice);
    assert!(matches!(
        &handled.answer,
        Some(CommunityAnswer::Refused { kind, code, .. }) if !kind.refusal_is_news(code)
    ));
    let state = &vetter.book.hidden_vetter[0];
    assert!(state.retry_at.is_some_and(|t| t > SystemTime::now()));
    assert!(state.last_ticks.is_empty(), "not served");
    assert!(state.last_refusal.is_none(), "not a failure");
    assert!(
        matches!(
            vetter.book.pcs_inbox.as_slice(),
            [super::book::PcsInbound::DrawRefused { label: l, tick: 4, .. }] if l == label
        ),
        "the VTA is asked to drop the refused draw's serials: {:?}",
        vetter.book.pcs_inbox
    );
    assert!(vetter.book.pcs_due);
    assert!(vetter.book.draws_in_flight.is_empty());

    let (mut vetter, request) = vetter_with_a_draw_in_flight(label, 4);
    let handled = vetter
        .receive(
            &community_refusal(&request, super::hidden::TOKENS_ALREADY_SERVED),
            COMMUNITY,
        )
        .await;
    assert!(handled.notice.is_none());
    assert_eq!(vetter.book.hidden_vetter[0].last_ticks.get(label), Some(&4));
}

/// Every other refusal is said in words and kept for the desk to show.
#[tokio::test]
async fn any_other_drip_refusal_is_said_in_words_and_kept() {
    let (mut vetter, request) = vetter_with_a_draw_in_flight("token/2026-10", 4);
    let handled = vetter
        .receive(
            &community_refusal(&request, "vtc/vetting/vetters/pcs-tokens:labelNotLive"),
            COMMUNITY,
        )
        .await;
    let notice = handled.notice.expect("a refusal that is news");
    assert!(
        notice
            .describe()
            .contains("not issuing tokens under that label"),
        "{}",
        notice.describe()
    );
    let refusal = vetter.book.hidden_vetter[0]
        .last_refusal
        .clone()
        .expect("kept for the desk");
    assert_eq!(refusal.code, "vtc/vetting/vetters/pcs-tokens:labelNotLive");
    assert!(vetter.book.hidden_vetter[0].last_ticks.is_empty());
}

/// The rollover and the re-key, on the engine's own state. A new month is new labels under the
/// same keys, and they are taken; new keys are not, and the drip stops until the vetter decides.
#[test]
fn the_engine_follows_the_published_labels_and_stops_at_new_keys() {
    use super::book::Adopted;
    use super::hidden::{Due, HiddenParams, due};
    let enrolled: HiddenParams = serde_json::from_value(hidden_params()).unwrap();
    let mut state = hidden_vetter(
        PersonaId::new(),
        enrolled.clone(),
        engine_enrolled(&["2026-11", "2026-10"]),
    );
    let november = crate::time_fmt::utc_ymd_hms(2026, 11, 2, 9, 0, 0).unwrap();

    // What the community publishes in November: the same keys, the next month's labels.
    let live = HiddenParams {
        vetter_labels: vec!["vetter/2026-11".into(), "vetter/2026-10".into()],
        token_labels: vec!["token/2026-11".into(), "token/2026-10".into()],
        tick_length: Some("P1D".into()),
        ..enrolled.clone()
    };
    assert_eq!(state.adopt_published(&live, november), Adopted::Updated);
    assert_eq!(state.adopt_published(&live, november), Adopted::Unchanged);
    assert_eq!(
        due(
            &state.params,
            Some(&state.engine),
            &state.last_ticks,
            &[],
            november
        ),
        Due::Draw {
            label: "token/2026-11".into(),
            tick: 0,
            rate: state.params.drip_per_tick,
        },
        "drawn under the live label, oldest tick first"
    );

    // The community re-keys: nothing is taken, and it is noticed once.
    let rekeyed = HiddenParams {
        token_key: "zSomeOtherTokenKey".into(),
        ..live.clone()
    };
    assert_eq!(
        state.adopt_published(&rekeyed, november),
        Adopted::Rekeyed { first: true }
    );
    assert_eq!(
        state.adopt_published(&rekeyed, november),
        Adopted::Rekeyed { first: false }
    );
    assert_eq!(state.params, live, "the keys we enrolled under stay");
    assert!(state.rekeyed_at.is_some());
    let plan = state.plan(Some(&rekeyed), &[], november);
    assert!(plan.owed.is_empty(), "the drip stops: {:?}", plan.owed);
    // Back to our keys, and the drip resumes.
    let plan = state.plan(Some(&live), &[], november);
    assert_eq!(plan.adopted, Adopted::Updated);
    assert!(state.rekeyed_at.is_none());
    assert_eq!(
        plan.owed.len(),
        2,
        "ticks 0 and 1 of November: {:?}",
        plan.owed
    );
    // A draw already on its way is not asked for again.
    let plan = state.plan(Some(&live), &[("token/2026-11".into(), 0)], november);
    assert_eq!(
        plan.owed,
        [Due::Draw {
            label: "token/2026-11".into(),
            tick: 1,
            rate: state.params.drip_per_tick,
        }]
    );
    // And a `tickNotYet` wait holds the whole pass back.
    state.retry_at = Some(november + Duration::from_mins(5));
    assert!(state.plan(Some(&live), &[], november).owed.is_empty());
}

/// A manifest carrying `params` on its one criterion, as a community serves it.
fn manifest_publishing(params: &Value) -> Value {
    json!({
        "criteria": [{
            "id": "c1",
            "vetting": {
                "minStatements": 1,
                "ext": { super::hidden::HIDDEN_VETTING_NS: params }
            }
        }]
    })
}

/// A vetter enrolled under October at `COMMUNITY`, holding `rate` tokens a tick as the rate.
fn vetter_drawing_at(rate: usize) -> (VettingBook, Value) {
    let mut published = hidden_params();
    published["dripPerTick"] = json!(rate);
    let params: super::hidden::HiddenParams = serde_json::from_value(published.clone()).unwrap();
    let mut book = VettingBook::default();
    book.hidden_vetter.push(hidden_vetter(
        PersonaId::new(),
        params,
        engine_enrolled(&["2026-10"]),
    ));
    (book, published)
}

/// Every manifest read moves the rate a vetter's engine draws at — at the read, not at its next
/// pass — and dates it. The community went from 100 tokens a tick to 20; the next draw asks
/// for 20.
#[test]
fn a_manifest_read_moves_the_rate_the_next_draw_asks_for() {
    use super::hidden::Due;
    let (mut book, mut published) = vetter_drawing_at(100);
    let october = crate::time_fmt::utc_ymd_hms(2026, 10, 5, 21, 16, 0).unwrap();
    assert!(
        book.hidden_vetter[0].draw_hold(false, october).is_some(),
        "never read from the community: no draw yet"
    );

    published["dripPerTick"] = json!(20);
    book.learn_mode(COMMUNITY, &manifest_publishing(&published), None, october);
    let held = &mut book.hidden_vetter[0];
    assert_eq!(held.params.drip_per_tick, 20, "taken at the read");
    assert_eq!(held.params_read_at, Some(october));
    assert_eq!(held.draw_hold(false, october), None);
    let plan = held.plan(book.hidden_published.get(COMMUNITY), &[], october);
    assert!(!plan.owed.is_empty());
    for owed in &plan.owed {
        assert!(
            matches!(owed, Due::Draw { rate: 20, .. }),
            "drawn at the rate read: {owed:?}"
        );
    }
    // A read that is open holds the draw, and one older than the TTL is not enough.
    assert_eq!(
        held.draw_hold(true, october),
        Some(super::book::DrawHold::Reading)
    );
    assert_eq!(
        held.draw_hold(
            false,
            october + super::book::PARAMS_FRESH_FOR + Duration::from_secs(1)
        ),
        Some(super::book::DrawHold::Unread)
    );
}

/// A pass that held its draws for a read is run again when the read lands.
#[test]
fn a_read_a_pass_waited_for_runs_the_schedule_again() {
    let (mut book, published) = vetter_drawing_at(20);
    book.hidden_vetter[0].awaiting_read = true;
    book.vetter_refresh_due = false;
    book.learn_mode(
        COMMUNITY,
        &manifest_publishing(&published),
        None,
        SystemTime::now(),
    );
    assert!(book.vetter_refresh_due);
    assert!(!book.hidden_vetter[0].awaiting_read);
}

/// `overQuota` is the community saying the rate this client holds is not the one it serves.
/// Nothing is drawn until its manifest has been read again — asked for at once — and then at
/// the rate it says: the published one if it moved, or the one the refusal named.
#[tokio::test]
async fn an_over_quota_refusal_rereads_the_rate_before_drawing_again() {
    use super::book::DrawHold;
    use super::hidden::Due;
    let label = "token/2026-10";
    let october = crate::time_fmt::utc_ymd_hms(2026, 10, 5, 21, 16, 0).unwrap();
    let refusal = |request: &TrustTask<Value>, detail: &str| {
        wire::to_message(
            &wire::refusal(request, super::hidden::TOKENS_OVER_QUOTA, Some(detail)).unwrap(),
        )
        .unwrap()
    };
    let setup = || {
        let (mut vetter, request) = vetter_with_a_draw_in_flight(label, 1);
        let held = &mut vetter.book.hidden_vetter[0];
        held.params.drip_per_tick = 100;
        held.params_read_at = Some(SystemTime::now() - Duration::from_mins(1));
        vetter.book.vetter_refresh_due = false;
        vetter
            .book
            .mode_asked(COMMUNITY, SystemTime::now() - Duration::from_mins(1));
        (vetter, request)
    };

    // The refusal names the rate: held, re-read at once, and then drawn at 20.
    let (mut vetter, request) = setup();
    let handled = vetter
        .receive(
            &refusal(
                &request,
                "drip refused: asked for 100 tokens; this community drips 20 a tick",
            ),
            COMMUNITY,
        )
        .await;
    let said = handled.notice.expect("news").describe();
    assert!(said.contains("being read again"), "{said}");
    assert!(
        !said.contains("next pass asks for the published rate"),
        "{said}"
    );
    assert!(vetter.book.vetter_refresh_due, "the re-read is asked now");
    assert!(
        vetter.book.params_reread_owed(COMMUNITY),
        "owed despite a read a minute ago"
    );
    let now = SystemTime::now();
    let held = &vetter.book.hidden_vetter[0];
    assert_eq!(held.draw_hold(false, now), Some(DrawHold::Unread));
    let q = held.over_quota.clone().expect("kept");
    assert_eq!((q.asked, q.allowed), (100, Some(20)));
    // Asked: no second ask is owed for the same refusal.
    vetter.book.mode_asked(COMMUNITY, now);
    assert!(!vetter.book.params_reread_owed(COMMUNITY));
    // The community still publishes 100: drawn at the 20 it serves.
    let published = serde_json::to_value(&vetter.book.hidden_vetter[0].params).unwrap();
    let later = now + Duration::from_secs(2);
    vetter
        .book
        .learn_mode(COMMUNITY, &manifest_publishing(&published), None, later);
    let held = &mut vetter.book.hidden_vetter[0];
    assert_eq!(held.draw_hold(false, later), None);
    let plan = held.plan(None, &[], october);
    assert!(!plan.owed.is_empty());
    assert!(
        plan.owed
            .iter()
            .all(|d| matches!(d, Due::Draw { rate: 20, .. })),
        "{:?}",
        plan.owed
    );

    // The refusal does not name the rate, and the community still publishes 100: nothing is
    // drawn again — it would only be refused — until it publishes another.
    let (mut vetter, request) = setup();
    vetter
        .receive(&refusal(&request, "because"), COMMUNITY)
        .await;
    let mut published = serde_json::to_value(&vetter.book.hidden_vetter[0].params).unwrap();
    let later = SystemTime::now() + Duration::from_secs(2);
    vetter
        .book
        .learn_mode(COMMUNITY, &manifest_publishing(&published), None, later);
    assert!(matches!(
        vetter.book.hidden_vetter[0].draw_hold(false, later),
        Some(DrawHold::Disagrees {
            asked: 100,
            published: 100,
            ..
        })
    ));
    // It publishes 20: the hold ends, and the next draw asks for 20.
    published["dripPerTick"] = json!(20);
    let later = later + Duration::from_secs(1);
    vetter
        .book
        .learn_mode(COMMUNITY, &manifest_publishing(&published), None, later);
    let held = &mut vetter.book.hidden_vetter[0];
    assert_eq!(held.draw_hold(false, later), None);
    assert!(held.over_quota.is_none());
    assert!(
        held.plan(None, &[], october)
            .owed
            .iter()
            .all(|d| matches!(d, Due::Draw { rate: 20, .. }))
    );
}

/// The numbers an `overQuota` refusal gives, when it gives them.
#[test]
fn an_over_quota_refusal_is_read_for_its_numbers() {
    use super::book::{over_quota_allowed, over_quota_asked};
    let text = "drip refused: asked for 100 tokens; this community drips 20 a tick";
    assert_eq!(over_quota_asked(text), Some(100));
    assert_eq!(over_quota_allowed(text), Some(20));
    assert_eq!(over_quota_allowed("because"), None);
}

/// A pass over a community fed only what we enrolled under — the bug this replaced — never
/// moves to the new month; fed what the community publishes now, it re-enrols.
#[test]
fn a_pass_reenrols_when_a_new_vetter_label_is_live() {
    use super::hidden::{Due, HiddenParams};
    let enrolled: HiddenParams = serde_json::from_value(hidden_params()).unwrap();
    let mut state = hidden_vetter(
        PersonaId::new(),
        enrolled.clone(),
        engine_enrolled(&["2026-10"]),
    );
    let november = crate::time_fmt::utc_ymd_hms(2026, 11, 2, 9, 0, 0).unwrap();
    assert!(
        state.plan(None, &[], november).owed.is_empty(),
        "October's labels in November owe nothing"
    );
    let live = HiddenParams {
        vetter_labels: vec!["vetter/2026-11".into(), "vetter/2026-10".into()],
        token_labels: vec!["token/2026-11".into(), "token/2026-10".into()],
        ..enrolled
    };
    assert_eq!(
        state.plan(Some(&live), &[], november).owed,
        [Due::Enrol {
            period: "2026-11".into()
        }]
    );
}

/// A request reaching the desk marks the vetter side due a re-read of what
/// its community requires — the loop takes the flag and asks, so a community
/// that turned on PCS ZKP vetting is known before a session opens.
#[tokio::test]
async fn a_request_on_the_desk_makes_the_vetter_side_due_a_refresh() {
    let (mut applicant, mut vetter, _) = ready().await;
    // Becoming a vetter asked for one already (`a_new_vetter_enrols_now…`); the loop took it.
    vetter.book.vetter_refresh_due = false;
    in_session(&mut applicant, &mut vetter).await;
    assert!(
        vetter.book.vetter_refresh_due,
        "the accepted request asks for a re-read"
    );
    assert!(
        !serde_json::to_string(&vetter.book)
            .unwrap()
            .contains("vetter_refresh_due"),
        "a run-only flag is never saved"
    );
}

// ---------------------------------------------------------------------------------------------
// Enrolment answers that arrive late, or cannot be opened
// ---------------------------------------------------------------------------------------------

/// A vetter at `COMMUNITY` that has asked to enrol under October: the request the VTA built, and
/// the community's answer to it, signed as the community signs. Only the VTA can open the
/// answer, so its content is a placeholder here.
async fn vetter_asking_to_enrol() -> (Party, TrustTask<Value>, Message) {
    let mut vetter = Party::new(7).member_of(COMMUNITY);
    let params: super::hidden::HiddenParams = serde_json::from_value(hidden_params()).unwrap();
    let engine = super::pcs_vta::VetterView {
        id: "z3Vetter".into(),
        pending_labels: vec!["vetter/2026-10".into()],
        ..Default::default()
    };
    vetter
        .book
        .hidden_vetter
        .push(hidden_vetter(vetter.persona, params, engine));
    let body = wire::pcs::RootRequest {
        label: "vetter/2026-10".into(),
        id: "z3Vetter".into(),
        request: json!({ "commitment": "z3Commitment" }),
    };
    let request = wire::pcs_root_request(&vetter.did, COMMUNITY, &body).unwrap();
    vetter
        .book
        .ask(asked(&request, vetter.persona, QueryKind::PcsRoot));
    let answer = wire::pcs::RootResponse {
        label: "vetter/2026-10".into(),
        pre_credential: "z3PreCredential".into(),
        ext: None,
    };
    let message = community_answer(&request, &answer).await;
    (vetter, request, message)
}

/// The enrolment answer the VTA was handed, if one was.
fn enrolment_for_the_vta(book: &VettingBook) -> Option<&wire::pcs::RootResponse> {
    book.pcs_inbox.iter().find_map(|item| match item {
        super::book::PcsInbound::Enrolled { answer, .. } => Some(answer),
        _ => None,
    })
}

/// The live failure: the community enrolled the vetter, its answer arrived after the question
/// had timed out, and was dropped — after which the community refuses every second request
/// under the label (`alreadyEnrolled`), so the vetter could not attest for the rest of the
/// month. A late answer to a label the VTA is waiting on is still handed to it.
#[tokio::test]
async fn an_enrolment_answered_after_its_question_timed_out_is_still_taken() {
    let (mut vetter, _request, answer) = vetter_asking_to_enrol().await;
    let now = SystemTime::now();
    let expired = vetter
        .book
        .expire_queries(now + Duration::from_secs(31), super::queries::QUERY_TIMEOUT);
    assert_eq!(expired.len(), 1, "the question timed out");
    let retry = vetter.book.hidden_vetter[0].unanswered_at(now);
    assert_eq!(
        retry,
        now + Duration::from_mins(1),
        "and is asked again, backed off"
    );

    let handled = vetter.receive(&answer, COMMUNITY).await;
    assert!(handled.changed);
    assert_eq!(
        enrolment_for_the_vta(&vetter.book).map(|a| a.label.as_str()),
        Some("vetter/2026-10"),
        "handed to the VTA, which holds what opens it"
    );
    assert!(vetter.book.pcs_due);
    let held = &vetter.book.hidden_vetter[0];
    assert_eq!(held.unanswered, 0, "an answer resets the backoff");
    assert!(held.retry_at.is_none());
}

/// An answer to a label the VTA is not waiting on, to a question we never asked, is not ours.
#[tokio::test]
async fn an_enrolment_answer_nobody_asked_for_is_dropped() {
    let (mut vetter, _request, answer) = vetter_asking_to_enrol().await;
    vetter.book.queries.clear();
    vetter.book.hidden_vetter[0].engine.pending_labels.clear();
    vetter.receive(&answer, COMMUNITY).await;
    assert!(enrolment_for_the_vta(&vetter.book).is_none());
}

/// An answer the VTA could not open is the same lock-out: the community issues one credential
/// per label. Recorded ([`super::book::HiddenVetterState::lost_enrolment`]), said, and the
/// schedule asks once more — a community may re-issue to the same identifier — and then stops
/// asking under the label until its next one.
#[test]
fn a_lost_enrolment_is_asked_for_once_more_then_waits_for_the_next_label() {
    let notice = Notice::HiddenEnrolmentLost {
        community: COMMUNITY.into(),
        label: "vetter/2026-10".into(),
    };
    assert!(
        notice.describe().contains("one credential per label"),
        "{}",
        notice.describe()
    );
    let params: super::hidden::HiddenParams = serde_json::from_value(hidden_params()).unwrap();
    let mut held = hidden_vetter(PersonaId::new(), params, engine_enrolled(&[]));
    held.lost_enrolment = Some("2026-10".into());
    let october = crate::time_fmt::utc_ymd_hms(2026, 10, 5, 15, 0, 0).unwrap();
    assert_eq!(
        held.plan(None, &[], october).owed,
        [super::hidden::Due::Enrol {
            period: "2026-10".into()
        }],
        "asked once more: the community may re-issue to the same identifier"
    );
    assert!(
        held.plan(None, &[], october).owed.is_empty(),
        "and only once"
    );
    // The next label is a new enrolment.
    let november = crate::time_fmt::utc_ymd_hms(2026, 11, 1, 9, 0, 0).unwrap();
    let live = super::hidden::HiddenParams {
        vetter_labels: vec!["vetter/2026-11".into(), "vetter/2026-10".into()],
        token_labels: vec!["token/2026-11".into(), "token/2026-10".into()],
        ..held.params.clone()
    };
    assert_eq!(
        held.plan(Some(&live), &[], november).owed,
        [super::hidden::Due::Enrol {
            period: "2026-11".into()
        }]
    );
}

/// `alreadyEnrolled` for a label we hold no credential under means the answer to an earlier
/// request was lost. The schedule asks once more — a community may re-issue it to the same
/// identifier (VTI #1972) — and, refused that too, stops asking under the label rather than
/// collecting the same refusal every pass.
#[tokio::test]
async fn already_enrolled_without_a_credential_asks_once_more_then_stops() {
    let (mut vetter, request, _) = vetter_asking_to_enrol().await;
    let refusal = community_refusal(&request, "vtc/vetting/vetters/pcs-root:alreadyEnrolled");
    vetter.receive(&refusal, COMMUNITY).await;
    let october = crate::time_fmt::utc_ymd_hms(2026, 10, 5, 15, 0, 0).unwrap();
    let outlook = vetter
        .book
        .hidden_outlook(COMMUNITY, vetter.persona, october)
        .unwrap();
    assert!(
        !outlook.enrolment_lost,
        "one more ask to come, so not given up on"
    );
    let held = &mut vetter.book.hidden_vetter[0];
    assert_eq!(held.lost_enrolment.as_deref(), Some("2026-10"));
    assert_eq!(held.plan(None, &[], october).owed.len(), 1, "one more ask");
    // Asked: not asked again, whatever the answer — a refusal leaves it spent, and an opened
    // re-issue clears the lost label altogether.
    assert!(held.lost_reasked);
    assert!(held.plan(None, &[], october).owed.is_empty());
    assert!(
        enrolment_for_the_vta(&vetter.book).is_none(),
        "a refused request issued nothing to open"
    );
    let outlook = vetter
        .book
        .hidden_outlook(COMMUNITY, vetter.persona, october)
        .unwrap();
    assert!(outlook.enrolment_lost);
}

/// The live failure: the vetter's VTA derived a new key (its engine record was replaced), so the
/// community refuses enrolment as `identifierRebound` — and asking again, or re-granting the
/// vetter role, only collected the same refusal. Now the refusal starts a check: enrolment is
/// held, the community is asked which key it bound, and its answer has the VTA asked to restore
/// that key.
#[tokio::test]
async fn a_rebound_refusal_asks_which_key_and_has_the_vta_restore_it() {
    let (mut vetter, request, _) = vetter_asking_to_enrol().await;
    let refusal = community_refusal(&request, "vtc/vetting/vetters/pcs-root:identifierRebound");
    let handled = vetter.receive(&refusal, COMMUNITY).await;
    assert!(handled.changed);
    assert!(vetter.book.vetter_refresh_due, "the check starts now");
    let october = crate::time_fmt::utc_ymd_hms(2026, 10, 5, 15, 0, 0).unwrap();
    {
        let held = &mut vetter.book.hidden_vetter[0];
        assert_eq!(
            held.key.as_ref().map(|k| &k.phase),
            Some(&super::binding::KeyPhase::Checking)
        );
        assert!(held.binding_read_due(SystemTime::now()));
        assert!(
            held.plan(None, &[], october).owed.is_empty(),
            "no enrolment that would only be refused again"
        );
    }
    let outlook = vetter
        .book
        .hidden_outlook(COMMUNITY, vetter.persona, october)
        .unwrap();
    assert!(outlook.key_held);

    // Asked: the community answers with the identifier it bound.
    vetter.book.vetter_refresh_due = false;
    let show = wire::pcs_binding_show_request(&vetter.did, COMMUNITY).unwrap();
    vetter
        .book
        .ask(asked(&show, vetter.persona, QueryKind::PcsBinding));
    vetter.book.hidden_vetter[0].binding_asked(SystemTime::now());
    let answer: super::binding::show::Response = serde_json::from_value(json!({
        "bound": true,
        "id": "z3Previous",
        "enrolledLabels": ["vetter/2026-09"],
    }))
    .unwrap();
    let message = community_answer(&show, &answer).await;
    let handled = vetter.receive(&message, COMMUNITY).await;
    assert!(handled.changed);
    assert!(vetter.book.vetter_refresh_due, "the VTA is asked at once");
    let held = &vetter.book.hidden_vetter[0];
    assert_eq!(held.recovery_due(), Some("z3Previous"));
    assert!(
        !serde_json::to_string(&vetter.book)
            .unwrap()
            .contains("z3Previous"),
        "the bound identifier is never stored"
    );
}

/// A refusal of the binding question is said, and the check is not asked again on every pass.
#[tokio::test]
async fn a_refused_binding_question_is_said_and_not_asked_every_pass() {
    let (mut vetter, request, _) = vetter_asking_to_enrol().await;
    let refusal = community_refusal(&request, "vtc/vetting/vetters/pcs-root:identifierRebound");
    vetter.receive(&refusal, COMMUNITY).await;
    let show = wire::pcs_binding_show_request(&vetter.did, COMMUNITY).unwrap();
    vetter
        .book
        .ask(asked(&show, vetter.persona, QueryKind::PcsBinding));
    let now = SystemTime::now();
    vetter.book.hidden_vetter[0].binding_asked(now);
    let refused = community_refusal(&show, super::binding::show::error_codes::NOT_A_MEMBER.code);
    let handled = vetter.receive(&refused, COMMUNITY).await;
    let notice = handled.notice.expect("said").describe();
    assert!(
        notice.contains("does not count you as a member"),
        "{notice}"
    );
    let held = &vetter.book.hidden_vetter[0];
    assert!(!held.binding_read_due(now + Duration::from_mins(1)));
    assert!(held.binding_read_due(now + super::binding::BINDING_REASK));
}

/// No credential and no token are states a vetter waits out — not "parameters could not be
/// read". The VTA refuses with `notEnrolled` / `noToken`, and the
/// desk says them in these words.
#[test]
fn attesting_without_a_credential_or_a_token_says_which() {
    use super::hidden::HiddenError;
    let not_enrolled = HiddenError::NotEnrolled.to_string();
    assert!(
        !not_enrolled.contains("could not be read"),
        "{not_enrolled}"
    );
    let no_token = HiddenError::NoToken.to_string();
    assert!(no_token.contains("no vetting token"), "{no_token}");
    assert!(!no_token.contains("could not be read"), "{no_token}");
}

/// The backoff after a silence: 1, 2, 4 … minutes, never more than an hour.
#[test]
fn an_unanswered_question_is_asked_again_backed_off_and_bounded() {
    use super::book::{HIDDEN_RETRY_CAP, hidden_retry_after};
    assert_eq!(hidden_retry_after(1), Duration::from_mins(1));
    assert_eq!(hidden_retry_after(2), Duration::from_mins(2));
    assert_eq!(hidden_retry_after(3), Duration::from_mins(4));
    assert_eq!(hidden_retry_after(7), HIDDEN_RETRY_CAP);
    assert_eq!(hidden_retry_after(u32::MAX), HIDDEN_RETRY_CAP);
}

/// A draw answered after its question timed out is still taken while the VTA is waiting on it:
/// the community served that tick and will not serve it again.
#[tokio::test]
async fn a_draw_answered_after_its_question_timed_out_is_still_taken() {
    let label = "token/2026-10";
    let (mut vetter, request) = vetter_with_a_draw_in_flight(label, 1);
    vetter.book.expire_queries(
        SystemTime::now() + Duration::from_secs(31),
        super::queries::QUERY_TIMEOUT,
    );
    assert!(vetter.book.queries.is_empty(), "the question timed out");
    let served = wire::pcs::TokensResponse {
        label: label.into(),
        tick: 1,
        pre_credentials: vec!["z3T1".into(), "z3T2".into(), "z3T3".into()],
        ext: None,
    };
    vetter
        .receive(&community_answer(&request, &served).await, COMMUNITY)
        .await;
    assert!(
        matches!(
            vetter.book.pcs_inbox.as_slice(),
            [super::book::PcsInbound::TokensServed { answer, .. }] if answer.tick == 1
        ),
        "handed to the VTA: {:?}",
        vetter.book.pcs_inbox
    );
    let held = &vetter.book.hidden_vetter[0];
    assert_eq!(
        held.last_ticks.get(label),
        Some(&1),
        "served, whatever the VTA makes of it"
    );
}

/// A new vetter does not wait for the schedule's next pass, which can be an hour away: the
/// grant arriving asks the loop to read the community and enrol now — and the enrolment's answer
/// asks it to draw the first tokens straight after.
#[tokio::test]
async fn a_new_vetter_enrols_now_rather_than_at_the_next_pass() {
    let mut vetter = Party::new(2).member_of(COMMUNITY);
    assert!(!vetter.book.vetter_refresh_due);
    vetter.named_vetter().await;
    assert!(
        vetter.book.vetter_refresh_due,
        "the grant asks for the vetter side to run at once"
    );
}

/// An answer that arrives after a restart — every question forgotten — still reaches the VTA,
/// which kept what opens it and says it is waiting on the label. And what was queued for the VTA
/// survives the restart: the community answers an enrolment once and keeps no copy.
#[tokio::test]
async fn an_enrolment_answer_after_a_restart_still_reaches_the_vta() {
    let (mut vetter, _request, answer) = vetter_asking_to_enrol().await;
    // The restart: the book as saved and loaded again, and every question forgotten.
    let saved = serde_json::to_value(&vetter.book).unwrap();
    vetter.book = serde_json::from_value(saved).unwrap();
    assert!(vetter.book.queries.is_empty());

    vetter.receive(&answer, COMMUNITY).await;
    assert!(enrolment_for_the_vta(&vetter.book).is_some());
    let saved = serde_json::to_value(&vetter.book).unwrap();
    let again: VettingBook = serde_json::from_value(saved).unwrap();
    assert!(
        enrolment_for_the_vta(&again).is_some(),
        "the queue for the VTA is saved"
    );
}

/// A record written by a build that ran the engine on this device is read, its key dropped, and
/// the vetting started again through the VTA — said once, and never written back.
#[test]
fn a_local_engine_from_an_earlier_build_is_dropped_on_load() {
    let persona = PersonaId::new();
    let mut stored = serde_json::to_value(hidden_vetter(
        persona,
        serde_json::from_value(hidden_params()).unwrap(),
        engine_enrolled(&[]),
    ))
    .unwrap();
    stored["snapshot"] = json!({ "usk": "z3SecretKey", "id": "z3Old" });
    stored["enrolmentsAsked"] = json!([{ "blinding": "secret" }]);
    stored["enrolledAt"] = json!({ "2026-10": "2026-10-01T00:00:00Z" });
    let mut book = VettingBook::default();
    book.hidden_vetter
        .push(serde_json::from_value(stored).unwrap());
    assert!(book.hidden_vetter[0].local_engine_dropped);

    assert_eq!(book.forget_local_engines(), 1);
    assert!(
        book.hidden_vetter[0].enrolled_at.is_empty(),
        "enrolment starts again"
    );
    assert_eq!(book.retired.len(), 1, "and it is said");
    assert_eq!(book.forget_local_engines(), 0, "once");
    let saved = serde_json::to_string(&book).unwrap();
    assert!(
        !saved.contains("z3SecretKey"),
        "the key is never written back: {saved}"
    );
    assert!(!saved.contains("secret"), "nor the blinding: {saved}");
}

/// A manifest is not fetched again within seconds of the last ask or answer, nor while a
/// question for it is open — `d` pressed three times fetched it three times (R1.4).
#[test]
fn a_manifest_is_not_asked_for_again_within_seconds() {
    let now = SystemTime::now();
    let mut book = VettingBook::default();
    assert!(!book.manifest_recently_asked(COMMUNITY, now));
    book.mode_asked(COMMUNITY, now);
    assert!(book.manifest_recently_asked(COMMUNITY, now + Duration::from_secs(5)));
    assert!(!book.manifest_recently_asked(COMMUNITY, now + super::mode::MANIFEST_MIN_GAP));
    book.ask(super::queries::CommunityQuery {
        document_id: "m1".into(),
        community: COMMUNITY.into(),
        persona: PersonaId::new(),
        kind: QueryKind::Manifest,
        sent_at: now,
    });
    assert!(
        book.manifest_recently_asked(COMMUNITY, now + Duration::from_mins(5)),
        "an open question is answered once, for everyone"
    );
}

/// first-vtc's live manifest (`manifest/0.3`), as its REST route served it: three criteria
/// without vetting and one, `vetted-member`, that publishes hidden vetting in `ext` — alongside
/// named vetters, never `extCritical`.
const FIRST_VTC_MANIFEST: &str = include_str!("../../tests/fixtures/first-vtc-manifest-0.3.json");

fn first_vtc() -> (
    String,
    super::protocol::Manifest,
    Vec<super::protocol::CriterionMeta>,
    Value,
) {
    let document: Value = serde_json::from_str(FIRST_VTC_MANIFEST).unwrap();
    let payload = document["payload"].clone();
    let community = payload["communityDid"].as_str().unwrap().to_string();
    let (parsed, meta) =
        super::protocol::read_manifest(super::protocol::JoinProtocol::V0_4, &payload)
            .expect("the live manifest parses");
    (community, parsed, meta, payload)
}

/// The live failure: an application started from what the book already knew of first-vtc —
/// the join page's route — took the criterion's requirements and dropped its hidden-vetting
/// parameters, so it stayed on named vetting under a criterion that hides its vetters. Both
/// routes now decide the path the same way: hidden, since `vetted-member` offers it alongside
/// named vetters and nothing is under way.
#[tokio::test]
async fn an_application_started_from_the_book_takes_up_first_vtcs_hidden_vetting() {
    let (community, parsed, meta, raw) = first_vtc();
    let mut party = Party::new(1);
    let now = SystemTime::now();
    party.book.learn_manifest_in(
        &community,
        &parsed,
        Some(super::protocol::JoinProtocol::V0_4),
        &meta,
        now,
    );
    party.book.learn_mode(&community, &raw, None, now);
    let id = party
        .book
        .start_application(&community, party.persona, &party.did, now)
        .unwrap()
        .id
        .clone();
    assert!(party.book.adopt_known_requirements(&id).unwrap());
    let app = party
        .book
        .application_mut(&community, party.persona)
        .unwrap();
    assert_eq!(app.criterion_id.as_deref(), Some("vetted-member"));
    assert!(app.hidden.is_some(), "the hidden path, from the book");
    assert!(app.hidden_app_owed(), "its own engine owed at the VTA");

    // The manifest read again agrees, and changes nothing.
    assert!(!app.adopt_manifest(&parsed, &raw).unwrap());
    assert!(app.hidden.is_some());

    let shown = party.book.application_vetting(&id).unwrap();
    assert_eq!(shown.path, super::applicant::VettingPath::Hidden);
    assert_eq!(shown.paths, super::book::CriterionPaths::Either);
    assert_eq!(
        shown.description.as_deref(),
        Some("One vetter must confirm who you are")
    );
}

/// The second criterion's digest in a community offering two ways to be vetted.
const NAMED_DIGEST: &str = "zQmNamedCriterionDigestAbcdefgh";

/// A community publishing two vetting criteria: `named` (named statements only) first, then
/// `vetted`, which runs hidden vetting — alongside named vetters, or (`critical`) alone.
fn mixed_manifest(critical: bool) -> (super::protocol::Manifest, Value) {
    let hidden = manifest_raw_with_ext(
        json!({ super::hidden::HIDDEN_VETTING_NS: hidden_params() }),
        critical.then(|| json!([super::hidden::HIDDEN_VETTING_NS])),
    );
    let mut named = hidden["criteria"][0].clone();
    named["id"] = json!("named");
    named["requirementsDigest"] = json!(NAMED_DIGEST);
    named["description"] = json!("Two people who know you");
    let vetting = named["vetting"].as_object_mut().unwrap();
    vetting.remove("ext");
    vetting.remove("extCritical");
    let mut raw = hidden.clone();
    raw["criteria"] = json!([named, hidden["criteria"][0].clone()]);
    (read_as_kept(&raw), raw)
}

/// One criterion, `vetted`, running hidden vetting — alongside named vetters, or (`critical`)
/// alone.
fn hidden_manifest(critical: bool) -> (super::protocol::Manifest, Value) {
    let raw = manifest_raw_with_ext(
        json!({ super::hidden::HIDDEN_VETTING_NS: hidden_params() }),
        critical.then(|| json!([super::hidden::HIDDEN_VETTING_NS])),
    );
    (read_as_kept(&raw), raw)
}

/// `raw`, a manifest as the wire carries it, as the client keeps it.
fn read_as_kept(raw: &Value) -> super::protocol::Manifest {
    super::protocol::read_manifest(super::protocol::JoinProtocol::V0_4, raw)
        .unwrap()
        .0
}

/// A book that has read `manifest` for [`COMMUNITY`].
fn learn(book: &mut VettingBook, manifest: &(super::protocol::Manifest, Value)) {
    let now = SystemTime::now();
    book.learn_manifest_in(COMMUNITY, &manifest.0, None, &[], now);
    book.learn_mode(COMMUNITY, &manifest.1, None, now);
}

/// A request that went out, as far as an application's progress goes.
fn sent_request() -> super::applicant::OutboundRequest {
    let now = SystemTime::now();
    super::applicant::OutboundRequest {
        document_id: "urn:uuid:sent".into(),
        vetter: "did:key:zVetter".into(),
        state: RequestState::Sent,
        eligibility: None,
        grant_status: None,
        sent_at: now,
        updated_at: now,
    }
}

/// A named statement, as far as an application's evidence goes.
fn held_statement() -> super::applicant::HeldStatement {
    let now = SystemTime::now();
    super::applicant::HeldStatement {
        id: "urn:uuid:held".into(),
        vetter: "did:key:zVetter".into(),
        method: VettingMethod::InPerson,
        declared_relationship: VettingRelationship::None,
        document_classes: vec![],
        claims_verified: vec!["name.legal".into()],
        identity_commitment: "z".into(),
        valid_from: now,
        valid_until: now + crate::time_fmt::days(30),
        received_at: now,
        credential: Value::Null,
    }
}

/// Named and hidden criteria side by side: a new application takes the hidden one — it names
/// no vetter — by either route, while one with a request already out keeps its own.
#[tokio::test]
async fn in_a_mixed_community_a_new_application_picks_the_hidden_criterion() {
    let manifest = mixed_manifest(false);
    let mut party = Party::new(1);
    learn(&mut party.book, &manifest);
    let now = SystemTime::now();
    let id = party
        .book
        .start_application(COMMUNITY, party.persona, &party.did, now)
        .unwrap()
        .id
        .clone();
    party.book.adopt_known_requirements(&id).unwrap();
    let app = party.application();
    assert_eq!(app.criterion_id.as_deref(), Some("vetted"));
    assert!(app.hidden.is_some());

    // The manifest route picks the same for a fresh application.
    let mut fresh = Application::new(COMMUNITY, party.persona, &party.did, now).unwrap();
    fresh.adopt_manifest(&manifest.0, &manifest.1).unwrap();
    assert_eq!(fresh.criterion_id.as_deref(), Some("vetted"));
    assert!(fresh.hidden.is_some());

    // One whose request already went out under `named` is not moved.
    let mut under_way = Application::new(COMMUNITY, party.persona, &party.did, now).unwrap();
    under_way.criterion_id = Some("named".into());
    under_way.requests.push(sent_request());
    under_way.adopt_manifest(&manifest.0, &manifest.1).unwrap();
    assert_eq!(under_way.criterion_id.as_deref(), Some("named"));
    assert!(under_way.hidden.is_none());
}

/// Under a criterion that offers both paths, an application that already sent a named request
/// stays named — its request carries no identifier a proof could be made to. A criterion that
/// takes the proof alone leaves no choice.
#[tokio::test]
async fn an_application_under_way_keeps_its_named_path_under_a_criterion_offering_both() {
    let now = SystemTime::now();
    let mut app = Application::new(COMMUNITY, PersonaId::new(), "did:key:zA", now).unwrap();
    app.requests.push(sent_request());
    let alongside = hidden_manifest(false);
    app.adopt_manifest(&alongside.0, &alongside.1).unwrap();
    assert!(app.hidden.is_none(), "kept named");

    let critical = hidden_manifest(true);
    app.adopt_manifest(&critical.0, &critical.1).unwrap();
    assert!(app.hidden.is_some(), "the proof is the only path");
}

/// Before any evidence, `p` walks the ways a community offers — the other path of the same
/// criterion, then the next criterion — and once a statement is held, it refuses.
#[tokio::test]
async fn an_application_switches_criterion_and_path_before_evidence_only() {
    use super::applicant::VettingPath;
    use super::book::CriterionPaths;

    let manifest = mixed_manifest(false);
    let mut party = Party::new(1);
    learn(&mut party.book, &manifest);
    let id = party
        .book
        .start_application(COMMUNITY, party.persona, &party.did, SystemTime::now())
        .unwrap()
        .id
        .clone();
    party.book.adopt_known_requirements(&id).unwrap();
    // The VTA created the hidden path's engine.
    party.application().hidden_app = Some(super::pcs_vta::ApplicationView {
        application_id: "app-1".into(),
        id: "z3Applicant".into(),
        attestations: Vec::new(),
    });

    let options = party.book.vetting_options(COMMUNITY);
    let ways: Vec<(&str, VettingPath)> = options
        .iter()
        .map(|o| (o.criterion_id.as_str(), o.path))
        .collect();
    assert_eq!(
        ways,
        vec![
            ("named", VettingPath::Named),
            ("vetted", VettingPath::Hidden),
            ("vetted", VettingPath::Named),
        ]
    );

    let now = party.book.switch_vetting(&id).unwrap();
    assert_eq!(
        (now.criterion_id.as_str(), now.path, now.paths),
        ("vetted", VettingPath::Named, CriterionPaths::Either)
    );
    assert!(party.application().hidden.is_none());
    assert!(
        party.application().hidden_app.is_some(),
        "its engine at the VTA is kept for a switch back"
    );

    let now = party.book.switch_vetting(&id).unwrap();
    assert_eq!(now.criterion_id, "named");
    assert_eq!(
        party.application().requirements_digest.as_deref(),
        Some(NAMED_DIGEST)
    );
    assert_eq!(now.description.as_deref(), Some("Two people who know you"));
    assert!(
        party.application().criterion_repicked.is_none(),
        "a switch is not a re-pick"
    );

    let now = party.book.switch_vetting(&id).unwrap();
    assert_eq!(
        (now.criterion_id.as_str(), now.path),
        ("vetted", VettingPath::Hidden)
    );
    assert!(party.application().hidden.is_some());
    assert!(party.application().hidden_id().is_some());

    // Evidence fixes it.
    party.application().statements.push(held_statement());
    let refused = party.book.switch_vetting(&id).unwrap_err();
    assert!(refused.contains("already holds vetting"), "{refused}");
}

/// A criterion the community no longer publishes is re-picked, and the application says which
/// it was.
#[tokio::test]
async fn a_stale_criterion_is_repicked_and_said() {
    let manifest = mixed_manifest(false);
    let now = SystemTime::now();
    let mut app = Application::new(COMMUNITY, PersonaId::new(), "did:key:zA", now).unwrap();
    app.criterion_id = Some("retired".into());
    assert!(app.adopt_manifest(&manifest.0, &manifest.1).unwrap());
    assert_eq!(app.criterion_id.as_deref(), Some("vetted"), "hidden first");
    assert_eq!(app.criterion_repicked.as_deref(), Some("retired"));
}

/// The vetter follows the request, not the community: under a criterion running hidden vetting
/// alongside named vetters, a request without a PCS identifier is a named request.
#[tokio::test]
async fn the_vetter_attests_named_for_a_named_request_and_pcs_for_a_hidden_one() {
    use super::book::RequestVetting;
    let alongside = hidden_manifest(false);

    // A named request, under a criterion that also accepts PCS ZKP.
    let (mut applicant, mut vetter, _) = ready().await;
    learn(&mut vetter.book, &alongside);
    assert!(vetter.book.pcs_zkp(COMMUNITY), "the community runs PCS ZKP");
    assert!(
        applicant.application().hidden.is_none(),
        "this one is named"
    );
    let (request_id, _) = in_session(&mut applicant, &mut vetter).await;
    assert_eq!(
        vetter.book.request_vetting(&request_id),
        RequestVetting::Named {
            criterion: Some("vetted".into())
        }
    );

    // A hidden request carries the identifier.
    let (mut applicant, mut vetter, _) = ready().await;
    learn(&mut vetter.book, &alongside);
    applicant
        .application()
        .adopt_manifest(&alongside.0, &alongside.1)
        .unwrap();
    assert!(applicant.application().hidden.is_some());
    // The VTA created the application's engine: its identifier is what the request carries.
    applicant.application().hidden_app = Some(super::pcs_vta::ApplicationView {
        application_id: "app-1".into(),
        id: "z3Applicant".into(),
        attestations: Vec::new(),
    });
    let (request_id, _) = in_session(&mut applicant, &mut vetter).await;
    assert_eq!(
        vetter.book.request_vetting(&request_id),
        RequestVetting::Hidden
    );

    // A named request under a criterion that takes the proof alone has nothing to attest to.
    let (mut applicant, mut vetter, _) = ready().await;
    learn(&mut vetter.book, &hidden_manifest(true));
    let (request_id, _) = in_session(&mut applicant, &mut vetter).await;
    assert_eq!(
        vetter.book.request_vetting(&request_id),
        RequestVetting::HiddenWithoutId {
            criterion: "vetted".into()
        }
    );
}

/// An enrolment the VTA still holds is waited on — across a restart that forgot the question —
/// and asked for again only once it has gone unanswered for [`ENROLMENT_ANSWER_WAIT`]: the VTA
/// replaces a pending request when asked again, which would leave the community's answer to the
/// first unable to open.
#[test]
fn an_enrolment_the_vta_still_holds_is_waited_on_then_asked_again() {
    use super::book::ENROLMENT_ANSWER_WAIT;
    let params: super::hidden::HiddenParams = serde_json::from_value(hidden_params()).unwrap();
    let engine = super::pcs_vta::VetterView {
        pending_labels: vec!["vetter/2026-10".into()],
        ..Default::default()
    };
    let mut held = hidden_vetter(PersonaId::new(), params, engine);
    let now = SystemTime::now();
    assert!(
        !held.enrolment_pending("2026-10", now),
        "not asked from this install: nothing to wait on"
    );
    held.enrol_asked_at = Some(now);
    assert!(held.enrolment_pending("2026-10", now + Duration::from_mins(5)));
    assert!(!held.enrolment_pending("2026-10", now + ENROLMENT_ANSWER_WAIT));
    held.engine.pending_labels.clear();
    assert!(
        !held.enrolment_pending("2026-10", now),
        "taken in, or refused: nothing pending at the VTA"
    );
}

const CRITERION_DIGEST: &str = "zQmbWqxBEKC3P8tqsKc98xmWNzrzDtRLMiMPL8wBuTGsMnR";

/// A wallet session's answers — the session opened, then where it stands — reach the question
/// that asked, and only once: a join waiting on one resumes on its own question's answer.
#[tokio::test]
async fn wallet_session_answers_reach_the_question_that_asked() {
    use super::queries::wallet_session::{start::v0_1 as start, status::v0_1 as status};
    let mut applicant = Party::new(1);

    let request =
        wire::wallet_session_start_request(&applicant.did, COMMUNITY, CRITERION_DIGEST).unwrap();
    assert_eq!(request.payload["criterion"], CRITERION_DIGEST);
    applicant.book.ask(asked(
        &request,
        applicant.persona,
        QueryKind::WalletSessionStart,
    ));
    let opened: start::Response = serde_json::from_value(json!({
        "sessionId": "s1-0123456789abcdef",
        "walletUri": "swiyu-verify://?client_id=x&request_uri=y",
        "clientId": "decentralized_identifier:did:example:verifier",
        "dcqlQuery": { "credentials": [] },
        "expiresAt": "2030-01-01T00:00:00Z"
    }))
    .unwrap();
    let handled = applicant
        .receive(&community_answer(&request, &opened).await, COMMUNITY)
        .await;
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::WalletSessionStarted { ref query, ref session, .. })
            if *query == request.id && session.wallet_uri.starts_with("swiyu-verify://")
    ));

    let poll =
        wire::wallet_session_status_request(&applicant.did, COMMUNITY, "s1-0123456789abcdef")
            .unwrap();
    applicant.book.ask(asked(
        &poll,
        applicant.persona,
        QueryKind::WalletSessionStatus,
    ));
    let presented: status::Response = serde_json::from_value(json!({
        "sessionId": "s1-0123456789abcdef",
        "state": "presented",
        "expiresAt": "2030-01-01T00:00:00Z"
    }))
    .unwrap();
    let answer = community_answer(&poll, &presented).await;
    let handled = applicant.receive(&answer, COMMUNITY).await;
    assert!(matches!(
        handled.answer,
        Some(CommunityAnswer::WalletSessionStatus { ref query, ref status, .. })
            if *query == poll.id && status.state == status::ResponseState::Presented
    ));
    // Taken once: the same answer again is to nothing we asked.
    let handled = applicant.receive(&answer, COMMUNITY).await;
    assert!(handled.answer.is_none());
}

/// A criterion asking for an SD-JWT VC is one a wallet can answer; its types are what the page
/// names. One asking only for a W3C credential is not.
#[test]
fn a_criterion_a_wallet_can_answer_is_told_by_its_query() {
    use super::book::wallet_query;
    let query = |v: Value| v.as_object().unwrap().clone();
    let (wallet, types) = wallet_query(&query(json!({ "credentials": [
        { "id": "pid", "format": "dc+sd-jwt", "meta": { "vct_values": ["urn:eudi:pid:1"] } },
        { "id": "member", "format": "ldp_vc", "meta": { "type_values": [["Membership"]] } }
    ]})));
    assert!(wallet);
    assert_eq!(types, ["urn:eudi:pid:1"]);
    let (wallet, types) = wallet_query(&query(json!({ "credentials": [
        { "id": "member", "format": "ldp_vc" }
    ]})));
    assert!(!wallet && types.is_empty());
    assert!(!wallet_query(&serde_json::Map::new()).0);
}
