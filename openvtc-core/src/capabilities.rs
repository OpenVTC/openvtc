//! Capability Trust Task client for the TUI: query and manage a community's
//! pluggable capabilities.
//!
//! The wire layer — document builders, envelope parsing, and reply
//! classification — lives in the shared [`trust_tasks_capability_client`]
//! crate (re-exported below) so this client and the community service's hook
//! producer cannot drift on the contract. Only the two pieces that are
//! genuinely openvtc-specific stay here: signing with the persona key
//! ([`sign_document`]) and sending on the membership's transport
//! ([`send_capability_document`]).

use affinidi_data_integrity::{DataIntegrityProof, SignOptions};
use affinidi_tdk::secrets_resolver::secrets::Secret;
use serde_json::Value;
use trust_tasks_rs::TrustTask;

use crate::errors::OpenVTCError;

// The wire layer, shared with the community service (vtc-service hooks).
pub use trust_tasks_capability_client::{
    CAPABILITY_DISABLE_TYPE, CAPABILITY_ENABLE_TYPE, CAPABILITY_LIST_TYPE, CapabilityReply,
    CapabilitySummary, TRUST_TASK_ENVELOPE_TYPE, build_list_document, build_toggle_document,
    correlation_thread, parse_capability_reply, parse_envelope_document, parse_envelope_reply,
};

/// The type-URI prefix every `governance/capability/*` document shares: the
/// answers this client routes to the capability view, in every version.
pub const CAPABILITY_TYPE_PREFIX: &str = "https://trusttasks.org/spec/governance/capability/";

/// A request document as the builders here (and [`crate::git_ns::build`])
/// return it — named so a caller can hold one between building and sending
/// without depending on `trust-tasks-rs` itself.
pub type RequestDocument = TrustTask<Value>;

/// Attach an `eddsa-jcs-2022` Data-Integrity proof over `doc` (minus the
/// `proof` member), with `proofPurpose: authentication`, signed by the
/// document `issuer`'s **authentication** key — the persona proving it is the
/// party making the request. Every Trust Task request this client sends is
/// signed this way (a community requires a document proof bound to the sender
/// on every request); `signing_secret` must therefore be a key the issuer's DID
/// document lists under `authentication`. This is the one signing path for a
/// request: there is no purpose to choose, so a request cannot go out under
/// `assertionMethod` by mistake. Signing is kept local rather than in the
/// shared crate: each consumer signs with its own signer and its own error
/// type, so the wire crate stays crypto-free.
///
/// NOTE: v1 signs directly in the client; routing the approval through the
/// delegated-execution consent flow is the planned upgrade
/// (`trust-task-delegation-architecture.md`).
pub async fn sign_document(
    doc: &mut TrustTask<Value>,
    signing_secret: &Secret,
) -> Result<(), OpenVTCError> {
    let mut doc_value = serde_json::to_value(&*doc)
        .map_err(|e| OpenVTCError::Config(format!("serialise capability document: {e}")))?;
    if let Some(obj) = doc_value.as_object_mut() {
        obj.remove("proof");
    }
    let proof = DataIntegrityProof::sign(
        &doc_value,
        signing_secret,
        SignOptions::new().with_proof_purpose("authentication"),
    )
    .await
    .map_err(|e| OpenVTCError::Config(format!("sign capability document: {e}")))?;
    let proof_value = serde_json::to_value(&proof)
        .map_err(|e| OpenVTCError::Config(format!("serialise proof: {e}")))?;
    doc.proof = Some(
        serde_json::from_value(proof_value)
            .map_err(|e| OpenVTCError::Config(format!("convert proof: {e}")))?,
    );
    Ok(())
}

/// Send `doc` to the community on the membership's own transport
/// ([`crate::community_send::send_document`]): TSP when `route` names the
/// community's TSP mediator, the DIDComm Trust Task envelope otherwise.
/// Returns [`correlation_thread`] of `doc` — the `threadId` the reply carries.
/// That value is fixed by the document, not by the send, so a caller should
/// take it from the document and wait on it *before* sending: the reply can be
/// dispatched before this future's result is.
///
/// Sending is fire-and-forget: `Ok` means handed to the transport, never that
/// the host received it; the caller owns a reply timeout.
///
/// This was DIDComm-only. A persona that joined over TSP then had its
/// capability and `git-ns/*` requests answered over DIDComm, on a route it
/// may not collect, and the views waited out their timeout on a reply the
/// community had sent.
pub async fn send_capability_document(
    route: &crate::community_send::Delivery<'_>,
    doc: &TrustTask<Value>,
) -> Result<String, OpenVTCError> {
    let body = serde_json::to_value(doc)
        .map_err(|e| OpenVTCError::Config(format!("serialise capability document: {e}")))?;
    let thid = correlation_thread(doc).to_string();
    crate::community_send::send_document(route, doc.id.clone(), body).await?;
    Ok(thid)
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    #[test]
    fn re_exported_builders_are_addressed() {
        let list = build_list_document("did:example:me", "did:example:vtc");
        assert_eq!(list.recipient.as_deref(), Some("did:example:vtc"));
        assert_eq!(list.type_uri.slug(), "governance/capability/list");

        let enable = build_toggle_document(
            "did:example:me",
            "did:example:vtc",
            "git-trust",
            "0.1",
            true,
        );
        assert_eq!(enable.payload["config"]["authority"], "did:example:vtc");
    }

    /// A capability list — a read — is signed like a write: issuer the
    /// persona, recipient the community, dated, a fresh id, and an
    /// `authentication` proof.
    #[tokio::test]
    async fn a_list_request_is_signed_for_authentication() {
        use affinidi_tdk::dids::{DID, KeyType};
        let (me, signer) = DID::generate_did_key(KeyType::Ed25519).unwrap();
        let mut a = build_list_document(&me, "did:example:vtc");
        let b = build_list_document(&me, "did:example:vtc");
        assert_ne!(a.id, b.id, "every request has its own id");
        sign_document(&mut a, &signer).await.unwrap();
        let v = serde_json::to_value(&a).unwrap();
        assert_eq!(v["issuer"], me.as_str());
        assert_eq!(v["recipient"], "did:example:vtc");
        assert!(v.get("issuedAt").is_some(), "{v}");
        assert_eq!(v["proof"]["proofPurpose"], "authentication");
    }

    /// A capability toggle acts on the community rather than making a claim,
    /// so it is signed with the authentication key under `authentication`
    /// (VTI-KEY-022), like every other request.
    #[tokio::test]
    async fn a_toggle_request_is_signed_for_authentication() {
        use affinidi_tdk::dids::{DID, KeyType};

        let (issuer_did, signer) =
            DID::generate_did_key(KeyType::Ed25519).expect("did:key generates");
        let mut doc =
            build_toggle_document(&issuer_did, "did:example:vtc", "git-trust", "0.1", true);

        sign_document(&mut doc, &signer).await.expect("signs");

        let proof = doc
            .proof
            .as_ref()
            .expect("a proof is attached")
            .as_single()
            .expect("one proof, not a proof set");
        assert_eq!(proof.proof_purpose, "authentication");
    }
}
