//! The quick start end to end against a real DID hosting service and mediator:
//! what the wizard's backend runs (`setup_quickstart_actions`). Ignored unless
//! asked for, because it needs a host with self-registration open and a fresh
//! invite:
//!
//! ```sh
//! OPENVTC_QS_HOST=http://localhost:8634 OPENVTC_QS_TOKEN=inv_… OPENVTC_QS_CLAIM=XXXX-XXXX-XXXX \
//! VTA_ALLOW_PRIVATE_ENDPOINTS=true \
//!   cargo test -p openvtc-core --features embedded-vta --test embedded_vta_live -- --ignored --nocapture
//! ```
//!
//! `OPENVTC_QS_MEDIATOR` overrides the suggested mediator.
#![cfg(feature = "embedded-vta")]

use std::sync::Arc;

use openvtc_core::embedded_vta::{self, Identity, ProgressSink, QuickStart, SUGGESTED_MEDIATORS};
use vta_sdk::client::{AutoConnect, CreateContextRequest, VtaClient};

#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a live DID hosting service and an invite (skips without them)"]
async fn quick_start_against_a_live_host() {
    // CI runs the ignored suites (`-- --ignored`); this one needs a live host
    // and a single-use invite nobody has handed it there, so it has nothing to
    // check and says so rather than failing.
    let (Ok(host), Ok(token), Ok(claim)) = (
        std::env::var("OPENVTC_QS_HOST"),
        std::env::var("OPENVTC_QS_TOKEN"),
        std::env::var("OPENVTC_QS_CLAIM"),
    ) else {
        eprintln!(
            "skipped: set OPENVTC_QS_HOST, OPENVTC_QS_TOKEN and OPENVTC_QS_CLAIM to run the \
             quick start against a live DID hosting service"
        );
        return;
    };
    let mediator =
        std::env::var("OPENVTC_QS_MEDIATOR").unwrap_or_else(|_| SUGGESTED_MEDIATORS[0].did.into());

    let offer = embedded_vta::discover_host(&host).await.expect("discover");
    println!("host {} offers {:?}", offer.service_did, offer.domains);
    let domain = offer
        .domains
        .iter()
        .find(|d| d.admits_invites)
        .expect("a domain that admits invites");
    let name = format!("qs-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let url = embedded_vta::hosted_url(
        &domain.domain,
        domain.path_prefixes.first().map(String::as_str),
        &name,
    )
    .unwrap();

    let root = tempfile::tempdir().unwrap();
    let qs = QuickStart {
        root: root.path().join("vta"),
        keyring_service: None,
        vta_name: name.clone(),
        identity: Identity::Hosted {
            url: url.clone(),
            server_did: offer.service_did.clone(),
            invite_token: token,
            claim_code: claim,
            referral_via: None,
            referral_label: Some("openvtc quick-start live test".into()),
        },
        mediator_did: Some(mediator),
    };
    let sink = ProgressSink(Arc::new(|l| println!("  setup: {l}")));
    let p = embedded_vta::provision(&qs, &sink)
        .await
        .expect("provision");
    println!("VTA DID {}", p.vta_did);
    assert!(p.vta_did.starts_with("did:scid:vh:1:"), "{}", p.vta_did);

    let vta = embedded_vta::start(&p.config_path, 0).await.expect("start");
    let port = vta.rest_port();
    let client = VtaClient::connect_auto(AutoConnect {
        vta_url: &vta.rest_url(),
        vta_did: &p.vta_did,
        credential_did: &p.admin_did,
        private_key_multibase: &p.admin_private_key_mb,
        mediator_did: None,
    })
    .await
    .expect("connect as admin")
    .client;
    client
        .create_context(CreateContextRequest::new("openvtc", "OpenVTC"))
        .await
        .expect("create the openvtc context");

    // The host serves the DID's log.
    let log = reqwest::get(format!("{url}/did.jsonl"))
        .await
        .expect("fetch the log")
        .status();
    assert!(log.is_success(), "the host serves the DID log: {log}");

    // The VTA knows its hosting account (vta/hosting-account/get).
    let account = client
        .dispatch_trust_task(
            "https://trusttasks.org/spec/vta/hosting-account/get/0.1",
            serde_json::json!({ "refresh": true }),
            30,
        )
        .await
        .expect("hosting-account/get");
    println!("hosting account: {account}");
    assert_eq!(account["registered"], true);

    vta.shutdown().await.unwrap();
    let again = embedded_vta::start(&p.config_path, port)
        .await
        .expect("restart");
    assert_eq!(again.rest_port(), port);
    // Give the restarted VTA a moment to connect to its mediator and renew.
    tokio::time::sleep(std::time::Duration::from_secs(8)).await;
    again.shutdown().await.unwrap();
}
