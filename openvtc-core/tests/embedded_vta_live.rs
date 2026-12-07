//! The quick start end to end against a real DID hosting service and mediator:
//! what the wizard's backend runs (`setup_quickstart_actions`). Ignored unless
//! asked for, because it needs a host with self-registration open and a fresh
//! invite:
//!
//! ```sh
//! OPENVTC_QS_HOST=http://localhost:8634 OPENVTC_QS_TOKEN=inv_… OPENVTC_QS_CLAIM=XXXX-XXXX-XXXX \
//! VTA_ALLOW_PRIVATE_ENDPOINTS=true VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1 \
//!   cargo test -p openvtc-core --features embedded-vta --test embedded_vta_live -- --ignored --nocapture
//! ```
//!
//! `OPENVTC_QS_MEDIATOR` overrides the suggested mediator.
//! `VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1` because these VTAs keep their
//! seed in a plaintext file (`keyring_service: None`), which a hardened VTA
//! refuses otherwise.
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

/// The move end to end against a live DID hosting service: quick start a VTA
/// (A) on the host, export and retire it, stage the backup as a **move** into
/// a fresh VTA (B) — which applies it at boot, as a hosted VTA's import does —
/// then reach B as OpenVTC's admin, cut over, and check the host still serves
/// the DID and B renews the hosting account. The transport of the import
/// itself (DIDComm/TSP) is VTI's to test; everything after it is here.
/// Ignored, and skipped without a host and invite, like the quick-start test.
#[tokio::test(flavor = "multi_thread")]
#[ignore = "needs a live DID hosting service and an invite (skips without them)"]
async fn move_against_a_live_host() {
    let (Ok(host), Ok(token), Ok(claim)) = (
        std::env::var("OPENVTC_QS_HOST"),
        std::env::var("OPENVTC_QS_TOKEN"),
        std::env::var("OPENVTC_QS_CLAIM"),
    ) else {
        eprintln!("skipped: set OPENVTC_QS_HOST, OPENVTC_QS_TOKEN and OPENVTC_QS_CLAIM");
        return;
    };
    let offer = embedded_vta::discover_host(&host).await.expect("discover");
    let domain = offer
        .domains
        .iter()
        .find(|d| d.admits_invites)
        .expect("a domain");
    let name = format!("mv-{}", &uuid::Uuid::new_v4().simple().to_string()[..8]);
    let url = embedded_vta::hosted_url(
        &domain.domain,
        domain.path_prefixes.first().map(String::as_str),
        &name,
    )
    .unwrap();
    let dir = tempfile::tempdir().unwrap();
    let sink = ProgressSink(Arc::new(|l| println!("  setup: {l}")));

    // A: the embedded VTA, on the host.
    let a_root = dir.path().join("vta-a");
    let a = embedded_vta::provision(
        &QuickStart {
            root: a_root.clone(),
            keyring_service: None,
            vta_name: name.clone(),
            identity: Identity::Hosted {
                url: url.clone(),
                server_did: offer.service_did.clone(),
                invite_token: token,
                claim_code: claim,
                referral_via: None,
                referral_label: Some("openvtc move live test".into()),
            },
            mediator_did: None,
        },
        &sink,
    )
    .await
    .expect("provision A");
    println!("A is {}", a.vta_did);
    embedded_vta::adopt(
        embedded_vta::start(&a.config_path, 0)
            .await
            .expect("start A"),
    )
    .await;

    // Export and retire A.
    let password = "correct horse battery staple, live";
    let record =
        embedded_vta::export_and_retire_at(&a_root, "live", &a.vta_did, password, dir.path())
            .await
            .expect("export and retire A");

    // B: a fresh VTA with an identity of its own, standing in for the hosted
    // one. Stage A's backup into it as a move, then boot it.
    let b_root = dir.path().join("vta-b");
    let b = embedded_vta::provision(
        &QuickStart {
            root: b_root.clone(),
            keyring_service: None,
            vta_name: "hosted".into(),
            identity: Identity::LocalDidKey,
            mediator_did: None,
        },
        &sink,
    )
    .await
    .expect("provision B");
    {
        let config = vta_service::config::AppConfig::load(Some(b.config_path.clone())).unwrap();
        let store = vta_service::store::Store::open_with(&config.store, &config.fjall).unwrap();
        let seed_store = vta_service::keys::seed_store::create_seed_store(&config).unwrap();
        let envelope =
            serde_json::from_slice(&std::fs::read(&record.backup_path).unwrap()).unwrap();
        let (payload, _) = vta_backup::ops::preview_import(&envelope, password)
            .await
            .expect("the backup opens");
        let target = vta_backup::BackupTarget {
            store: &store,
            environment: vta_sdk::protocols::backup_management::types::BackupEnvironment::Plain,
        };
        vta_backup::ops::stage_import(
            payload,
            vta_backup::ops::StageRequest {
                target: &target,
                config: &tokio::sync::RwLock::new(config),
                committer: &vta_backup::SeedStoreCommitter {
                    seed_store: &*seed_store,
                },
                // Staged as the importing administrator, as `pnm backup
                // import` or OpenVTC's direct import does: the restore record
                // names a DID, which `vta/restore/status` requires.
                auth: &{
                    let mut auth =
                        vta_service::auth::AuthClaims::unsafe_local_cli_super_admin("move-test");
                    auth.did = a.admin_did.clone();
                    auth
                },
                replace_identity: false,
                move_identity: true,
            },
        )
        .await
        .expect("stage the move");
        store.persist().await.unwrap();
    }
    let hosted = embedded_vta::start(&b.config_path, 0)
        .await
        .expect("boot B, applying the move");
    let hosted_url = hosted.rest_url();

    // OpenVTC reaches the hosted copy with A's admin credential, and it says
    // it was restored from A.
    let client = embedded_vta::probe_hosted(
        &a.vta_did,
        &a.admin_did,
        &a.admin_private_key_mb,
        Some(&hosted_url),
        None,
    )
    .await
    .expect("the hosted VTA answers as A");

    // The hosted DID stayed attached: B renews A's hosting account.
    let account = client
        .dispatch_trust_task(
            "https://trusttasks.org/spec/vta/hosting-account/get/0.1",
            serde_json::json!({ "refresh": true }),
            30,
        )
        .await
        .expect("hosting-account/get on B");
    println!("B's hosting account: {account}");
    assert_eq!(account["registered"], true);
    assert_eq!(account["hosting"]["account"]["state"], "active");

    let archive = embedded_vta::complete_move_at(&a_root).expect("cut over");
    assert!(!a_root.exists());
    assert!(archive.exists());

    let log = reqwest::get(format!("{url}/did.jsonl"))
        .await
        .unwrap()
        .status();
    assert!(log.is_success(), "the host still serves the DID: {log}");
    hosted.shutdown().await.unwrap();
}
