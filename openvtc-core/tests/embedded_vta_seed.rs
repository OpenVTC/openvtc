//! Setting up a VTA never replaces the master seed of another one. A test
//! binary of its own, as the credential store is set for the whole process.
#![cfg(feature = "embedded-vta")]

use std::{fs, sync::Arc};

use openvtc_core::{
    embedded_vta::{self, Identity, ProgressSink, QuickStart},
    secure_store,
};

#[tokio::test(flavor = "multi_thread")]
async fn a_seed_in_the_credential_store_is_never_replaced() {
    let dir = tempfile::tempdir().unwrap();
    let secrets = dir.path().join("secrets");
    keyring_core::set_default_store(secure_store::file::Store::new(secrets.clone(), None));
    let quick_start = |folder: &str| QuickStart {
        root: dir.path().join(folder),
        keyring_service: Some("openvtc-vta-default".into()),
        vta_name: "seed-test".into(),
        identity: Identity::LocalDidKey,
        mediator_did: None,
    };
    let sink = ProgressSink(Arc::new(|_| {}));

    embedded_vta::provision(&quick_start("first"), &sink)
        .await
        .expect("nothing is in the way");
    let seed = secrets.join("openvtc-vta-default.master_seed.secret");
    let before = fs::read(&seed).expect("the seed is in the store");

    // The same name, and a folder that does not show the first VTA.
    let refused = embedded_vta::provision(&quick_start("second"), &sink).await;
    assert!(
        fs::read(&seed).unwrap() == before,
        "the first VTA's seed was replaced"
    );
    let reason = refused.unwrap_err().to_string();
    assert!(reason.contains("`openvtc-vta-default`"), "{reason}");
    assert!(!dir.path().join("second").exists(), "nothing is written");

    // An entry that cannot be read counts as there.
    fs::remove_file(&seed).unwrap();
    fs::create_dir(&seed).unwrap();
    let refused = embedded_vta::provision(&quick_start("second"), &sink).await;
    assert!(refused.unwrap_err().to_string().contains("cannot be read"));
    assert!(!dir.path().join("second").exists(), "nothing is written");
}
