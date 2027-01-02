//! A profile written by an earlier release still opens, with everything in it.
//!
//! The encrypted tier is one JSON document. If a single value in it no longer parses, the
//! whole profile stays shut, and a credential that no longer parses is set aside instead of
//! kept. No other test sees either: they all write and read with one version.
//!
//! `fixtures/openvtc-0.9.0-profiles.json` was written by openvtc-core 0.9.0 with throwaway
//! keys. It holds the same content twice: under an unlock code and the profile's own key, and
//! without either, which is how 0.9.0 leaves a profile it has just set up. `holds` is what
//! 0.9.0 itself read back. Keep the file, and add one for a release that changes what is
//! stored. Never write it anew with the current version: the test would then prove nothing.
//!
//! Without the smart card feature only: opening takes a PIN with it, and nothing here has one.
#![cfg(not(feature = "openpgp-card"))]

use affinidi_tdk::{TDK, common::config::TDKConfig};
use openvtc_core::{
    config::{Config, UnlockCode},
    secure_store,
};
use serde::Deserialize;
use serde_json::Value;
use std::{fs, path::PathBuf, sync::LazyLock};

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
struct Fixture {
    unlock_code: String,
    with_code: Files,
    no_key: Files,
    holds: Value,
}

#[derive(Deserialize)]
struct Files {
    config: String,
    secret: String,
}

static FIXTURE: LazyLock<Fixture> = LazyLock::new(|| {
    serde_json::from_str(include_str!("fixtures/openvtc-0.9.0-profiles.json")).expect("the fixture")
});

/// The folder both profiles are in, as the process finds it: the variable and the credential
/// store are process-wide, so they are set once, before any test uses them.
static HOME: LazyLock<PathBuf> = LazyLock::new(|| {
    let dir = tempfile::tempdir().expect("a folder").keep();
    // SAFETY: set once, under the lock of this static, and every test reads this static first.
    #[allow(unsafe_code)]
    unsafe {
        std::env::set_var("OPENVTC_CONFIG_PATH", &dir)
    };
    let secrets = secure_store::secrets_dir("with-code").expect("the secrets folder");
    fs::create_dir_all(&secrets).expect("the secrets folder");
    for (name, files) in [
        ("with-code", &FIXTURE.with_code),
        ("no-key", &FIXTURE.no_key),
    ] {
        fs::write(dir.join(format!("config-{name}.json")), &files.config).expect("config");
        fs::write(secret_file(&secrets, name), &files.secret).expect("secret");
    }
    keyring_core::set_default_store(secure_store::file::Store::new(secrets, None));
    dir
});

fn secret_file(secrets: &std::path::Path, profile: &str) -> PathBuf {
    secrets.join(format!("openvtc.{profile}.secret"))
}

/// The opening the program does at start.
async fn open(profile: &str, code: Option<&str>) -> Config {
    let mut tdk = TDK::new(
        TDKConfig::builder()
            .with_load_environment(false)
            .build()
            .expect("TDK config"),
        None,
    )
    .await
    .expect("TDK");
    let code = code.map(|c| UnlockCode::for_existing(c).expect("unlock code"));
    let public = Config::load_step1(profile).expect("the plaintext tier");
    let (config, session) = Config::load_step2(&mut tdk, profile, public, code.as_ref(), None)
        .await
        .expect("the profile opens");
    assert!(session.is_none(), "this profile has no VTA");
    config
}

/// Whether a stored value came back as it was.
///
/// Windows counts `SystemTime` in steps of 100 ns, so a time written elsewhere comes back
/// there without its last two digits. Only that is let through, and only on Windows.
fn same(was: &Value, is: &Value) -> bool {
    was == is
        || cfg!(windows)
            && is.is_string()
            && was.as_str().and_then(to_100_ns).as_deref() == is.as_str()
}

/// An RFC 3339 time in UTC with nine decimals, cut to 100 ns. `None` for any other text.
fn to_100_ns(time: &str) -> Option<String> {
    let decimals = time.strip_suffix('Z')?.split_once('.')?.1;
    let nine = decimals.len() == 9 && decimals.bytes().all(|b| b.is_ascii_digit());
    (nine && affinidi_time::parse_rfc3339(time).is_ok())
        .then(|| format!("{}00Z", &time[..time.len() - 3]))
}

/// Every value of `was` is in `is`. A later release may add members; it may not lose any.
fn missing(was: &Value, is: &Value, at: &str, out: &mut Vec<String>) {
    match (was, is) {
        (Value::Object(was), Value::Object(is)) => {
            for (key, value) in was {
                match is.get(key) {
                    Some(now) => missing(value, now, &format!("{at}/{key}"), out),
                    None => out.push(format!("{at}/{key} is gone")),
                }
            }
        }
        (Value::Array(was), Value::Array(is)) if was.len() == is.len() => {
            // Kept in a map, written as a list: in no order.
            let sorted = |list: &[Value]| {
                let mut list = list.to_vec();
                if at.ends_with("/relationships") {
                    list.sort_by_key(|v| v["task_id"].to_string());
                }
                list
            };
            for (i, (was, is)) in sorted(was).iter().zip(&sorted(is)).enumerate() {
                missing(was, is, &format!("{at}[{i}]"), out);
            }
        }
        _ if same(was, is) => {}
        _ => out.push(format!("{at} was {was}, is {is}")),
    }
}

fn holds_everything(config: &Config) {
    let mut now = serde_json::to_value(&config.private).expect("the encrypted tier");
    now["account"] = serde_json::to_value(&config.account).expect("the account");
    let mut lost = Vec::new();
    missing(&FIXTURE.holds, &now, "", &mut lost);
    assert!(lost.is_empty(), "{}", lost.join("\n"));

    assert_eq!(config.identities.len(), 2, "both personas have their keys");
    assert!(config.integrity.is_clean(), "{:?}", config.integrity);
}

#[tokio::test]
async fn a_profile_of_0_9_0_opens_with_everything_in_it_and_again_after_a_save() {
    LazyLock::force(&HOME);
    let code = Some(FIXTURE.unlock_code.as_str());
    let config = open("with-code", code).await;
    holds_everything(&config);
    config.save("with-code").expect("saves");
    let config = open("with-code", code).await;
    holds_everything(&config);
    // The second save also records that the older keys are no longer accepted.
    config.save("with-code").expect("saves");
    holds_everything(&open("with-code", code).await);
}

/// The first save gives the profile its own key, in two writes: the secrets, then the
/// config. A stop between them leaves the new key next to a config sealed under the old one.
#[tokio::test]
async fn a_profile_of_0_9_0_without_its_own_key_survives_a_stop_between_the_two_writes() {
    let config_file = HOME.join("config-no-key.json");
    let config = open("no-key", None).await;
    holds_everything(&config);
    let before = fs::read(&config_file).expect("config");
    config.save("no-key").expect("saves");
    assert_ne!(before, fs::read(&config_file).expect("config"));

    fs::write(&config_file, before).expect("config");
    let config = open("no-key", None).await;
    holds_everything(&config);
    config.save("no-key").expect("saves");
    holds_everything(&open("no-key", None).await);
}
