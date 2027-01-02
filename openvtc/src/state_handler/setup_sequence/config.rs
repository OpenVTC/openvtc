//! Contains specific Config extensions for the CLI Application.

use crate::state_handler::state::PublishState;

use affinidi_tdk::{TDK, messaging::profiles::ATMProfile, secrets_resolver::SecretsResolver};
use anyhow::{Result, bail};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use openvtc_core::{
    config::{
        Config, ConfigProtectionType, ExportedConfig, KeyBackend, KeyTypes, UnlockKey,
        account::{Account, KeyRef, PersonaId, PersonaRecord},
        passphrase_weakness,
        protected_config::ProtectedConfig,
        public_config::{PublicConfig, get_config_path},
        secured_config::{KeyInfoConfig, ProtectionMethod, passphrase_decrypt},
    },
    embedded_vta,
    identity::IdentityContext,
    logs::LogFamily,
    secure_store::{self, EntryStatus},
};
use secrecy::{ExposeSecret, SecretString};
use std::time::SystemTime;
use std::{
    collections::{BTreeMap, HashMap},
    fs,
};
use tokio::sync::watch;

use crate::state_handler::{
    setup_sequence::{ConfigProtection, MessageType, SetupState},
    state::State,
};

pub trait ConfigExtension {
    /// Imports a backup of openvtc configuration settings from an encrypted file
    /// state: OpenVTC backend state
    /// state_tx: State update channel transmitter
    /// import_unlock_passphrase: Passphrase used to decrypt the imported configuration
    /// new_unlock_passphrase: New passphrase to protect the imported configuration
    /// file: Path to the file containing the exported configuration
    /// profile: Profile name to import the configuration into
    /// replace_account: Whether an account already in the profile may be replaced
    fn import(
        state: &mut State,
        state_tx: &watch::Sender<std::sync::Arc<State>>,
        import_unlock_passphrase: &SecretString,
        new_unlock_passphrase: &SecretString,
        file: &str,
        profile: &str,
        replace_account: bool,
    ) -> Result<()>;

    /// State A (R-A-5): build and persist an **account-only** Config from the VTA
    /// bootstrap state — no persona, no community, no `did:webvh`, no mediator.
    /// The runtime loads this to a "no active community" state until a join.
    /// An account already in `profile` is left alone unless `replace_account`.
    async fn create_account(
        state: &SetupState,
        profile: &str,
        replace_account: bool,
    ) -> Result<Config>;

    /// State B: mint a persona (`did:webvh` + keys + mediator + runtime identity)
    /// into an existing account `config`, persist, and return its id. Used by the
    /// join flow (Stage 4) once a community has been chosen.
    ///
    /// The persona label/username is read from `state.username` — a name the
    /// *operator* chose in the create-persona overlay; the join flow clears it
    /// before minting, so it never needs a `SetupFlow` UI component just to
    /// carry one string.
    ///
    /// An **empty** `username` mints the persona unlabelled and leaves
    /// `public.friendly_name` alone: the join flow has no operator-chosen name
    /// to offer, and the community's name is not a name for the persona.
    async fn mint_persona_into(
        config: &mut Config,
        state: &SetupState,
        tdk: &TDK,
        profile: &str,
    ) -> Result<PersonaId>;

    /// [`mint_persona_into`](Self::mint_persona_into) without the save: write
    /// the persona into `config` in memory and return its id. The caller owns
    /// persisting it — the TUI loops force-flush through their
    /// `SaveScheduler`, the headless join saves directly.
    async fn mint_persona_in_memory(
        config: &mut Config,
        state: &SetupState,
        tdk: &TDK,
    ) -> Result<PersonaId>;
}

/// The operator-chosen name in `SetupState::username`, or `None` when there
/// isn't one.
///
/// Gates both the persona's `label` and the account's `public.friendly_name`.
/// A join passes nothing, and both fields are left alone; only a name the
/// operator actually typed sets them. Passing the *community's* name here (or a
/// rendering of its VTC DID) would label the persona with a community
/// identifier and make the account's self-display name the community it had
/// just joined — the top bar would then name that community twice.
fn operator_chosen_name(username: &str) -> Option<&str> {
    let name = username.trim();
    (!name.is_empty()).then_some(name)
}

/// Why a backup is not restored where the account's VTA is missing: the keys of
/// its personas are in the VTA. By its address, a VTA inside OpenVTC looks like
/// a separate one on the same machine, so the message holds for both.
pub(crate) const NO_LOCAL_VTA: &str = "This account's VTA was on the machine the backup is from, and \
     it is not in the backup, so the profile cannot be restored here. If it ran inside OpenVTC, \
     choose Settings, \"Move my VTA to a hosted VTA\" there, then make a new backup and restore \
     that one. If that machine is lost, set up a new profile.";

/// Whether the account in `export` used a VTA on its own machine, as one inside
/// OpenVTC is, and `profile` does not have that same VTA here.
fn vta_is_missing(export: &ExportedConfig, profile: &str) -> bool {
    export
        .sc
        .vta_url
        .as_deref()
        .and_then(embedded_vta::loopback_port)
        .is_some()
        && !export
            .sc
            .vta_did
            .as_deref()
            .is_some_and(|vta_did| embedded_vta::is_configured_as(profile, vta_did))
}

/// Why setup leaves a profile that holds an account alone: a new account or a
/// restored one would replace its config and its keys. With `own_vta` a backup
/// is meant whose VTA is in this profile, so another profile is no way out.
pub(crate) fn profile_is_taken(profile: &str, own_vta: bool) -> String {
    let instead = if own_vta {
        "The backup's VTA is in this profile, so no other one will do."
    } else {
        "Use a fresh profile: run \"openvtc -p NEW-NAME setup\"."
    };
    format!(
        "Profile \"{profile}\" already holds an account: its config file or its keys are here. \
         {instead} To replace the account, run \"openvtc -p {profile} setup --replace-account\". \
         Its old keys are then gone for good."
    )
}

/// The one rule for everything that sets up a profile: an account already in it
/// is not replaced, unless the operator said so (`setup --replace-account`).
///
/// A profile is free when it has no config file and the credential store holds
/// nothing for it. What cannot be ruled out counts as there.
///
/// # Errors
///
/// Why the profile is not free, and what to do instead.
pub(crate) fn refuse_replacing_account(profile: &str, own_vta: bool) -> Result<()> {
    // The entry itself, so a link that leads nowhere counts too.
    let file = fs::symlink_metadata(get_config_path(profile)?);
    if !matches!(&file, Err(e) if e.kind() == std::io::ErrorKind::NotFound) {
        bail!(profile_is_taken(profile, own_vta));
    }
    match secure_store::probe(profile).status {
        EntryStatus::Missing => Ok(()),
        EntryStatus::Present => bail!(profile_is_taken(profile, own_vta)),
        EntryStatus::Unavailable(reason) => bail!(
            "The credential store cannot be read, so OpenVTC cannot tell whether profile \
             \"{profile}\" already has keys. Nothing was changed. Unlock the store and try \
             again. ({reason})"
        ),
    }
}

/// What to tell the operator when a persona cannot be minted because the
/// account's VTA connection carries no DIDComm mediator.
///
/// A persona's mediator is published in its DID document — it is where everyone
/// else delivers to it — so it has to be one the operator's own infrastructure
/// stands behind. There is deliberately no fallback: a built-in "public"
/// mediator would be some operator's own deployment, quietly written into
/// every persona minted against a VTA that advertised none. The message says
/// what is actually missing (R6.4) instead of minting a persona whose inbound
/// mail goes somewhere nobody chose.
///
/// It names both ways an account ends up here. A setup that connected over
/// REST with an earlier OpenVTC saved no mediator even when the VTA advertised
/// one (#501), so "your VTA did not advertise one" alone would blame a VTA that
/// is fine.
pub(crate) const NO_VTA_MEDIATOR: &str = "This account has no DIDComm mediator recorded for its \
     VTA, so a new persona cannot be given one — a persona's DID document publishes the \
     mediator others reach it through, and OpenVTC has no built-in one to fall back on. \
     Either the VTA did not advertise a DIDComm mediator when this account connected, or \
     the account was set up over REST by an earlier OpenVTC that did not record it. If the \
     VTA's DID document lists a DIDComm mediator, reconnect this account to the VTA; if \
     not, ask the VTA's operator to configure one.";

/// The mediator a new persona is given: the account's VTA mediator, the one the
/// VTA advertised at connect time (`KeyBackend::Vta { mediator_did }`).
///
/// `None` when there is none — a non-VTA backend, or a VTA reached without a
/// DIDComm mediator. Callers check this *before* minting anything at the VTA,
/// so a refusal leaves no half-made persona behind; [`NO_VTA_MEDIATOR`] says
/// why.
pub(crate) fn vta_mediator(config: &Config) -> Option<String> {
    match &config.key_backend {
        KeyBackend::Vta { mediator_did, .. } => {
            mediator_did.clone().filter(|did| !did.trim().is_empty())
        }
        _ => None,
    }
}

impl ConfigExtension for Config {
    /// Import previously exported configuration settings from an encrypted file
    fn import(
        state: &mut State,
        state_tx: &watch::Sender<std::sync::Arc<State>>,
        import_unlock_passphrase: &SecretString,
        new_unlock_passphrase: &SecretString,
        file: &str,
        profile: &str,
        replace_account: bool,
    ) -> Result<()> {
        let content = match fs::read_to_string(file) {
            Ok(content) => content,
            Err(e) => {
                state
                    .setup
                    .config_import
                    .messages
                    .push(MessageType::Error(format!(
                        "Couldn't read from file ({file}). Reason: {e}"
                    )));
                let _ = state_tx.publish(state);
                bail!("File read error");
            }
        };

        let decoded = match BASE64_URL_SAFE_NO_PAD.decode(content) {
            Ok(decoded) => decoded,
            Err(e) => {
                state
                    .setup
                    .config_import
                    .messages
                    .push(MessageType::Error(format!(
                        "Couldn't base64 decode file content. Reason: {e}"
                    )));
                let _ = state_tx.publish(state);
                bail!("base64 decoding error");
            }
        };

        // Exports are written by `passphrase_encrypt` (v3: OPV3 magic, a
        // random Argon2 salt embedded in the blob, the label below in the
        // HKDF step). `passphrase_decrypt` auto-detects the format and also
        // reads the v2 (OPV2) and legacy v1 exports of earlier releases.
        let decoded = passphrase_decrypt(
            import_unlock_passphrase.expose_secret().as_bytes(),
            b"openvtc-export-v1",
            &decoded,
        )?;

        let config: ExportedConfig = match serde_json::from_slice(&decoded) {
            Ok(config) => config,
            Err(e) => {
                state
                    .setup
                    .config_import
                    .messages
                    .push(MessageType::Error(format!(
                        "Couldn't deserialize configuration settings. Reason: {e}"
                    )));
                let _ = state_tx.publish(state);
                bail!("deserialization error");
            }
        };

        // A backup holds the profile, not a VTA run inside OpenVTC. Without that
        // VTA the restored profile could not open, so say so before asking for a
        // new unlock code or writing anything.
        if vta_is_missing(&config, profile) {
            bail!(NO_LOCAL_VTA);
        }
        // Nor does a restore replace an account without being told to. The backup
        // has been opened by now, so nobody gives up keys for one that does not.
        let own_vta = config
            .sc
            .vta_url
            .as_deref()
            .and_then(embedded_vta::loopback_port)
            .is_some();
        if !replace_account {
            refuse_replacing_account(profile, own_vta)?;
        }

        // A profile protected by an unlock code is opened only by a code of the
        // minimum length; saving it under a shorter one would lock it for good.
        if matches!(config.pc.protection, ConfigProtectionType::Encrypted)
            && let Some(reason) = passphrase_weakness(new_unlock_passphrase.expose_secret())
        {
            bail!(
                "This backup is protected by an unlock code. Enter a new unlock code for this \
                 profile. {reason}"
            );
        }

        // The protected tier: under the export's own key when it has one, else
        // the seed derived from its BIP32 seed or VTA credential. Saved under
        // the same key, now bound to this profile.
        let mut config = config;
        let (mut private, save_seed) = config
            .legacy_seed()
            .and_then(|seed| config.open_private(&seed))
            .map_err(|e| anyhow::anyhow!("Couldn't decrypt the backup's protected data: {e}"))?;
        // A backup made before #568 carries its activity log in clear.
        config.pc.migrate_logs_into(&mut private);

        // A fresh salt for this profile's unlock key (#566). Only a profile
        // protected by an unlock code gets one: handing a key to a plaintext
        // profile's save would seal a blob its next load refuses.
        let unlock = match &config.pc.protection {
            ConfigProtectionType::Encrypted => Some(UnlockKey::derive(
                new_unlock_passphrase.expose_secret().as_bytes(),
            )?),
            _ => None,
        };
        let token = if let ConfigProtectionType::Token(token) = &config.pc.protection {
            Some(token.clone())
        } else {
            None
        };

        // Secrets first, then the config file — the order `Config::save`
        // keeps, for the same reason: a crash between the two leaves keys no
        // config refers to, not a config whose keys are missing.
        #[cfg(feature = "openpgp-card")]
        {
            let state_clone = state.clone();
            let state_tx_clone = state_tx.clone();
            config
                .sc
                .save(profile, token.as_ref(), unlock.as_ref(), &move || {
                    let mut state_mut = state_clone.clone();
                    state_mut
                        .setup
                        .config_import
                        .messages
                        .push(MessageType::Info(
                            "Please touch token hardware to unlock keys".to_string(),
                        ));
                    let _ = state_tx_clone.publish(&state_mut);
                })
                .map_err(|e| anyhow::anyhow!("Couldn't save Secured Config: {e}"))?;
        }

        #[cfg(not(feature = "openpgp-card"))]
        config
            .sc
            .save(profile, token.as_ref(), unlock.as_ref())
            .map_err(|e| anyhow::anyhow!("Couldn't save Secured Config: {e}"))?;

        config
            .pc
            .save(profile, &private, &save_seed)
            .map_err(|e| anyhow::anyhow!("Couldn't save Public Config: {e}"))?;

        Ok(())
    }

    async fn create_account(
        state: &SetupState,
        profile: &str,
        replace_account: bool,
    ) -> Result<Config> {
        let config = build_state_a_config(state)?;
        if !replace_account {
            refuse_replacing_account(profile, false)?;
        }
        config.save(
            profile,
            #[cfg(feature = "openpgp-card")]
            &|| {
                eprintln!("Touch confirmation needed for decryption");
            },
        )?;
        Ok(config)
    }

    async fn mint_persona_into(
        config: &mut Config,
        state: &SetupState,
        tdk: &TDK,
        profile: &str,
    ) -> Result<PersonaId> {
        let persona_id = Self::mint_persona_in_memory(config, state, tdk).await?;
        config.save(
            profile,
            #[cfg(feature = "openpgp-card")]
            &|| {
                eprintln!("Touch confirmation needed for decryption");
            },
        )?;
        Ok(persona_id)
    }

    async fn mint_persona_in_memory(
        config: &mut Config,
        state: &SetupState,
        tdk: &TDK,
    ) -> Result<PersonaId> {
        // The callers have already refused a mint with no VTA mediator before
        // touching the VTA; this is the backstop for any path that forgets, so
        // a persona can never be persisted with a mediator nobody chose.
        let mediator_did = state
            .custom_mediator
            .clone()
            .filter(|did| !did.trim().is_empty())
            .ok_or_else(|| anyhow::anyhow!(NO_VTA_MEDIATOR))?;

        // Build key info from the persona keys created during this mint.
        let mut key_info = HashMap::new();
        let persona_keys = state
            .did_keys
            .clone()
            .ok_or_else(|| anyhow::anyhow!("Persona DID keys not set during setup"))?;
        key_info.insert(
            persona_keys.signing.secret.id.clone(),
            KeyInfoConfig {
                path: persona_keys.signing.source.clone(),
                create_time: persona_keys.signing.created,
                purpose: KeyTypes::PersonaSigning,
            },
        );
        key_info.insert(
            persona_keys.authentication.secret.id.clone(),
            KeyInfoConfig {
                path: persona_keys.authentication.source.clone(),
                create_time: persona_keys.authentication.created,
                purpose: KeyTypes::PersonaAuthentication,
            },
        );
        key_info.insert(
            persona_keys.decryption.secret.id.clone(),
            KeyInfoConfig {
                path: persona_keys.decryption.source.clone(),
                create_time: persona_keys.decryption.created,
                purpose: KeyTypes::PersonaEncryption,
            },
        );

        // Build the runtime identity, mirroring `load_step2` so
        // `active_identity()` is consistent whether the Config came from setup
        // or from a load.
        let persona_did_str = state.webvh_address.did.to_string();
        let document = state.webvh_address.document.clone();
        // A did:scid persona sends as its DID URL with `src`, so a peer that
        // holds no source for it can resolve it on first contact (VTI-KEY-163);
        // its identity, keys and records stay under the bare DID.
        let did_locator = state.webvh_address.locator.clone();
        let presented_did = did_locator
            .clone()
            .unwrap_or_else(|| persona_did_str.clone());
        let atm = tdk
            .atm
            .as_ref()
            .ok_or_else(|| anyhow::anyhow!("TDK ATM not initialised"))?;
        let persona_profile = ATMProfile::new(
            atm,
            Some("Persona DID".to_string()),
            presented_did,
            Some(mediator_did.clone()),
        )
        .await?;
        // Register the profile with the ATM (no socket) and load the persona's
        // secrets into the live secrets resolver, mirroring the config-load path
        // (`regenerate_persona_keys`). Without this a just-minted persona cannot
        // pack/unpack DIDComm in THIS session — packing authcrypt fails with
        // "sender has no usable key agreement key" because its X25519
        // key-agreement secret isn't in the resolver yet.
        let persona_profile = atm.profile_add(&persona_profile, false).await?;
        tdk.get_shared_state()
            .secrets_resolver()
            .insert(persona_keys.signing.secret.clone())
            .await;
        tdk.get_shared_state()
            .secrets_resolver()
            .insert(persona_keys.authentication.secret.clone())
            .await;
        tdk.get_shared_state()
            .secrets_resolver()
            .insert(persona_keys.decryption.secret.clone())
            .await;
        let persona_id = PersonaId::new();
        let persona_record = PersonaRecord {
            extra: serde_json::Map::new(),
            persona_id,
            did: persona_did_str.clone(),
            // Cache the minted document so the next startup skips the resolve.
            did_document: Some(document.clone()),
            did_locator,
            key_refs: key_info
                .iter()
                .map(|(id, info)| KeyRef {
                    key_id: id.clone(),
                    purpose: info.purpose.clone(),
                    created_at: info.create_time,
                })
                .collect(),
            mediator_did: Some(mediator_did.clone()),
            origin_context_id: String::new(),
            created_at: SystemTime::now(),
            label: operator_chosen_name(&state.username).map(str::to_owned),
        };

        config.account.personas.insert(persona_id, persona_record);
        config.identities.insert(
            persona_id,
            IdentityContext {
                persona_id,
                did: persona_did_str,
                document,
                profile: persona_profile,
                mediator_did: Some(mediator_did),
            },
        );
        config.key_info.extend(key_info);
        // Only an operator-chosen name may become the account's self-display
        // name. The join flow passes nothing, so a join does not overwrite
        // `friendly_name` with the community it is joining.
        if let Some(name) = operator_chosen_name(&state.username) {
            config.public.friendly_name = name.to_string();
        }

        Ok(persona_id)
    }
}

/// Build the State-A account-only [`Config`] from the VTA bootstrap state
/// **without persisting it** (R-A-3/4/5). Pure — no disk or keyring I/O — so the
/// bootstrap shape (top context set; no persona, community, `did:webvh`,
/// mediator, or runtime identity) is unit-testable. `create_account` wraps this
/// with a `save`.
fn build_state_a_config(state: &SetupState) -> Result<Config> {
    let mut unlock_code = None;
    let protection = match &state.protection {
        ConfigProtection::PlainText => ConfigProtectionType::Plaintext,
        #[cfg(feature = "openpgp-card")]
        ConfigProtection::Token(token) => ConfigProtectionType::Token(token.to_string()),
        ConfigProtection::Passcode(unlock) => {
            unlock_code = Some(UnlockKey::clone(unlock));
            ConfigProtectionType::Encrypted
        }
    };

    // Build VTA key backend from the admin credential issued during online
    // provisioning. The on-disk `credential_bundle` is the JSON form
    // (post-vta-sdk-0.5); confidentiality at rest is provided by the OS keyring /
    // secured config wrapper.
    let admin = state
        .vta
        .admin_credential
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("VTA admin credential not issued"))?;
    let bundle = vta_sdk::credentials::CredentialBundle::new(
        admin.admin_did.clone(),
        admin.admin_private_key_mb.clone(),
        state.vta.vta_did.clone(),
    )
    .vta_url(state.vta.vta_url.clone());
    let credential_raw = serde_json::to_string(&bundle)
        .map_err(|e| anyhow::anyhow!("Failed to serialise VTA credential bundle: {e}"))?;
    let encryption_seed = ProtectedConfig::get_seed_from_credential(&admin.admin_private_key_mb)?;
    let key_backend = KeyBackend::Vta {
        credential_bundle: SecretString::new(credential_raw.into()),
        credential_did: admin.admin_did.clone(),
        credential_private_key: SecretString::new(admin.admin_private_key_mb.clone().into()),
        vta_did: state.vta.vta_did.clone(),
        vta_url: state.vta.vta_url.clone(),
        mediator_did: state.vta.mediator_did.clone(),
        encryption_seed,
    };

    // Normally the account owns only the VTA relationship + top-level context:
    // no persona, no community, no runtime identity yet (R-A-5).
    //
    // A confirmed recovery replaces that with the account rebuilt from the
    // context — its personas and their verified memberships — while the VTA
    // relationship and protection choice still come from this run. The
    // credential is new (this install was authorised separately), and the
    // protection is whatever the operator picked here, so a recovered profile
    // is protected on THIS machine rather than inheriting anything.
    let recovered = state
        .vta
        .rebuild
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .filter(|o| !o.account.account.personas.is_empty());

    let mut key_info = HashMap::new();
    let account = match recovered {
        Some(outcome) => {
            key_info = outcome.account.key_info.clone();
            let mut account = outcome.account.account.clone();
            account.vta_did = state.vta.vta_did.clone();
            account.vta_url = state.vta.vta_url.clone();
            account
        }
        None => Account {
            vta_did: state.vta.vta_did.clone(),
            vta_url: state.vta.vta_url.clone(),
            top_context_id: state.vta.context_id.clone().unwrap_or_default(),
            ..Account::default()
        },
    };

    Ok(Config {
        protected_key: None,
        legacy_seeds_retired: false,
        integrity: Default::default(),
        account,
        identities: BTreeMap::new(),
        active_persona: None,
        runtime_trust_overrides: None,
        key_backend,
        public: PublicConfig {
            config_version: openvtc_core::config::public_config::CONFIG_VERSION,
            protection,
            private: None,
            legacy_logs: Default::default(),
            friendly_name: String::new(),
        },
        private: {
            let mut private = ProtectedConfig::default();
            private
                .logs
                .insert(LogFamily::Config, "Account bootstrap completed".to_string());
            private
        },
        // Empty for a fresh account; for a recovery, the verification-method
        // → VTA-key mapping without which a rebuilt persona cannot sign.
        key_info,
        #[cfg(feature = "openpgp-card")]
        token_admin_pin: None,
        #[cfg(feature = "openpgp-card")]
        token_user_pin: SecretString::new(String::new().into()),
        protection_method: ProtectionMethod::default(),
        unlock_code,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_handler::setup_sequence::VtaSetupState;
    use vta_sdk::provision_client::AdminCredentialReply;

    // --- operator-chosen name gate ---

    /// A name the operator typed labels the persona and becomes the account's
    /// self-display name.
    #[test]
    fn an_operator_chosen_name_is_used() {
        assert_eq!(operator_chosen_name("Glenn"), Some("Glenn"));
        assert_eq!(operator_chosen_name("  Glenn  "), Some("Glenn"));
    }

    /// The join flow passes nothing, so the persona is minted unlabelled and
    /// `friendly_name` is left alone — it must not inherit the community.
    #[test]
    fn no_name_leaves_both_fields_alone() {
        assert_eq!(operator_chosen_name(""), None);
        assert_eq!(operator_chosen_name("   "), None);
    }

    // --- restoring a backup ---

    /// Write a backup of an account whose VTA is `vta_did` at `vta_url`.
    async fn backup(file: &str, vta_did: &str, vta_url: &str) {
        let key = "z3u2en7t5LR2WtQH5PfFqMqwVHgeXouLzo6haApm8XHqvjxq";
        let bundle = vta_sdk::credentials::CredentialBundle::new(
            "did:key:zAdmin".to_string(),
            key.to_string(),
            vta_did.to_string(),
        )
        .vta_url(vta_url.to_string());
        let mut config = crate::state_handler::dispatch_util::test_config();
        config.key_backend = KeyBackend::Vta {
            credential_bundle: SecretString::new(serde_json::to_string(&bundle).unwrap().into()),
            credential_did: bundle.did.clone(),
            credential_private_key: SecretString::new(key.into()),
            vta_did: vta_did.to_string(),
            vta_url: vta_url.to_string(),
            mediator_did: None,
            encryption_seed: ProtectedConfig::get_seed_from_credential(key).unwrap(),
        };
        config
            .export(SecretString::new("export-passphrase".into()), file)
            .await
            .unwrap();
    }

    /// Import `file` into the default profile, under a new unlock code.
    fn restore(file: &str, replace_account: bool) -> Result<()> {
        let (state_tx, _state_rx) = watch::channel(std::sync::Arc::new(State::default()));
        Config::import(
            &mut State::default(),
            &state_tx,
            &SecretString::new("export-passphrase".into()),
            &SecretString::new("a-new-unlock-code".into()),
            file,
            "default",
            replace_account,
        )
    }

    /// The reason that import is refused.
    fn refusal(file: &str) -> String {
        restore(file, false).unwrap_err().to_string()
    }

    /// Every file under `dir`, with what is in it.
    fn files(dir: &std::path::Path) -> BTreeMap<std::path::PathBuf, Vec<u8>> {
        let mut found = BTreeMap::new();
        for entry in fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                found.extend(files(&path));
            } else {
                found.insert(path.clone(), fs::read(&path).unwrap());
            }
        }
        found
    }

    /// The profile folder and the credential store are set for the whole process,
    /// so a test that needs its own runs itself again in a process of its own.
    /// There this returns the folder; `None` says that the run there passed.
    fn in_a_process_of_its_own(test: &str) -> Option<std::path::PathBuf> {
        const CHILD: &str = "OPENVTC_TEST_OWN_PROCESS";
        if std::env::var_os(CHILD).is_some() {
            let dir = std::path::PathBuf::from(std::env::var_os("OPENVTC_CONFIG_PATH").unwrap());
            let secrets = secure_store::secrets_dir("default").unwrap();
            keyring_core::set_default_store(secure_store::file::Store::new(secrets, None));
            return Some(dir);
        }
        let dir = std::env::temp_dir().join(format!("openvtc-setup-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        let child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([test, "--nocapture"])
            .env(CHILD, "1")
            .env("OPENVTC_CONFIG_PATH", &dir)
            .output()
            .unwrap();
        let _ = fs::remove_dir_all(&dir);
        let said = String::from_utf8_lossy(&child.stdout);
        assert!(
            child.status.success() && said.contains("1 passed"),
            "{said}{}",
            String::from_utf8_lossy(&child.stderr)
        );
        None
    }

    /// The wizard's new account, the quick start's and the headless one all end
    /// here: none of them replaces the account a profile holds, or its keys,
    /// without being told to.
    #[tokio::test]
    async fn a_new_account_does_not_replace_the_one_in_the_profile() {
        let Some(dir) =
            in_a_process_of_its_own("a_new_account_does_not_replace_the_one_in_the_profile")
        else {
            return;
        };
        let first = bootstrap_state();
        let mut second = bootstrap_state();
        second.vta.vta_did = "did:web:another-vta.example.com".to_string();

        Config::create_account(&first, "default", false)
            .await
            .expect("a free profile");
        let before = files(&dir);
        assert_eq!(before.len(), 2, "a config file and a secret: {before:?}");
        let refused = Config::create_account(&second, "default", false).await;
        assert!(files(&dir) == before, "the first account was replaced");
        assert_eq!(
            refused.unwrap_err().to_string(),
            profile_is_taken("default", false)
        );

        // Its keys alone are enough.
        fs::remove_file(dir.join("config.json")).unwrap();
        let before = files(&dir);
        assert!(
            Config::create_account(&second, "default", false)
                .await
                .is_err()
        );
        assert!(files(&dir) == before, "the first account's keys are gone");

        Config::create_account(&second, "default", true)
            .await
            .expect("told to replace it");
        assert!(files(&dir) != before);
    }

    /// A restore is refused, with nothing written, where the account's own VTA is
    /// missing, where another one is in its place, and where the profile already
    /// holds an account: a config file, or keys without one. Told to replace the
    /// account, it restores a profile that opens.
    #[tokio::test]
    async fn a_restore_that_cannot_work_or_would_replace_an_account_writes_nothing() {
        let Some(dir) = in_a_process_of_its_own(
            "a_restore_that_cannot_work_or_would_replace_an_account_writes_nothing",
        ) else {
            return;
        };
        let path = |name: &str| dir.join(name).to_str().unwrap().to_string();
        let secrets = secure_store::secrets_dir("default").unwrap();
        let (secret, config_file) = (
            secrets.join("openvtc.default.secret"),
            dir.join("config.json"),
        );
        let (local, hosted) = (path("local.openvtc"), path("hosted.openvtc"));
        backup(&local, "did:key:zOld", "http://127.0.0.1:53817").await;
        backup(
            &hosted,
            "did:web:vta.example.com",
            "https://vta.example.com",
        )
        .await;

        // No VTA here.
        let before = files(&dir);
        assert_eq!(refusal(&local), NO_LOCAL_VTA);
        assert_eq!(files(&dir), before);

        // The quick start has been run here: there is a VTA, of another account.
        fs::create_dir(dir.join("vta")).unwrap();
        fs::write(dir.join("vta/config.toml"), "vta_did = \"did:key:zNew\"\n").unwrap();
        assert!(embedded_vta::is_configured_as("default", "did:key:zNew"));
        fs::write(&config_file, "{}").unwrap();
        let before = files(&dir);
        assert_eq!(refusal(&local), NO_LOCAL_VTA);
        // A hosted VTA is not missing, but the account here would be replaced.
        assert_eq!(refusal(&hosted), profile_is_taken("default", false));
        assert_eq!(files(&dir), before);

        // The account's own VTA is here: only the existing account is in the way.
        fs::write(dir.join("vta/config.toml"), "vta_did = \"did:key:zOld\"\n").unwrap();
        assert_eq!(refusal(&local), profile_is_taken("default", true));

        // The config file is gone, the keys are not. That they cannot be read as
        // OpenVTC's makes no difference.
        fs::remove_file(&config_file).unwrap();
        fs::create_dir_all(&secrets).unwrap();
        fs::write(&secret, "the keys of the old account").unwrap();
        let before = files(&dir);
        assert_eq!(refusal(&hosted), profile_is_taken("default", false));
        assert_eq!(files(&dir), before);

        // The store does not say whether there are keys.
        fs::remove_file(&secret).unwrap();
        fs::create_dir(&secret).unwrap();
        let before = files(&dir);
        let reason = refusal(&hosted);
        assert!(reason.contains("cannot tell whether"), "{reason}");
        assert_eq!(files(&dir), before);
        fs::remove_dir(&secret).unwrap();

        // Told to replace the account, the restore does, and the profile opens.
        fs::write(&secret, "the keys of the old account").unwrap();
        fs::write(&config_file, "{}").unwrap();
        restore(&hosted, true).unwrap();
        let mut tdk = TDK::new(
            affinidi_tdk::common::config::TDKConfig::builder()
                .with_load_environment(false)
                .build()
                .unwrap(),
            None,
        )
        .await
        .unwrap();
        let code = openvtc_core::config::UnlockCode::for_existing("a-new-unlock-code").unwrap();
        let public = Config::load_step1("default").unwrap();
        #[cfg(feature = "openpgp-card")]
        struct NoTouch;
        #[cfg(feature = "openpgp-card")]
        impl openvtc_core::config::TokenInteractions for NoTouch {
            fn touch_notify(&self) {}
            fn touch_completed(&self) {}
        }
        let (restored, _) = Config::load_step2(
            &mut tdk,
            "default",
            public,
            Some(&code),
            #[cfg(feature = "openpgp-card")]
            &SecretString::new("".into()),
            #[cfg(feature = "openpgp-card")]
            &NoTouch,
            None,
        )
        .await
        .unwrap();
        assert!(matches!(
            &restored.key_backend,
            KeyBackend::Vta { vta_did, .. } if vta_did == "did:web:vta.example.com"
        ));

        // And a profile with nothing in it needs no telling.
        fs::remove_file(&config_file).unwrap();
        fs::remove_file(&secret).unwrap();
        restore(&hosted, false).unwrap();
    }

    // --- persona mediator ---

    /// A persona's mediator is the VTA's, when it advertised one — and only
    /// then. With none there is nothing to give the persona: no built-in
    /// mediator stands in, so every mint path refuses.
    #[test]
    fn a_persona_mediator_comes_only_from_the_vta() {
        let mut config = crate::state_handler::dispatch_util::test_config();
        assert_eq!(vta_mediator(&config), None, "a non-VTA backend has none");

        let vta = |mediator_did: Option<&str>| KeyBackend::Vta {
            credential_bundle: SecretString::new("".into()),
            credential_did: String::new(),
            credential_private_key: SecretString::new("".into()),
            vta_did: "did:webvh:zVTASCID:vta.example.com".to_string(),
            vta_url: String::new(),
            mediator_did: mediator_did.map(str::to_string),
            encryption_seed: secrecy::SecretBox::new(Box::new(vec![0u8; 32])),
        };
        config.key_backend = vta(Some("did:webvh:QmM:mediator.example.com"));
        assert_eq!(
            vta_mediator(&config).as_deref(),
            Some("did:webvh:QmM:mediator.example.com")
        );
        config.key_backend = vta(None);
        assert_eq!(vta_mediator(&config), None);
        config.key_backend = vta(Some("  "));
        assert_eq!(vta_mediator(&config), None, "a blank DID is not a mediator");
    }

    /// The refusal says what is missing and who can fix it (R6.4), rather than
    /// a generic failure.
    #[test]
    fn the_no_mediator_refusal_names_the_cause_and_the_fix() {
        assert!(NO_VTA_MEDIATOR.contains("no DIDComm mediator recorded"));
        assert!(NO_VTA_MEDIATOR.contains("did not advertise a DIDComm mediator"));
        assert!(NO_VTA_MEDIATOR.contains("set up over REST"));
        assert!(NO_VTA_MEDIATOR.contains("reconnect this account"));
        assert!(NO_VTA_MEDIATOR.contains("VTA's operator"));
    }

    /// A `SetupState` carrying just the VTA bootstrap output an account needs:
    /// the admin credential, top context, and (plaintext) protection.
    fn bootstrap_state() -> SetupState {
        SetupState {
            protection: ConfigProtection::PlainText,
            vta: VtaSetupState {
                vta_did: "did:webvh:zVTASCID:vta.example.com".to_string(),
                vta_url: "https://vta.example.com".to_string(),
                context_id: Some("openvtc".to_string()),
                mediator_did: None,
                admin_credential: Some(AdminCredentialReply {
                    admin_did: "did:key:zAdmin".to_string(),
                    admin_private_key_mb: "zAdminPrivKeyMultibase".to_string(),
                }),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    /// A confirmed recovery must actually reach the written config — the
    /// rebuilt personas AND the key mapping, without which they cannot sign.
    #[test]
    fn a_confirmed_recovery_replaces_the_empty_account() {
        use openvtc_core::{
            rebuild::{RebuildPlan, RebuiltMembership, RebuiltPersona},
            rebuild_apply::{self, KeyCandidate, KeyPurposeHint},
        };

        const ALICE: &str = "did:webvh:QmA:example.com:alice";
        const VTC: &str = "did:webvh:QmV:vtc.example.com:acme";

        let plan = RebuildPlan {
            top_context_id: "openvtc".to_string(),
            personas: vec![RebuiltPersona {
                did: ALICE.to_string(),
                context_id: "openvtc".to_string(),
                mediator_did: Some("did:webvh:QmM:mediator.example.com".to_string()),
            }],
            memberships: vec![RebuiltMembership {
                vtc_did: VTC.to_string(),
                persona_did: ALICE.to_string(),
                credential: serde_json::json!({ "id": "vmc-1" }),
            }],
            rejected: Vec::new(),
            other_credential_count: 0,
        };
        let keys = vec![
            KeyCandidate {
                key_id: format!("{ALICE}#key-0"),
                label: None,
                key_type: KeyPurposeHint::Signing,
                created_at: SystemTime::now(),
            },
            KeyCandidate {
                key_id: format!("{ALICE}#key-1"),
                label: None,
                key_type: KeyPurposeHint::Encryption,
                created_at: SystemTime::now(),
            },
        ];
        let rebuilt = rebuild_apply::apply(&plan, &keys, SystemTime::now());

        let mut state = bootstrap_state();
        state.vta.rebuild = Some(Ok(crate::state_handler::setup_sequence::RebuildOutcome {
            plan,
            account: rebuilt,
        }));

        let cfg = build_state_a_config(&state).expect("build should succeed");

        assert_eq!(
            cfg.account.personas.len(),
            1,
            "the persona must be restored"
        );
        assert_eq!(
            cfg.account.memberships().count(),
            1,
            "the membership must be restored"
        );
        assert_eq!(
            cfg.key_info.len(),
            2,
            "without key_info a rebuilt persona cannot sign or receive"
        );

        // The VTA relationship still comes from THIS run — the recovering
        // install was authorised separately and holds its own credential.
        assert_eq!(cfg.account.vta_did, "did:webvh:zVTASCID:vta.example.com");
    }

    /// A plan that produced nothing usable must not hijack the fresh path —
    /// otherwise a failed recovery would silently write an empty account.
    #[test]
    fn an_unusable_recovery_falls_back_to_a_fresh_account() {
        use openvtc_core::{rebuild::RebuildPlan, rebuild_apply::RebuiltAccount};

        let mut state = bootstrap_state();
        state.vta.rebuild = Some(Ok(crate::state_handler::setup_sequence::RebuildOutcome {
            plan: RebuildPlan::default(),
            account: RebuiltAccount::default(),
        }));

        let cfg = build_state_a_config(&state).expect("build should succeed");
        assert!(cfg.account.personas.is_empty());
        assert_eq!(cfg.account.top_context_id, "openvtc");
    }

    /// A failed plan must leave the fresh path completely alone.
    #[test]
    fn a_failed_recovery_falls_back_to_a_fresh_account() {
        let mut state = bootstrap_state();
        state.vta.rebuild = Some(Err("access denied".to_string()));

        let cfg = build_state_a_config(&state).expect("build should succeed");
        assert!(cfg.account.personas.is_empty());
        assert_eq!(cfg.account.top_context_id, "openvtc");
    }

    // R-A-3/4/5: bootstrap yields an account-only v2 config — top context set, no
    // persona / community / runtime identity / did:webvh.
    #[test]
    fn state_a_config_is_account_only() {
        let cfg = build_state_a_config(&bootstrap_state()).expect("build should succeed");

        assert_eq!(
            cfg.public.config_version,
            openvtc_core::config::public_config::CONFIG_VERSION
        );
        assert_eq!(cfg.account.top_context_id, "openvtc");
        assert_eq!(cfg.account.vta_did, "did:webvh:zVTASCID:vta.example.com");

        // R-A-5: no persona, community, runtime identity, or persona key material.
        assert!(cfg.account.personas.is_empty(), "no persona at bootstrap");
        assert!(
            cfg.account.communities.is_empty(),
            "no community at bootstrap"
        );
        assert!(
            cfg.active_persona.is_none(),
            "no active persona at bootstrap"
        );
        assert!(
            cfg.identities.is_empty(),
            "no runtime identity at bootstrap"
        );
        assert!(
            cfg.key_info.is_empty(),
            "no persona key material at bootstrap"
        );

        // The only local secret is the account admin credential (D12).
        assert!(matches!(cfg.key_backend, KeyBackend::Vta { .. }));
    }

    // Plaintext protection stores no unlock code.
    #[test]
    fn state_a_plaintext_protection_has_no_unlock_code() {
        let cfg = build_state_a_config(&bootstrap_state()).unwrap();
        assert!(cfg.unlock_code.is_none());
        assert!(matches!(
            cfg.public.protection,
            ConfigProtectionType::Plaintext
        ));
    }

    // Bootstrap cannot proceed without the VTA-issued admin credential.
    #[test]
    fn state_a_requires_admin_credential() {
        let mut state = bootstrap_state();
        state.vta.admin_credential = None;
        assert!(build_state_a_config(&state).is_err());
    }
}
