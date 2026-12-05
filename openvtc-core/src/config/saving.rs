//! Configuration saving and export logic.

use crate::{
    config::{
        Config, ConfigProtectionType, ExportedConfig, KeyBackend,
        protected_config::ProtectedBinding,
        public_config::PublicConfig,
        secured_config::{SecuredConfig, passphrase_encrypt_blocking},
    },
    errors::OpenVTCError,
    logs::LogFamily,
};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use ed25519_dalek_bip32::ExtendedSigningKey;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::{collections::BTreeMap, sync::Arc};
use tracing::warn;

/// Deep-clone a [`KeyBackend`] for a save snapshot.
///
/// Re-wraps the non-`Clone` `SecretBox<Vec<u8>>` encryption seed by value, and
/// rebuilds the non-`Clone` BIP32 `ExtendedSigningKey` root from the stored
/// base64url seed exactly as the load path does
/// ([`crate::config::Config::load_step2`]). Used by [`Config::clone_for_save`]
/// to build an owned, `Send`-able save snapshot.
///
/// # Errors
///
/// Returns [`OpenVTCError::BIP32`] if the stored seed cannot be decoded or the
/// root cannot be re-derived from it.
fn clone_key_backend(backend: &KeyBackend) -> Result<KeyBackend, OpenVTCError> {
    Ok(match backend {
        KeyBackend::Bip32 { seed, .. } => {
            // The `ExtendedSigningKey` root is not `Clone` (ed25519-dalek-bip32
            // 0.3), so reconstruct it from the persisted seed, mirroring the load
            // path. The seed is the source of truth and the root is a pure
            // function of it, so the snapshot's root is identical to the live one.
            let root = ExtendedSigningKey::from_seed(
                BASE64_URL_SAFE_NO_PAD
                    .decode(seed.expose_secret())
                    .map_err(|e| {
                        OpenVTCError::BIP32(format!("Couldn't decode BIP32 seed for save: {e}"))
                    })?
                    .as_slice(),
            )
            .map_err(|e| {
                OpenVTCError::BIP32(format!("Couldn't rebuild BIP32 root for save: {e}"))
            })?;
            KeyBackend::Bip32 {
                root,
                seed: seed.clone(),
            }
        }
        KeyBackend::Vta {
            credential_bundle,
            credential_did,
            credential_private_key,
            vta_did,
            vta_url,
            mediator_did,
            encryption_seed,
        } => KeyBackend::Vta {
            credential_bundle: credential_bundle.clone(),
            credential_did: credential_did.clone(),
            credential_private_key: credential_private_key.clone(),
            vta_did: vta_did.clone(),
            vta_url: vta_url.clone(),
            mediator_did: mediator_did.clone(),
            encryption_seed: SecretBox::new(Box::new(encryption_seed.expose_secret().clone())),
        },
    })
}

impl Config {
    /// A deep clone of the key backend exactly as a save must write it.
    ///
    /// Where a runtime-only override replaced the VTA URL or DID
    /// ([`Config::runtime_trust_overrides`]), the persisted original is put
    /// back, so the override lives only as long as the process.
    ///
    /// # Errors
    ///
    /// Returns [`OpenVTCError::BIP32`] if a BIP32 backend's root cannot be
    /// rebuilt from its seed.
    pub fn key_backend_for_save(&self) -> Result<KeyBackend, OpenVTCError> {
        let mut backend = clone_key_backend(&self.key_backend)?;
        if let (
            KeyBackend::Vta {
                vta_url, vta_did, ..
            },
            Some(originals),
        ) = (&mut backend, self.runtime_trust_overrides.as_ref())
        {
            if let Some(url) = &originals.vta_url {
                vta_url.clone_from(url);
            }
            if let Some(did) = &originals.vta_did {
                vta_did.clone_from(did);
            }
        }
        Ok(backend)
    }

    /// Produce an owned, `Send + 'static` snapshot of everything [`Config::save`]
    /// reads, so the (blocking) serialize + encrypt + file/keyring/card I/O can be
    /// moved off the async runtime onto a `spawn_blocking` thread (R11).
    ///
    /// `Config` is deliberately not `Clone` (it holds non-`Clone`
    /// `SecretBox<Vec<u8>>` secrets and runtime-only `identities`), so this
    /// deep-clones the persisted tiers and re-wraps the secret material by value.
    /// The `identities` map is *not* persisted — it is rebuilt at load — so it is
    /// dropped from the snapshot (replaced with an empty map) rather than cloned.
    ///
    /// The snapshot is taken on the loop thread (the single mutator) and then
    /// owned by the blocking closure: the live `Config` is never borrowed across
    /// an `.await`, preserving the single-mutator / unidirectional-data-flow
    /// invariant.
    ///
    /// Note: the per-record `Arc<Mutex<Relationship>>` / `Arc<Mutex<Task>>` inside
    /// the protected tier are clone-of-`Arc` (the snapshot *shares* those Mutexes
    /// with the live config), not deep copies. This is intentional and safe: each
    /// record's `Mutex` gives per-record exclusion, so a concurrent loop-thread
    /// mutation can never tear a single record mid-serialize; and any post-snapshot
    /// mutation re-runs `mark_dirty()`, so cross-record skew self-heals via the next
    /// coalesced save (and the shutdown force-flush captures the final state). The
    /// loop never holds a record lock across the `.await` where a save is spawned,
    /// so there is no deadlock between the save thread and the loop.
    ///
    /// # Errors
    ///
    /// Returns [`OpenVTCError::BIP32`] if a BIP32 backend's root cannot be
    /// rebuilt from its seed (the same failure the load path would surface).
    pub fn clone_for_save(&self) -> Result<Config, OpenVTCError> {
        Ok(Config {
            public: self.public.clone(),
            private: self.private.clone(),
            // The persisted anchor, never a runtime-only override of it.
            key_backend: self.key_backend_for_save()?,
            key_info: self.key_info.clone(),
            protection_method: self.protection_method.clone(),
            #[cfg(feature = "openpgp-card")]
            token_admin_pin: self.token_admin_pin.clone(),
            #[cfg(feature = "openpgp-card")]
            token_user_pin: self.token_user_pin.clone(),
            unlock_code: self.unlock_code.clone(),
            // The full account, INCLUDING personas that could not be loaded
            // this session. A degraded persona keeps its record: it is skipped,
            // never dropped, so a save taken while degraded does not turn a
            // recoverable inconsistency into permanent loss.
            account: self.account.clone(),
            // Carried, not regenerated: a snapshot that minted its own key
            // would write the blob under a key the live config does not hold.
            protected_key: self.protected_key.clone(),
            legacy_seeds_retired: self.legacy_seeds_retired,
            // Runtime-only; rebuilt at load and unused by `save`.
            identities: BTreeMap::new(),
            integrity: crate::config::integrity::LoadIntegrity::default(),
            active_persona: None,
            // `key_backend` above already carries the originals, so the
            // snapshot has nothing left to restore.
            runtime_trust_overrides: None,
        })
    }

    /// Persists the full configuration (public, protected, and secured) to disk.
    ///
    /// - `profile`: Configuration profile name (determines file paths).
    ///
    /// # Errors
    ///
    /// Returns an error if the encryption seed cannot be derived, or if any
    /// config file fails to write.
    pub fn save(
        &self,
        profile: &str,
        #[cfg(feature = "openpgp-card")] touch_prompt: &(dyn Fn() + Send + Sync),
    ) -> Result<(), OpenVTCError> {
        let encryption_seed = self.get_encryption_seed()?;

        // ORDER MATTERS: secrets first, then the config file.
        //
        // These are two separate, non-atomic writes, so a crash (or a full disk,
        // or a credential store that refuses) between them leaves the halves
        // disagreeing. Which half is already on disk decides how bad that is:
        //
        //   secrets, then file  — the interrupted persona is absent from the
        //     account and its keys are left over. Nothing references keys that
        //     do not exist; the load is clean and the leftovers are reported as
        //     orphaned key records.
        //   file, then secrets  — the account records a persona whose keys were
        //     never written. Every load then has to cope with a persona that
        //     cannot sign, encrypt, or connect.
        //
        // Both lose the persona that was mid-creation, which is unavoidable
        // without a real transaction across two stores. Only the second leaves
        // damage behind, so we take the first. `config::integrity` handles the
        // damage either way — this just stops manufacturing it.
        //
        // `SecuredConfig::save` skips the store write when the secured tier is
        // unchanged since this process last wrote it (#564). That keeps the
        // order: a skipped write means the stored secrets are already current.
        let sc = SecuredConfig::from(self);
        sc.save(
            profile,
            if let ConfigProtectionType::Token(token) = &self.public.protection {
                Some(token)
            } else {
                None
            },
            self.unlock_code.as_ref(),
            #[cfg(feature = "openpgp-card")]
            touch_prompt,
        )?;

        // The v2 `account` is the encrypted source of truth — mirror the live
        // in-memory account into the protected tier so it round-trips to disk.
        let mut private = self.private.clone();
        private.account = self.account.clone();
        self.public.save(profile, &private, &encryption_seed)?;

        Ok(())
    }

    /// Exports the full configuration (public + secured) to an encrypted file.
    ///
    /// - `passphrase`: Passphrase used to derive the export key. The caller
    ///   is responsible for collecting it; this function is non-interactive
    ///   so it can be used from any binary (TUI, daemon, tests) without
    ///   pulling in a CLI prompt library.
    /// - `file`: Destination file path for the base64url-encoded ciphertext.
    ///
    /// The protected tier is written into the export as it is *now*, under the
    /// profile's encryption key and bound to no profile
    /// ([`ProtectedBinding::Export`]), since the export is imported into a
    /// profile of the importer's choosing. The file is written atomically,
    /// owner-only from creation; a symlink at `file` is refused, not followed.
    ///
    /// # Errors
    ///
    /// Returns an error if passphrase derivation fails, serialization fails,
    /// encryption fails, or the file cannot be written.
    ///
    /// R12: the Argon2id key derivation inside `passphrase_encrypt` (~0.5–1 s
    /// of pure CPU) runs on a `spawn_blocking` thread via
    /// [`passphrase_encrypt_blocking`] so the export does not peg the async
    /// event-loop / render task while the key is derived.
    pub async fn export(&self, passphrase: SecretString, file: &str) -> Result<(), OpenVTCError> {
        let mut pc = PublicConfig::from(self);
        let sc = SecuredConfig::from(self);

        // The live protected tier, not the blob read at start-up, which is
        // bound to this profile's name and stale besides.
        let mut private = self.private.clone();
        private.account = self.account.clone();
        pc.private = Some(private.save(&self.get_encryption_seed()?, ProtectedBinding::Export)?);

        let serialized = zeroize::Zeroizing::new(serde_json::to_vec(&ExportedConfig { pc, sc })?);
        // Per-export random Argon2 salt, embedded in the magic-prefixed blob so
        // two operators with the same passphrase produce independent
        // ciphertexts (and the same operator exporting twice does too). The
        // decrypt path auto-detects v1/v2/v3 for older export files.
        let secured = passphrase_encrypt_blocking(
            zeroize::Zeroizing::new(passphrase.expose_secret().as_bytes().to_vec()),
            b"openvtc-export-v1".to_vec(),
            serialized,
        )
        .await?;

        crate::private_file::atomic_write_private(
            std::path::Path::new(file),
            BASE64_URL_SAFE_NO_PAD.encode(&secured).as_bytes(),
        )
        .map_err(|e| {
            OpenVTCError::Config(format!("Couldn't write to file ({file}). Reason: {e}"))
        })?;

        warn!("Successfully exported settings to file({file})");
        Ok(())
    }

    /// Handles rejection of a VRC request by logging the event and removing the task.
    pub fn handle_vrc_reject(
        &mut self,
        task_id: &Arc<String>,
        reason: Option<&str>,
        from: &Arc<String>,
    ) -> Result<(), OpenVTCError> {
        let reason = if let Some(reason) = reason {
            reason.to_string()
        } else {
            "NO REASON PROVIDED".to_string()
        };

        self.private.logs.insert(
            LogFamily::Relationship,
            format!(
                "Removed VRC ({}) request as rejected by remote entity Reason: {}",
                task_id, reason
            ),
        );

        self.private.tasks.remove(task_id);

        self.private.logs.insert(
            LogFamily::Task,
            format!(
                "VRC request rejected by remote DID({}) Task ID({}) Reason({})",
                from, task_id, reason
            ),
        );

        Ok(())
    }
}
