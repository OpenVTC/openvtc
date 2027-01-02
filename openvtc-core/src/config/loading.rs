//! Configuration loading logic (step 1 and step 2).

use crate::{
    config::{
        Config, ConfigProtectionType, KeyBackend, UnlockCode,
        account::{Account, PersonaId},
        integrity::{DegradedPersona, DegradedReason, LoadIntegrity, StrandedMembership},
        protected_config::{ProtectedBinding, ProtectedConfig},
        public_config::PublicConfig,
        secured_config::SecuredConfig,
    },
    errors::OpenVTCError,
};
use affinidi_tdk::{TDK, messaging::profiles::ATMProfile};
use base64::{Engine, prelude::BASE64_URL_SAFE_NO_PAD};
use ed25519_dalek_bip32::ExtendedSigningKey;
use futures_util::StreamExt;
use secrecy::{ExposeSecret, SecretBox, SecretString};
use std::collections::BTreeMap;
use std::time::SystemTime;
use tracing::{debug, info, warn};
use vta_sdk::credentials::CredentialBundle;

#[cfg(feature = "openpgp-card")]
use super::TokenInteractions;

/// Hierarchical startup-progress callback: invoked as `(major, sub)` when a new
/// sub-step of a major task begins, so the UI can build a two-level loading view
/// with per-step and per-major timing.
pub type ProgressFn<'a> = &'a (dyn Fn(&str, &str) + Send + Sync);

/// Decrypt the protected blob, trying each key a profile could legitimately be
/// sitting under, newest first. Returns the config and whether it needs re-keying.
///
/// Three keys, because all three are reachable in practice:
///
/// 1. **`stored`** — the profile's own D12 key. The normal case once migrated.
/// 2. **`legacy`** — the pre-D12 seed derived from the admin credential (or the
///    BIP32 root). Reached by a config written before D12, *and* by one whose
///    re-key was interrupted: `Config::save` writes the secured blob before the
///    public one, so a crash between them leaves the new key stored and the old
///    blob on disk. Trying `legacy` after `stored` is precisely what makes that
///    survivable rather than a lockout (R7).
/// 3. **`oldest`** — pre-0.1.4 BIP32 configs, which derived from the verifying
///    key. `None` for VTA-backed profiles, which never had that form.
///
/// Anything but (1) sets the re-key flag, and the next save rewrites the blob
/// under the stored key.
///
/// Once the blob has opened under (1), the profile records that in its sealed
/// tier (`legacy_seeds_retired`) and passes `legacy_retired`: from then on
/// every save is under the stored key, so (2) and (3) can no longer be the
/// legitimate key and are not tried. A blob that only an old seed opens is
/// then refused rather than silently adopted and re-keyed
/// (SEC-4254, OVT-B001/B002).
///
/// Each key is tried in the current format bound to `binding` and in the
/// legacy unbound one ([`ProtectedConfig::load`]); a blob bound to another
/// profile opens under none of them.
///
/// Extracted from `load_step2` so this decision is testable without a TDK, a
/// keyring, or a network — it is the one place a wrong answer locks a user out
/// of their own profile.
fn decrypt_protected_with_fallback(
    stored: Option<&SecretBox<Vec<u8>>>,
    legacy: &SecretBox<Vec<u8>>,
    oldest: Option<&SecretBox<Vec<u8>>>,
    blob: &str,
    binding: ProtectedBinding<'_>,
    legacy_retired: bool,
) -> Result<(ProtectedConfig, bool), OpenVTCError> {
    if let Some(seed) = stored {
        match ProtectedConfig::load(seed, blob, binding) {
            Ok(cfg) => return Ok((cfg, false)),
            Err(e) if legacy_retired => {
                warn!(
                    "the protected config does not open under this profile's key, and the older \
                     seeds are retired for it; refusing to fall back ({e})"
                );
                return Err(OpenVTCError::Config(
                    "The encrypted part of this profile does not open under its own key. It may \
                     have been replaced or damaged; restore it from a backup: run `openvtc setup \
                     --replace-account` for this profile."
                        .to_string(),
                ));
            }
            Err(e) => {
                debug!("stored config key did not decrypt ({e}); trying older seeds");
            }
        }
    } else if legacy_retired {
        return Err(OpenVTCError::Config(
            "This profile's secured config is inconsistent: its own encryption key is missing. \
             Restore it from a backup: run `openvtc setup --replace-account` for this profile."
                .to_string(),
        ));
    }

    match ProtectedConfig::load(legacy, blob, binding) {
        Ok(cfg) => {
            if stored.is_none() {
                info!("config predates its own encryption key; re-keying on next save (D12)");
            } else {
                warn!(
                    "config decrypted with the pre-D12 seed despite a stored key — a previous \
                     re-key was interrupted; completing it on next save"
                );
            }
            Ok((cfg, true))
        }
        Err(legacy_err) => {
            let Some(oldest) = oldest else {
                return Err(legacy_err);
            };
            match ProtectedConfig::load(oldest, blob, binding) {
                Ok(cfg) => {
                    warn!(
                        "config was encrypted with the pre-0.1.4 seed — re-encrypting on next save"
                    );
                    Ok((cfg, true))
                }
                Err(e) => Err(e),
            }
        }
    }
}

/// Record a persona that could not be brought up, pulling its label and
/// creation time from the account so the report can name it the way the user
/// does rather than by DID alone.
///
/// Deliberately does **not** touch the account: the persona's record stays
/// exactly as it was. See `config::integrity` for why removing it would be the
/// wrong thing to do on the one path taken by an already-damaged profile.
fn record_degraded(
    integrity: &mut LoadIntegrity,
    account: &Account,
    persona_id: PersonaId,
    persona_did: &str,
    reason: DegradedReason,
) {
    let record = account.personas.get(&persona_id);
    warn!(
        persona = %persona_did,
        "persona unavailable this session: {}", reason.summary()
    );
    integrity.degraded_personas.push(DegradedPersona {
        persona_id,
        did: persona_did.to_string(),
        label: record.and_then(|p| p.label.clone()),
        created_at: record.map_or_else(SystemTime::now, |p| p.created_at),
        reason,
    });
}

/// How many personas are hydrated at once at startup. Each is a few VTA
/// round-trips (and a DID resolve when uncached); a small bound keeps a
/// many-persona account from bursting the VTA (R1.4).
const PERSONA_HYDRATE_CONCURRENCY: usize = 3;

/// Run `f` over `items` at most `limit` at a time, and return the results in
/// the order of `items` — not the order they finished in — so whatever is done
/// with them afterwards is deterministic.
async fn map_bounded_in_order<I, T, F, Fut>(items: I, limit: usize, mut f: F) -> Vec<T>
where
    I: IntoIterator,
    F: FnMut(I::Item) -> Fut,
    Fut: std::future::Future<Output = T>,
{
    let mut results: Vec<(usize, T)> =
        futures_util::stream::iter(items.into_iter().enumerate().map(|(index, item)| {
            let fut = f(item);
            async move { (index, fut.await) }
        }))
        .buffer_unordered(limit.max(1))
        .collect()
        .await;
    results.sort_by_key(|(index, _)| *index);
    results.into_iter().map(|(_, result)| result).collect()
}

/// One persona as the account records it, for hydration: id, DID, mediator,
/// cached DID document, and a did:scid persona's DID URL with `src`.
type PersonaSeed = (
    PersonaId,
    std::sync::Arc<String>,
    String,
    Option<affinidi_tdk::did_common::Document>,
    Option<String>,
);

/// What every persona's hydration shares. All shared references: nothing here
/// is changed per persona, so several can run at once.
struct HydrateContext<'a> {
    tdk: &'a TDK,
    sc: &'a SecuredConfig,
    key_backend: &'a KeyBackend,
    vta_client: Option<&'a vta_sdk::client::VtaClient>,
    on_progress: Option<ProgressFn<'a>>,
}

impl HydrateContext<'_> {
    fn progress(&self, major: &str, sub: &str) {
        if let Some(f) = self.on_progress {
            f(major, sub);
        }
    }
}

/// What hydrating one persona came to.
enum PersonaHydration {
    /// Keys loaded and a messaging profile registered.
    Loaded(Box<crate::identity::IdentityContext>),
    /// This persona cannot be brought up this session; the others are not
    /// affected. Recorded by the caller, in account order.
    Degraded(DegradedReason),
}

/// Bring one persona up: its DID document (cached, else resolved), its keys
/// into the TDK, and its messaging profile registered with ATM. A fault in the
/// persona is [`PersonaHydration::Degraded`]; `Err` is only for a fault no
/// persona can work around (the ATM service missing), which fails the load.
async fn hydrate_persona(
    ctx: &HydrateContext<'_>,
    seed: &PersonaSeed,
    profile_label: String,
) -> Result<PersonaHydration, OpenVTCError> {
    let (persona_id, persona_did, persona_mediator, cached_document, did_locator) = seed;
    let tdk = ctx.tdk;
    // A did:scid persona's bare DID resolves only through a source
    // the resolver holds, and the resolver forgets its sources on
    // restart: seed it with the one recorded at mint (VTI-KEY-162).
    // It is also the DID the persona sends as, so a peer meeting it
    // for the first time can resolve it (VTI-KEY-163).
    if let Some(locator) = did_locator {
        tdk.did_resolver().scid_sources().add_source(locator);
    }
    let presented_did: &str = did_locator.as_deref().unwrap_or(persona_did.as_str());

    // PERF #3: prefer the persisted persona DID document over a fresh
    // network resolve (~1s). did:webvh docs change rarely between
    // launches; a stale doc only matters if the persona rotated keys
    // out-of-band — rare, and recoverable on the next mint/resolve.
    let document = if let Some(doc) = cached_document.clone() {
        ctx.progress("Identity", "Loading DID document (cached)");
        doc
    } else {
        ctx.progress("Identity", "Resolving DID document");
        match tdk.did_resolver().resolve(presented_did).await {
            Ok(resolved) => resolved.doc,
            // Isolated, not fatal: this persona has no usable
            // document, but the others may.
            Err(e) => {
                return Ok(PersonaHydration::Degraded(
                    DegradedReason::DocumentUnresolvable {
                        detail: e.to_string(),
                    },
                ));
            }
        }
    };

    // Final mediator resolution. If neither the persona record nor
    // the account carried a mediator, recover it from the DID
    // document itself — the persona DID was minted with a
    // DIDCommMessaging service whose endpoint IS the mediator, so it
    // is always authoritative. Without this the persona listener
    // fails with "No Mediator is configured" and reconnect-loops.
    let persona_mediator = if persona_mediator.is_empty() {
        match super::did::mediator_from_document(&document) {
            Some(m) => {
                warn!(
                    persona = %persona_did,
                    mediator = %m,
                    "recovered persona mediator from its DID document"
                );
                m
            }
            None => {
                warn!(
                    persona = %persona_did,
                    "persona has no mediator anywhere (record, account, \
                     or DID document) — its listener will not connect"
                );
                persona_mediator.clone()
            }
        }
    } else {
        persona_mediator.clone()
    };

    ctx.progress("Identity", "Fetching persona keys");
    // THE isolation point. A persona recorded in the account with no
    // `key_info` — the signature of a save that wrote the config file
    // and then died before the credential store — costs exactly the
    // persona that has the fault, never the ENTIRE profile: every
    // other persona, every community, every relationship.
    if let Err(reason) =
        Config::regenerate_persona_keys(tdk, ctx.sc, ctx.key_backend, &document, ctx.vta_client)
            .await
    {
        return Ok(PersonaHydration::Degraded(reason));
    }

    ctx.progress("Identity", "Building messaging profiles");
    // The ATM service itself is account-wide, not per persona: if it
    // is missing, no persona can work and degrading each in turn
    // would report the same fault N times as though N things broke.
    let atm = tdk
        .atm
        .clone()
        .ok_or_else(|| OpenVTCError::Config("TDK ATM service not initialized".to_string()))?;
    let persona_profile = match ATMProfile::new(
        &atm,
        Some(profile_label),
        presented_did.to_string(),
        Some(persona_mediator.clone()),
    )
    .await
    {
        Ok(profile) => profile,
        Err(e) => {
            return Ok(PersonaHydration::Degraded(
                DegradedReason::MessagingUnavailable {
                    detail: e.to_string(),
                },
            ));
        }
    };

    // Register the persona profile with the TDK ATM Service but do
    // NOT open a WebSocket — the DIDComm service owns connections.
    let persona_profile = match atm.profile_add(&persona_profile, false).await {
        Ok(profile) => profile,
        Err(e) => {
            return Ok(PersonaHydration::Degraded(
                DegradedReason::MessagingUnavailable {
                    detail: e.to_string(),
                },
            ));
        }
    };

    Ok(PersonaHydration::Loaded(Box::new(
        crate::identity::IdentityContext {
            persona_id: *persona_id,
            did: persona_did.to_string(),
            document,
            profile: persona_profile,
            mediator_did: Some(persona_mediator),
        },
    )))
}

/// Cross-check the account against what actually loaded.
///
/// Two mismatches matter, and both are the same interrupted write seen from
/// opposite sides: a membership whose persona did not load (so the community is
/// inert), and `key_info` entries for a DID no persona claims (so keys were
/// written and the account was not).
fn cross_check(integrity: &mut LoadIntegrity, account: &Account, key_ids: &[String]) {
    let unusable: std::collections::HashSet<PersonaId> = integrity
        .degraded_personas
        .iter()
        .map(|p| p.persona_id)
        .collect();

    for community in account.memberships() {
        if unusable.contains(&community.persona_ref) {
            integrity.stranded_memberships.push(StrandedMembership {
                vtc_did: community.vtc_did.to_string(),
                persona_id: community.persona_ref,
                label: community.display_name.clone(),
            });
        }
    }

    // A key id is `{did}#key-N`; it is ours if some persona owns that DID.
    // A persona's DID is a did:webvh or a did:scid:vh:1 (VTI-KEY-001), and a
    // key id is compared by the identity it names, ignoring a did:scid `src`.
    // Relationship (R-DID) keys are `did:peer:...` and are not persona keys, so
    // they are excluded rather than reported as orphans.
    let persona_dids: std::collections::HashSet<String> = account
        .personas
        .values()
        .map(|p| vta_sdk::did_scid::identity(&p.did))
        .collect();
    for key_id in key_ids {
        let did = vta_sdk::did_scid::identity(key_id);
        if vta_sdk::did_scid::is_durable(&did) && !persona_dids.contains(&did) {
            integrity.orphaned_key_ids.push(key_id.clone());
        }
    }
    integrity.orphaned_key_ids.sort();
}

impl Config {
    /// Step 1 of loading the configuration: reads the public config from disk.
    ///
    /// Use this to inspect [`PublicConfig::protection`] and determine what additional
    /// credentials (passphrase, OpenPGP card PIN, etc.) are needed for step 2.
    ///
    /// # Errors
    ///
    /// Returns an error if the public config file cannot be read or deserialized.
    pub fn load_step1(profile: &str) -> Result<PublicConfig, OpenVTCError> {
        PublicConfig::load(profile)
    }

    /// Step 2 of loading the configuration: decrypts secrets, resolves the DID,
    /// regenerates keys, and builds the full [`Config`].
    ///
    /// Requires the [`PublicConfig`] from [`Config::load_step1`] plus any unlock
    /// credentials determined by the protection type.
    ///
    /// On success returns the loaded [`Config`] **and** the still-open admin VTA
    /// session (PERF #1) so the caller can reuse the single mediator connection
    /// for the context-name fetch, relationship/community operations, and joins,
    /// instead of opening a second session. The session is `None` for non-VTA
    /// backends or a no-persona (State-A) account, where none was opened. The
    /// caller is then responsible for shutting it down on every exit path.
    ///
    /// Progress is reported hierarchically via `on_progress(major, sub)`: each
    /// call names the major task and the sub-step now starting, letting the UI
    /// build a two-level loading view with per-step and per-major timing.
    ///
    /// # Errors
    ///
    /// Returns an error if decryption fails, the BIP32 seed or VTA credential
    /// bundle is invalid, DID resolution fails, key regeneration fails, or
    /// ATM profile creation fails.
    pub async fn load_step2(
        tdk: &mut TDK,
        profile: &str,
        public_config: PublicConfig,
        unlock_passphrase: Option<&UnlockCode>,
        #[cfg(feature = "openpgp-card")] token_user_pin: &SecretString,
        #[cfg(feature = "openpgp-card")] touch_prompt: &impl TokenInteractions,
        on_progress: Option<ProgressFn<'_>>,
    ) -> Result<(Self, Option<vta_sdk::client::VtaClient>), OpenVTCError> {
        use tracing::debug;

        fn report_progress(on_progress: &Option<ProgressFn<'_>>, major: &str, sub: &str) {
            if let Some(f) = on_progress {
                f(major, sub);
            }
        }

        report_progress(&on_progress, "Local configuration", "Decrypting secrets");

        let mut sc = SecuredConfig::load(
            profile,
            #[cfg(feature = "openpgp-card")]
            token_user_pin,
            if let ConfigProtectionType::Token(token) = &public_config.protection {
                Some(token)
            } else {
                None
            },
            unlock_passphrase,
            #[cfg(feature = "openpgp-card")]
            touch_prompt,
        )?;

        debug!(
            "Secured Config loaded (key_info entries: {})",
            sc.key_info.len()
        );

        // Determine key backend from secured config
        let key_backend = if let Some(ref bip32_seed) = sc.bip32_seed {
            // Legacy BIP32 config — call .expose_secret() to get the inner &str.
            let bip32_root = ExtendedSigningKey::from_seed(
                BASE64_URL_SAFE_NO_PAD
                    .decode(bip32_seed.expose_secret())?
                    .as_slice(),
            )
            .map_err(|e| {
                OpenVTCError::BIP32(format!(
                    "Couldn't get bip32 root from the secret seed material: {}",
                    e
                ))
            })?;
            KeyBackend::Bip32 {
                root: bip32_root,
                seed: bip32_seed.clone(),
            }
        } else if let Some(ref credential_bundle) = sc.credential_bundle {
            // VTA-managed config — expose only at the point of decoding.
            let bundle: CredentialBundle = serde_json::from_str(credential_bundle.expose_secret())
                .map_err(|e| {
                    OpenVTCError::Config(format!("Couldn't decode VTA credential bundle: {e}"))
                })?;
            let encryption_seed =
                ProtectedConfig::get_seed_from_credential(&bundle.private_key_multibase)?;
            KeyBackend::Vta {
                credential_bundle: credential_bundle.clone(),
                credential_did: bundle.did.clone(),
                credential_private_key: SecretString::new(
                    bundle.private_key_multibase.clone().into(),
                ),
                vta_did: sc.vta_did.clone().unwrap_or_default(),
                vta_url: sc.vta_url.clone().unwrap_or_default(),
                mediator_did: sc.mediator_did.clone(),
                encryption_seed,
            }
        } else {
            return Err(OpenVTCError::Config(
                "SecuredConfig has neither bip32_seed nor credential_bundle".to_string(),
            ));
        };

        // D12: the profile's own key encrypts `ProtectedConfig`, so the admin
        // credential is free to rotate and be re-issued to a recovering
        // install. `legacy_seed` is the pre-D12 derivation, kept as a
        // *decryption* fallback only.
        let legacy_seed = match &key_backend {
            KeyBackend::Bip32 { root, .. } => ProtectedConfig::get_seed(root, "m/0'/0'/0'")?,
            KeyBackend::Vta {
                encryption_seed, ..
            } => SecretBox::new(Box::new(encryption_seed.expose_secret().to_vec())),
        };
        let stored_key = sc.protected_key.clone();

        // Unencrypt the private config data, with migration from legacy seed
        //
        // Three keys are tried, newest first, because a profile can legitimately
        // be sitting under any of them:
        //   1. the stored D12 key — the normal case once migrated;
        //   2. the pre-D12 credential/BIP32-derived seed — a config written
        //      before D12, or one whose re-key was interrupted between the two
        //      writes `Config::save` makes (R7);
        //   3. the pre-0.1.4 BIP32 seed, which used the verifying key.
        // Succeeding on anything but (1) sets `needs_rekey`, and the next save
        // writes the blob back under the stored key.
        let mut public_config = public_config;
        let (mut private_cfg, needs_rekey) = match &public_config.private {
            Some(blob) => {
                let stored_seed = stored_key
                    .as_ref()
                    .map(crate::config::decode_protected_key)
                    .transpose()?;
                let oldest_seed = match &key_backend {
                    KeyBackend::Bip32 { root, .. } => {
                        Some(ProtectedConfig::get_seed_legacy(root, "m/0'/0'/0'")?)
                    }
                    KeyBackend::Vta { .. } => None,
                };
                decrypt_protected_with_fallback(
                    stored_seed.as_ref(),
                    &legacy_seed,
                    oldest_seed.as_ref(),
                    blob,
                    ProtectedBinding::Profile(profile),
                    sc.legacy_seeds_retired,
                )?
            }
            // A profile with no protected blob yet still gets a key, so its
            // first write is already under the D12 scheme.
            None => (ProtectedConfig::default(), stored_key.is_none()),
        };

        // Mint the profile's own key now if it has none (or if a previous
        // re-key was interrupted); the next save persists it and rewrites the
        // protected blob under it.
        let protected_key = if needs_rekey || stored_key.is_none() {
            Some(crate::config::secured_config::new_protected_key())
        } else {
            stored_key
        };
        // Retired once the blob on disk has been seen under the stored key, and
        // never on a load that fell back (that blob is still under an old seed
        // until the next save) or that found no blob yet. Persisted with the
        // next save of the secured tier.
        let legacy_seeds_retired =
            sc.legacy_seeds_retired || (!needs_rekey && public_config.private.is_some());
        if legacy_seeds_retired && !sc.legacy_seeds_retired {
            info!("protected config is under its own key; retiring the legacy seeds");
        }

        // The activity log lives in this tier, not the plaintext one (#568).
        // An older config's entries are carried across here; the next save
        // writes them encrypted and drops them from the plaintext part of the
        // file, in the one atomic write.
        let moved = public_config.migrate_logs_into(&mut private_cfg);
        if moved > 0 {
            info!("Moving {moved} activity-log entries into the encrypted config tier");
        }

        // Cached "this DID has no verifiable name" results do not survive a
        // restart — see `prune_agent_name_negatives`. The first refresh sweep
        // fires immediately after launch, so these re-resolve straight away.
        let pruned = private_cfg.prune_agent_name_negatives();
        if pruned > 0 {
            debug!("Discarded {pruned} cached agent-name negative(s); will re-resolve on launch");
        }

        log_private_config_shape(&private_cfg);

        // The admin VTA session, opened up front for a VTA account so the
        // state sync below can run before anything is hydrated from the
        // account. A persona, relationship or key reference another device
        // created then comes up with everything else rather than a launch
        // later.
        //
        // An account with personas cannot work without the VTA, so failing to
        // connect stays fatal for it, as it always was. A State-A account
        // (R-A-5) has nothing to hydrate, so it loads offline and simply
        // misses this launch's sync.
        // A VTA set up inside OpenVTC (the quick start) runs in this process:
        // start it before anything connects to it. A no-op for a hosted VTA.
        //
        // While that VTA is being moved to a hosted one it must not run, and
        // nothing else can serve the account yet: load without a VTA, and the
        // caller opens the move screen (`embedded_vta::move_record`).
        #[cfg(feature = "embedded-vta")]
        let moving = match &key_backend {
            KeyBackend::Vta { vta_url, .. } => {
                report_progress(&on_progress, "VTA establishment", "Starting the VTA");
                matches!(
                    crate::embedded_vta::ensure_state(profile, vta_url).await?,
                    crate::embedded_vta::EmbeddedState::Moving(_)
                )
            }
            _ => false,
        };
        #[cfg(not(feature = "embedded-vta"))]
        let moving = false;

        let mut vta_client = None;
        if !moving
            && matches!(&key_backend, KeyBackend::Vta { .. })
            && (!private_cfg.account.personas.is_empty()
                || !private_cfg.account.top_context_id.is_empty())
        {
            report_progress(&on_progress, "VTA establishment", "Connecting to VTA");
            match super::build_runtime_vta_client(&key_backend).await {
                Ok(client) => vta_client = Some(client),
                Err(e) if private_cfg.account.personas.is_empty() => {
                    warn!(error = %e, "VTA unreachable; loading without syncing account state");
                }
                Err(e) => return Err(e),
            }
        }

        if let Some(client) = &vta_client {
            report_progress(&on_progress, "VTA establishment", "Syncing account state");
            sync_account_state(client, &mut private_cfg, &mut sc.key_info).await;
        }

        // Received VRCs filed by earlier builds under the peer's relationship
        // DID move to the relationship's key. After the sync, so a copy synced
        // from another device under the old key moves too. Rewritten on the
        // next save.
        let rekeyed = private_cfg
            .relationships
            .rekey_received_vrcs(&mut private_cfg.vrcs_received);
        if rekeyed > 0 {
            debug!(
                "Re-filed received VRCs of {rekeyed} relationship(s) under the relationship key"
            );
        }

        // The v2 `account` persisted in the protected tier is the source of
        // truth. v1 (singleton) configs are reset before reaching here
        // (D13/R-RST), so a loadable config always carries an account.
        let account = private_cfg.account.clone();

        // Resolve runtime identities from the account's personas.
        //
        // A State-A (account-bootstrap, R-A-5) account persists with NO persona:
        // the app loads to a "no active community" state and a persona is minted
        // later in a State-B join. Such an account has no DID to resolve and no
        // persona/relationship messaging profiles to register, so the whole
        // resolve/keygen/profile block is skipped and `identities` stays empty.
        // A State-B account currently carries a single persona, resolved here.
        // The account's VTA mediator (captured at provisioning). Used as the
        // fallback below for any persona stored without one.
        let account_mediator = match &key_backend {
            KeyBackend::Vta { mediator_did, .. } => mediator_did.clone().unwrap_or_default(),
            KeyBackend::Bip32 { .. } => String::new(),
        };
        // Resolve a runtime identity for EVERY persona in the account, not just
        // the first: each persona gets its own DIDComm listener at runtime, so
        // all of them must be hydrated here (keys regenerated + an ATM messaging
        // profile registered). A State-A account has zero personas, so nothing
        // is hydrated below and `identities` stays empty.
        let personas: Vec<PersonaSeed> = account
            .personas
            .values()
            .map(|p| {
                // A persona minted before the mediator fix was stored with an
                // empty mediator, which leaves its DIDComm listener failing with
                // "No Mediator is configured" in an endless reconnect loop.
                // Repair it at load by falling back to the account's VTA mediator
                // — the persona DID was minted with the VTA's mediator service,
                // so they match — so an already-broken persona comes good on the
                // next launch with no re-join. (Runtime-only; the record is
                // rewritten on the next save.)
                let mediator = {
                    let stored = p.mediator_did.clone().unwrap_or_default();
                    if stored.is_empty() {
                        if account_mediator.is_empty() {
                            warn!(
                                persona = %p.did,
                                "persona has no mediator and the account has none either — \
                                 the persona listener will not connect"
                            );
                        } else {
                            warn!(
                                persona = %p.did,
                                "persona stored without a mediator — falling back to the \
                                 account VTA mediator"
                            );
                        }
                        account_mediator.clone()
                    } else {
                        stored
                    }
                };
                (
                    p.persona_id,
                    std::sync::Arc::new(p.did.clone()),
                    mediator,
                    // PERF #3: the cached DID document, used instead of a network
                    // resolve when present.
                    p.did_document.clone(),
                    // A did:scid persona's DID URL with `src` (VTI-KEY-163).
                    p.did_locator.clone(),
                )
            })
            .collect();

        // A persona to rehydrate needs the admin VTA session (to regenerate its
        // keys and register messaging profiles). It is normally already open
        // for the sync above; this covers an account that had no context to
        // sync. A session opened for the sync alone is handed back to the
        // caller rather than shut down here, so the runtime reuses it: shutting
        // one down right before `main_loop` opens its own leaves the closed
        // session's auto-reconnect dueling the live one on the mediator
        // (WebSocket churn → a dropped response on the first burst of
        // requests, e.g. the join's key creation).
        if vta_client.is_none()
            && !moving
            && matches!(&key_backend, KeyBackend::Vta { .. })
            && !personas.is_empty()
        {
            report_progress(&on_progress, "VTA establishment", "Connecting to VTA");
            vta_client = Some(super::build_runtime_vta_client(&key_backend).await?);
        }

        let mut identities = BTreeMap::new();

        // Hydrate every persona, then register relationship profiles once. The
        // whole block is wrapped in an inner future so that on ANY `?` error the
        // admin VTA session is shut down before the error propagates (a leaked
        // session trips the SDK `LeakGuard` and duels other sessions on the
        // mediator). On SUCCESS the session is returned to the caller alive
        // (PERF #1) — it is NOT shut down here.
        // Gathered rather than thrown: see `config::integrity`.
        let mut integrity = LoadIntegrity::default();

        let hydrate: Result<(), OpenVTCError> = async {
            // Personas are independent until they are recorded: each resolves its
            // own document, fetches its own keys and registers its own profile,
            // through shared handles (`&TDK`, the one VTA session — whose replies
            // vta-sdk demuxes by `thid`). So they are hydrated a few at a time,
            // then recorded in account order, so the degraded report reads the
            // same whichever finished first.
            let shared_tdk: &TDK = tdk;
            let ctx = HydrateContext {
                tdk: shared_tdk,
                sc: &sc,
                key_backend: &key_backend,
                vta_client: vta_client.as_ref(),
                on_progress,
            };
            let hydrated = map_bounded_in_order(&personas, PERSONA_HYDRATE_CONCURRENCY, |seed| {
                let (persona_id, persona_did, _, _, _) = seed;
                // Name the persona's messaging profile after its community
                // AND its own DID, so two personas in one community are still
                // distinguishable. Shares one helper with the runtime label
                // (`Config::persona_profile_label`) rather than a second copy
                // of the expression, so the two cannot drift.
                //
                // No `Config` exists yet here, so the verified-name lookup
                // goes through `private_cfg` directly.
                let profile_label = crate::config::membership_profile_label(
                    account.memberships().find(|c| c.persona_ref == *persona_id),
                    persona_did,
                    |did| private_cfg.cached_agent_name(did).map(ToString::to_string),
                );
                hydrate_persona(&ctx, seed, profile_label)
            })
            .await;
            for ((persona_id, persona_did, _, _, _), outcome) in personas.iter().zip(hydrated) {
                match outcome? {
                    PersonaHydration::Loaded(identity) => {
                        identities.insert(*persona_id, *identity);
                    }
                    PersonaHydration::Degraded(reason) => {
                        record_degraded(&mut integrity, &account, *persona_id, persona_did, reason);
                    }
                }
            }

            // Register relationship (R-DID) profiles ONCE, excluding ALL persona
            // DIDs — including degraded ones, which are still ours and whose
            // relationships must not be re-registered under an R-DID profile.
            // Personas share the account VTA mediator, so any persona's mediator
            // works; take it from one that actually loaded, since a degraded
            // persona's mediator may be exactly what was wrong with it.
            // Registers each profile with the ATM service as a side-effect; the
            // returned map is not stored on `Config`.
            let relationship_mediator = identities
                .values()
                .find_map(|i| i.mediator_did.clone())
                .or_else(|| personas.first().map(|(_, _, m, _, _)| m.clone()));
            if let Some(first_mediator) = relationship_mediator.as_ref() {
                report_progress(&on_progress, "Identity", "Loading relationships");
                let our_p_dids: std::collections::HashSet<String> = personas
                    .iter()
                    .map(|(_, did, _, _, _)| did.to_string())
                    .collect();

                // Repair relationship (R-DID) `key_info` entries that older
                // builds persisted under pre-`did:peer`-mint placeholder ids,
                // BEFORE registering profiles below (which key off the canonical
                // `{r_did}#key-N` ids). Offline + idempotent; like the
                // seed-derivation migration above, the rewritten `key_info` is
                // persisted on the next save rather than forced here.
                let repair = private_cfg
                    .relationships
                    .repair_key_info_ids(tdk, &our_p_dids, &mut sc.key_info, &key_backend)
                    .await;
                if repair.changed() {
                    info!(
                        repaired = repair.repaired,
                        unrecoverable = repair.unrecoverable.len(),
                        "repaired relationship key ids; config will be rewritten on next save"
                    );
                    for r_did in &repair.unrecoverable {
                        warn!(r_did = %r_did,
                            "relationship has unrecoverable keys and must be re-established");
                    }
                }

                private_cfg
                    .relationships
                    .generate_profiles(
                        tdk,
                        &our_p_dids,
                        first_mediator,
                        &key_backend,
                        &sc.key_info,
                        vta_client.as_ref(),
                    )
                    .await?;
            }
            Ok(())
        }
        .await;

        // On ERROR, close the admin session before propagating (a leaked session
        // would duel others on the mediator). On SUCCESS, the session is returned
        // to the caller alive (PERF #1) and is NOT shut down here.
        if let Err(e) = hydrate {
            if let Some(client) = &vta_client {
                client.shutdown().await;
            }
            return Err(e);
        }

        // Cross-check what the account claims against what came up. Runs after
        // hydration because it needs the degraded set, and before `Config` is
        // built so the report travels with the config it describes.
        let key_ids: Vec<String> = sc.key_info.keys().cloned().collect();
        cross_check(&mut integrity, &account, &key_ids);
        if !integrity.is_clean() {
            warn!(
                degraded = integrity.degraded_personas.len(),
                stranded = integrity.stranded_memberships.len(),
                orphaned = integrity.orphaned_key_ids.len(),
                "profile loaded with problems; the user is asked to acknowledge them"
            );
        }

        Ok((
            Config {
                account,
                identities,
                integrity,
                protected_key,
                legacy_seeds_retired,
                active_persona: None,
                runtime_trust_overrides: None,
                key_backend,
                public: public_config,
                private: private_cfg,
                key_info: sc.key_info.clone(),
                #[cfg(feature = "openpgp-card")]
                token_admin_pin: None,
                #[cfg(feature = "openpgp-card")]
                token_user_pin: token_user_pin.clone(),
                protection_method: sc.protection_method.clone(),
                // The key the secured blob was opened (or upgraded) with,
                // salt included, so saves seal without running Argon2.
                unlock_code: unlock_passphrase.map(UnlockCode::salted_key).transpose()?,
            },
            // PERF #1: hand the still-open admin session back to the caller for
            // reuse (context-name fetch, relationships, joins). `vta_client` is
            // `Some` only for a VTA backend with an active persona.
            vta_client,
        ))
    }
}

/// Log the *shape* (collection sizes only) of the decrypted private config.
///
/// Deliberately never logs the contents: the protected tier holds contacts
/// (DIDs + aliases), the full relationship graph, tasks, and credential
/// claims, and the tracing sink can be a plaintext file on disk
/// (`OPENVTC_DEBUG_LOG`). Counts are enough for debugging load issues.
fn log_private_config_shape(private_cfg: &ProtectedConfig) {
    tracing::debug!(
        contacts = private_cfg.contacts.contacts.len(),
        relationships = private_cfg.relationships.relationships.len(),
        tasks = private_cfg.tasks.tasks.len(),
        vrcs_issued = private_cfg.vrcs_issued.keys().len(),
        vrcs_received = private_cfg.vrcs_received.keys().len(),
        "private config loaded"
    );
}

/// How long the load-time state sync may hold up a launch. Past it the load
/// carries on with the local copy; the runtime sync picks up where this left
/// off. Each call inside is bounded by the SDK's own app-state timeout, so
/// this caps the total rather than standing in for those (R1.2).
const LOAD_SYNC_BUDGET: std::time::Duration = std::time::Duration::from_secs(20);

/// Run the VTA state sync over the decrypted config, before anything is
/// hydrated from it. Never fails the load: the outcome travels to the runtime
/// as [`crate::vta_sync::SyncState::load_report`], which reports it and saves
/// what changed.
async fn sync_account_state(
    client: &vta_sdk::client::VtaClient,
    private_cfg: &mut ProtectedConfig,
    key_info: &mut std::collections::HashMap<String, super::secured_config::KeyInfoConfig>,
) {
    use crate::vta_sync::{SyncError, SyncParts, SyncReport, sync_at_load};

    let context_id = private_cfg.account.top_context_id.clone();
    let mut state = std::mem::take(&mut private_cfg.vta_sync);
    let mut account = std::mem::take(&mut private_cfg.account);
    let outcome = tokio::time::timeout(LOAD_SYNC_BUDGET, async {
        let mut report = {
            let mut parts = SyncParts {
                account: &mut account,
                private: &mut *private_cfg,
                key_info: &mut *key_info,
            };
            sync_at_load(client, &mut parts, &mut state, &context_id).await
        };
        // After the pull, so a record another device (or this one, before a crash) wrote to
        // the app state is already here and is not rebuilt twice. Only a VTA that answered.
        if report.error.is_none() && !context_id.is_empty() {
            let relationships = &private_cfg.relationships;
            match crate::witness::reconcile(
                client,
                &mut private_cfg.witnessings,
                |ours, parties| crate::witness::relationship_of(relationships, ours, parties),
            )
            .await
            {
                Ok(n) => report.recovered_witnessings = n,
                // A VTA that predates `vta/witness/list`, or a refusal: nothing to rebuild from,
                // and nothing lost — the records this device holds are untouched.
                Err(e) => {
                    tracing::warn!(error = %e, "could not reconcile witnessings with the VTA")
                }
            }
        }
        report
    })
    .await;
    let report = outcome.unwrap_or_else(|_| SyncReport {
        error: Some(SyncError::Unreachable(format!(
            "no answer within {}s",
            LOAD_SYNC_BUDGET.as_secs()
        ))),
        ..SyncReport::default()
    });
    info!(
        pulled = report.pulled,
        pushed = report.pushed,
        removed = report.removed,
        deferred = report.deferred,
        conflicts = report.conflicts.len(),
        recovered_witnessings = report.recovered_witnessings,
        error = ?report.error,
        "account state sync at load"
    );
    private_cfg.account = account;
    state.load_report = Some(report);
    private_cfg.vta_sync = state;
}

#[cfg(test)]
mod protected_key_fallback_tests {
    //! D12/R7 — the key-fallback decision. A wrong answer here locks a user out
    //! of their own profile, so every reachable combination is pinned.
    use super::*;
    use crate::config::secured_config::new_protected_key;

    const BOUND: ProtectedBinding<'static> = ProtectedBinding::Profile("default");

    fn seed(byte: u8) -> SecretBox<Vec<u8>> {
        SecretBox::new(Box::new(vec![byte; 32]))
    }

    fn blob_under(seed: &SecretBox<Vec<u8>>) -> String {
        let mut cfg = ProtectedConfig::default();
        cfg.account.top_context_id = "marker".to_string();
        cfg.save(seed, ProtectedBinding::Profile("default"))
            .expect("encrypt")
    }

    /// The normal, migrated case: stored key decrypts, nothing to re-key.
    #[test]
    fn a_stored_key_decrypts_and_needs_no_rekey() {
        let stored = seed(1);
        let blob = blob_under(&stored);
        let (cfg, rekey) =
            decrypt_protected_with_fallback(Some(&stored), &seed(2), None, &blob, BOUND, false)
                .expect("decrypt");
        assert_eq!(cfg.account.top_context_id, "marker");
        assert!(!rekey);
    }

    /// A config written before D12: no stored key, legacy seed decrypts, and it
    /// must be flagged for re-keying.
    #[test]
    fn a_pre_d12_config_falls_back_and_is_flagged() {
        let legacy = seed(2);
        let blob = blob_under(&legacy);
        let (cfg, rekey) =
            decrypt_protected_with_fallback(None, &legacy, None, &blob, BOUND, false)
                .expect("decrypt");
        assert_eq!(cfg.account.top_context_id, "marker");
        assert!(rekey, "a pre-D12 config must be re-keyed");
    }

    /// **R7.** `Config::save` writes the secured blob before the public one, so
    /// a crash between them leaves the NEW key stored and the OLD blob on disk.
    /// The user must still get in.
    #[test]
    fn an_interrupted_rekey_still_opens_the_profile() {
        let legacy = seed(2);
        let blob = blob_under(&legacy);
        // The new key was persisted; the blob was not rewritten.
        let stored = crate::config::decode_protected_key(&new_protected_key()).expect("decode");

        let (cfg, rekey) =
            decrypt_protected_with_fallback(Some(&stored), &legacy, None, &blob, BOUND, false)
                .expect("an interrupted re-key must not lock the user out");
        assert_eq!(cfg.account.top_context_id, "marker");
        assert!(
            rekey,
            "the interrupted re-key must be completed on next save"
        );
    }

    /// Pre-0.1.4 BIP32 configs used the verifying key. Still reachable.
    #[test]
    fn the_oldest_bip32_seed_is_still_tried() {
        let oldest = seed(3);
        let blob = blob_under(&oldest);
        let (cfg, rekey) = decrypt_protected_with_fallback(
            Some(&seed(1)),
            &seed(2),
            Some(&oldest),
            &blob,
            BOUND,
            false,
        )
        .expect("decrypt");
        assert_eq!(cfg.account.top_context_id, "marker");
        assert!(rekey);
    }

    /// A blob under none of the keys is an error, not a silent empty config —
    /// returning a default would present an account with no personas as though
    /// that were the truth.
    #[test]
    fn an_undecryptable_blob_is_an_error_not_an_empty_config() {
        let blob = blob_under(&seed(9));
        let err = decrypt_protected_with_fallback(
            Some(&seed(1)),
            &seed(2),
            Some(&seed(3)),
            &blob,
            BOUND,
            false,
        );
        assert!(err.is_err(), "must not fabricate an empty account");
    }

    /// A blob written for another profile does not open under any key, even
    /// the right one — it is not this profile's data (#569).
    #[test]
    fn a_blob_bound_to_another_profile_is_refused() {
        let stored = seed(1);
        let mut cfg = ProtectedConfig::default();
        cfg.account.top_context_id = "marker".to_string();
        let other = cfg
            .save(&stored, ProtectedBinding::Profile("other"))
            .expect("encrypt");
        assert!(
            decrypt_protected_with_fallback(Some(&stored), &seed(2), None, &other, BOUND, false)
                .is_err()
        );
    }

    /// A VTA-backed profile has no pre-0.1.4 form, so the legacy failure is
    /// what surfaces — not a confusing error about a seed that never applied.
    #[test]
    fn a_vta_profile_reports_the_legacy_failure() {
        let blob = blob_under(&seed(9));
        let err = decrypt_protected_with_fallback(None, &seed(2), None, &blob, BOUND, false)
            .expect_err("should fail");
        assert!(
            matches!(err, OpenVTCError::Decrypt(_)),
            "unexpected error: {err}"
        );
    }

    /// OVT-B001/B002: once the blob has been seen under the stored key, a blob
    /// that only the pre-D12 seed opens is refused, not adopted and re-keyed.
    #[test]
    fn a_retired_profile_refuses_the_legacy_seed() {
        let legacy = seed(2);
        let blob = blob_under(&legacy);
        let err =
            decrypt_protected_with_fallback(Some(&seed(1)), &legacy, None, &blob, BOUND, true)
                .expect_err("legacy seed must not be tried once retired");
        assert!(matches!(err, OpenVTCError::Config(_)), "{err}");
    }

    /// Same for the pre-0.1.4 BIP32 seed.
    #[test]
    fn a_retired_profile_refuses_the_oldest_seed() {
        let oldest = seed(3);
        let blob = blob_under(&oldest);
        assert!(
            decrypt_protected_with_fallback(
                Some(&seed(1)),
                &seed(2),
                Some(&oldest),
                &blob,
                BOUND,
                true
            )
            .is_err()
        );
    }

    /// Retirement does not get in the way of the normal case.
    #[test]
    fn a_retired_profile_still_opens_under_its_own_key() {
        let stored = seed(1);
        let blob = blob_under(&stored);
        let (cfg, rekey) =
            decrypt_protected_with_fallback(Some(&stored), &seed(2), None, &blob, BOUND, true)
                .expect("decrypt");
        assert_eq!(cfg.account.top_context_id, "marker");
        assert!(!rekey);
    }

    /// A retired profile without its own key is inconsistent; it fails closed
    /// rather than reopening the legacy path.
    #[test]
    fn a_retired_profile_without_a_key_fails_closed() {
        let legacy = seed(2);
        let blob = blob_under(&legacy);
        assert!(decrypt_protected_with_fallback(None, &legacy, None, &blob, BOUND, true).is_err());
    }
}

#[cfg(test)]
mod integrity_tests {
    //! The cross-check that turns a half-written save into a report instead of
    //! a fatal load. The hydration path itself needs a live TDK and a VTA, so
    //! what is pinned here is the consistency logic that decides what the user
    //! is told.
    use super::*;
    use crate::config::account::{CommunityRecord, CommunityStatus, PersonaRecord, VtcDid};
    use uuid::Uuid;

    const ALICE: &str = "did:webvh:QmAlice:example.com:alice";
    const BOB: &str = "did:webvh:QmBob:example.com:bob";
    const GHOST: &str = "did:webvh:QmGhost:example.com:ghost";

    fn persona(did: &str) -> (PersonaId, PersonaRecord) {
        let persona_id = PersonaId(Uuid::new_v4());
        (
            persona_id,
            PersonaRecord {
                extra: serde_json::Map::new(),
                persona_id,
                did: did.to_string(),
                did_document: None,
                did_locator: None,
                key_refs: Vec::new(),
                mediator_did: None,
                origin_context_id: "top".to_string(),
                created_at: SystemTime::now(),
                label: None,
            },
        )
    }

    fn account_with(personas: Vec<(PersonaId, PersonaRecord)>) -> Account {
        let mut account = Account::default();
        for (id, record) in personas {
            account.personas.insert(id, record);
        }
        account
    }

    fn active_membership(account: &mut Account, vtc: &str, persona_ref: PersonaId, name: &str) {
        let vtc_did = VtcDid::from(vtc.to_string());
        let mut record = CommunityRecord::new_pending(
            vtc_did.clone(),
            Some(name.to_string()),
            "top/sub".to_string(),
            persona_ref,
            Uuid::new_v4(),
            SystemTime::now(),
        );
        record.status = CommunityStatus::Active;
        account.communities.insert(vtc_did, vec![record]);
    }

    fn degraded(persona_id: PersonaId, did: &str) -> DegradedPersona {
        DegradedPersona {
            persona_id,
            did: did.to_string(),
            label: None,
            created_at: SystemTime::now(),
            reason: DegradedReason::MissingKeyInfo {
                key_id: format!("{did}#key-1"),
            },
        }
    }

    #[test]
    fn a_healthy_account_cross_checks_clean() {
        let (alice_id, alice) = persona(ALICE);
        let mut account = account_with(vec![(alice_id, alice)]);
        active_membership(
            &mut account,
            "did:webvh:QmV:vtc.example.com:c",
            alice_id,
            "C",
        );

        let mut integrity = LoadIntegrity::default();
        cross_check(
            &mut integrity,
            &account,
            &[format!("{ALICE}#key-1"), format!("{ALICE}#key-2")],
        );
        assert!(integrity.is_clean(), "{integrity:?}");
    }

    /// The point of the whole change: one degraded persona strands only its own
    /// membership. Bob and his community must be untouched.
    #[test]
    fn a_degraded_persona_strands_only_its_own_membership() {
        let (alice_id, alice) = persona(ALICE);
        let (bob_id, bob) = persona(BOB);
        let mut account = account_with(vec![(alice_id, alice), (bob_id, bob)]);
        active_membership(
            &mut account,
            "did:webvh:QmV:vtc.example.com:a",
            alice_id,
            "A",
        );
        active_membership(&mut account, "did:webvh:QmV:vtc.example.com:b", bob_id, "B");

        let mut integrity = LoadIntegrity {
            degraded_personas: vec![degraded(alice_id, ALICE)],
            ..Default::default()
        };
        cross_check(
            &mut integrity,
            &account,
            &[format!("{ALICE}#key-1"), format!("{BOB}#key-1")],
        );

        assert_eq!(integrity.stranded_memberships.len(), 1);
        assert_eq!(integrity.stranded_memberships[0].persona_id, alice_id);
        assert_eq!(
            integrity.stranded_memberships[0].label.as_deref(),
            Some("A")
        );
        assert!(integrity.orphaned_key_ids.is_empty());
    }

    /// The mirror image of the interrupted write: keys landed, the account did
    /// not. The keys belong to a persona the account has never heard of.
    #[test]
    fn keys_for_an_unknown_persona_are_reported_as_orphans() {
        let (alice_id, alice) = persona(ALICE);
        let account = account_with(vec![(alice_id, alice)]);

        let mut integrity = LoadIntegrity::default();
        cross_check(
            &mut integrity,
            &account,
            &[
                format!("{ALICE}#key-1"),
                format!("{GHOST}#key-1"),
                format!("{GHOST}#key-2"),
            ],
        );

        assert_eq!(integrity.orphaned_key_ids.len(), 2);
        assert!(integrity.orphaned_key_ids[0].starts_with(GHOST));
        assert!(integrity.has_incomplete_write());
    }

    /// Relationship keys are `did:peer:` and belong to no persona by design.
    /// Reporting them as orphans would cry wolf on every healthy profile that
    /// has ever formed a relationship.
    #[test]
    fn relationship_keys_are_not_mistaken_for_orphans() {
        let (alice_id, alice) = persona(ALICE);
        let account = account_with(vec![(alice_id, alice)]);

        let mut integrity = LoadIntegrity::default();
        cross_check(
            &mut integrity,
            &account,
            &[
                format!("{ALICE}#key-1"),
                "did:peer:2.Ez6LS.Vz6Mk#key-1".to_string(),
                "did:peer:2.Ez6LS.Vz6Mk#key-2".to_string(),
            ],
        );
        assert!(integrity.is_clean(), "{integrity:?}");
    }

    /// A membership whose persona loaded fine is never stranded, even when some
    /// *other* persona is degraded.
    #[test]
    fn a_healthy_persona_keeps_its_membership_when_another_is_degraded() {
        let (alice_id, alice) = persona(ALICE);
        let (bob_id, bob) = persona(BOB);
        let mut account = account_with(vec![(alice_id, alice), (bob_id, bob)]);
        active_membership(&mut account, "did:webvh:QmV:vtc.example.com:b", bob_id, "B");

        let mut integrity = LoadIntegrity {
            degraded_personas: vec![degraded(alice_id, ALICE)],
            ..Default::default()
        };
        cross_check(&mut integrity, &account, &[]);
        assert!(integrity.stranded_memberships.is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        config::protected_config::Contact,
        relationships::{Relationship, RelationshipState},
    };
    use std::{
        io::Write,
        sync::{Arc, Mutex},
    };

    /// `MakeWriter` that appends all output to a shared buffer so the test
    /// can inspect exactly what the tracing layer emitted.
    #[derive(Clone, Default)]
    struct SharedWriter(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedWriter {
        fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for SharedWriter {
        type Writer = SharedWriter;

        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    /// Regression test for the privacy finding where the entire decrypted
    /// `ProtectedConfig` (contacts, relationships, tasks, credentials) was
    /// pretty-printed to the debug log. The load-path log statement must emit
    /// shape information only — none of the sensitive field values may leak.
    #[test]
    fn private_config_shape_log_does_not_leak_contents() {
        const MARKER: &str = "MARKER_MUST_NOT_LEAK";

        let mut private_cfg = ProtectedConfig::default();

        // Contact whose DID and alias both carry the marker.
        let did = Arc::new(format!("did:web:{MARKER}.example.com"));
        private_cfg.contacts.contacts.insert(
            did.clone(),
            Arc::new(Contact {
                did: did.clone(),
                alias: Some(MARKER.to_string()),
            }),
        );

        // Relationship whose DIDs all carry the marker.
        private_cfg.relationships.relationships.insert(
            did.clone(),
            Relationship {
                task_id: Arc::new(MARKER.to_string()),
                our_did: did.clone(),
                remote_did: did.clone(),
                remote_p_did: did.clone(),
                created: SystemTime::now(),
                state: RelationshipState::Established,
                our_persona: None,
                needs_reestablishment: false,
            },
        );

        let writer = SharedWriter::default();
        let subscriber = tracing_subscriber::fmt()
            .with_max_level(tracing::Level::DEBUG)
            .with_ansi(false)
            .with_writer(writer.clone())
            .finish();

        tracing::subscriber::with_default(subscriber, || {
            log_private_config_shape(&private_cfg);
        });

        let output = String::from_utf8(writer.0.lock().unwrap().clone()).unwrap();
        assert!(
            output.contains("private config loaded"),
            "shape log line was not captured; got: {output}"
        );
        assert!(
            output.contains("contacts=1") && output.contains("relationships=1"),
            "expected collection counts in the log line; got: {output}"
        );
        assert!(
            !output.contains(MARKER),
            "decrypted private-config contents leaked into log output: {output}"
        );
    }
}

#[cfg(test)]
mod hydrate_concurrency_tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::time::Duration;

    /// Personas are hydrated a few at a time, never more than the bound, and
    /// the results come back in account order whichever finished first — so
    /// the degraded report and the identities are recorded deterministically.
    #[tokio::test(start_paused = true)]
    async fn map_bounded_in_order_bounds_concurrency_and_keeps_input_order() {
        let running = AtomicUsize::new(0);
        let peak = AtomicUsize::new(0);
        let items: Vec<u64> = (0..10).collect();
        let out = map_bounded_in_order(&items, 3, |n| {
            let (running, peak) = (&running, &peak);
            async move {
                let now = running.fetch_add(1, Ordering::SeqCst) + 1;
                peak.fetch_max(now, Ordering::SeqCst);
                // Later items finish first.
                tokio::time::sleep(Duration::from_millis(100 - n * 10)).await;
                running.fetch_sub(1, Ordering::SeqCst);
                *n * 2
            }
        })
        .await;
        assert_eq!(out, (0..10).map(|n| n * 2).collect::<Vec<_>>());
        assert_eq!(peak.load(Ordering::SeqCst), 3, "at most the bound at once");
    }

    /// A zero bound is treated as one rather than hanging.
    #[tokio::test]
    async fn map_bounded_in_order_with_zero_limit_still_runs() {
        let out = map_bounded_in_order([1, 2, 3], 0, |n| async move { n + 1 }).await;
        assert_eq!(out, vec![2, 3, 4]);
    }
}
