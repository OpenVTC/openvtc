//! A VTA run inside OpenVTC: the quick start for a user with no VTA of their
//! own.
//!
//! Instead of pointing OpenVTC at a hosted VTA and asking an operator for a
//! grant, the quick start sets a VTA up in the profile's own directory and runs
//! it in this process (`vta_service::embedded::EmbeddedVta`). The VTA is the
//! same service a hosted one is; only where it runs differs:
//!
//! - **Identity.** Its DID is a `did:scid` registered with a third-party DID
//!   hosting service the user picks, admitted by an invite
//!   (`did-management/account/register`), so the DID resolves while OpenVTC is
//!   closed and keeps its identity if the VTA later moves to a hosted one.
//! - **Reach.** REST listens on a loopback port only, and is never advertised;
//!   peers reach the VTA through a mediator the user picks (DIDComm / TSP).
//! - **Admin.** OpenVTC's own admin key is the VTA's administrator from the
//!   first boot, so there is no `pnm` grant to wait for.
//! - **Lifetime.** The VTA runs while OpenVTC does. It renews its hosting
//!   account itself at every start (`vta_service::hosting_account`).
//!
//! [`provision`] runs first-time setup; [`start`] boots the VTA on its port on
//! every run; [`discover_host`] reads what a hosting service offers before the
//! user commits to it.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;
use std::time::SystemTime;

use serde_json::{Value, json};
use vta_service::embedded::EmbeddedVta;
use vta_service::setup::{SetupUi, WizardInputs, apply_inputs};

use crate::errors::OpenVTCError;
use crate::secure_store::{self, EntryStatus};

/// A mediator OpenVTC suggests for the quick start.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SuggestedMediator {
    /// What the wizard shows.
    pub label: &'static str,
    /// The mediator's DID.
    pub did: &'static str,
}

/// The mediators the quick start offers before a custom DID. One table, so the
/// list changes in one place.
pub const SUGGESTED_MEDIATORS: &[SuggestedMediator] = &[SuggestedMediator {
    label: "storm.ws",
    did: "did:webvh:QmR5xGk8pkd3ymu7xpfkjr7XZmwDALA5ZJmgG7qcrD2mKA:webvh.storm.ws:mediator",
}];

/// Where the VTA's DID comes from.
#[derive(Clone)]
pub enum Identity {
    /// A `did:scid` registered with a third-party DID hosting service, admitted
    /// by an invite. `url` is where its log lives:
    /// `https://{domain}/{prefix}/{name}`.
    Hosted {
        /// Where the DID's log lives (`https://{domain}/{prefix}/{name}`).
        url: String,
        /// The hosting service's DID.
        server_did: String,
        /// The invite's token, from the host's operator.
        invite_token: String,
        /// The invite's claim code, delivered separately from the token.
        claim_code: String,
        /// Where the user came from, e.g. the community that invited them.
        referral_via: Option<String>,
        /// Free-text referral label.
        referral_label: Option<String>,
    },
    /// A self-resolving `did:key`: no host and no services. For tests and
    /// offline development only — nothing can reach a VTA that has no
    /// published services.
    LocalDidKey,
}

impl std::fmt::Debug for Identity {
    // The invite halves are a bearer credential.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Identity::Hosted {
                url, server_did, ..
            } => f
                .debug_struct("Hosted")
                .field("url", url)
                .field("server_did", server_did)
                .finish_non_exhaustive(),
            Identity::LocalDidKey => f.write_str("LocalDidKey"),
        }
    }
}

/// What first-time setup needs.
#[derive(Debug, Clone)]
pub struct QuickStart {
    /// The VTA's own directory: its config, store and DID logs.
    pub root: PathBuf,
    /// The OS keyring service the VTA's master seed is kept under; `None`
    /// keeps it in a plaintext file under `root`, for tests only.
    pub keyring_service: Option<String>,
    /// A label for the VTA.
    pub vta_name: String,
    /// Where its DID comes from.
    pub identity: Identity,
    /// The mediator peers reach the VTA through; `None` for REST only.
    pub mediator_did: Option<String>,
}

/// What first-time setup produced.
#[derive(Clone)]
pub struct Provisioned {
    /// The VTA's DID, as it presents it (its did:scid DID URL when hosted).
    pub vta_did: String,
    /// OpenVTC's administrator identity on the VTA.
    pub admin_did: String,
    /// That identity's Ed25519 private key, multibase.
    pub admin_private_key_mb: String,
    /// The VTA's config file.
    pub config_path: PathBuf,
}

impl std::fmt::Debug for Provisioned {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Provisioned")
            .field("vta_did", &self.vta_did)
            .field("admin_did", &self.admin_did)
            .field("config_path", &self.config_path)
            .finish_non_exhaustive()
    }
}

/// The VTA's config file under `root`.
#[must_use]
pub fn config_path(root: &Path) -> PathBuf {
    root.join("config.toml")
}

/// The setup inputs for `qs`, with `admin_did` as the VTA's administrator.
fn inputs(qs: &QuickStart, admin_did: &str) -> Result<WizardInputs, OpenVTCError> {
    let messaging = match &qs.mediator_did {
        Some(did) => json!({ "kind": "existing", "did": did }),
        None => json!({ "kind": "skip" }),
    };
    let has_mediator = qs.mediator_did.is_some();
    let vta_did = match &qs.identity {
        Identity::Hosted {
            url,
            server_did,
            invite_token,
            claim_code,
            referral_via,
            referral_label,
        } => {
            let mut hosting = json!({
                "server_did": server_did,
                "invite_token": invite_token,
                "claim_code": claim_code,
            });
            if let Some(v) = referral_via {
                hosting["referral_via"] = json!(v);
            }
            if let Some(l) = referral_label {
                hosting["referral_label"] = json!(l);
            }
            json!({ "kind": "create_webvh", "url": url, "hosting": hosting })
        }
        Identity::LocalDidKey => json!({ "kind": "create_did_key" }),
    };
    let value = json!({
        "config_path": config_path(&qs.root),
        "data_dir": qs.root.join("data"),
        "vta_name": qs.vta_name,
        "rest_local_only": true,
        "admin_did": admin_did,
        "admin_label": "openvtc",
        "services": {
            "rest": true,
            "didcomm": has_mediator,
            "tsp": has_mediator,
        },
        "server": { "host": "127.0.0.1", "port": 0 },
        "dids": { "default_did_method": "scid" },
        "secrets": match &qs.keyring_service {
            Some(service) => json!({ "backend": "keyring", "service": service }),
            None => json!({ "backend": "plaintext" }),
        },
        "messaging": messaging,
        "vta_did": vta_did,
    });
    serde_json::from_value(value)
        .map_err(|e| OpenVTCError::Config(format!("embedded VTA setup inputs: {e}")))
}

/// The user name the VTA keeps its master seed under, in its keyring service.
const SEED_ENTRY: &str = "master_seed";

/// Refuse to set up a VTA where the credential store already holds a master
/// seed under its name, whatever folder that seed's VTA is in: setup would
/// replace it, and that VTA's keys with it. An entry that cannot be read counts
/// as there.
fn refuse_replacing_seed(service: &str) -> Result<(), OpenVTCError> {
    match secure_store::probe_entry(service, SEED_ENTRY).status {
        EntryStatus::Missing => Ok(()),
        EntryStatus::Present => Err(OpenVTCError::Config(format!(
            "the credential store already holds the master seed of a VTA under `{service}` \
             (entry `{SEED_ENTRY}`). A new VTA would replace it, and the keys of that VTA would \
             be lost. Use a fresh profile: run `openvtc -p NEW-NAME setup`. Only if you are sure \
             that no VTA needs that entry, delete it yourself and try again"
        ))),
        EntryStatus::Unavailable(reason) => Err(OpenVTCError::Config(format!(
            "the credential store cannot be read, so OpenVTC cannot tell whether it holds the \
             master seed of a VTA under `{service}`. Unlock the store and try again ({reason})"
        ))),
    }
}

/// Set up the VTA under `qs.root`, with a fresh administrator identity for
/// OpenVTC. Progress lines go to `ui`. Registers the VTA's DID with its host
/// when [`Identity::Hosted`] — a refused invite fails here, before anything is
/// written to OpenVTC's own config.
///
/// # Errors
///
/// Among others, when the credential store already holds a seed under
/// `qs.keyring_service`; nothing is written then.
pub async fn provision(qs: &QuickStart, ui: &dyn SetupUi) -> Result<Provisioned, OpenVTCError> {
    if let Some(service) = &qs.keyring_service {
        refuse_replacing_seed(service)?;
    }
    let (admin_did, admin_private_key_mb, _) = vta_sdk::did_key::generate_did_key()
        .map_err(|e| OpenVTCError::Config(format!("mint OpenVTC's admin identity: {e}")))?;
    std::fs::create_dir_all(&qs.root)
        .map_err(|e| OpenVTCError::Config(format!("create {}: {e}", qs.root.display())))?;
    apply_inputs(inputs(qs, &admin_did)?, ui)
        .await
        .map_err(|e| OpenVTCError::Config(format!("set up the embedded VTA: {e}")))?;
    let config_path = config_path(&qs.root);
    let config = vta_service::config::AppConfig::load(Some(config_path.clone()))
        .map_err(|e| OpenVTCError::Config(format!("read the embedded VTA's config: {e}")))?;
    let vta_did = config
        .vta_did
        .ok_or_else(|| OpenVTCError::Config("setup minted no VTA DID".into()))?;
    Ok(Provisioned {
        vta_did,
        admin_did,
        admin_private_key_mb,
        config_path,
    })
}

/// Boot the VTA set up at `config_path` on loopback `port` (`0` picks a free
/// one; pass the port it had last time, so a URL handed to `did-git-sign`
/// survives a restart).
pub async fn start(config_path: &Path, port: u16) -> Result<EmbeddedVta, OpenVTCError> {
    let config = vta_service::config::AppConfig::load(Some(config_path.to_path_buf()))
        .map_err(|e| OpenVTCError::Config(format!("read the embedded VTA's config: {e}")))?;
    EmbeddedVta::start_on(config, None, port)
        .await
        .map_err(|e| OpenVTCError::Config(format!("start the embedded VTA: {e}")))
}

/// The embedded VTA's directory for `profile`, beside the profile's own
/// config (`vta/` for the default profile, `vta-<profile>/` otherwise).
pub fn root_for(profile: &str) -> Result<PathBuf, OpenVTCError> {
    let dir = crate::config::public_config::profile_dir(profile)?;
    Ok(if profile == "default" {
        dir.join("vta")
    } else {
        dir.join(format!("vta-{profile}"))
    })
}

/// Whether `profile` runs an embedded VTA: one was set up in its directory.
pub fn is_configured(profile: &str) -> bool {
    root_for(profile).is_ok_and(|root| config_path(&root).is_file())
}

/// Whether the embedded VTA of `profile` is the one `vta_did` names. `false`
/// when there is none, or its config cannot be read.
pub fn is_configured_as(profile: &str, vta_did: &str) -> bool {
    root_for(profile).is_ok_and(|root| {
        let path = config_path(&root);
        path.is_file()
            && vta_service::config::AppConfig::load(Some(path))
                .ok()
                .and_then(|config| config.vta_did)
                .is_some_and(|own| vta_sdk::did_scid::same_reference(&own, vta_did))
    })
}

/// The loopback port of a VTA URL (`http://127.0.0.1:<port>`), or `None` for
/// any other URL — the mark of an embedded VTA's REST endpoint.
#[must_use]
pub fn loopback_port(vta_url: &str) -> Option<u16> {
    let url = url::Url::parse(vta_url).ok()?;
    match url.host()? {
        url::Host::Ipv4(ip) if ip.is_loopback() => url.port(),
        _ => None,
    }
}

/// The one embedded VTA this process runs. A process runs at most one: setup
/// starts it and hands it over ([`adopt`]), and a later load finds it running
/// ([`ensure_running`]).
static RUNNING: tokio::sync::Mutex<Option<EmbeddedVta>> = tokio::sync::Mutex::const_new(None);

/// Keep `vta` as this process's embedded VTA (setup hands over the one it
/// started, so the load that follows does not start a second).
pub async fn adopt(vta: EmbeddedVta) {
    let previous = RUNNING.lock().await.replace(vta);
    if let Some(old) = previous {
        let _ = old.shutdown().await;
    }
}

/// Make sure `profile`'s embedded VTA is running on the port `vta_url` names.
/// Returns `false`, doing nothing, for a profile with no embedded VTA or a URL
/// that is not loopback (a hosted VTA).
pub async fn ensure_running(profile: &str, vta_url: &str) -> Result<bool, OpenVTCError> {
    Ok(matches!(
        ensure_state(profile, vta_url).await?,
        EmbeddedState::Running
    ))
}

/// [`ensure_running`], saying why it did not start the VTA: there is none, or a
/// move is in progress and it must not run.
pub async fn ensure_state(profile: &str, vta_url: &str) -> Result<EmbeddedState, OpenVTCError> {
    let Some(port) = loopback_port(vta_url) else {
        return Ok(EmbeddedState::NotEmbedded);
    };
    if !is_configured(profile) {
        return Ok(EmbeddedState::NotEmbedded);
    }
    if let Some(record) = move_record(profile)? {
        return Ok(EmbeddedState::Moving(record));
    }
    let mut running = RUNNING.lock().await;
    if running
        .as_ref()
        .is_some_and(|vta| !vta.is_finished() && vta.rest_port() == port)
    {
        return Ok(EmbeddedState::Running);
    }
    if let Some(stale) = running.take() {
        let _ = stale.shutdown().await;
    }
    let root = root_for(profile)?;
    *running = Some(start(&config_path(&root), port).await?);
    Ok(EmbeddedState::Running)
}

/// Stop this process's embedded VTA, waiting until its store is flushed.
pub async fn stop() {
    if let Some(vta) = RUNNING.lock().await.take()
        && let Err(e) = vta.shutdown().await
    {
        tracing::warn!(error = %e, "the embedded VTA did not shut down cleanly");
    }
}

// ****************************************************************************
// Moving the embedded VTA to a hosted one (docs/design/embedded-vta-move.md)
// ****************************************************************************

/// The marker, beside the VTA's config, that retires it during and after a move.
const MOVE_MARKER: &str = "moved.json";

/// Where a move stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum MovePhase {
    /// Exported and stopped; the hosted copy is not confirmed yet. The local
    /// VTA must not run, but may be resumed ([`undo_move`]).
    Retired,
    /// The hosted copy answered as this VTA; the local one is archived and
    /// never runs again.
    CutOver,
}

/// The record of a move in progress (or done), kept in the marker.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct MoveRecord {
    /// Where the move stands.
    pub phase: MovePhase,
    /// The VTA's DID — the identity the hosted copy must answer as.
    pub vta_did: String,
    /// When the backup was taken; nothing after this instant is in it.
    #[serde(with = "affinidi_time::serde_rfc3339")]
    pub exported_at: SystemTime,
    /// Where the encrypted backup was written.
    pub backup_path: PathBuf,
    /// SHA-256 (hex) of that file, so the user can check what they hand over.
    pub backup_sha256: String,
    /// The hosted copy has answered as this VTA, though the user has not yet
    /// switched to it. Undo is refused from here: resuming the local VTA would
    /// leave two live copies of one identity.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hosted_reached: bool,
}

/// What OpenVTC should do with `profile`'s VTA at load.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EmbeddedState {
    /// No embedded VTA, or a hosted one: connect as usual.
    NotEmbedded,
    /// The embedded VTA is running.
    Running,
    /// A move is in progress: do not start the VTA; open the move screen.
    Moving(MoveRecord),
}

/// The move record for `profile`, if a move has begun and not been archived.
pub fn move_record(profile: &str) -> Result<Option<MoveRecord>, OpenVTCError> {
    read_marker(&root_for(profile)?)
}

/// The move record for the VTA at `root`.
pub fn read_marker(root: &Path) -> Result<Option<MoveRecord>, OpenVTCError> {
    let path = root.join(MOVE_MARKER);
    match std::fs::read(&path) {
        Ok(bytes) => serde_json::from_slice(&bytes)
            .map(Some)
            .map_err(|e| OpenVTCError::Config(format!("read {}: {e}", path.display()))),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) => Err(OpenVTCError::Config(format!(
            "read {}: {e}",
            path.display()
        ))),
    }
}

fn write_marker(root: &Path, record: &MoveRecord) -> Result<(), OpenVTCError> {
    let path = root.join(MOVE_MARKER);
    let bytes = serde_json::to_vec_pretty(record)
        .map_err(|e| OpenVTCError::Config(format!("serialise the move record: {e}")))?;
    std::fs::write(&path, bytes)
        .map_err(|e| OpenVTCError::Config(format!("write {}: {e}", path.display())))
}

/// Export the running embedded VTA to an encrypted backup in `out_dir`, then
/// retire it: the marker is written before the VTA stops, so a crash in
/// between still leaves it retired. Changes made after this are not in the
/// backup — call it with nothing else running against the VTA.
pub async fn export_and_retire(
    profile: &str,
    vta_did: &str,
    password: &str,
    out_dir: &Path,
) -> Result<MoveRecord, OpenVTCError> {
    export_and_retire_at(&root_for(profile)?, profile, vta_did, password, out_dir).await
}

/// [`export_and_retire`] for the VTA at `root`; `label` names the backup file.
pub async fn export_and_retire_at(
    root: &Path,
    label: &str,
    vta_did: &str,
    password: &str,
    out_dir: &Path,
) -> Result<MoveRecord, OpenVTCError> {
    if read_marker(root)?.is_some() {
        return Err(OpenVTCError::Config("a move is already in progress".into()));
    }
    let mut running = RUNNING.lock().await;
    let vta = running
        .as_ref()
        .ok_or_else(|| OpenVTCError::Config("the embedded VTA is not running".into()))?;
    let bytes = vta
        .export_backup(password, true)
        .await
        .map_err(|e| OpenVTCError::Config(format!("export the VTA: {e}")))?;

    let exported_at = SystemTime::now();
    let backup_path = out_dir.join(format!(
        "{label}-vta-{}.vtabak",
        crate::time_fmt::compact(exported_at)
    ));
    crate::private_file::atomic_write_private(&backup_path, &bytes)
        .map_err(|e| OpenVTCError::Config(format!("write {}: {e}", backup_path.display())))?;
    let record = MoveRecord {
        phase: MovePhase::Retired,
        vta_did: vta_did.to_string(),
        exported_at,
        backup_path,
        backup_sha256: hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes)),
        hosted_reached: false,
    };
    write_marker(root, &record)?;

    if let Some(vta) = running.take()
        && let Err(e) = vta.shutdown().await
    {
        tracing::warn!(error = %e, "the retired VTA did not shut down cleanly");
    }
    Ok(record)
}

/// Cancel a move before cutover: the local VTA may run again. Refused once the
/// hosted copy has been reached ([`MovePhase::CutOver`]), because two live
/// VTAs with one identity is the failure a move exists to prevent.
pub fn undo_move(profile: &str) -> Result<(), OpenVTCError> {
    undo_move_at(&root_for(profile)?)
}

/// [`undo_move`] for the VTA at `root`.
pub fn undo_move_at(root: &Path) -> Result<(), OpenVTCError> {
    match read_marker(root)? {
        None => Ok(()),
        Some(r) if r.phase == MovePhase::Retired && !r.hosted_reached => {
            std::fs::remove_file(root.join(MOVE_MARKER))
                .map_err(|e| OpenVTCError::Config(format!("remove the move marker: {e}")))
        }
        Some(_) => Err(OpenVTCError::Config(
            "the hosted VTA has already taken over; the local one cannot be resumed".into(),
        )),
    }
}

/// Record that the hosted copy answered as this VTA, so the move can no longer
/// be undone — even across a restart before the user confirms the switch.
/// Returns the updated record.
pub fn mark_hosted_reached(profile: &str) -> Result<MoveRecord, OpenVTCError> {
    mark_hosted_reached_at(&root_for(profile)?)
}

/// [`mark_hosted_reached`] for the VTA at `root`.
pub fn mark_hosted_reached_at(root: &Path) -> Result<MoveRecord, OpenVTCError> {
    let mut record =
        read_marker(root)?.ok_or_else(|| OpenVTCError::Config("no move is in progress".into()))?;
    if !record.hosted_reached {
        record.hosted_reached = true;
        write_marker(root, &record)?;
    }
    Ok(record)
}

/// The hosted copy answered: mark the move cut over and archive the local VTA
/// (its directory becomes `<root>.moved-<date>`), so it can never be started.
/// Returns the archive's path.
pub fn complete_move(profile: &str) -> Result<PathBuf, OpenVTCError> {
    complete_move_at(&root_for(profile)?)
}

/// [`complete_move`] for the VTA at `root`.
pub fn complete_move_at(root: &Path) -> Result<PathBuf, OpenVTCError> {
    let mut record =
        read_marker(root)?.ok_or_else(|| OpenVTCError::Config("no move is in progress".into()))?;
    record.phase = MovePhase::CutOver;
    write_marker(root, &record)?;
    let archive = root.with_file_name(format!(
        "{}.moved-{}",
        root.file_name().and_then(|n| n.to_str()).unwrap_or("vta"),
        crate::time_fmt::compact(SystemTime::now())
    ));
    std::fs::rename(root, &archive)
        .map_err(|e| OpenVTCError::Config(format!("archive {}: {e}", root.display())))?;
    Ok(archive)
}

/// Reach the hosted copy of `vta_did` as OpenVTC's administrator, and confirm
/// it is the restored one: it authenticates the credential the backup carried,
/// and `vta/restore/status` names `vta_did` as its source. `rest_url` is the
/// hosted VTA's REST address if the user has one; otherwise it is reached
/// through `mediator_did` (the restored DID document names the same mediator).
pub async fn probe_hosted(
    vta_did: &str,
    admin_did: &str,
    admin_private_key_mb: &str,
    rest_url: Option<&str>,
    mediator_did: Option<&str>,
) -> Result<vta_sdk::client::VtaClient, OpenVTCError> {
    let client = vta_sdk::client::VtaClient::connect_auto(vta_sdk::client::AutoConnect {
        vta_url: rest_url.unwrap_or(""),
        vta_did,
        credential_did: admin_did,
        private_key_multibase: admin_private_key_mb,
        mediator_did: if rest_url.is_some() {
            None
        } else {
            mediator_did
        },
    })
    .await
    .map_err(|e| OpenVTCError::vta("reach the hosted VTA", &e))?
    .client;
    let status = client
        .restore_status()
        .await
        .map_err(|e| OpenVTCError::vta("ask the hosted VTA how it was restored", &e))?;
    let source = serde_json::to_value(&status.restore).ok().and_then(|r| {
        r.get("sourceDid")
            .and_then(Value::as_str)
            .map(str::to_string)
    });
    let same = source
        .as_deref()
        .is_some_and(|s| vta_sdk::did_scid::same_reference(s, vta_did));
    if !status.restored || !same {
        return Err(OpenVTCError::Config(format!(
            "the VTA answering as {vta_did} was not restored from this VTA's backup \
             (restored: {}, from: {})",
            status.restored,
            source.as_deref().unwrap_or("unknown")
        )));
    }
    Ok(client)
}

/// Whether the VTA's own DID document vouches for a REST address the user typed
/// for the hosted VTA.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostedRestUrl {
    /// The DID document advertises exactly this address.
    Advertised,
    /// The DID document advertises no REST address, so nothing but the user
    /// vouches for this one: the REST login does not authenticate the server as
    /// the VTA's DID, so the switch must be confirmed knowing that.
    Unadvertised,
}

/// Check the shape of a REST address typed for the hosted VTA before anything
/// is sent to it: `https`, a host, no credentials, and a public destination
/// under the egress guard (`affinidi-net-guard`). Returns it normalised (no
/// trailing `/`).
///
/// # Errors
///
/// A URL that does not parse, is not `https`, or names a loopback, private,
/// link-local or metadata host.
pub fn vet_hosted_rest_url_shape(url: &str) -> Result<String, OpenVTCError> {
    let trimmed = url.trim().trim_end_matches('/');
    let parsed = url::Url::parse(trimmed)
        .map_err(|_| OpenVTCError::Config(format!("{trimmed} is not a URL")))?;
    if parsed.scheme() != "https" {
        return Err(OpenVTCError::Config(format!(
            "the hosted VTA's REST address must use https, not {}",
            parsed.scheme()
        )));
    }
    if parsed.host_str().is_none_or(str::is_empty) {
        return Err(OpenVTCError::Config(
            "the hosted VTA's REST address names no host".into(),
        ));
    }
    affinidi_net_guard::EgressPolicy::public_internet()
        .vet_url(&parsed)
        .map_err(|e| {
            OpenVTCError::Config(format!(
                "the hosted VTA's REST address is not on a public host ({e})"
            ))
        })?;
    Ok(trimmed.to_string())
}

/// Compare a vetted REST address with the one the VTA's DID document
/// advertises, if any. A document that names a *different* address is
/// authoritative: the typed one is refused rather than trusted over it.
///
/// # Errors
///
/// When the document advertises another REST address.
pub fn compare_with_advertised(
    typed: &str,
    advertised: Option<&str>,
) -> Result<HostedRestUrl, OpenVTCError> {
    match advertised.map(|a| a.trim().trim_end_matches('/')) {
        None | Some("") => Ok(HostedRestUrl::Unadvertised),
        Some(a) if a.eq_ignore_ascii_case(typed) => Ok(HostedRestUrl::Advertised),
        Some(a) => Err(OpenVTCError::Config(format!(
            "your VTA's DID document advertises {a} as its REST address, not {typed}; \
             use that one, or leave the address empty to connect through the mediator"
        ))),
    }
}

/// [`vet_hosted_rest_url_shape`], then [`compare_with_advertised`] against the
/// VTA's resolved DID document. Fails closed when the document cannot be
/// resolved. Returns the normalised address and whether the document vouches
/// for it.
///
/// # Errors
///
/// See the two checks; and a DID that does not resolve.
pub async fn vet_hosted_rest_url(
    vta_did: &str,
    url: &str,
) -> Result<(String, HostedRestUrl), OpenVTCError> {
    let typed = vet_hosted_rest_url_shape(url)?;
    let endpoint = vta_sdk::session::resolve_vta_endpoint(vta_did)
        .await
        .map_err(|e| {
            OpenVTCError::Config(format!(
                "could not read your VTA's DID document to check the REST address: {e}"
            ))
        })?;
    // Only an address the document itself names counts; a REST-only answer
    // may be synthesised from the DID string rather than advertised.
    let advertised = match endpoint {
        vta_sdk::session::VtaEndpoint::DIDComm { rest_url, .. }
        | vta_sdk::session::VtaEndpoint::Tsp { rest_url, .. } => rest_url,
        _ => None,
    };
    let verdict = compare_with_advertised(&typed, advertised.as_deref())?;
    Ok((typed, verdict))
}

/// A [`SetupUi`] that hands each progress line to OpenVTC instead of stderr,
/// which would draw over the TUI.
pub struct ProgressSink(
    /// Called with each non-empty progress line.
    pub Arc<dyn Fn(String) + Send + Sync>,
);

impl SetupUi for ProgressSink {
    fn confirm_mnemonic(
        &self,
        _mnemonic: &bip39::Mnemonic,
    ) -> Result<(), Box<dyn std::error::Error>> {
        // The seed stays in the keyring; OpenVTC's own backup covers recovery.
        Ok(())
    }

    fn did_log_path(&self, _label: &str, default: &Path) -> Option<PathBuf> {
        Some(default.to_path_buf())
    }

    fn progress(&self, line: &str) {
        let line = strip_ansi(line);
        let line = line.trim();
        if !line.is_empty() {
            (self.0)(line.to_string());
        }
    }
}

/// `line` without terminal escape sequences: setup colours its lines for a
/// terminal, and a TUI shows the codes as text.
fn strip_ansi(line: &str) -> String {
    let mut out = String::with_capacity(line.len());
    let mut chars = line.chars().peekable();
    while let Some(c) = chars.next() {
        if c == '\u{1b}' {
            // CSI: ESC [ … final byte in @..~
            if chars.peek() == Some(&'[') {
                chars.next();
                for c in chars.by_ref() {
                    if ('@'..='~').contains(&c) {
                        break;
                    }
                }
            }
            continue;
        }
        out.push(c);
    }
    out
}

/// One domain a hosting service opens to self-registration.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostDomain {
    /// The domain, as the host names it (with a port when not the default).
    pub domain: String,
    /// Whether an operator invite admits a registrant here.
    pub admits_invites: bool,
    /// Path prefixes a DID must sit under; empty when the host sets none.
    pub path_prefixes: Vec<String>,
}

/// What a hosting service offers, read before the user commits to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HostOffer {
    /// The hosting service's DID.
    pub service_did: String,
    /// The domains it opens to self-registration; empty when it admits none.
    pub domains: Vec<HostDomain>,
}

/// Ask a hosting service at `base_url` (e.g. `https://did.example.com`) what
/// it offers (`did-management/server/info/0.2`, asked anonymously over its
/// HTTPS binding). Informational: it fills the wizard's choices, and setup
/// checks the same terms again — verifying the host's signature — before it
/// mints anything.
pub async fn discover_host(base_url: &str) -> Result<HostOffer, OpenVTCError> {
    let base = base_url.trim().trim_end_matches('/');
    let request = json!({
        "id": format!("urn:uuid:{}", uuid::Uuid::new_v4()),
        "type": "https://trusttasks.org/spec/did-management/server/info/0.2",
        "issuedAt": crate::time_fmt::rfc3339_secs(SystemTime::now()),
        "payload": {},
    });
    let client = reqwest::Client::builder()
        .connect_timeout(Duration::from_secs(10))
        .timeout(Duration::from_secs(20))
        .build()
        .map_err(|e| OpenVTCError::Config(format!("build an HTTP client: {e}")))?;
    let reply: Value = client
        .post(format!("{base}/api/trust-tasks"))
        .json(&request)
        .send()
        .await
        .map_err(|e| OpenVTCError::Config(format!("reach the hosting service at {base}: {e}")))?
        .json()
        .await
        .map_err(|e| {
            OpenVTCError::Config(format!(
                "{base} did not answer as a DID hosting service: {e}"
            ))
        })?;
    parse_offer(&reply, base)
}

fn parse_offer(reply: &Value, base: &str) -> Result<HostOffer, OpenVTCError> {
    let payload = &reply["payload"];
    if let Some(code) = payload.get("code").and_then(Value::as_str) {
        return Err(OpenVTCError::Config(format!(
            "{base} refused to say what it offers [{code}] — it may not support \
             self-registration yet"
        )));
    }
    let service_did = payload["serviceDid"]
        .as_str()
        .ok_or_else(|| OpenVTCError::Config(format!("{base} named no service DID")))?
        .to_string();
    let domains = payload["selfRegistration"]
        .as_array()
        .map(|list| {
            list.iter()
                .filter_map(|d| {
                    Some(HostDomain {
                        domain: d["domain"].as_str()?.to_string(),
                        admits_invites: d["admissions"]
                            .as_array()
                            .is_some_and(|a| a.iter().any(|m| m == "invite")),
                        path_prefixes: d["pathPrefixes"]
                            .as_array()
                            .map(|p| {
                                p.iter()
                                    .filter_map(|x| x.as_str().map(str::to_string))
                                    .collect()
                            })
                            .unwrap_or_default(),
                    })
                })
                .collect()
        })
        .unwrap_or_default();
    Ok(HostOffer {
        service_did,
        domains,
    })
}

/// The URL a self-registering VTA's DID log lives at, for `name` under
/// `prefix` on `domain`. Segments are lowercase, 2–63 characters
/// (`a-z`, `0-9`, `-`), as hosts require.
pub fn hosted_url(domain: &str, prefix: Option<&str>, name: &str) -> Result<String, OpenVTCError> {
    let ok = |s: &str| {
        (2..=63).contains(&s.len())
            && s.chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
            && !s.starts_with('-')
            && !s.ends_with('-')
    };
    if !ok(name) {
        return Err(OpenVTCError::Config(
            "the name must be 2–63 characters of a–z, 0–9 and -, not starting or ending with -"
                .into(),
        ));
    }
    let scheme = if domain.starts_with("localhost") || domain.starts_with("127.0.0.1") {
        "http"
    } else {
        "https"
    };
    Ok(
        match prefix
            .map(|p| p.trim_matches('/'))
            .filter(|p| !p.is_empty())
        {
            Some(p) => format!("{scheme}://{domain}/{p}/{name}"),
            None => format!("{scheme}://{domain}/{name}"),
        },
    )
}

#[cfg(test)]
mod tests {
    /// Let these tests' VTAs keep their seed in a plaintext file
    /// (`keyring_service: None`). A hardened VTA refuses that at setup and at
    /// boot unless `VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND=1` (vta-service
    /// 0.99, SEC-4254); a test has no OS keyring to use instead.
    fn allow_plaintext_seed() {
        static ONCE: std::sync::Once = std::sync::Once::new();
        ONCE.call_once(|| {
            // SAFETY: test-only, set once before this test starts a VTA, to a
            // constant value; nothing in this crate's tests writes the variable
            // or reads it outside `std::env`, which serialises its own access.
            #[allow(unsafe_code)]
            unsafe {
                std::env::set_var("VTA_HARDENED_ALLOW_INSECURE_SEED_BACKEND", "1");
            }
        });
    }

    #[test]
    fn a_hosted_rest_url_must_be_public_https() {
        use super::vet_hosted_rest_url_shape as vet;
        assert_eq!(
            vet("https://vta.example.com/").unwrap(),
            "https://vta.example.com"
        );
        assert!(vet("http://vta.example.com").is_err(), "plaintext");
        assert!(vet("https://127.0.0.1:8100").is_err(), "loopback");
        assert!(vet("https://10.0.0.5").is_err(), "private");
        assert!(vet("https://169.254.169.254").is_err(), "metadata");
        assert!(
            vet("https://user:pw@vta.example.com").is_err(),
            "credentials"
        );
        assert!(vet("not a url").is_err());
    }

    #[test]
    fn an_advertised_rest_address_wins_over_a_typed_one() {
        use super::{HostedRestUrl, compare_with_advertised as cmp};
        let typed = "https://vta.example.com";
        assert_eq!(cmp(typed, None).unwrap(), HostedRestUrl::Unadvertised);
        assert_eq!(
            cmp(typed, Some("https://vta.example.com/")).unwrap(),
            HostedRestUrl::Advertised
        );
        assert!(cmp(typed, Some("https://other.example.net")).is_err());
    }

    use super::*;

    #[test]
    fn progress_lines_lose_their_terminal_colours() {
        assert_eq!(
            strip_ansi("\u{1b}[1;33mWARNING: plaintext\u{1b}[0m done"),
            "WARNING: plaintext done"
        );
        assert_eq!(strip_ansi("plain"), "plain");
    }

    #[test]
    fn only_a_loopback_url_names_an_embedded_vta() {
        assert_eq!(loopback_port("http://127.0.0.1:53817"), Some(53817));
        assert_eq!(loopback_port("https://vta.example.com"), None);
        assert_eq!(loopback_port("http://localhost:7000"), None);
    }

    #[test]
    fn hosted_url_checks_the_name_and_places_it_under_the_prefix() {
        assert_eq!(
            hosted_url("did.example.com", Some("agents"), "my-vta").unwrap(),
            "https://did.example.com/agents/my-vta"
        );
        assert_eq!(
            hosted_url("localhost:8634", Some("/agents/"), "my-vta").unwrap(),
            "http://localhost:8634/agents/my-vta"
        );
        assert!(hosted_url("did.example.com", Some("agents"), "x").is_err());
        assert!(hosted_url("did.example.com", Some("agents"), "My-Vta").is_err());
        assert!(hosted_url("did.example.com", Some("agents"), "-vta").is_err());
    }

    #[test]
    fn an_offer_reads_its_domains_and_a_refusal_says_so() {
        let reply = json!({ "payload": {
            "serviceDid": "did:webvh:QmHost:did.example.com",
            "agentNames": true,
            "serviceNames": [],
            "selfRegistration": [
                { "domain": "did.example.com", "admissions": ["invite"], "pathPrefixes": ["agents"] },
                { "domain": "vouched.example.com", "admissions": ["voucher"] }
            ]
        }});
        let offer = parse_offer(&reply, "https://did.example.com").unwrap();
        assert_eq!(offer.service_did, "did:webvh:QmHost:did.example.com");
        assert_eq!(offer.domains.len(), 2);
        assert!(offer.domains[0].admits_invites);
        assert_eq!(offer.domains[0].path_prefixes, vec!["agents".to_string()]);
        assert!(!offer.domains[1].admits_invites);

        let refused = json!({ "payload": { "code": "permissionDenied", "message": "no" } });
        assert!(parse_offer(&refused, "https://old.example.com").is_err());
    }

    #[test]
    fn the_invite_never_reaches_a_debug_string() {
        let id = Identity::Hosted {
            url: "https://did.example.com/agents/my-vta".into(),
            server_did: "did:webvh:QmHost:did.example.com".into(),
            invite_token: "SECRET-TOKEN-0123456789".into(),
            claim_code: "SECRET-CLAIM".into(),
            referral_via: None,
            referral_label: None,
        };
        let shown = format!("{id:?}");
        assert!(!shown.contains("SECRET"), "{shown}");
    }

    /// Export and retire, undo, export again and cut over — the local half of a
    /// move — against a real in-process VTA.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_move_retires_then_undoes_then_archives_the_local_vta() {
        allow_plaintext_seed();
        let dir = tempfile::tempdir().unwrap();
        let qs = QuickStart {
            root: dir.path().join("vta"),
            keyring_service: None,
            vta_name: "move-test".into(),
            identity: Identity::LocalDidKey,
            mediator_did: None,
        };
        let sink = ProgressSink(Arc::new(|_| {}));
        let p = provision(&qs, &sink).await.expect("provision");
        adopt(start(&p.config_path, 0).await.expect("start")).await;

        let password = "correct horse battery staple";
        let out = dir.path().join("out");
        std::fs::create_dir_all(&out).unwrap();
        let record = export_and_retire_at(&qs.root, "default", &p.vta_did, password, &out)
            .await
            .expect("export and retire");
        assert_eq!(record.phase, MovePhase::Retired);
        let bytes = std::fs::read(&record.backup_path).expect("the backup was written");
        assert_eq!(
            hex::encode(<sha2::Sha256 as sha2::Digest>::digest(&bytes)),
            record.backup_sha256
        );
        assert!(RUNNING.lock().await.is_none(), "the local VTA stopped");
        assert_eq!(read_marker(&qs.root).unwrap(), Some(record.clone()));
        assert!(
            export_and_retire_at(&qs.root, "default", &p.vta_did, password, &out)
                .await
                .is_err(),
            "a second move is refused while one is in progress"
        );

        // Undo before cutover: the VTA may run again.
        undo_move_at(&qs.root).expect("undo");
        assert!(read_marker(&qs.root).unwrap().is_none());
        adopt(start(&p.config_path, 0).await.expect("restart after undo")).await;

        // Move again; once the hosted copy has answered, undo is refused.
        export_and_retire_at(&qs.root, "default", &p.vta_did, password, &out)
            .await
            .expect("export again");
        assert!(mark_hosted_reached_at(&qs.root).unwrap().hosted_reached);
        assert!(
            undo_move_at(&qs.root).is_err(),
            "a move whose hosted copy answered cannot be undone"
        );
        // Cut over: the local VTA is archived.
        let archive = complete_move_at(&qs.root).expect("cut over");
        assert!(!qs.root.exists(), "nothing is left to start");
        let archived = read_marker(&archive)
            .unwrap()
            .expect("the record moves with it");
        assert_eq!(archived.phase, MovePhase::CutOver);
        assert!(
            undo_move_at(&archive).is_err(),
            "a cut-over move cannot be undone"
        );
    }

    /// Set up a VTA in-process, start it, and start it again on the same port —
    /// what OpenVTC does on first run and on every run after.
    #[tokio::test(flavor = "multi_thread")]
    async fn provision_then_restart_on_the_same_port() {
        allow_plaintext_seed();
        let root = tempfile::tempdir().unwrap();
        let lines = Arc::new(std::sync::Mutex::new(Vec::<String>::new()));
        let sink = ProgressSink(Arc::new({
            let lines = lines.clone();
            move |l| lines.lock().unwrap().push(l)
        }));
        let qs = QuickStart {
            root: root.path().join("vta"),
            keyring_service: None,
            vta_name: "quick-start-test".into(),
            identity: Identity::LocalDidKey,
            mediator_did: None,
        };
        let p = provision(&qs, &sink).await.expect("provision");
        assert!(p.vta_did.starts_with("did:key:"));
        assert!(
            !lines.lock().unwrap().is_empty(),
            "progress reached the sink"
        );

        let first = start(&p.config_path, 0).await.expect("first start");
        let port = first.rest_port();
        first.shutdown().await.unwrap();
        let second = start(&p.config_path, port).await.expect("restart");
        assert_eq!(second.rest_port(), port);
        second.shutdown().await.unwrap();
    }
}
