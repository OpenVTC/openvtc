//! Moving the embedded VTA to a hosted one (docs/design/embedded-vta-move.md).
//!
//! The page drives four steps: export and retire the local VTA; hand the
//! backup to the hosted VTA (its operator imports it with `--move`, or OpenVTC
//! imports it directly when it holds super-admin there); check that the hosted
//! copy answers as this VTA; cut over. Until cutover the move can be undone.
//! After cutover or undo OpenVTC is reopened, so no live session keeps
//! pointing at the old endpoint.

use std::sync::Arc;

use secrecy::{ExposeSecret, SecretString};
use tokio::sync::watch;

use openvtc_core::config::{Config, KeyBackend};
use openvtc_core::embedded_vta::{self, MovePhase, MoveRecord};

use crate::state_handler::state::{ActivePage, PublishState, State};

/// What the move page asks for.
#[derive(Clone)]
pub enum VtaMoveAction {
    /// Open the move page (from Settings).
    Open,
    /// Export and retire the local VTA, protecting the backup with `password`.
    Begin { password: SecretString },
    /// Check whether the hosted copy has taken over; `rest_url` is its REST
    /// address, if the user has one.
    Check { rest_url: Option<String> },
    /// Import the backup into the VTA at `target_did` directly (OpenVTC's
    /// admin key must hold super-admin there). The page asks for the backup's
    /// password again; it is not kept between steps.
    DirectImport {
        target_did: String,
        password: SecretString,
    },
    /// Switch the account to the hosted VTA the last check verified. A
    /// separate, explicit step: a check alone never moves the trust anchor.
    Confirm,
    /// Cancel the move before cutover and resume the local VTA.
    Undo,
    /// Leave the page without starting a move.
    Close,
}

impl std::fmt::Debug for VtaMoveAction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Open => f.write_str("Open"),
            Self::Begin { .. } => f.write_str("Begin { .. }"),
            Self::Check { rest_url } => {
                f.debug_struct("Check").field("rest_url", rest_url).finish()
            }
            Self::DirectImport { target_did, .. } => f
                .debug_struct("DirectImport")
                .field("target_did", target_did)
                .finish_non_exhaustive(),
            Self::Confirm => f.write_str("Confirm"),
            Self::Undo => f.write_str("Undo"),
            Self::Close => f.write_str("Close"),
        }
    }
}

/// How the move ended, when it has.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MoveEnd {
    /// The hosted VTA took over; reopen OpenVTC to connect to it.
    CutOver,
    /// Cancelled; reopen OpenVTC to resume the local VTA.
    Undone,
}

/// The move page's state.
#[derive(Clone, Debug, Default)]
pub struct VtaMoveState {
    /// The move in progress, once the local VTA has been exported.
    pub record: Option<MoveRecord>,
    /// OpenVTC's admin DID — what an operator grants for a direct import.
    pub admin_did: String,
    /// The VTA's DID.
    pub vta_did: String,
    pub busy: bool,
    /// What happened, newest last; `Err` lines are failures.
    pub log: Vec<Result<String, String>>,
    pub ended: Option<MoveEnd>,
    /// The hosted VTA the last check verified, waiting for the user to confirm
    /// the switch ([`VtaMoveAction::Confirm`]).
    pub verified: Option<VerifiedHost>,
}

/// A hosted VTA that answered as this VTA, not yet switched to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedHost {
    /// Its REST address; empty when it is reached through the mediator.
    pub rest_url: String,
    /// The REST address is the user's alone: the VTA's DID document does not
    /// advertise it, and a REST login does not authenticate the server.
    pub unadvertised_rest: bool,
}

/// After load: if the embedded VTA is mid-move, fill the move page so the
/// loading screen hands over to it.
pub(crate) fn note_move_in_progress(state: &mut State, profile: &str, config: &Config) {
    if let Ok(Some(record)) = embedded_vta::move_record(profile)
        && record.phase == MovePhase::Retired
    {
        fill_identity(&mut state.vta_move, config);
        state.vta_move.log.push(Ok(format!(
            "A move of your VTA is in progress (backup taken {}).",
            openvtc_core::time_fmt::date_time_utc(record.exported_at)
        )));
        state.vta_move.record = Some(record);
    }
}

fn fill_identity(m: &mut VtaMoveState, config: &Config) {
    if let KeyBackend::Vta {
        credential_did,
        vta_did,
        ..
    } = &config.key_backend
    {
        m.admin_did = credential_did.clone();
        m.vta_did = vta_did.clone();
    }
}

/// Handle one move action.
pub(crate) async fn handle(
    state: &mut State,
    config: &mut Config,
    profile: &str,
    state_tx: &watch::Sender<Arc<State>>,
    action: VtaMoveAction,
) {
    match action {
        VtaMoveAction::Open => {
            let embedded = matches!(&config.key_backend, KeyBackend::Vta { vta_url, .. }
                if embedded_vta::loopback_port(vta_url).is_some())
                && embedded_vta::is_configured(profile);
            if !embedded {
                state.main_page.log(
                    "Moving applies to a VTA run inside OpenVTC (quick start); this profile \
                     uses a hosted VTA already."
                        .to_string(),
                );
                return;
            }
            state.vta_move = VtaMoveState::default();
            fill_identity(&mut state.vta_move, config);
            state.vta_move.record = embedded_vta::move_record(profile).ok().flatten();
            state.active_page = ActivePage::VtaMove;
        }
        VtaMoveAction::Close => {
            if state.vta_move.record.is_none() {
                state.active_page = ActivePage::Main;
            }
        }
        VtaMoveAction::Begin { password } => begin(state, profile, state_tx, password).await,
        VtaMoveAction::Check { rest_url } => {
            check(state, config, profile, state_tx, rest_url).await
        }
        VtaMoveAction::DirectImport {
            target_did,
            password,
        } => {
            direct_import(state, config, state_tx, target_did, password).await;
        }
        VtaMoveAction::Confirm => {
            if state.vta_move.ended.is_some() {
                return;
            }
            if let Some(host) = state.vta_move.verified.take() {
                cut_over(state, config, profile, &host.rest_url);
            }
        }
        VtaMoveAction::Undo
            if state
                .vta_move
                .record
                .as_ref()
                .is_some_and(|r| r.hosted_reached) =>
        {
            state.vta_move.log.push(Err(
                "The hosted VTA has already answered as your VTA, so the move can no longer \
                 be undone. Press Ctrl-O to switch to it."
                    .into(),
            ));
        }
        VtaMoveAction::Undo => match embedded_vta::undo_move(profile) {
            Ok(()) => {
                state.vta_move.ended = Some(MoveEnd::Undone);
                state.vta_move.log.push(Ok(
                    "Move cancelled. Reopen OpenVTC to resume your local VTA.".into(),
                ));
            }
            Err(e) => state.vta_move.log.push(Err(e.to_string())),
        },
    }
}

async fn begin(
    state: &mut State,
    profile: &str,
    state_tx: &watch::Sender<Arc<State>>,
    password: SecretString,
) {
    if state.vta_move.record.is_some() {
        return;
    }
    if password.expose_secret().chars().count() < 15 {
        state.vta_move.log.push(Err(
            "The backup password needs at least 15 characters.".into()
        ));
        return;
    }
    let out_dir = match openvtc_core::config::public_config::profile_dir(profile) {
        Ok(d) => d,
        Err(e) => {
            state.vta_move.log.push(Err(e.to_string()));
            return;
        }
    };
    say(
        state,
        state_tx,
        "Taking a backup of your VTA and stopping it…",
    );
    let vta_did = state.vta_move.vta_did.clone();
    match embedded_vta::export_and_retire(profile, &vta_did, password.expose_secret(), &out_dir)
        .await
    {
        Ok(record) => {
            state.vta_move.log.push(Ok(format!(
                "Backup written to {} (SHA-256 {}).",
                record.backup_path.display(),
                record.backup_sha256
            )));
            state.vta_move.record = Some(record);
        }
        Err(e) => state.vta_move.log.push(Err(e.to_string())),
    }
    state.vta_move.busy = false;
}

async fn check(
    state: &mut State,
    config: &mut Config,
    profile: &str,
    state_tx: &watch::Sender<Arc<State>>,
    rest_url: Option<String>,
) {
    if state.vta_move.record.is_none() || state.vta_move.ended.is_some() {
        return;
    }
    let KeyBackend::Vta {
        credential_did,
        credential_private_key,
        vta_did,
        mediator_did,
        ..
    } = &config.key_backend
    else {
        return;
    };
    // A new check replaces whatever an earlier one verified.
    state.vta_move.verified = None;
    say(state, state_tx, "Looking for your hosted VTA…");
    let rest_url = rest_url
        .map(|u| u.trim().trim_end_matches('/').to_string())
        .filter(|u| !u.is_empty());
    // The address becomes the account's VTA endpoint, so it is vetted before
    // anything is sent to it: public https under the egress guard, and not
    // contradicted by the VTA's own DID document (SEC-4254).
    let mut unadvertised_rest = false;
    let rest_url = match rest_url {
        Some(url) => match embedded_vta::vet_hosted_rest_url(vta_did, &url).await {
            Ok((url, verdict)) => {
                unadvertised_rest = verdict == embedded_vta::HostedRestUrl::Unadvertised;
                Some(url)
            }
            Err(e) => {
                state.vta_move.busy = false;
                state.vta_move.log.push(Err(e.to_string()));
                return;
            }
        },
        None => None,
    };
    let probed = embedded_vta::probe_hosted(
        vta_did,
        credential_did,
        credential_private_key.expose_secret(),
        rest_url.as_deref(),
        mediator_did.as_deref(),
    )
    .await;
    state.vta_move.busy = false;
    let client = match probed {
        Ok(c) => c,
        Err(e) => {
            state.vta_move.log.push(Err(format!(
                "Not yet: {e}. Check again once the hosted VTA has imported the backup."
            )));
            return;
        }
    };
    client.shutdown().await;
    // From here the move cannot be undone, even across a restart: the
    // hosted copy is live, and resuming the local one would make two.
    match embedded_vta::mark_hosted_reached(profile) {
        Ok(record) => state.vta_move.record = Some(record),
        Err(e) => {
            state.vta_move.log.push(Err(format!(
                "Couldn't record that the hosted VTA answered: {e}"
            )));
            return;
        }
    }
    // Verified, not switched: moving the account's trust anchor is the user's
    // explicit next step.
    let rest_url = rest_url.unwrap_or_default();
    let target = if rest_url.is_empty() {
        "through its mediator".to_string()
    } else {
        format!("at {rest_url}")
    };
    state.vta_move.log.push(Ok(format!(
        "Your hosted VTA answered {target} as your VTA, restored from this backup. \
         Press Ctrl-O to switch OpenVTC to it."
    )));
    if unadvertised_rest {
        state.vta_move.log.push(Err(format!(
            "{rest_url} is not listed in your VTA's DID document. Switch only if the \
             hosted VTA's operator gave you this address."
        )));
    }
    state.vta_move.verified = Some(VerifiedHost {
        rest_url,
        unadvertised_rest,
    });
}

/// The hosted copy answered: repoint the account and did-git-sign, archive the
/// local VTA.
fn cut_over(state: &mut State, config: &mut Config, profile: &str, vta_url: &str) {
    let vta_did = state.vta_move.vta_did.clone();
    if let Err(e) = config.repoint_vta(vta_url) {
        state.vta_move.log.push(Err(e.to_string()));
        return;
    }
    #[cfg(feature = "openpgp-card")]
    let saved = config.save(profile, &|| {});
    #[cfg(not(feature = "openpgp-card"))]
    let saved = config.save(profile);
    if let Err(e) = saved {
        state
            .vta_move
            .log
            .push(Err(format!("Couldn't save the new VTA endpoint: {e}")));
        return;
    }
    match openvtc_core::git_signing::repoint_vta(&vta_did, vta_url) {
        Ok(0) => {}
        Ok(n) => state.vta_move.log.push(Ok(format!(
            "Pointed {n} git signing identit{} at the hosted VTA.",
            if n == 1 { "y" } else { "ies" }
        ))),
        Err(e) => state
            .vta_move
            .log
            .push(Err(format!("Git signing still points at the old VTA: {e}"))),
    }
    match embedded_vta::complete_move(profile) {
        Ok(archive) => state.vta_move.log.push(Ok(format!(
            "The local VTA is archived at {}.",
            archive.display()
        ))),
        Err(e) => state.vta_move.log.push(Err(e.to_string())),
    }
    state.vta_move.ended = Some(MoveEnd::CutOver);
    state.vta_move.log.push(Ok(
        "Your hosted VTA has taken over. Reopen OpenVTC to connect to it.".into(),
    ));
}

async fn direct_import(
    state: &mut State,
    config: &Config,
    state_tx: &watch::Sender<Arc<State>>,
    target_did: String,
    password: SecretString,
) {
    let Some(record) = state.vta_move.record.clone() else {
        return;
    };
    let KeyBackend::Vta {
        credential_did,
        credential_private_key,
        mediator_did,
        ..
    } = &config.key_backend
    else {
        return;
    };
    let target_did = target_did.trim().to_string();
    if !target_did.starts_with("did:") {
        state.vta_move.log.push(Err(
            "Enter the hosted VTA's DID (it starts with did:).".into()
        ));
        return;
    }
    say(state, state_tx, "Importing the backup into the hosted VTA…");
    let result: Result<String, String> = async {
        let bytes = std::fs::read(&record.backup_path)
            .map_err(|e| format!("read {}: {e}", record.backup_path.display()))?;
        // The backup tasks need an end-to-end channel (DIDComm or TSP), so the
        // target is reached through the mediator, never REST.
        let client = vta_sdk::client::VtaClient::connect_auto(vta_sdk::client::AutoConnect {
            vta_url: "",
            vta_did: &target_did,
            credential_did,
            private_key_multibase: credential_private_key.expose_secret(),
            mediator_did: mediator_did.as_deref(),
        })
        .await
        .map_err(|e| format!("reach {target_did}: {e}"))?
        .client;
        let imported = client
            .backup_import_with_identity(
                &bytes,
                password.expose_secret(),
                true,
                vta_sdk::protocols::backup_management::descriptors::IdentityChange::Move,
                &mut |_| {},
            )
            .await
            .map_err(|e| format!("the hosted VTA refused the import: {e}"));
        client.shutdown().await;
        imported.map(|r| r.message.unwrap_or_default())
    }
    .await;
    state.vta_move.busy = false;
    match result {
        Ok(message) => state.vta_move.log.push(Ok(format!(
            "Imported. {message} Check again once it has restarted."
        ))),
        Err(e) => state.vta_move.log.push(Err(e)),
    }
}

fn say(state: &mut State, state_tx: &watch::Sender<Arc<State>>, line: &str) {
    state.vta_move.busy = true;
    state.vta_move.log.push(Ok(line.to_string()));
    let _ = state_tx.publish(state);
}
