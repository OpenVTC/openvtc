//! The quick start's backend: ask a hosting service what it offers, then set
//! a VTA up inside OpenVTC and leave the wizard where remote provisioning
//! would have — an authenticated admin session, the `openvtc` context, and
//! `state.setup.vta` filled in — so the unlock-code and final pages run as
//! they always have.

use std::sync::Arc;

use secrecy::ExposeSecret;
use tokio::sync::{mpsc, watch};
use vta_sdk::client::{AutoConnect, CreateContextRequest, VtaClient};
use vta_sdk::provision_client::{AdminCredentialReply, Protocol};

use openvtc_core::embedded_vta::{self, Identity, ProgressSink, QuickStart};

use crate::state_handler::actions::QuickStartRequest;
use crate::state_handler::setup_sequence::{Completion, MessageType};
use crate::state_handler::state::{PublishState, State};

/// The Trust Context the quick start creates for OpenVTC, the one the remote
/// flow asks an operator to create.
const CONTEXT_ID: &str = "openvtc";

/// The OS keyring service the embedded VTA's master seed is kept under.
fn keyring_service(profile: &str) -> String {
    format!("openvtc-vta-{profile}")
}

/// Ask the hosting service at `url` what it offers.
pub(crate) async fn handle_discover_host(
    state: &mut State,
    state_tx: &watch::Sender<Arc<State>>,
    url: String,
) {
    let quick = &mut state.setup.quick;
    quick.host_url = url.trim().to_string();
    quick.offer = None;
    quick.messages.clear();
    quick.busy = true;
    let _ = state_tx.publish(state);

    let result = embedded_vta::discover_host(&state.setup.quick.host_url).await;
    let quick = &mut state.setup.quick;
    quick.busy = false;
    match result {
        Ok(offer) if offer.domains.iter().any(|d| d.admits_invites) => {
            quick.offer = Some(offer);
        }
        Ok(_) => quick.messages.push(MessageType::Error(
            "This hosting service does not open any domain to registration by invite.".into(),
        )),
        Err(e) => quick.messages.push(MessageType::Error(e.to_string())),
    }
    let _ = state_tx.publish(state);
}

/// Set the embedded VTA up, start it, and open the admin session the rest of
/// setup uses. Returns that session; `Ok(None)` when setup failed (the reason
/// is on the page).
pub(crate) async fn handle_provision(
    state: &mut State,
    state_tx: &watch::Sender<Arc<State>>,
    profile: &str,
    request: QuickStartRequest,
) -> anyhow::Result<Option<VtaClient>> {
    state.setup.quick.messages.clear();
    state.setup.quick.completed = Completion::NotFinished;
    state.setup.quick.busy = true;
    let _ = state_tx.publish(state);

    match provision(state, state_tx, profile, request).await {
        Ok(client) => {
            state.setup.quick.busy = false;
            state.setup.quick.completed = Completion::CompletedOK;
            state.setup.quick.messages.push(MessageType::Info(
                "Your VTA is set up and running. Press Enter to continue.".into(),
            ));
            let _ = state_tx.publish(state);
            Ok(Some(client))
        }
        Err(e) => {
            state.setup.quick.busy = false;
            state.setup.quick.completed = Completion::CompletedFail;
            state
                .setup
                .quick
                .messages
                .push(MessageType::Error(e.to_string()));
            let _ = state_tx.publish(state);
            Ok(None)
        }
    }
}

async fn provision(
    state: &mut State,
    state_tx: &watch::Sender<Arc<State>>,
    profile: &str,
    request: QuickStartRequest,
) -> anyhow::Result<VtaClient> {
    let root = embedded_vta::root_for(profile)?;
    if embedded_vta::is_configured(profile) {
        anyhow::bail!(
            "this profile already has a VTA at {} — remove it, or use a different profile",
            root.display()
        );
    }
    let offer = state
        .setup
        .quick
        .offer
        .clone()
        .ok_or_else(|| anyhow::anyhow!("choose a hosting service first"))?;
    let url = embedded_vta::hosted_url(&request.domain, request.prefix.as_deref(), &request.name)?;

    let qs = QuickStart {
        root,
        keyring_service: Some(keyring_service(profile)),
        vta_name: request.name.clone(),
        identity: Identity::Hosted {
            url,
            server_did: offer.service_did.clone(),
            invite_token: request.invite_token.expose_secret().to_string(),
            claim_code: request.claim_code.expose_secret().to_string(),
            referral_via: None,
            referral_label: None,
        },
        mediator_did: request.mediator_did.clone(),
    };

    // Setup reports progress line by line; show each as it comes.
    let (tx, mut rx) = mpsc::unbounded_channel::<String>();
    let sink = ProgressSink(Arc::new(move |line| {
        let _ = tx.send(line);
    }));
    let provisioning = embedded_vta::provision(&qs, &sink);
    tokio::pin!(provisioning);
    let provisioned = loop {
        tokio::select! {
            result = &mut provisioning => break result?,
            Some(line) = rx.recv() => {
                state.setup.quick.messages.push(MessageType::Info(line));
                let _ = state_tx.publish(state);
            }
        }
    };
    while let Ok(line) = rx.try_recv() {
        state.setup.quick.messages.push(MessageType::Info(line));
    }
    say(state, state_tx, "Starting your VTA…");

    let vta = embedded_vta::start(&provisioned.config_path, 0).await?;
    let vta_url = vta.rest_url();
    embedded_vta::adopt(vta).await;

    say(state, state_tx, "Connecting to your VTA…");
    let client = VtaClient::connect_auto(AutoConnect {
        vta_url: &vta_url,
        vta_did: &provisioned.vta_did,
        credential_did: &provisioned.admin_did,
        private_key_multibase: &provisioned.admin_private_key_mb,
        mediator_did: None,
    })
    .await
    .map_err(|e| anyhow::anyhow!("connect to the new VTA: {e}"))?
    .client;

    say(state, state_tx, "Creating the OpenVTC Trust Context…");
    client
        .create_context(CreateContextRequest::new(CONTEXT_ID, "OpenVTC"))
        .await
        .map_err(|e| anyhow::anyhow!("create the `{CONTEXT_ID}` Trust Context: {e}"))?;

    // Where remote provisioning leaves the wizard.
    let vta = &mut state.setup.vta;
    vta.vta_url = vta_url;
    vta.vta_did = provisioned.vta_did;
    vta.credential_did = provisioned.admin_did.clone();
    vta.admin_credential = Some(AdminCredentialReply {
        admin_did: provisioned.admin_did,
        admin_private_key_mb: provisioned.admin_private_key_mb,
    });
    vta.authenticated = true;
    vta.protocol = Some(Protocol::Rest);
    vta.mediator_did = request.mediator_did;
    vta.context_id = Some(CONTEXT_ID.to_string());
    vta.context_probe = Some(openvtc_core::context_probe::ProbeOutcome::Empty);
    vta.completed = Completion::CompletedOK;
    Ok(client)
}

fn say(state: &mut State, state_tx: &watch::Sender<Arc<State>>, line: &str) {
    state
        .setup
        .quick
        .messages
        .push(MessageType::Info(line.to_string()));
    let _ = state_tx.publish(state);
}
