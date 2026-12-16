//! A membership's VTA context, from the communities panel.
//!
//! Two things a holder does with a community's own context:
//!
//! - **Delete it** once the membership is over. The VTA is asked what the
//!   delete would remove — every key, DID, access entry and DID template, in
//!   the context and in each sub-context the delete cascades to — and all of
//!   it is shown; the holder types `DELETE`; then the subtree is deleted. A
//!   context another membership, another persona's keys, or a vetting
//!   application still uses is refused before the VTA is asked, naming what
//!   uses it ([`community_context::deletable_context`]). When the context holds
//!   the keys of the membership's own persona and this membership is that
//!   persona's only use, the persona and the membership record go with it,
//!   and the preview says so; any other use of the persona refuses. The check
//!   runs again before the delete itself, because a preview can sit on screen
//!   for as long as the holder likes.
//! - **Give a device access** to it: a `did:key` granted the VTA's
//!   `application` role in that context alone, with an expiry, listed and
//!   revocable per community ([`openvtc_core::community_access`]).
//!
//! View-only changes — typing, moving the highlight, opening the grant form —
//! go through [`reduce`], which both loops share. An action that reads the
//! config or reaches the VTA is planned by [`plan`], which is pure and returns
//! a [`ContextEffect`]; [`run`] claims [`DispatchDomain::CommunityAccess`],
//! spawns the job and only then applies the effect's [`Commit`]. The job's
//! answer is applied back on the loop thread by [`ContextOutcome::apply`].

use crate::state_handler::main_page::status::Status;

use openvtc_core::community_access::{self, DeviceGrant, EXPIRY_CHOICES, Revoked};
use openvtc_core::config::Config;
use openvtc_core::config::account::{CommunityRecord, PersonaId};
use openvtc_core::config::community_context::{
    self, ContextDeletion, ContextDeletionPreview, DELETE_CONFIRMATION,
};
use openvtc_core::didcomm::Messaging;
use openvtc_core::errors::OpenVTCError;
use std::time::SystemTime;
use vta_sdk::client::VtaClient;

use crate::state_handler::actions::CommunityContextAction as Act;
use crate::state_handler::background_dispatch::{self, DispatchDomain, DispatchOutcome};
use crate::state_handler::main_page::content::{
    CommunitiesState, ContextDeletePhase, ContextDeleteView, DeviceAccessView, GrantForm,
    GrantListing,
};
use crate::state_handler::main_page::shorten_did;
use crate::state_handler::runtime_actions::ActionCtx;
use crate::state_handler::save_coalesce::SaveScheduler;
use crate::state_handler::state::State;

const DOMAIN: DispatchDomain = DispatchDomain::CommunityAccess;

/// Longest confirmation kept. Well past the word, so an over-long paste reads
/// as wrong rather than being trimmed into a match.
const MAX_TYPED: usize = 32;
/// Longest `did:key` input kept.
const MAX_DID_INPUT: usize = 512;
/// Longest device name kept.
const MAX_NAME_INPUT: usize = 64;

fn panel(state: &mut State) -> &mut CommunitiesState {
    &mut state.main_page.content_panel.communities
}

/// An error's message without the kind prefix its `Display` adds — the
/// surrounding sentence already says what failed.
fn reason(e: &OpenVTCError) -> String {
    match e {
        OpenVTCError::Config(m) | OpenVTCError::Vta(m) | OpenVTCError::Auth(m) => m.clone(),
        OpenVTCError::Remote { detail, .. } => detail.clone(),
        other => other.to_string(),
    }
}

// ****************************************************************************
// View-only changes (shared nav reducer)
// ****************************************************************************

/// Apply a view-only action. Returns `false` for the actions that read the
/// config or reach the VTA, which the loop services through [`dispatch`].
pub(crate) fn reduce(state: &mut State, action: &Act) -> bool {
    let CommunitiesState {
        context_delete,
        device_access,
        device_grants,
        ..
    } = panel(state);
    let grant_count = |view: &DeviceAccessView| {
        device_grants
            .get(&view.context_id)
            .map_or(0, |l| l.grants().len())
    };
    match action {
        Act::DeleteInput(typed) => {
            if let Some(view) = context_delete.as_mut()
                && matches!(view.phase, ContextDeletePhase::Ready(_))
            {
                view.typed = typed.chars().take(MAX_TYPED).collect();
            }
        }
        Act::DeleteCancel => {
            // A running delete cannot be called back; closing the view would
            // only hide it.
            if context_delete
                .as_ref()
                .is_some_and(|v| !matches!(v.phase, ContextDeletePhase::Deleting))
            {
                *context_delete = None;
            }
        }
        Act::DevicesClose => *device_access = None,
        Act::DevicesSelect(i) => {
            if let Some(view) = device_access.as_mut() {
                view.selected = (*i).min(grant_count(view).saturating_sub(1));
                view.confirm_revoke = false;
            }
        }
        Act::GrantStart => {
            if let Some(view) = device_access.as_mut()
                && view.can_grant
                && !view.busy
            {
                view.form = Some(GrantForm::default());
                view.confirm_revoke = false;
                view.message = None;
            }
        }
        Act::GrantField(field) => {
            if let Some(form) = idle_form(device_access) {
                form.field = field % GrantForm::FIELDS;
            }
        }
        Act::GrantInput { field, value } => {
            if let Some(form) = idle_form(device_access) {
                match field {
                    0 => form.did = value.chars().take(MAX_DID_INPUT).collect(),
                    1 => form.name = value.chars().take(MAX_NAME_INPUT).collect(),
                    _ => {}
                }
            }
        }
        Act::GrantExpiry(i) => {
            if let Some(form) = idle_form(device_access) {
                form.expiry = (*i).min(EXPIRY_CHOICES.len() - 1);
            }
        }
        Act::GrantCancel => {
            if let Some(view) = device_access.as_mut()
                && !view.busy
            {
                view.form = None;
            }
        }
        Act::RevokeArm => {
            if let Some(view) = device_access.as_mut()
                && !view.busy
                && view.form.is_none()
            {
                view.confirm_revoke = view.selected < grant_count(view);
            }
        }
        Act::RevokeCancel => {
            if let Some(view) = device_access.as_mut() {
                view.confirm_revoke = false;
            }
        }
        Act::DeleteStart(_)
        | Act::DeleteConfirm
        | Act::DevicesOpen(_)
        | Act::DevicesRefresh
        | Act::GrantSubmit
        | Act::RevokeConfirm => return false,
    }
    true
}

/// The grant form, when it is open and nothing is running.
fn idle_form(view: &mut Option<DeviceAccessView>) -> Option<&mut GrantForm> {
    view.as_mut()
        .filter(|v| !v.busy)
        .and_then(|v| v.form.as_mut())
}

// ****************************************************************************
// Loop-side actions: the reducer
// ****************************************************************************

/// What a loop-side action needs beyond the state change [`plan`] already made.
pub(crate) enum ContextEffect {
    /// Nothing more: the action changed the view, refused, or did nothing.
    None,
    /// Ask the VTA ([`Request`]).
    Request(Box<Request>),
}

/// A call to the VTA. The runner claims the domain; [`Commit`] is applied only
/// once the claim succeeds, and [`Refusal`] says where a refusal — a busy
/// domain, or no VTA session — is shown.
pub(crate) struct Request {
    /// The call, resolved to its arguments.
    pub(crate) request: ContextRequest,
    /// The view change owed once the job is running.
    pub(crate) commit: Commit,
    /// Where a refusal is shown.
    pub(crate) refusal: Refusal,
}

/// A context call, resolved on the loop to everything but its session.
pub(crate) enum ContextRequest {
    /// What deleting `context_id` would remove.
    Preview { top: String, context_id: String },
    /// Delete the context (and the persona that goes with it).
    Delete {
        top: String,
        deletion: ContextDeletion,
        vtc_did: String,
        persona: PersonaId,
        community: String,
    },
    /// Read `context_id`'s device grants.
    List { context_id: String },
    /// Grant `did` access to `context_id`.
    Grant {
        top: String,
        context_id: String,
        did: String,
        label: String,
        expires: SystemTime,
    },
    /// Revoke `did`'s access to `context_id`.
    Revoke { context_id: String, did: String },
}

impl ContextRequest {
    /// What the call is for, in the words of "cannot … right now".
    fn purpose(&self) -> &'static str {
        match self {
            ContextRequest::Preview { .. } | ContextRequest::Delete { .. } => "delete a context",
            ContextRequest::List { .. } => "read device access",
            ContextRequest::Grant { .. } => "grant device access",
            ContextRequest::Revoke { .. } => "revoke device access",
        }
    }

    /// The job, with the session and the messaging service it runs on.
    fn into_job(self, client: VtaClient, service: &Messaging) -> ContextJob {
        match self {
            ContextRequest::Preview { top, context_id } => ContextJob::Preview {
                client,
                top,
                context_id,
            },
            ContextRequest::Delete {
                top,
                deletion,
                vtc_did,
                persona,
                community,
            } => ContextJob::Delete {
                client,
                service: service.clone(),
                top,
                deletion,
                vtc_did,
                persona,
                community,
            },
            ContextRequest::List { context_id } => ContextJob::List { client, context_id },
            ContextRequest::Grant {
                top,
                context_id,
                did,
                label,
                expires,
            } => ContextJob::Grant {
                client,
                top,
                context_id,
                did,
                label,
                expires,
            },
            ContextRequest::Revoke { context_id, did } => ContextJob::Revoke {
                client,
                context_id,
                did,
            },
        }
    }
}

/// A view change made only once a request's job has claimed the domain.
pub(crate) enum Commit {
    /// Open the deletion view, closing the device view.
    OpenDeletion(Box<ContextDeleteView>),
    /// The open deletion is running.
    Deleting,
    /// `context_id`'s grants are being read.
    Listing { context_id: String },
    /// The device view is busy, saying what it is doing.
    Busy(String),
}

/// Where a request that did not start is explained.
#[derive(Clone, Copy)]
pub(crate) enum Refusal {
    /// The panel's status line.
    Panel,
    /// The open device view's message.
    View,
}

impl Refusal {
    fn show(self, state: &mut State, message: String) {
        match self {
            Refusal::Panel => panel(state).status_message = Some(Status::error(message)),
            Refusal::View => {
                if let Some(view) = panel(state).device_access.as_mut() {
                    view.message = Some(Status::error(message));
                }
            }
        }
    }
}

/// Plan a loop-side action. Pure: it reads `config`, changes only what the
/// action changes before anything is asked, and returns the call the loop
/// still owes. `own_did` is the DID the admin session authenticates as, which
/// a grant may not name.
pub(crate) fn plan(
    state: &mut State,
    config: &Config,
    own_did: Option<&str>,
    action: Act,
) -> ContextEffect {
    match action {
        Act::DeleteStart(index) => plan_deletion(state, config, index),
        Act::DeleteConfirm => plan_confirm_deletion(state, config),
        Act::DevicesOpen(index) => plan_open_devices(state, config, index),
        Act::DevicesRefresh => panel(state)
            .device_access
            .as_ref()
            .filter(|v| !v.busy)
            .map(|v| v.context_id.clone())
            .map_or(ContextEffect::None, list_grants),
        Act::GrantSubmit => plan_grant(state, config, own_did),
        Act::RevokeConfirm => plan_revoke(state),
        // View-only: the shared reducer handled these before the loop saw them.
        Act::DeleteInput(_)
        | Act::DeleteCancel
        | Act::DevicesClose
        | Act::DevicesSelect(_)
        | Act::GrantStart
        | Act::GrantField(_)
        | Act::GrantInput { .. }
        | Act::GrantExpiry(_)
        | Act::GrantCancel
        | Act::RevokeArm
        | Act::RevokeCancel => ContextEffect::None,
    }
}

/// The membership at a Communities display index.
fn membership_at<'c>(
    state: &State,
    config: &'c Config,
    index: usize,
) -> Option<&'c CommunityRecord> {
    config
        .account
        .communities_for_display(state.main_page.content_panel.communities.show_archived)
        .get(index)
        .copied()
}

fn community_name(config: &Config, membership: &CommunityRecord) -> String {
    crate::state_handler::community_label(
        config,
        &membership.vtc_did,
        membership.display_name.as_deref(),
        60,
    )
}

fn plan_deletion(state: &mut State, config: &Config, index: usize) -> ContextEffect {
    let Some(membership) = membership_at(state, config, index) else {
        return ContextEffect::None;
    };
    let deletion = match community_context::deletable_context(
        &config.account,
        &config.private.vetting.applications,
        active_persona(config),
        membership,
    ) {
        Ok(deletion) => deletion,
        Err(refusal) => {
            panel(state).status_message = Some(Status::warning(refusal.describe()));
            return ContextEffect::None;
        }
    };
    let view = ContextDeleteView {
        vtc_did: membership.vtc_did.clone(),
        persona: membership.persona_ref,
        community: community_name(config, membership),
        context_id: deletion.context_id.clone(),
        takes_persona: deletion.persona,
        phase: ContextDeletePhase::Previewing,
        typed: String::new(),
    };
    ContextEffect::Request(Box::new(Request {
        request: ContextRequest::Preview {
            top: config.account.top_context_id.clone(),
            context_id: deletion.context_id,
        },
        commit: Commit::OpenDeletion(Box::new(view)),
        refusal: Refusal::Panel,
    }))
}

fn plan_confirm_deletion(state: &mut State, config: &Config) -> ContextEffect {
    let Some(view) = panel(state).context_delete.clone() else {
        return ContextEffect::None;
    };
    if !matches!(view.phase, ContextDeletePhase::Ready(_)) {
        return ContextEffect::None;
    }
    if !community_context::confirms_deletion(&view.typed) {
        panel(state).status_message = Some(Status::info(format!(
            "Type {DELETE_CONFIRMATION} in capitals to delete {}.",
            view.context_id
        )));
        return ContextEffect::None;
    }
    // Checked again, against the config as it is now: the preview may have
    // been on screen while a join or an application started using the context.
    let problem = match config
        .account
        .memberships()
        .find(|m| m.vtc_did == view.vtc_did && m.persona_ref == view.persona)
        .map(|m| {
            community_context::deletable_context(
                &config.account,
                &config.private.vetting.applications,
                active_persona(config),
                m,
            )
        }) {
        // The same deletion the holder was shown — including whether a persona
        // goes with it — or none at all.
        Some(Ok(deletion)) if deletion == view.deletion() => None,
        Some(Ok(_)) | None => {
            Some("The membership changed since the preview — start the deletion again.".to_string())
        }
        Some(Err(refusal)) => Some(refusal.describe()),
    };
    if let Some(problem) = problem {
        let communities = panel(state);
        communities.context_delete = None;
        communities.status_message = Some(Status::warning(problem));
        return ContextEffect::None;
    }
    let deletion = view.deletion();
    let ContextDeleteView {
        vtc_did,
        persona,
        community,
        ..
    } = view;
    ContextEffect::Request(Box::new(Request {
        request: ContextRequest::Delete {
            top: config.account.top_context_id.clone(),
            deletion,
            vtc_did,
            persona,
            community,
        },
        commit: Commit::Deleting,
        refusal: Refusal::Panel,
    }))
}

/// The persona OpenVTC is acting as — the one selected, or, with no selection,
/// the default it falls back to. A persona in use that way is never deleted
/// with a context. The selection is read directly as well as through
/// [`Config::active_identity`], which only resolves a selection whose identity
/// has been loaded.
fn active_persona(config: &Config) -> Option<PersonaId> {
    config
        .active_persona
        .or_else(|| config.active_identity().map(|identity| identity.persona_id))
}

fn plan_open_devices(state: &mut State, config: &Config, index: usize) -> ContextEffect {
    let Some(membership) = membership_at(state, config, index) else {
        return ContextEffect::None;
    };
    if !community_context::is_sub_context(
        &membership.sub_context_id,
        &config.account.top_context_id,
    ) {
        panel(state).status_message = Some(Status::warning(
            "This community lives in your top context. Device access is scoped to a \
             community's own context, and access to the top context would reach every community."
                .to_string(),
        ));
        return ContextEffect::None;
    }
    let view = DeviceAccessView {
        community: community_name(config, membership),
        context_id: membership.sub_context_id.clone(),
        can_grant: membership.status.is_active(),
        selected: 0,
        form: None,
        confirm_revoke: false,
        busy: false,
        message: None,
    };
    let context_id = view.context_id.clone();
    // The view opens whether or not the read starts: a refused read is said
    // in it.
    let communities = panel(state);
    communities.context_delete = None;
    communities.device_access = Some(view);
    list_grants(context_id)
}

fn list_grants(context_id: String) -> ContextEffect {
    ContextEffect::Request(Box::new(Request {
        request: ContextRequest::List {
            context_id: context_id.clone(),
        },
        commit: Commit::Listing { context_id },
        refusal: Refusal::View,
    }))
}

fn plan_grant(state: &mut State, config: &Config, own_did: Option<&str>) -> ContextEffect {
    let Some(view) = panel(state).device_access.clone() else {
        return ContextEffect::None;
    };
    let Some(form) = view.form.as_ref() else {
        return ContextEffect::None;
    };
    if view.busy || !view.can_grant {
        return ContextEffect::None;
    }
    let did = match community_access::parse_device_did(&form.did, own_did) {
        Ok(did) => did,
        Err(e) => {
            Refusal::View.show(state, reason(&e));
            return ContextEffect::None;
        }
    };
    let expires = community_access::expires_at(SystemTime::now(), form.expiry);
    let label = community_access::grant_label(&form.name, &view.community);
    let progress = format!("Granting {}…", shorten_did(&did, 40));
    ContextEffect::Request(Box::new(Request {
        request: ContextRequest::Grant {
            top: config.account.top_context_id.clone(),
            context_id: view.context_id,
            did,
            label,
            expires,
        },
        commit: Commit::Busy(progress),
        refusal: Refusal::View,
    }))
}

fn plan_revoke(state: &mut State) -> ContextEffect {
    let communities = panel(state);
    let Some(view) = communities.device_access.as_mut() else {
        return ContextEffect::None;
    };
    // Disarmed whatever happens next: a `y` answers one confirmation.
    let armed = std::mem::take(&mut view.confirm_revoke);
    if !armed || view.busy {
        return ContextEffect::None;
    }
    let context_id = view.context_id.clone();
    let Some(grant) = communities
        .device_grants
        .get(&context_id)
        .and_then(|l| l.grants().get(view.selected))
        .cloned()
    else {
        return ContextEffect::None;
    };
    let progress = format!("Revoking {}…", shorten_did(&grant.did, 40));
    ContextEffect::Request(Box::new(Request {
        request: ContextRequest::Revoke {
            context_id,
            did: grant.did,
        },
        commit: Commit::Busy(progress),
        refusal: Refusal::View,
    }))
}

// ****************************************************************************
// Loop-side actions: the effect runner
// ****************************************************************************

/// Service an action that reads the config or reaches the VTA: [`plan`] it,
/// then run what it asks for.
pub(crate) fn dispatch(ctx: &mut ActionCtx<'_>, action: Act) {
    let own_did = ctx.admin_vta.and_then(VtaClient::caller_did);
    let effect = plan(ctx.state, ctx.config, own_did, action);
    run(ctx, effect);
}

/// Run an effect: find the session, claim the domain and spawn the job, and
/// only then apply the commit. A refusal is shown where the effect says.
pub(crate) fn run(ctx: &mut ActionCtx<'_>, effect: ContextEffect) {
    let ContextEffect::Request(request) = effect else {
        return;
    };
    let Request {
        request,
        commit,
        refusal,
    } = *request;
    let Some(client) = ctx.admin_vta.cloned() else {
        let message = format!(
            "VTA session unavailable — cannot {} right now.",
            request.purpose()
        );
        return refusal.show(ctx.state, message);
    };
    let job = request.into_job(client, ctx.didcomm_service);
    let state = &mut *ctx.state;
    let started = background_dispatch::dispatch(job, ctx.in_flight, ctx.dispatch_tx, |busy| {
        refusal.show(state, busy);
    });
    if started {
        apply_commit(ctx.state, commit);
    }
}

/// Apply the view change a started request owes.
fn apply_commit(state: &mut State, commit: Commit) {
    let communities = panel(state);
    match commit {
        Commit::OpenDeletion(view) => {
            communities.device_access = None;
            communities.status_message = None;
            communities.context_delete = Some(*view);
        }
        Commit::Deleting => {
            if let Some(open) = communities.context_delete.as_mut() {
                open.phase = ContextDeletePhase::Deleting;
            }
        }
        Commit::Listing { context_id } => {
            communities
                .device_grants
                .entry(context_id)
                .or_insert(GrantListing::Loading);
            if let Some(view) = communities.device_access.as_mut() {
                view.busy = true;
            }
        }
        Commit::Busy(progress) => {
            if let Some(open) = communities.device_access.as_mut() {
                open.busy = true;
                open.message = Some(Status::progress(progress));
            }
        }
    }
}

/// One context job, resolved on the loop. I/O only.
enum ContextJob {
    /// What deleting `context_id` would remove.
    Preview {
        client: VtaClient,
        top: String,
        context_id: String,
    },
    /// Delete the context (and the persona that goes with it), then tear the
    /// persona's listener down if its DID went.
    Delete {
        client: VtaClient,
        service: Messaging,
        top: String,
        deletion: ContextDeletion,
        vtc_did: String,
        persona: PersonaId,
        community: String,
    },
    /// Read `context_id`'s device grants.
    List {
        client: VtaClient,
        context_id: String,
    },
    /// Grant `did` access, then re-read the grants.
    Grant {
        client: VtaClient,
        top: String,
        context_id: String,
        did: String,
        label: String,
        expires: SystemTime,
    },
    /// Revoke `did`'s access, then re-read the grants.
    Revoke {
        client: VtaClient,
        context_id: String,
        did: String,
    },
}

impl background_dispatch::Job for ContextJob {
    fn domain(&self) -> DispatchDomain {
        DOMAIN
    }

    async fn execute(self) -> DispatchOutcome {
        DispatchOutcome::CommunityContext(self.run().await)
    }
}

impl ContextJob {
    async fn run(self) -> ContextOutcome {
        match self {
            ContextJob::Preview {
                client,
                top,
                context_id,
            } => {
                let result =
                    community_context::preview_context_deletion(&client, &top, &context_id)
                        .await
                        .map_err(|e| reason(&e));
                ContextOutcome::Previewed { context_id, result }
            }
            ContextJob::Delete {
                client,
                service,
                top,
                deletion,
                vtc_did,
                persona,
                community,
            } => {
                let report =
                    community_context::delete_community_context(&client, &top, &deletion).await;
                if report.persona_removed
                    && let Some(taken) = &deletion.persona
                {
                    // The DID is gone, so the persona's listener has nothing left to
                    // receive — the same teardown deleting a persona does.
                    service
                        .remove_listener(&openvtc_core::didcomm::persona_listener_id(&taken.did))
                        .await;
                }
                ContextOutcome::Deleted {
                    vtc_did,
                    persona,
                    community,
                    persona_removed: report.persona_removed,
                    result: report.result.map_err(|e| reason(&e)),
                    deletion,
                }
            }
            ContextJob::List { client, context_id } => {
                let result = community_access::list_device_grants(&client, &context_id)
                    .await
                    .map_err(|e| reason(&e));
                ContextOutcome::Listed { context_id, result }
            }
            ContextJob::Grant {
                client,
                top,
                context_id,
                did,
                label,
                expires,
            } => {
                let result = community_access::grant_device(
                    &client,
                    &top,
                    &context_id,
                    &did,
                    &label,
                    expires,
                )
                .await
                .map_err(|e| reason(&e));
                // Re-read whatever the grant did, so the list is the VTA's answer.
                let listing = community_access::list_device_grants(&client, &context_id)
                    .await
                    .map_err(|e| reason(&e));
                ContextOutcome::Granted {
                    context_id,
                    did,
                    result,
                    listing,
                }
            }
            ContextJob::Revoke {
                client,
                context_id,
                did,
            } => {
                let result = community_access::revoke_device_grant(&client, &context_id, &did)
                    .await
                    .map_err(|e| reason(&e));
                let listing = community_access::list_device_grants(&client, &context_id)
                    .await
                    .map_err(|e| reason(&e));
                ContextOutcome::Revoked {
                    context_id,
                    did,
                    result,
                    listing,
                }
            }
        }
    }
}

// ****************************************************************************
// Outcomes
// ****************************************************************************

/// What a context job did. Data only; applied on the loop thread.
pub(crate) enum ContextOutcome {
    /// The VTA said what deleting the context would remove.
    Previewed {
        context_id: String,
        result: Result<ContextDeletionPreview, String>,
    },
    /// The context was deleted, or was not — with the persona that was to go
    /// with it.
    Deleted {
        vtc_did: String,
        /// The finished membership's persona.
        persona: PersonaId,
        /// The community's name, for the status line.
        community: String,
        deletion: ContextDeletion,
        /// The persona's DID was removed at the VTA — true even when the
        /// context delete that followed failed.
        persona_removed: bool,
        result: Result<(), String>,
    },
    /// The context's device grants were read.
    Listed {
        context_id: String,
        result: Result<Vec<DeviceGrant>, String>,
    },
    /// A device was granted access (or was not), and the grants re-read.
    Granted {
        context_id: String,
        did: String,
        result: Result<DeviceGrant, String>,
        listing: Result<Vec<DeviceGrant>, String>,
    },
    /// A device's access was revoked (or was not), and the grants re-read.
    Revoked {
        context_id: String,
        did: String,
        result: Result<Revoked, String>,
        listing: Result<Vec<DeviceGrant>, String>,
    },
}

impl ContextOutcome {
    /// The finished membership whose record a deletion removed along with its
    /// persona. Its messaging session, if any is left, belongs to the runtime
    /// loop's session manager, so the loop is told to tear it down.
    pub(crate) fn membership_removed(&self) -> Option<(String, PersonaId)> {
        match self {
            ContextOutcome::Deleted {
                vtc_did,
                persona,
                deletion,
                persona_removed: true,
                result: Ok(()),
                ..
            } if deletion.persona.is_some() => Some((vtc_did.clone(), *persona)),
            _ => None,
        }
    }

    /// Apply the result to the panel, the account and the activity log.
    pub(crate) fn apply(self, state: &mut State, config: &mut Config, save: &mut SaveScheduler) {
        match self {
            ContextOutcome::Previewed { context_id, result } => {
                let communities = panel(state);
                // The holder may have closed the view, or opened another, while
                // the VTA was answering.
                let Some(view) = communities
                    .context_delete
                    .as_mut()
                    .filter(|v| v.context_id == context_id)
                else {
                    return;
                };
                match result {
                    Ok(preview) => view.phase = ContextDeletePhase::Ready(preview),
                    Err(e) => {
                        communities.context_delete = None;
                        communities.status_message = Some(Status::error(format!(
                            "Couldn't ask your VTA what deleting {context_id} would remove: {e}"
                        )));
                        state
                            .main_page
                            .log_error("Context deletion preview failed", e.as_str());
                    }
                }
            }
            ContextOutcome::Deleted {
                vtc_did,
                persona,
                community,
                deletion,
                persona_removed,
                result,
            } => {
                let context_id = deletion.context_id.as_str();
                let communities = panel(state);
                if communities
                    .context_delete
                    .as_ref()
                    .is_some_and(|v| v.context_id == context_id)
                {
                    communities.context_delete = None;
                }
                // Once its DID is gone from the VTA the persona cannot be used,
                // whatever became of the context, so it leaves the account now —
                // through the same local cleanup deleting a persona does.
                let taken = deletion.persona.as_ref().filter(|_| persona_removed);
                if let Some(taken) = taken {
                    let key_ids = config
                        .account
                        .personas
                        .get(&taken.persona)
                        .map(|record| record.key_refs.iter().map(|k| k.key_id.clone()).collect())
                        .unwrap_or_default();
                    crate::state_handler::relationship_actions::DidDeleteOutcome {
                        did: taken.did.clone(),
                        persona_id: taken.persona,
                        key_ids,
                    }
                    .apply(state, config, save);
                }
                match result {
                    Ok(()) => {
                        // The context is gone at the VTA. A record still naming
                        // it would have the registration job create an empty one
                        // on the next launch, so the records let go of it.
                        for membership in config
                            .account
                            .memberships_mut()
                            .filter(|m| m.sub_context_id == context_id)
                        {
                            membership.sub_context_id.clear();
                        }
                        for application in config
                            .private
                            .vetting
                            .applications
                            .iter_mut()
                            .filter(|a| a.context_id.as_deref() == Some(context_id))
                        {
                            application.context_id = None;
                        }
                        // With its persona gone the finished membership has
                        // nothing left to act on.
                        let membership_removed = taken.is_some()
                            && config.account.delete_membership(&vtc_did, persona).is_ok();
                        let communities = panel(state);
                        communities.device_grants.remove(context_id);
                        communities.status_message = Some(Status::success(match taken {
                            Some(t) if membership_removed => format!(
                                "Deleted context {context_id}, persona {} and your membership of {community}.",
                                t.name
                            ),
                            Some(t) => {
                                format!("Deleted context {context_id} and persona {}.", t.name)
                            }
                            None => format!("Deleted context {context_id} and everything in it."),
                        }));
                        save.mark_dirty();
                        state.main_page.sync_from_config(config);
                        state.main_page.log(format!(
                            "Deleted community context {context_id} (community {vtc_did}, persona {persona}){}",
                            taken
                                .map(|t| format!(" with persona DID {}", t.did))
                                .unwrap_or_default()
                        ));
                    }
                    Err(e) => {
                        panel(state).status_message = Some(Status::error(match taken {
                            Some(t) => format!(
                                "Removed persona {}'s DID, but couldn't delete {context_id}: {e} \
                                 The context can be deleted again from here.",
                                t.name
                            ),
                            None => format!("Couldn't delete {context_id}: {e}"),
                        }));
                        state
                            .main_page
                            .log_error("Context deletion failed", e.as_str());
                    }
                }
            }
            ContextOutcome::Listed { context_id, result } => {
                store_listing(state, &context_id, result);
            }
            ContextOutcome::Granted {
                context_id,
                did,
                result,
                listing,
            } => {
                let message = match &result {
                    Ok(grant) => {
                        state.main_page.log(format!(
                            "Granted {did} the {} role in {context_id}",
                            grant.role
                        ));
                        Status::success(format!(
                            "Granted {} {} in this context{}.",
                            shorten_did(&did, 40),
                            grant.role,
                            grant
                                .expires_at
                                .map(|at| format!(
                                    " until {}",
                                    openvtc_core::time_fmt::date_time_utc(at)
                                ))
                                .unwrap_or_default()
                        ))
                    }
                    Err(e) => {
                        state
                            .main_page
                            .log_error("Device access grant failed", e.as_str());
                        Status::error(format!("Couldn't grant access: {e}"))
                    }
                };
                store_listing(state, &context_id, listing);
                if let Some(view) = open_view(state, &context_id) {
                    view.message = Some(message);
                    if result.is_ok() {
                        view.form = None;
                    }
                }
            }
            ContextOutcome::Revoked {
                context_id,
                did,
                result,
                listing,
            } => {
                let short = shorten_did(&did, 40);
                let message = match &result {
                    Ok(revoked) => {
                        state
                            .main_page
                            .log(format!("Revoked {did}'s access in {context_id}"));
                        Status::success(match revoked {
                            Revoked::Deleted => format!("Revoked {short}'s access."),
                            Revoked::Narrowed(rest) => format!(
                                "Removed {short} from this community; it keeps access in {}.",
                                rest.join(", ")
                            ),
                            Revoked::AlreadyGone => {
                                format!("{short} had no access left at your VTA.")
                            }
                        })
                    }
                    Err(e) => {
                        state
                            .main_page
                            .log_error("Device access revocation failed", e.as_str());
                        Status::error(format!("Couldn't revoke access: {e}"))
                    }
                };
                store_listing(state, &context_id, listing);
                if let Some(view) = open_view(state, &context_id) {
                    view.message = Some(message);
                }
            }
        }
    }
}

/// The device-access view, if it is open on `context_id`.
fn open_view<'s>(state: &'s mut State, context_id: &str) -> Option<&'s mut DeviceAccessView> {
    panel(state)
        .device_access
        .as_mut()
        .filter(|v| v.context_id == context_id)
}

/// Record a grant listing and release the view it was read for.
fn store_listing(state: &mut State, context_id: &str, listing: Result<Vec<DeviceGrant>, String>) {
    let count = listing.as_ref().map_or(0, Vec::len);
    panel(state).device_grants.insert(
        context_id.to_string(),
        match listing {
            Ok(grants) => GrantListing::Loaded(grants),
            Err(e) => GrantListing::Failed(e),
        },
    );
    if let Some(view) = open_view(state, context_id) {
        view.busy = false;
        view.confirm_revoke = false;
        view.selected = view.selected.min(count.saturating_sub(1));
    }
}

// ****************************************************************************
// Once-a-run sweep
// ****************************************************************************

/// The contexts a sweep reads: every membership's own context, once each.
pub(crate) fn sweep_targets(config: &Config) -> Vec<String> {
    let top = config.account.top_context_id.as_str();
    config
        .account
        .memberships()
        .map(|m| m.sub_context_id.clone())
        .filter(|id| community_context::is_sub_context(id, top))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// One device-grant sweep, by [`sweep`].
pub(crate) struct DeviceGrantSweepJob {
    pub(crate) client: VtaClient,
    pub(crate) contexts: Vec<String>,
}

impl crate::state_handler::background_dispatch::Job for DeviceGrantSweepJob {
    fn domain(&self) -> crate::state_handler::background_dispatch::DispatchDomain {
        DispatchDomain::DeviceGrantSweep
    }

    async fn execute(self) -> crate::state_handler::background_dispatch::DispatchOutcome {
        sweep(self.client, self.contexts).await
    }
}

/// Registering the contexts memberships name at the VTA: each is read, and
/// created under `top_context_id` when missing.
pub(crate) struct ContextRegistrationJob {
    pub(crate) client: VtaClient,
    pub(crate) top_context_id: String,
    pub(crate) contexts: Vec<String>,
}

impl crate::state_handler::background_dispatch::Job for ContextRegistrationJob {
    fn domain(&self) -> crate::state_handler::background_dispatch::DispatchDomain {
        DispatchDomain::CommunityContexts
    }

    async fn execute(self) -> crate::state_handler::background_dispatch::DispatchOutcome {
        let mut results = Vec::with_capacity(self.contexts.len());
        for context_id in self.contexts {
            let name = openvtc_core::config::context_path::parse_sub_context_id(&context_id)
                .map_or(context_id.clone(), |(_, slug)| slug.to_string());
            let result = community_context::ensure_context(
                &self.client,
                &self.top_context_id,
                &context_id,
                &name,
            )
            .await
            .map_err(|e| e.to_string());
            results.push((context_id, result));
        }
        DispatchOutcome::CommunityContexts(results)
    }
}

/// Read the device grants of every context in `contexts`.
pub(crate) async fn sweep(client: VtaClient, contexts: Vec<String>) -> DispatchOutcome {
    let mut results = Vec::with_capacity(contexts.len());
    for context_id in contexts {
        let result = community_access::list_device_grants(&client, &context_id)
            .await
            .map_err(|e| reason(&e));
        results.push((context_id, result));
    }
    DispatchOutcome::DeviceGrantSweep(results)
}

/// Fold a sweep into the panel. A listing already read — by the holder, after
/// the sweep started — is newer, and kept.
pub(crate) fn apply_sweep(
    state: &mut State,
    results: Vec<(String, Result<Vec<DeviceGrant>, String>)>,
) {
    let grants = &mut panel(state).device_grants;
    for (context_id, result) in results {
        if matches!(grants.get(&context_id), Some(GrantListing::Loaded(_))) {
            continue;
        }
        grants.insert(
            context_id,
            match result {
                Ok(listed) => GrantListing::Loaded(listed),
                Err(e) => GrantListing::Failed(e),
            },
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_handler::dispatch_util::test_config;
    use openvtc_core::community_access::Revoked;
    use openvtc_core::config::account::CommunityRecord;
    use vta_sdk::protocols::context_management::delete::DeleteContextPreviewResultBody;

    const CTX: &str = "openvtc/acme";
    const VTC: &str = "did:webvh:QmScid:example.com:acme";

    fn grant(did: &str) -> DeviceGrant {
        DeviceGrant {
            did: did.to_string(),
            role: "application".to_string(),
            label: None,
            contexts: vec![CTX.to_string()],
            elsewhere: vec![],
            expires_at: None,
        }
    }

    fn device_view() -> DeviceAccessView {
        DeviceAccessView {
            community: "Acme".to_string(),
            context_id: CTX.to_string(),
            can_grant: true,
            selected: 0,
            form: None,
            confirm_revoke: false,
            busy: false,
            message: None,
        }
    }

    fn delete_view(phase: ContextDeletePhase) -> ContextDeleteView {
        ContextDeleteView {
            vtc_did: VTC.to_string(),
            persona: PersonaId::new(),
            community: "Acme".to_string(),
            context_id: CTX.to_string(),
            takes_persona: None,
            phase,
            typed: String::new(),
        }
    }

    fn ready() -> ContextDeletePhase {
        ContextDeletePhase::Ready(ContextDeletionPreview {
            context_id: CTX.to_string(),
            contexts: vec![DeleteContextPreviewResultBody {
                id: CTX.to_string(),
                ..Default::default()
            }],
        })
    }

    #[test]
    fn the_confirmation_is_typed_only_once_the_preview_is_shown() {
        let mut state = State::default();
        panel(&mut state).context_delete = Some(delete_view(ContextDeletePhase::Previewing));
        assert!(reduce(&mut state, &Act::DeleteInput("D".into())));
        assert_eq!(panel(&mut state).context_delete.as_ref().unwrap().typed, "");

        panel(&mut state).context_delete = Some(delete_view(ready()));
        reduce(&mut state, &Act::DeleteInput("DELETE".into()));
        assert_eq!(
            panel(&mut state).context_delete.as_ref().unwrap().typed,
            "DELETE"
        );
        reduce(&mut state, &Act::DeleteInput("x".repeat(100)));
        assert_eq!(
            panel(&mut state)
                .context_delete
                .as_ref()
                .unwrap()
                .typed
                .len(),
            MAX_TYPED
        );
    }

    #[test]
    fn a_running_delete_cannot_be_dismissed() {
        let mut state = State::default();
        panel(&mut state).context_delete = Some(delete_view(ContextDeletePhase::Deleting));
        reduce(&mut state, &Act::DeleteCancel);
        assert!(panel(&mut state).context_delete.is_some());
        panel(&mut state).context_delete = Some(delete_view(ready()));
        reduce(&mut state, &Act::DeleteCancel);
        assert!(panel(&mut state).context_delete.is_none());
    }

    #[test]
    fn the_grant_form_edits_its_fields_and_clamps_the_expiry() {
        let mut state = State::default();
        panel(&mut state).device_access = Some(device_view());
        reduce(&mut state, &Act::GrantStart);
        reduce(
            &mut state,
            &Act::GrantInput {
                field: 0,
                value: "did:key:z6Mk".into(),
            },
        );
        reduce(
            &mut state,
            &Act::GrantInput {
                field: 1,
                value: "laptop".into(),
            },
        );
        reduce(&mut state, &Act::GrantField(4));
        reduce(&mut state, &Act::GrantExpiry(99));
        let form = panel(&mut state)
            .device_access
            .as_ref()
            .unwrap()
            .form
            .clone()
            .unwrap();
        assert_eq!(form.did, "did:key:z6Mk");
        assert_eq!(form.name, "laptop");
        assert_eq!(form.field, 1);
        assert_eq!(form.expiry, EXPIRY_CHOICES.len() - 1);
    }

    /// A finished membership's grants can be read and revoked, but no device is
    /// added to it.
    #[test]
    fn a_finished_membership_takes_no_new_grant() {
        let mut state = State::default();
        panel(&mut state).device_access = Some(DeviceAccessView {
            can_grant: false,
            ..device_view()
        });
        reduce(&mut state, &Act::GrantStart);
        assert!(
            panel(&mut state)
                .device_access
                .as_ref()
                .unwrap()
                .form
                .is_none()
        );
    }

    #[test]
    fn revocation_is_armed_only_on_a_grant() {
        let mut state = State::default();
        panel(&mut state).device_access = Some(device_view());
        reduce(&mut state, &Act::RevokeArm);
        assert!(
            !panel(&mut state)
                .device_access
                .as_ref()
                .unwrap()
                .confirm_revoke
        );
        panel(&mut state)
            .device_grants
            .insert(CTX.into(), GrantListing::Loaded(vec![grant("did:key:zA")]));
        reduce(&mut state, &Act::RevokeArm);
        assert!(
            panel(&mut state)
                .device_access
                .as_ref()
                .unwrap()
                .confirm_revoke
        );
    }

    /// `plan` is pure: a refusal it can decide alone is shown and asks for
    /// nothing; a grant it can make is returned with its commit unapplied.
    #[test]
    fn plan_refuses_a_bad_did_and_defers_the_busy_marker_to_the_runner() {
        let config = test_config();
        let mut state = State::default();
        let mut view = device_view();
        view.form = Some(GrantForm {
            did: "not-a-did".into(),
            ..GrantForm::default()
        });
        panel(&mut state).device_access = Some(view);
        assert!(matches!(
            plan(&mut state, &config, None, Act::GrantSubmit),
            ContextEffect::None
        ));
        let view = panel(&mut state).device_access.clone().unwrap();
        assert!(view.message.is_some(), "the bad DID is explained");

        let mut view = device_view();
        view.form = Some(GrantForm {
            did: "did:key:z6MkjchhfUsD6mmvni8mCdXHw216Xrm9bQe2mBH1P5RDjVJG".into(),
            ..GrantForm::default()
        });
        panel(&mut state).device_access = Some(view);
        let ContextEffect::Request(request) = plan(&mut state, &config, None, Act::GrantSubmit)
        else {
            panic!("a valid grant asks the VTA");
        };
        assert!(matches!(request.request, ContextRequest::Grant { .. }));
        assert!(matches!(request.commit, Commit::Busy(_)));
        assert!(
            !panel(&mut state).device_access.as_ref().unwrap().busy,
            "busy is the commit's, applied only once the job has started"
        );
    }

    /// A revocation's confirmation is spent by the `y` that answers it, whether
    /// or not the revocation can start.
    #[test]
    fn plan_disarms_a_revocation_it_answers() {
        let config = test_config();
        let mut state = State::default();
        let mut view = device_view();
        view.confirm_revoke = true;
        panel(&mut state).device_access = Some(view);
        // No listing, so nothing to revoke.
        assert!(matches!(
            plan(&mut state, &config, None, Act::RevokeConfirm),
            ContextEffect::None
        ));
        assert!(
            !panel(&mut state)
                .device_access
                .as_ref()
                .unwrap()
                .confirm_revoke
        );
    }

    #[test]
    fn actions_that_reach_the_vta_are_left_to_the_loop() {
        let mut state = State::default();
        for action in [
            Act::DeleteStart(0),
            Act::DeleteConfirm,
            Act::DevicesOpen(0),
            Act::DevicesRefresh,
            Act::GrantSubmit,
            Act::RevokeConfirm,
        ] {
            assert!(!reduce(&mut state, &action));
        }
    }

    #[test]
    fn a_preview_readies_the_confirmation_and_a_stale_one_is_dropped() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        panel(&mut state).context_delete = Some(delete_view(ContextDeletePhase::Previewing));

        ContextOutcome::Previewed {
            context_id: "openvtc/other".into(),
            result: Ok(ContextDeletionPreview::default()),
        }
        .apply(&mut state, &mut config, &mut save);
        assert!(matches!(
            panel(&mut state).context_delete.as_ref().unwrap().phase,
            ContextDeletePhase::Previewing
        ));

        ContextOutcome::Previewed {
            context_id: CTX.into(),
            result: Ok(ContextDeletionPreview::default()),
        }
        .apply(&mut state, &mut config, &mut save);
        assert!(matches!(
            panel(&mut state).context_delete.as_ref().unwrap().phase,
            ContextDeletePhase::Ready(_)
        ));
    }

    #[test]
    fn a_failed_preview_closes_the_view_and_says_why() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        panel(&mut state).context_delete = Some(delete_view(ContextDeletePhase::Previewing));
        ContextOutcome::Previewed {
            context_id: CTX.into(),
            result: Err("could not reach your VTA".into()),
        }
        .apply(&mut state, &mut config, &mut save);
        let communities = panel(&mut state);
        assert!(communities.context_delete.is_none());
        assert!(
            communities
                .status_message
                .as_ref()
                .map(|s| s.text.as_str())
                .is_some_and(|m| m.contains("could not reach"))
        );
    }

    /// After a delete the records let go of the context, so nothing recreates
    /// it, and the change is saved.
    #[test]
    fn a_deleted_context_is_forgotten_by_the_records() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        let persona = PersonaId::new();
        config.account.top_context_id = "openvtc".into();
        let mut record = CommunityRecord::new_pending(
            VTC.into(),
            None,
            CTX.into(),
            persona,
            uuid::Uuid::new_v4(),
            SystemTime::now(),
        );
        record.status = openvtc_core::config::account::CommunityStatus::Left;
        config.account.add_membership(record);
        config
            .private
            .vetting
            .start_application(VTC, persona, "did:webvh:join", SystemTime::now())
            .unwrap()
            .context_id = Some(CTX.into());
        panel(&mut state)
            .device_grants
            .insert(CTX.into(), GrantListing::Loaded(vec![]));
        panel(&mut state).context_delete = Some(delete_view(ContextDeletePhase::Deleting));

        ContextOutcome::Deleted {
            vtc_did: VTC.into(),
            persona,
            community: "Acme".into(),
            deletion: ContextDeletion {
                context_id: CTX.into(),
                persona: None,
            },
            persona_removed: false,
            result: Ok(()),
        }
        .apply(&mut state, &mut config, &mut save);
        assert_eq!(
            config.account.memberships().count(),
            1,
            "without a persona the membership record is kept"
        );

        assert!(
            config
                .account
                .memberships()
                .all(|m| m.sub_context_id.is_empty())
        );
        assert!(config.private.vetting.applications[0].context_id.is_none());
        assert!(save.is_pending());
        let communities = panel(&mut state);
        assert!(communities.context_delete.is_none());
        assert!(!communities.device_grants.contains_key(CTX));
        assert!(
            communities
                .status_message
                .as_ref()
                .map(|s| s.text.as_str())
                .is_some_and(|m| m.contains("Deleted context"))
        );
    }

    #[test]
    fn a_failed_delete_changes_no_record() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        ContextOutcome::Deleted {
            vtc_did: VTC.into(),
            persona: PersonaId::new(),
            community: "Acme".into(),
            deletion: ContextDeletion {
                context_id: CTX.into(),
                persona: None,
            },
            persona_removed: false,
            result: Err("your VTA refused".into()),
        }
        .apply(&mut state, &mut config, &mut save);
        assert!(!save.is_pending());
        assert!(
            panel(&mut state)
                .status_message
                .as_ref()
                .map(|s| s.text.as_str())
                .is_some_and(|m| m.contains("Couldn't delete"))
        );
    }

    const PERSONA_DID: &str = "did:webvh:scid:example.com:kernel";

    /// A finished membership whose persona was minted into its context.
    fn finished_membership_with_its_persona(config: &mut Config) -> PersonaId {
        use openvtc_core::config::account::PersonaRecord;
        let persona = PersonaId::new();
        config.account.top_context_id = "openvtc".into();
        config.account.personas.insert(
            persona,
            PersonaRecord {
                extra: serde_json::Map::new(),
                persona_id: persona,
                did: PERSONA_DID.into(),
                did_document: None,
                did_locator: None,
                key_refs: vec![],
                mediator_did: None,
                origin_context_id: CTX.into(),
                created_at: SystemTime::now(),
                label: Some("Kernel me".into()),
            },
        );
        let mut record = CommunityRecord::new_pending(
            VTC.into(),
            None,
            CTX.into(),
            persona,
            uuid::Uuid::new_v4(),
            SystemTime::now(),
        );
        record.status = openvtc_core::config::account::CommunityStatus::Left;
        config.account.add_membership(record);
        persona
    }

    fn with_persona(
        persona: PersonaId,
        persona_removed: bool,
        result: Result<(), String>,
    ) -> ContextOutcome {
        ContextOutcome::Deleted {
            vtc_did: VTC.into(),
            persona,
            community: "Acme".into(),
            deletion: ContextDeletion {
                context_id: CTX.into(),
                persona: Some(community_context::PersonaTakenAlong {
                    persona,
                    did: PERSONA_DID.into(),
                    name: "Kernel me".into(),
                }),
            },
            persona_removed,
            result,
        }
    }

    /// The context, the persona and the finished membership go together, and
    /// the loop is asked to tear down whatever session the membership had.
    #[test]
    fn a_context_deleted_with_its_persona_takes_the_membership_too() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        let persona = finished_membership_with_its_persona(&mut config);

        let outcome = with_persona(persona, true, Ok(()));
        assert_eq!(
            outcome.membership_removed(),
            Some((VTC.to_string(), persona))
        );
        outcome.apply(&mut state, &mut config, &mut save);

        assert!(!config.account.personas.contains_key(&persona));
        assert_eq!(config.account.memberships().count(), 0);
        assert!(save.is_pending());
        let status = panel(&mut state)
            .status_message
            .clone()
            .map(|s| s.text)
            .unwrap_or_default();
        assert!(
            status.contains("persona Kernel me") && status.contains("membership of Acme"),
            "{status}"
        );
    }

    /// A DID removed before the context delete failed still takes the persona
    /// out of the account — it can no longer be used — while the membership
    /// keeps its context, so the delete can be tried again.
    #[test]
    fn a_persona_removed_before_a_failed_context_delete_still_leaves_the_account() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        let persona = finished_membership_with_its_persona(&mut config);

        let outcome = with_persona(persona, true, Err("your VTA failed".into()));
        assert_eq!(outcome.membership_removed(), None);
        outcome.apply(&mut state, &mut config, &mut save);

        assert!(!config.account.personas.contains_key(&persona));
        let membership = config
            .account
            .memberships()
            .next()
            .expect("the record stays");
        assert_eq!(membership.sub_context_id, CTX);
        let status = panel(&mut state)
            .status_message
            .clone()
            .map(|s| s.text)
            .unwrap_or_default();
        assert!(status.contains("can be deleted again"), "{status}");
    }

    /// A DID the VTA would not remove means nothing was deleted, and nothing
    /// is forgotten.
    #[test]
    fn a_refused_persona_removal_deletes_nothing() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        let persona = finished_membership_with_its_persona(&mut config);

        let outcome = with_persona(
            persona,
            false,
            Err("your VTA rejected the request to remove persona Kernel me's DID (nothing was deleted)".into()),
        );
        assert_eq!(outcome.membership_removed(), None);
        outcome.apply(&mut state, &mut config, &mut save);

        assert!(config.account.personas.contains_key(&persona));
        assert_eq!(config.account.memberships().count(), 1);
        assert!(!save.is_pending());
    }

    #[test]
    fn a_grant_closes_the_form_and_refreshes_the_list() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        panel(&mut state).device_access = Some(DeviceAccessView {
            busy: true,
            form: Some(GrantForm::default()),
            ..device_view()
        });
        ContextOutcome::Granted {
            context_id: CTX.into(),
            did: "did:key:zA".into(),
            result: Ok(grant("did:key:zA")),
            listing: Ok(vec![grant("did:key:zA")]),
        }
        .apply(&mut state, &mut config, &mut save);
        let communities = panel(&mut state);
        let view = communities.device_access.as_ref().unwrap();
        assert!(!view.busy && view.form.is_none());
        assert!(
            view.message
                .as_ref()
                .map(|s| s.text.as_str())
                .is_some_and(|m| m.contains("Granted"))
        );
        assert_eq!(communities.device_grants[CTX].grants().len(), 1);
    }

    /// A refused grant keeps the form, so the holder can fix what they typed.
    #[test]
    fn a_refused_grant_keeps_the_form() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        panel(&mut state).device_access = Some(DeviceAccessView {
            busy: true,
            form: Some(GrantForm::default()),
            ..device_view()
        });
        ContextOutcome::Granted {
            context_id: CTX.into(),
            did: "did:key:zA".into(),
            result: Err("did:key:zA already has access".into()),
            listing: Ok(vec![]),
        }
        .apply(&mut state, &mut config, &mut save);
        let view = panel(&mut state).device_access.clone().unwrap();
        assert!(view.form.is_some());
        assert!(view.message.unwrap().text.contains("already has access"));
    }

    #[test]
    fn a_narrowed_revocation_says_what_the_device_keeps() {
        let mut state = State::default();
        let mut config = test_config();
        let mut save = SaveScheduler::new("test");
        panel(&mut state).device_access = Some(DeviceAccessView {
            busy: true,
            selected: 3,
            ..device_view()
        });
        ContextOutcome::Revoked {
            context_id: CTX.into(),
            did: "did:key:zA".into(),
            result: Ok(Revoked::Narrowed(vec!["openvtc/work".into()])),
            listing: Ok(vec![grant("did:key:zB")]),
        }
        .apply(&mut state, &mut config, &mut save);
        let view = panel(&mut state).device_access.clone().unwrap();
        assert!(!view.busy);
        assert_eq!(view.selected, 0, "the highlight stays on the list");
        assert!(view.message.unwrap().text.contains("openvtc/work"));
    }

    #[test]
    fn a_sweep_never_overwrites_a_newer_listing() {
        let mut state = State::default();
        panel(&mut state).device_grants.insert(
            CTX.into(),
            GrantListing::Loaded(vec![grant("did:key:zNew")]),
        );
        apply_sweep(
            &mut state,
            vec![
                (CTX.into(), Ok(vec![])),
                ("openvtc/other".into(), Err("unreachable".into())),
            ],
        );
        let grants = &panel(&mut state).device_grants;
        assert_eq!(grants[CTX].grants()[0].did, "did:key:zNew");
        assert!(matches!(grants["openvtc/other"], GrantListing::Failed(_)));
    }

    #[test]
    fn a_sweep_reads_each_own_context_once() {
        let mut config = test_config();
        config.account.top_context_id = "openvtc".into();
        for (vtc, context) in [("did:a", CTX), ("did:b", CTX), ("did:c", "openvtc")] {
            config.account.add_membership(CommunityRecord::new_pending(
                vtc.into(),
                None,
                context.into(),
                PersonaId::new(),
                uuid::Uuid::new_v4(),
                SystemTime::now(),
            ));
        }
        assert_eq!(sweep_targets(&config), [CTX]);
    }
}
