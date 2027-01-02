//! The runtime loop's action handling, lifted out of the loop (R14 follow-up).
//!
//! Out here an arm can be called by a test, instead of being verifiable only by
//! reading it, by a live log, or by a unit test on some piece extracted from it.
//!
//! The lift rests on the R14 sweep: the arms are uniformly
//! *resolve owned inputs -> claim a domain -> spawn -> apply on the outcome*, so
//! they need a fixed set of resources and do not interleave network work with
//! loop-local state. [`ActionCtx`] is that set.
//!
//! Three arms stay in the loop, because they are not about acting on state:
//! `Exit` signals the terminator and `break` with the loop's own
//! outcome type, and `StartJoin` opens the join, which the loop then drives
//! (`join_flow::JoinDriver`): while a join is open every action is the
//! driver's, and never reaches this module.

use crate::state_handler::main_page::status::Status;
#[allow(unused_imports)]
use crate::state_handler::state::PublishState;
use std::time::SystemTime;
use tokio::sync::{mpsc::UnboundedSender, watch};

use crate::state_handler::actions::Action;
use crate::state_handler::background_dispatch::{self, DispatchOutcome, InFlight};
use crate::state_handler::save_coalesce::SaveScheduler;
use crate::state_handler::session_manager::SessionManager;
use crate::state_handler::state::State;
use crate::state_handler::*;
use openvtc_core::config::Config;
use openvtc_core::didcomm::Messaging;

/// Everything an action can act on.
///
/// Deliberately a struct of borrows rather than an owned context: the loop keeps
/// ownership, so nothing here changes who may mutate what — the single-mutator
/// invariant is that all of this is touched from the loop thread, and a
/// borrowed context cannot escape it.
///
/// Every field is constructible in a test. `TDK` builds offline
/// (`with_load_environment(false)`), `Messaging` has `start_empty_service`, and
/// `admin_vta` is already an `Option` because a State-A account may have no
/// session — so a test that passes `None` is exercising a real path, not a
/// stub.
pub(crate) struct ActionCtx<'a> {
    pub(crate) state: &'a mut State,
    /// `Box<Config>` rather than `Config`, matching what the loop holds: the
    /// dispatchers this delegates to take `&mut Box<Config>`, and deref
    /// coercion covers the ones that want a plain `&mut Config`.
    pub(crate) config: &'a mut Box<Config>,
    pub(crate) save: &'a mut SaveScheduler,
    pub(crate) in_flight: &'a mut InFlight,
    pub(crate) dispatch_tx: &'a UnboundedSender<DispatchOutcome>,
    pub(crate) tdk: &'a TDK,
    pub(crate) admin_vta: Option<&'a vta_sdk::client::VtaClient>,
    pub(crate) didcomm_service: &'a Messaging,
    pub(crate) session_manager: &'a mut SessionManager,
    /// When a manual trust-ping went out, so the reply can be timed. Loop
    /// state rather than `State`: it is a stopwatch, not something the UI
    /// renders, and it is read by the inbound arm that stays in the loop.
    pub(crate) ping_sent_at: &'a mut Option<std::time::Instant>,
    pub(crate) state_tx: &'a watch::Sender<std::sync::Arc<State>>,
    pub(crate) profile: &'a str,
    /// Where the inbound arm hands a witness's answers to a witnessing in progress.
    pub(crate) witness_router: &'a openvtc_core::witness::ReplyRouter,
    /// The replies the runtime waits on by thread — the inbound gate admits
    /// them only because we asked. Recorded here, on the loop thread, before
    /// a send is spawned.
    pub(crate) pending_replies: &'a mut openvtc_core::pending_replies::PendingReplies,
}

/// Say an Inbox network action was refused because one is in flight.
fn inbox_busy(state: &mut State, msg: String) {
    state.main_page.content_panel.inbox.status_message = Some(Status::warning(msg.clone()));
    state.main_page.log(msg);
}

/// Say a relationship network action was refused because one is in flight.
fn relationship_busy(state: &mut State, msg: String) {
    state.main_page.content_panel.relationships.status_message = Some(Status::warning(msg.clone()));
    state.main_page.log(msg);
}

/// Say a mediator reconnect was refused because one is still connecting.
fn mediator_busy(state: &mut State, msg: String) {
    state.connection.status = state::MediatorStatus::Connecting;
    state.main_page.log(msg);
}

/// What the loop must do after an action was handled.
pub(crate) enum Handled {
    /// Carry on.
    Continue,
    /// The operator confirmed a profile wipe. Only the loop can honour this —
    /// it owns the terminator and the outcome type — so the handler says so and
    /// the loop acts.
    ExitUserInt,
}

/// Handle one action.
///
/// The match is exhaustive with no `_` arm: a new `Action` variant cannot be
/// added without deciding here what the runtime loop does with it (#236).
pub(crate) async fn handle_action(ctx: &mut ActionCtx<'_>, action: Action) -> Handled {
    match action {
        // Shared nav reducer first: pure-ctx.state nav arms live in exactly
        // one place (`handle_nav_action`). It returns true when it
        // handled the action; the loop-specific arms below run only when
        // it didn't.
        _ if handle_nav_action(ctx.state, &action) => {}
        Action::VtaMove(a) => {
            crate::state_handler::vta_move_actions::handle(
                ctx.state,
                ctx.config,
                ctx.profile,
                ctx.state_tx,
                a,
            )
            .await;
        }
        Action::DeleteCommunity(i) => {
            // Capture the deleted community + its persona BEFORE the
            // delete so we can deregister its session and tear down
            // *its* listener (not the active one) if its persona ends
            // up with no live community.
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            remove_community(ctx.state, ctx.config, ctx.save, i);
            // A deleted community must not leave its persona's mediator
            // connection running. Deregister it from the session
            // manager (D15/R-S-3); if that persona no longer has any
            // live community, stop and remove its listener so the
            // connection is torn down with the community, not left
            // dangling.
            if let Some((vtc, pid)) = target {
                let removed = ctx.session_manager.deregister(pid, &vtc);
                let still_live = ctx
                    .config
                    .account
                    .memberships()
                    .any(|c| c.persona_ref == pid && c.is_live());
                if !still_live
                    && let Some(did) = ctx.config.identities.get(&pid).map(|id| id.did.clone())
                {
                    // Prefer the listener id the manager recorded for
                    // the torn-down session; fall back to deriving it.
                    let listener_id = removed
                        .map(|s| s.listener_id)
                        .unwrap_or_else(|| didcomm::persona_listener_id(&did));
                    ctx.didcomm_service.remove_listener(&listener_id).await;
                    ctx.state
                        .main_page
                        .log("Community removed — persona listener stopped.");
                }
            }
            // Drop the global messaging status only when NO persona
            // has a live community left.
            if !ctx.config.account.memberships().any(|c| c.is_live()) {
                ctx.state.connection.status = state::MediatorStatus::NoActiveCommunity;
                ctx.state.connection.messaging_active = false;
            }
        }
        Action::SetActiveCommunity(i) => {
            // Switch the working context to the Active community at
            // display index `i` (R-C-6 / D10). Extract owned values to
            // end the immutable account borrow before mutating ctx.config.
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .filter(|c| c.status.is_active())
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona)) = target {
                ctx.state.selected_community = Some((vtc, persona));
                ctx.config.set_active_persona(Some(persona));
                // Refilter the community-scoped panels immediately so
                // the switch is reflected this frame.
                ctx.state.main_page.sync_from_config(ctx.config);
            }
        }
        Action::ToggleFavourite(i) => {
            // R-C-4: flip the star on the community at display index
            // `i`, persist (coalesced), then keep the highlight on it
            // as the list re-sorts (favourites float to the top).
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona)) = target {
                if let Some(c) = ctx.config.account.membership_mut(&vtc, persona) {
                    c.toggle_favourite();
                }
                ctx.save.mark_dirty();
                ctx.state.main_page.sync_panels(
                    ctx.config,
                    crate::state_handler::main_page::Panels::FROM_DISPLAY_ORDER,
                );
                if let Some(new_idx) = ctx
                    .config
                    .account
                    .communities_for_display(
                        ctx.state.main_page.content_panel.communities.show_archived,
                    )
                    .iter()
                    .position(|c| c.vtc_did == vtc && c.persona_ref == persona)
                {
                    ctx.state.main_page.content_panel.communities.selected_index = new_idx;
                }
            }
        }
        Action::AcknowledgeCommunity(i) => {
            // R-S-2: clear the actions-required badge on a terminal
            // outcome (Rejected / Expired) the user has now seen.
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona)) = target
                && let Some(c) = ctx.config.account.membership_mut(&vtc, persona)
            {
                c.acknowledge();
                ctx.save.mark_dirty();
                ctx.state.main_page.sync_panels(
                    ctx.config,
                    crate::state_handler::main_page::Panels::COMMUNITIES,
                );
            }
        }
        Action::LeaveCommunity(i) => {
            // R-L-1: send MEMBER_SELF_REMOVE, then set Left +
            // deregister the session once it lands (the community's
            // receipt is advisory). Both halves are in
            // `community_actions`; the session teardown is reported
            // back to this loop, which owns the session manager.
            ctx.state.main_page.content_panel.communities.confirm_leave = None;
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .filter(|c| c.status.is_active())
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona_id)) = target {
                // The key comes along: `members/self-remove` is signed, so a
                // persona whose key cannot be read cannot leave — and saying so
                // is better than sending a document the community will refuse.
                match (
                    capability_sender(ctx.config, ctx.tdk, persona_id),
                    ctx.config.get_persona_keys_for(persona_id, ctx.tdk).await,
                ) {
                    (Some((atm, profile, member_did, mediator)), Ok(keys)) => {
                        spawn_community_job(
                            ctx.dispatch_tx,
                            ctx.in_flight,
                            ctx.state,
                            community_actions::CommunityJob {
                                atm,
                                profile,
                                member_did,
                                mediator,
                                over_tsp: ctx
                                    .config
                                    .account
                                    .membership(&vtc, persona_id)
                                    .is_some_and(|c| c.joined_over_tsp()),
                                vtc_did: vtc,
                                persona: persona_id,
                                verb: community_actions::Verb::Leave {
                                    signing_secret: Box::new(keys.authentication.secret.clone()),
                                },
                            },
                        );
                    }
                    (_, Err(e)) => {
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::error(format!("Couldn't sign the departure: {e}")));
                    }
                    (None, _) => {
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::error(messaging_unavailable(
                                &ctx.state.connection,
                                "cannot leave",
                            )));
                    }
                }
            }
        }
        Action::CapabilitiesOpen(i) => {
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .filter(|c| c.status.is_active())
                .map(|c| {
                    (
                        c.vtc_did.clone(),
                        c.persona_ref,
                        community_label(ctx.config, &c.vtc_did, c.display_name.as_deref(), 256),
                    )
                });
            if let Some((vtc, persona_id, name)) = target {
                capability_actions::open_view(ctx.state, vtc.clone(), persona_id, name);
                match (
                    capability_sender(ctx.config, ctx.tdk, persona_id),
                    ctx.config.get_persona_keys_for(persona_id, ctx.tdk).await,
                ) {
                    (Some((atm, profile, persona_did, mediator)), Ok(keys)) => {
                        spawn_capability_job(
                            ctx.dispatch_tx,
                            ctx.in_flight,
                            ctx.state,
                            capability_actions::CapabilityJob {
                                atm,
                                profile,
                                persona_did,
                                mediator,
                                over_tsp: membership_over_tsp(ctx.config, &vtc, persona_id),
                                vtc_did: vtc,
                                persona: persona_id,
                                verb: capability_actions::Verb::List {
                                    signing_secret: Box::new(keys.authentication.secret.clone()),
                                },
                            },
                        );
                    }
                    _ => capability_actions::send_unavailable(ctx.state),
                }
            }
        }
        Action::CapabilitiesRefresh => {
            let target = ctx
                .state
                .main_page
                .content_panel
                .capabilities
                .view
                .as_ref()
                .map(|v| (v.vtc_did.clone(), v.persona));
            if let Some((vtc, persona_id)) = target {
                if let Some(view) = ctx.state.main_page.content_panel.capabilities.view.as_mut() {
                    view.phase =
                        crate::state_handler::main_page::content::CapabilitiesPhase::Loading;
                    view.status_message = None;
                }
                match (
                    capability_sender(ctx.config, ctx.tdk, persona_id),
                    ctx.config.get_persona_keys_for(persona_id, ctx.tdk).await,
                ) {
                    (Some((atm, profile, persona_did, mediator)), Ok(keys)) => {
                        spawn_capability_job(
                            ctx.dispatch_tx,
                            ctx.in_flight,
                            ctx.state,
                            capability_actions::CapabilityJob {
                                atm,
                                profile,
                                persona_did,
                                mediator,
                                over_tsp: membership_over_tsp(ctx.config, &vtc, persona_id),
                                vtc_did: vtc,
                                persona: persona_id,
                                verb: capability_actions::Verb::List {
                                    signing_secret: Box::new(keys.authentication.secret.clone()),
                                },
                            },
                        );
                    }
                    _ => capability_actions::send_unavailable(ctx.state),
                }
            }
        }
        Action::CapabilitiesToggleCommit => {
            let target = ctx
                .state
                .main_page
                .content_panel
                .capabilities
                .view
                .as_ref()
                .and_then(|v| {
                    let i = v.confirm_toggle?;
                    let item = v.items.get(i)?;
                    Some((
                        v.vtc_did.clone(),
                        v.persona,
                        item.slug.clone(),
                        item.version.clone(),
                        !item.enabled,
                    ))
                });
            if let Some((vtc, persona_id, slug, version, enable)) = target {
                if let Some(view) = ctx.state.main_page.content_panel.capabilities.view.as_mut() {
                    view.confirm_toggle = None;
                }
                // The signing key is read here, not in the job: it
                // comes from the TDK secrets resolver (in memory,
                // populated at startup), so it is not I/O — and
                // reading it here is what lets the job own a
                // `Secret` rather than borrow `Config`.
                let signed = match (
                    capability_sender(ctx.config, ctx.tdk, persona_id),
                    ctx.config.get_persona_keys_for(persona_id, ctx.tdk).await,
                ) {
                    (Some(sender), Ok(keys)) => Some((sender, keys)),
                    (_, Err(e)) => {
                        if let Some(view) =
                            ctx.state.main_page.content_panel.capabilities.view.as_mut()
                        {
                            view.status_message =
                                Some(Status::error(format!("couldn't sign the change: {e}")));
                        }
                        None
                    }
                    (None, _) => {
                        capability_actions::send_unavailable(ctx.state);
                        None
                    }
                };
                if let Some(((atm, profile, persona_did, mediator), keys)) = signed {
                    spawn_capability_job(
                        ctx.dispatch_tx,
                        ctx.in_flight,
                        ctx.state,
                        capability_actions::CapabilityJob {
                            atm,
                            profile,
                            persona_did,
                            mediator,
                            over_tsp: membership_over_tsp(ctx.config, &vtc, persona_id),
                            vtc_did: vtc,
                            persona: persona_id,
                            verb: capability_actions::Verb::Toggle {
                                slug,
                                version,
                                enable,
                                signing_secret: Box::new(keys.authentication.secret.clone()),
                            },
                        },
                    );
                }
            }
        }
        Action::IssueMemberVmc(i) => {
            // Issue this membership's reciprocal VMC (member -> community)
            // and send it to the VTC over DIDComm (members/vmc/1.0).
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .filter(|c| c.status.is_active())
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona_id)) = target {
                // The grant we are acknowledging, as the community sent it.
                // Read here with the key, for the same reason: the job owns its
                // inputs rather than borrowing `Config`. Without a grant there
                // is nothing to acknowledge — an acknowledgement names one
                // specific grant by digest.
                let Some(grant) = ctx
                    .config
                    .account
                    .membership(&vtc, persona_id)
                    .and_then(|c| c.credentials.get(&openvtc_core::CredentialKind::Membership))
                    .cloned()
                else {
                    ctx.state.main_page.content_panel.communities.status_message =
                        Some(Status::warning(
                            "This community hasn't issued you a membership credential yet — \
                         there is nothing to acknowledge."
                                .to_string(),
                        ));
                    return Handled::Continue;
                };
                // The signing key is read here for the same reason as
                // the capability toggle: it comes from the in-memory
                // secrets resolver, not the network, and reading it
                // here lets the job own a `Secret` rather than borrow
                // `Config`.
                let ready = match (
                    capability_sender(ctx.config, ctx.tdk, persona_id),
                    ctx.config.get_persona_keys_for(persona_id, ctx.tdk).await,
                ) {
                    (Some(sender), Ok(keys)) => Some((sender, keys)),
                    (_, Err(e)) => {
                        ctx.state.main_page.content_panel.communities.status_message = Some(
                            Status::error(format!("Couldn't sign the membership credential: {e}")),
                        );
                        None
                    }
                    (None, _) => {
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::error(messaging_unavailable(
                                &ctx.state.connection,
                                "cannot issue",
                            )));
                        None
                    }
                };
                if let Some(((atm, profile, member_did, mediator), keys)) = ready {
                    spawn_community_job(
                        ctx.dispatch_tx,
                        ctx.in_flight,
                        ctx.state,
                        community_actions::CommunityJob {
                            atm,
                            profile,
                            member_did,
                            mediator,
                            over_tsp: ctx
                                .config
                                .account
                                .membership(&vtc, persona_id)
                                .is_some_and(|c| c.joined_over_tsp()),
                            vtc_did: vtc,
                            persona: persona_id,
                            verb: community_actions::Verb::IssueVmc {
                                signing_secret: Box::new(keys.signing.secret.clone()),
                                document_signer: Box::new(keys.authentication.secret.clone()),
                                grant: Box::new(grant),
                            },
                        },
                    );
                }
            }
        }
        Action::RequestPersonhoodChallenge(i) => {
            // `vtc/members/personhood/challenge/0.1` declares `proof`
            // REQUIRED (trust-tasks 0.23): signed with the authentication
            // key, the same way the assertion that follows it is.
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .filter(|c| c.status.is_active())
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona_id)) = target {
                // The request is signed, so the persona's authentication key
                // comes along; one that cannot be read cannot ask.
                let keys = ctx.config.get_persona_keys_for(persona_id, ctx.tdk).await;
                match (capability_sender(ctx.config, ctx.tdk, persona_id), keys) {
                    (Some((atm, profile, member_did, mediator)), Ok(keys)) => {
                        // Waited on from before the send, so a reply quicker
                        // than the send's return still finds it — and only
                        // when the job will run: a busy dispatcher sends
                        // nothing. The inbound gate takes a challenge only on
                        // a thread recorded here, from this community, for
                        // this persona (SEC-4254 / OVT-D01).
                        let request_id = uuid::Uuid::new_v4();
                        if !ctx
                            .in_flight
                            .is_busy(background_dispatch::DispatchDomain::Community)
                        {
                            openvtc_core::personhood::record_challenge_request(
                                ctx.pending_replies,
                                request_id,
                                &vtc,
                                &member_did,
                            );
                        }
                        spawn_community_job(
                            ctx.dispatch_tx,
                            ctx.in_flight,
                            ctx.state,
                            community_actions::CommunityJob {
                                atm,
                                profile,
                                member_did,
                                mediator,
                                over_tsp: ctx
                                    .config
                                    .account
                                    .membership(&vtc, persona_id)
                                    .is_some_and(|c| c.joined_over_tsp()),
                                vtc_did: vtc,
                                persona: persona_id,
                                verb: community_actions::Verb::RequestPersonhoodChallenge {
                                    document_signer: Box::new(keys.authentication.secret.clone()),
                                    request_id,
                                },
                            },
                        )
                    }
                    (_, Err(e)) => {
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::error(format!(
                                "Could not load the persona's key to sign the request: {e}"
                            )));
                    }
                    (None, _) => {
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::error(messaging_unavailable(
                                &ctx.state.connection,
                                "cannot ask for a challenge",
                            )));
                    }
                }
            }
        }
        Action::RenewMembership(i) => {
            // `vtc/members/renew/0.1` declares `proof` REQUIRED: signed with
            // the persona's authentication key, like the other member verbs.
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .filter(|c| c.can_renew())
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona_id)) = target {
                let keys = ctx.config.get_persona_keys_for(persona_id, ctx.tdk).await;
                match (capability_sender(ctx.config, ctx.tdk, persona_id), keys) {
                    (Some((atm, profile, member_did, mediator)), Ok(keys)) => {
                        // Progress until the send lands; a busy dispatcher
                        // replaces it with its own line.
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::progress(
                                "Asking the community to renew your membership…".to_string(),
                            ));
                        // Waited on from before the send, so a reply quicker than
                        // the send's return still finds it — and only when the
                        // job will run: a busy dispatcher sends nothing.
                        let request_id = uuid::Uuid::new_v4();
                        if !ctx
                            .in_flight
                            .is_busy(background_dispatch::DispatchDomain::Community)
                        {
                            openvtc_core::renewal::record_request(
                                ctx.pending_replies,
                                request_id,
                                &vtc,
                                &member_did,
                            );
                        }
                        spawn_community_job(
                            ctx.dispatch_tx,
                            ctx.in_flight,
                            ctx.state,
                            community_actions::CommunityJob {
                                atm,
                                profile,
                                member_did,
                                mediator,
                                over_tsp: ctx
                                    .config
                                    .account
                                    .membership(&vtc, persona_id)
                                    .is_some_and(|c| c.joined_over_tsp()),
                                vtc_did: vtc,
                                persona: persona_id,
                                verb: community_actions::Verb::Renew {
                                    document_signer: Box::new(keys.authentication.secret.clone()),
                                    request_id,
                                },
                            },
                        )
                    }
                    (_, Err(e)) => {
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::error(format!(
                                "Could not load the persona's key to sign the renewal: {e}"
                            )));
                    }
                    (None, _) => {
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::error(messaging_unavailable(
                                &ctx.state.connection,
                                "cannot renew",
                            )));
                    }
                }
            }
        }
        Action::AssertPersonhood { witnessed } => return assert_personhood(ctx, witnessed).await,
        Action::PersonhoodEvidence(action) => {
            let comms = &mut ctx.state.main_page.content_panel.communities;
            let Some(view) = comms.personhood_evidence.as_mut() else {
                return Handled::Continue;
            };
            match witness_actions::evidence_step(view, action) {
                witness_actions::EvidenceStep::Stay => {}
                witness_actions::EvidenceStep::Close => comms.personhood_evidence = None,
                witness_actions::EvidenceStep::Assert(selected) => {
                    return assert_personhood(ctx, Some(selected)).await;
                }
            }
        }
        Action::WithdrawJoin(i) => {
            // Cancel a Pending join: best-effort notify the VTC, set
            // the record `Withdrawn`, and tear down its now-dead
            // session (R-S-3) so it can be deleted or re-joined.
            ctx.state
                .main_page
                .content_panel
                .communities
                .confirm_withdraw = None;
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .filter(|c| {
                    matches!(
                        c.status,
                        openvtc_core::config::account::CommunityStatus::Pending { .. }
                    )
                })
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona)) = target {
                // Best-effort VTC notification. The applicant-side
                // withdraw DIDComm message does not exist in vta-sdk
                // yet (only the `withdrawn` *status* the VTC reports),
                // so there is nothing to send. The cancel is otherwise
                // fully local; the request will also lapse to the VTC's
                // own timeout. TODO(VTI): once vta-sdk gains a
                // `join-requests/withdraw/1.0` message, send it here.
                debug!(
                    vtc = %vtc,
                    "cancel pending join: VTC notify pending protocol support (vta-sdk withdraw message)"
                );
                if ctx
                    .config
                    .account
                    .membership_mut(&vtc, persona)
                    .is_some_and(|c| c.withdraw())
                {
                    ctx.save.mark_dirty();
                    deregister_inactive_community(
                        ctx.session_manager,
                        ctx.didcomm_service,
                        ctx.config,
                        ctx.state,
                        &vtc,
                        persona,
                    )
                    .await;
                    ctx.state.main_page.sync_from_config(ctx.config);
                    ctx.state.main_page.content_panel.communities.status_message = Some(
                        Status::success("Join cancelled — request withdrawn.".to_string()),
                    );
                }
            }
        }
        Action::ArchiveCommunity(i) => {
            // R-C-8: archive an inactive community (hide it, retain the
            // record). Guarded inactive-only by `archive_community`.
            let target = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .get(i)
                .map(|c| (c.vtc_did.clone(), c.persona_ref));
            if let Some((vtc, persona)) = target {
                match ctx.config.account.archive_membership(&vtc, persona) {
                    Ok(()) => {
                        ctx.save.mark_dirty();
                        ctx.state.main_page.sync_panels(
                            ctx.config,
                            crate::state_handler::main_page::Panels::FROM_DISPLAY_ORDER,
                        );
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::success("Community archived.".to_string()));
                    }
                    Err(e) => {
                        ctx.state.main_page.content_panel.communities.status_message =
                            Some(Status::error(format!("Couldn't archive: {e}")));
                    }
                }
            }
        }
        Action::ToggleShowArchived => {
            // R-C-8: flip archived visibility and rebuild the list so
            // archived records stay discoverable.
            let comms = &mut ctx.state.main_page.content_panel.communities;
            comms.show_archived = !comms.show_archived;
            ctx.state.main_page.sync_panels(
                ctx.config,
                crate::state_handler::main_page::Panels::COMMUNITIES,
            );
        }
        Action::OpenCommunitySwitcher => {
            // R-C-7: list the Active communities (the only switchable
            // ones) in display order and preselect the current one.
            let current = ctx.state.selected_community.clone();
            let items: Vec<_> = ctx
                .config
                .account
                .communities_for_display(
                    ctx.state.main_page.content_panel.communities.show_archived,
                )
                .into_iter()
                .filter(|c| c.status.is_active())
                .map(|c| {
                    // Same precedence as the communities panel:
                    // user label, then verified agent name, then
                    // the truncated DID.
                    let persona = ctx.config.account.personas.get(&c.persona_ref);
                    let persona_label = persona
                        .and_then(|p| p.label.clone())
                        .or_else(|| {
                            persona
                                .and_then(|p| ctx.config.agent_name_for(&p.did).map(str::to_owned))
                        })
                        .unwrap_or_default();
                    main_page::content::SwitcherItem {
                        vtc_did: c.vtc_did.clone(),
                        persona_ref: c.persona_ref,
                        display_name: c
                            .display_name
                            .clone()
                            .or_else(|| ctx.config.agent_name_for(&c.vtc_did).map(str::to_owned))
                            .unwrap_or_else(|| main_page::shorten_did(&c.vtc_did, 40)),
                        persona_label,
                        is_current: current.as_ref() == Some(&(c.vtc_did.clone(), c.persona_ref)),
                    }
                })
                .collect();
            // Don't pop an empty overlay when there's nothing to switch.
            if !items.is_empty() {
                let selected = items.iter().position(|it| it.is_current).unwrap_or(0);
                ctx.state.main_page.switcher =
                    Some(main_page::content::CommunitySwitcherState { items, selected });
            }
        }
        Action::CommunitySwitcherSelect => {
            // Switch the working context to the highlighted Active
            // community, then close the overlay (R-C-6 / R-C-7).
            let target = ctx.state.main_page.switcher.as_ref().and_then(|sw| {
                sw.items
                    .get(sw.selected)
                    .map(|it| (it.vtc_did.clone(), it.persona_ref))
            });
            if let Some((vtc, persona)) = target
                && ctx
                    .config
                    .account
                    .membership(&vtc, persona)
                    .is_some_and(|c| c.status.is_active())
            {
                ctx.state.selected_community = Some((vtc, persona));
                ctx.config.set_active_persona(Some(persona));
                ctx.state.main_page.sync_from_config(ctx.config);
            }
            ctx.state.main_page.switcher = None;
        }
        Action::DeleteDid(i) => {
            // Identity deletion does a VTA `delete_did_webvh` + listener
            // teardown (R14). The Did domain must be free before the guards
            // and extraction run on-thread (they change state); the job then
            // claims it and does the I/O, and local config cleanup + save
            // apply on the outcome. Guard failures (DID bound to a community,
            // not found) are surfaced inline and spawn nothing.
            let domain = background_dispatch::DispatchDomain::Did;
            if ctx.in_flight.is_busy(domain) {
                let msg = background_dispatch::InFlight::busy_message(domain);
                ctx.state.main_page.log(msg);
            } else if let Some(job) = prepare_delete_context_did(
                ctx.state,
                ctx.config,
                ctx.admin_vta,
                ctx.didcomm_service,
                i,
            ) {
                background_dispatch::dispatch(job, ctx.in_flight, ctx.dispatch_tx, |msg| {
                    ctx.state.main_page.log(msg)
                });
            }
        }
        Action::CreatePersonaSubmit => {
            // Mint a standalone persona DID using the always-on admin
            // VTA session; the overlay shows progress and, on success,
            // the new DID (copied to the clipboard). The mint runs off
            // this loop and streams its steps back as progress.
            spawn_persona_mint(
                ctx.dispatch_tx,
                ctx.in_flight,
                ctx.state,
                ctx.config,
                ctx.tdk,
                ctx.admin_vta,
            );
        }
        Action::StartAgentNameManager(index) => {
            if let Some(did) = open_agent_name_overlay(ctx.state, index) {
                spawn_agent_name_job(
                    ctx.dispatch_tx,
                    ctx.in_flight,
                    ctx.state,
                    ctx.admin_vta,
                    did,
                    agent_name_actions::Verb::Open,
                );
            }
        }
        Action::AgentNameManagerClaim => {
            if let Some((did, name)) = agent_name_to_claim(ctx.state) {
                spawn_agent_name_job(
                    ctx.dispatch_tx,
                    ctx.in_flight,
                    ctx.state,
                    ctx.admin_vta,
                    did,
                    agent_name_actions::Verb::Claim(name),
                );
            }
        }
        Action::AgentNameManagerToggle => {
            if let Some((did, name, enabled)) = selected_agent_name(ctx.state) {
                let verb = if enabled {
                    agent_name_actions::Verb::Park(name)
                } else {
                    agent_name_actions::Verb::Resume(name)
                };
                spawn_agent_name_job(
                    ctx.dispatch_tx,
                    ctx.in_flight,
                    ctx.state,
                    ctx.admin_vta,
                    did,
                    verb,
                );
            }
        }
        Action::AgentNameManagerRemove => {
            if let Some((did, name, _)) = selected_agent_name(ctx.state) {
                spawn_agent_name_job(
                    ctx.dispatch_tx,
                    ctx.in_flight,
                    ctx.state,
                    ctx.admin_vta,
                    did,
                    agent_name_actions::Verb::Remove(name),
                );
            }
        }
        Action::Persona(persona_action) => {
            // The pane's own reducer decides what changed and what it still
            // owes the agent; the loop only spawns what it names.
            let effect = persona_actions::apply(ctx.state, &persona_action);
            spawn_persona_effect(
                ctx.dispatch_tx,
                ctx.in_flight,
                ctx.state,
                ctx.admin_vta,
                effect,
            );
        }
        Action::VicRefresh => {
            // Off the loop: this is Tab into the VIC list, and the
            // focus change queued behind it must not wait on a vault
            // round-trip.
            spawn_vic_refresh(ctx.dispatch_tx, ctx.in_flight, ctx.state, ctx.admin_vta);
        }
        Action::VicToggleInactive => {
            ctx.state.main_page.content_panel.vta.vic_show_inactive =
                !ctx.state.main_page.content_panel.vta.vic_show_inactive;
            spawn_vic_refresh(ctx.dispatch_tx, ctx.in_flight, ctx.state, ctx.admin_vta);
        }
        Action::AddVicSubmit => {
            if let Some(vic) = vic_to_import(ctx.state) {
                spawn_vic_mutation(
                    ctx.dispatch_tx,
                    ctx.in_flight,
                    ctx.state,
                    ctx.admin_vta,
                    vic::VicVerb::Add(vic),
                );
            }
        }
        Action::VicArchive(i)
        | Action::VicUnarchive(i)
        | Action::VicRestore(i)
        | Action::DeleteVic(i)
        | Action::PurgeVic(i) => {
            if let Some(verb) = vic_lifecycle_verb(ctx.state, &action, i) {
                spawn_vic_mutation(
                    ctx.dispatch_tx,
                    ctx.in_flight,
                    ctx.state,
                    ctx.admin_vta,
                    verb,
                );
            }
        }
        Action::CreatePersonaCopy => {
            if let Some(did) = ctx
                .state
                .main_page
                .create_persona
                .as_ref()
                .and_then(|o| o.did.clone())
            {
                let copied = crate::clipboard::copy_to_clipboard(&did).is_ok();
                if let Some(overlay) = ctx.state.main_page.create_persona.as_mut() {
                    overlay.copied = copied;
                }
                let _ = ctx.state_tx.publish(ctx.state);
            }
        }
        Action::Inbox(ia) => {
            // Network inbox actions (accept/reject relationship or VRC
            // request) run off the loop (R14): the Inbox domain must be
            // free before the loop-thread pre-send work runs; the job then
            // claims it for the send, and the outcome arm applies the
            // post-send mutation. A second inbox network action while one
            // is in flight is rejected with a status. Local actions run
            // inline.
            if inbox_actions::is_network(&ia) {
                let domain = background_dispatch::DispatchDomain::Inbox;
                if ctx.in_flight.is_busy(domain) {
                    let msg = background_dispatch::InFlight::busy_message(domain);
                    inbox_busy(ctx.state, msg);
                } else if let inbox_actions::InboxDispatch::Spawn(job) = inbox_actions::dispatch(
                    ia,
                    ctx.config,
                    ctx.tdk,
                    ctx.didcomm_service,
                    ctx.state,
                    ctx.save,
                    ctx.admin_vta,
                )
                .await
                {
                    // A pre-send failure (`Handled`) recorded a status and
                    // spawned nothing.
                    background_dispatch::dispatch(job, ctx.in_flight, ctx.dispatch_tx, |msg| {
                        inbox_busy(ctx.state, msg)
                    });
                }
            } else {
                let _ = inbox_actions::dispatch(
                    ia,
                    ctx.config,
                    ctx.tdk,
                    ctx.didcomm_service,
                    ctx.state,
                    ctx.save,
                    ctx.admin_vta,
                )
                .await;
            }
        }
        // A witnessing runs as its own job in its own domain: it waits on a witness for up to two
        // minutes, which must not hold up a ping or a VRC request (`witness_actions`).
        Action::Relationship(actions::RelationshipAction::Witness {
            remote_p_did,
            witness,
            share_membership,
        }) => {
            let domain = background_dispatch::DispatchDomain::Witness;
            if ctx.in_flight.is_busy(domain) {
                let msg = background_dispatch::InFlight::busy_message(domain);
                ctx.state
                    .main_page
                    .content_panel
                    .relationships
                    .status_message = Some(Status::warning(msg));
                return Handled::Continue;
            }
            match witness_actions::prepare(
                ctx.config,
                ctx.tdk,
                ctx.didcomm_service,
                ctx.admin_vta,
                ctx.witness_router,
                ctx.dispatch_tx,
                &remote_p_did,
                &witness,
                share_membership,
            ) {
                Ok(job) => {
                    ctx.state
                        .main_page
                        .content_panel
                        .relationships
                        .status_message =
                        Some(Status::progress("Starting the witnessing…".to_string()));
                    background_dispatch::dispatch(job, ctx.in_flight, ctx.dispatch_tx, |msg| {
                        ctx.state
                            .main_page
                            .content_panel
                            .relationships
                            .status_message = Some(Status::warning(msg));
                    });
                }
                Err(reason) => {
                    ctx.state
                        .main_page
                        .content_panel
                        .relationships
                        .status_message = Some(Status::error(reason));
                }
            }
        }
        Action::Relationship(ra) => {
            // Network relationship actions (create/ping/remove/request
            // VRC) run off the loop (R14). Same pattern as Inbox: the
            // Relationship domain must be free, then prepare on-thread,
            // dispatch the I/O, apply the outcome later. `is_ping` stamps
            // `ping_sent_at` for pong-latency display.
            if relationship_actions::is_network(&ra) {
                let domain = background_dispatch::DispatchDomain::Relationship;
                if ctx.in_flight.is_busy(domain) {
                    let msg = background_dispatch::InFlight::busy_message(domain);
                    relationship_busy(ctx.state, msg);
                } else if let relationship_actions::RelationshipDispatch::Spawn { job, is_ping } =
                    relationship_actions::dispatch(
                        ra,
                        ctx.config,
                        ctx.tdk,
                        ctx.didcomm_service,
                        ctx.state,
                        ctx.save,
                        ctx.admin_vta,
                    )
                    .await
                {
                    if is_ping {
                        *ctx.ping_sent_at = Some(std::time::Instant::now());
                    }
                    background_dispatch::dispatch(job, ctx.in_flight, ctx.dispatch_tx, |msg| {
                        relationship_busy(ctx.state, msg)
                    });
                }
            } else {
                let _ = relationship_actions::dispatch(
                    ra,
                    ctx.config,
                    ctx.tdk,
                    ctx.didcomm_service,
                    ctx.state,
                    ctx.save,
                    ctx.admin_vta,
                )
                .await;
            }
        }
        Action::Credential(ca) => {
            // One of the twelve credential actions goes to the
            // network — requesting a VRC from a peer — so it is
            // resolved here and dispatched. The other eleven are
            // ctx.state or ctx.config, and the dispatcher handles them
            // inline as before.
            if let actions::CredentialAction::SubmitRequest {
                relationship_p_did,
                reason,
            } = &ca
            {
                let domain = background_dispatch::DispatchDomain::Credential;
                if ctx.in_flight.is_busy(domain) {
                    ctx.state.main_page.content_panel.credentials.status_message = Some(
                        Status::warning(background_dispatch::InFlight::busy_message(domain)),
                    );
                } else if let Some(job) = credential_actions::prepare_vrc_request(
                    ctx.config,
                    ctx.didcomm_service,
                    relationship_p_did,
                    reason.as_deref(),
                ) {
                    background_dispatch::dispatch(job, ctx.in_flight, ctx.dispatch_tx, |msg| {
                        ctx.state.main_page.content_panel.credentials.status_message =
                            Some(Status::warning(msg));
                    });
                } else {
                    ctx.state.main_page.content_panel.credentials.status_message = Some(
                        Status::warning("That relationship is no longer available.".to_string()),
                    );
                }
            } else {
                credential_actions::dispatch(ca, ctx.config, ctx.state, ctx.save);
            }
        }
        Action::Vetting(va) => vetting_actions::dispatch(ctx, va).await,
        Action::CommunityContext(action) => community_context_actions::dispatch(ctx, action),
        Action::Repos(action) => repos_actions::dispatch(ctx, action).await,
        Action::Rooms(action) => super::rooms_actions::dispatch(ctx, action).await,
        Action::Elections(action) => super::elections_actions::dispatch(ctx, action).await,
        Action::Settings(sa) => {
            match settings_actions::dispatch(
                sa,
                ctx.config,
                ctx.state,
                ctx.state_tx,
                ctx.save,
                ctx.profile,
            )
            .await
            {
                settings_actions::SettingsOutcome::Continue => {}
                settings_actions::SettingsOutcome::ExitUserInt => {
                    return Handled::ExitUserInt;
                }
                settings_actions::SettingsOutcome::ReconnectMediator => {
                    // R13 proving case: the up-to-30s mediator
                    // reconnect ran inline here before, freezing the
                    // UI (queued keys, dropped inbound events, dead
                    // `q`). Now it runs as a background task and the
                    // loop stays live.
                    //
                    // The busy-guard rejects a second reconnect while
                    // one is in flight (matching the old effectively
                    // serialised behaviour) with a visible status.
                    let domain = background_dispatch::DispatchDomain::Mediator;
                    if ctx.in_flight.is_busy(domain) {
                        let msg = background_dispatch::InFlight::busy_message(domain);
                        mediator_busy(ctx.state, msg);
                    } else {
                        // Build the new listener config on the loop
                        // thread (cheap, local: reads secrets from the
                        // TDK resolver, no network), then hand only the
                        // slow connect I/O to a background job.
                        let job = settings_actions::MediatorReconnectJob {
                            service: ctx.didcomm_service.clone(),
                            listener_id: didcomm::persona_listener_id(ctx.config.persona_did()),
                            listener: didcomm::persona_listener_config(ctx.config, ctx.tdk).await,
                        };
                        background_dispatch::dispatch(job, ctx.in_flight, ctx.dispatch_tx, |msg| {
                            mediator_busy(ctx.state, msg)
                        });
                    }
                }
            }
        }
        // ---- Listed so this match stays EXHAUSTIVE; no `_` arm ----
        //
        // The mirror of the degraded loop's listing. A silent
        // catch-all here would hide the same class of defect in the
        // other direction: an action wired into State A, or sent by
        // a screen, that this loop never services.

        // Serviced by `handle_nav_action` in the guard arm above.
        Action::MainMenuSelected(..)
        | Action::MainPanelSwitch(..)
        | Action::TextMark(..)
        | Action::DismissLoading
        | Action::CapabilitiesClose
        | Action::CapabilitiesUp
        | Action::CapabilitiesDown
        | Action::CapabilitiesDetail
        | Action::CapabilitiesToggleArm
        | Action::CapabilitiesToggleCancel
        | Action::CommunitySelect(..)
        | Action::TspSelect(..)
        | Action::CommunityConfirmDelete(..)
        | Action::CommunityCancelDelete
        | Action::CommunityConfirmLeave(..)
        | Action::CommunityCancelLeave
        | Action::CommunityConfirmWithdraw(..)
        | Action::CommunityCancelWithdraw
        | Action::CommunityConfirmSend(..)
        | Action::CommunityCancelSend
        | Action::CommunitySwitcherMove(..)
        | Action::CloseCommunitySwitcher
        | Action::DidSelect(..)
        | Action::DidConfirmDelete(..)
        | Action::DidCancelDelete
        | Action::StartCreatePersona
        | Action::CreatePersonaInput(..)
        | Action::CreatePersonaClose
        | Action::CreatePersonaBack
        | Action::CreatePersonaPathChoice(..)
        | Action::CreatePersonaMethodCycle
        | Action::CreatePersonaPathInput(..)
        | Action::AgentNameManagerInput(..)
        | Action::AgentNameManagerSelect(..)
        | Action::AgentNameManagerConfirmRemove
        | Action::AgentNameManagerCancelRemove
        | Action::AgentNameManagerClose
        | Action::VicSelect(..)
        | Action::VicConfirmDelete(..)
        | Action::VicCancelDelete
        | Action::VicConfirmPurge(..)
        | Action::VicCancelPurge
        | Action::StartAddVic
        | Action::AddVicInput(..)
        | Action::AddVicPaste(..)
        | Action::AddVicClose => {}

        // Owned by the join-flow and setup-wizard sub-loops.
        Action::ActivateMainMenu
        | Action::JoinSubmitVtc(..)
        | Action::JoinIdentitySelect(..)
        | Action::JoinNewPersonaMethodCycle
        | Action::JoinIdentityChoose
        | Action::JoinReuseConfirm
        | Action::JoinReuseCancel
        | Action::JoinInvitationSelect(..)
        | Action::JoinInvitationChoose
        | Action::JoinContextSelect(..)
        | Action::JoinContextSlug(..)
        | Action::JoinContextChoose
        | Action::JoinAnswersSelect(..)
        | Action::JoinAnswersChoose
        | Action::JoinRegistryToggle
        | Action::JoinRegistryConfirm
        | Action::JoinWalletStart
        | Action::JoinWalletSkip
        | Action::JoinVettingTake
        | Action::JoinVettingApply
        | Action::JoinVettingJoin
        | Action::JoinVettingAskAgain
        | Action::JoinVettingRow(..)
        | Action::JoinCancel
        | Action::JoinPasteVic(..)
        | Action::JoinClipboardFailed(..)
        | Action::JoinClearVic
        | Action::ImportConfig(..)
        | Action::SetUnlockCode(..)
        | Action::VtaSubmitDid(..)
        | Action::VtaStartProvision { .. }
        | Action::QuickStartDiscoverHost(..)
        | Action::QuickStartProvision(..)
        | Action::RecoverPlanContext
        | Action::SetupCompleted(..) => {}
        #[cfg(feature = "openpgp-card")]
        Action::GetTokens
        | Action::SetAdminPin(..)
        | Action::SetTouchPolicy(..)
        | Action::SetTokenName(..)
        | Action::FactoryReset(..)
        | Action::TokenWriteKeys(..) => {}

        // Owned by the loop: `Exit` signals the terminator and
        // break with its outcome type, and the two `StartJoin` verbs open the
        // join the loop then drives (`join_flow::JoinDriver`).
        // Listed so the match stays exhaustive — the guarantee is that a NEW
        // variant cannot be added without a decision here, and these already
        // have one.
        Action::Exit | Action::StartJoin | Action::StartJoinFor(..) => {
            debug_assert!(false, "handled by the loop, not the handler");
        }
    }
    Handled::Continue
}

/// `Action::AssertPersonhood`: answer the live personhood challenge.
///
/// `witnessed` is the witness credentials the member chose for this assertion, by session id.
/// `None` asks: when the persona holds any, the picker opens with **none** chosen and nothing is
/// sent; when it holds none, the assertion goes without. A VWC tells the community that a
/// relationship exists and which witness attested it, so none goes unless chosen.
async fn assert_personhood(ctx: &mut ActionCtx<'_>, witnessed: Option<Vec<String>>) -> Handled {
    // The challenge names its own membership, so the target comes from
    // the challenge rather than from whichever row is highlighted.
    let challenge = ctx
        .state
        .main_page
        .content_panel
        .communities
        .personhood_challenge
        .clone();
    let Some(challenge) = challenge else {
        ctx.state
            .main_page
            .content_panel
            .communities
            .personhood_evidence = None;
        ctx.state.main_page.content_panel.communities.status_message = Some(Status::warning(
            "No personhood challenge in hand — ask for one first.".to_string(),
        ));
        return Handled::Continue;
    };
    if !challenge.is_live(SystemTime::now()) {
        // Drop it rather than send: the community would refuse it, and
        // leaving a dead challenge on screen invites a second attempt
        // that fails the same way.
        let comms = &mut ctx.state.main_page.content_panel.communities;
        comms.personhood_challenge = None;
        comms.personhood_evidence = None;
        comms.status_message = Some(Status::warning(
            "That personhood challenge expired — ask for a fresh one.".to_string(),
        ));
        return Handled::Continue;
    }

    let selected = match witnessed {
        Some(selected) => selected,
        None => {
            let choices = witness_actions::witness_choices(ctx.config, challenge.persona);
            if !choices.is_empty() {
                ctx.state
                    .main_page
                    .content_panel
                    .communities
                    .personhood_evidence = Some(witness_actions::evidence_view(choices));
                return Handled::Continue;
            }
            Vec::new()
        }
    };
    if selected.len() > openvtc_core::witness::MAX_OUTCOME_EVIDENCE {
        if let Some(view) = ctx
            .state
            .main_page
            .content_panel
            .communities
            .personhood_evidence
            .as_mut()
        {
            view.confirm_all = false;
            view.notice = Some(witness_actions::too_many_witness_credentials());
        }
        return Handled::Continue;
    }
    ctx.state
        .main_page
        .content_panel
        .communities
        .personhood_evidence = None;

    // Present the credentials this community itself issued to this
    // membership and let its policy choose among them. A client-side
    // filter would have to guess at a policy it cannot read, and
    // guessing wrong means withholding the very credential that would
    // have satisfied it — the identity-verification endorsement an
    // administrator issued after vetting the member in person.
    //
    // Scoped to this membership rather than the whole wallet: another
    // community's credentials are not evidence here, and sending them
    // would disclose one community's membership to another.
    let mut credentials: Vec<serde_json::Value> = ctx
        .config
        .account
        .membership(&challenge.vtc_did, challenge.persona)
        .map(|m| m.credentials.values().cloned().collect())
        .unwrap_or_default();
    // And exactly the witness credentials chosen, each with its session's outcome evidence.
    // Only this persona's: another persona's relationships are not this member's evidence here.
    let (vwcs, outcome_evidence) = openvtc_core::witness::personhood_evidence(
        witness_actions::persona_witnessings(ctx.config, challenge.persona),
        &selected,
    );
    credentials.extend(vwcs);

    match (
        capability_sender(ctx.config, ctx.tdk, challenge.persona),
        ctx.config
            .get_persona_keys_for(challenge.persona, ctx.tdk)
            .await,
    ) {
        (Some((atm, profile, member_did, mediator)), Ok(keys)) => spawn_community_job(
            ctx.dispatch_tx,
            ctx.in_flight,
            ctx.state,
            community_actions::CommunityJob {
                atm,
                profile,
                member_did,
                mediator,
                over_tsp: ctx
                    .config
                    .account
                    .membership(&challenge.vtc_did, challenge.persona)
                    .is_some_and(|c| c.joined_over_tsp()),
                vtc_did: challenge.vtc_did.clone(),
                persona: challenge.persona,
                verb: community_actions::Verb::AssertPersonhood {
                    signing_secret: Box::new(keys.authentication.secret.clone()),
                    challenge_id: challenge.challenge_id,
                    credentials,
                    outcome_evidence,
                },
            },
        ),
        (_, Err(e)) => {
            ctx.state.main_page.content_panel.communities.status_message = Some(Status::error(
                format!("Couldn't sign the personhood presentation: {e}"),
            ));
        }
        (None, _) => {
            ctx.state.main_page.content_panel.communities.status_message = Some(Status::error(
                messaging_unavailable(&ctx.state.connection, "cannot assert"),
            ));
        }
    }
    Handled::Continue
}

/// Why a network action cannot run now: messaging is down. Says which class
/// of failure it is and what to do — not only *what* could not be done
/// (#585, R6.4).
fn messaging_unavailable(
    connection: &crate::state_handler::state::ConnectionState,
    what: &str,
) -> String {
    match &connection.status {
        crate::state_handler::state::MediatorStatus::Failed(failure) => format!(
            "Messaging unavailable ({}) — {what} right now. {} Help / Status: r retries.",
            failure.short(),
            failure.class.remedy()
        ),
        _ => format!(
            "Messaging unavailable — {what} right now: messaging is not running. Help / Status \
             shows its state."
        ),
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use crate::state_handler::dispatch_util::{test_config, test_tdk};
    use crate::state_handler::main_page::content::ManagedDid;
    use std::time::{Duration, SystemTime};
    use tokio::sync::mpsc;

    /// Everything the handler needs, owned by the test so it can be borrowed
    /// into an `ActionCtx` per call.
    struct Harness {
        state: State,
        config: Box<Config>,
        save: SaveScheduler,
        in_flight: InFlight,
        dispatch_tx: mpsc::UnboundedSender<DispatchOutcome>,
        dispatch_rx: mpsc::UnboundedReceiver<DispatchOutcome>,
        tdk: TDK,
        admin_vta: Option<vta_sdk::client::VtaClient>,
        didcomm_service: Messaging,
        session_manager: SessionManager,
        ping_sent_at: Option<std::time::Instant>,
        state_tx: watch::Sender<std::sync::Arc<State>>,
        witness_router: openvtc_core::witness::ReplyRouter,
        pending_replies: openvtc_core::pending_replies::PendingReplies,
    }

    impl Harness {
        /// `with_session` decides whether the account has a live admin VTA
        /// session. The client points at an address nothing is listening on:
        /// these tests assert what the handler *dispatches*, not what a VTA
        /// answers, and a job that fails against a dead URL asserts the same
        /// thing as one that succeeds.
        async fn new(with_session: bool) -> Self {
            let (dispatch_tx, dispatch_rx) = mpsc::unbounded_channel();
            let (state_tx, _state_rx) = watch::channel(std::sync::Arc::new(State::default()));
            let (event_tx, _event_rx) = mpsc::unbounded_channel();
            Self {
                state: State::default(),
                config: Box::new(test_config()),
                save: SaveScheduler::new("test"),
                in_flight: InFlight::default(),
                dispatch_tx,
                dispatch_rx,
                tdk: test_tdk().await,
                admin_vta: with_session
                    .then(|| vta_sdk::client::VtaClient::new("http://127.0.0.1:1")),
                didcomm_service: openvtc_core::didcomm::start_empty_service(
                    event_tx,
                    tokio_util::sync::CancellationToken::new(),
                ),
                session_manager: SessionManager::default(),
                ping_sent_at: None,
                state_tx,
                witness_router: openvtc_core::witness::ReplyRouter::default(),
                pending_replies: Default::default(),
            }
        }

        async fn handle(&mut self, action: Action) -> Handled {
            let mut ctx = ActionCtx {
                state: &mut self.state,
                config: &mut self.config,
                save: &mut self.save,
                in_flight: &mut self.in_flight,
                dispatch_tx: &self.dispatch_tx,
                tdk: &self.tdk,
                admin_vta: self.admin_vta.as_ref(),
                didcomm_service: &self.didcomm_service,
                session_manager: &mut self.session_manager,
                ping_sent_at: &mut self.ping_sent_at,
                state_tx: &self.state_tx,
                profile: "test",
                witness_router: &self.witness_router,
                pending_replies: &mut self.pending_replies,
            };
            handle_action(&mut ctx, action).await
        }

        fn with_persona(&mut self) {
            self.state.main_page.content_panel.identity.personas = vec![ManagedDid {
                did: "did:webvh:QmScidPersona:example.com:alice".into(),
                did_locator: None,
                agent_name: None,
                label: "Alice".into(),
                bound_communities: 0,
                is_active: true,
            }]
            .into();
        }
    }

    /// `g` on a selected persona must actually dispatch.
    ///
    /// A silently dropped action shows only as a key that does nothing (#235).
    /// This asserts that the action claimed its domain, so something is
    /// running — not that a VTA answered.
    #[tokio::test]
    async fn opening_the_agent_name_manager_dispatches() {
        let mut h = Harness::new(true).await;
        h.with_persona();

        h.handle(Action::StartAgentNameManager(0)).await;

        assert!(
            h.in_flight
                .is_busy(background_dispatch::DispatchDomain::AgentNameManage),
            "the verb must be in flight, not silently dropped"
        );
        assert!(
            h.state.main_page.agent_names.is_some(),
            "the overlay opened"
        );
    }

    /// The same key with nothing selected says so instead of doing nothing.
    #[tokio::test]
    async fn opening_it_with_no_persona_explains_itself() {
        let mut h = Harness::new(true).await;

        h.handle(Action::StartAgentNameManager(0)).await;

        assert!(
            !h.in_flight
                .is_busy(background_dispatch::DispatchDomain::AgentNameManage),
            "nothing to act on, so nothing dispatched"
        );
        assert!(
            h.state
                .main_page
                .activity_log
                .iter()
                .any(|e| e.summary.contains("No persona selected")),
            "a key that does nothing must say why"
        );
    }

    /// Without an admin session the overlay reports it rather than spinning on
    /// a query that was never sent.
    #[tokio::test]
    async fn opening_it_without_a_session_reports_that() {
        let mut h = Harness::new(false).await;
        h.with_persona();

        h.handle(Action::StartAgentNameManager(0)).await;

        let overlay = h.state.main_page.agent_names.as_ref().expect("overlay");
        assert!(
            overlay
                .message
                .as_deref()
                .is_some_and(|m| m.contains("VTA session unavailable")),
            "{:?}",
            overlay.message
        );
        assert!(
            !h.in_flight
                .is_busy(background_dispatch::DispatchDomain::AgentNameManage)
        );
    }

    /// A second verb while one is in flight is refused with a message, not
    /// queued blind and not silently dropped.
    #[tokio::test]
    async fn a_second_verb_while_one_runs_is_refused_out_loud() {
        let mut h = Harness::new(true).await;
        h.with_persona();

        h.handle(Action::StartAgentNameManager(0)).await;
        // Whatever the first one did to the overlay, clear the status so the
        // assertion below cannot pass on a leftover.
        if let Some(o) = h.state.main_page.agent_names.as_mut() {
            o.message = None;
        }
        h.handle(Action::StartAgentNameManager(0)).await;

        let overlay = h.state.main_page.agent_names.as_ref().expect("overlay");
        assert!(
            overlay
                .message
                .as_deref()
                .is_some_and(|m| m.contains("already in progress")),
            "{:?}",
            overlay.message
        );
    }

    /// Tab into the VIC list with no session must not leave the panel claiming
    /// a query is running.
    #[tokio::test]
    async fn refreshing_vics_without_a_session_clears_the_loading_flag() {
        let mut h = Harness::new(false).await;
        h.state.main_page.content_panel.vta.vic_loading = true;

        h.handle(Action::VicRefresh).await;

        assert!(!h.state.main_page.content_panel.vta.vic_loading);
        assert!(
            !h.in_flight
                .is_busy(background_dispatch::DispatchDomain::Vic)
        );
    }

    /// …and with one, it dispatches.
    #[tokio::test]
    async fn refreshing_vics_dispatches() {
        let mut h = Harness::new(true).await;

        h.handle(Action::VicRefresh).await;

        assert!(
            h.in_flight
                .is_busy(background_dispatch::DispatchDomain::Vic)
        );
        assert!(h.state.main_page.content_panel.vta.vic_loading);
    }

    /// Pure navigation still routes through the shared reducer from here.
    #[tokio::test]
    async fn navigation_still_goes_through_the_shared_reducer() {
        let mut h = Harness::new(false).await;

        h.handle(Action::DismissLoading).await;

        assert!(matches!(h.state.active_page, state::ActivePage::Main));
    }

    /// The handler never breaks the loop itself; a wipe confirmation is
    /// reported so the loop can terminate. Ordinary actions report `Continue`.
    #[tokio::test]
    async fn an_ordinary_action_continues() {
        let mut h = Harness::new(false).await;
        assert!(matches!(
            h.handle(Action::VicToggleInactive).await,
            Handled::Continue
        ));
    }

    /// Nothing is dispatched without being claimed: a domain that is busy has a
    /// job behind it, so the channel is the audit trail.
    #[tokio::test]
    async fn a_claimed_domain_has_a_job_behind_it() {
        let mut h = Harness::new(true).await;
        h.handle(Action::VicRefresh).await;

        assert!(
            h.in_flight
                .is_busy(background_dispatch::DispatchDomain::Vic)
        );
        // The job runs against a dead address, so it completes with an error —
        // what matters is that an outcome arrives at all, which is what proves
        // the spawn happened rather than the arm returning quietly.
        let outcome =
            tokio::time::timeout(std::time::Duration::from_secs(30), h.dispatch_rx.recv()).await;
        assert!(outcome.is_ok(), "a spawned job must deliver an outcome");
    }

    // ── Community contexts ──────────────────────────────────────────────

    use crate::state_handler::actions::CommunityContextAction;
    use crate::state_handler::main_page::content::{
        ContextDeletePhase, ContextDeleteView, GrantForm, GrantListing,
    };
    use openvtc_core::config::account::{
        CommunityRecord, CommunityStatus, PersonaId, PersonaRecord,
    };
    use openvtc_core::config::community_context::ContextDeletionPreview;

    const VTC: &str = "did:webvh:QmScid:example.com:acme";

    /// One membership of the account, in `context`, with `status`.
    fn membership(h: &mut Harness, context: &str, status: CommunityStatus) -> PersonaId {
        h.config.account.top_context_id = "openvtc".into();
        let persona = PersonaId::new();
        let mut record = CommunityRecord::new_pending(
            VTC.into(),
            None,
            context.into(),
            persona,
            uuid::Uuid::new_v4(),
            SystemTime::now(),
        );
        record.status = status;
        h.config.account.add_membership(record);
        persona
    }

    fn community_access_busy(h: &Harness) -> bool {
        h.in_flight
            .is_busy(background_dispatch::DispatchDomain::CommunityAccess)
    }

    fn status(h: &Harness) -> String {
        h.state
            .main_page
            .content_panel
            .communities
            .status_message
            .clone()
            .map(|s| s.text)
            .unwrap_or_default()
    }

    /// The persona the membership joined as, minted into its context.
    fn persona_in_context(h: &mut Harness, persona: PersonaId) {
        h.config.account.personas.insert(
            persona,
            PersonaRecord {
                extra: serde_json::Map::new(),
                persona_id: persona,
                did: "did:webvh:scid:example.com:kernel".into(),
                did_document: None,
                did_locator: None,
                key_refs: vec![],
                mediator_did: None,
                origin_context_id: "openvtc/acme".into(),
                created_at: SystemTime::now(),
                label: Some("Kernel me".into()),
            },
        );
    }

    /// When the finished membership is its persona's only use, the preview is
    /// asked for with the persona marked to go too.
    #[tokio::test]
    async fn a_persona_whose_only_use_is_the_finished_membership_goes_with_the_context() {
        let mut h = Harness::new(true).await;
        let persona = membership(&mut h, "openvtc/acme", CommunityStatus::Left);
        persona_in_context(&mut h, persona);

        h.handle(Action::CommunityContext(
            CommunityContextAction::DeleteStart(0),
        ))
        .await;

        assert!(community_access_busy(&h), "the preview is in flight");
        let view = h
            .state
            .main_page
            .content_panel
            .communities
            .context_delete
            .clone()
            .expect("the deletion view is open");
        let taken = view
            .takes_persona
            .expect("the persona goes with the context");
        assert_eq!(taken.persona, persona);
        assert_eq!(taken.did, "did:webvh:scid:example.com:kernel");
    }

    /// A persona used by anything else — here another membership, and being
    /// the active persona — keeps its context: refused before the VTA is asked,
    /// naming the persona and the use.
    #[tokio::test]
    async fn a_persona_used_elsewhere_keeps_its_context() {
        let mut h = Harness::new(true).await;
        let persona = membership(&mut h, "openvtc/acme", CommunityStatus::Left);
        persona_in_context(&mut h, persona);
        let mut other = CommunityRecord::new_pending(
            "did:webvh:QmScid:example.com:other".into(),
            Some("Other".into()),
            "openvtc/other".into(),
            persona,
            uuid::Uuid::new_v4(),
            SystemTime::now(),
        );
        other.status = CommunityStatus::Removed;
        h.config.account.add_membership(other);
        let acme = h
            .config
            .account
            .communities_for_display(false)
            .iter()
            .position(|m| m.vtc_did == VTC)
            .unwrap();

        h.handle(Action::CommunityContext(
            CommunityContextAction::DeleteStart(acme),
        ))
        .await;
        assert!(!community_access_busy(&h), "nothing may be sent to the VTA");
        assert!(
            h.state
                .main_page
                .content_panel
                .communities
                .context_delete
                .is_none()
        );
        assert!(
            status(&h).contains("Kernel me") && status(&h).contains("Other"),
            "{}",
            status(&h)
        );

        h.config
            .account
            .delete_membership("did:webvh:QmScid:example.com:other", persona)
            .unwrap();
        h.config.set_active_persona(Some(persona));
        h.handle(Action::CommunityContext(
            CommunityContextAction::DeleteStart(0),
        ))
        .await;
        assert!(!community_access_busy(&h));
        assert!(status(&h).contains("active persona"), "{}", status(&h));
    }

    #[tokio::test]
    async fn an_unused_context_is_previewed_before_anything_else() {
        let mut h = Harness::new(true).await;
        membership(&mut h, "openvtc/acme", CommunityStatus::Left);

        h.handle(Action::CommunityContext(
            CommunityContextAction::DeleteStart(0),
        ))
        .await;

        assert!(community_access_busy(&h), "the preview is in flight");
        let view = h
            .state
            .main_page
            .content_panel
            .communities
            .context_delete
            .clone()
            .expect("the deletion view is open");
        assert_eq!(view.context_id, "openvtc/acme");
        assert!(matches!(view.phase, ContextDeletePhase::Previewing));
    }

    /// The delete runs only on the exact word, and only if nothing started
    /// using the context while the preview was on screen.
    #[tokio::test]
    async fn a_delete_needs_the_word_and_a_fresh_check() {
        let mut h = Harness::new(true).await;
        let persona = membership(&mut h, "openvtc/acme", CommunityStatus::Left);
        let open = |typed: &str| ContextDeleteView {
            vtc_did: VTC.into(),
            persona,
            community: "Acme".into(),
            context_id: "openvtc/acme".into(),
            takes_persona: None,
            phase: ContextDeletePhase::Ready(ContextDeletionPreview::default()),
            typed: typed.into(),
        };
        let confirm = Action::CommunityContext;

        h.state.main_page.content_panel.communities.context_delete = Some(open("delete"));
        h.handle(confirm(CommunityContextAction::DeleteConfirm))
            .await;
        assert!(!community_access_busy(&h));
        assert!(status(&h).contains("Type DELETE"), "{}", status(&h));

        // The community was rejoined meanwhile: the membership is live again.
        h.config
            .account
            .membership_mut(VTC, persona)
            .unwrap()
            .status = CommunityStatus::Active;
        h.state.main_page.content_panel.communities.context_delete = Some(open("DELETE"));
        h.handle(confirm(CommunityContextAction::DeleteConfirm))
            .await;
        assert!(!community_access_busy(&h));
        assert!(
            h.state
                .main_page
                .content_panel
                .communities
                .context_delete
                .is_none()
        );
        assert!(status(&h).contains("Leave the community"), "{}", status(&h));

        h.config
            .account
            .membership_mut(VTC, persona)
            .unwrap()
            .status = CommunityStatus::Left;
        h.state.main_page.content_panel.communities.context_delete = Some(open("DELETE"));
        h.handle(confirm(CommunityContextAction::DeleteConfirm))
            .await;
        assert!(community_access_busy(&h), "the delete is in flight");
        assert!(matches!(
            h.state
                .main_page
                .content_panel
                .communities
                .context_delete
                .as_ref()
                .map(|v| &v.phase),
            Some(ContextDeletePhase::Deleting)
        ));
    }

    #[tokio::test]
    async fn device_access_is_never_scoped_to_the_top_context() {
        let mut h = Harness::new(true).await;
        membership(&mut h, "openvtc", CommunityStatus::Active);

        h.handle(Action::CommunityContext(
            CommunityContextAction::DevicesOpen(0),
        ))
        .await;

        assert!(
            h.state
                .main_page
                .content_panel
                .communities
                .device_access
                .is_none()
        );
        assert!(!community_access_busy(&h));
        assert!(status(&h).contains("top context"), "{}", status(&h));
    }

    /// Opening device access reads the grants; a pasted DID that is not a
    /// device key is caught before a grant is attempted.
    #[tokio::test]
    async fn device_access_reads_grants_and_checks_the_did_first() {
        let mut h = Harness::new(true).await;
        membership(&mut h, "openvtc/acme", CommunityStatus::Active);

        h.handle(Action::CommunityContext(
            CommunityContextAction::DevicesOpen(0),
        ))
        .await;
        assert!(community_access_busy(&h), "the listing is in flight");
        let communities = &h.state.main_page.content_panel.communities;
        assert!(
            communities
                .device_access
                .as_ref()
                .is_some_and(|v| v.can_grant && v.busy)
        );
        assert!(matches!(
            communities.device_grants.get("openvtc/acme"),
            Some(GrantListing::Loading)
        ));

        h.in_flight
            .finish(background_dispatch::DispatchDomain::CommunityAccess);
        if let Some(view) = h
            .state
            .main_page
            .content_panel
            .communities
            .device_access
            .as_mut()
        {
            view.busy = false;
            view.form = Some(GrantForm {
                did: "did:webvh:scid:example.com:not-a-device".into(),
                ..GrantForm::default()
            });
        }
        h.handle(Action::CommunityContext(
            CommunityContextAction::GrantSubmit,
        ))
        .await;
        assert!(!community_access_busy(&h), "nothing is granted");
        let view = h
            .state
            .main_page
            .content_panel
            .communities
            .device_access
            .clone()
            .unwrap();
        assert!(
            view.message
                .map(|s| s.text)
                .unwrap_or_default()
                .contains("did:key")
        );
        assert!(view.form.is_some(), "the form stays open to fix the DID");
    }

    /// This harness has no persona keys or messaging, so an assertion that got as far as
    /// sending stops there, saying so.
    fn went_on_to_send(status: Option<&str>) -> bool {
        status.is_some_and(|s| {
            s.starts_with("Couldn't sign the personhood presentation")
                || s.starts_with("Messaging unavailable")
        })
    }

    /// A live personhood challenge for `persona`, and one witnessed relationship of it.
    fn with_witnessed_persona(h: &mut Harness, persona: openvtc_core::config::account::PersonaId) {
        use openvtc_core::relationships::{Relationship, RelationshipState};
        use openvtc_core::witness::{WitnessRecord, Witnessed};
        h.state
            .main_page
            .content_panel
            .communities
            .personhood_challenge = Some(
            crate::state_handler::main_page::content::PersonhoodChallengeView {
                vtc_did: "did:webvh:QmScidVtc:community.example".into(),
                challenger: "did:webvh:QmScidVtc:community.example".into(),
                persona,
                challenge_id: uuid::Uuid::new_v4(),
                match_code: "ABCD-EFGH".into(),
                expires_at: SystemTime::now() + Duration::from_mins(10),
            },
        );
        let bob = std::sync::Arc::new("did:webvh:QmScidBob:example.com:bob".to_string());
        h.config.private.relationships.relationships.insert(
            bob.clone(),
            Relationship {
                task_id: std::sync::Arc::new("urn:uuid:t".into()),
                our_did: std::sync::Arc::new("did:peer:2.Vz6MkOurs".into()),
                remote_p_did: bob.clone(),
                remote_did: std::sync::Arc::new("did:peer:2.Vz6MkTheirs".into()),
                created: SystemTime::now(),
                state: RelationshipState::Established,
                our_persona: Some(persona),
                needs_reestablishment: false,
            },
        );
        h.config.private.witnessings.push(WitnessRecord {
            remote_p_did: bob.to_string(),
            relationship_did: "did:peer:2.Vz6MkOurs".into(),
            witnessed_at: SystemTime::now(),
            witnessed: Witnessed {
                session_id: "urn:uuid:session-1".into(),
                credential_id: "vwc-1".into(),
                witness: "did:key:z6MkWitness".into(),
                vwc_digest_multibase: "zDigest".into(),
                evidence: serde_json::json!({
                    "session": {}, "outcome": { "payload": { "vwc": { "id": "urn:vwc" } } }
                }),
            },
        });
    }

    /// Asserting personhood with witnessed relationships asks first, with none chosen, and sends
    /// nothing until the member answers; "include all" does nothing unless asked for and
    /// confirmed; a submitted choice closes the picker and goes on to send.
    #[tokio::test]
    async fn personhood_asks_which_witness_credentials_to_present() {
        let mut h = Harness::new(false).await;
        let persona = openvtc_core::config::account::PersonaId::new();
        with_witnessed_persona(&mut h, persona);

        h.handle(Action::AssertPersonhood { witnessed: None }).await;
        let view = h
            .state
            .main_page
            .content_panel
            .communities
            .personhood_evidence
            .clone()
            .expect("the picker opens");
        assert_eq!(view.choices.len(), 1);
        assert_eq!(view.choices[0].digest, "zDigest");
        assert!(view.selected().is_empty(), "nothing chosen by default");
        assert!(
            h.dispatch_rx.try_recv().is_err(),
            "nothing is sent while asking"
        );

        // An unarmed "include all" confirmation is inert.
        h.handle(Action::PersonhoodEvidence(
            crate::state_handler::actions::PersonhoodEvidenceAction::ConfirmIncludeAll,
        ))
        .await;
        assert!(
            h.state
                .main_page
                .content_panel
                .communities
                .personhood_evidence
                .is_some(),
            "still asking"
        );

        h.handle(Action::AssertPersonhood {
            witnessed: Some(Vec::new()),
        })
        .await;
        let comms = &h.state.main_page.content_panel.communities;
        assert!(comms.personhood_evidence.is_none(), "answered");
        assert!(
            went_on_to_send(comms.status_message.as_ref().map(|s| s.text.as_str())),
            "and it went on to send: {:?}",
            comms.status_message
        );
    }

    /// A persona with no witnessed relationship is not asked anything.
    #[tokio::test]
    async fn personhood_without_witnessings_asks_nothing() {
        let mut h = Harness::new(false).await;
        let persona = openvtc_core::config::account::PersonaId::new();
        with_witnessed_persona(&mut h, persona);
        h.config.private.witnessings = Default::default();

        h.handle(Action::AssertPersonhood { witnessed: None }).await;
        let comms = &h.state.main_page.content_panel.communities;
        assert!(comms.personhood_evidence.is_none());
        assert!(
            went_on_to_send(comms.status_message.as_ref().map(|s| s.text.as_str())),
            "{:?}",
            comms.status_message
        );
    }

    // ---- Claim first, prepare second ----
    //
    // A network action whose preparation changes state checks its domain is
    // free before preparing, and its job claims the domain only when it is
    // dispatched. A refused preparation therefore leaves the domain free, and a
    // busy domain is refused before anything is prepared.

    use background_dispatch::DispatchDomain;

    /// A busy Inbox is refused out loud, and the running job keeps its claim.
    #[tokio::test]
    async fn a_busy_inbox_refuses_before_preparing() {
        let mut h = Harness::new(false).await;
        assert!(h.in_flight.try_begin(DispatchDomain::Inbox));

        h.handle(Action::Inbox(actions::InboxAction::RejectRelationship {
            task_id: "missing".into(),
            reason: None,
        }))
        .await;

        assert!(h.in_flight.is_busy(DispatchDomain::Inbox));
        let status = h
            .state
            .main_page
            .content_panel
            .inbox
            .status_message
            .as_ref();
        assert_eq!(
            status.map(|s| s.text.as_str()),
            Some(InFlight::busy_message(DispatchDomain::Inbox).as_str())
        );
        assert!(h.dispatch_rx.try_recv().is_err(), "nothing was spawned");
    }

    /// An Inbox action whose preparation fails spawns nothing and leaves the
    /// domain free for the next one.
    #[tokio::test]
    async fn a_refused_inbox_preparation_claims_nothing() {
        let mut h = Harness::new(false).await;

        h.handle(Action::Inbox(actions::InboxAction::RejectRelationship {
            task_id: "missing".into(),
            reason: None,
        }))
        .await;

        assert!(!h.in_flight.is_busy(DispatchDomain::Inbox));
        assert!(h.dispatch_rx.try_recv().is_err(), "nothing was spawned");
    }

    /// A VRC request to a relationship that is gone claims nothing and says so;
    /// with the domain busy it is refused with the busy message instead.
    #[tokio::test]
    async fn a_vrc_request_claims_only_when_it_is_sent() {
        let request = || {
            Action::Credential(actions::CredentialAction::SubmitRequest {
                relationship_p_did: "did:example:gone".into(),
                reason: None,
            })
        };
        let mut h = Harness::new(false).await;
        h.handle(request()).await;
        assert!(!h.in_flight.is_busy(DispatchDomain::Credential));
        assert!(
            h.state
                .main_page
                .content_panel
                .credentials
                .status_message
                .as_ref()
                .is_some_and(|s| s.text.contains("no longer available"))
        );

        let mut h = Harness::new(false).await;
        assert!(h.in_flight.try_begin(DispatchDomain::Credential));
        h.handle(request()).await;
        assert_eq!(
            h.state
                .main_page
                .content_panel
                .credentials
                .status_message
                .as_ref()
                .map(|s| s.text.as_str()),
            Some(InFlight::busy_message(DispatchDomain::Credential).as_str())
        );
    }

    /// Removing an identity the guards refuse claims nothing.
    #[tokio::test]
    async fn a_refused_identity_removal_claims_nothing() {
        let mut h = Harness::new(true).await;

        h.handle(Action::DeleteDid(7)).await;

        assert!(!h.in_flight.is_busy(DispatchDomain::Did));
        assert!(h.dispatch_rx.try_recv().is_err(), "nothing was spawned");
    }

    /// A reconnect claims the mediator domain through its job; a second one
    /// while it runs is refused and leaves the header connecting.
    #[tokio::test]
    async fn a_mediator_reconnect_is_a_claimed_job() {
        let mut h = Harness::new(false).await;
        h.handle(Action::Settings(actions::SettingsAction::ReconnectMediator))
            .await;
        assert!(h.in_flight.is_busy(DispatchDomain::Mediator));

        h.handle(Action::Settings(actions::SettingsAction::ReconnectMediator))
            .await;
        assert!(matches!(
            h.state.connection.status,
            state::MediatorStatus::Connecting
        ));
        let busy = InFlight::busy_message(DispatchDomain::Mediator);
        assert!(
            h.state
                .main_page
                .activity_log
                .iter()
                .any(|e| e.summary.contains(&busy)),
            "the refusal is logged"
        );
    }

    /// A vetting job a person starts claims the vetting domain when it is
    /// dispatched; with the domain busy it is refused before anything changes.
    #[tokio::test]
    async fn a_vetting_job_claims_its_domain_when_dispatched() {
        use crate::state_handler::main_page::content::VettingMode;
        let choose_new_face = |h: &mut Harness| {
            h.state.main_page.content_panel.vetting.mode = VettingMode::ChooseFace {
                application_id: "app-1".into(),
                faces: Vec::new(),
                index: 0,
                required: Vec::new(),
            };
        };

        let mut h = Harness::new(true).await;
        choose_new_face(&mut h);
        h.handle(Action::Vetting(actions::VettingAction::Submit))
            .await;
        assert!(h.in_flight.is_busy(DispatchDomain::Vetting));

        let mut h = Harness::new(true).await;
        choose_new_face(&mut h);
        assert!(h.in_flight.try_begin(DispatchDomain::Vetting));
        h.handle(Action::Vetting(actions::VettingAction::Submit))
            .await;
        let v = &h.state.main_page.content_panel.vetting;
        assert_eq!(
            v.status_message.as_ref().map(|s| s.text.as_str()),
            Some(InFlight::busy_message(DispatchDomain::Vetting).as_str())
        );
        assert!(h.dispatch_rx.try_recv().is_err(), "nothing was spawned");
    }
}
