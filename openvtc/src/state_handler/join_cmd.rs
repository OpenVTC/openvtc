//! `openvtc community join` — join a community without the TUI.
//!
//! Covers the two ways in that need no questions answered: presenting an
//! invitation, or sending an open request. The submit mirrors
//! the TUI's join launch (`join_flow::driver`) for an existing persona; the wait reuses
//! core's inbound dispatch and join status poll, so a verdict is applied exactly
//! as the runtime loop would apply it.

use std::time::Duration;

use affinidi_tdk::TDK;
use affinidi_tdk::didcomm::Message;
use anyhow::{Context, Result, anyhow, bail};
use chrono::Utc;
use clap::{Arg, ArgAction, ArgGroup, ArgMatches, Command};
use console::Term;
use dialoguer::{Confirm, theme::ColorfulTheme};
use openvtc_core::config::{
    Config, PeerTransports, PersonaDIDKeys,
    account::{CommunityStatus, PersonaId},
    community_context,
};
use openvtc_core::didcomm::{DIDCommEvent, Messaging, MessagingTransport};
use openvtc_core::logs::LogFamily;
use openvtc_core::messaging::SeenMessages;
use openvtc_core::pending_replies::PendingReplies;
use openvtc_core::vetting::disclosure::{Describe, DirectoryStatement};
use openvtc_core::vetting::protocol::JoinProtocol;
use serde_json::Value;
use tokio::sync::mpsc::UnboundedReceiver;
use tracing::{debug, warn};
use vta_sdk::client::VtaClient;
use vta_sdk::protocols::did_management::create::WebvhPathMode;

use crate::headless::{self, Admin, progress, save, step};

use super::main_page::{sanitize_display, shorten_did};
use super::setup_sequence::vta::PathTaken;
use super::{DeferredLoad, create_persona};

/// Bound on resolving the community's DID (same as the TUI's).
/// How long the submit waits for the persona's mediator socket.
const PERSONA_CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
/// First status poll after the submit, then how often the pacer is asked.
const POLL_FIRST: Duration = Duration::from_secs(30);
const POLL_EVERY: Duration = Duration::from_secs(20);
/// Label for a persona created when the account has none.
const DEFAULT_PERSONA_LABEL: &str = "member";
/// The options that label a persona this join creates; one at most.
const CREATED_PERSONA: &str = "created-persona";

/// The `community join` subcommand's definition.
pub fn command() -> Command {
    Command::new("join")
        .about("Join a community without the TUI, then wait for the verdict")
        .long_about(
            "Send a join request to a community and wait, headless, for an \
             administrator's verdict.\n\n\
             With --invitation (before or after `join`) the invitation credential \
             (VIC) is presented; without one this is an open request the community's moderators decide. The \
             persona is --persona, else the only persona in the account, else a new \
             one. --new-persona always creates one; --persona-name names the one \
             created only when the account has none, and is ignored otherwise. A \
             created persona is at --persona-path when given, or with \
             --persona-path-from-name at a path made from its label: lowercased, \
             other characters turned into `-`, then `-2` to `-5` appended in turn \
             if the hosting server says the path is taken. On admission the membership credentials \
             are stored and the account saved. A community that publishes what its \
             member directory shows about members has it printed first; the request \
             is only sent once that statement is accepted: by answering the question \
             asked on the terminal, or, with no terminal or to skip the question, \
             with --accept-directory naming the statement's digest. With --terse the \
             terminal is asked one line instead, which offers the statement. \
             Exits non-zero on rejection, timeout or any failure.",
        )
        .args([
            Arg::new("vtc")
                .required(true)
                .value_name("COMMUNITY_DID")
                .help("The community's DID"),
            Arg::new("persona")
                .long("persona")
                .value_name("NAME")
                .conflicts_with("new-persona")
                .help("Join as this persona: its DID, label or agent name"),
            Arg::new("new-persona")
                .long("new-persona")
                .value_name("NAME")
                .help("Create a new persona with this label and join as it"),
            Arg::new("persona-name")
                .long("persona-name")
                .value_name("NAME")
                .conflicts_with("persona")
                .help(
                    "Label for the persona if this join has to create one; ignored when \
                     the account already has a persona",
                ),
            Arg::new("persona-path")
                .long("persona-path")
                .value_name("PATH")
                .requires(CREATED_PERSONA)
                .value_parser(openvtc_core::config::did::explicit_path_mode)
                .help(
                    "The created persona's did:webvh path, e.g. `alice`, instead of one \
                     the hosting server assigns",
                ),
            Arg::new("persona-path-from-name")
                .long("persona-path-from-name")
                .action(ArgAction::SetTrue)
                .requires(CREATED_PERSONA)
                .conflicts_with("persona-path")
                .help(
                    "Make the created persona's did:webvh path from its label; if it is \
                     taken, try it with -2 to -5 appended",
                ),
            Arg::new("accept-directory")
                .long("accept-directory")
                .value_name("DIGEST")
                .help(
                    "Accept the community's member-directory statement with this digest \
                     (printed when it is needed) without being asked",
                ),
            Arg::new("terse")
                .long("terse")
                .action(ArgAction::SetTrue)
                .help(
                    "At a terminal, ask one line about the member-directory statement \
                     instead of printing it first; `d` prints it",
                ),
            Arg::new("wait")
                .long("wait")
                .value_name("DURATION")
                .default_value("30m")
                .value_parser(headless::parse_wait)
                .help("How long to wait for the verdict, e.g. 90s, 30m, 2h"),
        ])
        .group(ArgGroup::new(CREATED_PERSONA).args(["new-persona", "persona-name"]))
}

/// Run `openvtc community join`. `vic` is the global `--invitation`, already verified
/// by `main`.
pub async fn run(args: &ArgMatches, deferred: DeferredLoad, vic: Option<Value>) -> Result<()> {
    let vtc_did = args
        .get_one::<String>("vtc")
        .expect("required")
        .trim()
        .to_string();
    let wait = *args.get_one::<Duration>("wait").expect("defaulted");
    let profile = deferred.profile.clone();

    step(format!("Loading account `{profile}`"));
    let (mut config, tdk, admin) = headless::load_account(deferred, Admin::Open).await?;
    let admin = admin.context("no VTA session: joining needs the account's VTA")?;
    if tdk.atm.is_none() {
        bail!("messaging is unavailable, so the join request cannot be sent");
    }
    let (messaging, tdk, mut events) = headless::start_messaging(&config, &tdk, Some(&admin)).await;

    let job = Job {
        tdk: &tdk,
        admin: &admin,
        messaging: &messaging,
        profile: &profile,
        vtc_did: &vtc_did,
    };
    let result = job
        .join(
            &mut config,
            &mut events,
            vic,
            args.get_one::<String>("persona").map(String::as_str),
            args.get_one::<String>("new-persona").map(String::as_str),
            args.get_one::<String>("persona-name").map(String::as_str),
            args.get_one::<WebvhPathMode>("persona-path")
                .cloned()
                .unwrap_or_default(),
            args.get_flag("persona-path-from-name"),
            args.get_one::<String>("accept-directory")
                .map(String::as_str),
            args.get_flag("terse"),
            wait,
        )
        .await;

    messaging.shutdown().await;
    admin.shutdown().await;
    result
}

/// What a join needs that does not change while it runs.
struct Job<'a> {
    tdk: &'a TDK,
    admin: &'a VtaClient,
    messaging: &'a Messaging,
    profile: &'a str,
    vtc_did: &'a str,
}

impl Job<'_> {
    #[allow(clippy::too_many_arguments)]
    async fn join(
        &self,
        config: &mut Config,
        events: &mut UnboundedReceiver<DIDCommEvent>,
        vic: Option<Value>,
        persona_arg: Option<&str>,
        new_persona: Option<&str>,
        persona_name: Option<&str>,
        path_mode: WebvhPathMode,
        path_from_name: bool,
        accepted_directory: Option<&str>,
        terse: bool,
        wait: Duration,
    ) -> Result<()> {
        let vtc_did = self.vtc_did;
        step(format!("Reading {vtc_did}'s requirements"));
        self.learn_requirements(config).await?;

        let pick =
            Self::pick_persona(config, vic.as_ref(), persona_arg, new_persona, persona_name)?;
        if let Pick::Existing(persona_id) = pick {
            let persona_did = persona_did(config, persona_id)?;
            let status = config
                .account
                .membership(vtc_did, persona_id)
                .map(|r| r.status.clone());
            match status {
                Some(CommunityStatus::Active) => {
                    println!("membership: Active (already a member of {vtc_did} as {persona_did})");
                    return Ok(());
                }
                Some(CommunityStatus::Pending { .. }) => {
                    step(format!("Persona {persona_did}"));
                    progress("a join request is already pending as this persona; waiting on it");
                    self.start_listener(config, persona_id).await;
                    println!("waiting for an administrator to admit {persona_did}");
                    return self
                        .wait_for_verdict(config, events, persona_id, &persona_did, wait)
                        .await;
                }
                // One record per (community, persona): a finished one would be
                // read in place of the new request's.
                Some(other) => bail!(
                    "this persona's earlier membership of {vtc_did} is {other:?}; join as \
                     another persona (--new-persona <name>)"
                ),
                None => {}
            }
        }

        // A request goes out from here. What would stop it is checked before a
        // persona is minted for it, as the TUI's join does.
        let transports = openvtc_core::config::peer_messaging_transports(vtc_did).await;
        let Some(preferred) = transports.preferred() else {
            bail!("the community advertises no messaging transport (neither TSP nor DIDComm)");
        };
        progress(format!("community reachable over {preferred}"));
        let directory_digest = self
            .accept_directory(config, accepted_directory, terse)
            .await?;

        let mut path_note = None;
        let (persona_id, minted) = match pick {
            Pick::Existing(persona_id) => (persona_id, None),
            Pick::New(label) => {
                let prior_friendly_name = config.public.friendly_name.clone();
                let (persona_id, keys, note) = self
                    .mint_persona(config, &label, path_mode, path_from_name)
                    .await?;
                path_note = note;
                (persona_id, Some((keys, prior_friendly_name)))
            }
        };
        let persona_did = persona_did(config, persona_id)?;
        step(format!("Persona {persona_did}"));

        let submitted = self
            .submit(
                config,
                persona_id,
                &persona_did,
                vic,
                &transports,
                directory_digest,
            )
            .await;
        if let Err(e) = submitted {
            // A persona minted for this join and left unreferenced by a
            // membership is taken back out, as the TUI launch's saga does.
            if let Some((keys, prior_friendly_name)) = minted
                && config.account.membership(vtc_did, persona_id).is_none()
            {
                openvtc_core::join::sequence::forget_minted_persona(
                    config,
                    persona_id,
                    keys.as_ref(),
                    &prior_friendly_name,
                );
                match save(config, self.profile) {
                    Ok(()) => progress(format!(
                        "persona {persona_did}, created for this join, was removed from the account"
                    )),
                    Err(se) => warn!(error = %se, "persona rollback not saved"),
                }
            }
            return Err(e);
        }

        println!("waiting for an administrator to admit {persona_did}");
        self.wait_for_verdict(config, events, persona_id, &persona_did, wait)
            .await?;
        if let Some(note) = path_note {
            println!("persona path: {note}");
        }
        Ok(())
    }

    /// Read the manifest over HTTP and refuse what this command cannot answer.
    async fn learn_requirements(&self, config: &mut Config) -> Result<()> {
        let vtc_did = self.vtc_did;
        match openvtc_core::join::sequence::learn_over_http(config, self.tdk, vtc_did).await {
            Ok(()) => {}
            Err(e) if !e.resolvable() => bail!("{vtc_did}: {}", e.reason()),
            Err(e) => progress(format!(
                "requirements not read ({}); continuing without them",
                e.reason()
            )),
        }
        let asked = config.private.vetting.requested_attributes(vtc_did);
        let required: Vec<&str> = asked
            .iter()
            .filter(|a| a.required)
            .map(|a| a.claim_type.as_str())
            .collect();
        if !required.is_empty() {
            bail!(
                "the community requires answers this command cannot give: {}. Join from the \
                 TUI to answer them.",
                required.join(", ")
            );
        }
        if !asked.is_empty() {
            progress("the community's optional questions are left unanswered");
        }
        Ok(())
    }

    /// The community's member-directory statement (`manifest/0.4`), printed
    /// before anything is sent. The request goes out only when `accepted`
    /// names the statement's digest or the person at the terminal accepts it.
    /// With `terse` that person is asked one line that offers the statement,
    /// in place of the statement. The digest is returned to be kept with the
    /// join so a later change to the terms can be told apart.
    async fn accept_directory(
        &self,
        config: &Config,
        accepted: Option<&str>,
        terse: bool,
    ) -> Result<Option<String>> {
        let vtc_did = self.vtc_did;
        let stated = match config.private.vetting.directory(vtc_did) {
            None => return Ok(None),
            Some(DirectoryStatement::Malformed(why)) => bail!(
                "the community's member-directory statement could not be read ({}); \
                 nothing was sent",
                sanitize_display(why, 200)
            ),
            Some(DirectoryStatement::Stated(d)) => d,
        };
        let digest = stated.statement_digest.to_string();
        let mut shown = vec![format!(
            "If you join, {vtc_did}'s member directory would show about you:"
        )];
        shown.extend(
            stated
                .describe(|label| sanitize_display(label, 64))
                .into_iter()
                .map(|line| format!("  {line}")),
        );
        shown.push(format!("statement digest: {digest}"));
        let mut question = None;
        if let Some(term) = one_line_terminal(terse, accepted, person_terminal) {
            let name =
                openvtc_core::agent_name::resolve_verified_name(self.tdk.did_resolver(), vtc_did)
                    .await
                    .map_or_else(|| shorten_did(vtc_did, 48), |n| sanitize_display(&n, 64));
            let new_card = stated.new_card(|label| sanitize_display(label, 64));
            question = Some((term, format!("Join {name}? {new_card}")));
        }
        if question.is_none() {
            for line in &shown {
                println!("{line}");
            }
        }
        let ask = || match question {
            Some((term, q)) => ask_on_terminal(&term, &q, &shown),
            None => ask_to_accept(&shown),
        };
        match directory_decision(&digest, accepted, ask) {
            DirectoryDecision::Accepted => Ok(Some(digest)),
            DirectoryDecision::Mismatch => bail!(
                "--accept-directory names another statement than the one above; read it and \
                 pass its digest. Nothing was sent"
            ),
            DirectoryDecision::Unanswered => bail!(
                "joining is offered only once the statement above is accepted: run again with \
                 --accept-directory {digest}. Nothing was sent"
            ),
            DirectoryDecision::Declined if terse => {
                bail!("the question above was answered no. Nothing was sent")
            }
            DirectoryDecision::Declined => {
                bail!("the statement above was not accepted. Nothing was sent")
            }
        }
    }

    /// `--new-persona`, `--persona`, else the invitation's subject, else the
    /// only persona, else a new one labelled `persona_name` or the default.
    /// Nothing is minted here.
    fn pick_persona(
        config: &Config,
        vic: Option<&Value>,
        persona_arg: Option<&str>,
        new_persona: Option<&str>,
        persona_name: Option<&str>,
    ) -> Result<Pick> {
        let existing = |persona_id: PersonaId| {
            if persona_name.is_some() {
                progress(format!(
                    "--persona-name is not used: joining as the existing persona {}",
                    describe_persona(config, persona_id)
                ));
            }
            Pick::Existing(persona_id)
        };
        if let Some(label) = new_persona {
            return Ok(Pick::New(label.to_string()));
        }
        if let Some(name) = persona_arg {
            return headless::find_persona(config, name).map(Pick::Existing);
        }
        if let Some(subject) = vic.and_then(openvtc_core::join::invitation_subject) {
            return config
                .account
                .persona_id_for_did(subject)
                .map(existing)
                .ok_or_else(|| {
                    anyhow!(
                        "the invitation names {subject}, which is not one of your personas; \
                         only that DID can present it"
                    )
                });
        }
        let mut ids = config.account.personas.keys().copied();
        match (ids.next(), ids.next()) {
            (Some(only), None) => Ok(existing(only)),
            (None, _) => {
                progress("no persona yet; one is created for the join");
                Ok(Pick::New(
                    persona_name.unwrap_or(DEFAULT_PERSONA_LABEL).to_string(),
                ))
            }
            (Some(_), Some(_)) => bail!(
                "this account has several personas; choose one with --persona. {}",
                headless::persona_listing(config)
            ),
        }
    }

    /// The TUI's create-persona overlay, headless: a context of its own, at
    /// `path_mode`, or with `path_from_name` at the first free path made from
    /// the label.
    /// Returns the persona, its keys, for a rollback should the join fail, and
    /// a note when the path is not the first one made from the label.
    async fn mint_persona(
        &self,
        config: &mut Config,
        label: &str,
        path_mode: WebvhPathMode,
        path_from_name: bool,
    ) -> Result<(PersonaId, Option<PersonaDIDKeys>, Option<String>)> {
        let label = label.trim();
        if label.is_empty() {
            bail!("a persona label cannot be empty");
        }
        if config.account.top_context_id.is_empty() {
            bail!("no account context yet; finish setup before creating a persona");
        }
        let context_id = create_persona::auto_context(config, label).map_err(|e| anyhow!(e))?;
        step(format!("Creating persona “{label}” in {context_id}"));
        let (admin, tdk) = (self.admin, self.tdk);
        let account = &*config;
        let mint = |path_mode: WebvhPathMode| {
            let inputs = create_persona::MintInputs::from_config(
                account,
                context_id.clone(),
                path_mode,
                None,
            );
            create_persona::mint_standalone_persona(
                admin,
                tdk,
                inputs,
                label.to_string(),
                |line: &str| progress(line),
            )
        };
        let mut path_note = None;
        let mut minted = if path_from_name {
            let first = openvtc_core::config::did::path_from_label(label);
            let paths = openvtc_core::config::did::numbered_paths(&first);
            let (path, minted) =
                first_free_path(&paths, |path| mint(WebvhPathMode::Explicit(path))).await?;
            if path != first {
                headless::warn(format!(
                    "the persona's path is `{path}`, not `{first}`, which was already taken"
                ));
                path_note = Some(format!("{path} ({first} was already taken)"));
            }
            minted
        } else {
            mint(path_mode).await?
        };
        let persona_id = minted
            .write_into(config, self.tdk)
            .await
            .with_context(|| format!("persona {} minted but not saved", minted.did))?;
        save(config, self.profile)
            .with_context(|| format!("persona {} minted but not saved", minted.did))?;
        progress(format!("persona created: {}", minted.did));
        Ok((persona_id, minted.setup.did_keys.take(), path_note))
    }

    /// Bring the persona's mediator socket up so the verdict is streamed;
    /// without it the status poll still collects the reply.
    async fn start_listener(&self, config: &Config, persona_id: PersonaId) {
        match headless::connect_persona(
            self.messaging,
            config,
            self.tdk,
            persona_id,
            PERSONA_CONNECT_TIMEOUT,
        )
        .await
        {
            Ok(()) => progress("persona connected to its mediator"),
            Err(e) => {
                debug!(error = %e, "persona not connected");
                progress(format!("{e}; the reply is collected by polling"));
            }
        }
    }

    /// The TUI's join launch for an existing persona: context, listener,
    /// presentation, transport, submit, pending record.
    async fn submit(
        &self,
        config: &mut Config,
        persona_id: PersonaId,
        persona_did: &str,
        vic: Option<Value>,
        transports: &PeerTransports,
        directory_statement_digest: Option<String>,
    ) -> Result<()> {
        let vtc_did = self.vtc_did;
        let display_name =
            openvtc_core::agent_name::resolve_verified_name(self.tdk.did_resolver(), vtc_did).await;
        config.set_cached_agent_name(vtc_did, display_name.clone(), Utc::now());

        let context_id = self
            .prepare_context(config, persona_id, display_name.as_deref())
            .await?;
        self.start_listener(config, persona_id).await;

        let presentation = self
            .build_presentation(config, persona_id, persona_did, vic.as_ref())
            .await?;
        let (request_id, submit_transport) = self
            .send(config, persona_id, transports, presentation)
            .await?;

        let mut record = openvtc_core::join::sequence::pending_record(
            vtc_did.to_string(),
            display_name,
            context_id,
            persona_id,
            request_id,
            Utc::now(),
            submit_transport,
        );
        record.directory_statement_digest = directory_statement_digest;
        config.account.add_membership(record);
        config.private.logs.insert(
            LogFamily::Community,
            format!(
                "Join request sent to ({vtc_did}) as persona ({persona_did}) over \
                 {submit_transport} from the command line — Pending."
            ),
        );
        save(config, self.profile)?;
        step(format!(
            "Join request sent over {submit_transport} (request {request_id})"
        ));
        Ok(())
    }

    /// Sign and send the join request as the persona, over TSP when both
    /// ends carry it. Returns the request id and the transport used.
    async fn send(
        &self,
        config: &Config,
        persona_id: PersonaId,
        transports: &PeerTransports,
        presentation: openvtc_core::join::JoinPresentation,
    ) -> Result<(uuid::Uuid, MessagingTransport)> {
        use openvtc_core::join::sequence::{self, SubmitError};
        let vtc_did = self.vtc_did;
        let mediator = match config.identities.get(&persona_id) {
            Some(ident) => ident.mediator_did.clone().unwrap_or_default(),
            None => bail!("this persona has no messaging identity"),
        };
        let route = sequence::choose_submit_route(vtc_did, &mediator, transports).await;
        if let Some(note) = route.note {
            progress(note.describe());
        }
        let request_id =
            sequence::submit(config, self.tdk, persona_id, vtc_did, &route, presentation)
                .await
                .map_err(|e| match e {
                    SubmitError::Signer(e) => {
                        anyhow!(e).context("couldn't read the persona's signing key")
                    }
                    SubmitError::Send(e) => anyhow!(e).context("failed to submit the join request"),
                    other => anyhow!(other),
                })?;
        Ok((request_id, route.transport()))
    }

    /// The membership's context: the persona's own, or a new one named after
    /// the community (the TUI's default choice).
    async fn prepare_context(
        &self,
        config: &Config,
        persona_id: PersonaId,
        display_name: Option<&str>,
    ) -> Result<String> {
        let vtc_did = self.vtc_did;
        let top = config.account.top_context_id.clone();
        let suggested = openvtc_core::join::sequence::suggested_context(config, vtc_did);
        let context_id = community_context::context_options(
            &config.account,
            config.account.personas.get(&persona_id),
            &suggested,
        )
        .into_iter()
        .next()
        .map(|o| o.context_id)
        .unwrap_or(suggested);
        let context_name = display_name.map_or_else(|| shorten_did(vtc_did, 48), str::to_string);
        match community_context::ensure_context(self.admin, &top, &context_id, &context_name).await
        {
            Ok(true) => progress(format!("created context {context_id}")),
            Ok(false) => progress(format!("using context {context_id}")),
            Err(e) => bail!("couldn't prepare context {context_id}: {e}"),
        }
        Ok(context_id)
    }

    /// The join presentation: the invitation if any, then the vetting
    /// statements gathered for this community.
    async fn build_presentation(
        &self,
        config: &mut Config,
        persona_id: PersonaId,
        persona_did: &str,
        vic: Option<&Value>,
    ) -> Result<openvtc_core::join::JoinPresentation> {
        let (admin, vtc_did) = (self.admin, self.vtc_did);
        // The invitation, if any. Explicit, so a mismatch is an error rather
        // than the TUI's quiet fall-back to an open request.
        let mut linkage = None;
        if let Some(vic) = vic {
            if let Err(e) = admin.cred_vault_receive(vic.clone(), None).await {
                debug!(error = %e, "storing invitation in the VTA vault failed (continuing)");
            }
            if !openvtc_core::join::invitation_matches_community(vic, vtc_did) {
                bail!("the invitation was issued by another community, not {vtc_did}");
            }
            if openvtc_core::join::invitation_is_expired(vic, Utc::now()) {
                bail!("the invitation has expired");
            }
            let subject = openvtc_core::join::invitation_subject(vic)
                .ok_or_else(|| anyhow!("the invitation names no subject"))?;
            if subject != persona_did {
                if config.account.persona_id_for_did(subject).is_none() {
                    bail!("the invitation names {subject}, which is not one of your personas");
                }
                let vic_id = openvtc_core::join::invitation_id(vic)
                    .ok_or_else(|| anyhow!("the invitation has no id"))?;
                linkage = Some(
                    config
                        .build_subject_linkage(subject, Some(admin), vic_id, persona_did)
                        .await
                        .context("couldn't link the invited persona to this one")?,
                );
                progress(format!(
                    "the invitation names {subject}; the community will see the two linked"
                ));
            }
            progress("presenting the invitation credential");
        } else {
            progress("no invitation: sending an open request for the moderators to decide");
        }
        let mut vp = openvtc_core::join::build_join_vp(persona_did, vic, linkage.as_ref());

        // Vetting statements this persona gathered for the community go with
        // it, as in the TUI. A hidden-vetting proof needs the TUI.
        let protocol = config.private.vetting.protocol_for(vtc_did);
        let presentation = match config
            .private
            .vetting
            .application(vtc_did, persona_id)
            .filter(|a| a.join_did == persona_did)
        {
            Some(application) if application.hidden.is_some() => {
                bail!("this community hides its vetters; join from the TUI to build the proof")
            }
            Some(application) => {
                let statements = application.presentable_statements(Utc::now());
                if !statements.is_empty() {
                    progress(format!(
                        "presenting {} vetting statement(s)",
                        statements.len()
                    ));
                }
                openvtc_core::join::attach_credentials(&mut vp, statements);
                openvtc_core::join::JoinPresentation {
                    vp,
                    extensions: application.join_extensions(),
                    attributes: Vec::new(),
                    protocol,
                    criterion: application.requirements_digest.clone(),
                    registry_consent: false,
                }
            }
            None => openvtc_core::join::JoinPresentation {
                protocol,
                ..vp.into()
            },
        };
        Ok(presentation)
    }

    /// Apply inbound messages and poll the community until the membership
    /// leaves `Pending`, or `wait` runs out.
    async fn wait_for_verdict(
        &self,
        config: &mut Config,
        events: &mut UnboundedReceiver<DIDCommEvent>,
        persona_id: PersonaId,
        persona_did: &str,
        wait: Duration,
    ) -> Result<()> {
        let vtc_did = self.vtc_did;
        let deadline = tokio::time::Instant::now() + wait;
        let mut seen = SeenMessages::new();
        // This command's own table of replies awaited by thread — it asks
        // nothing the gate admits only on a recorded thread, so it stays empty.
        let mut pending = PendingReplies::default();
        let mut pacer = openvtc_core::join::status_poll::PollPacer::default();
        let mut poll =
            tokio::time::interval_at(tokio::time::Instant::now() + POLL_FIRST, POLL_EVERY);
        let tsp_dirty = self.messaging.tsp_store().dirty();
        let mut acknowledged = receipt_seen(config, vtc_did, persona_id);

        loop {
            match config
                .account
                .membership(vtc_did, persona_id)
                .map(|r| (r.status.clone(), r.decision.clone()))
            {
                Some((CommunityStatus::Active, _)) => break,
                Some((CommunityStatus::Pending { .. }, _)) => {}
                Some((status, decision)) => {
                    let why = decision
                        .and_then(|d| d.reason.or(d.code))
                        .map(|r| format!(": {r}"))
                        .unwrap_or_default();
                    println!("membership: {status:?}{why}");
                    bail!("the join did not succeed ({status:?})");
                }
                None => bail!("the membership record disappeared while waiting"),
            }
            if !acknowledged && receipt_seen(config, vtc_did, persona_id) {
                acknowledged = true;
                progress("the community acknowledged the request");
            }

            tokio::select! {
                _ = tokio::time::sleep_until(deadline) => {
                    println!("membership: Pending (no verdict within {}s)", wait.as_secs());
                    bail!("timed out waiting for the verdict; the request stays Pending");
                }
                _ = tokio::signal::ctrl_c() => {
                    println!("membership: Pending (interrupted)");
                    bail!("interrupted; the request stays Pending");
                }
                Some(event) = events.recv() => {
                    if let DIDCommEvent::InboundMessage { message, authenticated, .. } = event {
                        // Only a message from its authenticated sender is
                        // reported; the dispatcher drops any other.
                        if openvtc_core::didcomm::bound_sender(
                            message.from.as_deref(),
                            authenticated.as_deref(),
                        )
                        .is_ok()
                        {
                            note_verdict(&message);
                        }
                        if self
                            .dispatch(
                                config,
                                &mut seen,
                                &mut pending,
                                &message,
                                authenticated.as_deref(),
                            )
                            .await
                        {
                            save(config, self.profile)?;
                        }
                    }
                }
                _ = poll.tick() => {
                    let due: Vec<_> = config
                        .account
                        .pollable_pending(Utc::now())
                        .into_iter()
                        .filter(|p| p.vtc_did == vtc_did && p.persona_ref == persona_id)
                        .collect();
                    let due = pacer.due(due, std::time::Instant::now());
                    if !due.is_empty()
                        && let Some(atm) = self.tdk.atm.clone()
                    {
                        let polls = openvtc_core::join::status_poll::build(config, self.tdk, due).await;
                        openvtc_core::join::status_poll::send_all(atm, polls).await;
                    }
                }
                _ = tsp_dirty.notified() => {
                    config.private.tsp_relationships = self.messaging.tsp_store().snapshot().await;
                    save(config, self.profile)?;
                }
            }
        }

        step("Admitted. Storing membership credentials at the VTA");
        let report = openvtc_core::credential_sync::sync_membership_credentials(
            config,
            self.admin,
            self.tdk.did_resolver(),
        )
        .await;
        progress(format!(
            "stored {}, already held {}, failed {}, unverified {}",
            report.stored, report.already_held, report.failed, report.unverified
        ));
        // A verdict can end the wait before the dirty signal is drained.
        config.private.tsp_relationships = self.messaging.tsp_store().snapshot().await;
        save(config, self.profile)?;
        println!("membership: Active in {vtc_did} as {persona_did}");
        Ok(())
    }

    async fn dispatch(
        &self,
        config: &mut Config,
        seen: &mut SeenMessages,
        pending: &mut PendingReplies,
        message: &Message,
        authenticated: Option<&str>,
    ) -> bool {
        openvtc_core::inbound::apply_inline(
            config,
            self.tdk,
            self.messaging,
            seen,
            pending,
            message,
            authenticated,
        )
        .await
    }
}

/// What becomes of a join to a community that publishes a directory statement.
#[derive(Debug, PartialEq)]
enum DirectoryDecision {
    Accepted,
    /// `--accept-directory` names another statement.
    Mismatch,
    /// Nobody to ask and no `--accept-directory`.
    Unanswered,
    Declined,
}

/// `ask` returns the person's answer, or `None` when nobody can be asked. It
/// is called only for a statement that `--accept-directory` does not name.
fn directory_decision(
    digest: &str,
    accepted: Option<&str>,
    ask: impl FnOnce() -> Option<bool>,
) -> DirectoryDecision {
    match accepted {
        Some(given) if given.trim() == digest => DirectoryDecision::Accepted,
        Some(_) => DirectoryDecision::Mismatch,
        None => match ask() {
            Some(true) => DirectoryDecision::Accepted,
            Some(false) => DirectoryDecision::Declined,
            None => DirectoryDecision::Unanswered,
        },
    }
}

/// The person's terminal, whatever stdin and stdout are redirected to: the
/// unlock code may have been piped in on stdin.
#[cfg(unix)]
fn person_terminal() -> Option<Term> {
    let tty = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .ok()?;
    Some(Term::read_write_pair(tty.try_clone().ok()?, tty))
}

/// `console` reads keys from the console's standard input only.
#[cfg(not(unix))]
fn person_terminal() -> Option<Term> {
    use std::io::IsTerminal;
    let term = Term::stderr();
    (std::io::stdin().is_terminal() && term.is_term()).then_some(term)
}

/// The terminal for the one-line question: only with `--terse`, for a
/// statement that `--accept-directory` does not name. `terminal` is called
/// only then.
fn one_line_terminal<T>(
    terse: bool,
    accepted: Option<&str>,
    terminal: impl FnOnce() -> Option<T>,
) -> Option<T> {
    (terse && accepted.is_none()).then(terminal).flatten()
}

/// Ask the person at the terminal to accept the statement in `shown`. `None`
/// when there is no terminal to ask on.
fn ask_to_accept(shown: &[String]) -> Option<bool> {
    use std::io::IsTerminal;
    let term = person_terminal()?;
    // Redirected, the statement printed above never reached the person.
    if !std::io::stdout().is_terminal() {
        for line in shown {
            term.write_line(line).ok()?;
        }
    }
    // The read blocks; the messaging tasks keep running meanwhile.
    tokio::task::block_in_place(|| {
        Confirm::with_theme(&ColorfulTheme::default())
            .with_prompt("Accept this statement and send the join request?")
            .default(false)
            .interact_on(&term)
            .ok()
    })
}

/// Ask `question` on the person's terminal: Enter or `y` accepts, `n`
/// declines, `d` prints `terms` and asks again. `None` when the answer cannot
/// be read.
fn ask_on_terminal(term: &Term, question: &str, terms: &[String]) -> Option<bool> {
    // The read blocks; the messaging tasks keep running meanwhile.
    tokio::task::block_in_place(|| {
        loop {
            term.write_str(&format!("{question} [Y/n/d = details] "))
                .ok()?;
            let key = term.read_char().ok()?.to_ascii_lowercase();
            term.write_line(match key {
                'y' | '\n' => "yes",
                'n' => "no",
                _ => "",
            })
            .ok()?;
            match key {
                'y' | '\n' => return Some(true),
                'n' => return Some(false),
                'd' => {
                    for line in terms {
                        term.write_line(line).ok()?;
                    }
                }
                _ => {}
            }
        }
    })
}

/// The persona a join goes out as.
#[derive(Debug, PartialEq)]
enum Pick {
    Existing(PersonaId),
    /// One to mint, with this label, once nothing else stops the join.
    New(String),
}

fn persona_did(config: &Config, persona_id: PersonaId) -> Result<String> {
    config
        .account
        .personas
        .get(&persona_id)
        .map(|p| p.did.clone())
        .ok_or_else(|| anyhow!("the chosen persona is not in the account"))
}

/// Mint at each of `paths` in turn until one is not already taken. Any other
/// failure stops it. Returns the path used and what was minted there.
async fn first_free_path<T, F, Fut>(paths: &[String], mut mint: F) -> Result<(String, T)>
where
    F: FnMut(String) -> Fut,
    Fut: Future<Output = Result<T>>,
{
    for (tried, path) in paths.iter().enumerate() {
        match mint(path.clone()).await {
            Ok(minted) => return Ok((path.clone(), minted)),
            Err(e) if e.is::<PathTaken>() => {
                if let Some(next) = paths.get(tried + 1) {
                    headless::warn(format!(
                        "the path `{path}` is already taken on the hosting server; trying `{next}`"
                    ));
                }
            }
            Err(e) => return Err(e),
        }
    }
    bail!(
        "every path from `{}` to `{}` is already taken on the hosting server, so no persona \
         was created. Name one with --persona-path, or leave --persona-path-from-name out \
         for a path the server assigns",
        paths.first().map_or("", String::as_str),
        paths.last().map_or("", String::as_str),
    )
}

/// A persona's label and DID, for a line that names it.
fn describe_persona(config: &Config, persona_id: PersonaId) -> String {
    match config.account.personas.get(&persona_id) {
        Some(p) => format!(
            "{} ({})",
            p.label.as_deref().unwrap_or("(unlabelled)"),
            p.did
        ),
        None => "(unknown)".to_string(),
    }
}

/// Whether the community has acknowledged the pending request.
fn receipt_seen(config: &Config, vtc_did: &str, persona_id: PersonaId) -> bool {
    config
        .account
        .membership(vtc_did, persona_id)
        .is_some_and(|r| r.receipt_at.is_some())
}

/// Say what a `requestMore` verdict asks for; nothing else needs a line.
fn note_verdict(message: &Message) {
    if !JoinProtocol::is_submit_response(&message.typ) {
        return;
    }
    if let Some(needs) = openvtc_core::messaging::join_verdict_needs(message) {
        progress(format!(
            "the community has not decided yet: {}",
            openvtc_core::messaging::describe_join_needs(&needs, false)
        ));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The join sends with the TDK `start_messaging` returns: it records TSP
    /// relationships where the listeners read them; the one given does not.
    #[tokio::test]
    async fn join_sender_shares_the_listeners_relationship_store() {
        use affinidi_tdk::common::profiles::TDKProfile;
        use affinidi_tdk::messaging::profiles::ATMProfile;
        use affinidi_tdk::messaging::protocols::tsp::{ControlMessage, RelationshipState};

        use crate::state_handler::dispatch_util::{test_config, test_tdk};

        const US: &str = "did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK";
        const THEM: &str = "did:key:z6MkpTHR8VNsBxYAAWHut2Geadd9jSwuBV8xRoAnwWsdvktH";
        const MEDIATOR: &str = "did:key:z6Mkf5rGMoatrSj1f4CyvuHBeXJELe9RPdzo2PKGNCKVtZxP";
        let given = test_tdk().await;
        let (messaging, returned, _events) =
            headless::start_messaging(&test_config(), &given, None).await;

        for (tdk, expected) in [
            (&given, RelationshipState::None),
            (&returned, RelationshipState::InviteReceived),
        ] {
            let atm = tdk.atm.clone().expect("atm");
            let profile = TDKProfile::new("p", US, Some(MEDIATOR), vec![]);
            let profile = ATMProfile::from_tdk_profile(&atm, &profile)
                .await
                .expect("profile");
            atm.tsp()
                .record_incoming_control(
                    &std::sync::Arc::new(profile),
                    THEM,
                    &ControlMessage::invite(),
                )
                .await
                .expect("record");
            assert_eq!(messaging.tsp_store().state_for(US, THEM).await, expected);
        }
        messaging.shutdown().await;
    }

    /// `--persona-name` labels the persona a join creates, and only that one.
    #[test]
    fn persona_name_labels_only_a_created_persona() {
        use crate::state_handler::dispatch_util::test_config;
        use openvtc_core::config::account::PersonaRecord;

        for held in 0..3 {
            let mut config = test_config();
            let ids: Vec<PersonaId> = (0..held)
                .map(|n| {
                    let persona_id = PersonaId::new();
                    config.account.personas.insert(
                        persona_id,
                        PersonaRecord {
                            extra: serde_json::Map::new(),
                            persona_id,
                            did: format!("did:webvh:scid:example.com:p{n}"),
                            did_document: None,
                            did_locator: None,
                            key_refs: vec![],
                            mediator_did: None,
                            origin_context_id: String::new(),
                            created_at: Utc::now(),
                            label: Some(format!("p{n}")),
                        },
                    );
                    persona_id
                })
                .collect();
            for name in [None, Some("alice")] {
                let pick = Job::pick_persona(&config, None, None, None, name);
                match (held, pick) {
                    (0, Ok(pick)) => {
                        assert_eq!(pick, Pick::New(name.unwrap_or("member").to_string()))
                    }
                    (1, Ok(pick)) => assert_eq!(pick, Pick::Existing(ids[0])),
                    (2, Err(e)) => assert!(e.to_string().contains("--persona"), "{e}"),
                    (held, other) => panic!("{held} personas, name {name:?}: {other:?}"),
                }
            }
        }
    }

    /// A taken path moves on to the next; anything else, or success, stops.
    #[tokio::test]
    async fn a_taken_path_is_retried_and_nothing_else_is() {
        let paths = openvtc_core::config::did::numbered_paths("alice");
        // (how many paths are taken, whether the next mint fails otherwise)
        for (taken, fails) in [(0, false), (2, false), (4, false), (5, false), (1, true)] {
            let mut tried = Vec::new();
            let got = first_free_path(&paths, |path| {
                tried.push(path);
                std::future::ready(if tried.len() <= taken {
                    Err(anyhow::Error::new(PathTaken("taken".to_string())))
                } else if fails {
                    Err(anyhow!("the hosting server is down"))
                } else {
                    Ok(tried.len())
                })
            })
            .await;
            match got {
                Ok((path, nth)) => {
                    assert!(!fails && taken < paths.len(), "{taken} taken");
                    assert_eq!((path.as_str(), nth), (paths[taken].as_str(), taken + 1));
                }
                Err(e) if fails => assert_eq!(e.to_string(), "the hosting server is down"),
                Err(e) => {
                    assert_eq!(taken, paths.len(), "{e}");
                    assert!(e.to_string().contains("`alice` to `alice-5`"), "{e}");
                }
            }
            assert_eq!(tried, paths[..(taken + 1).min(paths.len())]);
        }
    }

    #[test]
    fn directory_decision_asks_only_for_an_unnamed_statement() {
        use DirectoryDecision::*;
        const D: &str = "sha256:abc";
        // (--accept-directory, terminal's answer, decision, asked)
        let cases = [
            (Some(D), Some(false), Accepted, false),
            (Some(" sha256:abc\n"), None, Accepted, false),
            (Some("sha256:other"), Some(true), Mismatch, false),
            (Some("sha256:other"), None, Mismatch, false),
            (None, None, Unanswered, true),
            (None, Some(true), Accepted, true),
            (None, Some(false), Declined, true),
        ];
        for (accepted, answer, expected, expect_asked) in cases {
            let mut asked = false;
            let decision = directory_decision(D, accepted, || {
                asked = true;
                answer
            });
            let case = format!("accepted {accepted:?}, answer {answer:?}");
            assert_eq!(decision, expected, "{case}");
            assert_eq!(asked, expect_asked, "asked: {case}");
        }
    }

    #[test]
    fn one_line_is_asked_only_with_terse() {
        // (--terse, --accept-directory, a terminal, one line asked)
        let cases = [
            (true, None, true, true),
            (false, None, true, false),
            (true, None, false, false),
            (true, Some("sha256:abc"), true, false),
        ];
        for (terse, accepted, terminal, one_line) in cases {
            let flag: &[&str] = if terse { &["--terse"] } else { &[] };
            let m = command()
                .try_get_matches_from([&["join", "did:webvh:x:y"], flag].concat())
                .expect("valid");
            let asked = one_line_terminal(m.get_flag("terse"), accepted, || terminal.then_some(()));
            let case = format!("terse {terse}, accepted {accepted:?}, terminal {terminal}");
            assert_eq!(asked.is_some(), one_line, "{case}");
        }
    }

    #[test]
    fn join_command_parses() {
        let m = command()
            .try_get_matches_from([
                "join",
                "did:webvh:x:y",
                "--persona",
                "alice",
                "--wait",
                "5m",
            ])
            .expect("valid");
        assert_eq!(
            m.get_one::<Duration>("wait"),
            Some(&Duration::from_secs(300))
        );
        assert!(
            command()
                .try_get_matches_from([
                    "join",
                    "did:webvh:x:y",
                    "--persona",
                    "a",
                    "--new-persona",
                    "b"
                ])
                .is_err(),
            "--persona and --new-persona conflict"
        );
        let path = |args: &[&str]| {
            command()
                .try_get_matches_from([&["join", "did:webvh:x:y"], args].concat())
                .map(|m| m.get_one::<WebvhPathMode>("persona-path").cloned())
        };
        assert_eq!(
            path(&["--new-persona", "b", "--persona-path", "alice"]).expect("valid"),
            Some(WebvhPathMode::Explicit("alice".to_string()))
        );
        assert_eq!(path(&["--new-persona", "b"]).expect("valid"), None);
        assert!(
            path(&["--new-persona", "b", "--persona-path", ".well-known"]).is_err(),
            "the host's root DID is not a persona path"
        );
        assert!(
            path(&["--persona-path", "alice"]).is_err(),
            "a path names a new persona only"
        );
        assert_eq!(
            path(&["--persona-name", "b", "--persona-path", "alice"]).expect("valid"),
            Some(WebvhPathMode::Explicit("alice".to_string()))
        );
        let derived = |args: &[&str]| {
            command()
                .try_get_matches_from([&["join", "did:webvh:x:y"], args].concat())
                .map(|m| m.get_flag("persona-path-from-name"))
        };
        assert_eq!(
            derived(&["--persona-name", "b", "--persona-path-from-name"]).ok(),
            Some(true)
        );
        assert_eq!(derived(&["--new-persona", "b"]).ok(), Some(false));
        assert!(
            derived(&["--persona-path-from-name"]).is_err(),
            "a path is made from a name that was given"
        );
        assert!(
            derived(&[
                "--new-persona",
                "b",
                "--persona-path",
                "alice",
                "--persona-path-from-name"
            ])
            .is_err(),
            "a path is typed or made from the name, not both"
        );
        for other in ["--persona", "--new-persona"] {
            assert!(
                path(&["--persona-name", "b", other, "a"]).is_err(),
                "--persona-name and {other} conflict"
            );
        }
        let m = crate::cli::cli()
            .try_get_matches_from(["openvtc", "community", "join", "did:webvh:x:y"])
            .expect("valid");
        assert_eq!(
            m.subcommand().and_then(|(_, c)| c.subcommand_name()),
            Some("join")
        );
    }
}
