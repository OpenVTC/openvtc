//! `openvtc setup --vta-did …` — the wizard's "new account with a VTA" route,
//! headless.
//!
//! Same steps, same core calls: unlock code, resolve the VTA and mint the setup
//! DID, print the PNM grant command, poll provisioning until the grant lands,
//! create the State-A account, then re-load it to prove it was saved.

use crate::headless::{self, Admin, progress, step, warn};
use crate::state_handler::{
    DeferredLoad,
    setup_sequence::{
        Completion, ConfigProtection, MessageType,
        config::ConfigExtension,
        provision_failure::{self, ProvisionFailure},
    },
    setup_vta_actions,
    state::State,
};
use crate::ui::pages::setup_flow::vta_acl_instructions::{DEFAULT_CONTEXT_ID, PnmCommands};
use anyhow::{Context, Result, bail};
use clap::{Arg, ArgMatches};
use openvtc_core::{
    config::{Config, KeyBackend, UnlockCode, public_config::PublicConfig},
    context_probe::ProbeOutcome,
    errors::OpenVTCError,
    secure_store::EntryStatus,
};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::sync::watch;
use vta_sdk::provision_client::Protocol;

/// The wizard's default context id (`vta_acl_instructions.rs`).
/// Pause between provisioning attempts while the grant is missing: starts
/// short, doubles, capped.
const POLL_FIRST: Duration = Duration::from_secs(5);
const POLL_MAX: Duration = Duration::from_secs(30);

/// Arguments of the headless path, added to the `setup` subcommand.
pub fn args() -> Vec<Arg> {
    vec![
        Arg::new("vta-did")
            .long("vta-did")
            .value_name("DID")
            .requires("unlock-code-file")
            .help(
                "Run setup without the wizard: create a new account on this VTA. \
                 Prints the PNM command for the VTA admin, waits for the grant, \
                 then saves the account.",
            ),
        Arg::new("unlock-code-file")
            .long("unlock-code-file")
            .value_name("PATH")
            .requires("vta-did")
            .help(
                "Headless setup: the new unlock passphrase, from the first line of \
                 PATH (or standard input when PATH is `-`). At least 12 characters.",
            ),
        Arg::new("context")
            .long("context")
            .value_name("ID")
            .requires("vta-did")
            .default_value(DEFAULT_CONTEXT_ID)
            .help("Headless setup: the VTA Trust Context to provision into"),
        Arg::new("wait")
            .long("wait")
            .value_name("DURATION")
            .requires("vta-did")
            .default_value("30m")
            .value_parser(headless::parse_wait)
            .help(
                "Headless setup: how long to wait for the VTA grant, e.g. 90s, \
                 30m, 1h (the grant itself lasts 1h)",
            ),
        Arg::new("transport")
            .long("transport")
            .value_name("TRANSPORT")
            .requires("vta-did")
            .value_parser(parse_transport)
            .help(
                "Headless setup: provision over this transport only (tsp, didcomm \
                 or rest) instead of picking one automatically. Provisioning spends \
                 the one-time grant; `rest` is a single request and response that \
                 does not depend on a mediator delivering the reply.",
            ),
    ]
}

/// `--transport`: `tsp`, `didcomm` or `rest`.
fn parse_transport(raw: &str) -> Result<Protocol, String> {
    match raw {
        "tsp" => Ok(Protocol::Tsp),
        "didcomm" => Ok(Protocol::DidComm),
        "rest" => Ok(Protocol::Rest),
        _ => Err(format!("`{raw}` is not a transport (tsp, didcomm or rest)")),
    }
}

/// True when `setup` was given the headless flags.
pub fn requested(args: &ArgMatches) -> bool {
    args.get_one::<String>("vta-did").is_some()
}

/// What a failed run did with the VTA's one-time grant: it decides whether a
/// retry needs a new one.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum GrantState {
    /// Failed before any provisioning attempt.
    NotRequested,
    /// The VTA never accepted the setup DID.
    NotUsed,
    /// A provisioning attempt was, or could have been, accepted by the VTA.
    MaybeUsed,
}

impl GrantState {
    /// The last line of a failed run's error.
    fn closing_line(self) -> &'static str {
        match self {
            Self::NotRequested => "Grant not requested: nothing was sent to the VTA.",
            Self::NotUsed => "Grant not used. A new run needs a new grant.",
            Self::MaybeUsed => {
                "Grant may have been used. A new run needs a new grant for the existing context."
            }
        }
    }

    /// The state a failed provisioning attempt leaves.
    fn after_attempt(failure: ProvisionFailure) -> Self {
        match failure {
            ProvisionFailure::NotAuthorised | ProvisionFailure::Unreachable => Self::NotUsed,
            ProvisionFailure::GrantSpent(_) | ProvisionFailure::Other => Self::MaybeUsed,
        }
    }
}

/// Run the headless setup. The caller holds the profile lock.
pub async fn run(args: &ArgMatches, profile: &str) -> Result<()> {
    let mut grant = GrantState::NotRequested;
    let result = run_steps(args, profile, &mut grant).await;
    // Debug form keeps the cause chain as it printed before.
    result.map_err(|e| anyhow::anyhow!("{e:?}\n\n{}", grant.closing_line()))
}

async fn run_steps(args: &ArgMatches, profile: &str, grant: &mut GrantState) -> Result<()> {
    let vta_did = args
        .get_one::<String>("vta-did")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .context("--vta-did is empty")?;
    let context_id = args
        .get_one::<String>("context")
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .context("--context is empty")?;
    let wait = *args.get_one::<Duration>("wait").expect("defaulted");
    let transport = args.get_one::<Protocol>("transport").copied();
    let unlock_path = args
        .get_one::<String>("unlock-code-file")
        .expect("required with --vta-did");

    refuse_existing_profile(profile)?;

    // 1. Unlock code (the wizard's unlock_code_set page). Validated here
    // because loading refuses anything shorter.
    let passphrase = crate::cli::read_unlock_code_file(unlock_path)?;
    openvtc_core::config::validate_passphrase(&passphrase)?;
    // Salted per profile (#566); the salt is written beside the ciphertext.
    let key = openvtc_core::config::UnlockKey::derive(passphrase.as_bytes())?;

    let mut state = State::default();
    state.setup.protection = ConfigProtection::Passcode(Arc::new(key));
    // Nothing renders state here; sends to a closed channel are ignored.
    let (state_tx, _) = watch::channel(std::sync::Arc::new(State::default()));

    // 2. Resolve the VTA and mint the setup DID.
    step(format!("Resolving VTA {vta_did}"));
    setup_vta_actions::handle_vta_submit_did(&mut state, &state_tx, vta_did.clone()).await?;
    print_messages(&state.setup.vta.messages);
    if !matches!(state.setup.vta.completed, Completion::CompletedOK) {
        bail!("couldn't resolve the VTA or mint a setup DID");
    }
    let setup_did = state
        .setup
        .vta
        .setup_key
        .as_ref()
        .map(|k| k.did.clone())
        .context("setup DID was not minted")?;
    // The provisioning runner falls back to automatic when the forced transport
    // is not advertised; refuse before the grant can be spent on another one.
    if let Some(t) = transport
        && !state.setup.vta.advertised.contains(&t)
    {
        bail!(
            "{vta_did} does not advertise {}; drop --transport or pick another",
            t.label()
        );
    }

    // 3. What the "ask your admin" page shows.
    println!();
    println!("Setup DID: {setup_did}");
    println!();
    let pnm = PnmCommands::for_did(&setup_did, &context_id);
    println!("Ask the VTA admin to run this in their PNM session (new context):");
    println!();
    println!("{}", pnm.create_context);
    println!();
    println!("If context `{context_id}` already exists, use instead:");
    println!();
    println!("{}", pnm.grant_existing);
    println!();
    println!("The grant lasts 1 hour and the setup DID can use it once.");
    println!();

    // 4. Poll provisioning until the grant appears (the wizard's step-2 retry).
    step(format!("Waiting up to {}s for the grant", wait.as_secs()));
    let deadline = Instant::now() + wait;
    let mut pause = POLL_FIRST;
    let client = loop {
        // An attempt that errors out may already have reached the VTA.
        *grant = GrantState::MaybeUsed;
        state.setup.vta.messages.clear();
        let attempt = setup_vta_actions::handle_vta_start_provision(
            &mut state,
            &state_tx,
            context_id.clone(),
            transport,
        )
        .await?;
        if let Some(client) = attempt {
            break client;
        }
        let failure = provision_failure::classify(&state.setup.vta);
        *grant = GrantState::after_attempt(failure);
        match failure {
            ProvisionFailure::NotAuthorised | ProvisionFailure::Unreachable => {
                if Instant::now() + pause > deadline {
                    print_messages(&state.setup.vta.messages);
                    bail!(
                        "timed out after {}s waiting for the VTA grant.",
                        wait.as_secs()
                    );
                }
                let why = if failure == ProvisionFailure::Unreachable {
                    "VTA not reachable yet"
                } else {
                    "not granted yet"
                };
                progress(format!("{why}; retrying in {}s", pause.as_secs()));
                tokio::time::sleep(pause).await;
                pause = (pause * 2).min(POLL_MAX);
            }
            ProvisionFailure::GrantSpent(problem) => {
                print_messages(&state.setup.vta.messages);
                bail!(
                    "the grant for {setup_did} cannot be used ({problem:?}). Ask the admin to \
                     run `pnm acl delete {setup_did}`."
                );
            }
            ProvisionFailure::Other => {
                print_messages(&state.setup.vta.messages);
                bail!("provisioning failed");
            }
        }
    };
    print_messages(&state.setup.vta.messages);

    // 5. An occupied context needs a decision the wizard asks for; refuse.
    if let Some(ProbeOutcome::Occupied(contents)) = &state.setup.vta.context_probe {
        client.shutdown().await;
        bail!(
            "Trust Context `{context_id}` already contains {}. Nothing was saved. Use a new \
             --context, or run the `openvtc setup` wizard to continue into it or recover it.",
            contents.summary()
        );
    }

    // The account is State A: VTA admin + top-level context. A persona is
    // minted later by the join flow, as in the wizard.
    step(format!("Saving account `{profile}`"));
    progress(STORE_ACCESS_HINT);
    let created = Config::create_account(&state.setup, profile).await;
    client.shutdown().await;
    created.context("couldn't create the OpenVTC account")?;

    // 6. Prove it was saved: load it back the way the app does.
    step("Verifying the saved account");
    let loaded = reload(profile, &passphrase).await?;
    let admin_did = state
        .setup
        .vta
        .admin_credential
        .as_ref()
        .map(|a| a.admin_did.clone())
        .unwrap_or_default();
    let (saved_admin, saved_mediator) = match &loaded.key_backend {
        KeyBackend::Vta {
            credential_did,
            mediator_did,
            ..
        } => (credential_did.clone(), mediator_did.clone()),
        _ => bail!("the saved account has no VTA backend"),
    };
    if saved_admin != admin_did || loaded.account.top_context_id != context_id {
        bail!("the saved account does not match what setup created");
    }

    println!();
    println!("Setup complete (profile `{profile}`).");
    println!("  VTA:         {}", loaded.account.vta_did);
    println!("  VTA context: {}", loaded.account.top_context_id);
    println!("  Admin DID:   {saved_admin}");
    if let Some(med) = saved_mediator {
        println!("  Mediator:    {med}");
    }
    if let Some(p) = state.setup.vta.protocol {
        println!("  Transport:   {}", p.label());
    }
    println!("  Persona:     none yet — one is minted when you join a community");
    println!();
    println!("{}", next_step(profile));
    Ok(())
}

/// The line after the summary: the command that comes next for this profile.
fn next_step(profile: &str) -> String {
    let profile_arg = headless::profile_arg(profile);
    format!(
        "Next: run `openvtc community join{profile_arg} <COMMUNITY_DID>` to get a persona and \
         membership; `openvtc repo sign{profile_arg}` then sets up commit signing."
    )
}

/// Said before the credential store is touched, so an OS prompt is expected.
const STORE_ACCESS_HINT: &str = "Your OS may ask to allow access to its secure storage.";

/// Setup writes a fresh profile; overwriting one silently is not headless-safe.
fn refuse_existing_profile(profile: &str) -> Result<()> {
    let config_exists = match PublicConfig::load(profile) {
        Err(OpenVTCError::ConfigNotFound(_, _)) => false,
        Ok(_) => true,
        Err(e) => bail!("profile `{profile}` exists but cannot be read ({e}); not overwriting it"),
    };
    refuse_occupied_profile(profile, config_exists, || {
        progress(STORE_ACCESS_HINT);
        openvtc_core::secure_store::probe(profile).status
    })
}

/// The decision behind [`refuse_existing_profile`]. `entry` is asked only when
/// there is no config file, as reading the store can prompt the user.
fn refuse_occupied_profile(
    profile: &str,
    config_exists: bool,
    entry: impl FnOnce() -> EntryStatus,
) -> Result<()> {
    if config_exists {
        bail!("profile `{profile}` already exists. Use another --profile, or remove it first.");
    }
    match entry() {
        EntryStatus::Missing => Ok(()),
        EntryStatus::Present => bail!(
            "the credential store already holds a secret for profile `{profile}`, but there is \
             no config file for it here. Setup would replace that secret, and the account it \
             belongs to could no longer be opened. Nothing was sent to the VTA. Use another \
             --profile, or run from the place that has that account's config file."
        ),
        EntryStatus::Unavailable(why) => bail!(
            "couldn't read the credential store for profile `{profile}` ({why}). This happens \
             when the store is locked, or when it holds an entry for this profile that another \
             program wrote and the OS prompt to allow access was not answered or was denied; \
             in that case an account's secret is there and setup would have replaced it. \
             Nothing was sent to the VTA. Run again and allow the prompt to learn which it is, \
             unlock the store, or use another --profile."
        ),
    }
}

/// Load the account back exactly as startup does.
async fn reload(profile: &str, passphrase: &str) -> Result<Config> {
    let deferred = DeferredLoad {
        profile: profile.to_string(),
        public_config: Config::load_step1(profile).context("saved account not found")?,
        unlock_passphrase: Some(UnlockCode::from_string(passphrase)?),
        #[cfg(feature = "openpgp-card")]
        user_pin: None,
    };
    let (config, _, _) = headless::load_account(deferred, Admin::Drop)
        .await
        .context("the saved account could not be loaded back")?;
    Ok(config)
}

fn print_messages(messages: &[MessageType]) {
    for m in messages {
        match m {
            MessageType::Info(s) => progress(s),
            MessageType::Error(s) => warn(s),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn occupied_profile_is_refused_before_anything_is_sent() {
        let unavailable = EntryStatus::Unavailable("keychain is locked".to_string());
        let unreadable = [
            "keychain is locked",
            "when the store is locked",
            "another program wrote",
            "allow the prompt",
        ];
        // (config file, credential store entry, what the refusal must say; empty = no refusal)
        let cases: [(bool, EntryStatus, &[&str]); 5] = [
            (false, EntryStatus::Missing, &[]),
            (false, EntryStatus::Present, &["already holds a secret"]),
            (false, unavailable, &unreadable),
            (true, EntryStatus::Missing, &["already exists"]),
            (true, EntryStatus::Present, &["already exists"]),
        ];
        for (config_exists, entry, wanted) in cases {
            let label = format!("config={config_exists} entry={entry:?}");
            match refuse_occupied_profile("trial", config_exists, || entry) {
                Ok(()) => assert!(wanted.is_empty(), "{label}: not refused"),
                Err(e) => {
                    let text = e.to_string();
                    assert!(!wanted.is_empty(), "{label}: refused: {text}");
                    for want in wanted.iter().copied().chain(["`trial`"]) {
                        assert!(text.contains(want), "{label}: no `{want}` in: {text}");
                    }
                }
            }
        }

        // With a config file the store is not read: no consent prompt.
        let refused = refuse_occupied_profile("trial", true, || panic!("store was read"));
        assert!(refused.is_err());
    }

    #[test]
    fn headless_flags_parse() {
        let m = crate::cli::cli()
            .try_get_matches_from([
                "openvtc",
                "setup",
                "--vta-did",
                "did:webvh:x:vta.example.com",
                "--unlock-code-file",
                "-",
            ])
            .expect("headless setup parses");
        let (_, setup) = m.subcommand().expect("setup");
        assert!(requested(setup));
        assert_eq!(setup.get_one::<String>("context").unwrap(), "openvtc");
        assert_eq!(
            setup.get_one::<Duration>("wait"),
            Some(&Duration::from_secs(1800))
        );

        let m = crate::cli::cli()
            .try_get_matches_from(["openvtc", "setup"])
            .expect("plain setup parses");
        let (_, setup) = m.subcommand().expect("setup");
        assert!(!requested(setup), "plain setup stays the wizard");

        assert!(
            crate::cli::cli()
                .try_get_matches_from(["openvtc", "setup", "--vta-did", "did:x"])
                .is_err(),
            "--vta-did needs --unlock-code-file"
        );
        assert!(
            crate::cli::cli()
                .try_get_matches_from(["openvtc", "setup", "--context", "c"])
                .is_err(),
            "--context alone is not headless"
        );
    }

    #[test]
    fn transport_flag_parses() {
        let headless = ["openvtc", "setup", "--vta-did", "did:x"];
        let headless = headless.into_iter().chain(["--unlock-code-file", "-"]);
        for (transport, expected) in [
            (None, Ok(None)),
            (Some("tsp"), Ok(Some(Protocol::Tsp))),
            (Some("didcomm"), Ok(Some(Protocol::DidComm))),
            (Some("rest"), Ok(Some(Protocol::Rest))),
            (Some("REST"), Err(())),
            (Some("http"), Err(())),
        ] {
            let argv = headless
                .clone()
                .chain(transport.into_iter().flat_map(|t| ["--transport", t]));
            let parsed = crate::cli::cli()
                .try_get_matches_from(argv)
                .map(|m| {
                    let (_, setup) = m.subcommand().expect("setup");
                    setup.get_one::<Protocol>("transport").copied()
                })
                .map_err(|_| ());
            assert_eq!(parsed, expected, "--transport {transport:?}");
        }

        assert!(
            crate::cli::cli()
                .try_get_matches_from(["openvtc", "setup", "--transport", "rest"])
                .is_err(),
            "--transport alone is not headless"
        );
    }

    #[test]
    fn next_step_names_the_join_command_for_the_profile() {
        for (profile, join, sign) in [
            (
                "default",
                "`openvtc community join <COMMUNITY_DID>`",
                "`openvtc repo sign`",
            ),
            (
                "work",
                "`openvtc community join --profile work <COMMUNITY_DID>`",
                "`openvtc repo sign --profile work`",
            ),
        ] {
            let line = next_step(profile);
            assert!(line.starts_with("Next: "), "{line}");
            assert!(line.contains(join), "{profile}: {line}");
            assert!(line.contains(sign), "{profile}: {line}");
            assert_eq!(line.contains("--profile"), profile != "default", "{line}");
        }
    }

    #[test]
    fn closing_line_names_each_grant_state() {
        let cases = [
            (
                GrantState::NotRequested,
                "Grant not requested: nothing was sent to the VTA.",
            ),
            (
                GrantState::NotUsed,
                "Grant not used. A new run needs a new grant.",
            ),
            (
                GrantState::MaybeUsed,
                "Grant may have been used. A new run needs a new grant for the existing context.",
            ),
        ];
        for (state, line) in cases {
            assert_eq!(state.closing_line(), line, "{state:?}");
        }
    }

    #[test]
    fn failed_attempt_maps_to_grant_state() {
        use super::provision_failure::GrantProblem;
        let cases = [
            (ProvisionFailure::NotAuthorised, GrantState::NotUsed),
            (ProvisionFailure::Unreachable, GrantState::NotUsed),
            (
                ProvisionFailure::GrantSpent(GrantProblem::Expired),
                GrantState::MaybeUsed,
            ),
            (
                ProvisionFailure::GrantSpent(GrantProblem::ReplyLost),
                GrantState::MaybeUsed,
            ),
            (ProvisionFailure::Other, GrantState::MaybeUsed),
        ];
        for (failure, state) in cases {
            assert_eq!(GrantState::after_attempt(failure), state, "{failure:?}");
        }
    }
}
