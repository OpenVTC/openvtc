# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

**A backup of an account with a hosted VTA can be restored.** Every restore of one ended with
"Imported config missing BIP32 seed". A backup made by 0.9.0 can be restored with 0.10.0,
but not with 0.9.0 itself. A backup does not hold a VTA that runs inside OpenVTC (the quick
start): where that VTA is missing, the restore is refused. Move the VTA to a hosted one first.

**An existing account is no longer overwritten without a question.** Setup refuses a profile that
already holds an account or its keys, for a new account and for a backup.
`openvtc setup --replace-account` replaces it, and asks first. The quick start never replaces the
keys of a VTA that are already in the credential store.

**Known limit.** After a quick start that failed, try again with a fresh profile:
`openvtc -p NEW-NAME setup`.

### Removed

- **`--unlock-code` / `-u`.** A passphrase on the command line can be read by other local
  users in the process list. The option now ends with an error that names the replacement:
  `--unlock-code-file <PATH>`, or `--unlock-code-file -` to read it from standard input, or
  neither to be asked. (#649)

### Added

- **`openvtc community join --persona-path <PATH>`.** With `--new-persona`, the persona is
  minted at the `did:webvh` path you name instead of one the hosting server assigns.

- **Move your VTA to a hosted VTA.** For a profile on the quick start (a VTA run inside
  OpenVTC), Settings → "Move my VTA to a hosted VTA" backs the VTA up (encrypted, in-process)
  and stops it. The hosted VTA's operator imports the backup with
  `pnm backup import <file> --move`, or OpenVTC imports it directly when it holds super-admin
  there. OpenVTC then checks that the hosted copy has taken over and repoints the account and
  `did-git-sign` at it. The DID, personas, credentials and OpenVTC's access are unchanged.
  The move can be undone until the hosted copy is confirmed, and a restart mid-move reopens on
  the move screen. Design: `docs/design/embedded-vta-move.md`.

- **Quick start: run a VTA inside OpenVTC.** A new setup option for someone with no VTA of
  their own. They pick a DID hosting service and paste its invite, pick a mediator (storm.ws
  is suggested), and OpenVTC sets a VTA up in the profile's directory and runs it in-process.
  - The VTA's DID is a `did:scid` the host publishes, so it resolves while OpenVTC is closed
    and keeps its identity if the VTA later moves to a hosted one.
  - OpenVTC's own key is the VTA's administrator, so there is no PNM grant.
  - The VTA renews its hosting account itself, starts with OpenVTC on the same loopback port
    each time, and stops cleanly on exit.

### Fixed

- **OpenVTC says when it and your VTA are of different versions.** If the VTA did not know the
  request for a persona's keys, the start-up screen called it temporary and advised a restart.
  It now says that an update is needed. Keys that need a persona no longer say "join a
  community first" when you have a persona that did not load.
- **The state sync understands the VTA's refusals again.** A device that was away longer than the
  VTA keeps deletions could not sync any more, and a record deleted on two devices at once stopped
  the sync for ten minutes.
- **A ping over a relationship is answered.** OpenVTC looked for the wrong listener, sent no answer
  and still wrote "pong sent". If an answer cannot be sent, the activity log now says so.
- **Typing fast on the main page loses no letter.** Each key was added to the text last shown
  on the screen, so of several keys in a row only the last one stayed. The same happened with a
  paste in a terminal that sends it as single keys. Look at the legal name and the other texts
  you saved there before.
- **A vote looks up the ballot box after its random wait,** not before it. A receipt your VTA
  has not checked is no longer shown as one it did not keep, and OpenVTC shows why your VTA did
  not accept the trustees' key.
- **A stored TSP message whose sender's DID document takes long to look up** no longer holds up
  the messages stored behind it. It arrives when the document is there.
- **A document with more than eight proofs is refused** before any of them is checked.

- **An action that never gets an answer ends after five minutes** and says so; it kept every
  later action of the same kind waiting. Replacing a signing credential is finished even
  then. (#648, #662)

- **Registering this device no longer warns that no binding was returned.** OpenVTC reads the
  answer a current VTA gives, and learns its own device id. (#637)

- **A setup whose grant expired or was used up asks for a grant to a new setup DID.** It told
  you to run `pnm acl delete` and grant the same DID again, which a current VTA refuses: a DID
  whose entry was deleted is not taken back. The page makes a new setup DID and shows its
  command.

- **A signed DIDComm message is accepted only when it is signed with one of the
  sender's authentication keys** (security, `affinidi-messaging-sdk` 0.59.4). Any other
  key in the sender's DID document, such as one meant only for `assertionMethod`, was
  accepted too.
- A DIDComm message addressed to the profile's own mediator is sent to it directly; it was
  wrapped in a forward the mediator refuses (`affinidi-messaging-sdk` 0.59.3).

- A post-quantum peer whose `did:peer` carries both a DIDComm and a TSP key now resolves;
  it was refused as too long (`affinidi-did-resolver-cache-sdk` 0.11.5). (#685)

- **Commit signing against a VTA with owner namespaces.** A VTA past vta-service 0.99
  keeps a key in its creator's namespace (VTI-B084), so did-git-sign, which signs as a
  credential of its own, no longer found the persona key the account created. openvtc now
  asks the VTA who owns the key, names it with that owner when proving a signer, writes it
  into did-git-sign's credentials (did-git-sign 0.45), and records it for identities set up
  before.

- **`openvtc community join` hears the community's answer over TSP.** The command sent the
  join request with one TSP relationship store and listened with another, so the verdict and
  the membership credential were discarded and the join stayed Pending after an administrator
  admitted it. The sender and the listeners now share one store, as in the TUI. A join left
  Pending by this recovers when the command is run again with `--persona`.

- **First-time setup no longer stops at "This Trust Context is already in use"**
  ([#632](https://github.com/OpenVTC/openvtc/issues/632)). The context probe counted every
  DID in the context, including the `did:key` admin identity setup had just rotated into
  it, so every fresh context read as holding one persona. It now counts persona methods
  only (`did:webvh` and `scid:vh`), the same set the rebuild plan lists; `openvtc-core`
  exports them as `context_probe::PERSONA_DID_METHODS`.

### Changed

- **Dependencies: `vta-sdk` 0.125, `vta-service` 0.118,** with affinidi-tdk 0.65,
  affinidi-messaging-sdk 0.63, trust-tasks 0.49 and did-git-sign / vgi-core 0.48.
  `openvtc-core`'s public API carries their types, so this is a breaking change for its users.

- **A new unlock code or export passphrase needs at least 12 characters** (it was 8), at least
  five of them different, and is refused if it is a plain sequence or a common password. A
  code you already have still unlocks; a weak one draws a warning. (#649)

- **Moving to a hosted VTA switches over only when you confirm it.** The check of the hosted
  copy no longer does it by itself: press Ctrl-O after it. An address typed for the hosted VTA
  must be public `https`. (#650)

- **A community that does not sign its answers cannot send a personhood challenge.** The
  answer must be signed and must answer your own request. (#647)

- **Device access says what a device can do in data rooms.** The screen said a device
  signs and presents as you. In data rooms it acts under its own identifier: your VTA
  doesn't show it your sealed rooms, and it can't write in them as you.

- **dtg-credentials 0.18 → 0.19.** Its API takes and returns `std::time::SystemTime`
  instead of chrono's `DateTime<Utc>`, so the conversions at that boundary are gone.
  Credentials, signatures and stored data are unchanged.

- **vta-sdk 0.114 → 0.117,** with affinidi-tdk 0.61, affinidi-messaging-sdk 0.59, trust-tasks
  0.48 and did-git-sign / vgi-core 0.47. (#684)

- **vta-sdk 0.111 → 0.114, with the line it is built on:** affinidi-tdk 0.59,
  affinidi-messaging-sdk 0.57, trust-tasks-rs / trust-tasks-capability-client 0.47
  (a Trust Task's `proof` may now be a proof set), dtg-credentials 0.19 and
  did-git-sign / vgi-core 0.46. The tests move to vta-service 0.107, vta-backup 0.67,
  vta-test-support 0.26, vti-vetting-pcs 0.48 and vti-voting 0.44. A device-access
  narrow leaves the entry's attestation grants as they are.

- **openvtc no longer depends on chrono.** Both crates use
  `std::time::SystemTime` / `Duration`, `affinidi-time` and `time` (for
  calendar days and formatting); `openvtc_core::time_compat` is gone, and its
  remaining helpers plus the TUI's date formatting live in
  `openvtc_core::time_fmt`. Stored data stays readable: every persisted time
  (config, account, persona and community records, caches, the vetting book)
  is still written as RFC 3339 with `Z` and 0/3/6/9 fractional digits, and
  dates as `YYYY-MM-DD`, exactly as before, with fixture tests for each record
  in the form earlier releases wrote. The TUI shows the same text. A span that
  would have been negative (a peer clock ahead of ours) now saturates at zero.
  chrono is still in the graph through the VTI / SDK crates, so the
  RUSTSEC-2026-0543 ignore stays.

- **Dependencies move to the chrono-free stack generation, on didwebvh-rs 0.11.**
  vta-sdk 0.106 → 0.111 (with vta-service 0.104, vta-backup 0.64,
  vti-vetting-pcs 0.45, vti-voting 0.41 and vta-test-support 0.23), affinidi-tdk
  0.53 → 0.55, affinidi-messaging-sdk 0.54 → 0.55, affinidi-data-integrity
  0.10 → 0.11, affinidi-did-resolver-cache-sdk 0.10 → 0.11, didwebvh-rs 0.8.6
  (yanked) → 0.11, trust-tasks-rs 0.44 → 0.46, trust-tasks-build 0.3 → 0.4,
  dtg-credentials 0.17 → 0.18, and did-git-sign / vgi-core 0.43 → 0.45. These
  APIs take `SystemTime`, `std::time::Duration` and `affinidi_time`'s
  `Rfc3339Timestamp` / `Rfc3339Date` instead of chrono types, which openvtc
  now uses directly (see the entry above), so nothing OpenVTC has stored
  changes shape. A new Trust Task is stamped in
  whole seconds. did:webvh logs now follow didwebvh-rs 0.11: an unknown
  `parameters.method` is refused and every proof of a proof set is verified.

- **Dependencies: `vta-sdk` 0.106, `vta-service` 0.99.** `did-git-sign` / `vgi-core` 0.43
  (the same VGI on `vta-sdk` 0.106); in tests `vta-test-support` 0.18, `vta-backup` 0.59,
  `vti-vetting-pcs` 0.40 and `vti-voting` 0.36. `vta-sdk` 0.105+ verifies the agent's
  signature on refusals as well as results, and refuses an unsigned one
  (`VtaError::UnsignedReply`, shown as a contract error). `openvtc-core`'s public API carries
  `vta-sdk` types, so this is a breaking change for its users.
- **Dependencies: `vta-sdk` 0.103, `vta-service` 0.96.** `did-git-sign` / `vgi-core` 0.42
  (the same VGI on `vta-sdk` 0.103), `didwebvh-rs` 0.8.6; in tests `vta-test-support` 0.15,
  `vta-backup` 0.56, `vti-vetting-pcs` 0.37 and `vti-voting` 0.33. `vta-sdk` 0.103 is breaking
  only for the VTA's vtaPin verifier, which OpenVTC does not use, but `openvtc-core`'s public
  API carries `vta-sdk` types, so this is a breaking change for its users. The `git_signing_e2e`
  suite runs again: the transport harness it needs is back in `vta-service` /
  `vta-test-support`.
- **Dependencies: the affinidi TDK 0.53 generation, `vta-sdk` 0.102, `vta-service` 0.95.**
  `affinidi-tdk` 0.53, `affinidi-messaging-sdk` 0.54, `affinidi-data-integrity` 0.10,
  `affinidi-did-resolver-cache-sdk` 0.10, `affinidi-did-web` 0.3, `affinidi-status-list` 0.3,
  `affinidi-messaging-delivery` 0.3.5, `agent-names` 0.3, `didwebvh-rs` 0.8.5,
  `dtg-credentials` 0.17, trust-tasks 0.44 (`trust-tasks-build` 0.3.1), `did-git-sign` /
  `vgi-core` 0.41 (the same VGI on `vta-sdk` 0.102); in tests
  `vta-backup` 0.55, `vta-test-support` 0.14, `vti-vetting-pcs` 0.36, `vti-voting` 0.32 and the
  test mediator 0.60. `openvtc-core`'s public API carries these crates' types, so this is a
  breaking change for its users. Hidden vetting and elections follow the VTA onto PCS 0.2
  (a helper key per vetter period, a token key per label, a registrar key per election); the
  client passes the published key lists through unchanged, and only the in-process community
  and registrar in the tests change.
- **Dependencies: `vta-sdk` 0.98, `vta-service` 0.90.** `did-git-sign` / `vgi-core` 0.40,
  `vta-test-support` 0.9, the test mediator 0.58.
- **Dependencies: `vta-sdk` 0.97, `vta-service` 0.89.** `did-git-sign` / `vgi-core` 0.39,
  trust-tasks 0.43, `affinidi-tdk` 0.51, `affinidi-messaging-sdk` 0.52; the generated
  optional collections are now `Option`, read as empty when absent.
- **Dependencies: `vta-sdk` 0.95, `vta-service` 0.88.** `did-git-sign` / `vgi-core` 0.38
  (the same VGI on `vta-sdk` 0.95), and in tests `vta-test-support` 0.7, `vti-vetting-pcs`
  0.28 and `vti-voting` 0.24. No source changes. This is the line the embedded VTA builds on.

### Security

- **A profile is opened with keys of earlier releases only until it has been opened once with
  its own.** Before, they were tried each time. (#649)
- **A message that was already handled stays refused after a restart.** Messages are
  remembered for each sender, and one sender cannot push out another's. (#650, #661)
- **A personhood challenge is accepted only as the answer to your own request,** from the
  community and for the persona it was made for. (#647)
- **Only this installation's own entry counts as this device** in the list of devices, and a
  key that a relationship still uses is not removed by a sync. (#650)
- **An old signing credential that could not be revoked is named** where you can see it;
  before, only the log said so. Text of a transport error is cleaned before it is shown. (#648)

- **The OpenPGP card support is on `rsa` 0.10**, which fixes the Marvin timing attack
  (RUSTSEC-2023-0071, GHSA-c38w-74pg-36hr). Through `pgp` 0.21 → 0.23, `openpgp-card-rpgp` 0.9 → 0.11 and
  `openpgp-card` 0.8. Keys already on a card and saved configs are unaffected. (#687)

- **The claim-type table no longer falls back to the compiled copy (OVT-B010).** An agent
  answering `persona/claim-types/list` with "unsupported task" used to make OpenVTC mask
  values with its own spec 0.1 table instead of the agent's. Before `vta-sdk` 0.105 that
  refusal was unsigned, so anyone on the path could forge it and silently drop a
  deployment's own claim types. It is now an error like any other failed read, and the
  Identity pane only draws from the compiled copy before the agent's table has been read,
  and says so.
- **Fixed versions of two dependencies:** `serde_json` 1.0.157 (RUSTSEC-2026-0649,
  RUSTSEC-2026-0650) and `p521` 0.14.1 (RUSTSEC-2026-0662). (#654, #667)
- **RUSTSEC-2026-0620** (`curve25519-dalek` AVX-512 backend). Both copies move to a fixed
  version: 5.1.0, and 4.1.4 under `ed25519-dalek` 2.2. No build here used that backend: the
  4.x copy has it only with a nightly toolchain. `sha2` moves off the yanked 0.11.2.

### Documentation

- **Linux runtime libraries** ([#633](https://github.com/OpenVTC/openvtc/issues/633)). The
  README names `libpcsclite.so.1` and `libdbus-1.so.3`, which the Linux binary needs
  before it will start, with the package for each distribution.

## [0.9.0] - 2026-11-24 (cut to release/0.9)

### Added

- **A community may declare `issuerScope: directed`**
  ([#626](https://github.com/OpenVTC/openvtc/pull/626)). DTG Core Credentials 0.16 makes a
  community `directed` at minimum and `public` where it is open to outsiders. Role VACs,
  a renewed VMC and an invitation credential are accepted with either scope; `pairwise`
  is still refused. In `openvtc-core`, `INVITATION_ISSUER_SCOPE` is replaced by
  `INVITATION_MIN_ISSUER_SCOPE`.

### Changed

- **VTA reply health comes from `vta-sdk`**
  ([#627](https://github.com/OpenVTC/openvtc/pull/627)). The recovery supervisor reads
  `VtaClient::receive_health()`, which counts every DIDComm and TSP request on the admin
  session. Breaking for `openvtc-core`: the `vta_receive_leg` module is removed and
  `devices::{register, list, heartbeat}` no longer take a `ReceiveLegTracker`.
- **Dependencies for the Fig release.** `did-git-sign` / `vgi-core` 0.37, `vta-sdk` 0.94.1,
  `dtg-credentials` 0.16, `affinidi-tdk` 0.50, `affinidi-messaging-sdk` 0.51 and
  `trust-tasks` 0.41.3, with the matching VTI test crates; one node of each in the graph.

## [0.8.0] - 2026-11-24 (cut to release/0.8)

### Security

- **The unlock-code key has a random salt of each profile's own**
  ([#566](https://github.com/OpenVTC/openvtc/issues/566)). It used one fixed Argon2id
  salt for every install, so the work of attacking one stored config was shared across
  all users. A profile still in the old format is moved to the new one the first time it
  is unlocked, in a single store write that cannot leave it unopenable. Once moved, it
  cannot be opened by an earlier release.
- **Encrypted config blobs are bound to their profile**
  ([#569](https://github.com/OpenVTC/openvtc/issues/569)). The secured config and the
  protected tier of `config.json` carry the profile name (and a format tag) as AES-GCM
  associated data, and each kind of blob has its own HKDF label, so a blob copied into
  another profile no longer opens there. Exports are bound to no profile and use the
  export label in the key derivation, as the docs already claimed. Older blobs and
  exports still open and are rewritten on the next save. Renaming a profile by hand now
  makes it unopenable; move one with export and import.
- **The activity log is encrypted** ([#568](https://github.com/OpenVTC/openvtc/issues/568)).
  It names contacts, aliases and community DIDs and was stored in clear in `config.json`;
  it now lives in the encrypted tier, and an older config's log moves there when it is
  next opened. Every entry is stripped of control, bidi and zero-width characters and
  capped at 1024 characters as it is added, since many quote what a peer sent.
- **`config.json`, exports and startup-failure reports are written atomically and
  owner-only from creation** ([#567](https://github.com/OpenVTC/openvtc/issues/567)). A
  crash mid-save leaves the previous file instead of a truncated one; a new profile
  directory is created `0700`; an export refuses to write through a symlink.
- **Secrets are held in wiping types on more paths**
  ([#570](https://github.com/OpenVTC/openvtc/issues/570)): the Settings passphrase
  forms and their actions, the unlock code typed or read at start-up, the VTA session
  token from setup, and decrypted config plaintext. A vetting ticket's `Debug` output
  no longer shows its code or secret, and ticket codes are compared with `subtle`.

### Changed

- **The Fig release line.** `vta-sdk` 0.92, `affinidi-tdk` 0.49, `affinidi-messaging-sdk`
  0.50, `trust-tasks` 0.41, `dtg-credentials` 0.15 and `did-git-sign` 0.35 (and the
  matching VTI test crates), so this release talks to Fig VTAs and VTCs. DIDs are listed
  through the VTA's method-neutral `vta/dids/list`, so the setup probe sees a context's
  DIDs of every method and a context deletion's confirmation lists them all, not only
  did:webvh. Elections read with `vta/pcs/voter/read/0.7`. The build is pinned to Rust
  1.100.0 (`rust-toolchain.toml`); the minimum supported Rust stays 1.95.0.
- **A personhood presentation signs its challenge.** `proof.challenge` is now set as a
  signed proof option rather than added after signing: a Fig VTC (affinidi-data-integrity
  0.8.3 and later) hashes it with the proof configuration, so an unsigned one failed
  verification there. The challenge is still also written to `nonce`.
- **A change rebuilds only the panels that show it**
  ([#612](https://github.com/OpenVTC/openvtc/issues/612)): the main page's sync from
  `Config` is split per panel (`sync_panels`), and each caller rebuilds the panels
  that read what it changed — an inbox task, a relationship, the vetting book, a
  community's favourite mark, a setting — instead of every panel. Startup, a load, a
  persona or membership change, the agent-name cache and inbound messages still
  rebuild them all. Text that changes with the clock alone — a credential turning
  "expired", a join awaiting its acknowledgement, a vetter grant expiring — was
  refreshed by whichever full rebuild came next; it is now refreshed once a minute
  (credentials, communities and vetting panels), so it is never more than a minute
  late. The vetting page's last two loop-side follow-ups are effect steps:
  reading requirements again plans the hidden-vetting challenge and the vetter pass
  as steps that run even after a refusal or a give-up, and Enter on the attestation
  form plans the hidden attestation or the enrolling pass. No visible change.
- **Vetting, Rooms, Elections and Repos use the reducer + effect shape too**
  ([#612](https://github.com/OpenVTC/openvtc/issues/612)): each panel's handlers are a
  pure `plan` (no I/O, no awaits) that returns an ordered list of steps, and a runner
  that does the persona's key lookup and signing, claims the domain, applies what a
  started request changes only once the claim succeeds, spawns the job and saves —
  in the order the handlers did. The vetting page plans every action but reading
  requirements again and the attestation, which a loop-side pass still follows.
  No visible change.
- **The communities panel's context actions use the reducer + effect shape of the
  identity, relationship and inbox panels** (part of
  [#612](https://github.com/OpenVTC/openvtc/issues/612)): a pure `plan` decides what a
  delete, device-access read, grant or revoke asks the VTA, and a runner claims the
  domain, spawns the job and only then marks the view busy. No visible change.
- **Context-path validation comes from vta-sdk**
  ([#610](https://github.com/OpenVTC/openvtc/issues/610)): `vta_sdk::context_path` and
  `vta_sdk::identifier` replace the local copy, and accept and refuse exactly what it
  did, with the same messages.
- **The UI says *community* for a community and *VTC* only for the service behind it**
  ([#554](https://github.com/OpenVTC/openvtc/issues/554)), as the README's glossary has
  it: the Communities and TSP panels label the community's DID "community", and the CLI
  help asks for "the community's DID".
- **Every vetting, repos, rooms and elections view, and every overlay, takes exactly
  the keys its footer lists** ([#580](https://github.com/OpenVTC/openvtc/issues/580)).
  Vetting forms take Tab/↑/↓ only where there is another field, ←/→ only on a choice and
  Space only on a box to tick, and a key a form does not take says so instead of moving
  the focus off it. A list's verbs are listed and taken only when there is a row for
  them. Repos takes its "this machine" keys only where they apply to the highlighted
  repository; an overlay says which keys it does not take instead of swallowing them.
- **Joining a community no longer freezes the rest of the app**
  ([#529](https://github.com/OpenVTC/openvtc/issues/529)). The join runs as a job on the
  main loop instead of a nested event loop, so saves, inbound messages, VTA supervision
  and timers carry on while it runs. Esc, F10 or an error cancels a resolve, discovery or
  launch at once, and the steps already taken are undone in reverse — except once the
  join request is being sent: then the exit waits for it, so the request is recorded and
  the persona the community now holds is kept. Messages from that community wait until
  the request is recorded, so a fast answer is not dropped. A join job that
  panics reports "Joining a community failed (internal error)."
- **The runtime loop is a `Runtime` struct with one method per event**
  ([#528](https://github.com/OpenVTC/openvtc/issues/528)), and its arms are tested on
  their own. Rooms and elections share one community request/reply engine, and the
  replies awaited by thread are held in a `PendingReplies` table the runtime owns
  instead of three process-wide statics
  ([#534](https://github.com/OpenVTC/openvtc/issues/534)). Every TUI save goes through the
  save scheduler, and background work is spawned through one `Job` / `dispatch` shape
  ([#535](https://github.com/OpenVTC/openvtc/issues/535), in part).
- **Less work per loop turn** ([#555](https://github.com/OpenVTC/openvtc/issues/555),
  [#556](https://github.com/OpenVTC/openvtc/issues/556),
  [#565](https://github.com/OpenVTC/openvtc/issues/565),
  [#557](https://github.com/OpenVTC/openvtc/issues/557)). The published state is shared
  (`Arc<State>`) rather than copied three times a turn, and two idle timers no longer
  re-publish it. Config sync no longer reads did-git-sign's files or re-checks every VRC
  for post-quantum proofs; persona labels, membership counts and relationship keys are
  looked up by map. Personas load three at a time at startup, and one that fails no
  longer stops the rest (their progress lines can interleave). VTA retries are jittered,
  and `OPENVTC_DEBUG_LOG` is rotated once it passes 50 MiB.
- **CI runs the `#[ignore]`d end-to-end suites on every PR**
  ([#537](https://github.com/OpenVTC/openvtc/issues/537)); CONTRIBUTING states when a
  test may be ignored.

- **One confirmation rule** ([#579](https://github.com/OpenVTC/openvtc/issues/579)). A destructive or outward-facing action
  is armed by its key and committed by `y` alone; Enter — the key that opened the view —
  now cancels like any other key. Every prompt ends "y: confirm · any other key:
  cancel". Affected: community delete/leave/cancel-join, device-access revoke, Inbox
  dismiss/clear-all, relationship and credential remove, invitation credential
  delete/purge, agent-name remove, persona deletions, capability toggle, vetting
  abandon/delete-ticket/withdraw/decline, local-face delete, make-reusable and
  forget-contact. Typed-word confirmation stays for WIPE, RESET and context deletion.
- **Now confirmed** ([#579](https://github.com/OpenVTC/openvtc/issues/579)): Inbox `r` (the rejection is sent to the peer),
  Settings "Remove the unlock code", and Communities `m` (issue VMC) and `R` (renew).
- **A key table per view, a `?` overlay, feedback for unused keys**
  ([#580](https://github.com/OpenVTC/openvtc/issues/580)). Every main-page footer is drawn from the view's key table in one
  format (`key: does · key: does`, one key vocabulary); `?` lists exactly the focused
  view's keys and the global ones; a key a view does not take says "x does nothing here
  — ? lists this panel's keys" in the footer row. Help / Status's shortcut list comes
  from the same table.
- **Consistent keys** ([#580](https://github.com/OpenVTC/openvtc/issues/580)): archive is `x` on the VTA invitation list (was
  `r`), show archived is `v` there (was `i`), refresh is `r` (was Tab); Communities
  joins with `n` (was `j`), and `j`/`k` move there and in the menu, as in rooms and
  elections. TSP Relationships takes ↑/↓ and Esc.
- **Text fields have a cursor** ([#578](https://github.com/OpenVTC/openvtc/issues/578)). Every main-page form field is edited
  through `tui_input`: ←/→, Ctrl+←/→ and Home/End move within the field (they no longer
  switch panels), Backspace/Del delete either side, Ctrl+A/E/U/W/K edit, and no Ctrl or
  Alt chord types its letter. A paste is inserted at the cursor on the main page and in
  setup (it was appended on one and replaced the whole field on the other); the typed
  WIPE/RESET/DELETE words still take no paste.
- **The header names the class of a messaging failure** ([#585](https://github.com/OpenVTC/openvtc/issues/585)): "✗ mediator
  unreachable", "mediator refused us", "mediator incompatible", "mediator not answering"
  … with "see Help". Help / Status shows the class, the full reason and what to do,
  and `r` there reconnects; so does Enter on the Settings mediator row. "Messaging
  unavailable" messages name the class and the remedy. The identity pane offers the
  holder-grant command only for a refusal, never for an unreachable agent.
- **Notifications** ([#584](https://github.com/OpenVTC/openvtc/issues/584)): the Inbox badge counts what was sent to you, not
  your own pings and requests; Communities and Vetting carry badges of their own; the
  activity log draws errors and warnings in colour with a glyph.
- **Setup: Esc goes back** ([#588](https://github.com/OpenVTC/openvtc/issues/588)) on every wizard page that has a page before
  it, keeping what was typed (it used to clear the field); choice pages say so. The
  setup DID is kept for the whole run, so going back and forward does not invalidate a
  PNM grant. The boxes no longer carry their own "Step x/y" counters beside the
  header's sections.
- **Wording** ([#554](https://github.com/OpenVTC/openvtc/issues/554)): British spelling in the UI strings that were American;
  the profile's secret is the "unlock code" in Settings and the CLI as in setup; README
  glossary and CONTRIBUTING wording convention.
- **Status lines are typed** ([#577](https://github.com/OpenVTC/openvtc/issues/577)): every panel's status carries a severity
  set by the code that produced it; the colour no longer comes from the wording.

- **Inbound dispatch and the join protocol live in `openvtc-core`**
  ([#530](https://github.com/OpenVTC/openvtc/issues/530)). `process_inbound_message` and
  what it reports (`InboundEffects`, the off-loop `VerifyJob`s) moved from the CLI to
  `openvtc_core::inbound`; relationship-DID key creation to
  `openvtc_core::relationships::keys`; the join sequence's protocol steps (manifest over
  HTTP, context choice, submit transport, signed submit, pending record, persona
  rollback) to `openvtc_core::join::sequence`, and the join status poll to
  `openvtc_core::join::status_poll`. The TUI and `openvtc community join` now send a join
  through the same code. `openvtc community join` prints a line when the submit goes
  over a different transport than the community prefers, as the TUI already did.
- **One registry decides which inbound message types are accepted and who handles them**
  ([#531](https://github.com/OpenVTC/openvtc/issues/531)). The transport's accept gate
  and the dispatcher are both derived from `openvtc_core::inbound::registry`, so a
  handler cannot exist for a type the gate drops. The gate no longer admits whole
  namespaces no handler claims (any `spec/vtc/*`, the legacy `openvtc/vtc/*` authority,
  any `linuxfoundation.org/openvtc/*`): those messages were already ignored by the
  dispatcher as unknown, and are now dropped at the gate instead, still logged at `warn`.
- **Remote failures carry a typed class** ([#536](https://github.com/OpenVTC/openvtc/issues/536)).
  A VTA call that fails now reports whether the VTA was unreachable, timed out, refused
  our credentials, answered in a shape this client cannot read, did not know the thing,
  refused with a reason, or failed on its side — in the message (e.g. `VTA timed out:
  …` where it used to say `VTA Error: …`) and as data. Startup's "couldn't reach the
  VTA" guidance follows the class.
- **Library API** (`openvtc-core`, additive unless noted): `inbound` (`process_inbound_message`,
  `apply_inline`, `InboundEffects`, `ThreadedReply`, `VerifyJob`, `PreVerified`,
  `Arrival`, `Deferred`, `registry::{ROUTES, Family, TypeMatcher, Route, classify}`);
  `relationships::keys`; `join::sequence`; `join::status_poll`; `vta_task::{retry,
  retryable, MAX_ATTEMPTS}`; `capabilities::CAPABILITY_TYPE_PREFIX`;
  `OpenVTCError::Remote` with `RemoteService`, `RemoteKind`, `ErrorClass`,
  `OpenVTCError::{vta, remote, class, remote_kind}` and `errors::class_of`;
  `DiscoverError::kind` and `MessagingError::class`; a `test-support` feature (test-only
  hooks). **Removed:** `didcomm::OPENVTC_CATCH_ALL_PATTERN` (the gate is the registry
  now; `didcomm::routes_inbound_type` still answers whether a type is admitted). Errors
  that were `OpenVTCError::Vta(String)` from VTA calls are now `OpenVTCError::Remote`.

- **Faster startup, sends and `health`** ([#557](https://github.com/OpenVTC/openvtc/issues/557),
  [#559](https://github.com/OpenVTC/openvtc/issues/559),
  [#560](https://github.com/OpenVTC/openvtc/issues/560)). A persona's VTA-held keys are
  fetched concurrently, and relationship keys at most 8 at a time. TSP discovery shares
  one DID resolver, so its cache is used, and the status-list and manifest HTTP clients
  are built once. `openvtc health` resolves and probes up to 4 parties at once, and still
  prints them one at a time.

- **The OS keyring is written only when the secured config changed**
  ([#564](https://github.com/OpenVTC/openvtc/issues/564)), not on every save: fewer
  Keychain prompts, Secret Service round trips and, on token profiles, card touches.
- **Library API** (breaking for code that uses `openvtc-core` as a library):
  `UnlockCode` now holds the code and derives against the stored salt, and
  `Config::unlock_code` is the new `UnlockKey`; `SecuredConfig::save` takes an
  `UnlockKey`; `ProtectedConfig::save`/`load` take a `ProtectedBinding`;
  `PublicConfig::logs` is now the read-only `legacy_logs`, with the log in
  `ProtectedConfig::logs`; `passphrase_encrypt_v2` and its `_blocking` form are
  replaced by `passphrase_encrypt` and `passphrase_encrypt_blocking`, which write the
  `OPV3` format.
- **Backup import writes the secured config before the config file, and only gives a
  profile an unlock key when it is protected by an unlock code.** An import of a
  plaintext-protected backup used to write a passphrase-sealed secret the next load
  refused.
- **`OpenVTCError` is now `#[non_exhaustive]`** (breaking for code that uses
  `openvtc-core` as a library). A `match` on it outside `openvtc-core` needs a
  wildcard arm. From now on a new error variant is not a breaking change, so a
  fix that needs one can be backported to a release branch as it is.

### Fixed

- **Rooms: an acceptance that cannot start says why**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). When the persona's key lookup or
  the request failed, the "busy" note replaced the real reason; the reason is now shown,
  and "busy" only when the lane is busy.
- **Rooms: accepting while a request is still unanswered is refused, not left stuck**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). The acceptance was set to
  "Collecting" with nothing sent, and stayed there. The press now changes nothing and
  says "A request to this community is still waiting — try again when it answers.",
  as Elections refuses the same case.
- **Rooms: a step whose key lookup fails is given up, not retried every tick**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). A follow-on step (a page read,
  an acceptance step, a renewals check) whose persona key could not be read was retried
  and its error rewritten on every tick. It now shows the reason once and stops until
  the person acts again, as Elections does.
- **Repos: a failing forge-link check is reported once and backs off**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). A link-status poll that kept
  failing (the persona's key, the send, or no answer) repeated its error every 5 s. A
  failure is now said once until it changes or a poll is answered, and each failure in a
  row doubles the wait before the next poll, up to 60 s; the panel shows the current
  interval. A send that failed or a poll that went unanswered was silent before and is
  now said too.
- **Vetting: a vetter request that cannot be built leaves nothing behind**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). If the request document failed
  to build after the request was prepared, the prepared request stayed in the
  application as though sent. It is now forgotten, as it already was when the signing or
  the send failed.
- **Vetting: a submission-challenge request that cannot be signed is un-filed**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). When the persona's key lookup or
  signing failed, the challenge question stayed filed as though asked until its reply
  window ran out. It is now un-filed, as it already was when the send failed.
- **Vetting: a hidden attestation with no VTA connected says so, not "busy"**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). Attesting the hidden way with no
  VTA session said the hidden-vetting work was busy. It now says the VTA is not connected
  and the request stays open; "busy" is said only when the VTA is busy.
- **Six messages no longer show a long run of spaces mid-sentence**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). A line of text wrapped in the
  source without its trailing `\` carried the next line's indentation into the message:
  the hidden-vetting key-recovery mismatch, the identity panel's "worlds apart" warning,
  three wallet join messages (session expired, unreadable answer, no answer) and the
  unreadable directory-disclosure failure. A source check now catches the mistake.
- **Vetting: a session that cannot be opened leaves the request as it was**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). When the persona's key lookup or
  signing failed, the request stayed in an open session in memory (not saved) that no
  applicant ever received; it is now put back where it stood. And when the question
  asking the community for its requirements could not be sent, the page still counted
  it as asked, so the next Enter opened the session without the requirements; it now
  asks again.
- **Vetting: a decline or withdrawal that cannot be built is undone**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). If the decline or withdrawal
  document failed to build, the request stayed declined, or the statement marked
  withdrawn, in memory with nothing sent. Both are now put back, as they already were
  when the signing or the send failed.
- **Hidden vetting: an enrolment or draw that cannot be signed is un-filed**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). When the persona's key lookup or
  signing failed, the enrolment question, and a draw's question and in-flight record,
  stayed in the book as though sent until the reply window ran out. They are now taken
  back, as a failed send already did, so the schedule asks again on its next pass.
- **Vetting: starting an application while another vetting send runs says it started**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). The application was saved, but
  the busy warning replaced "Application started.", so it read as refused. The status
  now says it started and that its requirements wait until the other send finishes (m
  asks then).
- **Vetting: refreshing a hidden application while busy keeps the busy refusal on screen**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). `m` on a hidden-vetting
  application while another vetting send ran refused the requirements question, but the
  submission-challenge request that follows replaced the refusal with "Asking the
  community for a submission challenge…". The challenge is still asked, quietly, when
  the requirements were refused or failed.
- **Hidden vetting: "get tokens" (`d`) no longer covers a failure with its summary**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). The per-community summary was
  shown after the vetter pass even when the pass had just said a warning or an error
  (a question to a community that could not be sent), which hid it. The failure now
  stays on the status line; the summary is shown otherwise.
- **Hidden vetting: a key-binding question that cannot be signed is un-filed**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). The question asking a community
  which hidden-vetting key it bound you to stayed filed as though sent when the signing
  failed. It is now un-filed, as a failed send already did; it is asked again after the
  usual re-ask interval.
- **Rooms: a refresh on a busy lane says so**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). Opening the panel or pressing `r`
  while another Rooms request held the lane read nothing and said nothing, so an empty
  panel sat at "asking the community…" indefinitely. It now says the lane is busy and to
  press `r` once it finishes, including on the loading screen.
- **Rooms: renewals collected before the VTA disconnected are no longer retried for ever**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). The step handing them to the VTA
  was kept and retried on every tick while no VTA was connected. It is now dropped; the
  first read once a VTA is connected collects the renewals again.
- **Elections: opening an election on a busy lane changes nothing but the status**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). The refused press still reset
  which community the view reads from and the membership it presented. Those now change
  only once the read is under way.
- **Elections: a list refresh on a busy lane says so**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). Opening the panel or pressing `r`
  on the list while another Elections request held the lane read nothing and said
  nothing. It now says the lane is busy and to press `r` once it finishes, including on
  the loading screen. The VTA's held election notifications are still read: they come
  from the VTA on a lane of their own.
- **Repos: saving the workspace settings no longer blocks the app on the disk**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). Saving the settings form checked
  the directory and wrote the settings file on the event loop, and opening the panel read
  the file there too. Saving is now a workspace job, shown as running while it writes,
  and refused while another workspace job (which may write the same file) runs; opening
  reads the file on the blocking pool.
- **Repos: an unreadable workspace settings file is said when the panel opens**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). The warning that the settings
  could not be read (and the defaults are used) was cleared at once by the read the
  panel starts, so it was never seen. It is now shown after that read starts.
- **Hidden vetting: enrolment, draw and key-binding failures are logged**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). A hidden-vetting enrolment or
  token draw that could not be signed, and a key-binding question that could not be sent,
  were shown only on the status line, so the next status replaced them. They now go to
  the activity log too.
- **Vetting: the VTA context chosen for an application's face is saved**
  ([#614](https://github.com/OpenVTC/openvtc/pull/614)). Choosing, making or wearing a
  face, or sending a card, picked the application's VTA context and kept it in memory
  without saving it, even when the press was then refused as busy. The context is now
  kept only once the job goes ahead, and saved with it; a card whose key lookup fails
  takes it back.
- **A vetting send no longer starts alongside one already running**
  ([#609](https://github.com/OpenVTC/openvtc/issues/609)). A vetting step the app sends on
  its own (a refresh, a hidden-vetting step, a grant check) freed the vetting busy-guard
  when it finished, even while a send the person started still held it, so a second
  press could start a second send. Background work the app starts on its own now frees
  only what it claimed.
- **Headless commands say what the `OPENVTC_*` trust-anchor overrides did**
  ([#611](https://github.com/OpenVTC/openvtc/issues/611)). `community join`, `repo …`,
  `signing …` and `setup --vta-did` applied the overrides silently; they now print each
  ignored variable (release builds refuse trust-anchor overrides) and any applied
  override to stderr, as the TUI shows them in its activity log.
- **The identity forms draw the caret where the cursor is**
  ([#578](https://github.com/OpenVTC/openvtc/issues/578)). It was always drawn at the end
  of the text, though ←/→ moved the cursor; a choice (the value type) shows none.
- **Ctrl+V pastes a ticket link into "Ask a vetter" again, and `y`/`u` copy the code and
  link on the full-screen ticket** ([#580](https://github.com/OpenVTC/openvtc/issues/580)).
  Both were listed but did nothing.
- **A failed join submit no longer deletes a persona the join reused**
  ([#529](https://github.com/OpenVTC/openvtc/issues/529)). Only a persona the join itself
  minted is rolled back.
- **A standalone persona mint is written to disk in one save**, including its origin
  context ([#535](https://github.com/OpenVTC/openvtc/issues/535)), and the save no longer
  blocks the event loop.

- **Nothing essential is clipped at 80x24** ([#576](https://github.com/OpenVTC/openvtc/issues/576)): all twelve menu items fit
  (the activity log shrinks to 4 rows below 32 rows; the menu scrolls to the selection
  on anything shorter, and is wide enough for its longest item); the footer row leads
  with `F10: quit` and `?: keys` and keeps only whole hints; setup step 1 scrolls to
  every PNM command and shows the copy result in its footer row.
- **A ping reports its result** ([#584](https://github.com/OpenVTC/openvtc/issues/584)) in the Relationships panel — the pong
  and its latency, or "No reply to the ping after 30 s" — and an unanswered ping's
  outbound task is expired instead of sitting in the Inbox.
- **Keys that did nothing silently now say so, and keys a footer did not list are gone
  or listed** ([#580](https://github.com/OpenVTC/openvtc/issues/580)): e.g. Inbox `a` on a task with nothing to accept, `d` on
  a membership credential, VTA `u` on an active invitation, persona `d` on a persona in
  use, letters in the identity pane's read-only views and pickers.
- **The masked passphrase length counts characters**, not bytes ([#578](https://github.com/OpenVTC/openvtc/issues/578)).

- **Setup and backup import refuse an unlock code shorter than 8 characters**
  ([#574](https://github.com/OpenVTC/openvtc/issues/574)). Every unlock path already
  required 8, so a profile set up with a shorter code could never be opened again. A
  profile that already has a short code now unlocks, with a prompt to set a longer
  one under Settings -> Protection.
- **Setting an unlock code no longer freezes the screen**
  ([#563](https://github.com/OpenVTC/openvtc/issues/563)). The ~1 s key derivation in
  setup and backup import now runs off the render task.
- **Hardware-token Factory Reset asks first** ([#575](https://github.com/OpenVTC/openvtc/issues/575)).
  It names the card (identifier and manufacturer), warns when that card protects the
  profile, and erases it only after `RESET` is typed. With more than one card connected
  it refuses rather than picking one.
- **Failure messages are no longer drawn in success green**
  ([#577](https://github.com/OpenVTC/openvtc/issues/577)). A status message worded as a
  failure ("Couldn't …", "… unavailable", "… not available", …) is red; any other message
  uses the plain text colour instead of green.
- **Export asks for the passphrase twice; passphrase forms say why Enter did nothing**
  ([#586](https://github.com/OpenVTC/openvtc/issues/586)). Export Config has a
  confirmation field, and Export and Change Protection report an empty, short or
  mismatched passphrase instead of ignoring Enter. The Import form's footer no longer
  says "export".
- **Startup diagnostics name commands that exist**
  ([#581](https://github.com/OpenVTC/openvtc/issues/581)): `openvtc setup` (not
  `--setup`), Restore Backup in setup, and Settings -> Protection. `--profile` is now
  accepted after a subcommand too (`openvtc health --profile work`).
- **`openvtc health --json` writes only JSON to stdout**
  ([#583](https://github.com/OpenVTC/openvtc/issues/583)). The profile notices go to
  stderr. The interactive interface no longer starts when stdin or stdout is not a
  terminal; it points at the headless commands instead.
- **SIGTERM and SIGHUP shut down like F10** ([#587](https://github.com/OpenVTC/openvtc/issues/587)):
  the terminal is restored, the last change saved and the profile lock released. A panic
  now also turns bracketed paste off and shows the cursor again. F10 is heard on the
  join screen while a DID resolves. A quit you asked for no longer prints "exited per user
  request"; other exits explain themselves on stderr.
- **An agent name is shown only after this device has verified it**
  ([#571](https://github.com/OpenVTC/openvtc/issues/571)). Claiming, parking, resuming or
  removing a name no longer caches a hand-formatted `host/@name` as verified; it forgets
  the cached name so the background sweep re-verifies it. A name that arrives through VTA
  state sync is kept but not displayed until the sweep has verified it here.
- **Community and ballot-box answers are read up to 2 MiB**
  ([#558](https://github.com/OpenVTC/openvtc/issues/558)). The join-manifest and
  ballot-box fetches no longer buffer whatever a peer-advertised endpoint sends.
- **The ballot box is reached under the public-hosts policy in every build**
  ([#573](https://github.com/OpenVTC/openvtc/issues/573)); `VTA_ALLOW_PRIVATE_ENDPOINTS`
  no longer relaxes it. DID labels in `openvtc health` and rebuilt communities'
  sub-context ids are now derived with `didwebvh-rs`; a community whose DID has no path
  is named by its SCID instead of `host%3Aport`.
- **Typing an agent name waits at most 15 s** ([#562](https://github.com/OpenVTC/openvtc/issues/562)),
  and the join screen says it is resolving.
- **Sending a message no longer holds the messaging identity lock while the recipient
  resolves** ([#561](https://github.com/OpenVTC/openvtc/issues/561)).
- **Peer messages are handled only as the sender the transport authenticated.** The
  inbound dispatcher used to fall back to a message's `from` header when the transport
  bound no sender to it (anoncrypt DIDComm, or an authcrypt whose `from` its sealing key
  does not back). A VRC request, a VRC request rejection, a trust ping or pong, a
  relationship rejection or finalize, and a notification are now acted on only when the
  `from` header names the DID whose key sealed the message; anything else is dropped with
  a log line before any handler runs. The same rule applies to messages handled by the
  headless `join` and `repos` commands. A pong now closes only a ping we sent, on its
  thread, to the party that answers it; a pong with no authenticated sender closes
  nothing. The answer to a ping, and the receipt a notification is answered with, go only
  to an authenticated sender. **Behaviour change:** a peer that sends these messages
  anoncrypt, or a pong with no sender, is no longer answered or acted on; a ping task
  answered that way stays in the inbox until dismissed. Every service in the stack already
  sends authcrypt.
- **A VRC received from a peer is checked in full before it is offered for storage.** Its
  subject must be the DID we use in that relationship, it must be inside its validity
  window (`validFrom` / `validUntil`), and where it names a `credentialStatus` the
  issuer's status list must establish that it is not revoked or suspended — a status that
  cannot be established refuses it, as for a credential a community issues. These join the
  proof and issuer checks it already passed. Accepting one from the inbox checks its window
  again, so one that lapsed while waiting is not stored. A received VRC is now filed under
  the relationship's key (the peer's persona DID) rather than the relationship DID that
  issued it, so the relationship view lists it and removing the relationship removes it;
  ones filed the old way are moved at load, and when the account sync brings one in from
  a device on an older build.

- **A wrong unlock code now gets another try.** At start-up the unlock prompt only
  rejected codes shorter than eight characters. A wrong code of full length left the
  prompt on the first try and failed afterwards, while the secured config was being
  decrypted, with a message about decryption and no second chance in that session.
  The five-attempt limit and the delay after the third miss, listed under 0.2.0, never
  applied to a wrong code. Each code is now checked against the stored config at the
  prompt: a wrong one says "That unlock code didn't work" and asks again, with the limit
  and delay applied. After the last attempt, or when a code given with `--unlock-code`
  or `--unlock-code-file` is wrong, it says how to recover an account kept by a VTA if
  the code is forgotten. The limit is there for typos and starts again when you restart.
  It does not protect against guessing; the cost of Argon2id for each guess does that,
  including for anyone who copies the stored config and guesses offline. Reported
  through the security process.

## [0.7.0] - 2026-11-05

### Added

- **Collection claims before a persona connects** (VTI-NTF-080 – 084, `vta/collection/claim/0.1`,
  `vta/collection/release/0.1`). A persona's mediator permits one connection, and your VTA can
  collect its messages too, so this app now connects a persona whose keys your VTA holds only
  once the VTA grants it the claim, asked for twenty-four hours. It renews the claim at half
  time and closes the connection two minutes before the claim ends unless the renewal landed.
  When a persona stops for good, its connection closes first and the claim is released after.
  If another of your apps holds the claim, your VTA refuses it, or the VTA cannot be asked, the
  persona stays disconnected, the activity log says why, and the claim is asked again later.
  A claim released from elsewhere disconnects the persona before it ends. A persona your VTA
  never collects for, or a VTA too old to take claims, connects without one. A BIP32 account is
  unchanged. `openvtc repos …` opens a VTA session to make the claim.
- **Elections put to the members of a party you belong to, and the notifications that tell
  you of them.** A notification (`notifications/notify`, `notifications/relay`, VTI-NTF-054)
  addressed to one of your personas is handed to your VTA exactly as it arrived
  (`vta/notifications/deposit/0.1`) — every one, with no filter of this app's own — and its
  sender is answered with the receipt the task defines, the same whatever your VTA does with
  it. When your VTA cannot be reached the notification is neither handed over nor answered, so
  its sender delivers it again. Nothing is opened, and nobody else told, because one arrived.
  A community's Elections panel now also lists, under **Told of**, the elections your VTA holds
  a notification of that concern that community — held by it, or put to its members by another
  community — shown only as notified (who holds it, its identifier, whom it is put to, its
  period) until you open it (VTI-NTF-063). Opening one reads it from the community holding it,
  first presenting nothing; if that community shows it only to those who present a membership
  of the party it is put to, the panel says what presenting shows before your VTA presents
  anything, and only **y** presents (VTI-VOT-015, VTI-VOT-016).
- **Credential rolls.** An election whose roll is the holders of a membership credential for
  one DID (`roll.rule: credential`) shows whose credential admits a voter, and warns that
  taking a ticket shows the community your membership of that party (VTI-VOT-090). **t** finds
  the membership credential that party itself issued you in your VTA's vault, and your VTA signs
  the claim with its presentation (`vta/pcs/voter/register/0.5`'s `membershipCredential`,
  VTI-VOT-025); this app carries it unchanged. The community's new refusals — no presentation,
  membership not proven or revoked, the roll's party no longer trusted, and `indeterminate`
  when it could not complete a check (nothing recorded: try again later, VTI-VOT-018) — are
  said in words. The Elections panel now speaks `vtc/elections/list/0.5`, `show/0.6` and
  `tickets/issue/0.3`, and `vta/pcs/voter/register/0.5`, `read/0.6`, `vote/0.4` and
  `vote-encrypted/0.5`: it needs a community on VTI's vtc-service 0.19 and a VTA on vta-service
  0.71.
- **Get back to the hidden-vetting key a community bound you to.** A vetter whose VTA derived
  a new PCS key (its vetter engine record was replaced) was refused enrolment for good with
  `identifierRebound`, told to "vet from the install that enrolled first" — wrong now the key
  lives in the VTA, and revoking and re-granting the vetter role did not help, because the
  community binds a member to one key. Now that refusal starts a check: enrolment is held, the
  community is asked which key it bound (`vtc/vetting/vetters/pcs-binding/show/0.1`), and the
  VTA is asked to restore it (`vta/pcs/vetter/recover/0.1`); restored (or already held),
  enrolment is asked again once. If the VTA cannot find the key, the Hidden vetting view says
  to ask an admin of the community to reset your hidden-vetting key, then follows the reset —
  "Reset: waiting for vetter/2026-10 to retire" — and enrols with your current key once it
  opens. A key held in another of your contexts, an engine bound to another member DID, and an
  engine that already holds the community's credentials are each said in their own words.
  **r** on the Hidden vetting view checks again from the top. Needs a community serving
  `pcs-binding/show/0.1` and a VTA serving `vta/pcs/vetter/recover/0.1`.
- **Vote in a community's elections.** Press `e` on an active community to see its
  elections — voting open first, then those issuing tickets, upcoming, and closed — and
  whether you hold a ticket. Opening one shows what you are told before taking part: the
  schedule, who runs the ballot box (with a warning when it is the community's own
  operator), who can read the board, whether a later vote replaces an earlier one, and that
  a vote can be proven to someone who demands it. **t** takes a ticket: your VTA builds the
  blinded request (`vta/pcs/voter/register/0.3`), OpenVTC signs it as your persona and sends
  it to the community (`vtc/elections/tickets/issue/0.1`), and the VTA takes the community's
  blind signature (`vta/pcs/voter/accept/0.1`). **v** votes: with no ticket held it takes
  one and stops — come back later, so the ticket and the vote cannot be paired by time — and
  with one held it opens the ballot (single and multiple choice, ranking, scores, free text,
  leaving optional questions blank), checks it against the election's rules, and on **y**
  has your VTA seal it under a key made for that vote alone (`vta/pcs/vote/0.3`, or
  `vta/pcs/vote-encrypted/0.4` for a sealed or encrypted election). OpenVTC then sends the
  cast to the ballot box itself, over its advertised HTTPS door after a random pause of up to
  20 s, checks that the receipt is signed by the ballot box and answers this cast, and has
  the VTA keep it (`vta/pcs/voter/receipt/0.1`). The community never sees a ballot, a cast
  or a receipt; the ballot box never sees who you are. A cast whose answer was lost is resent
  unchanged (**r**), never rebuilt. An election may release written answers after fewer
  than 10 ballots (as few as 1, VTI-VOT-065); then the election, the ballot and the
  confirmation all say "Written answers are released once N ballots are counted. Below 10,
  a written answer may identify who wrote it." (VTI-VOT-090). Needs a VTA serving
  `vta/pcs/voter/register/0.3`, `vote/0.3` and `vote-encrypted/0.4` (vta-service 0.70)
  and a community serving `vtc/elections/list/0.3` and `show/0.3`.
- **Repositories in nested GitLab groups.** A repository may now be named
  `<forge>/<owner>/<group>/…/<repo>` (up to GitLab's 20 levels of subgroups), so
  cloning, the workspace layout, remote matching and signing set-up work for
  `gitlab.com/group/sub/repo`. github.com, bitbucket.org and codeberg.org, which
  have no nested groups, still take exactly `<owner>/<repo>`. Listing them in the
  Repos panel needs a community that answers `git-ns/view/0.6`.
- **Onboarding without the TUI.** Subcommands named after the TUI's panels take an
  account from nothing to signed commits in a script: `setup --vta-did` creates the
  account against a VTA (`--context`, `--wait`, `--unlock-code-file`);
  `community join <vtc>` joins a community and waits for the verdict (`--persona` or
  `--new-persona`, `--wait`, `--invitation`); `repo list`, `repo clone <resource>
  [--dir]` and `repo sign [path] [--persona]` list and clone the repositories a
  persona may see (`--community`) and make a checkout sign its commits as the
  persona. Each holds the profile lock as the TUI does.
- **A community's data rooms, the same everywhere you reach them.** Press `o` on an
  active community to see every data room it has offered this persona, and where
  each stands: offered, joined, accepted but not finished, needing re-admission, or
  removed. OpenVTC keeps no record of its own: it reads the community's
  (`vtc/rooms/memberships/list/0.1`) beside your VTA's (`rooms/keys/list`), as the
  member portal and `pnm rooms memberships` do, so a room accepted in the portal shows
  as joined here and the other way round. **⏎** accepts an offer — the VTA stores its
  credentials, gives the KeyPackage (`rooms/keys/key-package/0.2`), and joins from the
  Welcome — and finishes an acceptance begun on another surface rather than starting a
  second one; a Welcome another surface already handed over reads as joined. Needs a
  VTA (it holds the rooms' keys) serving `rooms/keys/key-package/0.2` for an
  interrupted acceptance to be finishable elsewhere, and a community serving
  `vtc/rooms/memberships/list/0.1`. See [`docs/community-rooms.md`](docs/community-rooms.md).
- **Have a relationship witnessed.** Press `w` on a relationship, name a witness,
  and your VTA does the witnessing (`vta/witness/{open,present,accept}/0.2`): it
  signs every document as the relationship DID and presents the VRC you issued
  (and, only if you choose, your membership credential), while OpenVTC carries the documents to the witness on
  that DID's own connection (DIDComm, or TSP where both sides advertise it) and
  hands the answers back. The witness's answers are verified as its own before they
  are used; a refusal is explained, never handed back. The resulting witness
  credential is stored at your VTA and listed on the relationship. By default only
  the VRC is presented and the witness learns nothing of who you are. Presenting
  your community membership is an explicit choice for that one witnessing (**Tab**
  on the prompt, off every time it opens, never remembered); the prompt says the
  witness will learn which community member is behind the relationship, and the VTA
  then links the two in the submission's `memberPresentation`. Needs a VTA that
  serves the witness tasks at 0.2 (`vta-service` 0.62 or later); not available to a
  BIP32 account.
- **A witnessing whose record was lost is rebuilt from the VTA.** At start, after
  the account-state sync, OpenVTC reads the VTA's stored witness credentials
  (`vta/witness/list/0.1`) and rebuilds any witnessing it holds a VWC for that
  this device never kept — a crash between the VTA storing it and the record being
  saved — for relationships the account still holds. A rebuilt witnessing is only
  listed and offered; it is never presented on its own.
- **Issued relationship credentials are stored in the VTA's credential vault** on
  connect, where witnessing presents them from. Only credentials the vault does not
  hold are stored.
- **A personhood assertion can present witness credentials you choose.** None is
  included by default: when the persona has witnessed relationships, `P` lists them
  (other party, witness, date, digest) and says what the community learns from each;
  you include them one by one, or all of them only through a separate confirmation
  for that assertion. Each included VWC carries its outcome evidence in the
  assertion's `outcomeEvidence` (`vtc/members/personhood/assert/0.2`, at most 16),
  which a community needs beside a VWC to count it.
- **What a community's member directory would show about you, before you join.**
  Requirements are asked as `vtc/join-requests/manifest/0.4`, falling back to 0.3
  (then 0.2) when a community refuses the version. When the manifest carries a
  `directoryDisclosure`, the join review says it in plain sentences before anything
  is sent: what a new card shows, the most you could show, what admins or
  credentials write, how you can be found, and for how long. Every audience is the
  widest it can reach (`public` reads as "anyone, outside the community too");
  labels are the community's own text, shown as text. The statement's
  `statementDigest` is kept with the join record. A malformed statement stops the
  join; a manifest without one says nothing about a directory.

- **Choose how setup reaches your VTA.** When the VTA advertises more than one
  transport, the PNM step of `openvtc setup` has a Transport row: **Tab** cycles
  between Automatic (TSP, then DIDComm, then REST) and each advertised transport on
  its own. Automatic moves on only when a transport fails to connect; once the VTA
  has acted on the request, a lost reply is final, so picking the transport up front
  is the way round a mediator that drops replies (#501).

### Security

- **No PCS key is held on the device any more.** Hidden vetting runs on the
  person's VTA (`vta/pcs/*`, VTA 0.60 or later): it holds each applicant and
  vetter key, and builds every enrolment request, token draw, attestation and
  admission proof. OpenVTC carries what the VTA builds to the community and the
  other member, and keeps only what the VTA says it holds — enrolled labels,
  token counts, the metadata of each attestation. Keys an earlier version kept
  in the protected config are dropped the first time this version loads it.

### Changed

- **A received notification's sender is answered with your VTA's receipt** (VTI-NTF-054,
  VTI-NTF-055). The receipt is the one the VTA answers the hand-over with, the same whether it
  held the notification or declined it. This app no longer verifies the notification itself to
  decide whether to answer, so the answer cannot differ from the one your VTA gives when it
  collects the persona's messages itself. A notification the VTA refuses (not addressed to one
  of your personas, or one it could not have accepted) is not answered, and its sender delivers
  it again.
- vta-sdk 0.80, did-git-sign 0.33, affinidi-tdk 0.37, affinidi-messaging-sdk 0.45 and
  trust-tasks 0.37.
- **Onto the VTI 0.78 stack:** `vta-sdk` 0.78, `did-git-sign` 0.30 (the same
  signer, rebuilt on that line) and `trust-tasks-rs` 0.36.2; `affinidi-tdk` 0.36 and
  `affinidi-messaging-sdk` 0.44 are unchanged. The test `MockVta` moves to
  `vta-service` 0.70, with `vti-voting` 0.7 and `vti-vetting-pcs` 0.11 beside it.
- **Personhood assertions are sent as `vtc/members/personhood/assert/0.2`**, the
  only version a community on `vtc-service` with VTI #2147 serves, with or without
  witness credentials. `openvtc_core::personhood::assert_personhood` takes the
  outcome evidence as its own argument instead of an `ext`, and
  `openvtc_core::witness::personhood_ext` / `WITNESS_EXT` are replaced by
  `personhood_evidence`. On `vta-sdk` 0.70, `vta-service` 0.62, `trust-tasks-rs`
  0.31.12 and `did-git-sign` 0.22.
- **Hidden vetting goes through your VTA.** Enrolling, drawing tokens, taking in
  a vetter's attestation, building the join's proof and attesting are VTA calls,
  run off the screen's loop; answers from a community or a vetter that the VTA
  must take in are queued (and survive a restart) until it has them. A vetting
  request under a hidden criterion waits for the VTA to create the application.
  **One-time cost of the upgrade:** a vetter enrolled by an earlier version
  enrols again under a key the VTA holds — a community that refuses
  (`identifierRebound`) has to let it re-enrol — and an application under way
  starts its hidden vetting again, since its attestations were bound to the old
  key. Each is said once on the Vetting page.
- The attestation a vetter sends is now the `vetting/attestation/0.1` shape the
  specification states (`suite`, `token { label, serial, shown }`); the earlier
  flat shape is no longer sent.
- **Trust Task types are generated from pinned specs, at their latest versions.**
  `openvtc-core` generates `openvtc_core::specs` at build time (`trust-tasks-build`
  0.1, from `openvtc-core/trust-tasks.{toml,lock}` and the vendored bundles) instead
  of using `trust-tasks-rs`'s deprecated prebuilt modules; `trust-tasks-rs` 0.35 is
  the runtime only. Every task is sent at its latest version: joins as
  `manifest/0.4` and `submit/0.3`, `vta/witness/list/0.2`, `vtc/rooms/offers/list/0.4`,
  git-ns `view/0.6`, `drift/resolve/0.4`, `repo/create/0.4`, `right/{grant,revoke}/0.4`,
  `persona/profile/compose/1.1`, `persona/attribute/promote/1.1`,
  `persona/world/put/1.1`, `vta/webvh/agent-name/list/1.1` and
  `vtc/vetting/vetters/resend/0.2`; through `vta-sdk`, `keys/list/0.2`,
  `vta/app-state/list/1.1`, `vault/credentials/get/0.2` and the ACL tasks at
  `acl/*/0.2` and `acl/list/0.3`. Needs a VTA and community on a VTI release that
  serves them: `vta-service` 0.67 and `vtc-service` 0.15 or later. On `vta-sdk`
  0.75, `vti-vetting-pcs` 0.8, `did-git-sign` 0.26, `affinidi-tdk` 0.36,
  `affinidi-messaging-sdk` 0.44 and `trust-tasks-rs` 0.36, which deprecates the
  prebuilt types `vta-sdk` still hands back (the vetting model, rooms, persona);
  the workspace allows `deprecated` until the SDK moves. A rebuild and the health
  check read every page of a context's keys rather than the first 500. Device access looks up the DID's
  existing entry before granting, because `acl/grant/0.2` merges a grant into an existing
  entry (re-asserting or widening it) rather than refusing it; a revoke of an entry that is
  already gone (`acl/revoke:subjectNotPresent`) still counts as done. A community's manifest is now kept as `vta-sdk`'s
  `manifest/0.4` type (`vetting::protocol::Manifest`) rather than carried into the
  0.2 shape; vetting requirements saved by an earlier version still load.

### Fixed

- **A persona whose keys the VTA refuses is no longer called a network blip.** When
  the VTA answered `forbidden`, `notFound` or `gone` for a persona's key, the startup
  report said "this looks temporary" and to restart once connectivity was back,
  which can never help. That happens, for example, when a VTA context is deleted and
  recreated under the same id, and synced account state brings the old personas back
  without their keys. The report now says the VTA refused the keys to this account
  and that a restart won't change it. It names the usual cause and says what to do.
  An unreachable VTA is still reported as temporary.

- **A setup over REST keeps the VTA's DIDComm mediator.** A REST bootstrap
  saved the account with no mediator even when the VTA's DID document advertised
  one, so the first persona then refused with "your VTA did not advertise a DIDComm
  mediator". The advertised mediator is now kept, on the dev `OPENVTC_VTA_URL`
  route too where the DID resolves. The refusal now also names the other cause, an
  account set up over REST by an earlier OpenVTC, and says to reconnect it (#501).
- **A lost provisioning reply is no longer reported as "VTA unreachable".** When
  the VTA got the provisioning request but its reply never arrived, setup said to
  retry as-is, which the VTA then refused because the one-time grant was spent.
  It now says the grant must be re-granted, and how to find and delete the unusable
  admin entry the VTA created (`pnm acl list`, labelled `openvtc`) (#501).
- A VTA that advertises only TSP is no longer refused at the enter-DID step as
  advertising "neither a REST endpoint nor a DIDComm mediator".

### Removed

- The `openvtc-vetting-pcs` crate and the `zkp_reference_flow` example. The
  engine lives in VTI (`vti-vetting-pcs`); its end-to-end run is
  `openvtc-core/tests/hidden_vetting_onboarding.rs`, against an in-process VTA.
- The join's fallback to `manifest/0.3`/`0.2` and `submit/0.2`, and the
  key-package 0.1 fallback for a room offer. A community or VTA that refuses the
  current version is reported as such. A pending join saved by an earlier version
  still loads.

- **Onto the VTI 0.68 stack:** `vta-sdk` 0.68, `trust-tasks-rs` 0.31,
  `affinidi-tdk` 0.26, `affinidi-messaging-sdk` 0.36 and `did-git-sign` 0.20
  (the same signer, rebuilt on that line). No behaviour change. The test
  `MockVta` moves to `vta-service` 0.60, the first VTA that serves the
  hidden-vetting engine tasks (`vta/pcs/*`).

## [0.6.0] - 2026-10-11
The multi-device release. Account state now lives at the VTA, so archiving a
community, starring one, or adding a contact on one machine shows up on the
next machine that opens the account.

### Added

- **Account state syncs through the VTA.** Communities (including archived,
  favourite and acknowledged flags), personas, relationships, contacts,
  verified agent names, TSP relationship state, relationship credentials,
  VTA-managed key references and vetting state are kept in the VTA's
  application-state store (`vta/app-state/*`, namespace `openvtc`). Archiving
  a community on one machine now shows on the next machine that opens the
  account. Sync runs at load (before personas are hydrated), after each save
  and every minute. Edits to different fields merge; an edit to the same
  field on two devices takes the VTA's value and is reported in the activity
  log. Personas, relationships, keys, TSP and vetting changes from another
  device apply at the next launch. Secrets never sync. See
  `openvtc_core::vta_sync`.

### Changed

- **Onto the VTI 0.65 stack:** `vta-sdk` 0.65, `trust-tasks-rs` 0.28,
  `affinidi-tdk` 0.24, `affinidi-messaging-sdk` 0.34 and `did-git-sign` 0.19
  (the same signer, rebuilt on that line). No behaviour change. The test
  `MockVta` moves to `vta-service` 0.57, which accepts a first sync against an
  empty account (VTI #2029), so the sync e2e no longer seeds a record.

## [0.5.0] - 2026-10-06
The guided-vetting release. Applying to a community that vets, and vetting
someone, are now each a journey you can see whole: every step, where you are,
what each step is for, and the one thing to do now. Joining shows what the
community will receive before anything is sent, and asks whether it may
publish your membership. Post-quantum signing and PCS zero-knowledge vetting
are marked wherever they apply. The detailed entries follow the summary below.

- **Applicant and vetter journeys.** A full-width page per application and per
  desk request, with a step strip, a plain-language explanation of each step,
  and only the current step's keys.
- **Review before sending a join**, then an explicit, unticked-by-default
  choice to be published in the community's trust registry.
- **PQC-SIGNED and PCS ZKP badges** on credentials, communities, applications,
  the vetting desk and the join page.
- **Hidden-vetting joins fetch their own challenge**, and never submit without
  the proof.

### Changed

#### Breaking

- **`openvtc_core::vetting::VettingBook::pending_enrolment` is now
  `pending_enrolments`** (one per request, see `remember_enrolment` /
  `take_enrolment`). `hidden::HiddenError` has `NotEnrolled` and `NoToken`;
  `inbound::Notice` has `HiddenEnrolmentLost`; `HiddenVetterState` has
  `unanswered` and `lost_enrolment`.

- **`openvtc_core::join::JoinPresentation` has a `registry_consent` field.**
  A struct literal must now set it; `JoinPresentation::from(vp)` sets it to
  `false`, which is what every join sent before.

- `openvtc_core::vetting::book::HiddenVetterState` has new fields; build one
  with `HiddenVetterState::new`. `hidden::EventDraw` has `opens_on`,
  `hidden::HiddenParams` has `tick_length`, `openvtc_vetting_pcs::snapshot::
  VetterSnapshot` has `pending`, and `TokenWallet::receive` takes the label and
  tick it answers. `hidden::TICK` is gone; `hidden::tick_of` takes the label's
  start and tick length.

### Added

- **Choose the forge account a repository clones, fetches and pushes with.**
  `f` in the Repos view picks, for one repository or for every repository of
  the community on that forge, a gh CLI account (gh 2.40+), an SSH key from
  `~/.ssh` (or a typed path), or the git default. The first clone already uses
  it (`git clone --config`), the checkout keeps it for every later fetch and
  push, and an existing checkout is updated with `git config --local`. The
  repository's screen shows which account it uses. A gh account also authors
  commits as itself (its `users.noreply` address; `a` keeps your own
  identity). The screen warns when that account is not the one linked to your
  membership (the community closes its pull requests), and when it cannot push
  — `F` forks the repository to it and pushes there. Only references (a key
  path, a gh login) are stored. See `docs/forge-accounts.md`.

- **`--monochrome`** draws without colour, keeping roles apart with bold,
  underline and reverse — the same as setting `NO_COLOR`, as a flag.

- **Your PCS ZKP token balance, where you vet.** The desk header shows, for each
  community that hides its vetters, the tokens you hold and when the next drip
  is due — or that a request is on its way, unanswered, or refused — and warns
  when your live tickets admit more requests than you can attest. The attest
  form shows it beside the PCS ZKP line, with `e` (vet at an event) where the
  community runs events.
- **No ticket you cannot honour.** A new ticket for a community that hides its
  vetters is refused while you hold no token (or no credential) there, with when
  that changes: it would only bring requests you could not attest.

- **Named vetting is marked as a disclosure, PCS ZKP as protected — for both
  sides.** A community whose statements name their vetters now shows an orange
  *⚠ VETTERS NAMED* badge with what it means ("the community will see which
  vetters vouched for you"; to a vetter, "it will know you vouched for this
  person"), and PCS ZKP vetting a green *✓ PCS ZKP* badge. Shown on the join
  page, the review before sending, the application, the vetting desk, both
  journey titles, and on the attest form where the vetter signs.

- **Vetting journeys for both sides.** Enter on an application, or on a request
  on the vetting desk, opens it as a journey that takes the whole width of the
  screen. A strip across the top shows every step — done, yours now, waiting on
  someone else, to come — and a *What's happening* box explains the step: why a
  face, why the match code is read aloud, what the community learns. Only the
  keys of steps already reached work, Esc goes back with nothing lost, and the
  journey moves on by itself when a session opens or a statement arrives.
  Starting an application from the join page and opening a vetting Inbox entry
  both land on it. Applicant: Requirements → Face → Vetters → Sessions →
  Statements → Join. Vetter: Request → Session → Match code → Card → Check →
  Sign.
- **Review and send.** The last page before a join request goes out lists what
  the community will receive: the DID it admits, the invitation and any proof
  linking it, the vetting (each named statement — who vouched, how, what they
  checked — or a PCS ZKP proof that names no vetter), what your face sends,
  and how the community decides.
- **PQC-SIGNED and PCS ZKP badges.** A credential, or a community's signing,
  that carries a post-quantum (ML-DSA) signature is marked PQC-SIGNED; a
  community that proves vetting with a PCS zero-knowledge proof is marked
  PCS ZKP. Each page explains the badge once, and the join page says both
  either way ("named — the community sees which vetters vouched for you").
- **The credentials list says what each credential is** — Membership, Role:
  vetter, a statement — which of your personas holds it, and a readable
  validity, instead of the issuer beside two timestamps.
- **A vetter can give an optional reason and note when declining**; the
  applicant's request row shows them. Neither is ever required, and neither
  reaches the community.
- **A hidden-vetting join asks the community for its challenge itself** and
  waits for it (up to 15 seconds), instead of failing until you pressed `m`.
  Esc stops the wait; nothing has been sent by then.

- **Choosing to be published in a community's trust registry when you join.**
  Every join now asks, as the last step before the request goes out, whether
  the community may publish a public record that the identity you join with is
  one of its members. The box starts unticked and only Space ticks it. The
  answer is sent as `registryConsent` on `vtc/join-requests/submit`, which the
  community copies onto your member record; its registry sync publishes only
  members who said yes, and approving your request does not say yes for you.
  Until now openvtc always sent `false`, so nobody who joined through it could
  ever be published. The success page shows the answer that was sent. There is
  no way yet to change it after joining, short of leaving and joining again:
  the community has no member-signed task for it.

- **Checkouts and commit signing in the Repos panel.** Each repository the
  community governs now shows what is on this machine: not cloned, signed, not
  signing, or signing as another identity, with the checkout's path, branch,
  ahead/behind and changes when it is highlighted. A repository's own screen
  adds an *On this machine* section: whether a commit there is signed as you,
  and whether `HEAD` is signed and carries the `Signed-by-DID:` claim
  `verify-trust` checks. One key does each thing, and did-git-sign does the
  signing behind it:
  - `c` clones the repository into `<workspace>/<forge>/<owner>/<repo>`, sets
    did-git-sign up for the persona if needed, and makes the new checkout sign.
  - `e` makes an existing checkout sign as you (`did-git-sign enable
    --profile`), `E` stops it, and `u` adopts a checkout you already have,
    once its `origin` proves to be the repository.
  - `s` sets did-git-sign up for the persona, or repairs it: it re-proves the
    stored credential against the VTA and rewrites an outdated hook. `S`
    removes the identity and revokes its credential.
  - `w` chooses the workspace directory and HTTPS or SSH; `p` copies a
    checkout's path.

  Setting up never runs `did-git-sign init` or asks for a `pnm` grant. openvtc
  mints a `did:key` for did-git-sign and grants it, through its own admin
  session, `admin` of the persona's own context narrowed to `key-export` — the
  one capability signing uses. did-git-sign never holds the account credential.
  The grant is proven before anything is stored: the new credential exports the
  key over the VTA's mediator, and the key must be the one the persona's DID
  document publishes. The grant is revoked if that fails. The identity is then
  stored as a named did-git-sign profile, with the library's own calls. A
  persona whose keys live in the account's top context is refused, since a
  grant there would reach every persona. Clones never prompt, are bounded, and
  say whether a failure was credentials, SSH, not-found or the network.

- **Hidden vetting view** (`h` on the vetting desk): enrolment, tokens held /
  usable / spent, live labels, rate and tick length, last draw, next window,
  event requests, the last refusal, and `d` to draw now.

### Changed

- **The Repos panel's signing row reads did-git-sign as it is now.** It shows
  the persona's profile and credential, whether the `did-git-sign` binary git
  runs is on `PATH` (and new enough), and did-git-sign's own commit-msg hook.
  It no longer depends on the directory openvtc was started in, and no longer
  looks for the repository-local `.did-git-sign.json` that did-git-sign stopped
  writing in 0.14.
- **Wiping a profile removes did-git-sign's identity for every persona it holds**,
  not only the default one detected in settings. A wipe has no VTA session, so
  each credential openvtc granted is named in the log with the `pnm acl delete`
  that revokes it.
- **Dependencies:** `vta-sdk` 0.63, `trust-tasks-rs` 0.27, `affinidi-tdk` 0.23,
  `affinidi-messaging-sdk` 0.33 and `did-git-sign` 0.15.1, the signer on
  verifiable-git-infrastructure `main`.

### Fixed

- **A clone from the Repos view uses the protocol gh is set to use, and
  warns when an HTTPS checkout cannot push.** Clones always defaulted to
  HTTPS. A member whose gh clones over SSH, and who had no HTTPS credential
  helper, got a checkout where `git push` stopped at `Username for
  'https://github.com'`. Now, when you have not chosen a protocol (`w`) and no
  forge account (`f`) requires one, a clone follows
  `gh config get git_protocol` for that forge. If gh is not installed or has
  no setting, the clone uses HTTPS. The screen shows where the protocol came
  from ("cloned over SSH (from your gh settings)"), and the `w` form now
  cycles through automatic, HTTPS and SSH.

  A checkout that pushes over HTTPS with no credential helper for the forge
  now shows a warning: "git will ask for a username when you push". From
  there, `f` chooses an account, or the new **`R`** key switches the
  checkout's `origin` and `fork` remotes to SSH. Before an HTTPS clone, the
  screen says when gh prefers SSH or when there is no credential helper.

  In the settings file, only an explicit protocol choice is stored now, as
  `clone_protocol`. Files from before 0.5 always wrote `"protocol"`, so a
  stored `"https"` is read as the old default and a stored `"ssh"` is kept as
  a choice. In `openvtc_core::git_workspace`, `WorkspaceSettings::protocol`
  is now `Option<CloneProtocol>`.

- **did-git-sign 0.18.2.** Commit signing set up from OpenVTC on Linux works:
  did-git-sign now keeps its credential in the same store OpenVTC writes it to
  (Secret Service), so pressing `e` or committing no longer reports "no
  credentials in the keyring". Linux users must also update the `did-git-sign`
  program on their PATH (`cargo install did-git-sign --force`).

- **A TSP-joined member's Repos view loads instead of timing out.** The
  community answered `git-ns/view`, but the client's inbound gate
  (`OPENVTC_CATCH_ALL_PATTERN`) had no `git-ns/*` entry. Over DIDComm the
  answer arrived in the binding envelope and got through; over TSP the
  envelope is opened before the gate, so the answer was typed
  `git-ns/view/0.4#response` and dropped with only a debug line. The view
  waited out its 30 seconds on an answer that had arrived. The gate now admits
  every `git-ns` reply. A Trust Task, or anything over TSP, that no handler
  claims is now logged at WARN with its type, so a missing route shows in the
  log.

- **After a join the header says you are in a community, and the new
  community's face is read at once.** The header kept "No community yet ·
  persona online" after a join until the next connection event, because the
  session marked connected never re-derived the indicator. The new community's
  row read "wears: unknown" until the periodic sweep asked the VTA; it is now
  asked straight after the join, and a reading not yet in hand says "wears: not
  read from your VTA yet" rather than suggesting a face nobody can identify.

- **The vetter desk reads the community's vetting mode once the connection is
  up.** At start-up the question was tried a second or two before the
  persona's listener connected; that failed send was counted as an ask, so the
  desk said "could not read how it vets now — no listener installed" for
  minutes. An unsent question no longer holds the next ask back, and a listener
  connecting clears it and asks again at once.

- **A vetter attests the way the request asks, and a new application takes up
  hidden vetting.** A community that turns on hidden vetting publishes it in
  `ext`, alongside named vetters, so a criterion can count either a PCS ZKP
  proof or named statements. The vetter desk decided from the whole community
  and refused every request that carried no hidden-vetting identifier ("there
  is nobody to attest to"). It now follows the request: a request with an
  identifier gets a PCS ZKP attestation, and one without gets a named
  statement. Only a criterion that marks hidden vetting `extCritical` refuses,
  naming the criterion and telling the applicant to refresh (m) and send a new
  request. On the applicant side, an application started from the join page
  copied its criterion's requirements without the hidden-vetting parameters,
  so it stayed on named vetting under a criterion that hides its vetters. Both
  routes now adopt the criterion the same way. With nothing under way yet, a
  new application defaults to PCS ZKP, and to a hidden criterion when a
  community publishes several. The application shows its criterion, the
  criterion's description and its path. `p` switches criterion or path until
  any vetting is held. A criterion that is no longer published is re-picked
  and the page says so. A failure to adopt is reported instead of logged at
  debug only. In a community that offers both paths, a ticket says that named
  requests get named statements.

- **The messaging connection recovers from a receive side that stops.** On
  `affinidi-messaging-sdk` 0.33.2 and `affinidi-messaging-delivery` 0.1.20: a
  socket that stays up but delivers nothing is probed and reconnected within
  about 90 s, the inbound unpack chain is time-bounded, a slow mediator delete
  can no longer stall inbound dispatch, and messages that can never be opened
  are deleted rather than redelivered forever (one sent to a key this app has
  not loaded is kept).

- **An admin VTA session whose replies stop arriving is noticed and rebuilt.**
  On 2026-10-05 two admin sessions stopped collecting their mediator inbox for
  an hour: every request reached the VTA, every reply queued until the
  mediator's per-peer cap refused the rest, and OpenVTC said nothing — the
  device heartbeat that kept failing logged at debug.
  - OpenVTC now counts reply timeouts on the admin session (TSP and DIDComm),
    reset by any reply, from the device-presence registration, listing and
    heartbeat, the launch-time context fetch, and the probe on a rebuilt
    session. Two in a row is "replies not arriving". This stands in for
    `vta-sdk` 0.64's own `VtaError::RepliesNotArriving` /
    `VtaClient::receive_health()` (VTI #1978), which OpenVTC takes once
    `did-git-sign` releases on that line.
  - The state reads as its own (R6.4): "Your VTA received the request, but its
    replies aren't reaching this app — its message inbox isn't being collected
    … Reconnecting…", never as "could not reach your VTA" or an authentication
    failure. A single reply timeout on a community-context call now says the
    request was sent and no reply arrived in time, rather than "could not
    reach your VTA".
  - The VTA panel has a **Replies** row under the transport: the time since the
    last reply and any replies missed in a row, and — when they have stopped —
    `NOT ARRIVING`, what recovery is doing, when it next tries, and why the
    last try failed. A failing device registration, listing or heartbeat is
    logged at WARN and shown in the panel and activity log.
  - The session is rebuilt — closed, then reopened, which re-registers for live
    delivery and drains the inbox — on a capped, jittered backoff (5 s doubling
    to 5 min, ±20 %, R1.4), one rebuild at a time, every step under a timeout
    (R1.2). The schedule resets only once a reply is seen on the new session,
    so a session that reconnects and stalls again keeps backing off rather than
    rebuilding in a loop. The new client replaces the old one in the runtime
    loop, the State-A loop, and the device-presence task.

- **A hidden-vetting join says why the community did not count its proof.**
  When a community changes its published hidden-vetting parameters (drip rate,
  tick length, live labels, events), its criterion's digest moves, and every
  vetter attestation made before the change stops counting there. The join page
  still called such an application satisfied, the proof went in, and the reply
  read "it still needs more vetting (statements:1)" — the named path's wording,
  with no reason. Now the checklist no longer counts an attestation the
  community will refuse, the join stops before submitting when every
  attestation held is one, and says what to do: ask the vetter to attest again.
  A community's reply about a hidden-vetting join reads "the community did not
  count your PCS ZKP proof: …" with its reason (`vetting:hidden:<code>`, sent
  by vtc-service from VTI #1976 on).

- **Hidden-vetting tokens are drawn at the community's current rate.** A vetter
  whose community lowered its rate kept asking for the old one (100 tokens a
  tick where it now issues 20) and was refused each time. Every read of the
  community's join manifest now updates the rate, tick length, labels and
  events at once, and no tokens are drawn until the community's settings have
  been read in the last ten minutes. A "more than it issues a tick" refusal
  reads the settings again straight away and draws nothing until it has. If the
  community still publishes the refused rate, drawing stops and the desk says
  why. The hidden-vetting view shows when the rate was read, for example
  "Rate 20 tokens every 3 days · read 21:16 UTC".

- **The join page shows a PCS ZKP proof as ready.** Joining a community that
  hides its vetters, with enough vetter attestations gathered, the row read
  "Present your vetting statements … 0 statements ready to present" — it
  counted only named statements, and hidden vetting has none. The row now reads
  "Present your PCS ZKP proof as …" and says how many vetters the proof shows
  vetted you, without naming them.

- **A lost hidden-vetting enrolment is asked for once more.** A vetter whose
  enrolment answer was lost (refused `alreadyEnrolled` under a label it holds
  no credential for) was given up on until the community's next label. A
  community may now re-issue a lost answer to the same PCS identifier
  (VTI #1972), so the schedule asks once more under that label — and stops only
  if that is refused too. `k` (get tokens) asks once more by hand. A vetter left
  stranded by an earlier build re-asks on its next pass.

- **The join page starts with an empty community box.** The DID typed for the
  last join stayed in the input the next time the page opened, reading as
  though the new join were already aimed somewhere. Each fresh entry now
  clears it; an invitation brought into the new join still fills it.

- **A wrapped invitation paste is mended, not refused.** An invitation copied
  out of a terminal that wrapped it carried a line break — with indentation or a
  panel border — wherever the wrap fell, and a break inside a DID or proof value
  failed the paste as "not valid JSON". The breaks inside strings are now taken
  back out (with and without a space where the wrap fell) and borders stripped;
  the mended invitation must still pass its proof, so a wrong guess is refused
  rather than accepted.

- **A ticket follows how the community vets now, not how it once did.** A
  community can turn PCS ZKP vetting on and off, but the client treated it as
  PCS ZKP forever once it held a hidden-vetting engine there, so a vetter at a
  community back on named vetting was refused tickets over an enrolment it no
  longer needed. How a community vets is now a reading of its join manifest,
  kept with when it was read: `t` asks the community afresh and issues the
  ticket only on that answer — a named ticket with no enrolment gate under
  named vetting, the enrolment and token gate under PCS ZKP. A switch is said
  ("first-vtc switched from PCS ZKP to named vetting") and every badge follows
  it. Opening the desk, and keeping it open, re-reads a reading older than ten
  minutes; the desk says when one is stale, and when a read failed says whether
  it could not be sent, went unanswered, was refused or could not be read,
  beside what was last known. A failed read issues no ticket rather than
  guessing. Attesting and the token drip follow the same reading, and a ticket
  issued under the other mode is marked.
- **A lost enrolment answer says when you can vet again.** The message names
  the label, the date the next monthly label can start, and what to do
  meanwhile (ask the community's admins to publish a new label). It is said
  once in full where a ticket is refused; the desk header keeps a short status.
  A doubled full stop in the refusal is gone.
- **An enrolment answer is no longer lost to a restart.** What opens the
  community's answer was held only in memory, and the community issues one
  credential per label and keeps no copy, so an answer that landed after a
  restart locked the vetter out until a new label. It is now saved to the
  protected config before the request is sent, and a late answer still opens.
  A second enrolment is never asked for while one is unanswered — its
  `alreadyEnrolled` refusal is what read as a lost answer.
- **Getting tokens is one key.** `k` on the vetting desk enrols where needed
  and draws every window that has begun, and says per community what it is
  doing or exactly what blocks it and until when (the next window's time, the
  next label's date, what the community's operator can publish today). `t`
  with no tokens runs the same thing instead of only refusing.
- **A new vetter enrols at once.** Receiving the vetter credential starts
  enrolment within seconds and draws the current window's tokens as soon as it
  is answered, instead of waiting up to an hour for the schedule's next pass.
- **The manifest is not fetched again within seconds.** A by-hand draw pressed
  repeatedly, or passes chained on each other's answers, fetched the same
  manifest several times in a few seconds; a re-read now waits at least 30
  seconds after the last ask or answer, and never runs while one is open.

- **Monochrome is calmer.** With `--monochrome` or `NO_COLOR`, every
  success-green heading and tick was drawn in reverse video, every caution
  underlined and every value in italics — a page busier than the coloured one.
  Emphasis, successes and cautions are now simply bold, errors bold and
  underlined, secondary text dim and values plain; reverse video is kept for
  badges and selection bars.

- **No built-in organisation or mediator; a persona's mediator comes from your
  VTA.** Setup wrote a fixed organisation DID on `fpp.storm.ws` — one
  operator's own deployment — into every account, and Settings showed it as
  *Org DID*. Nothing used it, so the row is gone and new accounts no longer
  carry one; an existing config still loads and keeps the old value untouched.
  A persona minted against a VTA that advertised no DIDComm mediator was
  quietly given a built-in "public" mediator on the same host. Creating a
  persona, or joining a community with a new one, now stops before anything is
  minted and says the VTA advertised no mediator and its operator needs to
  configure one. `LF_ORG_DID`, `LF_PUBLIC_MEDIATOR_DID`, `org_did()` and
  `mediator_did()` are removed from `openvtc-core`, along with the
  `OPENVTC_ORG_DID` entry in its README.

- **Vetting: the face step asks for what the community needs, and takes it
  right there.** Making a face for an application used to stop dead when you
  had no attributes yet. It told you three different ways to add one under My
  Identity, then refused because nothing was ticked, though there was nothing
  to tick. The form is now built from the community's card requirements. There
  is one row per claim type asked for ("✓ Legal name — Alice Example", or "✗
  Legal name — needed"). A required one you don't have yet gets an input on
  its row ("Your legal name (name.legal), exactly as on your documents:").
  Enter saves it as a real self-asserted attribute, written the same way My
  Identity writes one and validated by the same check, and ticks it in the
  face. You never type the type key and never leave the page. What the
  community requires starts ticked. Optional claims a vetter asked for, and
  your other attributes, are offered but stay unticked. When you hold several
  of one type, ←/→ or Space picks which. The face name starts filled in: the
  community's agent name once it is verified, otherwise "Vetting". A single
  status line says what Enter does next ("1 of 1 required attribute ready —
  Enter: make the face and wear it"). Enter makes the face only once every
  required claim is ticked. The face picker and the card page now say the
  same, rather than sending you to My Identity.

- **Readable in macOS Terminal.app and other terminals without 24-bit colour.**
  The TUI sent 24-bit colours to every terminal; one that cannot draw them
  guessed, and Terminal.app's guess washed everything out to near-white. The
  TUI now draws the nearest of the 256 indexed colours unless `COLORTERM`
  declares 24-bit colour — the rule its command-line output already followed.
  The default theme is now `auto`, so a light terminal gets a light theme
  instead of near-white text on white.

- **Setup: running the PNM command is its own step, and a refused setup DID
  leads back to it.** The "Authorise the setup DID" page is now *Step 1 of 2 —
  Run the PNM command*: numbered actions (copy with F2/F3/F4, run it in PNM,
  press Enter once PNM prints "ACL entry created"), a warning that
  "already exists … NOT added" means it did not work, and the 1-hour,
  use-once grant. When connecting (step 2) fails, the failure is classified
  and routed: a VTA that refused the setup DID sends you back to step 1 with a
  banner saying the command probably wasn't run (same DID and context, so the
  commands still apply); an expired, already-used or hand-off-less grant — or
  one used up by an attempt that failed after the rollover — asks for the
  delete-then-create re-grant; an unreachable VTA is retried from step 2
  without blaming PNM; anything else is shown verbatim with retry or back.

- **A join that ended can be applied for again from Communities.** An
  application whose join was rejected, withdrawn or left is listed under
  *Joining* again, saying how the last attempt ended ("rejected last time —
  apply again"), with Enter opening it. A live (pending or active) membership
  still covers the join on its own.
- **The status says when a persona is online before any membership.** With no
  community session but a persona listener connected — an applicant being
  vetted — the top bar reads "No community yet · persona online" rather than
  "No active community", so it is clear their vetters' messages get through.

- **A vetter hears the community's answers to hidden vetting — and can attest.**
  Every answer to enrolment, the token drip, event mode and the submission
  challenge (`trusttasks.org/spec/vtc/vetting/…#response`) was dropped before
  the vetting router saw it: the router only claimed `spec/vetting/…`. So the
  community enrolled the vetter, the client reported "No answer … about your
  hidden-vetting credential within 30 seconds", and every later attempt was
  refused `alreadyEnrolled` — one credential per member per label — leaving the
  vetter with no credential and no token for the rest of the month. Those
  answers now reach their handlers.
- **A late enrolment or draw answer is still taken.** The blinding state of an
  enrolment request is kept (in memory) past the 30-second reply window, and a
  draw's answer is taken while the wallet still holds its serials, so a slow
  community no longer costs the vetter its one credential for the label, or a
  tick's tokens. A freshly enrolled vetter draws the ticks already owed at once,
  not at the next hourly pass.
- **An unanswered enrolment or draw is asked again, backed off.** 1, 2, 4 …
  minutes, never more than an hour, and the line says when ("Asking again at
  15:31 UTC") instead of "Try again later" with nothing scheduled.
- **A lost enrolment stops the asking.** When the community has enrolled a
  vetter under a label and this client cannot open the answer (a restart in
  between), or it refuses `alreadyEnrolled`, the vetter is told it can attest
  from the community's next label, and the schedule stops collecting the same
  refusal every pass.
- **"Cannot attest" says why, and how long.** Having no vetting token, or no
  credential, was reported as "this community's `org.openvtc.hidden-vetting`
  parameters could not be read: vetter is at capacity; next free token from
  tick 0". It now says which, and when that changes ("0 tokens — next drip due
  Wed 07 Oct 00:00 UTC"), and that the request stays open.

- **A join refused over its zero-knowledge proof's challenge ends, and says
  why, instead of staying "Pending".** A community that hides its vetters
  refuses the whole submission when the challenge the proof is bound to has
  expired, was already used, was never issued, or does not match — and keeps no
  request open. OpenVTC left such a join Pending, waiting for a decision nobody
  was taking. It now ends with the reason (the community's own sentence, or
  OpenVTC's when it gives none), and joining again asks for a fresh challenge
  on its own. Needs `vta-sdk` 0.63.2, which names the four codes.

- **Making a persona during a join no longer holds the page.** The new
  persona is brought online in the background, so Esc and F10 answer at once;
  the submit still waits, bounded, for it to be live. A listener is now
  connected at most once at a time, so starting it twice can never open two
  sockets for one DID.
- **A vetter learns a community's current requirements as soon as a request
  arrives**, not only at start-up and hourly, so the desk shows PCS ZKP or
  named correctly before a session opens. A refresh that cannot send yet — at
  start-up the vetter's listener is often still connecting — is retried every
  few seconds (bounded) instead of waiting an hour, and when a community's
  requirements show it newly runs PCS ZKP, enrolment follows at once.
- **No "Connecting..." flash at start-up without a community.** The indicator
  starts at "No active community" when there is no live membership.

- **A finished join leaves the Applications list.** An application stayed
  listed after its persona was admitted, beside the joins still under way. It
  now leaves the list once its persona is an active member, comes back if that
  membership ends (so a rejoin as the same persona presents its statements),
  and is cleared once nothing in it could be presented again.

- **Quitting from a join page no longer freezes the app.** F10 on a join page
  (the vetting page "Choose how to join" among them) stopped the app's
  background side but never told the screen, which only closes when told: it
  stayed up, every key — Esc and F10 included — went unanswered, and only
  killing the process ended it. That exit now closes the screen like every
  other, and the session closes the screen itself whenever the background side
  stops, however it stopped, so a missed exit cannot freeze the app again.
  **Ctrl-C now always quits**, from any page: the terminal turns it into a
  key, and nothing used to read it. If shutting down then stalls on a service
  that does not answer, the app exits after ten seconds and says so instead of
  waiting for ever. Bringing a persona's mediator session up now gives up
  after 30 seconds and closes the half-opened session, rather than waiting on
  a mediator that never answers. That wait sits on the join page's key path
  when a persona is made from it, and Ctrl-C now interrupts it.

- **Searching a community's vetter directory works after deleting a persona.**
  The search went out as the first application to that community, which could
  belong to a persona since deleted — every search then failed with "the
  persona the directory would be searched as is not available". The directory
  is now searched as the application you are looking at, never as a persona
  this account no longer holds; deleting a persona drops its vetting
  applications (their DID is gone); and applications left behind by earlier
  deletions are cleared at start-up.

- **A vetter learns that a community turned on PCS ZKP vetting, and never signs
  a named statement for it.** The vetter's client re-read a community's
  requirements — and enrolled in its hidden vetting — only when someone pressed
  `m` on an application, which a vetter-only member never has. So after a
  community turned PCS ZKP on, its vetters still showed "VETTERS NAMED" and
  would have signed named statements the applicant's hidden-vetting
  application cannot use. The vetter side now refreshes at start-up and hourly,
  and attesting for a community that hides its vetters before enrolment is
  refused with what is happening, and starts the enrolment.

- **Communities shows a join that is still being vetted.** An applicant with a
  vetting application under way, and no membership yet, opened Communities to
  "You haven't joined any communities yet" — as though nothing were happening.
  The panel now says "Not a member of any community yet — you are applying to
  …" and lists each application in a *Joining* section: the community, the
  persona it joins as, and where it stands ("1 of 1 statement — ready to
  join"). Enter opens the application's journey on the Vetting page. Once the
  join is submitted the membership row takes over, so a community is not listed
  twice; an application under a different persona is still listed.

- **The top bar no longer says "Connecting..." when there is nothing to connect
  to.** An account with no community membership — an applicant still being
  vetted, whose persona listener was up — sat on "Connecting..." for the life of
  the process. With no community session the indicator now reads "No active
  community", and goes to "Connecting..." / "Connected" once a join creates one.

- **A join reads the community's current requirements every time.** Once a
  community's manifest had been read, the join page used the stored copy for
  good — so a community that turned on PCS ZKP vetting, changed what it asks,
  or started vetting at all still showed what it said before (vetters "named"
  where they were now hidden). The page now re-reads the manifest on every
  join, carrying any change into an application under way, and falls back to
  the stored copy only when the community cannot be reached, saying so in the
  log.

- **A finished vetting request leaves the desk and forgets the person.**
  Signed or declined requests used to stay among the open ones with the
  applicant's card beside them — and the card, legal name included, was never
  forgotten, because the sweep that should have done it never ran. The card's
  values now go when the request closes (the default retention is 0; the
  statement still commits to the card by its digest), the sweep runs at start-up,
  hourly and after every vetting outcome, and a closed request moves after a
  short grace to a record holding only the community, the date and the outcome.
  The desk's *Issued* view is now *History*: what you signed, with the
  applicant's DID so you can withdraw it, and your declines as dates and
  communities only.

- **A hidden-vetting join with no proof stops instead of submitting nothing.**
  If the proof could not be built, the join used to go out carrying no vetting
  at all; it now fails with what to do, and cleans up.
- **The vetting join page keeps its selection marker on "Send an open
  request".** The nested "Apply as" row shifted the rows under the cursor.
- **A face whose attribute was deleted can be saved again**, and **a face worn
  by a persona outside your communities can be deleted** — the page asks again,
  naming how many personas wear it.
- **`s` shows one attribute's value while values are hidden.**
- **A card with no face says so, and `f` chooses one from the card page**,
  returning to the card once it is worn.
- **Vetting Inbox entries open where their step is taken**, instead of an
  "Unknown" task that could only be dismissed.
- **Making a persona during a join carries on as that persona**, not another.
- **The attest form opens on the session's method**, and **a withdrawal the
  community has not recorded can be sent again**.
- **The invitation page no longer promises a manual review to someone holding
  vetting** — their statements go with the request either way.
- **A vetting statement counts only for the persona it vetted.** Joining a
  vetting community as a new persona — or as one with nothing ready — used to
  fall back to *another* persona's ready application, so the join went out as
  the persona that had been vetted, presenting its statements. Rejoining as the
  persona that was vetted still presents its own statements; choosing a new
  persona now creates it and starts an application of its own, with a new DID
  and nothing carried over. An application made for an earlier DID of a
  persona is no longer called ready.
- **The vetting join page lists every way in, one row per choice.** Instead of
  an "Apply as" value cycled with ←/→ under a single vetting row, each persona
  has its own row — *Present your vetting statements as …*, *Carry on with your
  application as …*, *Apply for vetting as …* — plus *Apply for vetting as a
  new persona*, grouped under **With vetting**, with the invitation and open
  request under **Other ways in**. ↑/↓ moves over the rows only; the page
  opens on a persona whose statements are ready. The application's next step
  names the row to press Enter on instead of the Vetting panel's `j`, which
  does nothing on this page.
- **The vetting join page says how the community signs** when its manifest
  arrived over DIDComm or was already known. Only the HTTP route read the DID
  document, so the page said "Signing: not checked"; the document is now
  resolved (bounded at 10 s) on the way in, and the page says PQC-signed or
  "classical keys only".

- **A fast reply is no longer lost to the send that asked for it.** The
  Capabilities and Repos panels started waiting for a reply only once the send
  reported back, but the reply arrives on a different channel and can get there
  first. A community that refused at once — one that offers no capability
  management answers in well under a millisecond — had its answer dropped, and
  the panel waited out its 30 s window to say the governance host may be
  offline. The request is now built on the loop and the panel waits on its
  thread before the send starts; a send that fails ends only the wait it
  started, never a newer one. A reply that matches nothing pending is logged
  instead of dropped silently.
- **A community's refusal is no longer reported as a replay of itself.** A
  signed `trust-task-error` was recorded as acted on when the Capabilities and
  Repos panels took it, then checked again by the join handler, which found it
  recorded and logged `unverified community refusal ignored … (replay)`. Worse,
  a genuine refusal of a pending join went the same way, so the join was never
  marked rejected. A refusal proven once in a pass is no longer checked again,
  and one that refuses no join of ours is let go quietly.
- **Members refused a capability change are told it is for administrators.**
  Enabling and disabling a community's capabilities is an administrator's act,
  and the community refuses anyone else with `permissionDenied`. The panel now
  says "only the community's administrators can enable or disable
  capabilities" instead of the bare code, and its `e` hint is marked
  *(administrators)*.
- **A join that never got a reply now recovers on its own.** If every reply to
  a join was lost, OpenVTC asks the community about it without quoting a
  request id, and the community answers with its own id. That answer matched
  no record and was dropped, so the join stayed *Pending* indefinitely, even
  after the community had admitted the member. The answer now goes to the join
  that is waiting for an id, which adopts it. An approved join then asks for
  its membership credential again and becomes *Active* when it arrives. When
  several personas are waiting on the same community, the persona the reply
  was sent to decides which join it answers.

- **Hidden vetting draws tokens a community on the new rule accepts.** A drip
  tick is a window of time — tick `t` of a label starts `t` tick lengths after
  the label's month or event begins, at the community's published `tickLength`
  (three days by default). The client sent whole days since 1970, which a VTC
  built from VTI #1960 refuses on every draw (`tickNotYet`). Ticks a vetter
  missed while offline are caught up, oldest first, never ahead of the clock;
  old stored counters are dropped. Older communities accept the new ticks.
- **The drip runs on its own schedule**, shortly after each tick window opens
  (with jitter) and at least hourly, whether or not you vetted anyone — not only
  when `m` was pressed.
- **A new month moves the vetter on.** Each pass re-reads the manifest and runs
  on the labels the community publishes now, re-enrolling and drawing under the
  new month's label, while keeping the keys it enrolled under. If those keys
  change, drawing stops and you are told.
- **Served tokens are kept.** The serials a draw waits on are now stored with
  the engine, so an answer still unblinds after the engine is saved and
  restored — which happens between every request and its answer.
- **Hidden-vetting refusals are said in words.** `tickNotYet` waits quietly for
  the window and `alreadyServed` counts as done.

## [0.4.0] - 2026-10-04

The vetted-admission release. A person can now join a community by being
vetted by its existing members, and those members can run the vetting from
OpenVTC. The detailed entries follow the summary below.

- **Vetted admission (peer identity vetting).** There is a new **Vetting**
  page with two tabs:
  - **Applications** (applicant side): read a community's requirements before
    disclosing anything, ask vetters with a ticket, run a session that shows a
    match code, send a signed Vetting Card built from a persona face, collect
    `vetted/1` statements against a checklist, and submit once.
  - **Vetting desk** (vetter side): requests, tickets with QR links (desk mode
    included), a guided session, issued statements, and withdrawal through the
    community.

  Vetters are named by their community's `vetter` role credential, which
  applicants verify and check for revocation before they spend time on a
  session. There is a vetter registry (find vetters, and publish your own
  profile), community branding, and an opt-in hidden-vetter mode
  (`openvtc-vetting-pcs`) for communities that publish it (#294–#297, #302,
  #325, #355, #358).
- **A guided join.** Joining a community that vets offers every way in at
  once: start an application, join anyway, or cancel. A persona and a face can
  be made without leaving the flow. Requirements are read from the endpoint the
  community publishes, a community's questions are answered through a
  disclosure, and you can apply as a second persona. The join speaks
  `join-requests` 0.3 and falls back to 0.2 (#342–#359, #365, #412).
- **DTG Credentials v1.** Every credential conforms to DTG Credentials v1 and
  the DTG VSC predicate registry: role VACs, `vetted/1` and `witnessed/1`
  statements, and `issuerScope`. The community's own identity check is kept as
  a `vetted/1` and offered as personhood evidence (#397, #408).
- **Personas, faces and worlds.** One **My Identity** pane covers your own
  identity. It shows what each face presents, masks sensitive facts, and lets
  you make a face for a community, retire and reinstate faces, and see where a
  face has been shown (#275–#290, #362, #367–#370, #378).
- **Communities.**
  - Each community can live in its own VTA context.
  - A membership can be renewed from the Communities view.
  - An approved join whose credential never arrived can be rescued.
  - Rejection and removal reasons are kept and shown.
  - A Repos panel covers a community's git namespaces (#298, #301, #334,
    #377–#391, #398, #406, #411).
- **Security.** Every Trust Task request is signed as the persona. Issued
  credentials are verified before they are stored. Decisions about who said
  something rest on a proof, not on the sender, and documents whose specs
  require a proof now carry one (#371, #380–#390).
- **Transport and setup.** TSP Rev 3 is supported throughout, including joins,
  leaves and later traffic over TSP. An account can be rebuilt from what the
  VTA holds, and setup recovers an existing Trust Context instead of
  overwriting it (#247–#250, #333, #413, #415).
- **TUI.** Built-in, custom and imported themes, with live switching,
  automatic light/dark, accessible themes and `NO_COLOR` (#299, #300).
  Network-bound checks no longer freeze the screen.

### Changed

#### Breaking

- **Credentials stored in a pre-v1 shape are set aside on load** and listed as
  retired. Ask the peer or community to issue fresh ones (#397).
- **Relationship credentials are issued under the relationship DID**, not the
  persona DID (#255).
- **What a community may call a face is now kept and shown**, which changes the
  stored persona records (#362).
- Peers and communities must speak the signed Trust Task forms this release
  sends. Unsigned requests and replies taken on the sender's word are refused.

### Added

- **Held vetting statements have a tab of their own.** My Credentials gains a
  **Vetting** tab beside Membership. It lists every statement a vetter has
  issued to us, across all applications, by vetter, method and community.
  Opening one shows what the vetter signed: the relationship they declared,
  the documents they relied on, the claims they verified, when it arrived,
  and the raw credential (`c` copies it). Until now the Vetting page counted
  statements on its checklist, but none could be opened. Statements cannot be
  removed from this tab, because they belong to their application. The status
  shown is the validity window only, since a withdrawal is recorded by the
  community, not the applicant.

- **Joining speaks `join-requests` 0.3 and 0.2.** A community on VTI-13
  serves only `manifest/0.3` + `submit/0.3`, and one that has not moved serves
  only 0.2. OpenVTC asks for the 0.3 manifest first. If the community refuses
  the version (`unsupportedVersion`, or `unsupportedType`), it asks again in
  0.2, over REST and over DIDComm, and remembers the answer. It then submits in
  the version the community answered in. A 0.3 submit names its criterion in
  `criterion` (the vetting application's `requirementsDigest`), or leaves it out
  so the community decides under the first criterion met. A 0.3 manifest's
  per-criterion `admission` is kept, and a `review` criterion is no longer
  described as admitting: the invitation row says it goes to administrators,
  and the vetting row that an administrator decides. `submit:notAccepting` and
  `submit:criterionUnknown` end the join with a reason rather than leaving it
  Pending.

- **An approved join asks its community to re-send a credential that never
  came.** On vta-sdk 0.62 (VTI #1900, trust-tasks-tf #709), an approved
  status reply says whether the community holds our acknowledgement
  (`credentialsDelivered`). While it doesn't, and 10 minutes after approval,
  the join-status poll carries `resendCredentials`. It asks only a community
  that has reported delivery, since an older one would refuse the member. The
  community's answer paces later asks: `retryAfter` is waited out, a `queued`
  re-send is given 10 minutes, and `notNeeded` or a spent limit ends the
  asking. A record's polls carry the flag at most 6 times per run. The approved
  row says what the community said, and `R` stays the manual rescue.

- **The community's own identity check is kept and offered as personhood
  evidence.** A `vetted/1` statement the community issues about its own check
  of the member (none of the vetter-only members; VTI #1898 now delivers it)
  is a new stored credential kind, `CommunityVetting`, under the config key
  `CommunityVetting`. It shows as "Statement: vetted (verified by the
  community)", and because a personhood assertion offers every credential a
  membership holds, it is sent as evidence with no further step. It does not
  activate a membership. A vetter's `vetted/1` is still the vetting flow's, and
  one about another community is of no known kind. Before this, the statement
  was logged "of no known kind" and dropped, as the
  `IdentityVerificationCredential` it replaced had been. An older build
  reading a config written by this one drops the entry with a warning.

- **An approved join whose credential never arrived can be rescued with `R`.**
  A community can approve a join and list the persona as a member while its
  membership credential is lost in delivery; the join then stays Pending, and
  the panel said "the request may not have been received", which was wrong.
  A `status` poll answering `approved` is now recorded as an approval
  (`approved_at`), the row reads "✓ approved — membership credential not
  received yet", and `R` (`vtc/members/renew/0.1`) is offered for it. The
  community re-issues the credentials, and the renewal activates the membership
  and sends the acknowledgement that closes the join, exactly as a delivered
  credential would have. Manual only: renewal re-issues rather than re-sends.

- **A membership can be renewed from the Communities view.** `R` on an Active
  community sends `vtc/members/renew/0.1`, signed by the persona (the task
  declares `proof` and `issuedAt` REQUIRED). The community answers with a
  re-issued membership credential and role VAC inline, and nothing is stored
  until the answer has been checked off the loop: it must be the community's
  signed operational document, threaded on a renewal this client asked for and
  addressed to the persona that asked; both credentials must be conformant DTG
  v1 credentials issued by the community to that persona (the VMC a
  `MembershipCredential` with `issuerScope: public`, the VAC a community role
  credential in the community's own scope); and both must verify as issued
  credentials (proof under the community's `assertionMethod`, validity window,
  revocation status, failing closed). The new credentials replace the old ones,
  which clears any pre-v1 notice for them, and a fresh acknowledgement
  (`members/vmc`) is sent for the new grant, as on admission — its digest
  changed with the grant. The status line says what happened: renewed (with the
  role and any personhood change), refused as not a member
  (`vtc/members/renew:notMember`), refused for another reason, or not taken and
  why. The pre-v1 notice now points at `R` instead of asking the member to
  contact the community. Core API: `openvtc_core::renewal`.

- **A Repos panel for a community's git repositories.** `r` on an Active
  community opens it. It speaks the `git-ns/*` Trust Task family (the member
  side of VTC Git Namespaces; the VTC side is VTI #1694): *My repos* with your
  strongest right on each and its status (`ok`, `drift`, `creating n/6`, …); a
  new-repository form, offered only where you hold `repo.create`, that says when
  the namespace is manual and shows the steps the community answers with; and a
  repository view listing its people and rights, where `a` adds a person (from
  the people you can see, or a pasted DID for an outside contributor if the
  community's policy allows — a `policyDenied` is shown in the form), `x`
  revokes, `t` transfers your ownership and `A` archives. Owner grants,
  transfers, archives and every removal are armed and sent only on `y`. Every
  document is signed by the persona. A forge-account row links a GitHub account
  (device code and URL) or a Forgejo one (URL and QR), polling `link-status`
  every five seconds, and a signing row shows whether did-git-sign is set up for
  the persona and whether its commit-msg hook is current — an outdated hook says
  to re-run `did-git-sign init`. Refusals name what to do about them.

- **A vetting application can be abandoned.** `x` on the Applications tab arms a
  confirmation; `Enter` drops it. There was no way to remove one at all, and an
  application's persona is fixed for its whole life — so one started as the
  wrong persona owned that community's vetting route forever, with the join page
  offering only "carry on with your application".

  The confirmation says what abandoning costs, because it is not obvious:
  nothing has been sent to the community — vetting is client-side until the join
  is submitted — so there is nothing to withdraw from it. What goes is local: the
  application, the statements gathered for it, and the record of who was asked.

  It also names the one thing it cannot tidy. A vetter who already accepted
  still holds the request at their desk; abandoning here does not reach them, and
  a session they open afterwards finds nothing to answer. The message says to
  tell them.

### Changed

- **`vta-sdk` 0.59 / `vta-service` 0.48: a community may issue `vetted/1` for
  its own identity check.** The three vetter-only members of a vetting
  statement's value (`identityCommitment`, `cardDigestMultibase`,
  `declaredRelationship`) are now optional and all-or-nothing (VTI #1874,
  #1876). A vetter's statement still always carries all three: the vetter
  desk builds them in, and the applicant, the hidden-vetting attestation and
  the reference example read them through `VettedObjectValue::vetter_members`,
  refusing a statement without them. A `vetted/1` the community issues for
  itself — in-person identity evidence, which replaced the community-issued
  `IdentityVerificationCredential` — carries none: the credential views label
  it `Statement: vetted (verified by the community)`
  (`dtg::is_community_vetting`), and the vetting handler no longer claims it as
  a vetter's statement (`vetting::wire::is_community_issued`), so it answers no
  vetting request and counts toward no vetter threshold.
  `vetting::hidden::statement_meta` returns `Option`. `did-git-sign` 0.6 still
  requires `vta-sdk ^0.58`, so the graph holds a second `vta-sdk` (0.58.1)
  through that edge alone until VGI releases against 0.59.

- **Every DTG credential conforms to DTG Credentials v1 and the DTG VSC
  predicate registry.** *Breaking, on the wire and in stored state.* Every
  credential this client issues, receives, verifies, stores or shows now
  carries `@context` `["https://www.w3.org/ns/credentials/v2",
  "https://registry.trustoverip.org/dtg/context/v1"]`, a top-level
  `issuerScope`, and exactly one concrete type; the pre-v1
  `firstperson.network/credentials/dtg/v1` context is refused with no alias.
  Built on `dtg-credentials` 0.12 (unreleased; carried as 0.11 by the patch
  block), `vta-sdk` 0.57, `vta-service` 0.46 and `trust-tasks-rs` /
  `trust-tasks-capability-client` 0.24.8, all of which change together — a
  0.12 verifier refuses the old shapes and an old verifier refuses the new
  ones, so upgrade the community and its members together. By flow:
  - **Invitations (VIC)** are validated by parsing through `dtg-credentials`:
    the v1 context second, `issuerScope: public`, one concrete type.
    `join::DTG_CONTEXT` is now `dtg_credentials::DTG_CONTEXT_V1`. An
    invitation naming its issuer in the W3C object form is refused, because
    `dtg-credentials` models `issuer` as a DID string.
  - **Membership.** The community's grant declares `public`; the member's
    acknowledgement is built with `new_member_vmc_for` — which refuses a grant
    that does not name the signing persona — and declares **`directed`**
    (`dtg::MEMBER_IDENTIFIER_SCOPE`): the persona DID a membership names is
    recognised by the community, the members it relates to and vets, and
    possibly other communities, so `pairwise` would not stay true.
    `build_member_vmc` takes the member DID.
  - **Role credentials are community VACs**, not role endorsements:
    `AuthorityCredential`, `authority.scope` the community DID, `actions`
    `["role:<name>"]`, `maxAttenuation: 0`. `CredentialKind::Role` classifies
    one only when it is a community role grant (`dtg::community_roles`), and
    `CredentialKind::from_credential` classifies only conformant credentials.
    The Communities view shows the role names (`role ✓ (vetter)`), and the
    credential views describe a credential from its content ("Role: vetter",
    "Statement: vetted (identity vetting)"). `personhood::AssertReply::role_vec`
    is `role_vac`, read from `roleVac`.
  - **Vetting Statements are `vetted/1` VSCs**
    (`https://registry.trustoverip.org/dtg/vsc/vetted/1`), with the body at
    `credentialSubject.object.value`, citing the `vetting/session` document by
    `taskContext` **and** `taskDigestMultibase`, issued `directed`. The vetter
    desk keeps the signed session document it sent
    (`VettingBook::record_session_document`) and the applicant the one it
    received, and the applicant refuses a statement that does not cite its
    session by both. Statements are recognised by predicate, never by type; the
    manifest `statementType` is the predicate IRI. The hidden-vetting wire
    fixture is regenerated for the new `statementType`, which changes its
    `requirementsDigest`.
  - **Relationships (VRC)** declare the scope of the identifier the
    relationship uses (`dtg::relationship_issuer_scope`): a relationship DID
    (the `pairwise` default) declares `pairwise`; the persona DID (seeded by a
    community's `relationshipIdentifierDefault: attributed`) declares
    `directed`. `vrc::new_identified_vrc` takes the scope.
  - **Statements the client shows** are summarised by predicate and object
    (`dtg::describe_statement`); a predicate it does not know is shown as its
    IRI, and `dtg::core_accept_list` (the four core predicates) fails closed on
    anything else.

- **Credentials stored in a pre-v1 shape are set aside on load, explicitly.**
  None can be rewritten — each proof covers the old bytes and only the issuer
  can sign new ones — and none would verify anywhere now, so each is dropped
  with a `warn!` naming what and why, never kept and never allowed to fail the
  config load:
  - a membership's VMC, role credential or own acknowledgement goes to
    `CommunityRecord::retired_credentials` (persisted), and the Communities view
    shows a warning asking the member to have the community re-issue it
    (renewing the membership re-issues the VMC and role VAC); a conformant
    replacement clears it;
  - a stored VRC, anywhere, is dropped and counted (`Vrcs::retired`), and the
    Credentials panel says how many; a `VRCIssued` inbox task carrying one is
    dropped;
  - a vetter role grant or a held Vetting Statement is dropped with a sentence
    on the Vetting page (`VettingBook::retired`), cleared when a replacement
    arrives;
  - a rebuild from the VTA vault rejects a pre-v1 membership credential as
    `RejectionReason::Nonconformant` instead of restoring it;
  - a session opened by an older build has no stored session document, so
    attesting it says to open the session again.

- **`git-ns/repo/create` moves to `0.3`, and the new-repository form can name
  owners.** A namespace admin's `repo.create` is implied by `ns.admin`, and in
  `0.2` that let them make themselves owner — and so forge admin — of any
  repository they created, alone. `0.3` closes that: the requester becomes
  owner only when their `repo.create` is an explicit grant; an admin whose
  `repo.create` is only implied must name someone else in the form's new
  Owners field (Ctrl+D pastes a DID for someone not in the picker, Ctrl+A adds
  it), or the community refuses with `git-ns:selfGrantNotAllowed` — shown with
  what to do about it: ask another administrator, or break the glass (`cnm git
  break-glass`). Naming an owner is itself a grant of `repo.own`, so it needs
  the authority to grant it (`git-ns:escalation` otherwise) and arms the
  confirmation like any other elevated change.

### Fixed

- **A join over TSP to a community on another mediator completes** (VTI-61).
  TSP invites were sent from the TDK's own ATM, which kept relationships in a
  private in-memory store, while replies were unsealed by the listener ATMs on
  the shared store. The community's Accept was refused as a transition from no
  relationship, and its replies (the membership credential, a vetter grant)
  were discarded as "no relationship with <persona>". The sending ATM now uses
  the shared store.
- **Leaving a community joined over TSP goes over TSP**, like every other
  member verb since #413. A leave that never arrived left the community
  holding a member who had gone.
- **A community's manifest refreshes are answered.** The requirements
  refresh, the vetter's session and the standing refresh sent a manifest
  request without filing the question, so a refusal threaded on it matched
  nothing and was dropped. That also meant a community refusing the version
  asked was never asked again in 0.2. They are filed now, as the join flow's
  question is.
- **A join the community wants more for says what it wants.** A `requestMore`
  verdict's needs (`credentials`, `invitation`, `vetting:*`) were only
  traced. They are now written to the Community log in the member's terms,
  for example "it still needs an invitation".

- **A membership joined over TSP is spoken to over TSP afterwards.** The
  reciprocal VMC (`members/vmc`), renewal (`R`) and the personhood challenge
  and assertion went over DIDComm whatever the join used. A persona that
  joined over TSP may have no DIDComm route the community can be reached on,
  so its acknowledgement never arrived. The community could not tell a
  delivered credential from a lost one, and re-sent it until both sides' limits
  ran out. These verbs now follow the join's transport, routed through the
  community's advertised TSP mediator. Leave still goes over DIDComm.

- **A vetter is seated from a two-key community, and setup's "not authorized"
  hint names `persona-holder`.** vta-sdk 0.61 reads a DTG credential's shape
  without its proof (VTI #1889, VTI-57), so a role VAC carrying a proof set no
  longer files the grant as a plain role. Setup's provisioning ask is marked a
  holder client's (`ProvisionAsk::as_holder`, VTI #1885), so the SDK's
  `pnm acl create` hint carries `--capabilities persona-holder`, as the ACL
  instructions page does.

- **Setup's start page lists the steps setup runs.** "New profile setup"
  promised choosing a mediator and creating your DID; both moved to joining a
  community (R-A-5). It now lists connecting to your VTA, authorising OpenVTC
  from PNM, the optional hardware token and the unlock code, and says the DID
  comes when you join your first community.
- **The ACL instructions page says the setup DID is new each run.** The key is
  minted per run and held only in memory, so a grant made for an earlier run's
  DID fails as "DID not in ACL"; the page now says so under the DID.

- **Setup's ACL instructions cover an existing context and a retry.** The page
  printed only `pnm contexts create`, which refuses a context that already
  exists — and a retry after the VTA refuses the rollover to the long-term admin
  (VTI-ACL-054) needs the setup DID's entry re-created, since the hand-off is
  fixed when an entry is created. It now also shows `pnm acl delete <did>` and
  `pnm acl create --did <did> --role admin --contexts <ctx> --expires 1h
  --handoff --capabilities persona-holder` (`F3` copies it), carrying the same
  grant as the `contexts create` form. The VTA's own suggestion for this refusal
  passes `--did` to `acl delete`, which takes the DID positionally, and leaves
  out `persona-holder`; the failure screen now points at the instructions page
  instead.

- **A community whose `VTCRest` endpoint carries `/v1` is reached over REST.**
  VTI's `vtc-host` template advertises the API base with its mount
  (`https://<host>/v1`), and the manifest read appended `v1/trust-tasks` to
  it, so it posted to `/v1/v1/trust-tasks` and got 405, then fell back to
  DIDComm. The mount is now added only when the endpoint does not already end
  with it, so both that form and the bare host of older communities work
  (Keyring VTI-55).
- **The setup page's VTA command includes `--admin-handoff`.** Setup rolls the
  one-hour setup key over to a long-term admin the VTA mints, and VTI now
  refuses that rollover unless the setup entry was created as a one-time
  hand-off (VTI-ACL-054). The printed `pnm contexts create` command left the
  flag out, so a setup that followed it was refused (Keyring VTI-Q38).
- **A community's credential deliveries and VMC requests are taken only as its
  signed documents.** A VTC now pushes every credential-exchange step, and
  `vtc/members/request-vmc`, as a signed Trust Task document over TSP or
  DIDComm (in the binding envelope) — VTI "credential exchange onto the Trust
  Task spine". A delivered credential (`credential-exchange/issue`) is read
  from the document's `payload`, and kept only when the document is signed by
  the community that sent it, under `authentication`, and the credential
  inside verifies on its own proof — `issued_credential::verify_issued_delivery`
  checks both, in that order. A vetter grant additionally opens with
  `wire::open`. A `request-vmc` is answered only once it passes the
  operational-document check (signed, addressed to the persona, fresh, not seen
  before), since answering it signs and sends this member's credential. Before,
  the credential was read from the bare message body, so a pushed document's
  credential was never found — an admission would never complete — and a
  `request-vmc` was answered on the transport sender alone.
  **Breaking (wire):** a community must sign `issue` and `request-vmc` as
  Trust Task documents; a bare delivery is refused and logged. **Breaking
  (library):** `VerifyJob::Credential` carries the delivery `document`, not the
  credential; `IssuedCredentialError` gains `DeliveryIssuerNotSender`,
  `DeliveryProof` and `NoCredential`; `messaging::credential_in_issue` reads
  only a document whose `issuer` is the sender.

- **Issued credentials are verified before they are stored.** A membership or
  role credential a community delivers (`credential-exchange/issue`) is now
  checked against the community's DID document before it is kept: every Data
  Integrity proof must verify (Ed25519 `eddsa-jcs-2022`, and ML-DSA-44
  `mldsa44-jcs-2024` where the community signs with both), each must be made by
  a key of the issuer's own DID listed under `assertionMethod`, the credential
  must be inside its validity window, and its revocation status must be
  established: a revoked credential is refused, and so is one whose status list
  cannot be reached or does not verify (fail closed; the message says to retry).
  The status list is read by openvtc itself, so a list signed with a proof set
  (Ed25519 + ML-DSA-44) verifies — the vetter grant check uses the same reader.
  A fetched list is reused for at most five minutes (sooner if its `validUntil`
  or `ttl` says so) and re-verified on every use. A credential lands only on a
  Pending or Active membership, and only a Pending join is activated — a
  membership that ended is not revived by a credential arriving. A proof's
  verification method must be controlled by the signer, and a proof `created`
  up to five minutes in the future is accepted. A credential
  that fails is not stored and the activity log says what failed. Account
  recovery applies the same check to every membership it would restore, and the
  vault sync no longer pushes a locally held credential that does not verify
  (the activity log counts them). **Behaviour change:** a join is admitted
  only by the verified membership credential — an `approved` status or an
  `allow` verdict (both unsigned) now acknowledges the join and leaves it
  Pending until the credential arrives, and the reciprocal membership credential
  goes out only then. **Breaking (library):**
  `messaging::handle_credential_issue` now takes a
  `issued_credential::VerifiedIssuedCredential` instead of the message, and
  `credential_sync::sync_membership_credentials` takes a DID resolver.
  The cheap local checks run first: a credential from a party we hold no
  membership with, for someone else, of an unknown kind, or for a membership
  that ended is refused before anything is resolved or fetched. A status list
  on a loopback, private, link-local or otherwise non-public host — as written,
  or as its name resolves, redirects included — is not fetched. A VRC's proof
  is checked by the same rules (purpose `assertionMethod`, listed by the
  issuer, a method the issuer controls).

- **Decisions about who said something rest on a proof, not the sender.** The
  sender a message arrives from is now treated as a routing hint only.
  - *Relationship DIDs.* A relationship request and its acceptance carry proofs
    (`didProof`, and `personaProof` when an R-DID is used) that bind the
    relationship DID to that handshake — its thread id, both personas and the
    side it is made for (`role`: request or accept, so one side's proof cannot
    stand as the other's) — signed by an `authentication` key of the DID and of
    the persona naming it.
    A request or acceptance without valid proofs is refused. An acceptance,
    finalize or rejection is matched only by the thread id of a request of ours
    in the right state and from the party it went to; the fallback that matched
    by sender alone is gone, so a rejection can no longer end an established
    relationship. **Breaking (wire):** both peers need this version; a request
    in flight across the upgrade must be sent again.
  - *Operational documents from a community* — removal notices and its
    vetting answers (manifest, vetter directory, profile, resend, withdrawal
    record) — are acted on only when signed with the community's
    `authentication` key (an `assertionMethod` proof is refused: VTI-KEY-106),
    of the type it is handled as (its signed `type` must equal the handler's,
    so a signed answer cannot be acted on as a removal notice or another
    answer; the window follows that type), addressed to one of our personas
    (`recipient` required), dated inside the
    kind's window (`issuedAt` required; 30 days for a removal notice, a day for
    an answer; `expiresAt` honoured), and never seen before — document ids are
    remembered, persisted, until their window passes (VTI-KEY-107). An id is
    recorded only once the document is bound — from a community we belong to
    with a payload naming what it should, or answering a request of ours — so
    a party with no standing cannot write to the set; the set is keyed by
    issuer, ids are capped at 256 characters, and each issuer's quota refuses
    new documents rather than evicting a live entry. A refused
    removal notice is noted in the activity log.
  - *Vetter role credentials* are kept only when their proof verifies
    (`assertionMethod`, like every credential).
  **Breaking (wire):** a community must sign operational documents with an
  `authentication` key and include `recipient` and `issuedAt`.
  **Breaking (library):** `handle_member_removal_notice` takes a
  `VerifiedRemovalNotice` (from `verify_removal_notice`, which now takes our
  persona DIDs and the seen-document store), `vetting::inbound::handle` takes
  the seen-document store, `vetting::inbound::Context` has a `did_resolver`,
  the relationship bodies gained proof fields, and the unused
  `relationships::create_send_message_accepted` (which sent an unproven
  acceptance) is removed.

- **Every Trust Task request this client sends is signed as the persona.** A
  community now requires a document proof bound to the sender on every request
  it is sent, so each request carries an `authentication` proof by the
  persona's authentication key (issuer = the persona, recipient = the
  community, `issuedAt`, a fresh id). The requests that went unsigned — the
  capability list, the community-profile question and the personhood challenge
  — are now signed, and the ones already signed (join submit/status,
  self-remove, member VMC, personhood assertion, capability toggles, git-ns,
  vetting documents) now use the authentication key and purpose instead of
  the assertion key. Credentials this client issues (the member VMC, vetting
  cards and statements, VRCs) stay signed with the assertion key. The
  anonymous HTTP manifest question sent before joining stays unsigned by
  design. **Breaking (wire):** a community that checks a request proof's
  purpose against `assertionMethod` refuses these; deploy with VTI #1739.
  There is one signing path for a request, and it has no purpose to choose:
  `capabilities::sign_document`, `trust_task_doc::build_signed_value` and
  `vetting::wire::sign` always sign for `authentication`, and the
  purpose-taking variants added alongside them (`sign_document_as`,
  `build_signed_value_as`, `wire::sign_as`) are removed. A vetter's
  statement now reaches the applicant in a signed
  `credential-exchange/issue` document too (issuer = the vetter persona,
  recipient = the applicant, `authentication` proof), with the statement as
  its payload keeping its own `assertionMethod` proof; the applicant opens it
  like any other vetting document and refuses the bare, unsigned delivery.
  `wire::credential_delivery` and `wire::send_statement` take the signer.
  **Breaking (wire):** a vetter on an older release sends the bare delivery,
  which is refused.

- **The last replies taken on the sender's word now need the right party, or a
  proof.** A capability or git-ns reply — a refusal (`trust-task-error`) as
  much as a success — must be the community's signed operational document
  (authentication key, addressed to our persona, fresh, not replayed); an
  unsigned refusal is ignored with a log line, and a capability reply is taken only from the
  community the view asked — a thread id alone no longer answers for it. An
  invitation credential (from `--invitation`, a paste, the Add VIC panel, or the
  vault) is used only once its proof verifies against its issuer (and its
  revocation status is established); until then its issuer is not shown as the
  community or used to prefill the DID. A problem-report from a party we hold no
  membership with records nothing, not even an activity-log line. The join
  path's replies — submit-receipt, verdict, status response, and a refusal
  (`trust-task-error`) — are acted on only as the community's signed
  operational document; a DIDComm problem-report, which cannot be signed, is
  now only surfaced (from a community we hold a record with) and never
  rejects a join. A community-profile answer is taken only when signed and
  answering a profile question we asked, and a declared `attributed` default
  is never recorded over pairwise. A VRC rejection closes only our own VRC
  request, to the party it was sent to. A reply from a party we hold no
  membership with (Pending included) is refused before its proof is checked,
  so it never costs a resolve, and each reply is taken only as its own signed
  `type`.
  **Breaking (library):** `join::verify_invitation_credential` is the gate;
  `validate_invitation_credential` is shape-only.

- **Vetting questions and personhood reach a community again.** A community
  (VTI #1687, Keyring VTI-42) now takes a Trust Task over DIDComm only inside
  the binding envelope (`https://trusttasks.org/binding/didcomm/0.1/envelope`),
  as the DIDComm binding requires, and refuses one typed as its own task URI.
  Joins, self-removal, the member credential and capability toggles already
  used the envelope; the manifest request, the vetter directory, profile and
  resend, statement withdrawal and both personhood legs did not, so each of
  them was refused. They now use the envelope too.

  Replies are read in either carriage: typed as the response document (what a
  community sends today) or in the envelope (what the binding requires and a
  community will move to), so that switch drops nothing. A problem-report
  threaded on a vetting question now refuses it at once, rather than leaving it
  to time out. Vetting legs between two members still travel typed as the task,
  so a vetter on an older release keeps receiving them; this release reads
  them in the envelope as well, ready for a later one to send them that way.

- **"Could not read your faces" now says what to do about it.** Faces are built
  over the holder's attribute pool, which sits above every trust context, so
  reaching them needs the VTA's `persona-holder` capability — the one capability
  no role derives, granted only where an operator named it. An agent credential
  that administers a context does not have it, and the agent says so at length.

  The Identity pane already recognised that refusal and printed the exact
  `pnm acl update … --capabilities persona-holder` to run, with the DID filled
  in. The Vetting pane, where choosing the face a vetter is shown reads the very
  same pool, passed the agent's sentence straight through — so one screen
  guided you and the other handed you a paragraph about trust contexts.

  The recognition and the wording now live in one module both use. Only that
  refusal is rewritten; everything else is reported as it came, because a wrong
  hint sends someone to run a grant that is not their problem.

### Changed

- **Checks that go to the network no longer freeze the screen.** Verifying a
  delivered credential (the issuer's DID document, its revocation status list),
  a community's signed reply or removal notice, a relationship DID's binding
  proofs, a VRC's proof and a community's answer to a vetting question each
  resolve a DID or fetch over HTTPS. They now run off the screen's loop, one at
  a time, so a slow community no longer stalls the UI. A message waiting on its
  check is not acted on at all; when the check finishes it is handled with the
  result, under the same rules as before (a check that did not run, did not
  finish, or ran for another credential, refuses). A join whose credential is
  being checked shows *Pending — verifying credential…* until it activates or
  is refused.
  - *Local checks first.* Only a message that passes the cheap local checks is
    queued for a check: a credential or operational document from a party we
    hold no membership with, an accept that answers no request of ours, a VRC
    outside an established relationship or a relationship request we would
    refuse anyway is refused at once, without a resolve or a fetch.
  - *A bounded queue.* Communities we belong to have their own lane, taken
    first, so a flood from anyone else cannot delay a removal notice; each lane
    and each sender is capped (a message over a cap is dropped, and for a
    community's the activity log says so). Lanes and caps are keyed on the
    sender the transport authenticated, never the claimed `from`: a message
    claiming a community's DID from anyone else waits in the other lane under
    its real sender's cap, and rotating the claimed `from` gains nothing. A
    message with no authenticated sender is not queued. Relationship-request
    checks, which resolve DIDs the requester chose, are limited to 20 a
    minute. Each check has a 30-second limit, and one that times out or fails
    is a refusal; one failing never stops the queue.
  - *Nothing lost on exit.* The mediator deletes a message once delivered, so a
    community's message still waiting on its check (or its turn) is kept
    (encrypted, with the protected config; at most 128, 32 KiB each) and queued
    again on the next start, as the queue has room — none is dropped for want
    of it. It is checked as of the restart, so after a long downtime one past
    its freshness or validity window is refused, as if it had arrived late.
  - *Order per sender.* A message whose sender has messages waiting on a check
    waits behind them — a `members/request-vmc` arriving while the credential
    that activates the membership is still being verified is answered once it
    is Active, rather than dropped. On its turn it is triaged again, and set
    aside for a check if it now needs one.
  **Breaking (library):** `vetting::inbound::Context` takes the
  credential-issue's already-verified credential (`issued_credential`) and the
  community answer's check (`community_answer`), `messaging::bind_removal_notice`
  is the local half of `verify_removal_notice`, and the protected config gains
  `deferred_inbound`.

- **The join page for a community that vets is one list of choices.** It had
  grown a row of keys along the foot that was a second, shorter, differently
  worded menu of the same things: `j` was *Send an open request*, `n` was the
  vetting route's own first step (described contradictorily), and `a` was the
  vetting route again. Three of five keys were alternate doors to rows already
  on screen. The foot now offers only moving, committing and leaving.

  The "Applying as" block is gone as a block. Those choices belong to *Apply for
  vetting* — they are not a separate decision — so they are drawn under it, and
  only while it is the one being considered. Making a persona is a value of the
  "Apply as" choice rather than a key of its own, which is what let `n` go.

  Reading an application before sending it is the one thing the list cannot
  reach, so it keeps `a` — named under the row it belongs to, and only when
  there is an application to read.

- **A `did:webvh` gives up its SCID before its tail.** Tail-truncating one kept
  the hash nobody can read and dropped the host and path they can, so every
  persona on a server rendered as the same prefix as every other.
  `display::shorten_webvh` elides the SCID instead —
  `did:webvh:QmUF…FtL3:webvh.storm.ws:kid-long` — parsed with `didwebvh-rs`
  rather than split on colons, because a port is `%3A`-encoded inside the host
  segment and counting colons finds the wrong boundary for exactly the DIDs a
  developer runs locally.

- **The create-persona overlay shows what a path is.** "Where should this
  persona's DID live?" meant nothing without seeing one in place, so the path
  phase now points at the last segment of an example DID and says it cannot be
  changed afterwards. The overlay is also wider: a minted `did:webvh` is about a
  hundred characters and was being cut off mid-identifier on the one screen
  where reading it is the point.

### Fixed

- **A route label exactly as wide as its column touched its own detail.**
  "Carry on with your application" is exactly thirty characters, so the longest
  label in the list was the one that ran into its text.

### Changed

- **Holding no invitation is two different situations, and the join now tells
  them apart.** An invitation credential must name a `credentialSubject.id` —
  `validate_invitation_credential` refuses one without it, so there is no such
  thing as a bearer invitation — and that subject is a persona DID. With no
  personas, no valid invitation can be *for* you, so that row is genuinely shut
  and says why. With a persona, one may exist that this vault has not seen, so
  the row is live and starts by asking you to paste it.

  Before, both read "none held for this community" while suggesting you paste
  one on a later step — a greyed-out row telling you there was a way to act on
  it, which is the shape of confusion the routes list exists to remove.

  `RouteState::FirstStep` now carries *which* step, because they are not the
  same: creating a persona is something the join has to do before the route can
  proceed, while being asked to paste an invitation is a page the route already
  leads to. Deciding that from the route's identity would have put the same
  reasoning in two places and got it wrong in one.

### Changed

- **A way in whose prerequisite the join can supply is one you can take.**
  Applying for vetting without a persona was greyed out with "create one under
  My Identity" — so on a community that vets, the one route the community was
  actually telling you about looked like the one you could not use, and the way
  forward looked like configuration work to go and do elsewhere.

  It is now selectable and says what taking it starts with: *"First: you have no
  persona yet, so this starts by creating one."* Taking it opens the
  create-persona overlay, and when a persona exists the join carries straight on
  into the application rather than returning you to the list to press the same
  key again.

  The line is who has to supply the missing thing. A persona is something
  OpenVTC can make, so needing one is a first step. An invitation is something
  somebody else has to have issued you, so holding none still blocks that route
  — no amount of walking you through it produces one. `RouteState` names the
  three cases, and only the last is drawn dim.

### Changed

- **A join that needs a persona can make one without leaving the join.** The
  vetting route was blocked with "create one under My Identity", which meant
  leaving the flow, finding the right pane, minting, and coming back to start
  the join again — entering the community's DID a second time on the way. `n` on
  that page now opens the same create-persona overlay the main page opens, with
  every option it offers: label, whether the host names the DID's path or you
  do, and which context it is minted into.

  It is the same overlay, not a second one. Its keys and its rendering moved to
  one module both pages call, so the phases and the wording cannot fork; only
  the mint differs, because the runtime loop spawns it through its dispatcher
  and the join loop awaits it inline — raced against the interrupt, with its
  progress streaming onto the overlay as it arrives.

  A persona minted this way is persisted and brought online before the overlay
  closes: the route it unblocks is the one that would otherwise fail on a
  persona that cannot send. The routes are re-derived once the overlay is gone,
  so the row that was blocked on having no persona unblocks itself.

### Fixed

- **Pasting the community's DID on the join entry page works.** `[Ctrl+V]` read
  the clipboard and handed the text to the invitation loader whatever it was, so
  pasting a DID — the commonest thing anyone pastes on that page — answered
  "Pasted text is not valid JSON", while the identical text delivered as a
  bracketed paste went into the field correctly. The two paste routes had drifted
  apart, and the comment on the clipboard key claimed they had not.

  Both now go through one `apply_entry_paste`: a JSON object is an invitation,
  anything else is the community's DID or agent name. The test is the shape of
  the text rather than whether it parses, so a mangled invitation is still
  reported as a broken invitation instead of a malformed DID.

### Changed

- **The join entry page leads with the community, not the invitation.** The DID
  prompt and its input come first; the invitation sits under the input, still
  ahead of the examples. It led the page while this was the only screen that
  mentioned invitations at all — what made that necessary was an affordance that
  was dim, unnamed and last, and the named `[Ctrl+V]` row that fixed it stays.
  The join now offers invitations again on the step after this one, counted and
  matched against the community, so leading with them here only pushed the DID
  prompt down the page. Pasting one still fills in a DID you may not have.

### Added

- **A community's join requirements are read from the endpoint it publishes.**
  What a community asks of the people who join is a public read, and a VTC
  serves it over the `VTCRest` service in its DID document — no mediator, no
  persona, no loop that can hear a reply. OpenVTC now asks there first and falls
  back to the DIDComm question, which means the requirements arrive in one round
  trip everywhere, and arrive *at all* on a first join, where the DIDComm
  question could not be asked.

  The request names nobody. It carries no `issuer`, because the join page
  promises "nothing about you has been sent to {community}" and stamping a
  persona DID on a pre-application question would quietly make that false —
  reading what a community asks of applicants must not tell it who is
  considering applying.

  The endpoint comes out of someone else's DID document, so it is dialled under
  the guards the health probe already uses: HTTPS only, no redirects, no proxy,
  no userinfo, and a resolver that refuses a name pointing at a non-routable
  address. The answer is trusted only as far as its proof — a forged manifest
  could ask for documents the real community never wanted, so the reply's
  Data-Integrity proof is verified and the proven signer must be the community
  asked. A claimed `issuer`, or TLS to a host the DID document named, is not
  enough on its own.

### Fixed

- **A first join now says what to do about it when nothing can be asked.** The
  page stated the problem and offered a key, leaving the question the operator
  actually has — is joining now a dead end? — to be guessed at. It now says that
  joining anyway is the way forward rather than a last resort: the request is
  recorded and messaging comes up with it, so the community can be asked
  straight afterwards, and if it does vet, the application can be made then and
  the join taken up again from it. Where asking *could* work, it says to ask
  again instead. The two cases no longer share one sentence.

### Fixed

- **Choosing to be vetted no longer abandons the join.** Starting an application
  from the join flow left it for the Vetting page, and the community then had to
  be found and entered a second time when the statements were in — which is why
  vetting read as something to go and do *before* joining rather than a way of
  joining. `j` on an application now takes up that join: the community is the one
  the application names, so the flow opens where the DID entry page would have
  led, with the same routes and the same discovery. The application is the parked
  join, so it survives restarts — which matters, because gathering statements
  takes days.

### Changed

- **Joining a community that vets now offers every way in at once.** The join
  flow already asked the community what it required before anything about the
  applicant was sent; what it did with the answer was print the requirements
  and leave the applicant to work out what to do with them. It now lists the
  ways in — present an invitation, be vetted, or send an open request — each
  said to be available or not, and why, with the cursor on the first one that
  can actually be taken.

  Which way in is open is a fact about the community *and* about this account,
  so the invitations held for the community are collected before the page is
  drawn rather than two steps later on the identity step. Someone holding an
  invitation used to have no way of learning, on the screen that told them the
  community vets, that they did not need to be vetted at all.

  A route that cannot be taken keeps its row and reads dim with the reason in
  place of its detail — "you hold none for this community", "this community
  admits nobody by invitation" — because *why not* is the question the page
  exists to answer. Taking one says the same thing rather than doing nothing.

  An invitation the community marks `required` is not offered as its own row:
  it is asked for on top of the statements, not instead of them, so it stays
  with the requirements and in the vetting row's detail. An open request admits
  that gathered statements ride along with it, which the submit does anyway.

### Fixed

- **A first join no longer sends an open request without asking the community
  anything.** Before a community is joined there is no inbound arm to hear a
  reply on, so the manifest request the join flow makes from the Communities
  panel could not be made at all — and the flow fell through to an open
  request in silence. A community that vets refers such a request to its
  moderators, and the applicant never learned there was a way in they could
  have taken. The flow now says the community was not asked and why, and
  offers to join anyway; "ask again" is withheld there rather than offered as
  a key that could only ever fail.

### Changed

- **The vetting wire types are the published, generated ones.** `vta-sdk` 0.37
  deleted its hand-written copies of the peer-vetting payloads and re-exports
  the generated `trust_tasks_rs::specs` types in their place, so what this
  client puts on the wire is what the specifications state. Every vetting call
  site moved with them: the generated structs are `#[non_exhaustive]` and are
  built through `X::builder()`, constrained strings are newtypes, and
  `check_shape()` arrives as the `CheckShape` trait.

  The generated types **validate what the hand-written ones accepted**, and
  three values this client used to send are now refused where they are built
  rather than by the community:

  - a vetter who accepts no documentation sent `acceptsDocumentation: []`. The
    published response requires at least one entry, so the member is omitted
    instead — a vetter may still accept nothing, which is what V0 intends for
    someone they already know.
  - a ticket code went out as it was typed. The published short code is
    upper-case Crockford base32, so a typed code is normalised into that form
    before the request is built, and a code that cannot be is refused with the
    same sentence as before.
  - a statement could list `none` among its document classes. No document is
    the empty list, so `none` is dropped — and a documentary method left with
    nothing to rely on is refused rather than attested.

  The vocabulary is generated **per specification**, so `VettingMethod` exists
  five times over (the manifest's, the request's, the session's, the profile's
  and the listing's) with the same wire tokens and no relation between the Rust
  types. This client keeps the community's copy in its own state and carries a
  value across each task boundary by the token both spell.

- **Every dependency resolves from crates.io again.** The `[patch.crates-io]`
  block carrying twenty VTI crates and two VGI ones is deleted, and with it both
  `allow-git` entries in `deny.toml`: `vta-sdk` 0.37, `vta-service` 0.26,
  `vti-common` 0.18.4 and `did-git-sign` 0.4.9 are published. One thing the
  unwind did not buy: `did-git-sign` 0.4.9 requires `vta-sdk ^0.36` against this
  workspace's 0.37, so the graph still carries a second sdk — and no patch can
  close it, because 0.4.9 is the commit VGI `main` is on. It closes when VGI
  releases on 0.37.

- **A `did:webvh` DID on a non-public host no longer resolves.** Resolving a
  `did:webvh` DID fetches `did.jsonl` from the host the DID itself names, so
  until now a DID such as `did:webvh:<scid>:localhost%3A9099` — or a public name
  whose A record points at `169.254.169.254` — was fetched, on this machine's
  own network, by `openvtc health`, by join and by messaging alike. The DID is
  enough; no config had to be wrong.

  `affinidi-did-resolver-cache-sdk` 0.8.37 (`didwebvh-rs` 0.7) now refuses
  `localhost`, `*.localhost`, `*.local`, `*.internal`, `home.arpa` and
  single-label names before any request, refuses a name whose resolved
  addresses include a loopback, private, carrier-grade-NAT or link-local one,
  connects only to the addresses it checked, follows no redirect and ignores
  `HTTP_PROXY`/`HTTPS_PROXY`. `did:web` has been refused this way since the
  probe hardening; this is the other half of it. A refused DID reports
  `BlockedHost`.

  **If your VTA, VTC or mediator DIDs genuinely live on loopback or a private
  network**, `openvtc health --allow-private` now opts *resolution* in as well
  as probing — the two run under one policy, so the report can no longer say
  the endpoints may be dialled while refusing the documents that name them.
  Everything else, including every default run, contacts public hosts only.

  `openvtc health` also still distinguishes "we declined to dial this" from
  "this host did not answer" when the refusal comes from the probe client's DNS
  guard rather than from the URL. That guard moved into the shared
  `affinidi-net-guard` crate and its refusals now read `blocked address <addr>
  (<class>) for host <host>`; they are recognised by type rather than by that
  wording, so the message is free to change again without a refusal being
  reported as an unreachable host.

- **Release builds no longer take their VTA or mediator from the environment.**
  `OPENVTC_VTA_URL`, `OPENVTC_VTA_DID` and `OPENVTC_MEDIATOR_DID` are honoured
  only by a build compiled with the new `dev-overrides` feature
  (`cargo run -p openvtc --features dev-overrides`). Any other build ignores
  them and says so, on stderr before the TUI starts and in the Activity Log.
  This covers the setup wizard's `OPENVTC_VTA_URL` shortcut too.

  In a `dev-overrides` build the values are validated (DIDs must parse, the URL
  must be http(s)). They apply to the running process only, and a red
  `DEV OVERRIDE` badge stays in the bottom bar while they do. Saves and exports
  keep writing the stored VTA URL, VTA DID and persona mediator. Before this
  change, a variable set for one launch was written into the profile by the
  next save and outlived the environment. CI now also runs
  `cargo test -p openvtc --features dev-overrides`.

### Fixed

- **The wipe-profile screen names the context it tells you to delete.** It sent
  the operator to `pnm contexts delete` with no id — on the one screen that is
  about to take the config file and the keyring entry holding that id with it.
  It now prints `pnm contexts delete <this account's context>` on its own row,
  with the id positional, as `pnm-cli`'s `ContextCommands` defines it. A nested
  context keeps its whole `<parent>/<id>` path; an unloaded account still falls
  back to a placeholder rather than naming the wrong context in a destructive
  command.

### Added

- **`openvtc health` prints the DID this install authenticates to the VTA as.**
  A new *VTA access* section names the agent, the context, the transport that
  would be opened (the same mediator-vs-REST rule `build_runtime_vta_client`
  branches on), its mediator or REST endpoint, and — in full, untruncated — the
  `did:key` this install presents.

  That last one is the point. The VTA keys its ACL entry on it, so it is the
  DID an operator has to name in `pnm acl get` / `pnm acl update`, and it was
  reachable from nowhere but the TUI's VTA panel, truncated to fit — while the
  identity pane's own refusal hint said "`openvtc health` prints the DID". The
  section prints both commands ready to run, and says why `--capabilities
  persona-holder` grants rather than narrows.

  It is read from the loaded config, so it answers on the run where the network
  leg is the broken thing. `--json` carries it as `vta_access`, null for a BIP32
  profile so a script need not branch on the backend first.

### Fixed

- **The identity pane's grant hint is now a command you can run.** It named a
  `--did` flag that `pnm acl update` does not have (the DID is positional), and
  it left the DID itself as `<this install's DID>` — a placeholder pointing at
  `openvtc health`, which did not print it either. The hint now carries the real
  DID from the config the pane is already rendering from.

### Added

- **Facts that are sensitive by what they are stay masked, and say so.** The
  identity pane resolves each fact's claim type against the persona claim-type
  registry (`specs/persona/_shared/0.1/claim-types.json`) and paints anything
  carrying a mask style reduced — `••••••••••••4242` for a card, `••••••••••56`
  for a mobile number, `a•••@example.com` for an email address, `••••••••` for a
  date of birth. A type the registry does not list, and anything under `x:`,
  resolves to the conservative default: masked entirely; a new token in a
  registered family (`payment.giftCard`) inherits the family rather than the
  floor. `s` shows the selected fact and only that one; moving the selection,
  changing tab or re-reading puts it back.

  A masked row says *masked — s to show*, because `••••••••` and *(no value)*
  are the same shape and one of them is a wrong answer about what the holder
  holds.

  **This is not a security control and the pane does not claim it is.** The
  value has already been fetched, decrypted by the agent and parked in this
  process; masking it defends against someone reading the terminal over a
  shoulder and against a screenshot, and against nothing else. The half of the
  registry that is not cosmetic is `sensitivity: high` — *withheld from a
  listing that did not ask for sensitive values* — and that is a read-path
  control which does not exist: `persona/attribute/list` takes `includeValues`
  and nothing finer. The mask is what makes that missing control visible.

  The table is a **vendored copy**: the agent serves no claim-type registry, so
  `openvtc-core/src/persona/claim_types.rs` ships one and names the file to
  re-sync it against.

### Changed

- **The join flow and communities panel speak the persona vocabulary too.** The
  pane was brought over in #280; this is the copy outside it —
  *"Who should this community know you as?"*, *"Already known to:"*, and the
  reuse warning in the sentence the table asks every surface to share:
  *"the same person to anyone who sees both."*

  `profile` elsewhere in the TUI is left alone on purpose: setup, backup and
  `--profile` mean the **config profile**, a different thing that predates the
  persona family and has its own meaning to operators.


### Changed

- **The identity pane speaks the words a person would use.** Following
  `design-docs/persona-vocabulary.md`, which fixes one vocabulary across the
  console, `pnm`, the mobile agent and this TUI: an *attribute* is a **fact**,
  a *profile* is a **face** — the set of facts you show together — and a persona
  **wears** a face in a community. The tabs read *Personas · Your facts · Faces ·
  Communities · What has left*.

  The spec's words are exact and are not being replaced in code, on the wire or
  in the audit log; they are kept off the screen. `persona/attribute/put` stays
  `persona/attribute/put` — the form says *Add a fact*.

  A test renders every tab, both empty and populated, plus each editor, and
  fails if any word from the table's avoid-list reaches the screen. Each of them
  is a word this pane's own code uses, so they are one careless `format!` away
  at all times, and the drift is invisible in review.


### Added

- **Setup now asks for the grant the identity pane needs.** The `pnm` command on
  the setup screen ends `--admin-holder`, which grants the `persona-holder`
  capability alongside OpenVTC's context-scoped admin entry.

  Without it the pane's Attributes, Profiles and Disclosures tabs are refused on
  every install — correctly. Those sit above every trust context, and OpenVTC's
  credential is scoped to one, so reaching them used to require making OpenVTC
  an administrator of *every* context on the agent. The capability grants
  authority over your own identity without granting that
  (verifiable-trust-infrastructure#1286).

  On an install that already exists, the pane's refusal now carries the command
  to fix it rather than only the agent's explanation of why it said no.


- **One pane for your own identity — "My Identity" on the main menu.** Everything
  a holder can do with their persona now lives in one place, with five tabs in
  the order the concepts build on each other: **Personas** (the persona DIDs),
  **Attributes** (the pool of facts behind them), **Profiles** (named subsets of
  that pool), **Communities** (which persona each community sees and what it
  presents there) and **Disclosures** (the read-only record of what has actually
  left).

  Before this, minting a persona DID was a menu item that fired an action, the
  list of personas was a section of the VTA Service panel, and the three layers
  above them — the attribute pool, the profiles over it, and the bindings that
  decide what a community is shown — were reachable only from `pnm persona`.

  Four decisions worth knowing:

  - **Values are opt-in and cost a round-trip.** The attribute list is read
    without values; `v` re-reads *with* them. It is not a display flag over data
    already in memory, because a listing that holds values has read the holder's
    identity whether or not the panel painted it.
  - **"We could not ask" is never drawn as "you hold nothing."** Every
    agent-served tab renders the failure and its reason instead of an empty
    list. An unreachable agent and an empty pool are one pixel apart, and only
    one of them is a confident wrong answer about the holder's own data.
  - **Destructive questions are asked once, correctly.** Deleting an attribute a
    profile uses, or a profile a persona presents, needs a cascade or an unbind —
    and the pane knows which from data it already holds, so the first prompt
    names the real consequence rather than being refused and re-asked.
  - **The editor authors what it can honestly author.** Self-asserted attributes
    and live profile references. A credential-backed attribute is shown but not
    editable (retyping its value would turn an attested claim into a typed one),
    and a profile's pinned, overridden and inline entries are read, carried
    through a save untouched, and left to `pnm` to change.

- **A persona's linkage is on screen.** A membership row says when the same persona is
  shown to other communities — the fact that lets two of them compare notes and
  find one person behind both, and the one thing a holder cannot work out by
  looking at a single row.

### Changed

- **The VTA Service panel is about the agent again.** Its Context Identities
  list, and the `n` / `g` / `d` verbs that acted on it, moved to the identity
  pane; a persona DID is the holder's identity, not a property of the agent that
  hosts its keys. With one list left on the panel, `Tab` no longer switches
  focus — it asks for the invitation-credential listing, which is all it ever
  did besides move the cursor.

### Fixed

- **Saving a profile on Linux corrupted the whole login keyring.** Not just the
  OpenVTC entry — every secret in the collection became unreadable, and the
  next unlock prompt from any application was really a *create a new keyring*
  prompt, which orphaned the original one.

  OpenVTC stored its `SecuredConfig` envelope pretty-printed, so the secret
  handed to the credential store contained real newlines. gnome-keyring writes
  an item's secret into its `.keyring` file verbatim but reads it back through
  `GKeyFile` unescaping, so those newlines came back as extra lines of the
  file, and the daemon rejected the file entirely:
  `keyring was in an invalid or unrecognized format`.

  Nothing about that is visible on macOS or Windows, whose stores treat a
  secret as opaque bytes — which is why a formatting choice with no reader
  survived this long.

  The envelope is now written as compact single-line JSON, and the encoder
  refuses to hand the store a secret containing a line break, a control
  character, a backslash, or any non-ASCII byte at all: its payloads are
  BASE64URL, so anything else is our bug, and it now fails the save instead of
  corrupting a keyring. Existing entries are read back unchanged.

  An already-corrupted keyring is orphaned, not destroyed;
  `docs/secured-configuration-management.md` has the recovery steps.

- **Setup could not link this client to a VTA at all.** The last step of the
  wizard — "Provision integration DID + admin credential" — failed on every
  fresh install with `unsupportedType`, against a VTA that was otherwise
  healthy and had already authenticated the setup key.

  The cause was upstream and had nothing to do with the VTA being asked. The
  `provision/integration` trust task moved to 0.3 and 0.2 was removed rather
  than deprecated (the two disagree about the bundle digest and both close
  their response schema, so no single response satisfies both). The VTA moved;
  so did the SDK's REST runner. Its TSP runner did not, and its DIDComm runners
  did not — each held its own version literal, and each had been correct on the
  day it was written, because the two transports genuinely used to address
  different versions of this operation.

  Setup prefers TSP, so setup got the half that was left behind. Worse, the
  refusal arrives *after* authentication succeeds, which the SDK classifies as
  terminal — so it never fell back to the REST leg that would have worked, and
  the checklist showed a clean run of ticks with a failure on the last line.

  Fixed upstream in vta-sdk 0.32.1, which routes every transport through one
  version constant and guards the client/server pair with a test. This release
  floors the dependency there.

- **A community could refuse something and this client would say nothing.**
  Every inbound DIDComm problem-report went through the *join* handler, which
  correlates the thread id against a pending join request. A report threaded on
  anything else — a `members/vmc` delivery, say — matched nothing, and was
  dropped with a warn naming the correlation miss rather than the failure.

  Paired with a send that reported success on a bare local `Ok`, that is how a
  completely broken reciprocal-VMC exchange stayed invisible for its entire
  life: the community rejected every delivery, said so, and the UI reported
  each one as sent.

  The join handler still declines to *interpret* a report it cannot correlate —
  it genuinely does not know what failed — but it now hands the code and comment
  back instead of swallowing them, and the dispatcher writes them to the
  community log. "We don't know which request" is not a reason to say nothing.

  Two related honesty fixes: issuing a membership credential now says "sent —
  waiting for the community to acknowledge it" rather than claiming it was
  received, matching the personhood verbs beside it; and the community's
  acknowledgement receipt, previously an `info!` in a log file, is written to
  the community log, since it is the only positive evidence the member ever gets
  that their half of the pair landed.

- **A reciprocal membership credential never closed the join request it
  answered.** `vtc/members/vmc/0.1` carries an optional `requestId` — the
  retired `join-requests/accept` semantics — and this client always sent
  `None`, so a community's join request sat `Approved` indefinitely after the
  member was admitted and had sent their half back.

  Not an oversight in the wire body: the id was *destroyed* before anything
  could read it. `activate` replaces `Pending { request_id }` with `Active`, so
  by the time the caller looked there was nothing to find.
  `handle_credential_issue` now returns a `CredentialIssueOutcome` (modelled on
  the `StatusOutcome` beside it) reporting the join it closed, captured before
  activation, and admission sends the reciprocal VMC naming it.

  **Behaviour change:** receiving the community's membership credential now
  auto-issues ours back. That is what admission means — membership is a pair,
  and the community is holding the request open waiting for our half — and this
  client already auto-answers `members/request-vmc` the same way. Best-effort:
  a failure is logged and leaves the join open, recoverable by issuing manually
  or by the community asking.

- **A relationship credential carried no identifier of its own.** `new_vrc`
  leaves `id` unset, so every VRC this client issued went out without one. A
  credential with no identifier cannot be stored under one — a peer keying
  relationship credentials by `id` cannot make a re-issue idempotent, tell a
  renewal from a duplicate, or reference the VRC from a witness credential's
  `digest`.

  Nothing rejects a VRC for it today, which is the point: that is exactly what
  the reciprocal membership credential looked like right up until a community
  started keying on it and every delivery began failing silently. VRC issuance
  now goes through `openvtc_core::vrc::new_identified_vrc`, which sets a fresh
  `urn:uuid:` id — before signing, since a Data Integrity proof covers it and
  one added afterwards would leave a document whose proof no longer verifies.

- **A renamed machine kept announcing its old name.** `displayName` is written
  once, at registration, and `device/register` is intentionally refused from the
  second launch on — so nothing could ever change it. Rename the machine, or run
  the install under a different profile, and its binding went on identifying it
  by a name that no longer picked it out of the list the name exists for.

  The heartbeat now carries the current name (vta-sdk 0.32 /
  `device_heartbeat_named`), which the VTA applies only when it differs and only
  to the binding the caller authenticated as. A drift spotted in the listing is
  corrected immediately rather than on the next beat: the correction only travels
  on a heartbeat, so an install opened and closed inside five minutes would
  otherwise never send one and the stale name would outlive every launch.

- **The activity log reported the mediator's scheduled reconnect as a fault,
  every twelve minutes.** The messaging stack reconnects on purpose: the
  mediator's access token is refreshed at 80% of its ~900 s life and the SDK's
  websocket transport re-establishes the socket as part of that refresh — one
  drop per token per listener, back inside a second or two. That arrived as
  `Listener '…' disconnected (no transport error reported)` followed by a
  reconnect, which made the log's most alarming line the one it printed most
  often. A real disconnect looked exactly like the routine one, so the line
  stopped carrying information.

  A drop is now held for 15 seconds before it is reported. If the listener
  returns first, the pair becomes one calm line — `Listener '…' reconnected
  after 2.1s` — which states what was observed and not a cause the transport
  never surfaces. If it does not return, the line still appears and now says the
  listener is *still* disconnected, which is the thing worth acting on. Nothing
  is quietened that shouldn't be: the rapid-cycling warning still fires on the
  drop itself, before any grace can absorb it, so duelling sockets shout as
  loudly as before.

- **Every launch after the first warned that the account was open somewhere
  else — naming this machine.** `device/register` is deliberately not
  idempotent: a `DeviceBinding` hangs off the caller's ACL entry, there is
  exactly one per DID, and the VTA refuses a second claim with
  `device/register:alreadyRegistered`. OpenVTC read that refusal as a failure,
  so from the second launch on it held no device id — and the sibling filter
  excluded "us" by id alone. With nothing to exclude, this install reported its
  *own* binding as another live instance, on every start, with no second process
  anywhere. The one situation the warning exists for (two installs evicting each
  other from the mediator's one socket per DID) was the one it stopped being
  able to tell you about, because the same sentence appeared when nothing was
  wrong.

  A row now carries the DID that owns it (`consumerDid`), which is exact rather
  than a guess: one binding per ACL entry means a row naming the DID we
  authenticate as *is* us, on every launch. The already-registered refusal is
  understood as the ordinary case it is (typed 409 over REST, either spelling of
  the reject code over DIDComm/TSP), and the listing recovers our own device id
  so a later launch names us the way a first one does. An install that can
  identify itself by neither id nor DID still reports everything live — a missed
  warning is the costlier direction.

- **Every reciprocal membership credential we sent a community was rejected, and
  nothing here said so.** A community stores a member's VMC keyed by the
  credential's own top-level `id`, and refuses one that has none. Ours never had
  one: `dtg-credentials` had no field for it at all, so a VMC built with
  `new_vmc()` could not carry the W3C VC Data Model's credential identifier —
  the property was not merely unset, there was nowhere to put it. Every
  submission therefore failed the community's last check, *after* the issuer,
  subject and Data Integrity proof checks had all passed. The member → community
  half of the membership pair has never once landed, whether sent by hand or
  auto-issued in answer to a `members/request-vmc`.

  It was silent from both ends. The send reports success as soon as the frame is
  accepted locally — "Membership credential issued and sent to the community." —
  which says nothing about whether the community took it. The community's
  rejection comes back as a problem-report threaded on the delivery, and this
  client routes every inbound problem-report through the join handler, which
  correlates against pending *join request* ids; a VMC's thread matches none, so
  the report was discarded with a warn that names the correlation miss rather
  than the failure. Two independent silences over one broken exchange.

  `dtg-credentials` 0.3 adds the field (`with_id()`), and the member VMC now
  gets a fresh `urn:uuid:` identifier before it is signed — before, necessarily,
  since the proof covers it and an id spliced in afterwards would leave a
  document whose proof no longer verifies. Regression tests assert the id is
  present, fresh per issuance, and inside what the proof covers.

  The two silences are not fixed here and are worth their own change: a send
  `Ok` still reads as acceptance, and a problem-report on any thread other than a
  join is still dropped.

- **Stopping a listener left its mediator socket open, so the next listener for
  the same DID fought it forever.** `Messaging::remove_listener` dropped the
  identity's wire and nothing more. That closes nothing:
  `affinidi-messaging-sdk` has no `Drop` for `ATM` — the websocket task holds its
  own state and keeps reconnecting on its timer — and the identity's outbox drain
  still held the transport that owns the ATM. So the socket stayed up, holding the
  mediator's one-socket-per-DID slot, invisible to `has_listener`. Anything that
  re-added that DID (a community going inactive and then being re-joined, a
  mediator change, the supervisor's own rebuild — which leaked another socket per
  attempt) opened a second one, and the mediator evicted each in favour of the
  other indefinitely. It read as a network fault: `Listener '…' disconnected (no
  transport error reported)` every 30-60 s, `cycling rapidly` warnings, and a
  restart as the only cure.

  Removal now aborts that listener's drain and closes its websocket **before it
  returns**, then finishes the ATM's teardown detached so the state-handler loop
  never parks on it; `shutdown` awaits the same teardown, because a caller that
  rebuilds the runtime would otherwise race its own orphans. Installing over an
  existing id — which no caller should do — tears the displaced wire down and
  warns rather than dropping it silently. Covered by a mediator-backed regression
  test that remove/re-adds one DID and fails if the new listener is evicted.

- **The admin credential was doing two irreconcilable jobs.** `ProtectedConfig`'s
  encryption key was `HKDF(admin_credential_private_key, …)`, which made one
  value both an **authorisation grant** designed to rotate (`acl/swap-key`) and
  be re-issued to a recovering install, *and* a **data-at-rest key** that must
  never change. Rotating the credential would have made the on-disk config
  undecryptable, and a recovered install necessarily holds a different
  credential — so recovery and existing local state were mutually exclusive.
  The profile now carries its own random 32-byte key in `SecuredConfig`, beside
  the credential bundle and under the same passphrase or token.

  Migration is transparent and crash-safe. Load tries three keys, newest first:
  the stored key, the pre-D12 derivation, and the pre-0.1.4 BIP32 seed. Anything
  but the first flags a re-key, completed on the next save. Keeping the older
  keys readable is what makes an *interrupted* re-key survivable — `Config::save`
  writes the secured blob before the public one, so a crash between them leaves
  the new key stored and the old blob on disk, and the user must still get in.

- **Config records silently dropped fields written by newer builds.** Neither
  `Account`, `PersonaRecord`, `CommunityRecord` nor `ProtectedConfig` carried
  `deny_unknown_fields` or a catch-all, so serde discarded anything it did not
  recognise. Harmless while one writer owns the config — which is why it never
  bit — but a round trip through an older build strips a newer one's work, and
  that becomes real the moment a record is shared between two installs. Each now
  carries a `#[serde(flatten)] extra` that preserves unknown fields verbatim.
  `CommunityRecord`'s had to go on its deserialization shadow, which parses
  first; putting it on the record itself compiles and drops everything.

- **One half-written persona took down the entire profile.** A profile is saved
  in two non-atomic writes — the config file (carrying the account, and with it
  the persona records) and the `SecuredConfig` blob in the OS credential store
  (carrying `key_info`). A crash between them left a persona recorded with no
  key material, and key rehydration returned `Err` on the first verification
  method it could not find. That error propagated out of the persona loop and
  failed the whole load: every *other* persona, every community, every
  relationship, gone — reported as a verification method id, which tells the
  user nothing. Now a fault is isolated to the persona that has it. Everything
  loadable loads, what could not is collected into a `LoadIntegrity` report, and
  the startup screen shows it and requires an explicit acknowledgement before
  continuing. The report distinguishes an interrupted write (real loss — say so)
  from an unreachable VTA (transient — say that instead), names what still works,
  and states plainly that nothing has been deleted: a degraded persona keeps its
  record and is skipped, never dropped, so an already-damaged profile is not
  quietly made worse. A membership whose persona did not load is reported and
  cannot be selected as the working context, which would otherwise be a silent
  dead end.

- **`Config::save` wrote the config file before the secrets, manufacturing the
  above.** Both orders lose the persona that was mid-creation — that is
  unavoidable without a transaction across two stores — but only file-first
  leaves damage behind: an account referencing keys that were never written.
  Secrets-first leaves the interrupted persona simply absent, with leftover keys
  reported as orphaned key records, and the load is clean.

- **OpenVTC silently chose where to keep your keys, and on Linux chose badly.**
  `linux-keyutils-keyring-store` documents itself as RAM-only — *"completely
  in-memory and will not persist across reboots. Consider the keyring a secure
  cache"* — and OpenVTC registered it unconditionally on Linux as the sole home
  of a profile's BIP32 seed / VTA credential bundle. A reboot, a logout, or three
  days of the persistent keyring's default expiry destroyed the account, and it
  surfaced as `Config Error: Couldn't find openvtc secured configuration.
  Reason: No matching credential found` — which reads like a corrupt install
  rather than the expected data loss it was.

  Two changes, and the second matters more than the first.

  **Durable, and the same as every other tool.** Store registration now
  delegates to `vta_sdk::keyring_init::install_default_store` — the same call
  `pnm-cli` makes — so `openvtc`, `pnm` and anything else on the SDK put secrets
  in the same place on the same OS: Apple Keychain, Windows Credential Manager,
  or DBus Secret Service. OpenVTC was the only tool in the workspace using the
  kernel keyring. Every store it will now select is durable.

  **Fail closed.** If the credential store cannot be opened, OpenVTC exits with
  an explanation instead of quietly writing the keys somewhere weaker. A tool
  that silently downgrades its own storage teaches users the secure backend is
  optional, and the moment it matters they discover their secrets were somewhere
  they never agreed to. Headless machines choose durable file storage
  deliberately with `OPENVTC_SECURE_STORE=file` — a new encrypted-file store
  under `~/.config/openvtc/secrets/` at mode `0600` that refuses to hold an
  unencrypted profile, so key material is never written to disk in the clear.
  `keyutils` remains selectable but is deprecated, warns loudly on every launch,
  and exists only so a profile written by an older build can be started once and
  exported.

- **Every startup failure printed the same advice, including the ones with no
  network in them.** The loading screen's single hint — *"Check your network and
  that your VTA/mediator are reachable"* — was shown for a missing credential, a
  locked keychain, a wrong passphrase and a corrupt blob alike, pointing the user
  away from the machine the problem was on. This is what the stack development
  guide's **R6.4** forbids. `OpenVTCError` gained a typed `SecureStore { fault,
  .. }` variant (missing / unavailable / ambiguous / corrupt / rejected) so the
  cases stay distinguishable, and a new `diagnostics` module turns each into its
  own report: what failed, what it means, the state of the profile's config file
  and credential store, commands to confirm it, and remedies in order — with
  restore-a-backup always ahead of the destructive reset, and no reset offered at
  all for a locked store or a wrong passphrase, where the keys are intact. The
  report is scrollable, is written to
  `~/.config/openvtc/last-startup-failure.txt` for bug reports, and the rotating
  "your keys never leave your device" tip no longer appears under a fatal error.

### Added

- **`openvtc health` now reports local storage first.** Which credential store
  is in use, where it keeps things, whether *this* profile's credential is
  actually there, and how long it will survive — plus the command to check it
  yourself. It runs when no account can be loaded at all, which used to abort
  with "nothing to check" and is exactly the run where the answer is wanted.
  `--json` gains a `local` object alongside the existing keys.

- **An explicit `[Ctrl+V]` "paste an invitation" action on the join entry
  page.** Bracketed paste worked the whole time, but nothing on screen said so —
  which is why the issue behind it was filed as "I cannot find anywhere to
  import a VIC". The key is named in every invitation state, and the terminal's
  own paste still works and remains the path that survives SSH, where reading
  the OS clipboard cannot. (vti-setup#29)

### Removed

- **Thirteen setup-wizard pages that had become unreachable.** R-A-5 moved
  persona minting out of setup and into the State-B join flow, which drives it
  from `JoinProgress` rather than through wizard pages. The pages it left behind
  — mediator choice, display name, webvh address and webvh-server selection, DID
  key display and PGP export, and did-git-sign install — had no inbound
  navigation from any reachable page, and had sat that way long enough to start
  reading as live code. Tracing from `StartAsk` confirmed the whole subgraph was
  orphaned: `MediatorAsk` and `WebvhServerSelect` had no callers at all, and
  everything else hung off one of those two.

  Gone with them: `Action::SetDIDKeys` (never sent by anything),
  `VtaCreateKeys`, `ExportDIDKeys`, `DidGitSignInstall`, `WebvhServerCreateDid`,
  `SetCustomMediator`, `SetUsername`, `CreateWebVHDID`, `ResetWebVHDID`,
  `ResolveWebVHDID`; sixteen `SetupEvent` variants; `SetupState.did_git_sign`,
  `.did_keys_export`, `.webvh_server` and `vta.use_webvh_server` /
  `.webvh_servers`; and the webvh-server probe provisioning ran to fill a list
  nothing read. `SetupState` keeps the fields the deleted pages *wrote* —
  `did_keys`, `webvh_address`, `custom_mediator`, `username` — because the join
  flow and the standalone persona mint now fill the same struct themselves
  before calling `Config::mint_persona_into`. Roughly 3,800 lines. (vti-setup#31)

  Note for anyone who wanted the git-signing setup: installing did-git-sign was
  only ever offered by one of these pages, so it has been unreachable since
  R-A-5 regardless. The main page still *detects* an existing did-git-sign
  config; re-offering the install needs a new entry point.

### Changed

- **The runtime loop's action handling is now callable by a test.** It was a
  ~1,600-line function with a 900-line `match` at its centre and no seam a test
  could reach, which is why every fix in this release was verified by reading
  the code, by a live log, or by a unit test on some piece extracted from it.
  The actions move to `runtime_actions::handle_action`, taking an `ActionCtx` of
  everything they act on; the loop keeps only the three arms that are about the
  loop itself. No behaviour changes — what changes is that a test can now press
  a key and assert what happened, including that an action *dispatched at all*,
  which is the property three surfaces were found to be silently violating.

- **Requesting a credential from a peer, and creating a persona, no longer
  freeze the application.** These were the last two network actions still
  awaited on the state-handler thread. Creating a persona is half a dozen VTA
  round-trips, so it was the longest freeze left in the app — and the one an
  operator is most likely to hit, since it is how an account gets its first
  identity. Both now run off the loop, and the persona overlay still shows each
  step as it happens: long jobs can report progress without blocking anything.
  A persona is only shown as created once it has actually been written to the
  config, rather than when the VTA finished minting it.

- **Leaving a community, or issuing it your membership credential, no longer
  freezes the application.** Both send to the community and were awaited on the
  state-handler thread — and an unreachable community is a *likely* reason to
  leave one, which is exactly when the send retries longest. Both now run off
  the loop. A successful leave still marks the membership Left and tears down
  its messaging session; the record moves on the send rather than on a receipt,
  because the community's acknowledgement is advisory and a member who has
  announced a departure should not still be shown as a member if it never
  answers.

- **Opening the capabilities view, refreshing it, or committing a toggle no
  longer freezes the application.** Each of those sends a governance document to
  the community and waits for the *send* — which retries against an unreachable
  peer — on the one thread that also services the inbound channel the reply will
  arrive on. Nothing could be received while a send was retrying, including the
  reply being waited for. The sends now run off the loop, and a reply armed for
  a community you have since navigated away from is dropped rather than matched
  against the wrong view.

- **Importing or archiving an invitation credential no longer freezes the
  application.** Every vault verb — import, archive, unarchive, restore,
  soft-delete, purge — ran its round-trip on the state-handler thread, and each
  was followed by a re-read of the listing, so a single keypress could park
  every other part of the app for two round-trips. The work now runs off the
  loop. Validation of a pasted credential deliberately stays on it: rejecting a
  bad paste is local and instant, and it is what keeps you on the input field
  with the reason rather than dropping you into a failed state.

- **Managing agent names no longer freezes the application.** The overlay's five
  verbs are Trust Tasks with a 60-second timeout each, and a mutation is *two* of
  them — the change, then the authoritative re-read of the registry. They ran on
  the state-handler thread, which is the only thread that services anything: for
  up to two minutes no inbound DIDComm was processed, no listener lifecycle
  applied, and no key read, including `q`. The overlay locks its own input while
  it works, so the freeze looked local to the overlay; it was not. The work now
  runs off the loop, and a result that arrives after the overlay has been closed
  or switched to another persona is dropped rather than written over it — though
  a name it verified is still cached, because that is a fact about the DID
  regardless of what is on screen.

- **Neither event loop can silently drop an action again.** OpenVTC runs two
  action loops — the runtime one, and a smaller one for an account with no
  community — and each matched a hand-written list of actions ending in a silent
  catch-all. That is how three surfaces came to be missing from the second one,
  each presenting as a key that did nothing. Both matches are now exhaustive with
  no catch-all, so adding an `Action` variant fails to compile until someone
  decides what *each* loop does with it. Verified by adding a probe variant: two
  `E0004` errors, one per loop. Actions that are genuinely unavailable before you
  join a community stay inert, but say so on screen rather than doing nothing.

### Fixed

- **Removing a persona, and changing settings, work before you join a
  community.** Two more casualties of the same gap: `y` on the remove-identity
  confirm was dropped, leaving the prompt on screen with nothing behind it —
  which reads as a hang — and the entire settings surface was inert, so a
  State-A account could not change its own protection, logging or mediator.
  Settings need no messaging and no VTA session at all; they were simply never
  wired into that loop.
- **Agent names can be managed on an account's first persona.** With no
  communities yet, OpenVTC runs a second, smaller event loop (State A), and that
  loop had no arm for the agent-name verbs — so `g` on a freshly minted persona
  was dropped into a catch-all and nothing happened, on the very screen that had
  just reported "Created persona DID …". State A is where an account's *first*
  persona is created, so it is also the first place anyone wants to name one.
  Restarting made it work, because an account that already has a persona starts
  in the full runtime loop instead — which is why this went unnoticed.

  The catch-all that swallowed them now says so on screen, rather than leaving a
  key that does nothing and no way to tell an unimplemented action from a broken
  one. What remains behind it genuinely needs a community — the inbox,
  relationships, credential exchange and the community verbs — and now says
  that instead of nothing.

- **The main page appears as soon as you press Enter on the loading screen.**
  Startup brought every DIDComm listener up — a mediator authentication
  handshake and a websocket connect each, one after another — on the
  state-handler thread, which is the only thread that services UI actions. The
  loading screen had already been told to offer "Press Enter to continue", so
  the keypress sat unread in the action channel until the last socket was up,
  and the main page then arrived in one late jump. It reads as a freeze, and it
  got worse with every extra identity on the account. The connects now happen
  off that thread, which is what the code around them already claimed ("Phase 2
  … runs ASYNCHRONOUSLY: we do NOT block the UI waiting for the listener").
- **A listener's messaging profile now says which identity is speaking, not
  just which community.** The label named the community only, so two personas
  in one community produced byte-identical labels, a persona in several
  communities took whichever membership happened to be found first, and a
  persona with no community at all was labelled the literal string `"Persona"`.
  All three showed up in live logs. Because this label names the messaging
  profile, it is what the transport puts in every `websocket_run{profile=…}`
  span and what a mediator-side log has to be correlated against — so one
  listener reconnecting and several reconnecting independently looked the same.
  Each label now carries the persona's own DID alongside the community,
  truncated the way the relationship labels already truncate theirs.

- **The VTA Service panel stops feeling frozen.** Tab into the Invitation
  Credentials list ran a credential-vault query *before* the focus change, and
  the state handler services actions one at a time — so a two-line in-memory
  focus move waited on a network round-trip with a 30-second timeout, and
  nothing on screen explained the pause. The listing now runs off the loop:
  focus moves immediately, the panel says a query is in flight, and "No
  invitation credentials" is only claimed once the vault has actually answered.
  A refresh asked for while one is running is deferred rather than dropped, so a
  just-archived credential is never left rendered as active.
- **`g` opens the agent-name manager whichever list is focused.** It was bound
  only to the Context Identities list, so pressing it after a Tab produced
  nothing at all — no action, no message — which is indistinguishable from a
  dead keyboard and had people restarting the app. Two more silent no-ops
  behind the same report are fixed with it: a persona selection left pointing
  past the end of a rebuilt list disabled every key scoped to that list (and
  restarting "fixed" it only because the selection resets to the first row), and
  both lists drew a "◀ focus" marker from their own focus alone — so a panel the
  keyboard could not reach still claimed focus and advertised keys that were
  being discarded. It now points at the key that gets you there.
- **A claimed agent name is no longer reported as no name at all.** When the
  claim succeeded but the read-back that follows it failed, the overlay rendered
  "No agent names yet." directly above "Applied, but could not reload the list"
  — the prominent half saying the opposite of what had happened, for a name the
  DID document already carried. A registry that could not be read is now shown
  as unknown rather than empty.
- **Listener log lines identify the listener, not just its name.** A name is not
  an identity: aliases and verified agent names are many-to-one, and a
  relationship R-DID resolves through to its peer's name — so two different
  listeners could produce byte-identical activity-log lines. Once names resolved
  a few minutes after launch, a log that had been readable as distinct listeners
  collapsed into one repeated name, and "one listener reconnecting in a loop"
  became indistinguishable from "several reconnecting on their own schedules".
  Every line that names a listener now carries the listener id it resolved from
  — abbreviated beside the name, in full behind `Enter` — because the id is what
  correlates with the mediator's own logs.
- **A disconnect with no transport error says so.** It rendered as a bare
  "disconnected", identical to a drop whose cause was simply not captured, so a
  socket that closed cleanly and one that was lost for unknown reasons read the
  same.

- **A pasted invitation now fills in the community it is for, and Enter says
  something either way.** On the join entry page a pasted VIC was routed to the
  invitation slot and nothing else: the DID input stayed empty, so Enter — which
  swallowed the keypress on an empty field, with no message — did nothing at
  all. The credential in hand names its community (a VIC's issuer *is* the VTC),
  so the operator was being asked to go and find a DID they already had, and got
  a screen that looked frozen when they didn't.

  A paste now records the issuer and prefills the input with it, and the loaded
  invitation says which community it came from. Prefilled, not auto-submitted:
  an invitation arrives from someone else, so the community stays visible and
  editable before Enter commits to joining it. Anything typed by hand wins over
  the credential, and a redraw never overwrites an edit. Enter on an empty field
  now reports why nothing happened. (vti-setup#29)
- **The invitation prompt is legible, and sits where it is needed.** It was dark
  grey italic — the dimmest text on the page — below the input and below the
  brighter examples block, and read as decoration; the reporter could not find
  anywhere to import a VIC at all. The invitation status and any error now sit
  directly above the input in full-contrast colours, and all of it wraps to the
  terminal width rather than clipping its tail. (vti-setup#29)
- **The setup wizard no longer advertises a step it will never run.** R-A-5
  ended setup at profile security — a persona is minted later by the join flow —
  but the breadcrumb still listed a fourth "Digital Identity" step (or "Display
  Name" on the webvh-server path) that could never become active, so the wizard
  appeared to skip a step on the way to Setup Complete. Setup is now shown as
  the four steps it actually has. (vti-setup#31)

- **Take `affinidi-messaging-delivery` 0.1.14, which stops the layer acking a
  message no consumer received.** An ack is a delete at the mediator, and the
  dispatcher acked unconditionally — including when its subscriber broadcast had
  just reported that nobody was listening. Those messages were destroyed: no
  subscriber is installed for a moment at startup and again on the way down, and
  what arrives in that window is whatever the peer happened to send.

  This is the layer-side half of the same defect as the unbounded event channel
  below. That change stopped *this* client discarding messages the mediator had
  already deleted; this one stops them being deleted before this client is
  listening at all. Lockfile only — the requirement was already `0.1.12`, so
  nothing but resolution moves. Verified against a live test mediator: all four
  `didcomm_transport_e2e` cases pass, including the stored-mail pickup path.
- **A join whose reply was lost can be reconciled again.** `join_status_poll`
  exists to ask a community what became of a join it never answered, but it was
  gated on `request_id_confirmed` — and the id it needed is the community's,
  learned from the first correlated reply. A join that never got one held only
  its own placeholder, which the VTC answers `not found` for, so the mechanism
  worked whenever it wasn't needed and failed whenever it was. The other
  recovery, collecting stored mail, is empty once that mail has been acked and
  deleted, so both failed together and the record sat `Pending` for good.

  A poll now omits the id when we don't hold the community's, which asks "what
  is my open request?" — resolved from the authenticated applicant
  (VTI#985). The reply carries the id, and `handle_join_status_response`
  already adopts it, so an unconfirmed record repairs itself on the first answer
  and quotes the real id from then on. `request_id_confirmed` still decides what
  we send; it no longer decides whether we may ask.

  Requires `vta-sdk` 0.24.

- **Inbound messages are no longer dropped when the event channel fills.** The
  DIDComm event channel was a 256-slot bounded channel whose overflow behaviour
  was log-and-drop, on the reasoning that a pathological mediator should not grow
  memory without bound. That missed what a dropped event costs: by the time an
  event reaches this channel the delivery layer has already acked the message,
  and an ack is a delete at the mediator. A dropped event was therefore not a
  deferred message but a **permanently destroyed** one — carrying membership
  credentials and join verdicts — with one `warn!` line as the only record.

  Backpressure was never actually on offer. Blocking on a full channel would
  stall the consumer, the delivery layer's subscriber broadcast would overflow
  instead, and its `subscribe()` stream swallows that as `Lagged` **silently** —
  strictly worse than the warned drop. The only real choice was where the loss
  happens, so the channel is now unbounded and the answer is nowhere.

  `pickup_stored` keeps its ack-after-handoff ordering: a message that cannot be
  taken stays stored at the mediator and is offered again.

### Added

- **A persona minted without TSP now says so, at mint time.** OpenVTC always
  requests the `#tsp` service — `create_did_via_server` sets
  `add_tsp_service: true` on every one of the three paths that mint a persona —
  but the VTA drops it unless it has `[services] tsp` enabled with a mediator
  configured. That refusal was silent, and the resulting persona looks entirely
  healthy: it resolves, it has a mediator, it messages DIDComm peers fine. It is
  only unable to reach a TSP-only community, which surfaces much later as a join
  that goes out and is never answered.

  Since the service is written at mint time and the document is never revisited,
  such a persona never recovers on its own — so the warning names the
  consequence, says the DID cannot gain the service later, and names the VTA
  setting that fixes it. Emitted as a `warn!` at the single mint point (so the
  log always has it) and surfaced on all three user-facing surfaces: the setup
  wizard's message list, the join flow's status line, and the persona manager's
  progress channel. A healthy mint stays silent.

- **`openvtc health` reports progress as it works.** The command is almost
  entirely network waits — a `did:webvh` resolution is an HTTPS fetch and each
  probe is bounded at 10s — so a chain with a few mediators could sit silent for
  most of a run that took 14 seconds. Each step now announces itself *before* the
  wait and reports the time it actually took, which makes the slow step visible
  while it is slow rather than inferable afterwards (it isn't: the finished
  report has no timings). Progress goes to stderr and the report to stdout, so
  `openvtc health --json > report.json` still pipes cleanly while showing the
  operator what is being waited on.

### Changed

- **`openvtc health` no longer probes `#files` and `#whois`.** Both are served by
  the DID host the report just fetched `did.jsonl` from, so resolving the DID had
  already proven that host answers — and `#files` points at the directory rather
  than the document, so the probe reported a 404 for a path that never serves a
  bare GET. Four such lines per party buried the transport probes that carry
  information. Implemented as a skip-list of the two document-adjacent service
  types rather than an allow-list of known transports, so a transport type this
  build has never heard of is still probed.

- **A probe's verdict now agrees with its status code.** "reachable (HTTP 404)"
  read as a contradiction — the word claimed health, the number denied it, and
  nothing told the reader which to believe. Statuses are graded: 2xx/3xx is `ok`,
  4xx is `responding` (the normal answer from an endpoint that takes POSTs and
  websockets rather than GETs), and 5xx is `server error`. Only the last is
  raised as a finding, which is a case the flat "reachable" actively hid: the
  host is up and the service behind it is failing.

- **A DIDComm-only persona against a TSP-only community now says what to do.**
  The advertised sets alone (`we offer [didcomm], they offer [tsp]`) do not tell
  an operator which side to change. A persona minted before the client requested
  `#tsp` cannot reach a TSP-only community and will never gain the service on its
  own — the document is written at mint time and not revisited — so the finding
  now says that, and that re-minting is the fix. Scoped to that one direction:
  re-minting our persona does not fix a DIDComm-only community.

### Fixed

- **The Communities footer no longer advertises `c` twice.** It listed every
  binding unconditionally, so `c: capabilities` and `c: cancel` appeared side by
  side and read as a collision. It never was one — `c` is capabilities on an
  Active row and cancel on a Pending one, and the states are mutually exclusive.
  The footer now shows what the selected row actually accepts, which also removes
  four silent no-ops it was advertising: `l`/`m` on a Pending or Inactive row and
  `x`/`d` on an Active one. The two panel-level keys (`j`, `v`) stay listed
  always, including when nothing is selected.

## [0.3.1] - 2026-08-15

A first-run join could go out and never be answerable. This fixes the state
machine that caused it, and adds the command that would have found it in one
step instead of five service logs.

### Fixed

- **A first-run join is answerable again.** Creating a persona and then joining
  — the ordinary first-run order — left the client in the State-A degraded loop
  instead of handing off to the runtime. That loop has no inbound arm, so the
  community's reply was received by the SDK, acknowledged (and therefore deleted
  at the mediator), and dropped before any handler saw it. The join stayed
  `Pending` forever with a clean log on both sides, and no restart could recover
  it: the mail was gone from the mediator, and `join-requests/status` polling is
  gated on a request id that only arrives in a reply that was never processed.

  The hand-off was gated on the join having minted the account's *first*
  identity. It never was: the degraded loop mints personas too
  (`CreatePersonaSubmit`), and `Config::active_identity()` reports `Some` for any
  persona at all, so the guard was false exactly when a persona had been created
  first. It is now gated on the join alone.

- **A live listener can no longer outlive its consumer.** The degraded loop
  re-checks `list_listeners()` each iteration and hands off whenever it holds
  one, whatever opened it. A socket this loop owns is a mailbox nobody reads, so
  the backstop is unconditional rather than specific to the join path — the
  failure mode it prevents is silent, permanent message loss that looks like a
  community which never answered.

### Added

- **`openvtc health [--vtc <did>] [--json]`** — resolve the messaging chain and
  print the map. For every DID involved (each persona, the VTA, every mediator,
  each VTC) it resolves the document, prints the `service` array verbatim —
  including entries of types this build does not recognise, since a party
  publishing one is indistinguishable from a party publishing nothing when read
  through the capability matcher alone — and probes any transport URLs. It then
  runs the same TSP > DIDComm > REST negotiation a real send performs, so the
  reported transport is the one that would actually be used, and names every
  party behind each mediator so a split-mediator topology is visible rather than
  assumed away.

  Read-only, and deliberately usable while things are broken: it takes no
  process lock (so it runs against a profile a stuck TUI is holding), and account
  details are best-effort (`--vtc` alone works with no account, and a config that
  will not decrypt is reported as a finding rather than an abort). Exits non-zero
  if any DID fails to resolve or any pair shares no transport.

### Changed

- **`trust-tasks-rs` 0.4 → 0.6, `trust-tasks-capability-client` 0.3 → 0.5,
  floor `vta-sdk` at 0.23.3.** This is a follow, not a lead: vta-sdk 0.23.3
  declares `trust-tasks-rs ^0.6` where 0.23.0 declared `^0.4`, so holding 0.4
  stopped matching the stack and started splitting the type — a dependency
  refresh alone put 0.4.1 and 0.6.5 in the same binary, which is precisely what
  the pin exists to prevent. `cargo tree -d` showing two `trust-tasks-rs` rows
  is the check that it has drifted again.

- Dependency refresh: `affinidi-messaging-sdk` 0.19.5 → 0.19.7, `vta-sdk` 0.23.0
  → 0.23.3, `vta-service` 0.15.0 → 0.15.3, `vti-common` 0.11.39 → 0.11.40, plus
  transitive updates.

## [0.3.0] - 2026-08-15

The first tagged release since 0.2.0 (21 May). 0.2.1 was version-bumped and
written up but never tagged or published, so everything under it ships here too.

The theme is the join ceremony's asynchronous half: a community's reply now
reaches the applicant whether or not it happened to be connected when the reply
was sent, and a join left unresolved is reconciled by asking rather than by
waiting.

### Added

- **Ask a community about a join it has not answered** — every way a `Pending`
  join could previously resolve was the community volunteering something: a
  verdict, a credential, a problem-report. If any of those was lost — a socket
  down at the wrong moment, a mediator that dropped it, a decision a human took
  days later when nothing was listening — the record sat `Pending` and this
  client never asked. `join-requests/status/0.1` is the protocol's answer to
  exactly that, and OpenVTC had implemented only the receiving half
  (`handle_join_status_response` existed with nothing to trigger it).

  A minute-by-minute tick now reconciles each pollable `Pending` join, starting
  with an immediate poll at launch — a join still `Pending` when the app starts
  is precisely the one whose answer may have been lost. Per record it then backs
  off 1 → 2 → 4 → 8 minutes, capped at 15, with at most four polls per tick
  across the account (R1.4), so a parked join is noticed promptly without this
  client becoming a load source. Pacing is deliberately in memory: it is about
  this process's politeness, and a stale on-disk backoff would suppress the poll
  a fresh launch most wants to make. The poll takes the transport the submit took
  — a TSP-only community would never see a DIDComm poll.

- **Adopt the community's own request id when it first replies** — a join is
  recorded against the id of the request document *we* sent, because that is the
  only handle available until the VTC answers; the VTC mints its own and returns
  it in the first correlated reply. The submit-receipt path already swapped the
  id in, but a `refer` / `request_more` verdict carries `requestId` too and read
  straight past it — correlation there is by `thid`, so nothing needed it.

  A referred join is the one that then sits `Pending` for as long as a human
  takes, so it is the one that most needs to be askable-about later, and without
  the id there is no handle to ask with. `CommunityRecord::request_id_confirmed`
  now records *whose* id a record holds, and is the gate on polling: quoting our
  own placeholder would be asking about a request the community has never heard
  of. Records written before this default to unconfirmed, which is the safe
  reading — we cannot tell whose id they hold.

  Note what this does **not** cover: a join that received *no* reply at all has
  no confirmed id and cannot be polled. That case is not a gap here — it is
  recovered by collecting the stored mail the reply is sitting in.

### Fixed

- **Collect the messages the mediator is holding, instead of waiting to be
  pushed** — every inbound message OpenVTC has ever received arrived by live
  delivery. A mediator live-streams a message only to a recipient connected at
  the instant it lands; everything else is stored, and a stored inbox is
  redelivered **only** when a new websocket *displaces* an existing one for the
  same DID (`websocket_streaming.rs`, `if replacing`). Enabling live delivery
  drains nothing. So a listener that connects for the first time — the applicant
  persona during a join, a community's session after a restart, any identity
  whose socket was down when a reply arrived — was never told what was already
  waiting for it, and nothing in this client ever asked.

  That is the join that sits `Pending` while the community's outbox reports
  `Sent`, and it is why relaunching the app appeared to fix it: the new process's
  socket displaced the old one, and *that* is what made the mediator redelivery
  fire. The recovery was a side effect of how the previous process happened to
  exit.

  `Messaging::pickup_stored` now collects a listener's stored mail over
  message-pickup 3.0 and hands each message to the state handler on the same
  channel a live frame uses, and `pickup_on_connect` runs it on every connect —
  first connect and reconnect alike, since a reconnect is exactly when something
  may have landed with nobody attached. Messages are acknowledged **after**
  handoff, never before, the same discipline the delivery layer's own dispatcher
  follows; a frame that could not be unsealed, mapped, or queued is deliberately
  *not* acked, so nothing is deleted unread. Bounded at 200 messages per connect
  (R1.4), with the remainder logged rather than silently dropped.

  Classification is shared with the live dispatcher rather than copied
  (`classify_inbound`), so the two paths cannot drift into admitting different
  message types — and the authcrypt sender binding is applied to a collected
  message too, because these carry membership decisions and credentials and must
  not be the one path where a spoofed `from` is believed.

  Delivery is at-least-once by design (a message may also arrive live); the
  runtime loop's `SeenMessages` is what makes that harmless.

- **Start messaging before the first join, not after it** — a State-A account
  (no persona yet) ran its join with no messaging runtime at all, so the
  applicant had no socket for the entire ceremony. A community auto-admitting an
  invited join answers in under a second, so its reply was stored rather than
  streamed — and since the hot-start's listener was a *first* connect, the
  mediator never redelivered it either. The first join a new operator makes was
  the one join with no live recipient.

  The runtime now comes up **before** the State-A branch and empty
  (`start_empty_service`; `Messaging::start` runs its dispatcher before the first
  transport exists, so this is a supported state, not a stub), and the degraded
  loop hands it to `join_flow`. A State-A join therefore connects its applicant
  before submitting, exactly as the runtime-loop join already does.
  `install_listeners` then adds whatever is missing, skipping any the join
  already brought up — one websocket per DID.

  The durable join record also now states whether the applicant was connected at
  submit. A join sent from an unconnected persona is still valid, but it is the
  one that takes the collect-on-connect path, and an operator reading the log
  later could not otherwise tell that from a community that never answered.

- **Connect the applicant persona before submitting the join, not after** — a
  join over an accepted invitation is auto-admitted in well under a second, and
  the community pushes the membership credential (VMC) and role credential (VEC)
  straight back. The persona's mediator socket, though, only came up once the
  join flow had returned to the main page, so the reply arrived while its
  recipient had no live stream. A mediator live-streams a message only if the
  recipient is connected at the instant it lands: both credentials were stored
  and never pushed, and nothing polled the mailbox afterwards.

  It read as a failed join with clean logs at every hop — the community's outbox
  said *sent*, the mediator held two messages, and the membership sat `Pending`
  with no error anywhere. Observed with a ~29 s gap between the credentials
  landing and the persona's websocket registering, which is simply how long the
  operator spent on the confirmation screen.

  `run_join_sequence` now installs the persona listener as soon as the applicant
  identity exists and waits — bounded at 10 s — immediately before
  `submit_join_request`, so the socket is live for the whole window in which a
  reply can arrive and the connect is spent on the invitation resolution and VP
  build rather than on the operator's time. The wait is finite and never fatal
  (R1.2): a slow or failed connect says which it was (R6.4) and the submit goes
  out regardless — the community still admits, and the reply is collected when
  the listener does come up. `register_joined_session` already tolerated a
  listener that exists, so it now binds to it rather than installing a second.

  Cancel-safety is preserved on the pattern `minted_persona` established: the
  listener id is returned only when *this* call installed it, and is held outside
  the interruptible future so a Ctrl-C — or a failed submit — tears it down
  instead of leaving a socket open for a persona that was just rolled back. A
  reused persona already serving another community is never claimed, so its
  session survives a cancelled join.

  Independent of this, the mediator-side half of the same gap is fixed upstream
  in `affinidi-messaging-mediator` 0.18.16: enabling live delivery now redelivers
  what is already queued. Deployments want both — this change stops the reply
  from being stranded, that one stops an already-stranded reply from staying
  stranded.

### Changed

- **Refresh every dependency to its latest release** — `cargo update` across
  the whole graph, plus the manifest bumps needed to cross a major boundary:
  `vta-sdk` 0.20 → 0.21.7, `affinidi-messaging-sdk` 0.18 → 0.19.2,
  `trust-tasks-rs` 0.2 → 0.3.0, `trust-tasks-capability-client` 0.1 → 0.2.0,
  and the `vta-service` dev-dependency 0.13 → 0.14.16.

  One source change was needed. `affinidi-messaging-core` 0.1.6 marks
  `Protocol` `#[non_exhaustive]` and adds a `DIDCommV1` variant (Aries RFC
  0019), so the inbound dispatcher's `match` in `didcomm.rs` no longer
  compiles as written. It gained a wildcard arm that logs and drops: OpenVTC
  speaks DIDComm v2.1 and TSP, neither listener it installs ever negotiates
  v1, and nothing downstream of that match could read a v1 payload. The arm
  is also what keeps the *next* variant from being a compile break.

  Everything else rode the bump untouched — the join ceremony, the reciprocal
  VMC exchange, and the TSP leg all dispatch on `vta_sdk::protocols`
  constants rather than string literals. Verified with the full suite
  including the `#[ignore]`d e2e tests, which are the ones that actually
  exercise these crates: the in-process mediator transport round-trip, the
  join/self-remove lifecycle, and the MockVta bootstrap against
  `vta-service` 0.14.

  Two pins survive re-evaluation and stay: `rand` 0.8 and `x25519-dalek` 2.x
  are both still forced by `pgp` 0.20.0, which remains the latest release and
  declares `rand ^0.8.6` / `x25519-dalek ^2.0.1`.

  Known duplicate, upstream to fix: `did-git-sign` 0.4.1 still depends on
  `vta-sdk` 0.19.28, so the binary links two vta-sdk majors. That belongs to
  `verifiable-git-infrastructure`, not here.

- **Drop two resolved advisory ignores from `deny.toml`** — RUSTSEC-2026-0215
  (`smallstr` unmaintained) and RUSTSEC-2024-0370 (`proc-macro-error`
  unmaintained). Both crates left the dependency graph with this refresh,
  exactly as each ignore's comment predicted, and `cargo deny` now reports
  them as unmatched. The remaining ignores still match and stay.

- **Follow the VTC Trust Tasks onto the `spec/vtc` registry authority** —
  `vta-sdk` 0.20.0 → 0.20.1 (and `trust-tasks-rs` 0.2.26 → 0.2.38). The VTC's
  Trust Tasks have moved off the non-conformant
  `trusttasks.org/openvtc/vtc/…` authority to the canonical registry at
  `trusttasks.org/spec/vtc/…`
  (OpenVTC/verifiable-trust-infrastructure#806, dtgwg-trust-tasks-tf#144).

  No source change was needed: the join ceremony and the reciprocal-VMC
  exchange dispatch on `vta_sdk::protocols` constants rather than string
  literals, so the new URIs arrive with the bump —
  `MEMBER_REQUEST_VMC_TYPE` and `MEMBER_VMC_TYPE` now read
  `spec/vtc/members/{request-vmc,vmc}/0.1`, and the join-request and
  self-remove receipts likewise. That indirection is why this is a lockfile
  change and not an audit of every dispatch site.

  The inbound router already accepted both authorities — `OPENVTC_CATCH_ALL_PATTERN`
  gained its `spec/vtc/` arm ahead of the migration precisely so migrated
  traffic would not be dropped before dispatch. It stays dual-arm for now:
  the `openvtc/vtc/` arm can be retired once no supported VTC emits it, and
  eight VTC tasks are still on the old authority awaiting a canonical fold.

## [0.2.1] - 2026-05-24

### Security

- **Derive unlock key via Argon2id in non-openpgp import path** — the non-`openpgp-card` build was passing the raw passphrase to `SecuredConfig::save()` as the AES-256 key, bypassing the Argon2id KDF and making the saved config unrecoverable since `UnlockCode::from_string()` always applies Argon2id at load time
- **Reject path-traversal characters in profile name** — `--profile` and `OPENVTC_CONFIG_PROFILE` were spliced verbatim into lock-file paths, config paths, and OS keyring account names; now restricted to `[A-Za-z0-9._-]` with no `..` component
- **Redact armored private key block in `DIDKeysExportState` `Debug`** — the derived `Debug` impl could dump the full PGP-armored private key through any `{:?}` of `State` (panic backtrace, tracing, debug print)
- **Warn that `--unlock-code` is visible in the process list** — the flag exposes the passphrase via `ps`/`/proc/<pid>/cmdline` and shell history; help text now documents this and a runtime warning nudges users toward the interactive prompt
- **Restore terminal on panic via panic hook** — panics inside the render loop, key handlers, or spawned tasks no longer leave the TTY in raw mode on the alternate screen
- **Drop exported private-key armor from `State` after use** — the armored PGP private key block was cloned through the state broadcast channel on every tick for the remainder of the setup wizard
- **Avoid OOB panic on stale token-list index** — unplugging or re-enumerating tokens no longer panics the TUI when a retained selection index exceeds the new bounds
- **Clear private-key clipboard when leaving export page** — the ASCII-armored PGP private key block placed on the OS clipboard by `[C]` is now cleared on continue (unless the user has copied something else in the meantime)
- **Clear `ConfigImport` passphrase `Input` buffers after dispatch** — both passphrase inputs are now reset once wrapped in `SecretString` and dispatched, matching the other secret-input pages

## [0.2.0] - 2026-05-05

### Added

- **Full TUI main menu panels** in `openvtc` — 8 panels: Inbox, Relationships, Credentials, Settings, VTA Service, Logs, Help/Status, Quit
- **Inbox panel** with real-time task processing: auto-handles trust-pongs, relationship finalization, and rejections; queues interactive tasks; detail views for all task types (inbound/outbound requests, VRCs, pings, informational)
- **Relationships panel** with list/detail/new-request views, inline alias editing ('e' key), R-DID privacy toggle, trust-ping with RTT latency
- **Credentials panel** with Received/Issued tabs, raw VRC JSON in detail view, clipboard copy ('c' key), VRC request and removal
- **Settings panel** with inline editing, config export/import, passphrase protection management, hardware token detection and factory reset
- **VTA Service panel** showing VTA URL, DID, credential DID, key count, and backend type
- **Logs panel** with scrollable timestamped activity log, selected entry copy ('c'), copy all ('a')
- **Activity log panel** at bottom of screen showing real-time timestamped events (`[HH:MM:SS] message`)
- **Status/Help panel** with DID clipboard copy hotkeys ([1] persona, [2] mediator), visual feedback on copy
- **R-DID generation** for both BIP32 and VTA backends — VTA path authenticates and creates keys via API; both sender and receiver can use R-DIDs
- **Dynamic R-DID listeners** — automatically added when creating R-DIDs (sender or receiver), enabling message delivery to relationship-specific DIDs
- **VRC issuance** from inbox with DataIntegrityProof signing; **VRC rejection** with message back to requester
- **Friendly name in relationship requests** — sender's name included in request body, auto-set as contact alias on accept, R-DID recommendation shown when sender uses one
- **DIDComm service integration** (`affinidi-messaging-didcomm-service` 0.2) — replaces manual messaging with Router-based dispatch, automatic reconnection, message pickup, and multi-DID listener support
- **Periodic keepalive ping** (60s) with live RTT latency in connection status header
- **Inbox task count badge** on menu item ("Inbox (3)" in red when tasks pending)
- **Bracketed paste** for all 21 text input fields — paste is instant regardless of string length
- **Up/Down arrow navigation** in all multi-field forms alongside Tab
- **Config versioning** with stepwise migration framework
- **Panel trait** for content panels — unified render interface
- **Outbound message retry** via `DIDCommService::send_message_with_retry`
- **Auto-reconnect mediator** on DID change in settings
- 15 unit tests covering core functions
- **Contact management** actions (add/remove)

### Security

- Trust-pings only responded to from mediator DID or established relationships — prevents presence leakage
- Passphrases removed from cloned State — length-only fields in UI, consumed via `mem::take`
- Token admin PIN wrapped in `Arc<SecretString>` for shared allocation
- Inbound message body size validation (1MB limit), task ID deduplication, sender verification
- Collection bounds (10K tasks, 5K relationships), untrusted display text sanitization
- Unlock rate limiting (5 attempts, exponential backoff), path redaction, file path validation
- Key material explicit drop with documented zeroization limitation
- Structured audit log entries for security-relevant operations

### Fixed

- **R-DID message routing** — acceptance, finalize, VRC, and ping messages now use relationship DID instead of persona DID when R-DID exists
- **Config persistence** — all mutating actions save to disk
- **Setup → main transition** — `sync_from_config()` now called after setup wizard completes
- **VRC "From:" blank** — extract remote DID from relationship for VRC tasks
- **Alias on accept** — sender's name set as contact alias, existing alias-less contacts updated
- **Backspace to empty** in relationship form fields
- **Tab after backspace fix** — dedicated `FocusField` action for field switching
- **DIDComm listener secrets** — pass DID secrets to listeners for mediator authentication
- All `.unwrap()`/`.expect()` replaced with proper error propagation
- Clipboard graceful degradation, `sanitize_display` ANSI stripping order

### Changed

- **Workspace consolidation** — renamed the active CLI package and binary `openvtc-cli2` → `openvtc`, and renamed the supporting library `openvtc-lib` → `openvtc-core`. The unsuffixed name now belongs to the user-facing binary, matching the convention used by uv, ruff, deno, and cargo. The library is `publish = false`, so no external consumers are affected.
- **`vta-sdk` 0.5** consumed from crates.io — dropped the temporary `../verifiable-trust-infrastructure/vta-sdk` path pin so the workspace no longer requires a sibling checkout to build.
- **Replaced manual messaging layer** with `affinidi-messaging-didcomm-service` — deleted messaging/mod.rs (~280 lines) and outbound_queue.rs (~90 lines), added didcomm.rs (~260 lines) with Router, listeners, and send_message_with_retry
- Grouped ~65-variant Action enum into 5 domain sub-enums
- `tokio::sync::watch` replaces mpsc for State updates
- Panel trait with per-panel structs implementing unified render interface
- Dynamic DID display width (`shorten_did(did, max_width)` — 60 chars default, full if fits)
- `Cow<str>` for zero-alloc DID truncation
- Explicit `Arc::clone()`, `#[must_use]` on pure functions, doc comments on State types
- `VecDeque<String>` for O(1) bounded activity log
- `RelationshipRequestBody.name` protocol field for friendly names

### Removed

- **Legacy `openvtc-cli` crate** — the original prompt-driven CLI was phased out in favour of the TUI. All ongoing work lives in `openvtc`.
- **Dead `VtaAuthenticate` setup page** — online provisioning emits `VtaAuthCompleted` directly from `VtaProvisioning`, so the legacy authenticate screen was unreachable.

### Changed

#### Post-release deep-review pass

After cutting the v0.2.0 branch a multi-axis review (code quality, security, tests, docs) flagged a set of findings that landed on the same release branch before merge. They're listed separately so the diff between v0.1.x and v0.2.0 stays readable.

##### Security

- **Per-entry random Argon2 salt with transparent v1→v2 migration.** `derive_passphrase_key` previously used a deterministic salt = SHA-256(info), so two operators with the same passphrase produced the same KEK and exported backups were byte-comparable. The new `passphrase_encrypt_v2` / `passphrase_decrypt` API in `openvtc-core::config::secured_config` writes a magic-prefixed `[OPV2 | salt(16) | nonce(12) | ct+tag]` blob with a fresh random salt; the decrypt path auto-detects v1/v2 so existing exports keep opening. Argon2id parameters bumped to OWASP "high-value KEK" floor (m=128 MiB, t=4, p=1).
- **`did-git-sign` signing policy.** The proxy now refuses to sign unless the parent process name starts with `git` or `ssh-keygen`, and writes every signing attempt — accepted or denied — to `~/.config/did-git-sign/audit.log` (mode 0600) with parent PID/name, namespace, buffer path and SHA-256. Blocks the "malicious build script obtains a signature with namespace=git over attacker-chosen content" pivot.
- **DIDComm replay window + seen-message LRU** in `process_inbound_message`: drop messages with `created_time` outside ±48h / +5m skew, drop messages whose `expires_time` already passed, dedupe on a 1024-entry process-lifetime ID LRU.
- **DID validation** uses a real W3C DID Core 1.0 syntax parser instead of a `did:` prefix check; rejects bidi-override / zero-width chars in DID fields.
- **Inbox display-name sanitisation** strips bidi-override / isolate / zero-width / BOM unicode (Cf class) plus ANSI escapes / control chars, and clamps inbound contact aliases to 64 chars before persistence.
- **Bounded DIDComm event channel** (256-entry capacity) so a noisy mediator can't grow memory without limit; overflow logs and drops, mediator pickup redelivers when we drain.
- **`did.jsonl` write path** is now the resolved profile dir, not the current working directory.
- **Dependabot:** transitive openssl/rustls-webpki/rand bumped via `cargo update` to clear nine open advisories. `pgp` was already at the patched 0.19.
- **Tagged-variant downgrade defence on `SecuredConfigFormat`.** Switched the on-disk variant tag from `#[serde(untagged)]` to `#[serde(tag = "format")]` so every blob carries an explicit `"format"` discriminator. Without it, an attacker with write access to the OS keychain could substitute a `PasswordEncrypted` blob with `{"text": "<plaintext>"}` and serde would silently match it as `PlainText`, bypassing AES-256-GCM. New `assert_format_matches_intent` cross-validation gate adds a second defence layer — a tagged-but-weaker blob is rejected before any decrypt or re-save. Old (untagged) blobs migrate transparently on first load. Folded from @ojasshelke's PR #34; the PR's HKDF v2 fixed-salt variant is superseded by our random-per-entry-salt v2 (`OPV2` magic prefix) above.

##### Community contributions

Three community PRs against `main` were assessed and folded into the release. Each PR's substantive value is preserved with `Co-authored-by:` trailers; the corresponding PRs are closed with a comment pointing here.

- **#57 — profile-name validation hardening (@sameerchore).** `validate_profile_name` now trims leading/trailing whitespace before validating, and the empty/whitespace check runs before the character check (so `"   "` gets a clear "cannot be empty or contain only whitespace" error instead of the confusing "Invalid profile name '   '"). Three new integration tests pin the behaviour.
- **#51 — cross-platform config paths (@krsatyamthakur-droid, closes #47).** `profile_dir` and `get_lock_file` now use `dirs::config_dir()` on Windows (typically `%APPDATA%\openvtc`); Unix/macOS continues to use `~/.config/openvtc/` so existing installs don't move. `get_config_path` and `get_lock_file` return `PathBuf` instead of `String` end-to-end.
- **#34 — `SecuredConfig` serde-format hardening (@ojasshelke).** Tagged-variant downgrade defence + intent-gate cross-validation, described under Security above. The PR's HKDF v2 fixed-salt scheme was superseded by our random-salt OPV2 v2 and intentionally not folded.

##### Architecture & code quality

- **State-handler split.** `state_handler/mod.rs` was 2,255 lines with a 500-line `tokio::select!` arm; it's now 813 lines (-64%). Each per-domain match (Inbox, Relationship, Credential, Settings, Contact) was extracted to a `dispatch(action, ctx).await` entry point in the corresponding sub-module.
- **Layering:** moved `colors.rs` and the `dialoguer` passphrase prompt out of `openvtc-core` so the daemon (`openvtc-service`) and automation (`robotic-maintainers`) crates no longer pull in `ratatui` + `dialoguer` transitively.
- **Lifted four DID-truncation helpers** into a single `openvtc-core::display` module (`truncate_did`, `truncate_did_centered`).
- **Tightened `openvtc-core` public surface** — dropped a dead `pub use` re-export and scoped two helpers to `pub(crate)`.
- **Fixed silent failures** in the state handler: surfaced previously-swallowed `save_config` / `remove_listener` / inbox-task errors via `log_error`. Replaced four `.expect("valid route")` panics in DIDComm router init with `?`. Replaced `panic!("Cannot create log file …")` with stderr + continue.
- **Fixed DIDComm-only VTA fallback** in `relationships.rs` (used `build_runtime_vta_client` instead of REST-only `challenge_response`).

##### Tests & CI

- **In-process mediator harness** (`openvtc-core/tests/common/mod.rs`): wraps the upstream `affinidi-messaging-test-mediator` 0.2 fixture via `TestMediator::with_users(["alice", "bob"])`, which boots a real `affinidi-messaging-mediator` on an ephemeral loopback port (memory-backed store, generated `did:peer` identity advertising `dm`/`#auth`/`#ws`, Ed25519 JWT signing keypair) and returns Alice + Bob as ALLOW_ALL accounts whose DIDComm service URI is the mediator's DID — the routing/2.0 shape required for forwards to short-circuit to local delivery instead of being enqueued for external forwarding. The previous in-tree harness predated the test-mediator crate; the migration drops ~400 lines of fixture code and four dev-deps (`affinidi-messaging-mediator`, `-mediator-common`, `-sdk`, `sha256`).
- **End-to-end integration tests** (`relationship_e2e.rs`): drive a real Alice→Mediator→Bob DIDComm round-trip, a production `RelationshipRequestBody` round-trip, and a two-leg VRC request/reject round-trip — all in ~350ms once the mediator is up. Plus a smoke test (`mediator_smoke.rs`) that asserts the well-known endpoint serves a DID Document. Marked `#[ignore]` (each spawns the mediator, ~1s); CI's coverage job runs them with `--include-ignored`.
- **38 new unit tests** across `setup_flow/navigation` (25 table-driven), BIP32 derivation (7 known-answer vectors), AES-GCM tampering (6) — locking the wizard flow, derivation contract, and AEAD failure modes before the v0.3.0 work begins.
- **CI** adds a `cargo-deny` job (advisories + licenses + bans + sources, with documented `RUSTSEC-2023-0071` rsa Marvin-Attack and `RUSTSEC-2024-0370` proc-macro-error ignores) and a `cargo-llvm-cov` coverage job (uploads `lcov.info` artifact, runs ignored tests). MSRV check bumped 1.91 → 1.94 to match `Cargo.toml`.

##### Dependency refresh

Picks up the May 2026 Affinidi-stack releases. All bumps cleared on crates.io; build, full test suite, and integration tests pass.

- **`affinidi-tdk` 0.6 → 0.7** — accessor-method API on `TDKSharedState`/`TDKEnvironment`/`TDKProfile`. Field accesses (`.secrets_resolver`, `.environment`, `.profiles`, `.default_mediator`, `.ssl_certificate_paths`) are now method calls. `TDKSharedState::default().await` (removed in tdk 0.6) replaced with `TDKSharedState::new(TDKConfig::headless()?).await?` in `openvtc-service`.
- **`affinidi-messaging-didcomm-service` 0.2 → 0.3** — version bump driven by the upstream `MediatorACLSet` error-type relocation; downstream impact is `?`-transparent thanks to `From<ACLError> for ATMError`.
- **`affinidi-messaging-test-mediator` 0.1 → 0.2** (dev-deps only) — `TestMediator::with_users(["alice", "bob"])` replaces our hand-rolled `MemoryStore` + ALLOW_ALL registration dance. Drops `affinidi-messaging-mediator`, `-mediator-common`, `-sdk` and `sha256` from dev-deps.
- Working with the upstream maintainers, this branch's review of the May 2026 test-mediator changes also surfaced two follow-ups landing post-publication: an IPv6 routing-classification fix and `mediator-common` feature-gating to keep the SDK light. Neither is on the path used by openvtc tests (loopback over `127.0.0.1`).

##### Docs

- README, CONTRIBUTING, SECURITY, CLAUDE.md aligned to the post-rename workspace shape (`openvtc` binary + `openvtc-core` lib).
- CHANGELOG `[0.2.0]` entry above describes the release as it actually shipped.

## [0.1.5] - 2026-04-14

### Security

- Upgraded `pgp` 0.18 &rarr; 0.19, resolving 3 Dependabot alerts: parser crash on crafted RSA secret key packets (CVE-2026-21895), crash from deeply nested messages, and integrity protection not always checked on encrypted data

### Added

- Hardware token touch prompt overlay in `openvtc-cli2` — a centered popup now appears when a YubiKey (or other OpenPGP card) requires physical touch confirmation, and auto-dismisses when the touch completes
- Progress feedback during VTA credential validation in `openvtc-cli2` setup wizard
- Unit tests for `MessageType` and `KeyPurpose` in `openvtc-lib`
- GitHub Discussions guidance in `CONTRIBUTING.md`

### Changed

- Upgraded `secrecy` 0.8 &rarr; 0.10 (`SecretVec<u8>` replaced with `SecretBox<Vec<u8>>`, `SecretString::new()` API updated)
- Upgraded `openpgp-card` 0.5 &rarr; 0.6 and `openpgp-card-rpgp` 0.6 &rarr; 0.7
- Migrated pgp 0.19 API changes: `EncryptionKey`/`DecryptionKey` traits, `SubpacketData::IssuerKeyId`, `Timestamp` types

### Removed

- Stale `openvtc-cli2/did.jsonl` test artifact

## [0.1.4] - 2026-04-12

### Changed

#### Breaking changes

- **Removed legacy SHA-256+HKDF encryption** — existing configs must be recreated with `openvtc setup`
- **`UnlockCode::from_string()` now returns `Result`** and enforces minimum 8-character passphrase
- **`derive_passphrase_key()` now returns `Result`** — callers must handle the error

### Security

- Replaced `rand::thread_rng()` with `OsRng` in all cryptographic key generation paths (BIP39 entropy, PGP export, DID key generation)
- Hardened Argon2id parameters: 64 MiB memory / 3 iterations (up from default 19 MiB / 2 iterations) per OWASP recommendations
- Added `#![deny(unsafe_code)]` to `openvtc-lib` — no unsafe code in production paths
- Added DID format validation for `OPENVTC_MEDIATOR_DID` and `OPENVTC_ORG_DID` environment variable overrides
- Replaced all production `unwrap()` calls with proper error handling in setup wizard, clipboard operations, and service initialization
- Replaced ~15 silent `let _ =` error discards with `debug!`/`warn!` logging in state handler, service, and robotic-maintainers

### Added

- Argon2id as sole KDF (removed legacy fallback)
- Profile name validation (alphanumeric, hyphens, underscores only)
- Rate limiting to `openvtc-service` (50 msg/sec with throttle logging)
- Graceful shutdown signal handling (SIGINT/SIGTERM) in `openvtc-service`
- Criterion benchmarks for `derive_passphrase_key` and `unlock_code_encrypt`/`unlock_code_decrypt`
- Integration tests for profile validation, relationships, VRCs, tasks, and logs (38 new tests)
- `CODE_OF_CONDUCT.md` (Contributor Covenant v2.1)
- Windows to CI test matrix
- MSRV verification (Rust 1.91.0) in CI pipeline
- API documentation for public modules (relationships, VRCs, tasks, logs, config)

### Fixed

- All Clippy warnings (migrated deprecated Protocols API, collapsible-if, items-after-test-module)
- Corrected valid-until prompt handling for VRC issuance in `openvtc-cli` (PR #23)

### Added

#### New: `did-git-sign` crate

A standalone CLI tool for signing git commits using DID Ed25519 keys managed by a VTA. Acts as a git SSH signing proxy — no private key material ever touches disk.

- Git SSH signing proxy via `gpg.ssh.program` integration
- VTA authentication with token caching in OS keyring
- Credential private key stored in OS keyring (macOS Keychain / Linux Secret Service)
- Ed25519 signing key fetched from VTA at sign-time and zeroized after use
- SSH signature output in PROTOCOL.sshsig format
- `init` command — configures git and sets up allowed_signers for verification
- `status` command — displays current signing configuration and keyring state
- `verify` command — end-to-end test of keyring, VTA auth, key fetch, and signing
- Config validation: rejects non-HTTPS VTA URLs, empty credentials, non-Ed25519 keys
- Retry logic for VTA authentication (up to 2 attempts on transient failures)

### Changed

#### Dependency updates

- `didwebvh-rs` 0.1 &rarr; 0.4
- `affinidi-tdk` 0.5 &rarr; 0.6 (`affinidi-messaging-didcomm` 0.12 &rarr; 0.13)
- `affinidi-data-integrity` 0.4 &rarr; 0.5
- `dtg-credentials` switched from local path to crates.io (`0.1`)
- `vta-sdk` updated to 0.3 (`health.version` is now `Option<String>`, `VtaClient::set_token` no longer requires `&mut self`, `CreateDidWebvhRequest` has new optional fields)
- All transitive dependencies updated to latest compatible versions via `cargo update`

### Changed

#### didwebvh-rs 0.4 migration

- Replaced manual `DIDWebVHState::default()` + `create_log_entry()` pattern with the new `create_did(CreateDIDConfig)` API in both `openvtc-lib` and `openvtc-cli`
- `create_initial_webvh_did()` is now async (required by `create_did`)
- Added `LogEntryMethods` trait import for `get_did_document()` access

### Changed

#### Breaking API changes (from dependency updates)

- `DataIntegrityProof::sign_jcs_data()` is now async — added `.await` in `openvtc-cli`, `robotic-maintainers`, and `dtg-credentials`
- `DTGCredential::sign()` is now async
- `CreateDidWebvhRequest.server_id` changed from `String` to `Option<String>`
- `CreateDidWebvhRequest` now requires `url: Option<String>` field and new optional fields (`did_document`, `did_log`, `signing_key_id`, `ka_key_id`, `set_primary`)
- `CreateDidWebvhResultBody.mnemonic` changed to `Option<String>`
- `Message::pack_encrypted()` removed — replaced with `ATM::pack_encrypted(&msg, to, from, sign_by)`
- `Message.type_` field renamed to `Message.typ`
- `didcomm::error::Error` replaced by `didcomm::DIDCommError`
- `PackEncryptedOptions` removed — encryption options are now implicit in the pack function choice
- `UnpackMetadata` moved from `didcomm` to `messaging::messages::compat`
- `VtaClient::set_token()` no longer requires `&mut self`
- `HealthResponse.version` changed from `String` to `Option<String>`

### Security

- Custom `Debug` implementations for `PersonaDIDKeys` and `KeyInfo` that redact secret material
- Replaced debug logging of full `SecuredConfig` struct with safe summary
- Fixed `unwrap()` in SSH signature encoding path with `expect()` and context
- VTA URL validation — rejects plain HTTP (except localhost for development)
- Ed25519 key type validation when fetching signing keys from VTA
- Empty access token rejection after VTA authentication

### Changed

#### Code quality

- Extracted 11 hardcoded protocol URLs to `protocol_urls` constants module in `openvtc-lib`
- Added `mediator_did()` and `org_did()` helper functions with environment variable overrides (`OPENVTC_MEDIATOR_DID`, `OPENVTC_ORG_DID`)
- Updated `MessageType` `From`/`TryFrom` impls and VRC message builders to use protocol URL constants
- Removed unused `console` and `crossterm` dependencies from `openvtc-lib`

### Added

#### Tests

- **openvtc-lib**: Added 14 new tests (2 &rarr; 16 total)
  - Encrypt/decrypt roundtrip, wrong key rejection, empty data, large data, different key ciphertext divergence, corrupted data detection, zeroize verification
  - Protected config save/load roundtrip, wrong seed rejection, serialization, contacts find/remove, credential seed determinism and divergence
- **did-git-sign**: Added 6 new tests (5 &rarr; 11 total)
  - Config validation (empty URL, HTTP rejection, HTTPS acceptance, localhost exception, empty key ID rejection, seed material zeroization)

### Added

#### Documentation

- Added `did-git-sign/README.md` with setup instructions, architecture diagram, security model, and config format reference
- Added workspace crates table and DID Git Signing section to root `README.md`

## [0.1.3] - 2026-04-03

### Security

- Fixed deterministic encryption vulnerability in `unlock_code_encrypt`/`unlock_code_decrypt` (`openvtc-lib`). The previous implementation used a seeded PRNG to derive both the AES-256-GCM key and nonce from the unlock code, producing identical ciphertext for the same password and plaintext. The fix uses HKDF-SHA256 for key derivation with a random nonce (via `OsRng`), ensuring each encryption produces unique output. Existing configs encrypted with the old format are transparently decrypted via a legacy fallback and re-encrypted with the secure format on the next save.

## [0.1.2] - 2026-04-03

### Added

- CLI interface for `openvtc-service` with `--config`/`-c` flag to specify an alternate configuration file path (default: `conf/config.json`).
- `--help` and `--version` flags for `openvtc-service`.
- Comprehensive operator documentation for `openvtc-service`: configuration schema, logging (`RUST_LOG`), runtime behavior, and protocol context.

### Removed

- Unused `chrono` and `rand` dependencies from `openvtc-service`.

## [0.1.1] - 2026-04-03

### Fixed

- Aligned documented minimum Rust version with workspace `rust-version` (1.91.0) in root README, `openvtc-lib`, and `openvtc-service` READMEs.
- Removed duplicate introductory paragraph and repeated bullet in Decentralised Identity section.
- Fixed typo "Remove" to "Remote" in Private Configuration section.
- Changed incorrect `html` code fence to `text` for a URL example under Host Your DID Document.
- Updated README badges to link to current repository (`OpenVTC/openvtc`).
