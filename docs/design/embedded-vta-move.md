# Moving an embedded VTA to a hosted VTA

> **Status:** proposal (2026-11-29). Builds on the quick start (#642): a VTA set
> up and run inside OpenVTC (`openvtc_core::embedded_vta`), whose DID is a
> `did:scid` self-registered with a third-party DID hosting service.

## Goal

A user who began with the quick start can move their VTA to a hosted one —
always on, reachable while OpenVTC is closed — **without changing identity**.
Communities, VRCs and ACLs that name the VTA's DID or its personas' DIDs keep
working, and OpenVTC keeps its admin credential.

## Why this is mostly a backup and restore

- A VTA backup is the whole agent: seed, keys, ACL, contexts, personas,
  app-state, and the `service_state` record of its hosting account.
- `--replace-identity` lets a freshly set-up hosted VTA run as the backup's DID.
- The `did:scid` survives the move: the identity is the SCID, and the log stays
  with the same host, owned by the same keys.
- OpenVTC's admin `did:key` is in the backup's ACL, so OpenVTC reconnects to the
  hosted VTA with the credential it already has.
- The hosting account travels in `service_state`, so the hosted VTA carries on
  renewing it (`vta_service::hosting_account`).

## Decisions

| | Decision |
|---|---|
| Who imports | **Both.** By default OpenVTC writes the encrypted `.vtabak` and the hosted VTA's operator imports it (`pnm backup import --move`). When the user already has super-admin on the target, OpenVTC can import directly over DIDComm/TSP. |
| Hosted DIDs | **Kept attached on a move.** A new, explicit *move* import keeps the VTA's hosted-DID registrations; detach stays the default for a disaster-recovery copy. |
| Undo | **Until cutover.** The retired local VTA can be resumed only while OpenVTC has not yet reached the hosted copy. After cutover it is archived and never runs again. |

## Changes

### VTI

1. **`EmbeddedVta::export_backup(password, include_audit)`.** Backup export over
   Trust Tasks is refused on a hop-by-hop transport, because the password would
   exist in plaintext wherever TLS terminates. An embedded VTA runs in OpenVTC's
   own process, with no transport at all, so the handle keeps its store, seed
   store and config and calls `vta_backup::ops::export_backup` directly, as the
   local operator.
2. **A *move* import.** `finalize-import` takes `ext["org.openvtc"].move: true`
   (it implies `replaceIdentity`; `pnm backup import --move`).
   - **What it keeps.** The VTA's hosted-DID registrations stay attached instead
     of being detached.
   - **Why that is safe.** The detach exists so that a copy cannot republish over
     the source's slots. A move is the one case where the source is retired and
     the new VTA is the same owner, holding the same keys.
   - **Provenance.** `vta/restore/status` records `move: true`.
3. **No two live copies.** VTI cannot see the source, so this is OpenVTC's job
   (below). The move import's documentation says so.

### OpenVTC

The entry point is **Settings → "Move my VTA to a hosted VTA"**, available only
for a profile running an embedded VTA.

1. **Explain** what moves, what does not, and that the local VTA stops; then ask
   for a backup password of at least 15 characters.
2. **Export.** `EmbeddedVta::export_backup` writes `<profile>-vta.vtabak` (0600).
3. **Retire the local VTA.**
   - Stop it, and write a `moved` marker beside its config with the export time
     and the backup's digest.
   - `embedded_vta::ensure_running` refuses a profile with that marker.
   - From here OpenVTC runs without a VTA until cutover, or until the user undoes
     the move.
4. **Import.** Either path:
   - **File.** Show the `.vtabak` path and the operator's command
     (`pnm backup import <file> --move`).
   - **Direct.** The user enters the target VTA's DID and has super-admin there.
     OpenVTC runs `vta/backup/initiate-import`, `put-chunk` and
     `finalize-import {move}` over DIDComm/TSP.
5. **Wait for the hosted copy.** Poll, with backoff and a bound (R1.4), until a
   connection to the VTA's DID (resolved: the restored document names its
   mediator; or a REST URL the user enters) authenticates OpenVTC's admin
   credential and `vta/restore/status` reports `restored` with `move: true`.
6. **Cut over.**
   - Point the account's `vta_url` from loopback at the hosted endpoint (empty
     for a mediator-only VTA).
   - Point `did-git-sign`'s saved VTA URL at it too.
   - Rename the embedded VTA's directory to `vta-<profile>.moved-<date>`.
   - Delete the local `.vtabak` once the user confirms they have kept it, or
     never deleted it at all.
7. **Undo**, available until cutover only:
   - It removes the `moved` marker and starts the local VTA again.
   - It is refused once OpenVTC has authenticated to the hosted copy, because two
     live VTAs with one identity is the failure this flow exists to prevent.

## What the user should know

- **Self-registration terms still apply after the move.** The hosted VTA keeps
  the inactivity lifecycle, the path prefixes and the no-agent-names rule. An
  always-on VTA renews daily, and the host's operator can lift the terms
  (`did-management/account/exempt`).
- **Changes made after the export are lost.** Anything done on the local VTA
  between the export and its retirement is not in the backup. The export
  therefore happens with the VTA quiesced, immediately before retirement.
- **Internal keys** (`--internal`) do not travel. The quick start creates none,
  but a user who created one afterwards is told before export.

## Order of work

1. VTI: `EmbeddedVta::export_backup` and the *move* import (one PR), plus
   `pnm backup import --move`.
2. OpenVTC: the `embedded_vta` move/retire/cutover primitives, with tests against
   an in-process target VTA (`vta-test-support`).
3. OpenVTC: the Settings flow.
4. Live run: quick start → move → hosted VTA (`vta setup` on localhost), checking
   the DID, personas and the hosting account across the move.
