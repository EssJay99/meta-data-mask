# Out-of-process helper

Status: scaffolding, 2026-08-10.

The desktop app prefers an **out-of-process helper** for elevated Mask-managed
tunnel / kill-switch apply. If the helper is missing or unreachable, UI shows
honest `missing` / `unreachable` states and may fall back to an **in-process**
session for planning only.

**Never claim the helper is signed unless platform signature verification
succeeds.** Unsigned/dev helpers report `claimsSigned=false`.

## Components

| Piece | Path |
| --- | --- |
| Protocol + IPC framing | `crates/system-helper` (`ipc.rs`) |
| Shared IPC session server | `crates/system-helper/src/server.rs` |
| Windows named-pipe transport | `crates/system-helper/src/windows_pipe.rs` (live on Windows only) |
| Bootstrap / signing inspect | `crates/system-helper/src/bootstrap.rs` |
| Background drop watcher | `crates/system-helper/src/watcher.rs` |
| Helper binary | `services/system-helper` → `metadata-mask-system-helper` |
| macOS LaunchDaemon template | `infra/launchd/privacy.metadatamask.helper.plist` |
| Dev LaunchAgent template | `infra/launchd/privacy.metadatamask.helper.dev.plist` |
| Windows service unit scaffold | `infra/windows/MetaDataMaskHelper.service.txt` |
| Unsigned/dev bootstrap (macOS) | `scripts/helper-bootstrap-macos-dev.sh` |
| Signed-ready bootstrap (macOS) | `scripts/helper-bootstrap-macos-signed.sh` |
| Windows service bootstrap | `scripts/helper-bootstrap-windows.ps1` |
| Dry-run verifier (macOS) | `scripts/verify-helper-bootstrap-dry-run.sh` |

## Socket / pipe

Default system endpoint (Unix): `/var/run/metadata-mask/helper.sock`  
Dev (macOS): `~/Library/Application Support/Meta Data Mask/helper.sock`  
Windows named pipe: `\\.\pipe\metadata-mask-helper`  
Override: `MDM_HELPER_SOCKET`

On Windows the desktop prefers the named-pipe OOP helper when the service is
listening (`presence=installed`); otherwise honest `missing` / `unreachable`
and in-process planning fallback. The named-pipe listener uses the same
session-token + consent rules as the Unix-socket helper. Live listen/connect
code is Windows-only; other targets compile stubs that report unavailable.

CI: `windows-latest` runs `windows_named_pipe_hello_smoke` and
`scripts/ci-windows-helper-smoke.ps1` with live WFP/WG/service flags forced
off. Cross-OS in-memory IPC hello tests live in `server.rs`. Never claims
signed in these smokes.

Framing: little-endian u32 length + JSON `IpcEnvelope` (hello / request / response / error).
No private key bytes on the wire — only `PrivateKeyRef` paths.

## Install / bootstrap (macOS)

Scripts **default to `--dry-run`** (plan-only). They do **not** install
LaunchAgents/Daemons unless you pass `--apply` intentionally.

### Unsigned / lab (`unsigned_dev`)

1. `./scripts/helper-bootstrap-macos-dev.sh --dry-run` (safe; default)
2. Or ask the app for `helper_bootstrap_plan` with `mode=unsigned_dev`
   (`appliesChanges=false`).
3. Only when you mean to mutate this Mac:
   `./scripts/helper-bootstrap-macos-dev.sh --apply`
4. `claimsSigned` stays **false**; do not market as signed.

### Signed-ready (`signed_ready`)

1. Build a release helper binary.
2. Code-sign with Developer ID Application (see `docs/release-signing.md`).
3. `./scripts/helper-bootstrap-macos-signed.sh --dry-run /path/to/helper`
4. Verify: `codesign --verify --deep --strict --verbose=2 <helper>`
5. `sudo ./scripts/helper-bootstrap-macos-signed.sh --apply /path/to/signed/helper`
6. Script **refuses** ad-hoc / unsigned binaries and never invents certificates.
7. `claimsSigned=true` only after verification succeeds.

## Install / bootstrap (Windows)

Same consent / elevation honesty as macOS:

1. Plan: `pwsh ./scripts/helper-bootstrap-windows.ps1 -DryRun`
   (or `helper_bootstrap_plan` modes `windows_unsigned_dev` /
   `windows_signed_ready`; Rust `applies_changes=false`).
2. Live SCM create requires Administrator + `MDM_HELPER_ALLOW_LIVE_SERVICE=1`
   + `-Apply`.
3. Without elevation: honest unavailable (local shields still work).
4. Signed path refuses install unless Authenticode **Valid**; never claim signed
   otherwise.

## Auto fail-closed watcher

A **dedicated background thread** starts when a Mask-managed kill switch is
successfully applied. It polls Mask tunnel liveness and, on drop, acknowledges
fail-closed via the helper. Status refresh still reconciles as a backup.
Without an active kill switch, the watcher does not auto-mutate. BYO/external
tunnels are never owned.

## Linux / Windows foundations (behind OOP helper)

- **Linux:** gated live `wg-quick` (`MDM_HELPER_ALLOW_LIVE_WG=1`) and gated live
  `nft -f` (`MDM_HELPER_ALLOW_LIVE_NFT=1`); both require elevation. Without
  elevation, apply reports honest unavailable.
- **Windows:** WFP/plan files by default; Mask-named live netsh rules only when
  elevated and `MDM_HELPER_ALLOW_LIVE_WFP=1`. Service install scaffolding is
  plan-first (`MDM_HELPER_ALLOW_LIVE_SERVICE=1` for gated live). Tunnel bring-up
  still does not claim connected without interface verification.

## Honest install status fields

`helper_install_status` / VPN status expose:

- `presence`: `installed` | `missing` | `unreachable`
- `helperTransport`: `out_of_process` | `in_process_fallback`
- `claimsSigned`: **true only** after codesign / Authenticode verification
- `signingState`: `signed` | `unsigned_dev` | `unknown` | `missing`
- `dropWatcherRunning`: dedicated KS drop watcher thread active
- bootstrap plans: `appliesChanges` is always `false` for plan helpers
