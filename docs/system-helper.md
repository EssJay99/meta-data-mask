# Privileged DNS / LAN / VPN helper

`metadata-mask-system-helper` defines an authenticated local protocol for:

- DNS/LAN **inspect** and **plan** operations (non-mutating);
- Mask-managed WireGuard **plan → consent → apply → teardown**;
- Mask-managed **kill switch** apply with **fail-closed** on tunnel drop;
- **Out-of-process** Unix-socket / Windows-service bootstrap (see
  `docs/out-of-process-helper.md`).

## Guardrails

- protocol version `2`;
- 32-byte per-session token compared without early exit;
- serde `deny_unknown_fields`;
- enum-only operation allowlist — no shell text or arbitrary command strings from UI;
- mutating ops require an explicit `ConsentReceipt` (`user_confirmed` + acknowledged summary);
- kill switch / Mask apply refuse `mask_managed: false` (BYO/third-party stay external);
- connected/protected is claimed **only** after the backend verifies a tunnel interface;
- `claimsSigned` is true **only** after codesign / Authenticode verification;
- dedicated background drop watcher fail-closes when kill switch is active (Mask-managed only);
- Linux/Windows live mutation stays behind explicit env flags; without elevation, apply is honestly unavailable;
- bootstrap scripts default to dry-run / plan-only; host mutation requires explicit `--apply` / `-Apply`.

## Tunnel lifecycle

`idle → planned → applying → connected[+kill_switch] → (fail_closed | teardown → idle)`

- **Fail-closed:** if kill switch is active and the tunnel drops, egress stays blocked until
  reconnect or consented disable/teardown. UI must not report “connected”.
- **Teardown / disable:** reversible uninstall path for Mask-owned rules and interface.

## Planned flow

1. Desktop probes for the out-of-process helper socket (honest missing/unreachable).
2. If installed, requests go over length-prefixed JSON IPC; otherwise in-process fallback.
3. User imports a Mask-managed profile (`PrivateKeyRef` only) and prepares a connection plan.
4. User checks explicit consent; Tauri calls `apply_vpn_connection`.
5. Helper applies only when elevated and platform tools/flags allow (macOS `wg-quick`/`pfctl`;
   Linux `MDM_HELPER_ALLOW_LIVE_WG` / `MDM_HELPER_ALLOW_LIVE_NFT`; Windows
   `MDM_HELPER_ALLOW_LIVE_WFP` / `MDM_HELPER_ALLOW_LIVE_SERVICE`).
6. Status cross-checks OS tunnel interfaces before `claims_connected`.
7. On successful kill-switch apply, a dedicated background watcher polls for drops;
   status refresh still reconciles as backup.

## Bootstrap

| Path | Script / API | Claims signed? |
| --- | --- | --- |
| macOS unsigned/dev | `helper-bootstrap-macos-dev.sh` (default `--dry-run`) | Never |
| macOS signed LaunchDaemon | `helper-bootstrap-macos-signed.sh` (`--apply` as root) | Only after `codesign --verify` |
| Windows unsigned/dev service | `helper-bootstrap-windows.ps1` / `windows_unsigned_dev` | Never |
| Windows signed service | `windows_signed_ready` + Authenticode Valid | Only after Valid |

See `docs/release-signing.md` for CI secrets and certificate handling. Never commit production keys.

## Environment (lab only)

| Variable | Meaning |
| --- | --- |
| `MDM_HELPER_ELEVATED=1` | Treat helper as elevated for lab bring-up |
| `MDM_HELPER_RUNTIME_DIR` | Override runtime conf directory |
| `MDM_HELPER_SOCKET` | Override Unix socket / pipe path |
| `MDM_HELPER_BIN` | Helper binary path for bootstrap planning |
| `MDM_HELPER_ALLOW_LIVE_WG=1` | Allow live `wg-quick` on Linux (off by default) |
| `MDM_HELPER_ALLOW_LIVE_NFT=1` | Allow live `nft -f` on Linux (off by default) |
| `MDM_HELPER_ALLOW_LIVE_WFP=1` | Allow live Mask-named netsh rules on Windows (off by default) |
| `MDM_HELPER_ALLOW_LIVE_SERVICE=1` | Allow live Windows SCM service create (off by default) |
| `MDM_HELPER_ALLOW_LIVE_HOSTS=1` | Allow live Mask-marked hosts sinkhole apply/rollback (off by default) |
| `MDM_HELPER_ALLOW_LIVE_RESOLVER=1` | Allow live OS DNS → 127.0.0.1 apply/rollback (off by default) |

Never commit WireGuard private keys. Ship only a **code-signed** helper binary with the
LaunchDaemon (or Windows service) installer for production.

## Explicit non-goals

- MDM / AV / EDR bypass
- rootkits or process hiding
- silent DNS/routing changes without consent
- kill-switch ownership of third-party VPNs
