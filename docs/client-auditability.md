# Client auditability

Status: design notes, 2026-08-11.

Trust claims must be falsifiable by a technical user without “trust us”
marketing. Prefer reproducible builds and readable privilege boundaries.

## What “auditable” means here

1. **Source available** (MIT) for desktop crates, companion, helper protocol, and
   optional lab API stubs in this repository.
2. **No accounts / no product license gate** for core local shields
   (`docs/licensing.md` documents optional operator tooling only).
3. **No silent privilege:** tunnel/DNS/LAN apply paths must remain plan-only
   until an elevated helper with explicit consent exists.
4. **Honest states:** `protected` / `attention` / `unavailable` / `unknown` /
   `not_applicable` — unknown never credits the privacy score.
5. **VPN-agnostic:** local shields must not require Mask-operated VPN.

## Falsifiable product claims (current)

| Claim | How to check |
| --- | --- |
| No activity telemetry by default | Grep product sources for analytics SDKs; CSP `connect-src` limited to IPC |
| No account / license gate for shields | UI has About (MIT), not Ownership activation; scrub/leak/tracker cmds have no license check |
| Never mark unknown as protected | `crates/core` score tests; UI tone mapping |
| Kill switch only for Mask-managed | `crates/vpn` tests; BYO import forces external management |
| Connection does not apply yet | `ConnectionPlan.applies_changes == false` until consented helper apply |
| Consented apply only | Mutating helper ops require `ConsentReceipt`; BYO rejected |
| Connected requires verification | `claims_connected` only after helper verify + OS interface check |
| Fail-closed on drop | Kill-switch active + tunnel drop → `fail_closed`, not connected |
| Private keys not inlined | Parser rejects `PrivateKey =`; requires `PrivateKeyRef` |
| Lab API minimization (optional) | `GET /v1/privacy` `neverStored` vs any lab store fields |

## Reproducible packaging intent

- Build OS-native installers on matching runners (macOS/Windows/Linux).
- Pin toolchain versions in CI; record `rustc --version` and npm lockfile.
- Sign with organization-held certificates outside the repo (see
  `docs/release-signing.md`).
- Never commit production private keys, notarization credentials, or lab peer
  private keys.

## Non-claims (do not market)

- Absolute invisibility to nation-state bulk or targeted collection.
- Protection after device compromise or identified third-party account login.
- Kill-switch protection for third-party VPN tunnels Mask does not manage.
