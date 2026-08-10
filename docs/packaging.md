# Packaging

Status: runbook foundation, 2026-08-10.

Build installers on the **same OS family** as the target. Cross-OS Tauri
bundles are not supported here.

## Prerequisites

- Rust stable (see `docs/rust-blocked.md` for Homebrew rustup PATH notes)
- Node.js 22+
- Platform Tauri dependencies
- For signed releases: certificates documented in `docs/release-signing.md`
  (never stored in this repository)

## Scripts

```bash
# From repository root
./scripts/package-macos.sh          # .app / .dmg via tauri build
./scripts/package-linux.sh          # deb/appimage (or host defaults)
# On Windows (PowerShell):
./scripts/package-windows.ps1
```

Each script:

1. refuses to invent or embed production private keys;
2. runs `npm run build` for the frontend;
3. invokes `cargo tauri build` inside `apps/desktop`;
4. prints the expected bundle output directory.

## Local unsigned developer builds

Unsigned builds are fine for lab verification. Do not distribute them as
“official” releases. The UI and docs must not claim code-signing that did not
happen.

## VPN lab client packaging note

WireGuard lab profiles are imported by the desktop VPN panel. Packaging does
not embed peer private keys. Use `PrivateKeyRef` paths outside the repo.
