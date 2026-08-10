# Meta Data Mask

A privacy-first desktop appliance that helps people understand and reduce
data harvesting across files, networks, browsers, devices, accounts, and
communications.

## Product model

- The local desktop app is a one-time purchase and remains usable forever.
- The app works with no VPN, any third-party VPN, or self-hosted WireGuard.
- The Meta Data Mask VPN is a separate, optional subscription.
- Local protection never expires when the VPN subscription ends.

## Repository

```text
apps/desktop/              Tauri desktop interface
apps/browser-companion/    MV3 companion (Chromium-first)
crates/blocklist/          Curated tracker DNS manifests + stub engine
crates/companion-protocol/ Strict native-messaging status protocol
crates/core/               Threat catalog and privacy score engine
crates/lan/                LAN Quiet guided status helpers
crates/leaks/              Local leak / VPN-interface observations
crates/license/            Offline-verifiable perpetual licenses
crates/scrub/              File metadata inspection and removal
crates/system-helper/      Authenticated helper protocol + Mask-managed VPN apply
crates/vpn/                WireGuard client scaffolding (no live tunnel)
services/api/              License issuance + optional VPN entitlement API
services/companion-host/   Browser native-messaging host
services/system-helper/    Out-of-process elevated helper binary
tools/license-keygen/      Offline Ed25519 issuer key tooling
infra/                     VPN lab + launchd helper templates
docs/                      Threat model and architecture decisions
```

See [Rust verification and pending native work](docs/rust-blocked.md).
See [Companion bridge](docs/companion-bridge.md) for extension status wiring.
See [perpetual licensing](docs/licensing.md), [VPN lab](docs/vpn-lab.md),
[no-logs policy](docs/no-logs.md), [out-of-process helper](docs/out-of-process-helper.md),
[packaging](docs/packaging.md), [release signing](docs/release-signing.md), and the
[system-helper guardrails](docs/system-helper.md).

Desktop sections: **Protection** (shields + optional VPN status), **Share Check**,
**Identity Coach**, and **Ownership** (offline perpetual license verification).

## Security boundary

Meta Data Mask provides legitimate privacy protections for people who do not
trust commercial harvesting or insecure government collection networks. It does
not hide itself from the operating system, bypass antivirus or device
management, or claim absolute anonymity against a determined nation-state.
See [the threat model](docs/threat-model.md) and [no-logs](docs/no-logs.md).

## Development

Prerequisites: stable Rust (1.85+), Node.js 22+, and platform dependencies required
by Tauri 2.

```bash
# Install Rust once (https://rustup.rs), then:
npm install
npm run check
cargo test --workspace
npm run dev
```

Rust is required for the native desktop shell and VPN/helper work. The Vite UI
can be developed with `npm run dev` before Rust is installed.

The project is in its foundation phase. Do not use it as a security control
until the relevant module is implemented, tested, and audited.

## License

This repository is licensed under the [MIT License](LICENSE).
It is free and open source for everyone.
