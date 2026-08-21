# Meta Data Mask

A privacy-first desktop appliance that helps people understand and reduce
data harvesting across files, networks, browsers, devices, and
communications.

## Product model

- **MIT open source** — free for everyone. No signup, no accounts, no anonymous
  account numbers, and no license key to unlock core protection.
- Local shields (scrub, leak guard, tracker DNS, sensors, clipboard, LAN quiet,
  share check, identity coach, browser companion) work fully offline on your
  machine.
- The app works with **no VPN**, any third-party VPN, or self-hosted WireGuard.
- Any future operated VPN network is optional and **never gates** local
  protection. There is no subscription entitlement lock-in for core features.
- Honest privacy: no phone-home for accounts or entitlements.

## Repository

```text
apps/desktop/              Tauri desktop interface
apps/browser-companion/    MV3 companion (Chromium-first)
crates/blocklist/          Curated tracker DNS manifests + hosts sinkhole plans (+ Ed25519 verify)
crates/dns-filter/         Local UDP DNS sinkhole / forwarder (Tracker DNS)
crates/companion-protocol/ Strict native-messaging status protocol
crates/core/               Threat catalog and privacy score engine
crates/lan/                LAN Quiet guided status helpers
crates/leaks/              Local leak / resolver / VPN-interface observations
crates/license/            Optional operator/lab signed-token tooling (not a product gate)
crates/scrub/              File metadata inspection and removal
crates/system-helper/      Authenticated helper protocol + Mask-managed VPN apply
crates/vpn/                WireGuard client scaffolding (no fake connected state)
services/api/              Optional lab control-plane stubs (not required for the app)
services/companion-host/   Browser native-messaging host
services/system-helper/    Out-of-process elevated helper binary
tools/license-keygen/      Offline Ed25519 tooling for lab operators only
infra/                     VPN lab + launchd helper templates
docs/                      Threat model and architecture decisions
```

See [Rust verification and pending native work](docs/rust-blocked.md).
See [Tracker DNS](docs/tracker-dns.md) for local filter / hosts sinkhole behavior
and [Blocklist signing](docs/blocklist-signing.md) for Ed25519 offline verify.
See [Companion bridge](docs/companion-bridge.md) for extension status wiring.
See [optional operator tokens](docs/licensing.md), [VPN lab](docs/vpn-lab.md),
[no-logs policy](docs/no-logs.md), [out-of-process helper](docs/out-of-process-helper.md),
[packaging](docs/packaging.md), [release signing](docs/release-signing.md), and the
[system-helper guardrails](docs/system-helper.md).

Desktop sections: **Protection** (shields + optional BYO VPN), **Share Check**,
**Identity Coach**, and **About** (MIT · no accounts).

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
