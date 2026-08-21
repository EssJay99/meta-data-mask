# Rust verification / pending native work

Rust 1.97.1 was installed through the Homebrew `rustup` formula on 2026-08-09.
The full workspace and Tauri shell now compile.

Homebrew installs `rustup` keg-only. In a new shell, use
`export PATH="/opt/homebrew/opt/rustup/bin:$PATH"` (or add the equivalent to
your shell configuration manually). The project did not modify shell startup
files.

Verified commands:

```text
cargo fmt --all --check
cargo check --workspace --all-targets
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
npm run check
npm run build
npm run pack:companion
```

Remaining release / operations blockers:

- signed production blocklist verification (lab lists remain unsigned);
- obtain published Chromium extension IDs and register native-host manifests;
- code-sign/notarize macOS packages; produce signed Windows/Linux installers
  (runbooks: `docs/packaging.md`, `docs/release-signing.md`; scripts under
  `scripts/package-*`);
- live WireGuard tunnel bring-up on macOS via consented helper apply (protocol +
  state machine + pf kill-switch path exist; requires elevation + `wg-quick`;
  Linux gated live `wg-quick`/`nft` and Windows gated live netsh exist behind
  env flags — still require elevation + tools);
- production signed LaunchDaemon / Windows service install (plan + gated
  `--apply` / `-Apply` scaffolding and `claimsSigned` honesty exist; needs real
  Developer ID / Authenticode certs in CI secrets);
- Windows named-pipe OOP helper: cross-OS in-memory IPC tests +
  `windows-latest` CI job (`windows_named_pipe_hello_smoke`). Live WFP/WG stay
  gated off in CI; signing certs still absent for package→sign.
- elevated hosts-file / system DNS apply for Tracker DNS ships behind consent +
  `MDM_HELPER_ALLOW_LIVE_HOSTS=1` (local UDP filter on `127.0.0.1:5353` still the
  default non-elevated path — see `docs/tracker-dns.md`);
- retain guided/degraded states for native sensor APIs and data-broker tasks.

Done for Tracker DNS foundation:

- `crates/dns-filter` local sinkhole / forwarder with tests;
- desktop Start/Stop local filter + consented hosts sinkhole plan/apply/rollback;
- Leak Guard resolver / hosts / local-filter inspection without third-party
  IP phone-home.
