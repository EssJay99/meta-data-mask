# Architecture

## Principles

1. **Local first:** user activity remains on the device by default.
2. **Least privilege:** the UI is unprivileged; a narrow helper owns only the
   OS operations that require elevation.
3. **VPN agnostic:** local shields work with no VPN or any vendor's VPN.
4. **Fail honestly:** unknown and degraded are not rendered as protected.
5. **Data minimization:** do not create telemetry that then needs protection.
6. **No accounts:** core protection never requires signup, login, license keys,
   or subscription entitlement. Optional VPN is bring-your-own / self-host first.
7. **Replaceable network:** any future operated VPN is optional and never gates
   local shields.

## Components

```mermaid
flowchart LR
  UI[Tauri UI] --> Core[Core Engine]
  Core --> Catalog[Threat Catalog]
  Core --> Scrub[Scrub Engine]
  Core --> Helper[Privileged Helper]
  Core --> Extension[Browser Companion]
  Helper --> DNS[Local DNS Shield]
  Helper --> Firewall[Firewall and Tunnel]
  Firewall --> AnyVPN[Any VPN / BYO WireGuard]
  Firewall -.-> OptVPN[Optional operated VPN]
```

## Trust boundaries

- The WebView renders state but never directly performs privileged actions.
- All Tauri commands validate paths, sizes, and enum values in Rust.
- The privileged helper uses an authenticated local IPC protocol and an explicit
  allowlist of operations. It never accepts shell text.
- Browser companion communication uses native messaging with a fixed schema.
- Update and blocklist signatures use separate keys to limit blast radius.
- Optional lab control-plane stubs cannot remotely enable shields or inspect
  local activity, and are not required to run the desktop app.

## Privacy score

The score is a view over explicit shield observations, not a promise of
anonymity. Every observation has one of:

- `protected`: the property was verified;
- `attention`: a risk was detected;
- `unavailable`: unsupported or permission denied;
- `unknown`: not measured;
- `not_applicable`: outside the current device/context.

Unknown and unavailable states contribute no protection credit. Limits are
shown separately and never lower a user into fear-driven dark patterns.

## Storage

- Settings: OS-protected application directory, schema-versioned.
- Activity: no browsing history or per-domain event history by default.
  See `docs/no-logs.md`.
- Diagnostics: bounded local ring buffer with redaction and user-controlled
  export only; never an automatic phone-home. No secrets, file names, domains,
  IPs, or peer keys in exported diagnostics.
- VPN: optional WireGuard profiles reference keychain/path ids; private keys
  are never inlined into rendered lab configs.
- Accounts / license gates: none in the product path.

## Update model

- Application releases are code-signed and reproducible.
- Threat/block lists are signed, versioned data manifests.
- Rollback is supported for bad manifests.
- A stale list is displayed as stale; it never disables unrelated shields.
