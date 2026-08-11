# No-logs and data minimization

Status: product policy + optional lab control-plane notes, 2026-08-11.

Meta Data Mask exists because individuals have a right to privacy that commercial
and government collection systems routinely ignore. This document is the
falsifiable promise: what must **never** be stored, and how to verify the claim.

## Product stance

- **No accounts.** Core shields work without signup, login, anonymous account
  numbers, license activation, or subscription entitlement.
- Local shields must work offline with **no VPN**, **any third-party VPN**, or
  an optional self-hosted / future operated WireGuard path.
- Protection claims are only allowed when a measurable check can fail.
- Unknown is never rendered as protected.
- Distrust of breached or insecure government networks is treated as a
  legitimate user constraint, not theater. We still do **not** claim
  invisibility to a determined nation-state adversary.
- Honest privacy: no phone-home for accounts or entitlements.

## NEVER stored (product default + optional lab API)

When a lab control API is enabled, `GET /v1/privacy` encodes `neverStored`:

- source IP / destination IP
- DNS queries
- browsing history / visited URLs
- file paths or contents / scrubbed metadata residues
- companion browsing activity
- VPN traffic payloads / tunnel packet logs
- device fingerprints collected for marketing
- email, phone, payment instrument, government ID, precise location
- user accounts / credentials for Meta Data Mask itself (there are none)

Optional lab issuance (when an operator deliberately enables it) may store only
opaque token metadata such as `license_id`, `product`, `issued_at_unix`,
`device_limit`, `kid`. That path is **not** part of the end-user product.

## Client defaults that enforce minimization

| Surface | Behavior |
| --- | --- |
| Desktop product UX | No signup, no license activation, no entitlement phone-home |
| Desktop UI | No `fetch` to remote analytics/crash vendors |
| Companion protocol | Deny-unknown fields; no remote activity upload |
| Leak guard | Local interface inspection only |
| VPN crate | Plans only until consented apply; no private-key inline storage |
| Lab API logging | Default `tower_http=warn`; no request-body logging |

## How to falsify this claim

1. Search the client for telemetry SDKs (Sentry, Segment, etc.) — product code
   must not ship them.
2. Confirm the desktop UI has no account/login/license-activation path for core
   shields.
3. If a lab API is running, hit `GET /v1/privacy` and compare `neverStored` to
   server persistence code.
4. Import a WireGuard profile; confirm no private key bytes are written into the
   rendered conf or plan output.
5. Confirm privacy score credit is never granted for `unknown` observations.

## Honest limits

- A VPN moves who sees network metadata; it does not erase metadata.
- Endpoint compromise, identified third-party logins, and physical seizure remain Limits.
- Mask will not build rootkits, AV/EDR/MDM bypass, or anti-forensics malware.
