# No-logs and data minimization

Status: product policy + control-plane encoding, 2026-08-10.

Meta Data Mask exists because individuals have a right to privacy that commercial
and government collection systems routinely ignore. This document is the
falsifiable promise: what must **never** be stored, what may be stored only for
issuance, and how to verify the claim.

## Product stance

- Local shields must work offline with **no VPN**, **any third-party VPN**, or
  Mask’s optional VPN.
- Protection claims are only allowed when a measurable check can fail.
- Unknown is never rendered as protected.
- Distrust of breached or insecure government networks is treated as a
  legitimate user constraint, not theater. We still do **not** claim
  invisibility to a determined nation-state adversary.

## NEVER stored (control API + product default)

Encoded at `GET /v1/privacy` as `neverStored`:

- source IP / destination IP
- DNS queries
- browsing history / visited URLs
- file paths or contents / scrubbed metadata residues
- companion browsing activity
- VPN traffic payloads / tunnel packet logs
- device fingerprints collected for marketing
- email, phone, payment instrument, government ID, precise location

License issuance (when enabled) may store only:

- `license_id`, `product`, `issued_at_unix`, `device_limit`, `kid`

Issuance rejects unknown JSON fields so identity payloads cannot be smuggled in.

## Client defaults that enforce minimization

| Surface | Behavior |
| --- | --- |
| Desktop license | Offline Ed25519 verify; no recurring phone-home |
| Desktop UI | No `fetch` to remote analytics/crash vendors |
| Companion protocol | Deny-unknown fields; no remote activity upload |
| Leak guard | Local interface inspection only |
| VPN crate | Plans only; no automatic routing; no private-key inline storage |
| API logging | Default `tower_http=warn`; no request-body logging |

## How to falsify this claim

1. Search the client for telemetry SDKs (Sentry, Segment, etc.) — product code
   must not ship them.
2. Hit `GET /v1/privacy` and compare `neverStored` to server persistence code.
3. Activate a license offline with networking disabled; local features must still
   verify.
4. Import a WireGuard profile; confirm no private key bytes are written into the
   rendered conf or plan output.
5. Confirm privacy score credit is never granted for `unknown` observations.

## Honest limits

- A VPN moves who sees network metadata; it does not erase metadata.
- Endpoint compromise, identified logins, and physical seizure remain Limits.
- Mask will not build rootkits, AV/EDR/MDM bypass, or anti-forensics malware.
