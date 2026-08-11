# Optional operator / lab tokens

Status: **not a product gate**. Meta Data Mask is MIT open source. Core local
shields require **no account, no signup, and no license key**.

This document describes optional Ed25519 signed-token tooling that may be useful
for lab operators or experiments. It must never be framed as required activation
for scrub, leak guard, tracker DNS, sensors, clipboard, LAN quiet, share check,
identity coach, or the browser companion.

## Product rules

- No Meta Data Mask user accounts.
- No anonymous account numbers for core protection.
- No subscription entitlement that disables local shields.
- No phone-home for license or account checks from the desktop product UX.
- VPN remains optional: bring-your-own, self-hosted, or a future operated
  network — never required for core features.

## Lab signed-token format (optional)

When operators experiment with signed tokens, envelopes look like:

```json
{
  "payload": "base64url-encoded canonical claims JSON",
  "signature": "base64url Ed25519 signature over payload bytes"
}
```

Claims may contain format version, opaque UUID, product id, issue time, device
allowance, and optional `kid`. No browsing history, IP address, or VPN choice.

Desktop product UI does **not** require pasting or activating these tokens.
`crates/license`, `tools/license-keygen`, and `services/api` issuance routes are
**lab/operator-only** surfaces.

## Dev / prod key separation (operators)

| Environment | Purpose | Private key location |
| --- | --- | --- |
| `dev` | Local experiments, CI fixtures | Operator workstation only |
| `prod` | Only if an operator later needs issuance | HSM / offline signer only |

Rules:

1. Never commit private keys, PEM material, or issuance tokens.
2. Desktop builds must not depend on private keys.
3. The desktop crate must not enable the license `issuance` Cargo feature.
4. Production-looking private key paths are refused by tooling unless
   `MDM_ALLOW_PROD_ISSUANCE=1` is set deliberately on an operator host.
5. Do not invent or check in a fake “production” private key.

### Generate lab/dev keys

```bash
cargo run -p metadata-mask-license-keygen -- generate --env dev --out /tmp/mdm-dev-keys
cargo run -p metadata-mask-license-keygen -- fingerprint \
  --public-key /tmp/mdm-dev-keys/license-dev-public.key
```

### Optional control API

`services/api` may expose lab routes such as `POST /v1/licenses/issue` when an
issuance token and signing key are configured. These routes are **not** part of
the end-user product and must not become an account system. Prefer leaving
issuance disabled.

## VPN entitlement

VPN status may track a local preference for future operated-network experiments.
That preference must never unlock or lock local shields. Bring-your-own
WireGuard is the default product path.
