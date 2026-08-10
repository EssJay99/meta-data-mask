# Perpetual app licensing

## Separation of products

- **Meta Data Mask app:** one-time perpetual license. Local features remain
  available after offline verification.
- **Meta Data Mask VPN:** separate optional subscription entitlement. It is not
  encoded into the perpetual app license and cannot disable local features.

## Signed license format

The app accepts a JSON envelope:

```json
{
  "payload": "base64url-encoded canonical claims JSON",
  "signature": "base64url Ed25519 signature over payload bytes"
}
```

Claims contain only:

- format version;
- opaque license UUID;
- product ID (`metadata-mask`);
- issue timestamp;
- device allowance;
- optional `kid` (issuer key id; prefer the short public-key fingerprint).

No browsing history, IP address, installed-app inventory, or VPN choice is
included. The Tauri app verifies the signature against a build-selected trust
set (current public key, plus an optional previous public key during a rotation
window) and stores the signed envelope with private file permissions.
Verification does not require a network request.

## Dev / prod key separation

| Environment | Purpose | Private key location |
| --- | --- | --- |
| `dev` | Local issuance, CI fixtures, QA | Operator workstation only |
| `prod` | Customer fulfillment | HSM / offline signer only |

Rules:

1. Never commit private keys, PEM material, or issuance tokens.
2. Desktop builds embed **public keys only**.
3. The desktop crate must not enable the license `issuance` Cargo feature.
4. Production-looking private key paths are refused by tooling unless
   `MDM_ALLOW_PROD_ISSUANCE=1` is set deliberately on a fulfillment host.
5. Dev and prod public keys must have distinct fingerprints.
6. Do not invent or check in a fake “production” private key. Generate real keys
   offline when you are ready to issue customer licenses.

### Offline production key generation

On an offline or HSM-backed operator machine (outside this repository):

```bash
# 1) Generate the production issuer keypair. Private key stays offline.
cargo run -p metadata-mask-license-keygen -- generate --env prod --out /secure/mdm-keys/prod

# 2) Confirm the fingerprint that will appear as kid in issued licenses.
cargo run -p metadata-mask-license-keygen -- fingerprint \
  --public-key /secure/mdm-keys/prod/license-prod-public.key

# 3) Copy ONLY the public key into the desktop build inputs.
cp /secure/mdm-keys/prod/license-prod-public.key \
  apps/desktop/src-tauri/keys/license-public.key

# 4) Build/release with the public key selected (path or hex). Never export the
#    private key into CI, Docker images, or desktop artifacts.
export MDM_LICENSE_PUBLIC_KEY_PATH=/secure/mdm-keys/prod/license-prod-public.key
export MDM_LICENSE_KEY_ENV=prod
```

Keep `/secure/mdm-keys/prod/license-prod-private.key` in an HSM or offline vault.
This repository must never receive that file.

### Generate lab/dev keys

```bash
cargo run -p metadata-mask-license-keygen -- generate --env dev --out /secure/mdm-keys/dev
cargo run -p metadata-mask-license-keygen -- issue-dev \
  --private-key /secure/mdm-keys/dev/license-dev-private.key
```

### Select public keys at build time

Priority for the **current** key in `apps/desktop/src-tauri/build.rs`:

1. `MDM_LICENSE_PUBLIC_KEY_HEX` — 64 hex chars (optional separators allowed);
2. `MDM_LICENSE_PUBLIC_KEY_PATH` — path to a 32-byte raw public key;
3. fallback `apps/desktop/src-tauri/keys/license-public.key`.

Optional dual-key rotation window (previous issuer still accepted):

1. `MDM_LICENSE_PREVIOUS_PUBLIC_KEY_HEX` **or**
   `MDM_LICENSE_PREVIOUS_PUBLIC_KEY_PATH`;
2. `MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX` — inclusive unix timestamp; required
   whenever a previous key is set.

Optional label: `MDM_LICENSE_KEY_ENV=dev|prod` (logged with the fingerprint).
The private signing key is never read by the desktop build.

Example rotation build:

```bash
export MDM_LICENSE_PUBLIC_KEY_PATH=/secure/mdm-keys/prod/license-prod-public.key
export MDM_LICENSE_PREVIOUS_PUBLIC_KEY_PATH=/secure/mdm-keys/prod/license-prod-previous-public.key
export MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX=1798761600   # inclusive end of window
export MDM_LICENSE_KEY_ENV=prod
cargo build -p metadata-mask-desktop
```

## Privacy-minimized issuance API

`services/api` exposes:

- `POST /v1/licenses/issue` — issues a signed perpetual app license when
  `MDM_ISSUANCE_PRIVATE_KEY_PATH` and `MDM_ISSUANCE_TOKEN` are configured;
- `POST /v1/licenses/activate` — reserved stub for future device-count checks;
- `GET|POST /v1/vpn/entitlement` — separate VPN subscription stub.

Issuance stores only:

- `license_id`
- `product`
- `issued_at_unix`
- `device_limit`
- `kid` (fingerprint of the issuing public key)

It rejects unknown JSON fields and does not accept browsing, location, IP
logging payloads, or VPN profile data. Authorization uses the
`x-mdm-issuance-token` header. Lab storage is in-memory. Newly issued licenses
include `kid` so verifiers can prefer the matching trust entry during rotation.

```bash
export MDM_ISSUANCE_PRIVATE_KEY_PATH=/secure/mdm-keys/dev/license-dev-private.key
export MDM_ISSUANCE_TOKEN='replace-with-long-random-token'
cargo run -p metadata-mask-api
```

## Offline verify semantics

1. User pastes the signed envelope into **Ownership**.
2. App verifies Ed25519 signature against the trust set:
   - current public key always;
   - previous public key only while `now <= PREVIOUS_VALID_UNTIL_UNIX`.
3. If claims include `kid`, it must match a trusted key id; unknown kids fail.
4. App checks product id / version / device_limit > 0.
5. On success, the envelope is stored locally with mode `0600` on Unix.
6. Later launches re-verify the stored envelope offline with the same trust set.
7. Removing a license deletes only the local copy.
8. Network outages never brick already-verified local features.
9. VPN subscription state cannot revoke perpetual local shields.

## Key rotation

1. Generate a new prod keypair offline; publish its fingerprint.
2. Ship an app release that sets:
   - current = new public key;
   - previous = old public key;
   - `MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX` = end of dual-verify window.
3. Issue new purchases with the new key only (`kid` = new fingerprint).
4. Historical licenses signed by the previous key continue to verify until the
   inclusive window end.
5. After the window, rebuild without previous-key env vars (or with an expired
   timestamp only for transitional diagnostics). Previous-key signatures then
   fail with `RotationWindowExpired`.
6. Record fingerprints and dates in an operator runbook outside this repo.

## Compromise response

If a private issuer key is exposed:

1. Stop issuance immediately; rotate fulfillment tokens.
2. Publish the compromised fingerprint and the replacement fingerprint.
3. Prefer a **short or already-expired** previous-key window for the
   compromised key; re-issue customers under the new key.
4. Treat newly issued licenses after the exposure window as untrusted until
   inventory is complete.
5. Do **not** remotely disable already-verified local features as a blunt
   response—coordinate transparent customer communication instead.
6. Audit fulfillment hosts and CI for accidental key material in logs/artifacts.
7. VPN subscription credentials are separate; rotate them independently.

## Current placeholder

`apps/desktop/src-tauri/keys/license-public.key` is a public-only placeholder
for architecture validation. Replace it with a real prod public key before
customer issuance. The matching private key must never enter this repository.
