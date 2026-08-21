# Blocklist signing

Meta Data Mask ships a curated Tracker DNS blocklist. Production manifests
**should** be Ed25519-signed offline. Lab embeds may remain unsigned and report
`signature_verified: false` honestly.

There are **no accounts**. Verification is local and offline.

## Canonical payload

Issuers sign compact JSON bytes of:

| Field | Notes |
| --- | --- |
| `version` | Manifest schema version |
| `name` | List name |
| `generated_at_unix` | Unix timestamp |
| `key_id` | Public-key fingerprint (`aa:bb:…`, first 8 SHA-256 bytes) |
| `entries` | Sorted by normalized domain before serialize |

The `signature` field is **excluded** from the signing input (detached-style
embedded signature). Algorithm: Ed25519. Encoding: base64 URL-safe without
padding (same as the license tooling).

This matches common practice of signing deterministic JSON bytes with `key_id`
bound into the payload so the verifier cannot swap keys after the fact.

## Runtime policy

| Situation | Result |
| --- | --- |
| No `signature` | Load OK, `signature_verified: false` (lab) |
| Signature present + `MDM_BLOCKLIST_PUBLIC_KEY` verifies | Load OK, `signature_verified: true` |
| Signature present + wrong/missing trust | **Reject** (`InvalidSignature` / `MissingTrust` / `UnknownKeyId`) |
| Tampered entries after sign | **Reject** |
| `MDM_BLOCKLIST_REQUIRE_SIGNATURE=1` and unsigned | **Reject** |

Set the trusted public key (64 hex chars, optional separators):

```bash
export MDM_BLOCKLIST_PUBLIC_KEY="$(xxd -p -c 256 path/to/blocklist-lab-public.key)"
```

## Offline tool

```bash
cargo run -p metadata-mask-blocklist-sign -- generate --out ./secrets/blocklist --env lab
cargo run -p metadata-mask-blocklist-sign -- sign \
  --private-key ./secrets/blocklist/blocklist-lab-private.key \
  --manifest crates/blocklist/data/blocklist.v1.json \
  --out /tmp/blocklist.signed.json
cargo run -p metadata-mask-blocklist-sign -- verify \
  --public-key ./secrets/blocklist/blocklist-lab-public.key \
  --manifest /tmp/blocklist.signed.json
```

Never commit private keys. Prefer an HSM or air-gapped machine for prod.
