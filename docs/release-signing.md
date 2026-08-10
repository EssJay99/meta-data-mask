# Release signing and notarization

Status: runbook stub, 2026-08-10.

**Never commit production private keys, Apple notarization credentials, Windows
PFX files, or Linux packaging secrets to this repository.**

## Goals

- Users can verify that a release binary matches a published signature.
- Signing material lives in an HSM, CI secret store, or offline issuer machine.
- Placeholder license public keys used in development are clearly labeled and
  replaced before any production channel.
- CI signing hooks **skip** when secrets are absent and **never** set
  `claims_signed=true` without a successful platform verify.

## Required GitHub Actions secrets

Configure these only when you are ready to produce signed releases. Leaving them
unset is supported: `scripts/ci-sign-macos.sh` and `scripts/ci-sign-windows.ps1`
exit 0 with `claims_signed=false`.

### macOS (`scripts/ci-sign-macos.sh`)

| Secret | Purpose |
| --- | --- |
| `MDM_APPLE_SIGNING_IDENTITY` | Developer ID Application identity name for `codesign --sign` |
| `MDM_APPLE_API_KEY_ID` | App Store Connect API key id (notarization) |
| `MDM_APPLE_API_ISSUER_ID` | App Store Connect issuer id |
| `MDM_APPLE_API_PRIVATE_KEY` | `.p8` private key contents (never commit) |

After sign, the script runs `codesign --verify --deep --strict` and refuses
ad-hoc signatures. Verify failure → non-zero exit; never claim signed.

### Windows (`scripts/ci-sign-windows.ps1`)

| Secret | Purpose |
| --- | --- |
| `MDM_WINDOWS_PFX_BASE64` | Base64-encoded Authenticode PFX |
| `MDM_WINDOWS_PFX_PASSWORD` | PFX password |

After sign, the script requires `Get-AuthenticodeSignature` **Status=Valid**.

### Linux (future)

Detached minisign/GPG keys stay outside git; document the verifying public key
on the project site when a signed channel exists.

## macOS (manual / local)

1. Obtain a Developer ID Application certificate from Apple.
2. Store the signing identity name in CI as `MDM_APPLE_SIGNING_IDENTITY`
   (example only — do not invent values in-repo).
3. Build with Tauri on a macOS runner:
   `cd apps/desktop && npm run tauri -- build --bundles dmg`
4. Notarize the DMG/app with `notarytool` using App Store Connect API keys held
   outside git.
5. Staple the notarization ticket before publishing.

Hardened runtime and entitlements must stay minimal. Prefer denying broad
network client entitlements unless a release explicitly needs update checks.

## Windows

1. Obtain an Authenticode code-signing certificate (OV/EV per distribution
   policy).
2. Sign MSI/NSIS/EXE artifacts after `tauri build`.
3. Prefer timestamping so signatures remain verifiable after cert expiry.
4. Keep the PFX/password in CI secrets only.
5. Helper service install: plan with
   `scripts/helper-bootstrap-windows.ps1` (default `-DryRun`); live `-Apply`
   requires Administrator + `MDM_HELPER_ALLOW_LIVE_SERVICE=1`.

## Linux

1. Prefer distributing `.deb` / `.rpm` / AppImage with detached signatures
   (minisign or GPG) published alongside checksums.
2. Document the public verifying key on the project site; rotate with an
   overlapping validity window similar to license dual-key rotation.

## Package → sign artifact paths

Packaging scripts print concrete artifact paths and only invoke sign hooks when
secrets exist. They never claim signed without platform verify.

| Script | Default artifact | Override | Sign hook |
| --- | --- | --- | --- |
| `scripts/package-macos.sh` | `apps/desktop/src-tauri/target/release/bundle/macos/*.app` | `MDM_SIGN_ARTIFACT` | `scripts/ci-sign-macos.sh` |
| `scripts/package-windows.ps1` | `…/bundle/msi/*.msi` (else NSIS exe) | `MDM_SIGN_ARTIFACT` | `scripts/ci-sign-windows.ps1` |
| Helper binary | `target/release/metadata-mask-system-helper[.exe]` | pass path to sign hook | same hooks |

Flow:

1. Run package script (unsigned build).
2. If secrets are **unset** → print `claims_signed=false` and exit 0.
3. If secrets are **set** but artifact missing → package succeeds; sign skipped;
   `claims_signed=false`.
4. If secrets + artifact present → sign hook runs verify; failure exits non-zero
   and still must not be marketed as signed.

## License issuer keys (separate from code signing)

- Generate offline with `tools/license-keygen`.
- Ship **public** keys only into `apps/desktop/src-tauri/keys/`.
- Dual-key rotation: `MDM_LICENSE_PREVIOUS_PUBLIC_KEY_*` +
  `MDM_LICENSE_PREVIOUS_VALID_UNTIL_UNIX` (see `docs/licensing.md`).

## Verification checklist before a public channel

- [ ] Production license public key replaces the placeholder
- [ ] Code signature verifies on a clean machine
- [ ] Notarization / SmartScreen / distro signature path documented
- [ ] SBOM or dependency lockfiles published with the release
- [ ] No private keys in the git tree (`git grep` / secret scan)
- [ ] Helper `claimsSigned` is false for unsigned/dev builds; signed LaunchDaemon
      install refuses ad-hoc binaries (`scripts/helper-bootstrap-macos-signed.sh`)
- [ ] CI signing jobs skip cleanly when secrets are absent

## Helper binary (privileged OOP helper)

Treat the system helper like the main app for signing:

1. Build release: `cargo build -p metadata-mask-system-helper-service --release`
2. Sign with Developer ID Application (same identity family as the app).
3. Verify before install:
   `codesign --verify --deep --strict --verbose=2 target/release/metadata-mask-system-helper`
4. Plan first: `./scripts/helper-bootstrap-macos-signed.sh --dry-run <helper>`
5. Install only with explicit `--apply` as root — refuses verify failure / ad-hoc.
6. Lab path: `./scripts/helper-bootstrap-macos-dev.sh` defaults to `--dry-run`;
   pass `--apply` only when you intentionally want a LaunchAgent on that Mac.

Windows helper service: `scripts/helper-bootstrap-windows.ps1` +
`infra/windows/MetaDataMaskHelper.service.txt`. Report
`signingState=unknown` / `claimsSigned=false` until Authenticode Valid.
