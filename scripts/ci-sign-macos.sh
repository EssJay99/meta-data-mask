#!/usr/bin/env bash
# Conditional macOS codesign / notarization hook for CI.
# If required secrets are missing, skips cleanly and never claims signed.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

need_skip() {
  local missing=()
  [[ -z "${MDM_APPLE_SIGNING_IDENTITY:-}" ]] && missing+=("MDM_APPLE_SIGNING_IDENTITY")
  [[ -z "${MDM_APPLE_API_KEY_ID:-}" ]] && missing+=("MDM_APPLE_API_KEY_ID")
  [[ -z "${MDM_APPLE_API_ISSUER_ID:-}" ]] && missing+=("MDM_APPLE_API_ISSUER_ID")
  [[ -z "${MDM_APPLE_API_PRIVATE_KEY:-}" ]] && missing+=("MDM_APPLE_API_PRIVATE_KEY")
  if ((${#missing[@]} > 0)); then
    echo "ci-sign-macos: SKIP — secrets not configured: ${missing[*]}"
    echo "claims_signed=false (no verify performed)."
    echo "See docs/release-signing.md for required GitHub Actions secrets."
    exit 0
  fi
}

need_skip

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "ci-sign-macos: SKIP — not running on macOS."
  echo "claims_signed=false"
  exit 0
fi

ARTIFACT="${1:-}"
if [[ -z "$ARTIFACT" ]]; then
  echo "Usage: ci-sign-macos.sh /path/to/artifact.app-or-bin" >&2
  exit 2
fi
if [[ ! -e "$ARTIFACT" ]]; then
  echo "ci-sign-macos: artifact missing: $ARTIFACT" >&2
  exit 1
fi

echo "ci-sign-macos: signing with identity from MDM_APPLE_SIGNING_IDENTITY…"
codesign --force --options runtime --sign "$MDM_APPLE_SIGNING_IDENTITY" --timestamp "$ARTIFACT"

echo "ci-sign-macos: verifying…"
if ! codesign --verify --deep --strict --verbose=2 "$ARTIFACT"; then
  echo "ci-sign-macos: VERIFY FAILED — refusing to claim signed." >&2
  exit 1
fi

DETAIL="$(codesign -dv --verbose=2 "$ARTIFACT" 2>&1 || true)"
if echo "$DETAIL" | grep -qi 'Signature=adhoc\|flags=0x2(adhoc)'; then
  echo "ci-sign-macos: ad-hoc signature after sign — refusing to claim signed." >&2
  exit 1
fi

echo "ci-sign-macos: codesign verify OK (claims_signed eligible for this artifact)."
echo "Notarization: use MDM_APPLE_API_* secrets with notarytool outside this skip-safe hook."
