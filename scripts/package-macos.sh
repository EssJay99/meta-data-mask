#!/usr/bin/env bash
# Build an unsigned or conditionally signed macOS Meta Data Mask bundle.
# Production signing credentials must come from the environment / CI — never the repo.
# Default: package only. Signing runs only when Apple secrets are present AND verify passes.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "package-macos.sh must run on macOS." >&2
  exit 1
fi

export PATH="/opt/homebrew/opt/rustup/bin:${PATH:-}"

echo "Building frontend…"
npm run build

echo "Building Tauri macOS bundles…"
cd apps/desktop
npm run tauri -- build --bundles app,dmg
cd "$ROOT"

BUNDLE_ROOT="apps/desktop/src-tauri/target/release/bundle"
APP_ARTIFACT="$(find "$BUNDLE_ROOT/macos" -maxdepth 2 -name '*.app' -print -quit 2>/dev/null || true)"
DMG_ARTIFACT="$(find "$BUNDLE_ROOT/dmg" -maxdepth 2 -name '*.dmg' -print -quit 2>/dev/null || true)"
HELPER_ARTIFACT="$(find target/release -maxdepth 1 -name 'metadata-mask-system-helper' -type f -print -quit 2>/dev/null || true)"

echo
echo "=== Package artifacts (unsigned until verify) ==="
echo "  bundle_root: $BUNDLE_ROOT"
echo "  app:         ${APP_ARTIFACT:-"(not found)"}"
echo "  dmg:         ${DMG_ARTIFACT:-"(not found)"}"
echo "  helper_bin:  ${HELPER_ARTIFACT:-"(not found — build -p metadata-mask-system-helper-service --release)"}"
echo
echo "Sign hook expects one of:"
echo "  ./scripts/ci-sign-macos.sh \"$APP_ARTIFACT\""
echo "  ./scripts/ci-sign-macos.sh \"$DMG_ARTIFACT\""
echo "  ./scripts/ci-sign-macos.sh \"\$HELPER_ARTIFACT\""
echo

if [[ -n "${MDM_APPLE_SIGNING_IDENTITY:-}" ]]; then
  SIGN_TARGET="${MDM_SIGN_ARTIFACT:-${APP_ARTIFACT:-}}"
  if [[ -z "$SIGN_TARGET" || ! -e "$SIGN_TARGET" ]]; then
    echo "Apple signing secrets present but no artifact at MDM_SIGN_ARTIFACT / default .app path."
    echo "claims_signed=false (package complete; sign skipped)."
    exit 0
  fi
  echo "Secrets present — invoking conditional sign hook for: $SIGN_TARGET"
  ./scripts/ci-sign-macos.sh "$SIGN_TARGET"
else
  echo "Signing skipped (MDM_APPLE_SIGNING_IDENTITY unset). claims_signed=false"
  echo "See docs/release-signing.md for required secrets and artifact paths."
fi
