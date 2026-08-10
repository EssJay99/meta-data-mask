#!/usr/bin/env bash
# Signed-ready LaunchDaemon bootstrap for Meta Data Mask helper (macOS).
# Defaults to --dry-run (plan-only). Pass --apply as root to mutate launchd.
# Refuses to install if codesign does not verify. Never invents certificates.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

APPLY=0
DRY_RUN=1
BIN=""
ARGS=()
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1; DRY_RUN=0 ;;
    --dry-run) DRY_RUN=1; APPLY=0 ;;
    -h|--help)
      cat <<'EOF'
Usage: helper-bootstrap-macos-signed.sh [--dry-run|--apply] /path/to/signed/metadata-mask-system-helper

  --dry-run  (default) Print the plan; do not install LaunchDaemon.
  --apply    Install as root after codesign --verify (mutates this Mac).

Never claims signed unless codesign verification succeeds.
EOF
      exit 0
      ;;
    *) ARGS+=("$arg") ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "helper-bootstrap-macos-signed.sh must run on macOS." >&2
  exit 1
fi

BIN="${ARGS[0]:-}"
if [[ -z "$BIN" ]]; then
  cat <<'EOF' >&2
Usage: helper-bootstrap-macos-signed.sh [--dry-run|--apply] /path/to/signed/metadata-mask-system-helper

Prerequisites for --apply:
  1. Build a release helper binary
  2. codesign with Developer ID Application (see docs/release-signing.md)
  3. codesign --verify --deep --strict --verbose=2 <binary>
  4. Run with --apply as root

This script will NOT claim a binary is signed unless codesign verifies.
EOF
  exit 2
fi

RUNTIME="/var/run/metadata-mask"
SOCKET="$RUNTIME/helper.sock"
PLIST="/Library/LaunchDaemons/privacy.metadatamask.helper.plist"
LABEL="privacy.metadatamask.helper"
TEMPLATE="$ROOT/infra/launchd/privacy.metadatamask.helper.plist"

CLAIMS_SIGNED=0
if [[ -x "$BIN" ]] && codesign --verify --deep --strict --verbose=2 "$BIN" 2>/dev/null; then
  DETAIL="$(codesign -dv --verbose=2 "$BIN" 2>&1 || true)"
  if ! echo "$DETAIL" | grep -qi 'Signature=adhoc\|flags=0x2(adhoc)'; then
    CLAIMS_SIGNED=1
  fi
fi

echo "=== Meta Data Mask helper signed-ready bootstrap ==="
echo "mode: signed_ready"
echo "binary: $BIN"
echo "claims_signed: $([[ "$CLAIMS_SIGNED" -eq 1 ]] && echo true || echo false)"
echo "applies_changes: $([[ "$APPLY" -eq 1 ]] && echo true || echo false)"
echo "socket: $SOCKET"
echo "plist:  $PLIST"
echo
echo "Plan steps:"
echo "  1. codesign --verify --deep --strict --verbose=2 $BIN"
echo "  2. install plist to $PLIST (root)"
echo "  3. launchctl bootout system/${LABEL} (ignore errors)"
echo "  4. launchctl bootstrap system $PLIST"
echo

if [[ "$CLAIMS_SIGNED" -ne 1 ]]; then
  echo "NOTE: binary is not Developer ID verified. claims_signed stays false."
  echo "      --apply will refuse install until codesign verifies (non-adhoc)."
fi

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY-RUN complete. No LaunchDaemon changes. Re-run with --apply as root to install."
  exit 0
fi

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Signed LaunchDaemon --apply requires root." >&2
  exit 1
fi

if [[ ! -x "$BIN" ]]; then
  echo "helper binary not executable: $BIN" >&2
  exit 1
fi

if [[ "$CLAIMS_SIGNED" -ne 1 ]]; then
  echo "REFUSING INSTALL: codesign verification failed or ad-hoc. Never claim signed." >&2
  exit 1
fi

mkdir -p "$RUNTIME"
sed -e "s|HELPER_BIN|${BIN}|g" "$TEMPLATE" > "$PLIST"
chmod 644 "$PLIST"

launchctl bootout "system/${LABEL}" 2>/dev/null || true
rm -f "$SOCKET"
launchctl bootstrap system "$PLIST"
launchctl enable "system/${LABEL}" 2>/dev/null || true
launchctl kickstart -k "system/${LABEL}" 2>/dev/null || true

echo
echo "Signed helper LaunchDaemon installed (--apply)."
echo "  binary: $BIN"
echo "  socket: $SOCKET"
echo "  plist:  $PLIST"
echo "claims_signed=true only after codesign verification succeeded."
