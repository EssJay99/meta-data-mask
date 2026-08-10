#!/usr/bin/env bash
# Unsigned/dev LaunchAgent bootstrap for Meta Data Mask helper (macOS).
# Defaults to --dry-run (plan-only). Pass --apply to mutate launchd.
# Never claims the helper is signed. For lab use only.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"
export PATH="/opt/homebrew/opt/rustup/bin:${PATH:-}"

APPLY=0
DRY_RUN=1
for arg in "$@"; do
  case "$arg" in
    --apply) APPLY=1; DRY_RUN=0 ;;
    --dry-run) DRY_RUN=1; APPLY=0 ;;
    -h|--help)
      cat <<'EOF'
Usage: helper-bootstrap-macos-dev.sh [--dry-run|--apply]

  --dry-run  (default) Print the plan; do not write plists or call launchctl.
  --apply    Build helper, write LaunchAgent, and bootstrap (mutates this Mac).

Never claims signed. Lab use only.
EOF
      exit 0
      ;;
  esac
done

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "helper-bootstrap-macos-dev.sh must run on macOS." >&2
  exit 1
fi

SUPPORT="${HOME}/Library/Application Support/Meta Data Mask"
SOCKET="$SUPPORT/helper.sock"
PLIST="$SUPPORT/privacy.metadatamask.helper.dev.plist"
LABEL="privacy.metadatamask.helper.dev"
UID_NUM="$(id -u)"
BIN="$ROOT/target/debug/metadata-mask-system-helper"

echo "=== Meta Data Mask helper unsigned/dev bootstrap ==="
echo "mode: unsigned_dev"
echo "claims_signed: false"
echo "applies_changes: $([[ "$APPLY" -eq 1 ]] && echo true || echo false)"
echo "binary (expected): $BIN"
echo "socket: $SOCKET"
echo "plist:  $PLIST"
echo "label:  $LABEL"
echo
echo "Plan steps:"
echo "  1. cargo build -p metadata-mask-system-helper-service"
echo "  2. write LaunchAgent plist to $PLIST"
echo "  3. launchctl bootout gui/${UID_NUM}/${LABEL} (ignore errors)"
echo "  4. launchctl bootstrap gui/${UID_NUM} $PLIST"
echo "  5. confirm signingState is unsigned_dev (never signed)"
echo

if [[ "$DRY_RUN" -eq 1 ]]; then
  echo "DRY-RUN complete. No launchctl changes. Re-run with --apply to install."
  echo "Exercise on a lab Mac only when you intentionally want a LaunchAgent."
  exit 0
fi

echo "Building unsigned helper binary…"
cargo build -p metadata-mask-system-helper-service

if [[ ! -x "$BIN" ]]; then
  BIN="$(cargo metadata --format-version 1 --no-deps | python3 -c 'import json,sys; print(json.load(sys.stdin)["target_directory"])')/debug/metadata-mask-system-helper"
fi
if [[ ! -x "$BIN" ]]; then
  echo "helper binary not found at $BIN" >&2
  exit 1
fi

mkdir -p "$SUPPORT"

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
  <dict>
    <key>Label</key>
    <string>${LABEL}</string>
    <key>ProgramArguments</key>
    <array>
      <string>${BIN}</string>
    </array>
    <key>EnvironmentVariables</key>
    <dict>
      <key>MDM_HELPER_SOCKET</key>
      <string>${SOCKET}</string>
      <key>MDM_HELPER_RUNTIME_DIR</key>
      <string>${SUPPORT}</string>
    </dict>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>StandardOutPath</key>
    <string>${SUPPORT}/helper.log</string>
    <key>StandardErrorPath</key>
    <string>${SUPPORT}/helper.err</string>
  </dict>
</plist>
EOF

launchctl bootout "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
rm -f "$SOCKET"
launchctl bootstrap "gui/${UID_NUM}" "$PLIST"
launchctl enable "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true
launchctl kickstart -k "gui/${UID_NUM}/${LABEL}" 2>/dev/null || true

echo
echo "Unsigned/dev helper bootstrapped (--apply)."
echo "  binary: $BIN"
echo "  socket: $SOCKET"
echo "  plist:  $PLIST"
echo "signingState must remain unsigned_dev / unknown — do NOT claim signed."
echo "Export for desktop: MDM_HELPER_SOCKET=\"$SOCKET\" MDM_HELPER_BIN=\"$BIN\""
