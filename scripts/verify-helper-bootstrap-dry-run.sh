#!/usr/bin/env bash
# Plan-only verification for macOS helper bootstrap scripts.
# Never mutates launchd. Safe to run on a developer Mac or in CI (Darwin only).
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Darwin" ]]; then
  echo "verify-helper-bootstrap-dry-run.sh: skipping (not macOS)."
  exit 0
fi

echo "Running unsigned/dev dry-run…"
out_dev="$(./scripts/helper-bootstrap-macos-dev.sh --dry-run)"
echo "$out_dev" | grep -q 'DRY-RUN complete'
echo "$out_dev" | grep -q 'claims_signed: false'
echo "$out_dev" | grep -q 'applies_changes: false'

echo "Running signed-ready dry-run (missing binary still plan-only)…"
out_signed="$(./scripts/helper-bootstrap-macos-signed.sh --dry-run /tmp/metadata-mask-system-helper-missing 2>&1 || true)"
echo "$out_signed" | grep -q 'DRY-RUN complete'
echo "$out_signed" | grep -q 'claims_signed: false'
echo "$out_signed" | grep -q 'applies_changes: false'

echo "macOS helper bootstrap dry-run verification passed (no launchctl mutation)."
