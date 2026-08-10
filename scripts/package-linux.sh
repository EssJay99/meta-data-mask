#!/usr/bin/env bash
# Build Linux Meta Data Mask installers on a Linux host.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

if [[ "$(uname -s)" != "Linux" ]]; then
  echo "package-linux.sh must run on Linux." >&2
  exit 1
fi

echo "Building frontend…"
npm run build

echo "Building Tauri Linux bundles…"
cd apps/desktop
npm run tauri -- build --bundles deb,appimage

echo
echo "Artifacts under apps/desktop/src-tauri/target/release/bundle/"
echo "Attach detached signatures per docs/release-signing.md"
echo "Do not commit packaging secrets."
