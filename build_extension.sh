#!/usr/bin/env bash
set -euo pipefail

umask 077

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
EXT_DIR="$SCRIPT_DIR/extension"
DIST_DIR="$SCRIPT_DIR/dist"
OUT_XPI="$DIST_DIR/boonmark-firefox.xpi"

mkdir -p "$DIST_DIR"
STAGE_DIR="$(mktemp -d)"
trap 'rm -rf "$STAGE_DIR"' EXIT

cp -R "$EXT_DIR"/. "$STAGE_DIR/"
mv "$STAGE_DIR/manifest.firefox.json" "$STAGE_DIR/manifest.json"
rm -f "$OUT_XPI"

(
  cd "$STAGE_DIR"
  zip -qr "$OUT_XPI" .
)

chmod 600 "$OUT_XPI"
echo "Packaged Firefox extension: $OUT_XPI"
