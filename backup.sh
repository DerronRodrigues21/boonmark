#!/usr/bin/env bash
set -euo pipefail

umask 077

BASE_DIR="$HOME/boonmark"
BACKUP_DIR="$BASE_DIR/backups"
COVERS_DIR="$BASE_DIR/covers"

mkdir -p "$BACKUP_DIR" "$COVERS_DIR"
chmod 700 "$BACKUP_DIR" "$COVERS_DIR"

touch "$BACKUP_DIR/.metadata_never_index" "$COVERS_DIR/.metadata_never_index"

if [ -x "/opt/homebrew/opt/postgresql@16/bin/pg_dump" ]; then
  PG_DUMP="/opt/homebrew/opt/postgresql@16/bin/pg_dump"
elif [ -x "/usr/local/opt/postgresql@16/bin/pg_dump" ]; then
  PG_DUMP="/usr/local/opt/postgresql@16/bin/pg_dump"
elif command -v pg_dump >/dev/null 2>&1; then
  PG_DUMP="$(command -v pg_dump)"
else
  echo "Error: pg_dump not found. Ensure postgresql@16 is installed." >&2
  exit 1
fi

STAMP="$(date +%Y%m%d_%H%M%S)"
TMP_FILE="$BACKUP_DIR/.boonmark_${STAMP}.sql.gz.tmp"
OUT_FILE="$BACKUP_DIR/boonmark_${STAMP}.sql.gz"

trap 'rm -f "$TMP_FILE"' EXIT

"$PG_DUMP" --no-owner --no-privileges boonmark | gzip -9 > "$TMP_FILE"
chmod 600 "$TMP_FILE"
mv "$TMP_FILE" "$OUT_FILE"

echo "Backup saved (chmod 600): $OUT_FILE"
