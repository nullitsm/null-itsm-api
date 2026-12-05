#!/usr/bin/env bash
# Backup the NULL ITSM PostgreSQL database (pg_dump, custom format).
#
# Usage: scripts/backup_postgres.sh [database-name]
# Env:
#   NULL_BACKUP_DIR            where dumps land (default: ./backups)
#   NULL_DATABASE_OWNER_URL    owner connection URL for the source DB
#                              (default: postgresql://null_owner:CHANGE_ME@localhost:5432/null_itsm)
#   NULL_BACKUP_RETENTION      dumps to keep (default: 7)
#
# The dump is a single custom-format file: restore it with
# scripts/restore_postgres.sh. Nothing is uploaded anywhere.
set -euo pipefail

DB_NAME="${1:-null_itsm}"
BACKUP_DIR="${NULL_BACKUP_DIR:-./backups}"
RETENTION="${NULL_BACKUP_RETENTION:-7}"
OWNER_URL="${NULL_DATABASE_OWNER_URL:-postgresql://null_owner:CHANGE_ME@localhost:5432/${DB_NAME}}"
# pg_dump wants a plain postgres:// URL (no SQLAlchemy driver suffix).
OWNER_URL="${OWNER_URL/+psycopg/}"

if ! command -v pg_dump >/dev/null 2>&1; then
  echo "pg_dump not found — install PostgreSQL client tools" >&2
  exit 1
fi

mkdir -p "$BACKUP_DIR"
STAMP="$(date -u +%Y%m%dT%H%M%SZ)"
OUT="${BACKUP_DIR}/${DB_NAME}_${STAMP}.dump"

echo "Dumping ${DB_NAME} -> ${OUT}"
pg_dump --format=custom --no-owner --no-acl --dbname="$OWNER_URL" --file="$OUT"
echo "Backup complete: $(du -h "$OUT" | cut -f1)"

# Retention: keep the newest $RETENTION dumps for this database.
ls -t "${BACKUP_DIR}/${DB_NAME}_"*.dump 2>/dev/null | tail -n "+$((RETENTION + 1))" | while read -r old; do
  echo "Pruning old backup: $old"
  rm -f "$old"
done
