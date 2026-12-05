#!/usr/bin/env bash
# Restore a NULL ITSM pg_dump custom-format backup into a database.
#
# Usage: scripts/restore_postgres.sh <dump-file> [target-database]
# Env:
#   NULL_POSTGRES_SUPERUSER_URL  superuser URL used to drop/create the
#                                target DB (default: postgresql://postgres:dev_postgres_password@127.0.0.1:5432/postgres)
#   NULL_DATABASE_OWNER_URL      owner URL template (the database name in
#                                it is replaced with the target; default
#                                postgresql://null_owner:dev_owner_password@127.0.0.1:5432/null_itsm)
#
# The target database is DROPPED and recreated — never point this at a
# production database you are not deliberately restoring.
set -euo pipefail

DUMP="${1:?usage: restore_postgres.sh <dump-file> [target-database]}"
TARGET_DB="${2:-null_itsm_restore}"
SUPERUSER_URL="${NULL_POSTGRES_SUPERUSER_URL:-postgresql://postgres:dev_postgres_password@127.0.0.1:5432/postgres}"
OWNER_URL="${NULL_DATABASE_OWNER_URL:-postgresql://null_owner:dev_owner_password@127.0.0.1:5432/null_itsm}"
OWNER_URL="${OWNER_URL/+psycopg/}"

if [ ! -f "$DUMP" ]; then
  echo "Dump file not found: $DUMP" >&2
  exit 1
fi
if ! command -v pg_restore >/dev/null 2>&1 || ! command -v psql >/dev/null 2>&1; then
  echo "pg_restore/psql not found — install PostgreSQL client tools" >&2
  exit 1
fi

# Replace the database name in the owner URL with the target.
# (Bash suffix removal — NOT sed: the regex's `$#` would be eaten by
# the shell as the positional-parameter count.)
TARGET_URL="${OWNER_URL%/*}/${TARGET_DB}"

echo "Recreating database ${TARGET_DB}"
psql "$SUPERUSER_URL" -v ON_ERROR_STOP=1 -c "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = '${TARGET_DB}' AND pid <> pg_backend_pid();" >/dev/null
psql "$SUPERUSER_URL" -v ON_ERROR_STOP=1 -c "DROP DATABASE IF EXISTS \"${TARGET_DB}\";" >/dev/null
psql "$SUPERUSER_URL" -v ON_ERROR_STOP=1 -c "CREATE DATABASE \"${TARGET_DB}\" OWNER null_owner;" >/dev/null

echo "Restoring ${DUMP} -> ${TARGET_DB}"
pg_restore --dbname="$TARGET_URL" --no-owner --no-acl "$DUMP"
echo "Restore complete."
