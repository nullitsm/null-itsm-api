#!/usr/bin/env bash
# End-to-end backup/restore test (Phase 5).
#
# Dumps a database, restores it into a scratch database, and compares
# row counts for the core tables. The scratch database is dropped at
# the end either way. Exits non-zero on any mismatch.
#
# Usage: scripts/test_backup_restore.sh [source-database]
# Env:
#   NULL_BACKUP_DIR            temp dir for the dump (default: mktemp -d)
#   NULL_DATABASE_OWNER_URL    owner URL for the source DB
#   NULL_POSTGRES_SUPERUSER_URL superuser URL (see restore_postgres.sh)
#   NULL_TEST_DB               source database (default: null_itsm_test)
set -euo pipefail

SOURCE_DB="${1:-${NULL_TEST_DB:-null_itsm_test}}"
SCRATCH_DB="null_itsm_backup_test"
WORKDIR="${NULL_BACKUP_DIR:-$(mktemp -d)}"
mkdir -p "$WORKDIR"

cleanup() {
  psql "${NULL_POSTGRES_SUPERUSER_URL:-postgresql://postgres:dev_postgres_password@127.0.0.1:5432/postgres}" \
    -v ON_ERROR_STOP=0 -c "DROP DATABASE IF EXISTS \"${SCRATCH_DB}\";" >/dev/null 2>&1 || true
  rm -f "${WORKDIR}/${SOURCE_DB}_"*.dump 2>/dev/null || true
}
trap cleanup EXIT

echo "Backing up ${SOURCE_DB}"
NULL_BACKUP_DIR="$WORKDIR" "$(dirname "$0")/backup_postgres.sh" "$SOURCE_DB"
DUMP="$(ls -t "${WORKDIR}/${SOURCE_DB}_"*.dump | head -n 1)"
echo "Dump: $DUMP"

echo "Restoring into scratch database ${SCRATCH_DB}"
"$(dirname "$0")/restore_postgres.sh" "$DUMP" "$SCRATCH_DB"

TABLES="organizations users memberships tickets endpoints subscription_plans org_subscriptions usage_events ai_suggestions ops_alert_rules"

OWNER_URL="${NULL_DATABASE_OWNER_URL:-postgresql://null_owner:dev_owner_password@127.0.0.1:5432/null_itsm}"
OWNER_URL="${OWNER_URL/+psycopg/}"
src_url="${OWNER_URL%/*}/${SOURCE_DB}"
dst_url="${OWNER_URL%/*}/${SCRATCH_DB}"

fail=0
for table in $TABLES; do
  src_count="$(psql "$src_url" -t -A -c "SELECT count(*) FROM ${table};")"
  dst_count="$(psql "$dst_url" -t -A -c "SELECT count(*) FROM ${table};")"
  if [ "$src_count" != "$dst_count" ]; then
    echo "MISMATCH ${table}: source=${src_count} restored=${dst_count}" >&2
    fail=1
  else
    echo "OK ${table}: ${src_count} rows"
  fi
done

if [ "$fail" -ne 0 ]; then
  echo "Backup/restore test FAILED" >&2
  exit 1
fi
echo "Backup/restore test PASSED (${SOURCE_DB} -> ${SCRATCH_DB})"
