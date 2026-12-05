# NULL ITSM — Disaster Recovery Runbook (Phase 5)

## Targets (for the reference deployment — not claims about dev)

- **RTO 4 hours** — the service is restored within 4 hours of a
  declared disaster.
- **RPO 1 hour** — at most 1 hour of data is lost.

These are targets for a production deployment that does not exist
yet. Nothing in this runbook claims the dev environment meets them.

## What is backed up

The PostgreSQL database (all tenant data, audit logs, subscriptions,
usage). Redis holds only ephemeral state (Celery queues, rate-limit
counters, caches) and is not backed up; it is rebuilt on restore.
File/object storage (attachments) is backed up by the storage
provider's own mechanism once configured — today attachments are
metadata-only in dev, and the runbook covers the database only.

## Backup procedure

```bash
# Daily (cron on the database host, once infra is approved):
scripts/backup_postgres.sh null_itsm
# Dumps land in $NULL_BACKUP_DIR (default ./backups) as
# null_itsm_YYYYMMDDTHHMMSSZ.dump (pg_dump custom format).
# Retention: the 7 newest dumps are kept; older ones are pruned.
```

Environment: `NULL_DATABASE_OWNER_URL` (owner connection URL),
`NULL_BACKUP_DIR`, `NULL_BACKUP_RETENTION` (default 7).

## Restore procedure

```bash
# 1. Pick the dump (latest, or the last known-good one).
# 2. Restore into the target database (DROPS and recreates it):
scripts/restore_postgres.sh backups/null_itsm_20261126T000000Z.dump null_itsm
# 3. Run migrations to confirm the schema is current:
alembic upgrade head
# 4. Start the API + worker, then run the smoke checks:
bash scripts/run_tests_locked.sh -q -k "not backup"   # fast subset, or the full suite
python scripts/live_boot_check.py --port 8002
# 5. Verify the restore: compare row counts for the core tables
#    (organizations, users, tickets, endpoints) against the last
#    known counts recorded in the backup log.
```

## Restore test (monthly cadence, and after any backup change)

```bash
scripts/test_backup_restore.sh null_itsm_test
# Dumps the source DB, restores into scratch DB null_itsm_backup_test,
# compares row counts for the core tables, drops the scratch DB.
# Exits non-zero on any mismatch. Also covered by the pytest suite
# (tests/test_phase5_backup.py, skipped when pg_dump is absent).
```

## What is NOT covered

- Multi-zone / multi-region failover — needs infrastructure approval.
- Automated backup scheduling — the scripts exist; no cron runs them
  in dev, and no schedule is provisioned anywhere.
- Point-in-time recovery — pg_dump is a snapshot, not WAL archiving.
  PITR is a future infrastructure decision.
- Redis state — rebuilt, not restored.

## Declaring a disaster

1. Platform Super Admin declares it and notes the time.
2. Restore the latest backup per the procedure above.
3. Verify with the smoke checks; check the audit log for the last
   entries before the failure to bound the data loss.
4. Communicate to affected orgs: what was restored, the restore
   point (dump timestamp), and any data newer than it that is lost.
5. Post-incident: record what failed, fix the backup gap, and run the
   restore test again.
