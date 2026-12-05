"""Phase 5 — backup/restore end-to-end test.

Runs scripts/test_backup_restore.sh against the test database:
pg_dump -> restore into a scratch database -> row-count comparison
for the core tables -> scratch dropped. Skipped when the PostgreSQL
client tools are not installed.
"""

from __future__ import annotations

import os
import shutil
import subprocess
import sys

import pytest

from tests.conftest import TEST_OWNER_URL

PGSERVER_BIN = os.path.join(
    os.path.dirname(sys.executable), "..", "lib",
    f"python{sys.version_info.major}.{sys.version_info.minor}",
    "site-packages", "pgserver", "pginstall", "bin",
)


def _pg_bin_dir() -> str | None:
    candidate = os.path.normpath(PGSERVER_BIN)
    if os.path.exists(os.path.join(candidate, "pg_dump")):
        return candidate
    return None


@pytest.mark.skipif(shutil.which("pg_dump") is None and _pg_bin_dir() is None,
                    reason="pg_dump not installed")
def test_backup_restore_roundtrip(tmp_path):
    script = os.path.join(os.path.dirname(os.path.dirname(__file__)), "scripts", "test_backup_restore.sh")
    env = dict(os.environ)
    env["NULL_DATABASE_OWNER_URL"] = TEST_OWNER_URL.replace("+psycopg", "")
    env["NULL_POSTGRES_SUPERUSER_URL"] = "postgresql://postgres:dev_postgres_password@127.0.0.1:5432/postgres"
    env["NULL_TEST_DB"] = "null_itsm_test"
    env["NULL_BACKUP_DIR"] = str(tmp_path)
    pg_bin = _pg_bin_dir()
    if pg_bin:
        env["PATH"] = pg_bin + os.pathsep + env.get("PATH", "")
    result = subprocess.run(
        ["bash", script, "null_itsm_test"],
        env=env, capture_output=True, text=True, timeout=300,
    )
    print(result.stdout)
    print(result.stderr, file=sys.stderr)
    assert result.returncode == 0, result.stdout + result.stderr
    assert "Backup/restore test PASSED" in result.stdout
