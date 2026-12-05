"""Phase 6: refresh-token reuse detection needs a revocation reason.

Adds ``revoked_reason`` to ``sessions`` and ``platform_sessions``:
``rotated`` (a refresh minted a replacement), ``logged_out`` (explicit
logout), or ``revoked`` (admin/suspension/password-change revocation).
Only a ``rotated`` token presented again is treated as reuse (possible
theft) and triggers family revocation; the other reasons are plain
rejections. Rows revoked before this migration (including org
suspension, which revokes via the SQL function
``platform_revoke_org_sessions``) have NULL and are treated as plain
rejections — the conservative default.

Idempotency note (same as 0022): migration 0001 bootstraps the schema
with ``Base.metadata.create_all``, so on a FRESH install the column
already exists before this migration runs. The adds are guarded.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0023"
down_revision = "0022"
branch_labels = None
depends_on = None


def _add_column_if_missing(table: str, column: sa.Column) -> None:
    bind = op.get_bind()
    existing = {c["name"] for c in sa.inspect(bind).get_columns(table)}
    if column.name not in existing:
        op.add_column(table, column)


def _drop_column_if_exists(table: str, name: str) -> None:
    bind = op.get_bind()
    existing = {c["name"] for c in sa.inspect(bind).get_columns(table)}
    if name in existing:
        op.drop_column(table, name)


def upgrade() -> None:
    _add_column_if_missing(
        "sessions",
        sa.Column("revoked_reason", sa.String(20), nullable=True),
    )
    _add_column_if_missing(
        "platform_sessions",
        sa.Column("revoked_reason", sa.String(20), nullable=True),
    )


def downgrade() -> None:
    _drop_column_if_exists("platform_sessions", "revoked_reason")
    _drop_column_if_exists("sessions", "revoked_reason")
