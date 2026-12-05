"""Phase 6: forced password change for provisioned accounts.

Adds ``must_change_password`` to ``users`` and ``platform_users``.
Provisioned administrators (created by another admin, not by choosing
their own password) must change their password on first sign-in. The
flag is also returned by the SECURITY DEFINER pre-auth lookup
functions so the login path can enforce it without a tenant session.

Idempotency note: migration 0001 bootstraps the schema with
``Base.metadata.create_all``, so on a FRESH install the column already
exists (it is in the live models) before this migration runs. The
``add_column`` calls are therefore guarded by an existence check — on
a fresh install this migration is a no-op for the columns and only
replaces the two lookup functions; on an existing database upgraded
from 0021 it adds the columns.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0022"
down_revision = "0021"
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
        "users",
        sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default="false"),
    )
    _add_column_if_missing(
        "platform_users",
        sa.Column("must_change_password", sa.Boolean(), nullable=False, server_default="false"),
    )
    # CREATE OR REPLACE cannot change a function's return type, so the
    # old 8-column functions are dropped first, then recreated with the
    # added must_change_password column.
    op.execute("DROP FUNCTION IF EXISTS auth_get_user_by_email(text)")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION auth_get_user_by_email(p_email text)
        RETURNS TABLE (id uuid, email text, password_hash text, full_name text,
                       is_active boolean, email_verified boolean,
                       mfa_enabled boolean, mfa_secret text,
                       must_change_password boolean)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
          SELECT u.id, u.email, u.password_hash, u.full_name, u.is_active,
                 u.email_verified, u.mfa_enabled, u.mfa_secret,
                 u.must_change_password
          FROM users u WHERE u.email = p_email;
        $$;
        """
    )
    op.execute("DROP FUNCTION IF EXISTS platform_get_user_by_email(text)")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform_get_user_by_email(p_email text)
        RETURNS TABLE (id uuid, email text, password_hash text, full_name text,
                       is_active boolean, mfa_enabled boolean, mfa_secret text,
                       source text, review_status text,
                       must_change_password boolean)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
          SELECT u.id, u.email, u.password_hash, u.full_name, u.is_active,
                 u.mfa_enabled, u.mfa_secret, u.source, u.review_status,
                 u.must_change_password
          FROM platform_users u WHERE u.email = p_email;
        $$;
        """
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS auth_get_user_by_email(text)")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION auth_get_user_by_email(p_email text)
        RETURNS TABLE (id uuid, email text, password_hash text, full_name text,
                       is_active boolean, email_verified boolean,
                       mfa_enabled boolean, mfa_secret text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
          SELECT u.id, u.email, u.password_hash, u.full_name, u.is_active,
                 u.email_verified, u.mfa_enabled, u.mfa_secret
          FROM users u WHERE u.email = p_email;
        $$;
        """
    )
    op.execute("DROP FUNCTION IF EXISTS platform_get_user_by_email(text)")
    op.execute(
        """
        CREATE OR REPLACE FUNCTION platform_get_user_by_email(p_email text)
        RETURNS TABLE (id uuid, email text, password_hash text, full_name text,
                       is_active boolean, mfa_enabled boolean, mfa_secret text,
                       source text, review_status text)
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
          SELECT u.id, u.email, u.password_hash, u.full_name, u.is_active,
                 u.mfa_enabled, u.mfa_secret, u.source, u.review_status
          FROM platform_users u WHERE u.email = p_email;
        $$;
        """
    )
    _drop_column_if_exists("platform_users", "must_change_password")
    _drop_column_if_exists("users", "must_change_password")
