"""Ticket workstream follow-up: system-context priority matrix lookup.

Revision ID: 0025
Revises: 0024
Create Date: 2026-11-26

Email intake runs with no authenticated user (IMAP poller / Gmail
poller / Celery), so the organizations SELECT policy — which requires
an active membership for ``app.current_user_id`` — hides the org row
and ``session.get(Organization, org_id)`` returns None. That made the
org priority matrix unreachable from intake: classified impact/urgency
never produced a matrix priority (tickets fell back to "medium").

Fix, following the 0001 SECURITY DEFINER lookup pattern: a
least-privilege function ``org_priority_matrix_overrides(org_id)``
that returns only the stored ``priority_matrix`` overrides from the
org's settings (``{}`` when none). It takes an exact org id and
returns at most that org's overrides — it cannot enumerate orgs or
read any other settings key. Owned by the migration role, callable by
the application role.
"""

from __future__ import annotations

from alembic import op

revision = "0025"
down_revision = "0024"
branch_labels = None
depends_on = None


def upgrade() -> None:
    op.execute(
        """
        CREATE OR REPLACE FUNCTION org_priority_matrix_overrides(p_org_id uuid)
        RETURNS jsonb
        LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
          SELECT COALESCE((o.settings -> 'priority_matrix'), '{}'::jsonb)
          FROM organizations o WHERE o.id = p_org_id;
        $$;
        """
    )
    op.execute("REVOKE ALL ON FUNCTION org_priority_matrix_overrides(uuid) FROM PUBLIC")
    op.execute(
        "GRANT EXECUTE ON FUNCTION org_priority_matrix_overrides(uuid) TO null_app"
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS org_priority_matrix_overrides(uuid)")
