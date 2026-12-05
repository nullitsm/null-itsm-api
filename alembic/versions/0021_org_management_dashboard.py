"""Phase 5 — Organization Management dashboard support.

Revision ID: 0021
Revises: 0020
Create Date: 2026-11-26

Three SECURITY DEFINER functions (owner-owned, locked search_path,
same pattern as migration 0020). A platform session cannot read or
write tenant tables through the ORM at all — these functions are the
only path for platform-side subscription writes and tenant audit
reads:

- ``platform_assign_subscription`` — upsert one org's subscription
  row. The platform plan-assign endpoint cannot use the ORM path:
  ``org_subscriptions`` has an org-scoped ALL policy, so an INSERT
  from a platform session (empty org context) fails the WITH CHECK.
  Returns the row, or NULL for an unknown plan slug.
- ``platform_cancel_subscription`` — set status cancelled +
  cancelled_at; returns the row, or NULL when the org has no
  subscription.
- ``platform_org_audit`` — the tenant's audit history for the Org
  Management dashboard (activity + audit in one feed), newest first,
  with limit/offset and an optional action filter. Platform reads of
  tenant audit data are themselves audited by the caller.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op

revision = "0021"
down_revision = "0020"
branch_labels = None
depends_on = None

FUNCTIONS_SQL = """
-- Platform-side subscription upsert. Returns NULL for an unknown
-- plan slug (the service maps that to a 400). The monthly period is
-- computed here so the platform path and the ORM path agree.
CREATE OR REPLACE FUNCTION platform_assign_subscription(p_org_id uuid, p_plan_slug text, p_status text)
RETURNS org_subscriptions
LANGUAGE plpgsql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
DECLARE
  v_plan_id uuid;
  v_row org_subscriptions;
  v_start timestamptz := date_trunc('month', now());
  v_end timestamptz := date_trunc('month', now()) + interval '1 month';
BEGIN
  SELECT id INTO v_plan_id FROM subscription_plans WHERE slug = p_plan_slug;
  IF v_plan_id IS NULL THEN
    RETURN NULL;
  END IF;
  INSERT INTO org_subscriptions
    (id, organization_id, plan_id, status, started_at, trial_ends_at,
     current_period_start, current_period_end, cancelled_at)
  VALUES (gen_random_uuid(), p_org_id, v_plan_id, p_status, now(), NULL, v_start, v_end, NULL)
  ON CONFLICT (organization_id) DO UPDATE SET
    plan_id = EXCLUDED.plan_id,
    status = EXCLUDED.status,
    current_period_start = EXCLUDED.current_period_start,
    current_period_end = EXCLUDED.current_period_end,
    trial_ends_at = NULL,
    cancelled_at = NULL
  RETURNING * INTO v_row;
  RETURN v_row;
END;
$$;

-- Platform-side subscription cancel. Returns NULL when the org has
-- no subscription row.
CREATE OR REPLACE FUNCTION platform_cancel_subscription(p_org_id uuid)
RETURNS org_subscriptions
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  UPDATE org_subscriptions
  SET status = 'cancelled', cancelled_at = now()
  WHERE organization_id = p_org_id
  RETURNING *
$$;

-- Tenant audit history for the Org Management dashboard. Rows only;
-- the caller audits the read itself (platform audit log).
CREATE OR REPLACE FUNCTION platform_org_audit(p_org_id uuid, p_limit int, p_offset int, p_action text)
RETURNS TABLE (
  id uuid, organization_id uuid, actor_id uuid, action text,
  resource_type text, resource_id text, outcome text,
  metadata jsonb, created_at timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT id, organization_id, actor_id, action, resource_type, resource_id,
         outcome, metadata, created_at
  FROM audit_logs
  WHERE organization_id = p_org_id
    AND (p_action IS NULL OR action = p_action)
  ORDER BY created_at DESC, id DESC
  LIMIT p_limit OFFSET p_offset
$$;
"""


def upgrade() -> None:
    op.execute(FUNCTIONS_SQL)
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'null_app') THEN "
        "EXECUTE 'GRANT EXECUTE ON FUNCTION platform_assign_subscription(uuid, text, text) TO null_app'; "
        "EXECUTE 'GRANT EXECUTE ON FUNCTION platform_cancel_subscription(uuid) TO null_app'; "
        "EXECUTE 'GRANT EXECUTE ON FUNCTION platform_org_audit(uuid, int, int, text) TO null_app'; "
        "END IF; END $$;"
    )


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS platform_assign_subscription(uuid, text, text)")
    op.execute("DROP FUNCTION IF EXISTS platform_cancel_subscription(uuid)")
    op.execute("DROP FUNCTION IF EXISTS platform_org_audit(uuid, int, int, text)")
