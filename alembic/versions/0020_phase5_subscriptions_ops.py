"""Phase 5 — subscriptions, usage metering, billing framework, ops alerts, AI.

Revision ID: 0020
Revises: 0019
Create Date: 2026-11-26

- New tables: subscription_plans, org_subscriptions, usage_events,
  usage_snapshots, billing_providers, ops_alert_rules, ops_alerts,
  ai_suggestions.
- Seeds the plan catalog (starter / professional / enterprise) and the
  billing-provider registry (``none`` configured, ``stripe``
  not_configured — architecture only, no credentials, no charges).
- Seeds the new permission codes: org ``ai:read`` / ``ai:manage`` and
  platform ``platform:ops:read`` / ``platform:ops:manage``.
- RLS follows the 0013/0014 pattern: standard org-scoped ALL policies
  on org tables; ``usage_events`` is append-only (SELECT + INSERT);
  ``subscription_plans`` has NO RLS — it is a shared read-only catalog
  (same precedent as the ``permissions`` table); ``billing_providers``
  is readable by any authenticated identity (no secrets in it) and
  writable by platform identity only; ``ops_*`` tables are platform
  identity only.
"""

from __future__ import annotations

import sqlalchemy as sa

from alembic import op
from app.models.ai import AiSuggestion
from app.models.ops import OpsAlert, OpsAlertRule
from app.models.subscriptions import (
    SEEDED_BILLING_PROVIDERS,
    SEEDED_PLANS,
    BillingProvider,
    OrgSubscription,
    SubscriptionPlan,
    UsageEvent,
    UsageSnapshot,
)
from app.permissions import (
    PERMISSIONS,
    PLATFORM_PERMISSIONS,
    PLATFORM_ROLE_TEMPLATES,
    ROLE_TEMPLATES,
    resolve_template_permissions,
)

revision = "0020"
down_revision = "0019"
branch_labels = None
depends_on = None

TABLES = [
    SubscriptionPlan,
    OrgSubscription,
    UsageEvent,
    UsageSnapshot,
    BillingProvider,
    OpsAlertRule,
    OpsAlert,
    AiSuggestion,
]

_ORG = "organization_id::text = current_setting('app.current_org_id', true)"
_PLATFORM_ID = "current_setting('app.current_platform_user_id', true) <> ''"
_ANY_AUTH = (
    "current_setting('app.current_org_id', true) <> '' "
    "OR current_setting('app.current_platform_user_id', true) <> ''"
)

# (table, policy_name, command, using_expr, check_expr)
POLICIES = [
    ("org_subscriptions", "org_subscriptions_all", "ALL", _ORG, _ORG),
    ("usage_events", "usage_events_select", "SELECT", _ORG, None),
    ("usage_events", "usage_events_insert", "INSERT", None, _ORG),
    ("usage_snapshots", "usage_snapshots_all", "ALL", _ORG, _ORG),
    ("ai_suggestions", "ai_suggestions_all", "ALL", _ORG, _ORG),
    ("billing_providers", "billing_providers_select", "SELECT", _ANY_AUTH, None),
    ("billing_providers", "billing_providers_insert", "INSERT", None, _PLATFORM_ID),
    ("billing_providers", "billing_providers_update", "UPDATE", _PLATFORM_ID, _PLATFORM_ID),
    ("billing_providers", "billing_providers_delete", "DELETE", _PLATFORM_ID, None),
    ("ops_alert_rules", "ops_alert_rules_select", "SELECT", _PLATFORM_ID, None),
    ("ops_alert_rules", "ops_alert_rules_insert", "INSERT", None, _PLATFORM_ID),
    ("ops_alert_rules", "ops_alert_rules_update", "UPDATE", _PLATFORM_ID, _PLATFORM_ID),
    ("ops_alert_rules", "ops_alert_rules_delete", "DELETE", _PLATFORM_ID, None),
    ("ops_alerts", "ops_alerts_select", "SELECT", _PLATFORM_ID, None),
    ("ops_alerts", "ops_alerts_insert", "INSERT", None, _PLATFORM_ID),
    ("ops_alerts", "ops_alerts_update", "UPDATE", _PLATFORM_ID, _PLATFORM_ID),
]

RLS_TABLES = sorted({table for table, _, _, _, _ in POLICIES})

GRANT_SQL = """
DO $$
BEGIN
  IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'null_app') THEN
    EXECUTE 'GRANT SELECT, INSERT, UPDATE, DELETE ON '
            'subscription_plans, org_subscriptions, usage_events, '
            'usage_snapshots, billing_providers, ops_alert_rules, '
            'ops_alerts, ai_suggestions TO null_app';
    EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE null_owner IN SCHEMA public '
            'GRANT SELECT, INSERT, UPDATE, DELETE ON TABLES TO null_app';
    EXECUTE 'ALTER DEFAULT PRIVILEGES FOR ROLE null_owner IN SCHEMA public '
            'GRANT USAGE, SELECT ON SEQUENCES TO null_app';
  END IF;
END $$;
"""

NEW_ORG_CODES = {"ai:read", "ai:manage"}
NEW_PLATFORM_CODES = {"platform:ops:read", "platform:ops:manage"}

PLATFORM_FUNCTIONS_SQL = """
-- Narrow cross-tenant aggregate for operations monitoring (same pattern
-- as list_organization_ids in 0008): SECURITY DEFINER, owner-owned,
-- locked search_path, counts only — no tenant rows ever leave the DB.
CREATE OR REPLACE FUNCTION ops_platform_counts()
RETURNS TABLE (organizations bigint, users bigint, endpoints bigint,
               open_tickets bigint, failed_emails_1h bigint)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT
    (SELECT count(*) FROM organizations),
    (SELECT count(*) FROM users),
    (SELECT count(*) FROM endpoints WHERE status <> 'unenrolled'),
    (SELECT count(*) FROM tickets WHERE status IN ('open', 'in_progress', 'pending')),
    (SELECT count(*) FROM email_deliveries
      WHERE status = 'failed' AND created_at >= now() - interval '1 hour')
$$;

-- Tenant health aggregates for the platform console. Counts only; no
-- tenant rows leave the database. NULL onboarding/subscription fields
-- mean the org predates that feature (or has no subscription row).
CREATE OR REPLACE FUNCTION platform_tenant_health(p_org_id uuid)
RETURNS TABLE (
  org_id uuid, name text, slug text, is_active boolean, created_at timestamptz,
  users_active bigint, users_suspended bigint, pending_invites bigint,
  endpoints_total bigint, endpoints_online bigint,
  tickets_open bigint, tickets_total bigint, tickets_this_month bigint,
  onboarding_current_step text, onboarding_completed_at timestamptz,
  plan_slug text, subscription_status text, trial_ends_at timestamptz,
  storage_mb bigint, last_activity_at timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT
    o.id, o.name, o.slug, o.is_active, o.created_at,
    (SELECT count(*) FROM memberships m WHERE m.organization_id = o.id AND m.status = 'active'),
    (SELECT count(*) FROM memberships m WHERE m.organization_id = o.id AND m.status = 'suspended'),
    (SELECT count(*) FROM invitations i WHERE i.organization_id = o.id AND i.status = 'pending'),
    (SELECT count(*) FROM endpoints e WHERE e.organization_id = o.id AND e.status <> 'unenrolled'),
    (SELECT count(*) FROM endpoints e WHERE e.organization_id = o.id AND e.status = 'online'),
    (SELECT count(*) FROM tickets t WHERE t.organization_id = o.id AND t.status IN ('open', 'in_progress', 'pending')),
    (SELECT count(*) FROM tickets t WHERE t.organization_id = o.id),
    (SELECT count(*) FROM tickets t WHERE t.organization_id = o.id AND t.created_at >= date_trunc('month', now())),
    (SELECT current_step FROM org_onboarding ob WHERE ob.organization_id = o.id),
    (SELECT completed_at FROM org_onboarding ob WHERE ob.organization_id = o.id),
    (SELECT p.slug FROM org_subscriptions s JOIN subscription_plans p ON p.id = s.plan_id WHERE s.organization_id = o.id),
    (SELECT s.status FROM org_subscriptions s WHERE s.organization_id = o.id),
    (SELECT s.trial_ends_at FROM org_subscriptions s WHERE s.organization_id = o.id),
    (SELECT coalesce(sum(size_bytes), 0) / 1048576 FROM ticket_attachments a WHERE a.organization_id = o.id),
    (SELECT max(created_at) FROM audit_logs al WHERE al.organization_id = o.id)
  FROM organizations o
  WHERE o.id = p_org_id
$$;

-- Suspend / reactivate a tenant. Returns true when the org exists.
-- The API layer revokes the org's refresh sessions right after.
CREATE OR REPLACE FUNCTION platform_set_org_active(p_org_id uuid, p_active boolean)
RETURNS boolean
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  UPDATE organizations SET is_active = p_active, updated_at = now()
  WHERE id = p_org_id
  RETURNING true
$$;

-- Revoke every live refresh session of an organization (suspension).
-- Returns the number of sessions revoked.
CREATE OR REPLACE FUNCTION platform_revoke_org_sessions(p_org_id uuid)
RETURNS bigint
LANGUAGE sql SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  WITH revoked AS (
    UPDATE sessions SET revoked_at = now()
    WHERE organization_id = p_org_id AND revoked_at IS NULL
    RETURNING id
  )
  SELECT count(*) FROM revoked
$$;

-- Metering feed for one tenant, for platform billing views. Rows only;
-- no tenant data beyond the org's own usage events.
CREATE OR REPLACE FUNCTION platform_usage_feed(p_org_id uuid, p_limit int)
RETURNS TABLE (
  id uuid, organization_id uuid, dimension text, delta int,
  period_start timestamptz, source text, metadata jsonb, created_at timestamptz
)
LANGUAGE sql STABLE SECURITY DEFINER SET search_path = pg_catalog, public AS $$
  SELECT id, organization_id, dimension, delta, period_start, source, metadata, created_at
  FROM usage_events
  WHERE organization_id = p_org_id
  ORDER BY created_at DESC
  LIMIT p_limit
$$;
"""


def _resync_template_grants(bind) -> None:
    """Grant missing template permissions to existing system-template roles.

    Runs as the migration owner, so RLS does not restrict the reads.
    ``role_permissions.organization_id`` is copied from the role (the
    RLS scope for later reads); platform grants carry no org scope.
    """
    from sqlalchemy.orm import Session as _Session

    from app.models.platform_admin import (
        PlatformPermission,
        PlatformRole,
        PlatformRolePermission,
    )
    from app.models.rbac import Permission, Role, RolePermission

    session = _Session(bind=bind)
    try:
        perm_by_code = {p.code: p.id for p in session.query(Permission).all()}
        for role in session.query(Role).all():
            template = ROLE_TEMPLATES.get(role.name)
            if template is None:
                continue
            wanted = set(resolve_template_permissions(template, catalog=PERMISSIONS))
            have = {
                pid
                for (pid,) in session.query(RolePermission.permission_id)
                .filter(RolePermission.role_id == role.id)
                .all()
            }
            for code in sorted(wanted):
                pid = perm_by_code.get(code)
                if pid is not None and pid not in have:
                    session.add(
                        RolePermission(
                            role_id=role.id,
                            permission_id=pid,
                            organization_id=role.organization_id,
                        )
                    )
        pperm_by_code = {p.code: p.id for p in session.query(PlatformPermission).all()}
        for role in session.query(PlatformRole).all():
            template = PLATFORM_ROLE_TEMPLATES.get(role.name)
            if template is None:
                continue
            wanted = set(
                resolve_template_permissions(template, catalog=PLATFORM_PERMISSIONS)
            )
            have = {
                pid
                for (pid,) in session.query(PlatformRolePermission.permission_id)
                .filter(PlatformRolePermission.role_id == role.id)
                .all()
            }
            for code in sorted(wanted):
                pid = pperm_by_code.get(code)
                if pid is not None and pid not in have:
                    session.add(
                        PlatformRolePermission(role_id=role.id, permission_id=pid)
                    )
        session.commit()
    finally:
        session.close()


def upgrade() -> None:
    bind = op.get_bind()
    for model in TABLES:
        model.__table__.create(bind, checkfirst=True)

    # Re-seed both permission catalogs (idempotent).
    for code, module, description in PERMISSIONS:
        bind.execute(
            sa.text(
                "INSERT INTO permissions (id, code, module, description) "
                "VALUES (gen_random_uuid(), :code, :module, :description) "
                "ON CONFLICT (code) DO NOTHING"
            ),
            {"code": code, "module": module, "description": description},
        )
    for code, module, description in PLATFORM_PERMISSIONS:
        bind.execute(
            sa.text(
                "INSERT INTO platform_permissions (id, code, module, description) "
                "VALUES (gen_random_uuid(), :code, :module, :description) "
                "ON CONFLICT (code) DO NOTHING"
            ),
            {"code": code, "module": module, "description": description},
        )

    # Re-sync template grants for existing roles. Role permissions are
    # materialized rows: a role created before this migration holds only
    # the codes its template had at creation time. New codes (ai:* on
    # the org side, platform:ops:* on the platform side) would otherwise
    # be invisible to pre-existing admins — including the Platform Super
    # Admin, whose template is "*". Only roles whose name matches a
    # system template are touched; custom roles keep exactly the grants
    # their admin gave them (new codes are opt-in there).
    _resync_template_grants(bind)

    # Seed the plan catalog (idempotent by slug). psycopg adapts Python
    # dicts to JSONB for the JSONB columns.
    import json

    for plan in SEEDED_PLANS:
        bind.execute(
            sa.text(
                "INSERT INTO subscription_plans "
                "(id, slug, name, description, seats_limit, endpoints_limit, "
                " tickets_per_month_limit, storage_mb_limit, features, "
                " price_cents, currency, billing_interval, is_active, sort_order) "
                "VALUES (gen_random_uuid(), :slug, :name, :description, :seats_limit, "
                " :endpoints_limit, :tickets_per_month_limit, :storage_mb_limit, "
                " CAST(:features AS jsonb), "
                " :price_cents, :currency, :billing_interval, true, :sort_order) "
                "ON CONFLICT (slug) DO NOTHING"
            ),
            {
                "slug": plan["slug"],
                "name": plan["name"],
                "description": plan["description"],
                "seats_limit": plan["seats_limit"],
                "endpoints_limit": plan["endpoints_limit"],
                "tickets_per_month_limit": plan["tickets_per_month_limit"],
                "storage_mb_limit": plan["storage_mb_limit"],
                "features": json.dumps(plan["features"]),
                "price_cents": plan["price_cents"],
                "currency": plan["currency"],
                "billing_interval": plan["billing_interval"],
                "sort_order": plan["sort_order"],
            },
        )

    # Seed the billing-provider registry (idempotent by name).
    for provider in SEEDED_BILLING_PROVIDERS:
        bind.execute(
            sa.text(
                "INSERT INTO billing_providers (id, name, display_name, status, capabilities, config) "
                "VALUES (gen_random_uuid(), :name, :display_name, :status, "
                " CAST(:capabilities AS jsonb), CAST(:config AS jsonb)) "
                "ON CONFLICT (name) DO NOTHING"
            ),
            {
                "name": provider["name"],
                "display_name": provider["display_name"],
                "status": provider["status"],
                "capabilities": json.dumps(provider["capabilities"]),
                "config": json.dumps(provider["config"]),
            },
        )

    op.execute(GRANT_SQL)
    op.execute(PLATFORM_FUNCTIONS_SQL)
    op.execute(
        "DO $$ BEGIN "
        "IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'null_app') THEN "
        "EXECUTE 'GRANT EXECUTE ON FUNCTION ops_platform_counts() TO null_app'; "
        "EXECUTE 'GRANT EXECUTE ON FUNCTION platform_tenant_health(uuid) TO null_app'; "
        "EXECUTE 'GRANT EXECUTE ON FUNCTION platform_set_org_active(uuid, boolean) TO null_app'; "
        "EXECUTE 'GRANT EXECUTE ON FUNCTION platform_revoke_org_sessions(uuid) TO null_app'; "
        "EXECUTE 'GRANT EXECUTE ON FUNCTION platform_usage_feed(uuid, int) TO null_app'; "
        "END IF; END $$;"
    )

    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
    for table, name, command, using, check in POLICIES:
        sql = f"CREATE POLICY {name} ON {table} FOR {command}"
        if using:
            sql += f" USING ({using})"
        if check:
            sql += f" WITH CHECK ({check})"
        op.execute(sql)


def downgrade() -> None:
    op.execute("DROP FUNCTION IF EXISTS ops_platform_counts()")
    op.execute("DROP FUNCTION IF EXISTS platform_tenant_health(uuid)")
    op.execute("DROP FUNCTION IF EXISTS platform_set_org_active(uuid, boolean)")
    op.execute("DROP FUNCTION IF EXISTS platform_revoke_org_sessions(uuid)")
    op.execute("DROP FUNCTION IF EXISTS platform_usage_feed(uuid, int)")
    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} DISABLE ROW LEVEL SECURITY")
    for table in (
        "ai_suggestions",
        "ops_alerts",
        "ops_alert_rules",
        "billing_providers",
        "usage_snapshots",
        "usage_events",
        "org_subscriptions",
        "subscription_plans",
    ):
        op.execute(f"DROP TABLE IF EXISTS {table} CASCADE")
    # Remove the Phase 5 permission codes (role grants first, then rows).
    bind = op.get_bind()
    for code in NEW_ORG_CODES:
        bind.execute(
            sa.text(
                "DELETE FROM role_permissions WHERE permission_id IN "
                "(SELECT id FROM permissions WHERE code = :code)"
            ),
            {"code": code},
        )
        bind.execute(sa.text("DELETE FROM permissions WHERE code = :code"), {"code": code})
    for code in NEW_PLATFORM_CODES:
        bind.execute(
            sa.text(
                "DELETE FROM platform_role_permissions WHERE permission_id IN "
                "(SELECT id FROM platform_permissions WHERE code = :code)"
            ),
            {"code": code},
        )
        bind.execute(sa.text("DELETE FROM platform_permissions WHERE code = :code"), {"code": code})
