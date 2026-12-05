"""Phase 5 — platform multi-tenant administration.

Tenant reads and writes go through the narrow SECURITY DEFINER
functions (migration 0020: ``platform_tenant_health``,
``platform_set_org_active``, ``platform_revoke_org_sessions``) — a
platform session cannot read or write tenant tables through the ORM
at all, so these functions are the only path. Every action is written
to the platform audit log.

Suspending a tenant sets ``organizations.is_active = false`` (which
``get_principal`` and org login enforce — suspended users cannot
authenticate or call the API) and revokes every live refresh session
of the organization immediately. Reactivation restores access; users
must sign in again (their refresh tokens were revoked).
"""

from __future__ import annotations

import uuid

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.models.subscriptions import SubscriptionPlan
from app.services import platform_service


def _health_row_to_dict(row) -> dict:
    return {
        "organization_id": str(row["org_id"]),
        "name": row["name"],
        "slug": row["slug"],
        "is_active": row["is_active"],
        "created_at": row["created_at"].isoformat() if row["created_at"] else None,
        "users": {
            "active": int(row["users_active"]),
            "suspended": int(row["users_suspended"]),
            "pending_invites": int(row["pending_invites"]),
        },
        "endpoints": {"total": int(row["endpoints_total"]), "online": int(row["endpoints_online"])},
        "tickets": {
            "open": int(row["tickets_open"]),
            "total": int(row["tickets_total"]),
            "this_month": int(row["tickets_this_month"]),
        },
        "onboarding": {
            "current_step": row["onboarding_current_step"],
            "completed_at": row["onboarding_completed_at"].isoformat() if row["onboarding_completed_at"] else None,
        },
        "subscription": {
            "plan": row["plan_slug"],
            "status": row["subscription_status"],
            "trial_ends_at": row["trial_ends_at"].isoformat() if row["trial_ends_at"] else None,
        },
        "storage_mb": int(row["storage_mb"]),
        "last_activity_at": row["last_activity_at"].isoformat() if row["last_activity_at"] else None,
    }


def tenant_health(session: Session, org_id: uuid.UUID) -> dict | None:
    row = (
        session.execute(text("SELECT * FROM platform_tenant_health(:id)"), {"id": org_id})
        .mappings()
        .first()
    )
    # Same all-NULL-row trap as the subscription functions: a NULL
    # composite return still yields one row from SELECT * FROM f().
    # (The health function's id column is org_id, not organization_id.)
    if row is None or row["org_id"] is None:
        return None
    return _health_row_to_dict(row)


def _usage_for_health(health: dict, plans: dict) -> dict:
    usage = {
        "seats": health["users"]["active"] + health["users"]["pending_invites"],
        "endpoints": health["endpoints"]["total"],
        "tickets": health["tickets"]["this_month"],
        "storage_mb": health["storage_mb"],
    }
    plan = plans.get(health["subscription"]["plan"]) if health["subscription"]["plan"] else None
    limits = (
        {
            "seats": plan.seats_limit,
            "endpoints": plan.endpoints_limit,
            "tickets": plan.tickets_per_month_limit,
            "storage_mb": plan.storage_mb_limit,
        }
        if plan
        else {"seats": None, "endpoints": None, "tickets": None, "storage_mb": None}
    )
    over_limit = {d: (limits[d] is not None and usage[d] >= limits[d]) for d in usage}
    return {
        "organization_id": health["organization_id"],
        "name": health["name"],
        "slug": health["slug"],
        "is_active": health["is_active"],
        "plan": health["subscription"]["plan"],
        "subscription_status": health["subscription"]["status"],
        "usage": usage,
        "limits": limits,
        "over_limit": over_limit,
    }


def tenant_usage(session: Session, org_id: uuid.UUID) -> dict | None:
    """One tenant's usage vs its plan limits (Org Management dashboard)."""
    health = tenant_health(session, org_id)
    if health is None:
        return None
    plans = {p.slug: p for p in session.execute(select(SubscriptionPlan)).scalars()}
    return _usage_for_health(health, plans)


def tenant_audit(
    session: Session,
    org_id: uuid.UUID,
    *,
    limit: int = 100,
    offset: int = 0,
    action: str | None = None,
) -> list[dict]:
    """Tenant audit history (activity + audit feed), newest first.

    Reads through the SECURITY DEFINER function — a platform session
    cannot read ``audit_logs`` through the ORM. The caller audits the
    read itself in the platform log.
    """
    rows = (
        session.execute(
            text("SELECT * FROM platform_org_audit(:org, :limit, :offset, :action)"),
            {"org": org_id, "limit": limit, "offset": offset, "action": action},
        )
        .mappings()
        .all()
    )
    return [
        {
            "id": r["id"],
            "organization_id": r["organization_id"],
            "actor_id": r["actor_id"],
            "action": r["action"],
            "resource_type": r["resource_type"],
            "resource_id": r["resource_id"],
            "outcome": r["outcome"],
            "metadata": r["metadata"] or {},
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def tenant_usage_overview(session: Session) -> list[dict]:
    """Every tenant with live usage vs its plan limits (platform view)."""
    plans = {p.slug: p for p in session.execute(select(SubscriptionPlan)).scalars()}
    tenants = platform_service.list_tenants(session)
    overview = []
    for tenant in tenants:
        health = tenant_health(session, tenant["id"])
        if health is None:
            continue
        overview.append(_usage_for_health(health, plans))
    return overview


def suspend_tenant(session: Session, actor_id: uuid.UUID, org_id: uuid.UUID) -> dict | None:
    """Suspend a tenant: deactivate the org + revoke its refresh sessions."""
    health = tenant_health(session, org_id)
    if health is None:
        return None
    session.execute(text("SELECT platform_set_org_active(:id, false)"), {"id": org_id})
    revoked = session.execute(
        text("SELECT platform_revoke_org_sessions(:id)"), {"id": org_id}
    ).scalar_one()
    platform_service.write_platform_audit(
        session,
        actor_id=actor_id,
        action=audit_mod.PLATFORM_TENANT_SUSPENDED,
        resource_type="organization",
        resource_id=str(org_id),
        organization_id=org_id,
        outcome="success",
        metadata={"sessions_revoked": int(revoked or 0)},
    )
    session.flush()
    health["is_active"] = False
    health["sessions_revoked"] = int(revoked or 0)
    return health


def reactivate_tenant(session: Session, actor_id: uuid.UUID, org_id: uuid.UUID) -> dict | None:
    health = tenant_health(session, org_id)
    if health is None:
        return None
    session.execute(text("SELECT platform_set_org_active(:id, true)"), {"id": org_id})
    platform_service.write_platform_audit(
        session,
        actor_id=actor_id,
        action=audit_mod.PLATFORM_TENANT_REACTIVATED,
        resource_type="organization",
        resource_id=str(org_id),
        organization_id=org_id,
        outcome="success",
        metadata={},
    )
    session.flush()
    health["is_active"] = True
    return health
