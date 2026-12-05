"""Phase 5 — subscriptions, entitlements, limits, and usage metering.

Usage is derived LIVE from the source tables (memberships, invitations,
endpoints, tickets, ticket attachments) — there is no second bookkeeping
ledger to drift. ``usage_events`` is the append-only metering feed a
future billing provider consumes; it is written at each metered action
but is never the source of truth for a limit check.

Limit enforcement rule (DECISIONS.md): a check applies ONLY when the
organization has a subscription AND the plan sets a non-null limit for
that dimension. An organization with no subscription row (factory/test
orgs, pre-Phase-5 data) is unlimited. ``check_limit`` raises
:class:`LimitExceeded` and, following the ``deps.py`` denial pattern,
commits the denial audit row before raising — every call site checks
BEFORE mutating anything, so that commit is safe.
"""

from __future__ import annotations

import uuid
from datetime import datetime, timezone

from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.models.auth import Invitation
from app.models.endpoints import Endpoint
from app.models.itsm import TicketAttachment
from app.models.platform import Membership
from app.models.subscriptions import (
    OrgSubscription,
    SubscriptionPlan,
    UsageEvent,
    UsageSnapshot,
)
from app.models.ticket import Ticket

TRIAL_PLAN_SLUG = "starter"
TRIAL_DAYS = 14

DIMENSIONS = ("seats", "endpoints", "tickets", "storage_mb")


class LimitExceeded(Exception):
    """A plan limit would be exceeded. Carries machine-readable detail."""

    def __init__(self, dimension: str, limit: int, current: int, plan_slug: str):
        super().__init__(f"{dimension} limit exceeded: {current}/{limit} on plan {plan_slug}")
        self.dimension = dimension
        self.limit = limit
        self.current = current
        self.plan_slug = plan_slug

    def detail(self) -> dict:
        return {
            "code": "limit_exceeded",
            "dimension": self.dimension,
            "limit": self.limit,
            "current": self.current,
            "plan": self.plan_slug,
            "message": (
                f"The {self.dimension} limit for your plan ({self.plan_slug}) "
                f"would be exceeded ({self.current + 1} of {self.limit}). "
                "Upgrade the plan or free capacity and try again."
            ),
        }


def current_period(now: datetime | None = None) -> tuple[datetime, datetime]:
    """The current calendar month as (start, end), UTC."""
    now = now or datetime.now(timezone.utc)
    start = now.replace(day=1, hour=0, minute=0, second=0, microsecond=0)
    if start.month == 12:
        end = start.replace(year=start.year + 1, month=1)
    else:
        end = start.replace(month=start.month + 1)
    return start, end


def list_plans(session: Session) -> list[SubscriptionPlan]:
    return list(
        session.execute(
            select(SubscriptionPlan)
            .where(SubscriptionPlan.is_active.is_(True))
            .order_by(SubscriptionPlan.sort_order)
        ).scalars()
    )


def get_plan_by_slug(session: Session, slug: str) -> SubscriptionPlan | None:
    return session.execute(
        select(SubscriptionPlan).where(SubscriptionPlan.slug == slug, SubscriptionPlan.is_active.is_(True))
    ).scalar_one_or_none()


def get_subscription(session: Session, org_id: uuid.UUID) -> OrgSubscription | None:
    return session.execute(
        select(OrgSubscription).where(OrgSubscription.organization_id == org_id)
    ).scalar_one_or_none()


def get_subscription_with_plan(session: Session, org_id: uuid.UUID) -> tuple[OrgSubscription, SubscriptionPlan] | None:
    sub = get_subscription(session, org_id)
    if sub is None:
        return None
    plan = session.get(SubscriptionPlan, sub.plan_id)
    if plan is None:
        return None
    return sub, plan


def _audit_subscription_change(
    session: Session,
    org_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    action: str,
    metadata: dict,
    platform_actor_id: uuid.UUID | None = None,
) -> None:
    """Audit a subscription change in the right log.

    Org callers (registration, org admin flows) write the org audit log.
    Platform callers write the platform audit log — a platform session
    has no org RLS context, so an org-audit INSERT would fail.
    """
    if platform_actor_id is not None:
        from app.services import platform_service

        platform_service.write_platform_audit(
            session,
            actor_id=platform_actor_id,
            action=action,
            resource_type="organization",
            resource_id=str(org_id),
            organization_id=org_id,
            outcome="success",
            metadata=metadata,
        )
    else:
        audit_mod.write_audit(
            session,
            organization_id=org_id,
            actor_id=actor_id,
            action=action,
            resource_type="organization",
            resource_id=str(org_id),
            outcome="success",
            metadata=metadata,
        )


def assign_subscription(
    session: Session,
    org_id: uuid.UUID,
    plan_slug: str,
    actor_id: uuid.UUID | None,
    *,
    status: str = "active",
    trial_days: int | None = None,
    platform_actor_id: uuid.UUID | None = None,
) -> tuple[OrgSubscription, SubscriptionPlan]:
    """Assign (or change) an organization's plan. Upserts the row.

    Platform callers (``platform_actor_id`` set) go through the
    SECURITY DEFINER function ``platform_assign_subscription``: a
    platform session has no org RLS context, so the ORM upsert would
    fail the ``org_subscriptions`` WITH CHECK. The function returns the
    row (or NULL for an unknown plan slug); the audit goes to the
    platform log. The previous plan is not visible from a platform
    session, so the platform audit records the new plan only — the
    previous assignment is in the earlier audit entries.
    """
    if platform_actor_id is not None:
        row = (
            session.execute(
                text("SELECT * FROM platform_assign_subscription(:org, :slug, :status)"),
                {"org": org_id, "slug": plan_slug, "status": status},
            )
            .mappings()
            .first()
        )
        # NOTE: a function declared RETURNS <composite> that returns NULL
        # still yields ONE row from SELECT * FROM f() — with every column
        # NULL. So "no row" must be detected by the NULL id, not by
        # `row is None` (which never fires for a composite return).
        if row is None or row["id"] is None:
            raise ValueError(f"Unknown subscription plan: {plan_slug}")
        plan = session.get(SubscriptionPlan, row["plan_id"])
        sub = OrgSubscription(
            id=row["id"],
            organization_id=row["organization_id"],
            plan_id=row["plan_id"],
            status=row["status"],
            started_at=row["started_at"],
            trial_ends_at=row["trial_ends_at"],
            current_period_start=row["current_period_start"],
            current_period_end=row["current_period_end"],
            cancelled_at=row["cancelled_at"],
        )
        _audit_subscription_change(
            session, org_id, actor_id, audit_mod.SUBSCRIPTION_CHANGED,
            {"plan": plan.slug, "status": status},
            platform_actor_id=platform_actor_id,
        )
        return sub, plan
    plan = get_plan_by_slug(session, plan_slug)
    if plan is None:
        raise ValueError(f"Unknown subscription plan: {plan_slug}")
    now = datetime.now(timezone.utc)
    period_start, period_end = current_period(now)
    existing = get_subscription(session, org_id)
    if existing is None:
        sub = OrgSubscription(
            organization_id=org_id,
            plan_id=plan.id,
            status=status,
            started_at=now,
            trial_ends_at=None,
            current_period_start=period_start,
            current_period_end=period_end,
        )
        if trial_days:
            from datetime import timedelta

            sub.trial_ends_at = now + timedelta(days=trial_days)
        session.add(sub)
        action = audit_mod.SUBSCRIPTION_ASSIGNED
        _audit_subscription_change(
            session, org_id, actor_id, action, {"plan": plan.slug, "status": status},
            platform_actor_id=platform_actor_id,
        )
        session.flush()
        return sub, plan
    old_plan = session.get(SubscriptionPlan, existing.plan_id)
    existing.plan_id = plan.id
    existing.status = status
    existing.current_period_start = period_start
    existing.current_period_end = period_end
    existing.cancelled_at = None
    if trial_days:
        from datetime import timedelta

        existing.trial_ends_at = now + timedelta(days=trial_days)
    else:
        existing.trial_ends_at = None
    sub = existing
    old_slug = old_plan.slug if old_plan else None
    _audit_subscription_change(
        session, org_id, actor_id, audit_mod.SUBSCRIPTION_CHANGED,
        {"from_plan": old_slug, "to_plan": plan.slug, "status": status},
        platform_actor_id=platform_actor_id,
    )
    session.flush()
    return sub, plan


def ensure_trial_subscription(session: Session, org_id: uuid.UUID) -> tuple[OrgSubscription, SubscriptionPlan]:
    """Give a newly registered org its trial subscription (idempotent)."""
    existing = get_subscription_with_plan(session, org_id)
    if existing is not None:
        return existing
    return assign_subscription(session, org_id, TRIAL_PLAN_SLUG, None, status="trialing", trial_days=TRIAL_DAYS)


def cancel_subscription(
    session: Session,
    org_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    platform_actor_id: uuid.UUID | None = None,
) -> OrgSubscription | None:
    if platform_actor_id is not None:
        row = (
            session.execute(
                text("SELECT * FROM platform_cancel_subscription(:org)"),
                {"org": org_id},
            )
            .mappings()
            .first()
        )
        # Same all-NULL-row trap as assign: a NULL composite return
        # still yields one row from SELECT * FROM f().
        if row is None or row["id"] is None:
            return None
        sub = OrgSubscription(
            id=row["id"],
            organization_id=row["organization_id"],
            plan_id=row["plan_id"],
            status=row["status"],
            started_at=row["started_at"],
            trial_ends_at=row["trial_ends_at"],
            current_period_start=row["current_period_start"],
            current_period_end=row["current_period_end"],
            cancelled_at=row["cancelled_at"],
        )
        _audit_subscription_change(
            session, org_id, actor_id, audit_mod.SUBSCRIPTION_CANCELLED, {},
            platform_actor_id=platform_actor_id,
        )
        return sub
    sub = get_subscription(session, org_id)
    if sub is None:
        return None
    sub.status = "cancelled"
    sub.cancelled_at = datetime.now(timezone.utc)
    _audit_subscription_change(
        session, org_id, actor_id, audit_mod.SUBSCRIPTION_CANCELLED, {},
        platform_actor_id=platform_actor_id,
    )
    session.flush()
    return sub


def live_usage(session: Session, org_id: uuid.UUID, now: datetime | None = None) -> dict[str, int]:
    """Current usage, derived live from the source tables."""
    period_start, _ = current_period(now)
    seats = session.execute(
        select(func.count())
        .select_from(Membership)
        .where(Membership.organization_id == org_id, Membership.status == "active")
    ).scalar_one()
    pending_invites = session.execute(
        select(func.count())
        .select_from(Invitation)
        .where(Invitation.organization_id == org_id, Invitation.status == "pending")
    ).scalar_one()
    endpoints = session.execute(
        select(func.count())
        .select_from(Endpoint)
        .where(Endpoint.organization_id == org_id, Endpoint.status != "unenrolled")
    ).scalar_one()
    tickets = session.execute(
        select(func.count())
        .select_from(Ticket)
        .where(Ticket.organization_id == org_id, Ticket.created_at >= period_start)
    ).scalar_one()
    storage_bytes = session.execute(
        select(func.coalesce(func.sum(TicketAttachment.size_bytes), 0)).where(
            TicketAttachment.organization_id == org_id
        )
    ).scalar_one()
    return {
        "seats": int(seats) + int(pending_invites),
        "endpoints": int(endpoints),
        "tickets": int(tickets),
        "storage_mb": int(storage_bytes) // (1024 * 1024),
    }


def plan_limits(plan: SubscriptionPlan) -> dict[str, int | None]:
    return {
        "seats": plan.seats_limit,
        "endpoints": plan.endpoints_limit,
        "tickets": plan.tickets_per_month_limit,
        "storage_mb": plan.storage_mb_limit,
    }


def usage_with_limits(session: Session, org_id: uuid.UUID) -> dict:
    """Usage + limits + remaining + over-limit flags for the org."""
    usage = live_usage(session, org_id)
    pair = get_subscription_with_plan(session, org_id)
    if pair is None:
        return {
            "organization_id": str(org_id),
            "plan": None,
            "status": None,
            "usage": usage,
            "limits": {d: None for d in DIMENSIONS},
            "remaining": {d: None for d in DIMENSIONS},
            "over_limit": {d: False for d in DIMENSIONS},
        }
    sub, plan = pair
    limits = plan_limits(plan)
    remaining = {d: (None if limits[d] is None else max(0, limits[d] - usage[d])) for d in DIMENSIONS}
    over = {d: (limits[d] is not None and usage[d] >= limits[d]) for d in DIMENSIONS}
    return {
        "organization_id": str(org_id),
        "plan": plan.slug,
        "status": sub.status,
        "trial_ends_at": sub.trial_ends_at.isoformat() if sub.trial_ends_at else None,
        "period_start": sub.current_period_start.isoformat(),
        "period_end": sub.current_period_end.isoformat(),
        "usage": usage,
        "limits": limits,
        "remaining": remaining,
        "over_limit": over,
    }


def check_limit(session: Session, org_id: uuid.UUID, dimension: str, delta: int = 1) -> None:
    """Raise LimitExceeded if adding ``delta`` would exceed the plan limit.

    No subscription, or a NULL limit for the dimension, means unlimited.
    The denial is audit-logged and committed before raising (deps.py
    denial pattern); call sites MUST check before mutating anything.
    """
    if dimension not in DIMENSIONS:
        raise ValueError(f"Unknown usage dimension: {dimension}")
    pair = get_subscription_with_plan(session, org_id)
    if pair is None:
        return
    sub, plan = pair
    limit = plan_limits(plan)[dimension]
    if limit is None:
        return
    current = live_usage(session, org_id)[dimension]
    if current + delta > limit:
        audit_mod.write_audit(
            session,
            organization_id=org_id,
            actor_id=None,
            action=audit_mod.USAGE_LIMIT_EXCEEDED,
            resource_type="organization",
            resource_id=str(org_id),
            outcome="denied",
            metadata={"dimension": dimension, "limit": limit, "current": current, "plan": plan.slug},
        )
        session.commit()
        raise LimitExceeded(dimension, limit, current, plan.slug)


def record_usage_event(
    session: Session,
    org_id: uuid.UUID,
    dimension: str,
    delta: int,
    source: str,
    metadata: dict | None = None,
) -> UsageEvent:
    """Append one row to the metering feed (never the source of truth)."""
    period_start, _ = current_period()
    event = UsageEvent(
        organization_id=org_id,
        dimension=dimension,
        delta=delta,
        period_start=period_start,
        source=source,
        metadata_=metadata or {},
    )
    session.add(event)
    session.flush()
    return event


def take_snapshot(session: Session, org_id: uuid.UUID, now: datetime | None = None) -> UsageSnapshot:
    """Roll up live usage vs the plan limits in force for this month."""
    now = now or datetime.now(timezone.utc)
    period_start, period_end = current_period(now)
    usage = live_usage(session, org_id, now)
    pair = get_subscription_with_plan(session, org_id)
    limits = plan_limits(pair[1]) if pair else {d: None for d in DIMENSIONS}
    over = {d: (limits[d] is not None and usage[d] >= limits[d]) for d in DIMENSIONS}
    existing = session.execute(
        select(UsageSnapshot).where(
            UsageSnapshot.organization_id == org_id, UsageSnapshot.period_start == period_start
        )
    ).scalar_one_or_none()
    if existing is not None:
        existing.seats = usage["seats"]
        existing.endpoints = usage["endpoints"]
        existing.tickets = usage["tickets"]
        existing.storage_mb = usage["storage_mb"]
        existing.limits = limits
        existing.over_limit = over
        snapshot = existing
    else:
        snapshot = UsageSnapshot(
            organization_id=org_id,
            period_start=period_start,
            period_end=period_end,
            seats=usage["seats"],
            endpoints=usage["endpoints"],
            tickets=usage["tickets"],
            storage_mb=usage["storage_mb"],
            limits=limits,
            over_limit=over,
        )
        session.add(snapshot)
    audit_mod.write_audit(
        session,
        organization_id=org_id,
        actor_id=None,
        action=audit_mod.USAGE_SNAPSHOT_CREATED,
        resource_type="usage_snapshot",
        resource_id=str(snapshot.id) if snapshot.id else "pending",
        outcome="success",
        metadata={"period_start": period_start.isoformat(), "over_limit": over},
    )
    session.flush()
    return snapshot
