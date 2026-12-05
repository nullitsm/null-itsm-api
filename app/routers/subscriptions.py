"""Subscriptions, entitlements, and usage metering (Phase 5).

Org-domain reads: any org member with ``subscriptions:read`` /
``usage:read`` (the Organization Administrator template holds all of
them via "*"). Plan assignment is a PLATFORM action (see
``app/routers/platform.py``) — an organization cannot grant itself a
bigger plan; upgrades go through billing checkout (501 until a
provider is approved).
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import Forbidden, Principal, get_db, require_permission
from app.models.subscriptions import UsageSnapshot
from app.schemas import (
    OrgSubscriptionOut,
    SubscriptionPlanOut,
    UsageEventOut,
    UsageOut,
    UsageSnapshotOut,
)
from app.services import billing_service, subscription_service

router = APIRouter(prefix="/api/v1/subscriptions", tags=["subscriptions"])


def _plan_out(plan) -> SubscriptionPlanOut:
    return SubscriptionPlanOut(
        id=plan.id,
        slug=plan.slug,
        name=plan.name,
        description=plan.description,
        seats_limit=plan.seats_limit,
        endpoints_limit=plan.endpoints_limit,
        tickets_per_month_limit=plan.tickets_per_month_limit,
        storage_mb_limit=plan.storage_mb_limit,
        features=plan.features,
        price_cents=plan.price_cents,
        currency=plan.currency,
        billing_interval=plan.billing_interval,
        is_active=plan.is_active,
    )


def _check_org(principal: Principal, org_id: uuid.UUID) -> None:
    if org_id != principal.organization_id:
        raise Forbidden("Organization mismatch")


@router.get("/plans", response_model=list[SubscriptionPlanOut], summary="List subscription plans")
def list_plans(
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("subscriptions:read")),
):
    """The plan catalog (shared, read-only for org callers)."""
    return [_plan_out(p) for p in subscription_service.list_plans(session)]


@router.get(
    "/organizations/{org_id}",
    response_model=OrgSubscriptionOut,
    summary="Get the organization's subscription",
)
def get_subscription(
    org_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("subscriptions:read")),
):
    _check_org(principal, org_id)
    pair = subscription_service.get_subscription_with_plan(session, org_id)
    if pair is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="No subscription for this organization")
    sub, plan = pair
    return OrgSubscriptionOut(
        organization_id=org_id,
        plan=plan.slug,
        plan_name=plan.name,
        status=sub.status,
        started_at=sub.started_at,
        trial_ends_at=sub.trial_ends_at,
        current_period_start=sub.current_period_start,
        current_period_end=sub.current_period_end,
        cancelled_at=sub.cancelled_at,
    )


@router.get(
    "/organizations/{org_id}/usage",
    response_model=UsageOut,
    summary="Current usage vs plan limits",
)
def get_usage(
    org_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("usage:read")),
):
    """Live usage derived from the source tables, with limits and remaining."""
    _check_org(principal, org_id)
    return subscription_service.usage_with_limits(session, org_id)


@router.get(
    "/organizations/{org_id}/usage/history",
    response_model=list[UsageSnapshotOut],
    summary="Monthly usage snapshots",
)
def get_usage_history(
    org_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("usage:read")),
):
    _check_org(principal, org_id)
    rows = session.execute(
        select(UsageSnapshot)
        .where(UsageSnapshot.organization_id == org_id)
        .order_by(UsageSnapshot.period_start.desc())
    ).scalars()
    return [
        UsageSnapshotOut(
            id=r.id,
            organization_id=r.organization_id,
            period_start=r.period_start,
            period_end=r.period_end,
            seats=r.seats,
            endpoints=r.endpoints,
            tickets=r.tickets,
            storage_mb=r.storage_mb,
            limits=r.limits,
            over_limit=r.over_limit,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.get(
    "/organizations/{org_id}/usage/events",
    response_model=list[UsageEventOut],
    summary="Metering feed (billing feed)",
)
def get_usage_events(
    org_id: uuid.UUID,
    limit: int = Query(default=100, ge=1, le=500),
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("usage:read")),
):
    """The append-only metering feed — what a billing provider would bill from."""
    _check_org(principal, org_id)
    return [
        UsageEventOut(
            id=e.id,
            organization_id=e.organization_id,
            dimension=e.dimension,
            delta=e.delta,
            period_start=e.period_start,
            source=e.source,
            metadata=e.metadata_,
            created_at=e.created_at,
        )
        for e in billing_service.usage_feed(session, org_id, limit=limit)
    ]


@router.post(
    "/organizations/{org_id}/usage/snapshot",
    response_model=UsageSnapshotOut,
    summary="Take a usage snapshot now",
)
def take_usage_snapshot(
    org_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("subscriptions:manage")),
):
    """Roll up live usage vs the plan limits in force for this month."""
    _check_org(principal, org_id)
    snapshot = subscription_service.take_snapshot(session, org_id)
    session.commit()
    return UsageSnapshotOut(
        id=snapshot.id,
        organization_id=snapshot.organization_id,
        period_start=snapshot.period_start,
        period_end=snapshot.period_end,
        seats=snapshot.seats,
        endpoints=snapshot.endpoints,
        tickets=snapshot.tickets,
        storage_mb=snapshot.storage_mb,
        limits=snapshot.limits,
        over_limit=snapshot.over_limit,
        created_at=snapshot.created_at,
    )
