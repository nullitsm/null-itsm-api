"""Billing — org-domain view (Phase 5, architecture only).

An organization can see its own subscription and the billing state.
No payment provider is configured, so the view is explicit about
that: ``billing_configured`` is false and no money-moving action
exists on this side. Checkout/invoices live on the platform router
and are honest 501s until a provider is approved.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends
from sqlalchemy.orm import Session

from app.deps import Forbidden, Principal, get_db, require_permission
from app.services import billing_service, subscription_service

router = APIRouter(prefix="/api/v1/organizations", tags=["billing"])


@router.get("/{org_id}/billing", summary="Billing state for the organization")
def get_billing(
    org_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("billing:read")),
):
    if org_id != principal.organization_id:
        raise Forbidden("Organization mismatch")
    pair = subscription_service.get_subscription_with_plan(session, org_id)
    providers = billing_service.list_providers(session)
    configured = billing_service.configured_provider(session)
    return {
        "organization_id": str(org_id),
        "subscription": (
            {
                "plan": pair[1].slug,
                "plan_name": pair[1].name,
                "status": pair[0].status,
                "trial_ends_at": pair[0].trial_ends_at.isoformat() if pair[0].trial_ends_at else None,
                "current_period_start": pair[0].current_period_start.isoformat(),
                "current_period_end": pair[0].current_period_end.isoformat(),
                "price_cents": pair[1].price_cents,
                "currency": pair[1].currency,
            }
            if pair
            else None
        ),
        "providers": [
            {"name": p.name, "display_name": p.display_name, "status": p.status} for p in providers
        ],
        "billing_configured": configured is not None,
        "note": (
            "No billing provider is configured. Usage is metered locally; "
            "no charges can occur until a provider is approved and configured."
            if configured is None
            else f"Billing provider '{configured.name}' is configured."
        ),
    }
