"""Phase 5 — billing integration framework (architecture ONLY).

No payment provider is approved and no production credentials exist,
so nothing in this module can move money. The registry
(``billing_providers``) is the integration point a future provider
driver plugs into:

- ``none`` — configured. Usage is metered locally (``usage_events``);
  no charges can occur.
- ``stripe`` — ``not_configured``. Configuring it, creating a checkout
  session, or issuing an invoice all fail with an honest 501 naming
  the missing approval/credentials.

When a provider IS approved, the work is: add a driver module
(``app/services/billing_<provider>.py``) implementing the provider
interface, store its credentials in the secrets manager (never in this
table — ``config`` holds non-secret settings only), and flip the
registry row to ``configured``. Until then every money-moving call
below is a 501 by design.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.subscriptions import BillingProvider, UsageEvent


class BillingNotConfigured(Exception):
    """Raised when a billing operation needs a provider that is not configured."""

    def __init__(self, provider: str | None = None):
        if provider:
            detail = (
                f"Billing provider '{provider}' is not configured: provider approval "
                "and production credentials are required before any billing operation. "
                "No charges can occur in this state."
            )
        else:
            detail = (
                "No billing provider is configured: provider approval and "
                "production credentials are required before any billing "
                "operation. No charges can occur in this state."
            )
        super().__init__(detail)
        self.provider = provider


def list_providers(session: Session) -> list[BillingProvider]:
    return list(session.execute(select(BillingProvider).order_by(BillingProvider.name)).scalars())


def get_provider(session: Session, name: str) -> BillingProvider | None:
    return session.execute(
        select(BillingProvider).where(BillingProvider.name == name)
    ).scalar_one_or_none()


def configured_provider(session: Session) -> BillingProvider | None:
    """The one configured provider, if any real one exists (``none`` does not count)."""
    row = session.execute(
        select(BillingProvider).where(
            BillingProvider.status == "configured", BillingProvider.name != "none"
        )
    ).scalar_one_or_none()
    return row


def require_configured_provider(session: Session, name: str) -> BillingProvider:
    """Return the named provider if configured, else raise honestly."""
    provider = get_provider(session, name)
    if provider is None:
        raise ValueError(f"Unknown billing provider: {name}")
    if provider.status != "configured":
        raise BillingNotConfigured(name)
    return provider


def usage_feed(session: Session, org_id: uuid.UUID, limit: int = 100) -> list[UsageEvent]:
    """The metering feed for an org — what a provider would bill from."""
    return list(
        session.execute(
            select(UsageEvent)
            .where(UsageEvent.organization_id == org_id)
            .order_by(UsageEvent.created_at.desc())
            .limit(limit)
        ).scalars()
    )


def create_checkout_session(session: Session, org_id: uuid.UUID, plan_slug: str) -> dict:
    """501 by design: no billing provider is configured."""
    raise BillingNotConfigured()


def create_invoice(session: Session, org_id: uuid.UUID, period_start) -> dict:
    """501 by design: no billing provider is configured."""
    raise BillingNotConfigured()
