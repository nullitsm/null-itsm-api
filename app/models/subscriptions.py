"""Phase 5 — subscriptions, entitlements, usage metering, billing framework.

- ``subscription_plans``: shared plan catalog (no organization_id — the
  same precedent as the ``permissions`` catalog: readable by any
  authenticated session, writable only through the platform API).
  A NULL limit means "unlimited" for that dimension. ``price_cents``
  NULL means custom/quote pricing (Enterprise); prices are catalog
  data only — no payment provider is connected (see
  ``billing_providers`` and docs/BILLING.md).
- ``org_subscriptions``: one row per organization (unique org_id).
- ``usage_events``: append-only metering feed (SELECT + INSERT only,
  like the audit log) — the feed a future billing provider consumes.
- ``usage_snapshots``: monthly rollup per organization, produced by the
  Celery snapshot task (and manually via the API).
- ``billing_providers``: integration-framework registry. ``none`` is the
  only configured provider; any real provider is ``not_configured``
  until a provider is approved AND credentials are supplied out of band
  (never in code, never in this table — this table holds non-secret
  config only). No charges can occur while the registry has no
  configured real provider.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, ForeignKey, Integer, String, Text, UniqueConstraint
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_col, tz_col, updated_at_col, uuid_pk


def _org_fk(nullable: bool = False) -> Mapped[uuid.UUID | None]:
    return mapped_column(
        UUID(as_uuid=True),
        ForeignKey("organizations.id", ondelete="CASCADE"),
        nullable=nullable,
        index=True,
    )


class SubscriptionPlan(Base):
    __tablename__ = "subscription_plans"

    id: Mapped[uuid.UUID] = uuid_pk()
    slug: Mapped[str] = mapped_column(String(50), nullable=False, unique=True, index=True)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    description: Mapped[str] = mapped_column(Text, nullable=False, server_default="")
    # NULL limit = unlimited for that dimension.
    seats_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    endpoints_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    tickets_per_month_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    storage_mb_limit: Mapped[int | None] = mapped_column(Integer, nullable=True)
    # Feature flags, e.g. {"patching": true, "vulnerabilities": true,
    # "sso": false, "custom_dashboards": false}.
    features: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    # Catalog price only (USD cents, monthly). NULL = custom/quote pricing.
    price_cents: Mapped[int | None] = mapped_column(Integer, nullable=True)
    currency: Mapped[str] = mapped_column(String(3), nullable=False, server_default="USD")
    billing_interval: Mapped[str] = mapped_column(String(20), nullable=False, server_default="monthly")
    is_active: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    sort_order: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()


# Seeded by migration 0020. Trial defaults are intentionally generous:
# enforcement is a mechanism, not a paywall for a young product.
SEEDED_PLANS: list[dict] = [
    {
        "slug": "starter",
        "name": "Starter",
        "description": "For small teams getting started with NULL ITSM. 14-day trial, then Starter terms.",
        "seats_limit": 25,
        "endpoints_limit": 100,
        "tickets_per_month_limit": 1000,
        "storage_mb_limit": 10240,
        "features": {
            "patching": True,
            "vulnerabilities": True,
            "knowledge": True,
            "service_catalog": True,
            "sso": False,
            "scim": False,
            "custom_dashboards": False,
            "api_access": True,
        },
        "price_cents": 0,
        "currency": "USD",
        "billing_interval": "monthly",
        "sort_order": 1,
    },
    {
        "slug": "professional",
        "name": "Professional",
        "description": "For growing IT teams: more seats and endpoints, SSO, and custom dashboards.",
        "seats_limit": 50,
        "endpoints_limit": 250,
        "tickets_per_month_limit": 2500,
        "storage_mb_limit": 51200,
        "features": {
            "patching": True,
            "vulnerabilities": True,
            "knowledge": True,
            "service_catalog": True,
            "sso": True,
            "scim": True,
            "custom_dashboards": True,
            "api_access": True,
        },
        "price_cents": 4900,
        "currency": "USD",
        "billing_interval": "monthly",
        "sort_order": 2,
    },
    {
        "slug": "enterprise",
        "name": "Enterprise",
        "description": "Unlimited seats, endpoints, and tickets. Custom pricing — contact sales.",
        "seats_limit": None,
        "endpoints_limit": None,
        "tickets_per_month_limit": None,
        "storage_mb_limit": None,
        "features": {
            "patching": True,
            "vulnerabilities": True,
            "knowledge": True,
            "service_catalog": True,
            "sso": True,
            "scim": True,
            "custom_dashboards": True,
            "api_access": True,
            "dedicated_support": True,
        },
        "price_cents": None,
        "currency": "USD",
        "billing_interval": "monthly",
        "sort_order": 3,
    },
]


class OrgSubscription(Base):
    __tablename__ = "org_subscriptions"
    __table_args__ = (UniqueConstraint("organization_id", name="uq_org_subscription_org"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_fk()
    plan_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), ForeignKey("subscription_plans.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    # trialing | active | past_due | suspended | cancelled
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default="trialing")
    started_at: Mapped[datetime] = tz_col(nullable=False)
    trial_ends_at: Mapped[datetime | None] = tz_col()
    current_period_start: Mapped[datetime] = tz_col(nullable=False)
    current_period_end: Mapped[datetime] = tz_col(nullable=False)
    cancelled_at: Mapped[datetime | None] = tz_col()
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()


class UsageEvent(Base):
    """Append-only metering feed. One row per metered increment.

    ``dimension``: seats | endpoints | tickets | storage_mb.
    ``delta`` is signed (negative on release, e.g. member removal or
    endpoint unenrollment). ``period_start`` is the first day of the
    calendar month the event belongs to.
    """

    __tablename__ = "usage_events"

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_fk()
    dimension: Mapped[str] = mapped_column(String(20), nullable=False, index=True)
    delta: Mapped[int] = mapped_column(Integer, nullable=False)
    period_start: Mapped[datetime] = tz_col(nullable=False)
    # e.g. "ticket.create", "endpoint.enroll", "membership.invite",
    # "membership.accept", "membership.remove", "attachment.upload".
    source: Mapped[str] = mapped_column(String(50), nullable=False, server_default="")
    metadata_: Mapped[dict] = mapped_column("metadata", JSONB, nullable=False, server_default="{}")
    created_at: Mapped[datetime] = created_at_col()


class UsageSnapshot(Base):
    """Monthly rollup of live usage vs the plan limits in force."""

    __tablename__ = "usage_snapshots"
    __table_args__ = (UniqueConstraint("organization_id", "period_start", name="uq_usage_snapshot_org_period"),)

    id: Mapped[uuid.UUID] = uuid_pk()
    organization_id: Mapped[uuid.UUID] = _org_fk()
    period_start: Mapped[datetime] = tz_col(nullable=False)
    period_end: Mapped[datetime] = tz_col(nullable=False)
    seats: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    endpoints: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    tickets: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    storage_mb: Mapped[int] = mapped_column(Integer, nullable=False, server_default="0")
    # The limits in force when the snapshot was taken.
    limits: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    # Dimensions over their limit at snapshot time, e.g. {"seats": true}.
    over_limit: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    created_at: Mapped[datetime] = created_at_col()


class BillingProvider(Base):
    """Billing-provider registry (integration framework, architecture only).

    ``status``: not_configured | configured | disabled. Only ``none``
    ships configured. A real provider becomes ``configured`` only after
    provider approval AND credentials supplied out of band (environment /
    secrets manager) — credentials are NEVER stored in this table.
    ``config`` holds non-secret provider settings only.
    """

    __tablename__ = "billing_providers"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(50), nullable=False, unique=True, index=True)
    display_name: Mapped[str] = mapped_column(String(100), nullable=False)
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default="not_configured")
    capabilities: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    config: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()


SEEDED_BILLING_PROVIDERS: list[dict] = [
    {
        "name": "none",
        "display_name": "No billing provider",
        "status": "configured",
        "capabilities": {"subscriptions": False, "invoices": False, "metering": True},
        "config": {"note": "Usage is metered locally; no charges can occur."},
    },
    {
        "name": "stripe",
        "display_name": "Stripe",
        "status": "not_configured",
        "capabilities": {"subscriptions": True, "invoices": True, "metering": True},
        "config": {"note": "Provider approval and production credentials required before configuration."},
    },
]
