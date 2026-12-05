"""Phase 5 — operations monitoring: alert rules and fired alerts.

``ops_alert_rules`` are platform-managed: a metric, a threshold, and a
channel. Evaluation runs on a Celery beat task (every 5 minutes) and on
demand through the platform API. ``ops_alerts`` records each firing;
an alert is resolved when the metric returns below threshold (or by a
platform admin). Channels: ``log`` (always available) and ``webhook``
(best-effort POST of the alert payload; a failed webhook never fails
evaluation).

Supported metrics (see app/services/ops_service.py):
- ``celery_queue_depth`` — length of the longest Celery broker queue.
- ``db_latency_ms`` — time for a ``SELECT 1`` round trip.
- ``failed_email_deliveries_1h`` — email_deliveries rows with a failed
  outcome in the last hour.
"""

from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import Boolean, Integer, Numeric, String, Text
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, created_at_col, tz_col, updated_at_col, uuid_pk


class OpsAlertRule(Base):
    __tablename__ = "ops_alert_rules"

    id: Mapped[uuid.UUID] = uuid_pk()
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    metric: Mapped[str] = mapped_column(String(50), nullable=False, index=True)
    # Currently only "gt" (observed > threshold fires).
    comparison: Mapped[str] = mapped_column(String(10), nullable=False, server_default="gt")
    threshold: Mapped[float] = mapped_column(Numeric(12, 3), nullable=False)
    window_minutes: Mapped[int] = mapped_column(Integer, nullable=False, server_default="5")
    # log | webhook
    channel: Mapped[str] = mapped_column(String(20), nullable=False, server_default="log")
    webhook_url: Mapped[str | None] = mapped_column(Text, nullable=True)
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, server_default="true")
    created_by_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True), nullable=True)
    created_at: Mapped[datetime] = created_at_col()
    updated_at: Mapped[datetime] = updated_at_col()


class OpsAlert(Base):
    __tablename__ = "ops_alerts"

    id: Mapped[uuid.UUID] = uuid_pk()
    rule_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True),
        # No FK: a deleted rule must not erase the alert history.
        nullable=False,
        index=True,
    )
    metric: Mapped[str] = mapped_column(String(50), nullable=False)
    observed_value: Mapped[float] = mapped_column(Numeric(12, 3), nullable=False)
    threshold: Mapped[float] = mapped_column(Numeric(12, 3), nullable=False)
    # firing | resolved
    status: Mapped[str] = mapped_column(String(20), nullable=False, server_default="firing")
    detail: Mapped[dict] = mapped_column(JSONB, nullable=False, server_default="{}")
    fired_at: Mapped[datetime] = tz_col(nullable=False)
    resolved_at: Mapped[datetime | None] = tz_col()
    created_at: Mapped[datetime] = created_at_col()
