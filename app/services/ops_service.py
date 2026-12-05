"""Phase 5 — operations monitoring: metrics collection and alert evaluation.

Metrics are measured live (never invented): DB latency is a timed
``SELECT 1``; queue depth is the real Celery broker queue length;
counts come from the ``ops_platform_counts()`` SECURITY DEFINER
function (migration 0020), which is the narrow, owner-owned bypass for
cross-tenant aggregates — the same pattern as ``list_organization_ids``
(0008). A metric that cannot be measured returns ``None`` and its
rules are skipped for that run (a missing measurement never fires an
alert, and never resolves one either).

Alert evaluation runs on a Celery beat task (every 5 minutes) and on
demand through the platform API. Webhook delivery is best-effort and
never fails evaluation.
"""

from __future__ import annotations

import logging
import time
import uuid
from datetime import datetime, timezone

import httpx
import redis
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.config import get_settings
from app.models.ops import OpsAlert, OpsAlertRule
from app.services import platform_service

logger = logging.getLogger("null.ops")

PROCESS_STARTED_AT = time.time()

# The Celery broker's default queue name.
CELERY_QUEUE_NAME = "celery"

SUPPORTED_METRICS = ("celery_queue_depth", "db_latency_ms", "failed_email_deliveries_1h")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def measure_db_latency_ms(session: Session) -> float | None:
    try:
        start = time.monotonic()
        session.execute(text("SELECT 1"))
        return round((time.monotonic() - start) * 1000, 2)
    except Exception as exc:  # noqa: BLE001 — a failed measurement is None, not an error
        logger.warning("db latency measurement failed: %s", exc)
        return None


def measure_redis() -> tuple[float | None, int | None]:
    """(ping latency ms, celery queue depth). None when Redis is unreachable."""
    settings = get_settings()
    try:
        client = redis.Redis.from_url(settings.celery_broker_url, socket_connect_timeout=2)
        start = time.monotonic()
        client.ping()
        latency_ms = round((time.monotonic() - start) * 1000, 2)
        depth = client.llen(CELERY_QUEUE_NAME)
        return latency_ms, int(depth)
    except Exception as exc:  # noqa: BLE001
        logger.warning("redis measurement failed: %s", exc)
        return None, None


def platform_counts(session: Session) -> dict[str, int]:
    """Cross-tenant aggregate counts via the SECURITY DEFINER function."""
    row = session.execute(text("SELECT * FROM ops_platform_counts()")).mappings().first()
    if row is None:
        return {"organizations": 0, "users": 0, "endpoints": 0, "open_tickets": 0, "failed_emails_1h": 0}
    return {key: int(row[key]) for key in ("organizations", "users", "endpoints", "open_tickets", "failed_emails_1h")}


def collect_metrics(session: Session) -> dict:
    """All live operational metrics in one dict (values may be None)."""
    db_latency = measure_db_latency_ms(session)
    redis_latency, queue_depth = measure_redis()
    counts = platform_counts(session)
    return {
        "collected_at": _now().isoformat(),
        "uptime_seconds": int(time.time() - PROCESS_STARTED_AT),
        "db_latency_ms": db_latency,
        "redis_latency_ms": redis_latency,
        "celery_queue_depth": queue_depth,
        "counts": counts,
    }


def measure_metric(session: Session, metric: str) -> float | None:
    """Measure one alertable metric. None when it cannot be measured."""
    if metric == "db_latency_ms":
        return measure_db_latency_ms(session)
    if metric == "celery_queue_depth":
        _, depth = measure_redis()
        return float(depth) if depth is not None else None
    if metric == "failed_email_deliveries_1h":
        counts = platform_counts(session)
        return float(counts["failed_emails_1h"])
    raise ValueError(f"Unknown ops metric: {metric}")


def _deliver_webhook(rule: OpsAlertRule, payload: dict) -> None:
    if not rule.webhook_url:
        return
    try:
        with httpx.Client(timeout=5.0) as client:
            response = client.post(rule.webhook_url, json=payload)
            logger.info("ops webhook for rule %s -> %s", rule.id, response.status_code)
    except Exception as exc:  # noqa: BLE001 — webhook failure never fails evaluation
        logger.warning("ops webhook for rule %s failed: %s", rule.id, exc)


def _alert_meta(rule: OpsAlertRule, observed: float) -> dict:
    """Shared metadata/payload for one evaluation result."""
    return {
        "rule": rule.name,
        "metric": rule.metric,
        "observed": observed,
        "threshold": float(rule.threshold),
    }


def evaluate_rule(session: Session, rule: OpsAlertRule, actor_id: uuid.UUID | None = None) -> dict:
    """Evaluate one rule. Returns {rule_id, metric, observed, fired, alert_id}."""
    observed = measure_metric(session, rule.metric)
    if observed is None:
        logger.info("ops rule %s (%s): metric unavailable, skipped", rule.id, rule.metric)
        return {"rule_id": str(rule.id), "metric": rule.metric, "observed": None, "fired": False, "alert_id": None}
    firing = observed > float(rule.threshold) if rule.comparison == "gt" else False
    existing = session.execute(
        select(OpsAlert)
        .where(OpsAlert.rule_id == rule.id, OpsAlert.status == "firing")
        .order_by(OpsAlert.fired_at.desc())
    ).scalar_one_or_none()
    if firing and existing is None:
        alert = OpsAlert(
            rule_id=rule.id,
            metric=rule.metric,
            observed_value=observed,
            threshold=rule.threshold,
            status="firing",
            detail={"channel": rule.channel},
            fired_at=_now(),
        )
        session.add(alert)
        session.flush()
        platform_service.write_platform_audit(
            session,
            actor_id=actor_id,
            action=audit_mod.OPS_ALERT_FIRED,
            resource_type="ops_alert",
            resource_id=str(alert.id),
            outcome="success",
            metadata=_alert_meta(rule, observed),
        )
        _deliver_webhook(
            rule,
            {**_alert_meta(rule, observed), "status": "firing"},
        )
        session.flush()
        return {
            "rule_id": str(rule.id),
            "metric": rule.metric,
            "observed": observed,
            "fired": True,
            "alert_id": str(alert.id),
        }
    if not firing and existing is not None:
        existing.status = "resolved"
        existing.resolved_at = _now()
        platform_service.write_platform_audit(
            session,
            actor_id=actor_id,
            action=audit_mod.OPS_ALERT_RESOLVED,
            resource_type="ops_alert",
            resource_id=str(existing.id),
            outcome="success",
            metadata=_alert_meta(rule, observed),
        )
        _deliver_webhook(
            rule,
            {**_alert_meta(rule, observed), "status": "resolved"},
        )
        session.flush()
        return {
            "rule_id": str(rule.id),
            "metric": rule.metric,
            "observed": observed,
            "fired": False,
            "alert_id": str(existing.id),
        }
    return {
        "rule_id": str(rule.id),
        "metric": rule.metric,
        "observed": observed,
        "fired": firing and existing is not None,
        "alert_id": str(existing.id) if existing else None,
    }


def evaluate_all_rules(session: Session, actor_id: uuid.UUID | None = None) -> list[dict]:
    """Evaluate every enabled rule. One bad rule never stops the others."""
    rules = list(
        session.execute(select(OpsAlertRule).where(OpsAlertRule.enabled.is_(True))).scalars()
    )
    results = []
    for rule in rules:
        try:
            results.append(evaluate_rule(session, rule, actor_id=actor_id))
        except Exception as exc:  # noqa: BLE001 — per-rule isolation
            logger.warning("ops rule %s evaluation failed: %s", rule.id, exc)
            results.append({
                "rule_id": str(rule.id),
                "metric": rule.metric,
                "observed": None,
                "fired": False,
                "alert_id": None,
                "error": str(exc),
            })
    return results


def create_rule(session: Session, actor_id: uuid.UUID, **kwargs) -> OpsAlertRule:
    if kwargs.get("metric") not in SUPPORTED_METRICS:
        raise ValueError(f"Unknown ops metric: {kwargs.get('metric')}")
    rule = OpsAlertRule(**kwargs)
    session.add(rule)
    session.flush()
    platform_service.write_platform_audit(
        session,
        actor_id=actor_id,
        action=audit_mod.OPS_ALERT_RULE_CREATED,
        resource_type="ops_alert_rule",
        resource_id=str(rule.id),
        outcome="success",
        metadata={"metric": rule.metric, "threshold": float(rule.threshold), "channel": rule.channel},
    )
    session.flush()
    return rule


def update_rule(session: Session, rule: OpsAlertRule, actor_id: uuid.UUID, **changes) -> OpsAlertRule:
    if "metric" in changes and changes["metric"] not in SUPPORTED_METRICS:
        raise ValueError(f"Unknown ops metric: {changes['metric']}")
    for key, value in changes.items():
        if value is not None:
            setattr(rule, key, value)
    platform_service.write_platform_audit(
        session,
        actor_id=actor_id,
        action=audit_mod.OPS_ALERT_RULE_UPDATED,
        resource_type="ops_alert_rule",
        resource_id=str(rule.id),
        outcome="success",
        metadata={"metric": rule.metric, "threshold": float(rule.threshold)},
    )
    session.flush()
    return rule


def delete_rule(session: Session, rule: OpsAlertRule, actor_id: uuid.UUID) -> None:
    platform_service.write_platform_audit(
        session,
        actor_id=actor_id,
        action=audit_mod.OPS_ALERT_RULE_DELETED,
        resource_type="ops_alert_rule",
        resource_id=str(rule.id),
        outcome="success",
        metadata={"metric": rule.metric},
    )
    session.delete(rule)
    session.flush()
