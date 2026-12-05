"""Operations monitoring (Phase 5, platform domain).

Metrics are measured live (DB latency, Redis/queue depth, cross-tenant
counts via the ``ops_platform_counts()`` function) — never invented.
Alert rules evaluate on a Celery beat task and on demand here.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import PlatformPrincipal, get_db, require_platform_permission
from app.models.ops import OpsAlert, OpsAlertRule
from app.schemas import (
    OpsAlertOut,
    OpsAlertRuleCreate,
    OpsAlertRuleOut,
    OpsAlertRuleUpdate,
    OpsMetricsOut,
)
from app.services import ops_service

router = APIRouter(prefix="/api/v1/ops", tags=["ops"])


def _rule_out(rule: OpsAlertRule) -> OpsAlertRuleOut:
    return OpsAlertRuleOut(
        id=rule.id,
        name=rule.name,
        metric=rule.metric,
        comparison=rule.comparison,
        threshold=float(rule.threshold),
        window_minutes=rule.window_minutes,
        channel=rule.channel,
        webhook_url=rule.webhook_url,
        enabled=rule.enabled,
        created_at=rule.created_at,
    )


def _alert_out(alert: OpsAlert) -> OpsAlertOut:
    return OpsAlertOut(
        id=alert.id,
        rule_id=alert.rule_id,
        metric=alert.metric,
        observed_value=float(alert.observed_value),
        threshold=float(alert.threshold),
        status=alert.status,
        detail=alert.detail,
        fired_at=alert.fired_at,
        resolved_at=alert.resolved_at,
    )


@router.get("/metrics", response_model=OpsMetricsOut, summary="Live operations metrics")
def get_metrics(
    session: Session = Depends(get_db),
    principal: PlatformPrincipal = Depends(require_platform_permission("platform:ops:read")),
):
    """DB latency, Redis latency, Celery queue depth, tenant counts, uptime."""
    return OpsMetricsOut(**ops_service.collect_metrics(session))


@router.get("/alert-rules", response_model=list[OpsAlertRuleOut], summary="List alert rules")
def list_alert_rules(
    session: Session = Depends(get_db),
    principal: PlatformPrincipal = Depends(require_platform_permission("platform:ops:read")),
):
    rows = session.execute(select(OpsAlertRule).order_by(OpsAlertRule.created_at)).scalars()
    return [_rule_out(r) for r in rows]


@router.post("/alert-rules", response_model=OpsAlertRuleOut, status_code=status.HTTP_201_CREATED,
             summary="Create an alert rule")
def create_alert_rule(
    body: OpsAlertRuleCreate,
    session: Session = Depends(get_db),
    principal: PlatformPrincipal = Depends(require_platform_permission("platform:ops:manage")),
):
    try:
        rule = ops_service.create_rule(
            session,
            principal.platform_user_id,
            name=body.name,
            metric=body.metric,
            comparison=body.comparison,
            threshold=body.threshold,
            window_minutes=body.window_minutes,
            channel=body.channel,
            webhook_url=body.webhook_url,
        )
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    out = _rule_out(rule)
    session.commit()
    return out


@router.get("/alert-rules/{rule_id}", response_model=OpsAlertRuleOut, summary="Get an alert rule")
def get_alert_rule(
    rule_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: PlatformPrincipal = Depends(require_platform_permission("platform:ops:read")),
):
    rule = session.get(OpsAlertRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert rule not found")
    return _rule_out(rule)


@router.patch("/alert-rules/{rule_id}", response_model=OpsAlertRuleOut, summary="Update an alert rule")
def update_alert_rule(
    rule_id: uuid.UUID,
    body: OpsAlertRuleUpdate,
    session: Session = Depends(get_db),
    principal: PlatformPrincipal = Depends(require_platform_permission("platform:ops:manage")),
):
    rule = session.get(OpsAlertRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert rule not found")
    changes = {k: v for k, v in body.model_dump().items() if v is not None}
    try:
        rule = ops_service.update_rule(session, rule, principal.platform_user_id, **changes)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    out = _rule_out(rule)
    session.commit()
    return out


@router.delete("/alert-rules/{rule_id}", status_code=status.HTTP_204_NO_CONTENT, summary="Delete an alert rule")
def delete_alert_rule(
    rule_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: PlatformPrincipal = Depends(require_platform_permission("platform:ops:manage")),
):
    rule = session.get(OpsAlertRule, rule_id)
    if rule is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Alert rule not found")
    ops_service.delete_rule(session, rule, principal.platform_user_id)
    session.commit()
    return None


@router.get("/alerts", response_model=list[OpsAlertOut], summary="List fired alerts")
def list_alerts(
    status_filter: str | None = Query(default=None, alias="status"),
    limit: int = Query(default=100, ge=1, le=500),
    session: Session = Depends(get_db),
    principal: PlatformPrincipal = Depends(require_platform_permission("platform:ops:read")),
):
    query = select(OpsAlert).order_by(OpsAlert.fired_at.desc()).limit(limit)
    if status_filter:
        query = select(OpsAlert).where(OpsAlert.status == status_filter).order_by(OpsAlert.fired_at.desc()).limit(limit)
    rows = session.execute(query).scalars()
    return [_alert_out(a) for a in rows]


@router.post("/evaluate", summary="Evaluate all enabled alert rules now")
def evaluate_now(
    session: Session = Depends(get_db),
    principal: PlatformPrincipal = Depends(require_platform_permission("platform:ops:manage")),
):
    """Run the beat evaluation on demand (same code path as the task).

    Result rows: ``{rule_id, metric, observed, fired, alert_id}`` —
    ``fired`` is true only when a NEW alert is created; a resolve is
    ``fired=False`` with the resolved alert's id.
    """
    results = ops_service.evaluate_all_rules(session, actor_id=principal.platform_user_id)
    session.commit()
    return {"evaluated": len(results), "results": results}
