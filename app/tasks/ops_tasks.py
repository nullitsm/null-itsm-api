"""Phase 5 operations tasks — alert-rule evaluation + monthly usage snapshots.

The alert evaluation runs under a platform session with the nil UUID as
the platform identity: the beat is not a human, so no real platform
user is impersonated, and audit rows record ``actor_id=None``. The
ops tables are platform-RLS-gated on a non-empty platform identity,
which the nil UUID satisfies.

Usage snapshots run per org in that org's own ``tenant_session``.
"""

from __future__ import annotations

import logging
import uuid

from app.database import list_organization_ids, platform_session, system_session, tenant_session
from app.services import ops_service, subscription_service
from app.tasks.celery_app import celery_app

logger = logging.getLogger("null.tasks.ops")

#: Platform identity used by unattended beat tasks. Not a real user;
#: audit rows from beat runs carry actor_id=None for exactly that reason.
BEAT_PLATFORM_ACTOR = uuid.UUID("00000000-0000-0000-0000-000000000000")


def _all_org_ids() -> list[uuid.UUID]:
    with system_session() as session:
        return list_organization_ids(session)


@celery_app.task(name="null.tasks.evaluate_ops_alerts")
def evaluate_ops_alerts() -> dict:
    """Evaluate every enabled ops alert rule (beat: every 5 minutes).

    Per-rule try/except isolation lives in ``evaluate_all_rules``: one
    failing rule never blocks the others.
    """
    with platform_session(BEAT_PLATFORM_ACTOR) as session:
        results = ops_service.evaluate_all_rules(session, actor_id=None)
    fired = sum(1 for r in results if r.get("action") == "fired")
    resolved = sum(1 for r in results if r.get("action") == "resolved")
    return {"evaluated": len(results), "fired": fired, "resolved": resolved}


@celery_app.task(name="null.tasks.snapshot_usage_monthly")
def snapshot_usage_monthly() -> dict:
    """Take this month's usage snapshot for every org (beat: day 1).

    Idempotent per org+period (upsert), so overlapping runs are safe.
    """
    orgs = _all_org_ids()
    done = 0
    for org_id in orgs:
        try:
            with tenant_session(org_id) as session:
                subscription_service.take_snapshot(session, org_id)
            done += 1
        except Exception:
            logger.exception("usage snapshot failed for org %s", org_id)
    return {"orgs": len(orgs), "snapshots": done}
