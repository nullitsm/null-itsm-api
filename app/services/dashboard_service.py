"""Personalized dashboards (ticket workstream, spec 1).

``GET /api/v1/dashboards/me`` returns one widget per capability the
caller's effective permissions actually grant. Every count is
computed from the real PostgreSQL tables (tickets, endpoints,
vulnerability findings, patch deployments, SLA) at request time —
there is no canned or demo data. The widget set is derived from the
caller's permissions, so a requester, a technician, a team lead, and
an org admin each see a different dashboard. Ticket visibility
follows the same tiers as the ticket list (see visibility.py).
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.deps import Principal
from app.models.endpoints import Endpoint
from app.models.identity_assets import Asset
from app.models.patching import PatchDeployment
from app.models.ticket import Ticket
from app.models.ticket_workstream import TicketEvent
from app.models.vulnerabilities import VulnerabilityFinding
from app.services.visibility import visible_ticket_condition

_OPEN_STATUSES = ("open", "in_progress", "pending")


def my_dashboard(session: Session, principal: Principal) -> dict:
    org_id = principal.organization_id
    perms = principal.permissions
    widgets: list[dict] = []
    me = principal.user_id

    # --- My tickets (anyone who can read tickets) ---------------------------
    if "tickets.view_assigned" in perms or "tickets:read" in perms:
        condition = visible_ticket_condition(session, principal)
        base = select(Ticket).where(Ticket.organization_id == org_id)
        if condition is not True:
            base = base.where(condition)
        tickets = list(session.execute(base).scalars())
        mine = [t for t in tickets if me is not None and t.assignee_id == me]
        widgets.append(
            {
                "key": "my_assigned",
                "title": "My assigned tickets",
                "data": {
                    "assigned_open": len([t for t in mine if t.status in _OPEN_STATUSES]),
                    "in_progress": len([t for t in mine if t.status == "in_progress"]),
                    "overdue": len([t for t in mine if t.status in _OPEN_STATUSES and t.sla_breached]),
                    "awaiting_response": len(
                        [t for t in mine if t.status in _OPEN_STATUSES and t.first_response_at is None]
                    ),
                    "resolved_last_7_days": len(
                        [
                            t
                            for t in mine
                            if t.status == "resolved"
                            and t.resolved_at is not None
                            and t.resolved_at >= datetime.now(timezone.utc) - timedelta(days=7)
                        ]
                    ),
                },
            }
        )

    # --- Team workload (team visibility) ------------------------------------
    if "tickets.view_team" in perms and me is not None:
        condition = visible_ticket_condition(session, principal)
        base = select(Ticket).where(Ticket.organization_id == org_id)
        if condition is not True:
            base = base.where(condition)
        team_tickets = [
            t for t in session.execute(base).scalars() if t.status in _OPEN_STATUSES
        ]
        by_assignee: dict[str, int] = {}
        for ticket in team_tickets:
            key = str(ticket.assignee_id) if ticket.assignee_id is not None else "unassigned"
            by_assignee[key] = by_assignee.get(key, 0) + 1
        widgets.append(
            {
                "key": "team_workload",
                "title": "Team workload",
                "data": {
                    "open": len(team_tickets),
                    "overdue": len([t for t in team_tickets if t.sla_breached]),
                    "high_priority": len([t for t in team_tickets if t.priority in ("high", "critical")]),
                    "by_assignee": by_assignee,
                },
            }
        )

    # --- Org overview (org visibility) --------------------------------------
    if "tickets.view_organization" in perms:
        org_tickets = list(
            session.execute(
                select(Ticket).where(Ticket.organization_id == org_id)
            ).scalars()
        )
        open_tickets = [t for t in org_tickets if t.status in _OPEN_STATUSES]
        widgets.append(
            {
                "key": "org_overview",
                "title": "Organization overview",
                "data": {
                    "open": len(open_tickets),
                    "unassigned": len([t for t in open_tickets if t.assignment_state == "unassigned"]),
                    "overdue": len([t for t in open_tickets if t.sla_breached]),
                    "critical": len([t for t in open_tickets if t.priority == "critical"]),
                    "resolved_last_7_days": len(
                        [
                            t
                            for t in org_tickets
                            if t.status == "resolved"
                            and t.resolved_at is not None
                            and t.resolved_at >= datetime.now(timezone.utc) - timedelta(days=7)
                        ]
                    ),
                    "by_priority": {
                        p: len([t for t in open_tickets if t.priority == p])
                        for p in ("low", "medium", "high", "critical")
                    },
                    "by_source": {
                        s: len([t for t in open_tickets if t.source == s])
                        for s in ("portal", "email", "technician", "api")
                    },
                },
            }
        )

    # --- Central queue (queue viewers) --------------------------------------
    if "tickets.queue.view" in perms:
        queue = list(
            session.execute(
                select(Ticket).where(
                    Ticket.organization_id == org_id,
                    Ticket.assignment_state == "unassigned",
                    Ticket.status.in_(_OPEN_STATUSES),
                )
            ).scalars()
        )
        widgets.append(
            {
                "key": "queue_overview",
                "title": "Unassigned queue",
                "data": {
                    "unassigned": len(queue),
                    "overdue": len([t for t in queue if t.sla_breached]),
                    "by_priority": {
                        p: len([t for t in queue if t.priority == p])
                        for p in ("low", "medium", "high", "critical")
                    },
                    "by_category": {
                        c: len([t for t in queue if t.category == c])
                        for c in {t.category for t in queue}
                    },
                },
            }
        )

    # --- My endpoints (endpoint viewers) ------------------------------------
    if "endpoints.view" in perms and me is not None:
        asset_ids = {
            r[0]
            for r in session.execute(
                select(Asset.id).where(
                    Asset.organization_id == org_id, Asset.assigned_to_id == me
                )
            ).all()
        }
        endpoints = list(
            session.execute(
                select(Endpoint).where(Endpoint.organization_id == org_id)
            ).scalars()
        )
        mine = [e for e in endpoints if e.asset_id in asset_ids]
        widgets.append(
            {
                "key": "my_endpoints",
                "title": "My endpoints",
                "data": {
                    "total": len(mine),
                    "online": len([e for e in mine if e.status == "online"]),
                    "offline": len([e for e in mine if e.status == "offline"]),
                    "outdated_agent": len(
                        [e for e in mine if e.agent_version is not None and e.status == "offline"]
                    ),
                },
            }
        )

    # --- Vulnerability findings (vulnerability viewers) ---------------------
    if "vulnerabilities.view" in perms:
        findings = list(
            session.execute(
                select(VulnerabilityFinding).where(
                    VulnerabilityFinding.organization_id == org_id,
                    VulnerabilityFinding.status.in_(("open", "in_progress")),
                )
            ).scalars()
        )
        widgets.append(
            {
                "key": "vulnerability_findings",
                "title": "Open vulnerability findings",
                "data": {
                    "open": len(findings),
                    "critical": len([f for f in findings if f.severity == "critical"]),
                    "high": len([f for f in findings if f.severity == "high"]),
                    "by_severity": {
                        s: len([f for f in findings if f.severity == s])
                        for s in ("critical", "high", "medium", "low", "none")
                    },
                },
            }
        )

    # --- Pending patch deployments (patching viewers) -----------------------
    if "patching.view" in perms:
        deployments = list(
            session.execute(
                select(PatchDeployment).where(PatchDeployment.organization_id == org_id)
            ).scalars()
        )
        widgets.append(
            {
                "key": "pending_patch_deployments",
                "title": "Patch deployments",
                "data": {
                    "draft": len([d for d in deployments if d.status == "draft"]),
                    "scheduled": len([d for d in deployments if d.status == "scheduled"]),
                    "deploying": len([d for d in deployments if d.status == "deploying"]),
                    "awaiting_verification": len(
                        [d for d in deployments if d.verification_status == "pending"]
                    ),
                    "failed": len([d for d in deployments if d.status == "failed"]),
                },
            }
        )

    # --- SLA performance (SLA readers) --------------------------------------
    if "sla:read" in perms:
        org_tickets = list(
            session.execute(
                select(Ticket).where(Ticket.organization_id == org_id)
            ).scalars()
        )
        open_tickets = [t for t in org_tickets if t.status in _OPEN_STATUSES]
        soon = datetime.now(timezone.utc) + timedelta(hours=4)
        widgets.append(
            {
                "key": "sla_performance",
                "title": "SLA performance",
                "data": {
                    "breached": len([t for t in open_tickets if t.sla_breached]),
                    "resolution_due_within_4h": len(
                        [
                            t
                            for t in open_tickets
                            if t.resolution_due_at is not None
                            and t.resolution_due_at <= soon
                            and not t.sla_breached
                        ]
                    ),
                    "first_response_overdue": len(
                        [t for t in open_tickets if t.first_response_at is None and t.sla_breached]
                    ),
                },
            }
        )

    # --- Recent team activity (team visibility) ------------------------------
    if "tickets.view_team" in perms:
        condition = visible_ticket_condition(session, principal)
        ticket_ids = [
            t.id
            for t in session.execute(
                select(Ticket).where(
                    Ticket.organization_id == org_id,
                    condition if condition is not True else Ticket.id.is_not(None),
                )
            ).scalars()
        ]
        events = list(
            session.execute(
                select(TicketEvent)
                .where(TicketEvent.organization_id == org_id, TicketEvent.ticket_id.in_(ticket_ids))
                .order_by(TicketEvent.created_at.desc())
                .limit(10)
            ).scalars()
        )
        widgets.append(
            {
                "key": "team_activity",
                "title": "Recent team activity",
                "data": {
                    "events": [
                        {
                            "ticket_id": str(e.ticket_id),
                            "event_type": e.event_type,
                            "actor_id": str(e.actor_id) if e.actor_id is not None else None,
                            "summary": e.summary,
                            "created_at": e.created_at.isoformat() if e.created_at else None,
                        }
                        for e in events
                    ]
                },
            }
        )

    return {
        "organization_id": str(org_id),
        "user_id": str(me) if me is not None else None,
        "modules": sorted(_module_access(perms)),
        "widgets": widgets,
    }


def permissions_summary(principal: Principal) -> dict:
    """The caller's effective permission codes and module access map."""
    return {
        "user_id": str(principal.user_id) if principal.user_id is not None else None,
        "organization_id": str(principal.organization_id),
        "permissions": sorted(principal.permissions),
        "modules": sorted(_module_access(principal.permissions)),
    }


def _module_access(perms: frozenset[str]) -> set[str]:
    """Module keys the caller has any permission in (for navigation)."""
    modules: set[str] = set()
    prefix_map = {
        "tickets": "tickets",
        "assignment_groups": "assignment_groups",
        "vulnerabilities": "vulnerabilities",
        "endpoints": "endpoints",
        "patching": "patching",
        "assets": "assets",
        "changes": "changes",
        "problems": "problems",
        "kb": "knowledge_base",
        "requests": "requests",
        "sla": "sla",
        "notifications": "notifications",
        "users": "users",
        "roles": "roles",
        "reports": "reports",
        "dashboards": "dashboards",
        "workflows": "workflows",
        "organizations": "organizations",
        "integrations": "integrations",
        "email": "email",
    }
    for code in perms:
        prefix = code.split(".")[0].split(":")[0]
        if prefix in prefix_map:
            modules.add(prefix_map[prefix])
    return modules
