"""Ticket creation — the single shared path for every ticket source.

API creates, intake creates, and email ingest all go through
``create_ticket_record`` so a ticket is always: subscription-checked,
numbered from the row-locked counter, SLA-stamped at creation (the
SLA clock starts at creation, not assignment), audited, run through
the automation rules, and recorded on the unified timeline. The
caller commits; the webhook payload is returned for the caller to
emit after commit (the RLS context dies at commit, so nothing may be
read from the row afterwards).
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.models.ticket import Ticket
from app.services import automation_service, sla_service, subscription_service, timeline_service
from app.services.portal_service import next_ticket_number


def create_ticket_record(
    session: Session,
    *,
    organization_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    title: str,
    description: str,
    priority: str,
    category: str,
    requester_id: uuid.UUID | None,
    assignee_id: uuid.UUID | None = None,
    assignment_group_id: uuid.UUID | None = None,
    assignment_state: str = "unassigned",
    source: str = "portal",
    request_type: str | None = None,
    subcategory: str | None = None,
    affected_service: str | None = None,
    affected_asset_id: uuid.UUID | None = None,
    impact: str | None = None,
    urgency: str | None = None,
    field_provenance: dict | None = None,
    original_submission: dict | None = None,
    classification: dict | None = None,
) -> tuple[Ticket, dict]:
    """Create one ticket row with all creation side effects (no commit)."""
    try:
        subscription_service.check_limit(session, organization_id, "tickets", delta=1)
    except subscription_service.LimitExceeded:
        raise
    ticket = Ticket(
        organization_id=organization_id,
        number=next_ticket_number(session, organization_id),
        title=title,
        description=description,
        priority=priority,
        category=category,
        requester_id=requester_id,
        assignee_id=assignee_id,
        assignment_group_id=assignment_group_id,
        assignment_state=assignment_state,
        source=source,
        request_type=request_type,
        subcategory=subcategory,
        affected_service=affected_service,
        affected_asset_id=affected_asset_id,
        impact=impact,
        urgency=urgency,
        field_provenance=field_provenance or {},
        original_submission=original_submission,
        classification=classification or {},
        status="open",
    )
    session.add(ticket)
    session.flush()
    subscription_service.record_usage_event(session, organization_id, "tickets", 1, "ticket.create")
    # SLA due dates from creation (the clock starts at creation).
    sla_service.stamp_sla_state(session, organization_id, ticket)
    audit_mod.write_audit(
        session,
        organization_id=organization_id,
        actor_id=actor_id,
        action=audit_mod.TICKET_CREATED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"number": ticket.number, "source": source},
    )
    timeline_service.record_event(
        session,
        organization_id=organization_id,
        ticket_id=ticket.id,
        event_type=timeline_service.EVENT_CREATED,
        actor_id=actor_id,
        summary={"number": ticket.number, "source": source, "priority": priority},
    )
    # Automation (Phase 4): rules fire against the real ticket before
    # the response is built. A failing action is recorded on the
    # AutomationRun, never raised.
    automation_service.evaluate_rules(
        session,
        org_id=organization_id,
        trigger="ticket.created",
        entity_type="ticket",
        entity_id=ticket.id,
        actor_id=actor_id,
    )
    payload = {
        "ticket_id": str(ticket.id),
        "number": ticket.number,
        "title": ticket.title,
        "status": ticket.status,
        "priority": ticket.priority,
        "category": ticket.category,
    }
    return ticket, payload
