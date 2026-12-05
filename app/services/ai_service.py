"""Phase 5 — NULL Intelligence suggestions (minimal, honest).

A suggestion is a recorded recommendation, entered by a human or an
integration. It never executes anything on its own. Applying one
requires human approval first (``pending`` → ``approved`` → applied),
executes only a whitelisted action type through the normal service
layer as the approver, and is fully audited. No suggestion generator
is connected in Phase 5 — there is no model call, no provider, and
the ``generate`` endpoint is an honest 501 until an AI provider is
approved and configured.

Apply whitelist (``APPLYABLE_SUGGESTION_TYPES``): ``ticket.create``
only. Every other type returns 501 naming the gap. An apply also
respects the org's monthly ticket limit — an approved suggestion
cannot bypass metering.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.models.ai import APPLYABLE_SUGGESTION_TYPES, AiSuggestion
from app.models.ticket import Ticket, TicketCounter
from app.services import sla_service, subscription_service

VALID_PRIORITIES = {"low", "medium", "high", "critical"}


def create_suggestion(
    session: Session,
    org_id: uuid.UUID,
    actor_id: uuid.UUID | None,
    *,
    suggestion_type: str,
    title: str,
    summary: str = "",
    payload: dict | None = None,
    source: str = "human",
) -> AiSuggestion:
    row = AiSuggestion(
        organization_id=org_id,
        suggestion_type=suggestion_type,
        title=title,
        summary=summary,
        payload=payload or {},
        source=source,
        status="pending",
        created_by_id=actor_id,
    )
    session.add(row)
    audit_mod.write_audit(
        session,
        organization_id=org_id,
        actor_id=actor_id,
        action=audit_mod.AI_SUGGESTION_CREATED,
        resource_type="ai_suggestion",
        resource_id=str(row.id),
        outcome="success",
        metadata={"type": suggestion_type, "source": source},
    )
    session.flush()
    return row


def list_suggestions(session: Session, org_id: uuid.UUID, status: str | None = None) -> list[AiSuggestion]:
    query = select(AiSuggestion).where(AiSuggestion.organization_id == org_id)
    if status:
        query = query.where(AiSuggestion.status == status)
    return list(session.execute(query.order_by(AiSuggestion.created_at.desc())).scalars())


def get_suggestion(session: Session, org_id: uuid.UUID, suggestion_id: uuid.UUID) -> AiSuggestion | None:
    return session.execute(
        select(AiSuggestion).where(
            AiSuggestion.organization_id == org_id, AiSuggestion.id == suggestion_id
        )
    ).scalar_one_or_none()


def review_suggestion(
    session: Session, org_id: uuid.UUID, suggestion: AiSuggestion, reviewer_id: uuid.UUID, approve: bool
) -> AiSuggestion:
    if suggestion.status != "pending":
        raise ValueError(f"Only a pending suggestion can be reviewed (status is {suggestion.status})")
    suggestion.status = "approved" if approve else "rejected"
    suggestion.reviewed_by_id = reviewer_id
    from datetime import datetime, timezone

    suggestion.reviewed_at = datetime.now(timezone.utc)
    audit_mod.write_audit(
        session,
        organization_id=org_id,
        actor_id=reviewer_id,
        action=audit_mod.AI_SUGGESTION_APPROVED if approve else audit_mod.AI_SUGGESTION_REJECTED,
        resource_type="ai_suggestion",
        resource_id=str(suggestion.id),
        outcome="success",
        metadata={"type": suggestion.suggestion_type},
    )
    session.flush()
    return suggestion


def _next_ticket_number(session: Session, org_id: uuid.UUID) -> str:
    counter = session.execute(
        select(TicketCounter).where(TicketCounter.organization_id == org_id).with_for_update()
    ).scalar_one_or_none()
    if counter is None:
        counter = TicketCounter(organization_id=org_id, last_number=0)
        session.add(counter)
        session.flush()
    counter.last_number += 1
    return f"INC-{counter.last_number:06d}"


def apply_suggestion(
    session: Session, org_id: uuid.UUID, suggestion: AiSuggestion, approver_id: uuid.UUID
) -> dict:
    """Execute an APPROVED suggestion. Only ticket.create is executable."""
    if suggestion.status != "approved":
        raise ValueError(f"Only an approved suggestion can be applied (status is {suggestion.status})")
    if suggestion.suggestion_type not in APPLYABLE_SUGGESTION_TYPES:
        raise NotImplementedError(
            f"Applying a '{suggestion.suggestion_type}' suggestion is not implemented in Phase 5 "
            "(only ticket.create is executable); no action was taken."
        )
    payload = suggestion.payload or {}
    title = (payload.get("title") or "").strip()
    if not title:
        raise ValueError("ticket.create suggestions require a title in the payload")
    priority = payload.get("priority") or "medium"
    if priority not in VALID_PRIORITIES:
        raise ValueError(f"Invalid priority: {priority}")
    # The monthly ticket cap applies to applied suggestions too.
    subscription_service.check_limit(session, org_id, "tickets", delta=1)
    ticket = Ticket(
        organization_id=org_id,
        number=_next_ticket_number(session, org_id),
        title=title,
        description=payload.get("description") or "",
        priority=priority,
        category=payload.get("category") or "General",
        requester_id=approver_id,
        status="open",
    )
    session.add(ticket)
    session.flush()
    sla_service.stamp_sla_state(session, org_id, ticket)
    subscription_service.record_usage_event(session, org_id, "tickets", 1, "ai.suggestion.apply")
    audit_mod.write_audit(
        session,
        organization_id=org_id,
        actor_id=approver_id,
        action=audit_mod.TICKET_CREATED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"number": ticket.number, "via": "ai_suggestion", "suggestion_id": str(suggestion.id)},
    )
    suggestion.status = "applied"
    suggestion.applied_resource_id = str(ticket.id)
    audit_mod.write_audit(
        session,
        organization_id=org_id,
        actor_id=approver_id,
        action=audit_mod.AI_SUGGESTION_APPLIED,
        resource_type="ai_suggestion",
        resource_id=str(suggestion.id),
        outcome="success",
        metadata={"type": suggestion.suggestion_type, "ticket_id": str(ticket.id), "number": ticket.number},
    )
    session.flush()
    return {"ticket_id": str(ticket.id), "number": ticket.number, "title": ticket.title}
