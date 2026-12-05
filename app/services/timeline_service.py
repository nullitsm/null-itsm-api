"""Unified ticket timeline events (ticket workstream).

Every meaningful ticket transition is recorded as an append-only
``ticket_events`` row so the timeline endpoint can merge events with
comments chronologically. The system audit log (``audit_logs``) stays
the compliance record; these events are the ticket's own history.
"""

from __future__ import annotations

import uuid

from sqlalchemy.orm import Session

from app.models.ticket_workstream import TicketEvent

# Event types (see the TicketEvent model docstring).
EVENT_CREATED = "created"
EVENT_STATUS_CHANGED = "status_changed"
EVENT_PRIORITY_CHANGED = "priority_changed"
EVENT_GROUP_ASSIGNED = "group_assigned"
EVENT_ASSIGNED = "assigned"
EVENT_RETURNED_TO_QUEUE = "returned_to_queue"
EVENT_ESCALATED = "escalated"
EVENT_RESOLVED = "resolved"
EVENT_REOPENED = "reopened"
EVENT_COMMENTED = "commented"


def record_event(
    session: Session,
    *,
    organization_id: uuid.UUID,
    ticket_id: uuid.UUID,
    event_type: str,
    actor_id: uuid.UUID | None,
    summary: dict | None = None,
) -> TicketEvent:
    """Append one timeline event (caller commits)."""
    event = TicketEvent(
        organization_id=organization_id,
        ticket_id=ticket_id,
        event_type=event_type,
        actor_id=actor_id,
        summary=summary or {},
    )
    session.add(event)
    session.flush()
    return event
