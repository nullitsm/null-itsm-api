"""Tickets — Phase 1 tenant-isolation proof domain.

Minimal CRUD backed by the RLS-scoped ``tickets`` table. Phase 2 extends
this module (SLA, comments, attachments, workflow). Ticket numbers are
per-organization (INC-000001, ...) via a row-locked counter.
"""

import uuid
from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException, Query, Response, status
from pydantic import BaseModel, Field
from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.deps import Principal, check_any_permission, get_db, get_principal, require_permission
from app.models.itsm import (
    Change,
    Problem,
    RecurringTicket,
    ServiceRequest,
    Survey,
    SurveyResponse,
    TicketAttachment,
    TicketComment,
    TicketLink,
    TicketTemplate,
)
from app.models.platform import Organization
from app.models.ticket import Ticket
from app.models.ticket_workstream import (
    TicketAssignmentHistory,
    TicketEvent,
    TicketMention,
)
from app.schemas import (
    AssignGroupBody,
    AssignTechnicianBody,
    EligibleTechnicianOut,
    IntakeCreate,
    MentionAutocompleteOut,
    ReturnToQueueBody,
    TicketCreate,
    TicketOut,
    TicketUpdate,
)
from app.services import (
    assignment_service,
    automation_service,
    intake_service,
    notification_service,
    subscription_service,
    ticket_service,
    timeline_service,
    visibility,
    webhook_service,
)
from app.services.assignment_service import AssignmentError
from app.services.intake_service import IntakeError
from app.services.itsm_service import compute_next_run, get_org_row, validate_schedule
from app.services.storage import StorageError, get_storage

router = APIRouter(prefix="/api/v1/tickets", tags=["tickets"])

VALID_STATUSES = {"open", "in_progress", "pending", "resolved", "closed"}
VALID_PRIORITIES = {"low", "medium", "high", "critical"}


def _ticket_out(t: Ticket) -> TicketOut:
    return TicketOut(
        id=t.id,
        organization_id=t.organization_id,
        number=t.number,
        title=t.title,
        description=t.description,
        status=t.status,
        priority=t.priority,
        category=t.category,
        requester_id=t.requester_id,
        assignee_id=t.assignee_id,
        assignment_group_id=t.assignment_group_id,
        assignment_state=t.assignment_state,
        source=t.source,
        request_type=t.request_type,
        subcategory=t.subcategory,
        affected_service=t.affected_service,
        affected_asset_id=t.affected_asset_id,
        impact=t.impact,
        urgency=t.urgency,
        field_provenance=t.field_provenance or {},
        original_submission=t.original_submission,
        classification=t.classification or {},
        created_at=t.created_at,
        updated_at=t.updated_at,
        first_response_due_at=t.first_response_due_at,
        resolution_due_at=t.resolution_due_at,
        first_response_at=t.first_response_at,
        resolved_at=t.resolved_at,
        sla_policy_id=t.sla_policy_id,
        sla_breached=t.sla_breached,
    )


def _visible_or_404(session: Session, principal: Principal, ticket_id: uuid.UUID) -> Ticket:
    """Fetch a ticket the caller is allowed to see (404 otherwise).

    Cross-org and out-of-tier tickets are indistinguishable from
    missing ones: never reveal whether another org's ticket exists.
    """
    ticket = session.get(Ticket, ticket_id)
    if ticket is None or ticket.organization_id != principal.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found")
    if not visibility.can_view_ticket(session, principal, ticket):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found")
    return ticket


@router.get("", response_model=list[TicketOut])
def list_tickets(
    status_filter: str | None = Query(None, alias="status"),
    priority: str | None = Query(None),
    category: str | None = Query(None),
    assignment_state: str | None = Query(None),
    group_id: uuid.UUID | None = Query(None),
    assignee_id: uuid.UUID | None = Query(None),
    search: str | None = Query(None),
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    """List tickets visible to the caller.

    The result is filtered server-side by the caller's visibility tier
    (``tickets.view_organization`` / ``view_team`` / ``view_assigned``;
    legacy ``tickets:read`` alone means the organization tier). A
    caller with no ticket read permission sees nothing.
    """
    check_any_permission(
        principal,
        {"tickets:read", "tickets.view_assigned", "tickets.view_team", "tickets.view_organization"},
    )
    query = select(Ticket).where(Ticket.organization_id == principal.organization_id)
    condition = visibility.visible_ticket_condition(session, principal)
    if condition is True:
        pass
    elif condition is False:
        return []
    else:
        query = query.where(condition)
    if status_filter is not None:
        query = query.where(Ticket.status == status_filter)
    if priority is not None:
        query = query.where(Ticket.priority == priority)
    if category is not None:
        query = query.where(Ticket.category == category)
    if assignment_state is not None:
        query = query.where(Ticket.assignment_state == assignment_state)
    if group_id is not None:
        query = query.where(Ticket.assignment_group_id == group_id)
    if assignee_id is not None:
        query = query.where(Ticket.assignee_id == assignee_id)
    if search:
        like = f"%{search}%"
        query = query.where(
            or_(Ticket.title.ilike(like), Ticket.description.ilike(like), Ticket.number.ilike(like))
        )
    rows = session.execute(
        query.order_by(Ticket.created_at.desc()).limit(limit).offset(offset)
    ).scalars()
    return [_ticket_out(t) for t in rows]


@router.post("", response_model=TicketOut, status_code=status.HTTP_201_CREATED)
def create_ticket(
    body: TicketCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("tickets:create")),
):
    if body.priority not in VALID_PRIORITIES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid priority")
    # Phase 5: monthly ticket cap (403 with machine-readable detail when
    # the plan limit would be exceeded). Creation itself — numbering,
    # SLA stamp, audit, timeline, automation — is the shared ticket
    # service (the same path intake and email ingest use).
    try:
        ticket, payload = ticket_service.create_ticket_record(
            session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            title=body.title,
            description=body.description,
            priority=body.priority,
            category=body.category,
            requester_id=principal.user_id,
            source="portal",
        )
    except subscription_service.LimitExceeded as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=exc.detail()) from exc
    # Build the response BEFORE commit: the RLS context is SET LOCAL to
    # this transaction and dies at commit, so any attribute that needs a
    # refresh after commit (e.g. server-computed updated_at) would fail.
    out = _ticket_out(ticket)
    session.commit()
    # Webhooks (Phase 4): best-effort post-commit fan-out in a fresh
    # tenant session; never fails the request.
    webhook_service.emit_event(
        principal.organization_id, "ticket.created", payload, user_id=principal.user_id
    )
    return out


# --- Ticket workstream: central queue / intake / assignment (specs 1-3, 6, 7) ---
# These static routes are registered BEFORE the "/{ticket_id}" routes
# below, for the same reason as the templates section.


@router.get("/queue", summary="Get the central unassigned queue")
def get_queue(
    status_filter: str | None = Query(None, alias="status"),
    priority: str | None = Query(None),
    category: str | None = Query(None),
    source: str | None = Query(None),
    search: str | None = Query(None),
    sort: str = Query("created_at_desc"),
    limit: int = Query(50, ge=1, le=500),
    offset: int = Query(0, ge=0),
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> dict:
    """The central org-scoped UNASSIGNED queue: every new ticket
    (portal/email/technician/API) lands here until assigned.

    Counts + the filtered page. Requires ``tickets.queue.view``.
    """
    check_any_permission(principal, {"tickets.queue.view", "tickets.queue.manage"})
    base = select(Ticket).where(
        Ticket.organization_id == principal.organization_id,
        Ticket.assignment_state == "unassigned",
    )
    # Counts are over the whole unassigned queue; the page is filtered.
    all_unassigned = list(session.execute(base).scalars())
    filtered = base
    if status_filter is not None:
        filtered = filtered.where(Ticket.status == status_filter)
    if priority is not None:
        filtered = filtered.where(Ticket.priority == priority)
    if category is not None:
        filtered = filtered.where(Ticket.category == category)
    if source is not None:
        filtered = filtered.where(Ticket.source == source)
    if search:
        like = f"%{search}%"
        filtered = filtered.where(
            or_(Ticket.title.ilike(like), Ticket.description.ilike(like), Ticket.number.ilike(like))
        )
    rows = list(session.execute(filtered).scalars())
    if sort == "priority":
        order = {"critical": 0, "high": 1, "medium": 2, "low": 3}
        rows = sorted(rows, key=lambda t: (order.get(t.priority, 4), t.created_at))
    elif sort == "created_at_asc":
        rows = sorted(rows, key=lambda t: t.created_at)
    else:  # created_at_desc
        rows = sorted(rows, key=lambda t: t.created_at, reverse=True)
    page = rows[offset : offset + limit]
    return {
        "total": len(rows),
        "unassigned": len(all_unassigned),
        "counts": {
            "by_priority": {
                p: len([t for t in all_unassigned if t.priority == p])
                for p in ("low", "medium", "high", "critical")
            },
            "by_category": {
                c: len([t for t in all_unassigned if t.category == c])
                for c in {t.category for t in all_unassigned}
            },
            "by_source": {
                s: len([t for t in all_unassigned if t.source == s])
                for s in {t.source for t in all_unassigned}
            },
            "overdue": len([t for t in all_unassigned if t.sla_breached]),
        },
        "tickets": [_ticket_out(t) for t in page],
        "limit": limit,
        "offset": offset,
    }


class BulkAssignBody(BaseModel):
    ticket_ids: list[uuid.UUID] = Field(min_length=1)
    group_id: uuid.UUID | None = None
    user_id: uuid.UUID | None = None
    reason: str = ""


@router.post("/queue/bulk-assign", summary="Bulk-assign tickets from the queue")
def bulk_assign(
    body: BulkAssignBody,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> dict:
    """Assign several queue tickets at once, to a group and/or a
    technician. Each ticket reports its own result — one failure never
    blocks the rest.

    Requires ``tickets.assign`` or ``tickets.assign_group``.
    """
    check_any_permission(principal, {"tickets.assign", "tickets.assign_group", "tickets:assign"})
    group = None
    if body.group_id is not None:
        try:
            group = assignment_service.get_group_or_404(
                session, principal.organization_id, body.group_id
            )
        except AssignmentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    results: list[dict] = []
    for ticket_id in body.ticket_ids:
        ticket = session.get(Ticket, ticket_id)
        if ticket is None or ticket.organization_id != principal.organization_id:
            results.append({"ticket_id": str(ticket_id), "status": "failed", "error": "Ticket not found"})
            continue
        try:
            if group is not None:
                assignment_service.assign_to_group(
                    session, ticket, group, principal, reason=body.reason
                )
            if body.user_id is not None:
                assignment_service.assign_to_technician(
                    session, ticket, body.user_id, principal, reason=body.reason
                )
            results.append({"ticket_id": str(ticket_id), "status": "assigned"})
        except AssignmentError as exc:
            results.append({"ticket_id": str(ticket_id), "status": "failed", "error": str(exc)})
    session.commit()
    return {"results": results}


@router.get("/eligible-technicians", summary="List eligible technicians", response_model=list[EligibleTechnicianOut])
def list_eligible_technicians(
    ticket_id: uuid.UUID | None = Query(None),
    group_id: uuid.UUID | None = Query(None),
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> list[EligibleTechnicianOut]:
    """The dynamic eligible-technician list for the Assign modal.

    Eligibility requires active membership, an active verified
    account, and a ticket-working permission — plus group membership
    when the ticket is group-assigned. Pending/unverified/deactivated/
    suspended users, other-org users, and platform-only admins never
    appear. ``group_id`` filters directly; ``ticket_id`` uses the
    ticket's current group. Requires ``tickets.assign`` (or
    ``tickets:assign`` / ``tickets.update_assigned``).
    """
    check_any_permission(
        principal,
        {"tickets.assign", "tickets:assign", "tickets.update_assigned", "tickets:update"},
    )
    effective_group_id = group_id
    if ticket_id is not None:
        ticket = _visible_or_404(session, principal, ticket_id)
        effective_group_id = ticket.assignment_group_id if group_id is None else group_id
    try:
        technicians = assignment_service.eligible_technicians(
            session, principal.organization_id, effective_group_id
        )
    except AssignmentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    return [
        EligibleTechnicianOut(
            user_id=t["user_id"],
            full_name=t["full_name"],
            email=t["email"],
            initials=t["initials"],
            job_title=t["job_title"],
            roles=t["roles"],
            groups=t["groups"],
            status=t["status"],
        )
        for t in technicians
    ]


@router.get("/intake/context", summary="Get the requester intake context")
def intake_context(
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> dict:
    """The auto-populated requester summary (profile, department,
    team, org, location) plus the requester's own devices from the
    CMDB/endpoint inventory. Everything comes from the backend —
    nothing is trusted from the client."""
    check_any_permission(principal, {"tickets:create"})
    if principal.user_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Intake context requires a signed-in user",
        )
    try:
        return intake_service.requester_context(
            session, principal.organization_id, principal.user_id
        )
    except IntakeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc


@router.post(
    "/intake",
    summary="Create a ticket via guided intake",
    response_model=TicketOut,
    status_code=status.HTTP_201_CREATED,
)
def create_intake_ticket(
    body: IntakeCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> TicketOut:
    """Guided ticket intake. The requester is auto-populated from the
    authenticated context; impact/urgency are plain-language inputs
    translated to priority on the backend via the org's priority
    matrix. Priority overrides are restricted to authorized personnel
    and audited. The original submission and field provenance are
    preserved on the ticket.

    Requires ``tickets:create``.
    """
    check_any_permission(principal, {"tickets:create"})
    if body.request_type not in intake_service.VALID_REQUEST_TYPES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid request_type")
    on_behalf = False
    requester_id = principal.user_id
    if body.requester_id is not None:
        # Creating on behalf of another user: needs users:manage or
        # tickets:assign; otherwise the caller is the requester.
        if "users:manage" in principal.permissions or "tickets:assign" in principal.permissions:
            on_behalf = True
            requester_id = body.requester_id
        elif principal.user_id is None:
            on_behalf = True
            requester_id = body.requester_id
    if requester_id is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="requester_id is required for API-key callers",
        )
    org = session.get(Organization, principal.organization_id)
    if org is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Organization not found")
    try:
        priority = intake_service.compute_priority(org, body.impact, body.urgency)
    except IntakeError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    priority_override = False
    if body.priority is not None:
        if body.priority not in VALID_PRIORITIES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid priority")
        if "tickets:update" in principal.permissions or "tickets:escalate" in principal.permissions:
            priority = body.priority
            priority_override = True
        # Otherwise the client-supplied priority is ignored: only the
        # matrix result applies. (Silently ignoring is deliberate — the
        # response carries the matrix priority.)
    group = None
    if body.assignment_group_id is not None:
        try:
            group = assignment_service.get_group_or_404(
                session, principal.organization_id, body.assignment_group_id
            )
        except AssignmentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
        if not group.is_active:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="This assignment group is inactive",
            )
    asset = None
    if body.affected_asset_id is not None:
        try:
            asset = intake_service.validate_affected_asset(
                session, principal.organization_id, body.affected_asset_id, requester_id, on_behalf=on_behalf
            )
        except IntakeError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    provenance = {
        "full_name": "auto_populated",
        "email": "auto_populated",
        "department": "auto_populated",
        "team": "auto_populated",
        "organization": "auto_populated",
        "title": "user_provided",
        "description": "user_provided",
        "category": "user_provided",
        "impact": "user_provided",
        "urgency": "user_provided",
        "priority": "system_inferred",
        "affected_asset": "user_provided",
    }
    if priority_override:
        provenance["priority"] = "user_provided"
    if group is not None:
        provenance["assignment_group"] = "user_provided"
    source = "api" if principal.user_id is None else ("technician" if on_behalf else "portal")
    try:
        ticket, payload = ticket_service.create_ticket_record(
            session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            title=body.title,
            description=body.description,
            priority=priority,
            category=body.category,
            requester_id=requester_id,
            assignment_group_id=group.id if group is not None else None,
            assignment_state="group_assigned" if group is not None else "unassigned",
            source=source,
            request_type=body.request_type,
            subcategory=body.subcategory,
            affected_service=body.affected_service,
            affected_asset_id=asset.id if asset is not None else None,
            impact=body.impact,
            urgency=body.urgency,
            field_provenance=provenance,
            original_submission=body.model_dump(mode="json"),
        )
    except subscription_service.LimitExceeded as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=exc.detail()) from exc
    if priority_override:
        # Priority overrides are restricted to authorized personnel and
        # audited as a separate row (the creation audit carries the
        # matrix result; this row carries the override).
        audit_mod.write_audit(
            session,
            organization_id=principal.organization_id,
            actor_id=principal.user_id,
            action=audit_mod.TICKET_UPDATED,
            resource_type="ticket",
            resource_id=str(ticket.id),
            outcome="success",
            metadata={
                "priority_override": True,
                "priority": priority,
                "matrix_priority": intake_service.compute_priority(org, body.impact, body.urgency),
            },
        )
    out = _ticket_out(ticket)
    session.commit()
    webhook_service.emit_event(
        principal.organization_id, "ticket.created", payload, user_id=principal.user_id
    )
    return out


# --- Ticket templates / recurring tickets / surveys (Phase 2) -------------
# These static routes are registered BEFORE the "/{ticket_id}" routes
# below: Starlette matches in registration order, and a single-segment
# GET such as /tickets/templates would otherwise be captured by
# "/{ticket_id}" and fail UUID validation.

TEMPLATE_PRIORITIES = {"low", "medium", "high", "critical"}


class TemplateCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""
    category: str = "General"
    priority: str = "medium"
    default_assignee_id: uuid.UUID | None = None
    form_schema: dict = {}
    is_active: bool = True


class TemplateUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    description: str | None = None
    category: str | None = Field(default=None, max_length=50)
    priority: str | None = None
    default_assignee_id: uuid.UUID | None = None
    form_schema: dict | None = None
    is_active: bool | None = None


class TemplateOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: str
    category: str
    priority: str
    default_assignee_id: uuid.UUID | None
    form_schema: dict
    is_active: bool
    created_at: datetime
    updated_at: datetime


class RecurringCreate(BaseModel):
    template_id: uuid.UUID
    schedule: dict
    is_active: bool = True


class RecurringUpdate(BaseModel):
    schedule: dict | None = None
    is_active: bool | None = None


class RecurringOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    template_id: uuid.UUID
    schedule: dict
    next_run_at: datetime | None
    last_run_at: datetime | None
    is_active: bool
    created_by_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class SurveyCreate(BaseModel):
    name: str = Field(min_length=1, max_length=255)
    description: str = ""
    target_type: str = "ticket"
    questions: list = []
    is_active: bool = True


class SurveyUpdate(BaseModel):
    name: str | None = Field(default=None, max_length=255)
    description: str | None = None
    target_type: str | None = None
    questions: list | None = None
    is_active: bool | None = None


class SurveyOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    name: str
    description: str
    target_type: str
    questions: list
    is_active: bool
    created_at: datetime
    updated_at: datetime


class SurveyResponseCreate(BaseModel):
    target_type: str
    target_id: uuid.UUID
    answers: dict = {}
    score: int | None = None


class SurveyResponseOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    survey_id: uuid.UUID
    target_type: str
    target_id: uuid.UUID
    respondent_id: uuid.UUID | None
    answers: dict
    score: int | None
    submitted_at: datetime
    created_at: datetime


def _template_out(t: TicketTemplate) -> TemplateOut:
    return TemplateOut(
        id=t.id,
        organization_id=t.organization_id,
        name=t.name,
        description=t.description,
        category=t.category,
        priority=t.priority,
        default_assignee_id=t.default_assignee_id,
        form_schema=t.form_schema or {},
        is_active=t.is_active,
        created_at=t.created_at,
        updated_at=t.updated_at,
    )


def _recurring_out(r: RecurringTicket) -> RecurringOut:
    return RecurringOut(
        id=r.id,
        organization_id=r.organization_id,
        template_id=r.template_id,
        schedule=r.schedule or {},
        next_run_at=r.next_run_at,
        last_run_at=r.last_run_at,
        is_active=r.is_active,
        created_by_id=r.created_by_id,
        created_at=r.created_at,
        updated_at=r.updated_at,
    )


def _survey_out(s: Survey) -> SurveyOut:
    return SurveyOut(
        id=s.id,
        organization_id=s.organization_id,
        name=s.name,
        description=s.description,
        target_type=s.target_type,
        questions=s.questions or [],
        is_active=s.is_active,
        created_at=s.created_at,
        updated_at=s.updated_at,
    )


def _response_out(r: SurveyResponse) -> SurveyResponseOut:
    return SurveyResponseOut(
        id=r.id,
        organization_id=r.organization_id,
        survey_id=r.survey_id,
        target_type=r.target_type,
        target_id=r.target_id,
        respondent_id=r.respondent_id,
        answers=r.answers or {},
        score=r.score,
        submitted_at=r.submitted_at,
        created_at=r.created_at,
    )


def _audit_tickets(
    session: Session, principal: Principal, action: str, resource_type: str, resource_id: str, **meta
) -> None:
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        outcome="success",
        metadata=meta,
    )


@router.get("/templates", response_model=list[TemplateOut])
def list_templates(
    session: Session = Depends(get_db),
    # No templates:read code exists in the catalog; all template
    # administration is gated on templates:manage.
    principal: Principal = Depends(require_permission("templates:manage")),
):
    rows = session.execute(
        select(TicketTemplate)
        .where(TicketTemplate.organization_id == principal.organization_id)
        .order_by(TicketTemplate.name)
    ).scalars()
    return [_template_out(t) for t in rows]


@router.post("/templates", response_model=TemplateOut, status_code=status.HTTP_201_CREATED)
def create_template(
    body: TemplateCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    if body.priority not in TEMPLATE_PRIORITIES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid priority")
    template = TicketTemplate(
        organization_id=principal.organization_id,
        name=body.name,
        description=body.description,
        category=body.category,
        priority=body.priority,
        default_assignee_id=body.default_assignee_id,
        form_schema=body.form_schema or {},
        is_active=body.is_active,
    )
    session.add(template)
    session.flush()
    _audit_tickets(
        session, principal, audit_mod.TEMPLATE_CREATED, "ticket_template", str(template.id), name=template.name
    )
    out = _template_out(template)
    session.commit()
    return out


@router.get("/templates/{template_id}", response_model=TemplateOut)
def get_template(
    template_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    return _template_out(get_org_row(session, TicketTemplate, template_id, principal.organization_id))


@router.patch("/templates/{template_id}", response_model=TemplateOut)
def update_template(
    template_id: uuid.UUID,
    body: TemplateUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    template = get_org_row(session, TicketTemplate, template_id, principal.organization_id)
    if body.priority is not None:
        if body.priority not in TEMPLATE_PRIORITIES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid priority")
        template.priority = body.priority
    if body.name is not None:
        template.name = body.name
    if body.description is not None:
        template.description = body.description
    if body.category is not None:
        template.category = body.category
    if body.default_assignee_id is not None:
        template.default_assignee_id = body.default_assignee_id
    if body.form_schema is not None:
        template.form_schema = body.form_schema
    if body.is_active is not None:
        template.is_active = body.is_active
    _audit_tickets(
        session, principal, audit_mod.TEMPLATE_UPDATED, "ticket_template", str(template.id), name=template.name
    )
    session.flush()
    out = _template_out(template)
    session.commit()
    return out


@router.delete("/templates/{template_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_template(
    template_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    template = get_org_row(session, TicketTemplate, template_id, principal.organization_id)
    session.delete(template)
    _audit_tickets(
        session, principal, audit_mod.TEMPLATE_DELETED, "ticket_template", str(template.id), name=template.name
    )
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/recurring/due", response_model=list[RecurringOut])
def list_due_recurring(
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    now = datetime.now(timezone.utc)
    rows = session.execute(
        select(RecurringTicket).where(
            RecurringTicket.organization_id == principal.organization_id,
            RecurringTicket.is_active.is_(True),
            RecurringTicket.next_run_at.is_not(None),
            RecurringTicket.next_run_at <= now,
        )
    ).scalars()
    return [_recurring_out(r) for r in rows]


@router.get("/recurring", response_model=list[RecurringOut])
def list_recurring(
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    rows = session.execute(
        select(RecurringTicket)
        .where(RecurringTicket.organization_id == principal.organization_id)
        .order_by(RecurringTicket.next_run_at)
    ).scalars()
    return [_recurring_out(r) for r in rows]


@router.post("/recurring", response_model=RecurringOut, status_code=status.HTTP_201_CREATED)
def create_recurring(
    body: RecurringCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    template = session.get(TicketTemplate, body.template_id)
    if template is None or template.organization_id != principal.organization_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Template not found")
    validate_schedule(body.schedule)
    now = datetime.now(timezone.utc)
    next_run = compute_next_run(body.schedule, now)
    if next_run is None:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Schedule produces no future run")
    row = RecurringTicket(
        organization_id=principal.organization_id,
        template_id=template.id,
        schedule=body.schedule,
        next_run_at=next_run,
        is_active=body.is_active,
        created_by_id=principal.user_id,
    )
    session.add(row)
    session.flush()
    _audit_tickets(
        session, principal, audit_mod.RECURRING_CREATED, "recurring_ticket", str(row.id), template_id=str(template.id)
    )
    out = _recurring_out(row)
    session.commit()
    return out


@router.get("/recurring/{recurring_id}", response_model=RecurringOut)
def get_recurring(
    recurring_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    return _recurring_out(get_org_row(session, RecurringTicket, recurring_id, principal.organization_id))


@router.patch("/recurring/{recurring_id}", response_model=RecurringOut)
def update_recurring(
    recurring_id: uuid.UUID,
    body: RecurringUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    row = get_org_row(session, RecurringTicket, recurring_id, principal.organization_id)
    if body.schedule is not None:
        validate_schedule(body.schedule)
        row.schedule = body.schedule
        nxt = compute_next_run(body.schedule, datetime.now(timezone.utc))
        if nxt is None:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Schedule produces no future run")
        row.next_run_at = nxt
    if body.is_active is not None:
        row.is_active = body.is_active
    _audit_tickets(session, principal, audit_mod.RECURRING_UPDATED, "recurring_ticket", str(row.id))
    session.flush()
    out = _recurring_out(row)
    session.commit()
    return out


@router.delete("/recurring/{recurring_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_recurring(
    recurring_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("templates:manage")),
):
    row = get_org_row(session, RecurringTicket, recurring_id, principal.organization_id)
    session.delete(row)
    _audit_tickets(session, principal, audit_mod.RECURRING_DELETED, "recurring_ticket", str(row.id))
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/surveys", response_model=list[SurveyOut])
def list_surveys(
    session: Session = Depends(get_db), principal: Principal = Depends(require_permission("surveys:read"))
):
    rows = session.execute(
        select(Survey).where(Survey.organization_id == principal.organization_id).order_by(Survey.name)
    ).scalars()
    return [_survey_out(s) for s in rows]


@router.post("/surveys", response_model=SurveyOut, status_code=status.HTTP_201_CREATED)
def create_survey(
    body: SurveyCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("surveys:manage")),
):
    if body.target_type not in {"ticket", "request"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="target_type must be ticket or request")
    survey = Survey(
        organization_id=principal.organization_id,
        name=body.name,
        description=body.description,
        target_type=body.target_type,
        questions=body.questions or [],
        is_active=body.is_active,
    )
    session.add(survey)
    session.flush()
    _audit_tickets(session, principal, audit_mod.SURVEY_CREATED, "survey", str(survey.id), name=survey.name)
    out = _survey_out(survey)
    session.commit()
    return out


@router.get("/surveys/{survey_id}", response_model=SurveyOut)
def get_survey(
    survey_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("surveys:read")),
):
    return _survey_out(get_org_row(session, Survey, survey_id, principal.organization_id))


@router.patch("/surveys/{survey_id}", response_model=SurveyOut)
def update_survey(
    survey_id: uuid.UUID,
    body: SurveyUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("surveys:manage")),
):
    survey = get_org_row(session, Survey, survey_id, principal.organization_id)
    if body.target_type is not None:
        if body.target_type not in {"ticket", "request"}:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="target_type must be ticket or request")
        survey.target_type = body.target_type
    if body.name is not None:
        survey.name = body.name
    if body.description is not None:
        survey.description = body.description
    if body.questions is not None:
        survey.questions = body.questions
    if body.is_active is not None:
        survey.is_active = body.is_active
    _audit_tickets(session, principal, audit_mod.SURVEY_UPDATED, "survey", str(survey.id), name=survey.name)
    session.flush()
    out = _survey_out(survey)
    session.commit()
    return out


@router.delete("/surveys/{survey_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_survey(
    survey_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("surveys:manage")),
):
    survey = get_org_row(session, Survey, survey_id, principal.organization_id)
    session.delete(survey)
    _audit_tickets(session, principal, audit_mod.SURVEY_DELETED, "survey", str(survey.id), name=survey.name)
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/surveys/{survey_id}/responses", response_model=SurveyResponseOut, status_code=status.HTTP_201_CREATED)
def submit_survey_response(
    survey_id: uuid.UUID,
    body: SurveyResponseCreate,
    session: Session = Depends(get_db),
    # Any authenticated org member may submit (surveys:read is the
    # broadest member-level gate); the target must exist in-org.
    principal: Principal = Depends(require_permission("surveys:read")),
):
    survey = get_org_row(session, Survey, survey_id, principal.organization_id)
    if body.target_type not in {"ticket", "request"}:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="target_type must be ticket or request")
    target_model = Ticket if body.target_type == "ticket" else ServiceRequest
    target = session.get(target_model, body.target_id)
    if target is None or target.organization_id != principal.organization_id:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Target not found")
    score = body.score
    if score is None:
        numeric = [v for v in (body.answers or {}).values() if isinstance(v, int) and not isinstance(v, bool)]
        if numeric and len(numeric) == len(body.answers or {}):
            score = round(sum(numeric) / len(numeric))
    response = SurveyResponse(
        organization_id=principal.organization_id,
        survey_id=survey.id,
        target_type=body.target_type,
        target_id=body.target_id,
        respondent_id=principal.user_id,
        answers=body.answers or {},
        score=score,
    )
    session.add(response)
    session.flush()
    # submitted_at carries the submission time (server now on insert).
    response.submitted_at = response.created_at or datetime.now(timezone.utc)
    _audit_tickets(
        session,
        principal,
        audit_mod.SURVEY_RESPONSE_SUBMITTED,
        "survey_response",
        str(response.id),
        survey_id=str(survey.id),
    )
    out = _response_out(response)
    session.commit()
    return out


@router.get("/surveys/{survey_id}/responses", response_model=list[SurveyResponseOut])
def list_survey_responses(
    survey_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("surveys:read")),
):
    survey = get_org_row(session, Survey, survey_id, principal.organization_id)
    rows = session.execute(
        select(SurveyResponse).where(SurveyResponse.survey_id == survey.id).order_by(SurveyResponse.created_at.desc())
    ).scalars()
    return [_response_out(r) for r in rows]


@router.get("/{ticket_id}", response_model=TicketOut)
def get_ticket(
    ticket_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    check_any_permission(
        principal,
        {"tickets:read", "tickets.view_assigned", "tickets.view_team", "tickets.view_organization"},
    )
    ticket = _visible_or_404(session, principal, ticket_id)
    return _ticket_out(ticket)


@router.patch("/{ticket_id}", response_model=TicketOut)
def update_ticket(
    ticket_id: uuid.UUID,
    body: TicketUpdate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    check_any_permission(principal, {"tickets:update", "tickets.update_assigned"})
    ticket = _visible_or_404(session, principal, ticket_id)
    old_status = ticket.status
    old_priority = ticket.priority
    old_assignee_id = ticket.assignee_id
    can_edit_fields = "tickets:update" in principal.permissions
    if (body.status is not None or body.priority is not None) and not can_edit_fields:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Changing status or priority requires tickets:update",
        )
    if body.status is not None:
        if body.status not in VALID_STATUSES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid status")
        ticket.status = body.status
    if body.priority is not None:
        if body.priority not in VALID_PRIORITIES:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid priority")
        ticket.priority = body.priority
    if body.assignee_id is not None and body.assignee_id != old_assignee_id:
        # Assignment changes go through the assignment service: the
        # target is re-verified for eligibility at submit time, and
        # history + timeline + audit + notification are written there.
        if not (
            "tickets.update_assigned" in principal.permissions
            or "tickets:assign" in principal.permissions
            or "tickets:update" in principal.permissions
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Changing the assignee requires tickets.update_assigned",
            )
        try:
            assignment_service.assign_to_technician(
                session,
                ticket,
                body.assignee_id,
                principal,
                reassign=old_assignee_id is not None,
            )
        except AssignmentError as exc:
            raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.TICKET_UPDATED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"status": ticket.status, "priority": ticket.priority},
    )
    # Timeline events for the changes this endpoint made (assignment
    # events are written by the assignment service above).
    if body.status is not None and body.status != old_status:
        event_type = (
            timeline_service.EVENT_RESOLVED
            if body.status == "resolved"
            else timeline_service.EVENT_REOPENED
            if old_status in ("resolved", "closed") and body.status in ("open", "in_progress")
            else timeline_service.EVENT_STATUS_CHANGED
        )
        timeline_service.record_event(
            session,
            organization_id=principal.organization_id,
            ticket_id=ticket.id,
            event_type=event_type,
            actor_id=principal.user_id,
            summary={"old_status": old_status, "new_status": ticket.status},
        )
    if body.priority is not None and body.priority != old_priority:
        timeline_service.record_event(
            session,
            organization_id=principal.organization_id,
            ticket_id=ticket.id,
            event_type=timeline_service.EVENT_PRIORITY_CHANGED,
            actor_id=principal.user_id,
            summary={"old_priority": old_priority, "new_priority": ticket.priority},
        )
    # Flush first: the UPDATE expires the server-computed updated_at, and
    # its refresh must happen inside this transaction (RLS context alive).
    # Automation (Phase 4) fires ticket.updated, plus
    # ticket.priority_changed when the priority actually changed; both
    # evaluate against the real ticket before the response is built.
    # Build the payload before commit for the same reason as create.
    session.flush()
    automation_service.evaluate_rules(
        session,
        org_id=principal.organization_id,
        trigger="ticket.updated",
        entity_type="ticket",
        entity_id=ticket.id,
        actor_id=principal.user_id,
    )
    if body.priority is not None and body.priority != old_priority:
        automation_service.evaluate_rules(
            session,
            org_id=principal.organization_id,
            trigger="ticket.priority_changed",
            entity_type="ticket",
            entity_id=ticket.id,
            actor_id=principal.user_id,
        )
    payload = {
        "ticket_id": str(ticket.id),
        "number": ticket.number,
        "title": ticket.title,
        "status": ticket.status,
        "priority": ticket.priority,
        "category": ticket.category,
    }
    newly_resolved = old_status != "resolved" and ticket.status == "resolved"
    out = _ticket_out(ticket)
    session.commit()
    webhook_service.emit_event(
        principal.organization_id, "ticket.updated", payload, user_id=principal.user_id
    )
    if newly_resolved:
        webhook_service.emit_event(
            principal.organization_id, "ticket.resolved", payload, user_id=principal.user_id
        )
    return out


@router.delete("/{ticket_id}", summary="Delete a ticket", status_code=status.HTTP_204_NO_CONTENT)
def delete_ticket(
    ticket_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> None:
    """Hard-delete a ticket (comments, attachments, links, timeline
    events, assignment history, and mentions cascade). The audit log
    rows persist — they reference the ticket by id string.

    Requires ``tickets.delete``.
    """
    check_any_permission(principal, {"tickets.delete"})
    ticket = _visible_or_404(session, principal, ticket_id)
    number = ticket.number
    session.delete(ticket)
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.TICKET_DELETED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"number": number},
    )
    session.commit()


# --- Phase 2 ticket extensions: comments / attachments / links --------------

LINK_TARGET_TYPES = {"ticket", "request", "change", "problem"}
LINK_TYPES = {"parent", "child", "related", "caused_by", "blocks"}
_LINK_TARGET_MODELS = {"ticket": Ticket, "request": ServiceRequest, "change": Change, "problem": Problem}


class CommentCreate(BaseModel):
    body: str = Field(min_length=1)
    is_internal: bool = True
    # Structured @mentions: user ids of org technicians. Mentions are
    # only honored on internal notes (is_internal=True); public replies
    # never trigger mentions.
    mentions: list[uuid.UUID] = []


class CommentOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    ticket_id: uuid.UUID
    author_id: uuid.UUID | None
    body: str
    is_internal: bool
    mentions: list[str] = []
    created_at: datetime
    updated_at: datetime


class AttachmentCreate(BaseModel):
    filename: str = Field(min_length=1, max_length=255)
    content_type: str = "application/octet-stream"
    size_bytes: int = 0
    # Optional base64-encoded file bytes. When present the bytes are
    # uploaded to storage; when absent only metadata is recorded and
    # size_bytes is taken as given.
    content_base64: str | None = None


class AttachmentOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    ticket_id: uuid.UUID
    uploaded_by_id: uuid.UUID | None
    filename: str
    content_type: str
    size_bytes: int
    storage_key: str | None
    created_at: datetime
    updated_at: datetime


class LinkCreate(BaseModel):
    target_type: str
    target_id: uuid.UUID
    link_type: str = "related"


class LinkOut(BaseModel):
    id: uuid.UUID
    organization_id: uuid.UUID
    source_ticket_id: uuid.UUID
    target_type: str
    target_id: uuid.UUID
    link_type: str
    created_by_id: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


def _comment_out(c: TicketComment, session: Session | None = None) -> CommentOut:
    mentions: list[str] = []
    if session is not None:
        mentions = [
            str(r[0])
            for r in session.execute(
                select(TicketMention.mentioned_user_id).where(TicketMention.comment_id == c.id)
            ).all()
        ]
    return CommentOut(
        id=c.id,
        organization_id=c.organization_id,
        ticket_id=c.ticket_id,
        author_id=c.author_id,
        body=c.body,
        is_internal=c.is_internal,
        mentions=mentions,
        created_at=c.created_at,
        updated_at=c.updated_at,
    )


def _attachment_out(a: TicketAttachment) -> AttachmentOut:
    return AttachmentOut(
        id=a.id,
        organization_id=a.organization_id,
        ticket_id=a.ticket_id,
        uploaded_by_id=a.uploaded_by_id,
        filename=a.filename,
        content_type=a.content_type,
        size_bytes=a.size_bytes,
        storage_key=a.storage_key,
        created_at=a.created_at,
        updated_at=a.updated_at,
    )


def _link_out(link: TicketLink) -> LinkOut:
    return LinkOut(
        id=link.id,
        organization_id=link.organization_id,
        source_ticket_id=link.source_ticket_id,
        target_type=link.target_type,
        target_id=link.target_id,
        link_type=link.link_type,
        created_by_id=link.created_by_id,
        created_at=link.created_at,
        updated_at=link.updated_at,
    )


def _get_ticket_or_404(session: Session, principal: Principal, ticket_id: uuid.UUID) -> Ticket:
    ticket = session.get(Ticket, ticket_id)
    if ticket is None or ticket.organization_id != principal.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found")
    if not visibility.can_view_ticket(session, principal, ticket):
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Ticket not found")
    return ticket


def _can_see_internal_notes(principal: Principal) -> bool:
    """Internal notes are visible only to ticket-working staff, never
    to requesters. Note that ``tickets:comment`` is deliberately NOT
    in this set: the Employee/Requester role holds it (so requesters
    can add their own comments), but commenting does not entitle a
    requester to read staff internal notes."""
    return bool(
        principal.permissions
        & {
            "tickets:update",
            "tickets:assign",
            "tickets:resolve",
            "tickets.update_assigned",
            "tickets.assign",
            "tickets.resolve",
        }
    )


@router.get("/{ticket_id}/comments", response_model=list[CommentOut])
def list_comments(
    ticket_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    check_any_permission(
        principal,
        {"tickets:read", "tickets.view_assigned", "tickets.view_team", "tickets.view_organization"},
    )
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    query = select(TicketComment).where(TicketComment.ticket_id == ticket.id)
    if not _can_see_internal_notes(principal):
        # Requesters see public replies only — internal notes never
        # leak to them.
        query = query.where(TicketComment.is_internal.is_(False))
    rows = session.execute(query.order_by(TicketComment.created_at)).scalars()
    # Both internal notes and public replies appear in the list; the
    # is_internal flag distinguishes them.
    return [_comment_out(c, session) for c in rows]


@router.post("/{ticket_id}/comments", response_model=CommentOut, status_code=status.HTTP_201_CREATED)
def create_comment(
    ticket_id: uuid.UUID,
    body: CommentCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("tickets:comment")),
):
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    # Internal notes are staff-only: a caller who cannot see internal
    # notes (e.g. a requester — the Employee role holds
    # tickets:comment for their own replies) cannot create one.
    if body.is_internal and not _can_see_internal_notes(principal):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Internal notes can only be created by ticket-working staff",
        )
    # successful save. Every mentioned user must be an active verified
    # org member who can access this ticket — never a cross-tenant or
    # unprivileged user.
    mention_ids: list[uuid.UUID] = []
    if body.is_internal and body.mentions:
        for mentioned_id in dict.fromkeys(body.mentions):
            if not visibility.user_can_view_ticket(
                session, principal.organization_id, mentioned_id, ticket
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Mentioned user cannot access this ticket: {mentioned_id}",
                )
            mention_ids.append(mentioned_id)
    comment = TicketComment(
        organization_id=principal.organization_id,
        ticket_id=ticket.id,
        author_id=principal.user_id,
        body=body.body,
        is_internal=body.is_internal,
    )
    session.add(comment)
    session.flush()
    # Structured mention records (one row per uniquely mentioned user)
    # + one notification per mentioned technician.
    for mentioned_id in mention_ids:
        session.add(
            TicketMention(
                organization_id=principal.organization_id,
                ticket_id=ticket.id,
                comment_id=comment.id,
                mentioned_user_id=mentioned_id,
                mentioned_by_id=principal.user_id,
            )
        )
    timeline_service.record_event(
        session,
        organization_id=principal.organization_id,
        ticket_id=ticket.id,
        event_type=timeline_service.EVENT_COMMENTED,
        actor_id=principal.user_id,
        summary={"comment_id": str(comment.id), "is_internal": comment.is_internal},
    )
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.TICKET_COMMENTED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"comment_id": str(comment.id), "is_internal": comment.is_internal},
    )
    out = _comment_out(comment, session)
    # Notifications go out in the SAME transaction, after the comment
    # is saved (never on a failed save: a rollback takes the
    # notifications with it). Public replies never trigger mentions.
    # They must not be created after a commit: the RLS context is
    # SET LOCAL to the transaction and dies at commit, so a second
    # transaction would have no org context and the INSERT would
    # violate the notifications policy.
    if mention_ids:
        preview = (body.body or "")[:200]
        for mentioned_id in mention_ids:
            notification_service.create_notification(
                session,
                organization_id=principal.organization_id,
                user_id=mentioned_id,
                type="mention",
                title=f"You were mentioned on {ticket.number}",
                body=f"{principal.email} mentioned you on {ticket.number} — {ticket.title}: {preview}",
                resource_type="ticket",
                resource_id=ticket.id,
                channel="in_app",
            )
    session.commit()
    return out


@router.get("/{ticket_id}/timeline", summary="Get a ticket's unified timeline")
def get_timeline(
    ticket_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> dict:
    """The unified timeline: ticket events (creation, assignment,
    status/priority changes, escalation) merged chronologically with
    comments. Internal comments are included only for staff who can
    see internal notes.

    Requires a ticket read permission and visibility of the ticket.
    """
    check_any_permission(
        principal,
        {"tickets:read", "tickets.view_assigned", "tickets.view_team", "tickets.view_organization"},
    )
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    events = list(
        session.execute(
            select(TicketEvent)
            .where(
                TicketEvent.ticket_id == ticket.id,
                # Comments are projected once, from the visibility-filtered
                # rows below. Their audit event is not a separate UI entry.
                TicketEvent.event_type != timeline_service.EVENT_COMMENTED,
            )
            .order_by(TicketEvent.created_at)
        ).scalars()
    )
    comment_query = select(TicketComment).where(TicketComment.ticket_id == ticket.id)
    if not _can_see_internal_notes(principal):
        comment_query = comment_query.where(TicketComment.is_internal.is_(False))
    comments = list(session.execute(comment_query.order_by(TicketComment.created_at)).scalars())
    comment_mentions: dict = {}
    for c in comments:
        comment_mentions[str(c.id)] = [
            str(r[0])
            for r in session.execute(
                select(TicketMention.mentioned_user_id).where(TicketMention.comment_id == c.id)
            ).all()
        ]
    entries: list[dict] = [
        {
            "kind": "event",
            "id": str(e.id),
            "event_type": e.event_type,
            "actor_id": str(e.actor_id) if e.actor_id is not None else None,
            "summary": e.summary or {},
            "created_at": e.created_at.isoformat() if e.created_at else None,
        }
        for e in events
    ]
    entries.extend(
        {
            "kind": "comment",
            "id": str(c.id),
            "event_type": "commented",
            "actor_id": str(c.author_id) if c.author_id is not None else None,
            "summary": {"body": c.body, "is_internal": c.is_internal, "mentions": comment_mentions[str(c.id)]},
            "created_at": c.created_at.isoformat() if c.created_at else None,
        }
        for c in comments
    )
    entries.sort(key=lambda e: e["created_at"] or "")
    return {"ticket_id": str(ticket.id), "number": ticket.number, "entries": entries}


@router.get("/{ticket_id}/assignment-history", summary="Get a ticket's assignment history")
def get_assignment_history(
    ticket_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> dict:
    """The append-only assignment history: every group/technician
    change with the previous and new values, actor, reason, and
    timestamp. The previous assignment is never overwritten.

    Requires ``tickets.assign`` (or ``tickets:assign``).
    """
    check_any_permission(principal, {"tickets.assign", "tickets:assign", "tickets:update"})
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    rows = list(
        session.execute(
            select(TicketAssignmentHistory)
            .where(TicketAssignmentHistory.ticket_id == ticket.id)
            .order_by(TicketAssignmentHistory.created_at)
        ).scalars()
    )
    return {
        "ticket_id": str(ticket.id),
        "number": ticket.number,
        "history": [
            {
                "id": str(h.id),
                "previous_group_id": str(h.previous_group_id) if h.previous_group_id else None,
                "new_group_id": str(h.new_group_id) if h.new_group_id else None,
                "previous_assignee_id": str(h.previous_assignee_id) if h.previous_assignee_id else None,
                "new_assignee_id": str(h.new_assignee_id) if h.new_assignee_id else None,
                "assigned_by_id": str(h.assigned_by_id) if h.assigned_by_id else None,
                "reason": h.reason,
                "note": h.note,
                "created_at": h.created_at.isoformat() if h.created_at else None,
            }
            for h in rows
        ],
    }


@router.post("/{ticket_id}/assign-group", summary="Assign a ticket to a group", response_model=TicketOut)
def assign_group(
    ticket_id: uuid.UUID,
    body: AssignGroupBody,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> TicketOut:
    """Assign a ticket to an assignment group (Unassigned -> Assigned
    to Group). The group must be active. The group manager is
    notified; history + timeline + audit are written.

    Requires ``tickets.assign_group`` (or ``tickets:assign``).
    """
    check_any_permission(principal, {"tickets.assign_group", "tickets:assign"})
    ticket = _visible_or_404(session, principal, ticket_id)
    try:
        group = assignment_service.get_group_or_404(
            session, principal.organization_id, body.group_id
        )
        assignment_service.assign_to_group(
            session, ticket, group, principal, reason=body.reason, note=body.note
        )
    except AssignmentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    out = _ticket_out(ticket)
    session.commit()
    return out


@router.post("/{ticket_id}/assign", summary="Assign a ticket to a technician", response_model=TicketOut)
def assign_technician(
    ticket_id: uuid.UUID,
    body: AssignTechnicianBody,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> TicketOut:
    """Assign (or reassign) a ticket to a technician. Eligibility is
    re-verified at submit time — the modal's list is never trusted —
    and the org is derived from the session, so cross-tenant
    assignment is impossible. The previous assignment is preserved in
    history; the technician is notified.

    Requires ``tickets.assign`` (or ``tickets:assign``); reassigning a
    ticket that already has an assignee additionally requires
    ``tickets.reassign`` (or ``tickets:assign``).
    """
    check_any_permission(principal, {"tickets.assign", "tickets:assign"})
    ticket = _visible_or_404(session, principal, ticket_id)
    is_reassign = ticket.assignee_id is not None and ticket.assignee_id != body.user_id
    if is_reassign and not (
        "tickets.reassign" in principal.permissions or "tickets:assign" in principal.permissions
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Reassigning a ticket requires tickets.reassign",
        )
    try:
        assignment_service.assign_to_technician(
            session,
            ticket,
            body.user_id,
            principal,
            reason=body.reason,
            note=body.note,
            reassign=is_reassign,
        )
    except AssignmentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    out = _ticket_out(ticket)
    session.commit()
    return out


@router.post("/{ticket_id}/return-to-queue", summary="Return a ticket to the queue", response_model=TicketOut)
def return_to_queue(
    ticket_id: uuid.UUID,
    body: ReturnToQueueBody,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> TicketOut:
    """Return a ticket to the central unassigned queue (clears the
    group and the assignee). History + timeline + audit are written.

    Requires ``tickets.assign`` (or ``tickets:assign``).
    """
    check_any_permission(principal, {"tickets.assign", "tickets:assign"})
    ticket = _visible_or_404(session, principal, ticket_id)
    assignment_service.return_to_queue(session, ticket, principal, reason=body.reason)
    out = _ticket_out(ticket)
    session.commit()
    return out


@router.post("/{ticket_id}/escalate", summary="Escalate a ticket", response_model=TicketOut)
def escalate_ticket(
    ticket_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> TicketOut:
    """Escalate a ticket one priority step (low -> medium -> high ->
    critical). Already-critical tickets stay critical. The escalation
    is recorded on the timeline and audited.

    Requires ``tickets.escalate`` (or ``tickets:update``).
    """
    check_any_permission(principal, {"tickets.escalate", "tickets:update"})
    ticket = _visible_or_404(session, principal, ticket_id)
    steps = ["low", "medium", "high", "critical"]
    old_priority = ticket.priority
    new_priority = steps[min(steps.index(old_priority) + 1, len(steps) - 1)] if old_priority in steps else "medium"
    ticket.priority = new_priority
    timeline_service.record_event(
        session,
        organization_id=principal.organization_id,
        ticket_id=ticket.id,
        event_type=timeline_service.EVENT_ESCALATED,
        actor_id=principal.user_id,
        summary={"old_priority": old_priority, "new_priority": new_priority},
    )
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.TICKET_ESCALATED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"old_priority": old_priority, "new_priority": new_priority},
    )
    out = _ticket_out(ticket)
    session.commit()
    return out


@router.get(
    "/{ticket_id}/mentions/autocomplete",
    summary="Autocomplete @mention targets",
    response_model=list[MentionAutocompleteOut],
)
def mention_autocomplete(
    ticket_id: uuid.UUID,
    q: str = Query("", max_length=100),
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
) -> list[MentionAutocompleteOut]:
    """Search active verified org technicians who can access this
    ticket, for @mention autocomplete on internal notes. Only users
    who can actually be mentioned are returned — never cross-tenant
    or unprivileged users.

    Requires ``tickets:comment``.
    """
    check_any_permission(principal, {"tickets:comment"})
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    candidates = assignment_service.eligible_technicians(session, principal.organization_id)
    needle = q.strip().lower()
    result: list[MentionAutocompleteOut] = []
    for candidate in candidates:
        if needle and needle not in candidate["full_name"].lower() and needle not in candidate["email"].lower():
            continue
        # A candidate is mentionable only if they can view this ticket.
        if not visibility.user_can_view_ticket(
            session, principal.organization_id, candidate["user_id"], ticket
        ):
            continue
        result.append(
            MentionAutocompleteOut(
                user_id=candidate["user_id"],
                full_name=candidate["full_name"],
                email=candidate["email"],
                initials=candidate["initials"],
                job_title=candidate["job_title"],
                status=candidate["status"],
            )
        )
    return result


@router.get("/{ticket_id}/attachments", response_model=list[AttachmentOut])
def list_attachments(
    ticket_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    check_any_permission(
        principal,
        {"tickets:read", "tickets.view_assigned", "tickets.view_team", "tickets.view_organization"},
    )
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    rows = session.execute(
        select(TicketAttachment).where(TicketAttachment.ticket_id == ticket.id).order_by(TicketAttachment.created_at)
    ).scalars()
    return [_attachment_out(a) for a in rows]


@router.post("/{ticket_id}/attachments", response_model=AttachmentOut, status_code=status.HTTP_201_CREATED)
def create_attachment(
    ticket_id: uuid.UUID,
    body: AttachmentCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("tickets:update")),
):
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    # Metadata only: file bytes go to the storage backend when it is
    # configured. When it is not, fail honestly and store nothing.
    # (JSON body, not multipart: python-multipart is not a project
    # dependency, so uploads arrive as base64 in content_base64.)
    storage = get_storage()
    if not storage.configured:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="storage not configured")
    data = b""
    if body.content_base64 is not None:
        import base64

        try:
            data = base64.b64decode(body.content_base64, validate=True)
        except Exception:
            raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="content_base64 is not valid base64")
    storage_key = f"tickets/{ticket.id}/{uuid.uuid4()}-{body.filename}"
    # Phase 5: storage cap, metered in whole MB (round up; empty uploads skip).
    data_mb = (len(data) + 1024 * 1024 - 1) // (1024 * 1024) if data else 0
    if data_mb:
        try:
            subscription_service.check_limit(session, principal.organization_id, "storage_mb", delta=data_mb)
        except subscription_service.LimitExceeded as exc:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=exc.detail())
    client = getattr(storage, "_client", None)
    if client is None:
        raise HTTPException(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail="storage not configured")
    try:
        client.put_object(
            Bucket=storage.bucket,
            Key=storage_key,
            Body=data,
            ContentType=body.content_type,
        )
    except StorageError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE, detail=f"storage upload failed: {exc}"
        ) from exc
    attachment = TicketAttachment(
        organization_id=principal.organization_id,
        ticket_id=ticket.id,
        uploaded_by_id=principal.user_id,
        filename=body.filename,
        content_type=body.content_type,
        size_bytes=len(data) if body.content_base64 is not None else body.size_bytes,
        storage_key=storage_key,
    )
    session.add(attachment)
    session.flush()
    if data_mb:
        subscription_service.record_usage_event(
            session, principal.organization_id, "storage_mb", data_mb, "attachment.upload"
        )
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.TICKET_ATTACHMENT_CREATED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"attachment_id": str(attachment.id), "filename": attachment.filename},
    )
    out = _attachment_out(attachment)
    session.commit()
    return out


@router.get("/{ticket_id}/links", response_model=list[LinkOut])
def list_links(
    ticket_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(get_principal),
):
    check_any_permission(
        principal,
        {"tickets:read", "tickets.view_assigned", "tickets.view_team", "tickets.view_organization"},
    )
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    rows = session.execute(
        select(TicketLink).where(TicketLink.source_ticket_id == ticket.id).order_by(TicketLink.created_at)
    ).scalars()
    return [_link_out(link) for link in rows]


@router.post("/{ticket_id}/links", response_model=LinkOut, status_code=status.HTTP_201_CREATED)
def create_link(
    ticket_id: uuid.UUID,
    body: LinkCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("tickets:update")),
):
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    if body.target_type not in LINK_TARGET_TYPES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid target_type")
    if body.link_type not in LINK_TYPES:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="Invalid link_type")
    target_model = _LINK_TARGET_MODELS[body.target_type]
    target = session.get(target_model, body.target_id)
    if target is None or target.organization_id != principal.organization_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST, detail="Link target not found in this organization"
        )
    link = TicketLink(
        organization_id=principal.organization_id,
        source_ticket_id=ticket.id,
        target_type=body.target_type,
        target_id=body.target_id,
        link_type=body.link_type,
        created_by_id=principal.user_id,
    )
    session.add(link)
    session.flush()
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.TICKET_LINK_CREATED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"link_id": str(link.id), "target_type": body.target_type},
    )
    out = _link_out(link)
    session.commit()
    return out


@router.delete("/{ticket_id}/links/{link_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_link(
    ticket_id: uuid.UUID,
    link_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("tickets:update")),
):
    ticket = _get_ticket_or_404(session, principal, ticket_id)
    link = session.get(TicketLink, link_id)
    if link is None or link.source_ticket_id != ticket.id or link.organization_id != principal.organization_id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Link not found")
    session.delete(link)
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.TICKET_LINK_DELETED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"link_id": str(link.id)},
    )
    session.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)
