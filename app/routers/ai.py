"""NULL Intelligence suggestions (Phase 5, org domain).

Suggestions never execute on their own. Review (approve/reject) and
apply are separate, human-driven steps; applying executes only a
whitelisted action type through the normal service layer, as the
approver, fully audited. No suggestion generator is connected —
``POST /generate`` is an honest 501 until an AI provider is approved
and configured.
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query, status
from sqlalchemy.orm import Session

from app.deps import Forbidden, Principal, get_db, require_permission
from app.schemas import AiSuggestionCreate, AiSuggestionOut
from app.services import ai_service, subscription_service

router = APIRouter(prefix="/api/v1/organizations", tags=["ai"])


def _check_org(principal: Principal, org_id: uuid.UUID) -> None:
    if org_id != principal.organization_id:
        raise Forbidden("Organization mismatch")


def _out(s) -> AiSuggestionOut:
    return AiSuggestionOut(
        id=s.id,
        organization_id=s.organization_id,
        suggestion_type=s.suggestion_type,
        title=s.title,
        summary=s.summary,
        payload=s.payload,
        source=s.source,
        status=s.status,
        created_by_id=s.created_by_id,
        reviewed_by_id=s.reviewed_by_id,
        reviewed_at=s.reviewed_at,
        applied_resource_id=s.applied_resource_id,
        created_at=s.created_at,
    )


@router.get("/{org_id}/ai/suggestions", response_model=list[AiSuggestionOut],
            summary="List AI suggestions")
def list_suggestions(
    org_id: uuid.UUID,
    status_filter: str | None = Query(default=None, alias="status"),
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("ai:read")),
):
    _check_org(principal, org_id)
    return [_out(s) for s in ai_service.list_suggestions(session, org_id, status=status_filter)]


@router.post("/{org_id}/ai/suggestions", response_model=AiSuggestionOut,
             status_code=status.HTTP_201_CREATED, summary="Record a suggestion")
def create_suggestion(
    org_id: uuid.UUID,
    body: AiSuggestionCreate,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("ai:manage")),
):
    """Record a human- or integration-entered suggestion for review."""
    _check_org(principal, org_id)
    row = ai_service.create_suggestion(
        session, org_id, principal.user_id,
        suggestion_type=body.suggestion_type, title=body.title,
        summary=body.summary, payload=body.payload, source=body.source,
    )
    out = _out(row)
    session.commit()
    return out


@router.get("/{org_id}/ai/suggestions/{suggestion_id}", response_model=AiSuggestionOut,
            summary="Get one suggestion")
def get_suggestion(
    org_id: uuid.UUID,
    suggestion_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("ai:read")),
):
    _check_org(principal, org_id)
    row = ai_service.get_suggestion(session, org_id, suggestion_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Suggestion not found")
    return _out(row)


@router.post("/{org_id}/ai/suggestions/{suggestion_id}/approve", response_model=AiSuggestionOut,
             summary="Approve a suggestion")
def approve_suggestion(
    org_id: uuid.UUID,
    suggestion_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("ai:manage")),
):
    _check_org(principal, org_id)
    row = ai_service.get_suggestion(session, org_id, suggestion_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Suggestion not found")
    try:
        row = ai_service.review_suggestion(session, org_id, row, principal.user_id, approve=True)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    out = _out(row)
    session.commit()
    return out


@router.post("/{org_id}/ai/suggestions/{suggestion_id}/reject", response_model=AiSuggestionOut,
             summary="Reject a suggestion")
def reject_suggestion(
    org_id: uuid.UUID,
    suggestion_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("ai:manage")),
):
    _check_org(principal, org_id)
    row = ai_service.get_suggestion(session, org_id, suggestion_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Suggestion not found")
    try:
        row = ai_service.review_suggestion(session, org_id, row, principal.user_id, approve=False)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    out = _out(row)
    session.commit()
    return out


@router.post("/{org_id}/ai/suggestions/{suggestion_id}/apply", summary="Apply an approved suggestion")
def apply_suggestion(
    org_id: uuid.UUID,
    suggestion_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("ai:manage")),
):
    """Execute an APPROVED suggestion (ticket.create only in Phase 5).

    The action runs through the normal service layer as the approver
    and is audited; the monthly ticket cap applies.
    """
    _check_org(principal, org_id)
    row = ai_service.get_suggestion(session, org_id, suggestion_id)
    if row is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Suggestion not found")
    try:
        result = ai_service.apply_suggestion(session, org_id, row, principal.user_id)
    except subscription_service.LimitExceeded as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=exc.detail())
    except NotImplementedError as exc:
        raise HTTPException(status_code=status.HTTP_501_NOT_IMPLEMENTED, detail=str(exc))
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=str(exc))
    session.commit()
    return result


@router.post("/{org_id}/ai/generate", summary="Generate suggestions (not connected)")
def generate_suggestions(
    org_id: uuid.UUID,
    session: Session = Depends(get_db),
    principal: Principal = Depends(require_permission("ai:manage")),
):
    """501 by design: no AI provider is approved or configured."""
    _check_org(principal, org_id)
    raise HTTPException(
        status_code=status.HTTP_501_NOT_IMPLEMENTED,
        detail=(
            "No AI suggestion provider is connected. Suggestions can be "
            "recorded via POST /ai/suggestions for human review; automatic "
            "generation requires an approved AI provider."
        ),
    )
