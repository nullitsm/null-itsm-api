"""Assignment group endpoints (ticket workstream, spec 6).

Groups are org-level, tenant-isolated, and configurable per org via
this API — never hardcoded in the frontend. The New Ticket group
dropdown reads the ACTIVE groups from here, and requesters are never
required to pick one (a ticket with no group enters the unassigned
queue).
"""

from __future__ import annotations

import uuid

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.deps import Principal, check_any_permission, get_db, get_principal
from app.models.ticket_workstream import AssignmentGroup
from app.schemas import (
    AssignmentGroupCreate,
    AssignmentGroupOut,
    AssignmentGroupUpdate,
    GroupMemberIn,
)
from app.services import assignment_service
from app.services.assignment_service import AssignmentError

router = APIRouter(prefix="/api/v1/assignment-groups", tags=["assignment-groups"])


def _group_out(group: AssignmentGroup) -> AssignmentGroupOut:
    return AssignmentGroupOut(
        id=group.id,
        organization_id=group.organization_id,
        name=group.name,
        description=group.description or "",
        manager_id=group.manager_id,
        is_active=group.is_active,
        supported_categories=group.supported_categories or [],
        escalation_config=group.escalation_config or {},
        created_at=group.created_at,
        updated_at=group.updated_at,
    )


def _write_group_audit(
    session: Session,
    principal: Principal,
    action: str,
    group: AssignmentGroup,
    *,
    metadata: dict | None = None,
) -> None:
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=action,
        resource_type="assignment_group",
        resource_id=str(group.id),
        outcome="success",
        metadata=metadata or {"name": group.name},
    )


@router.get("", summary="List assignment groups", response_model=list[AssignmentGroupOut])
def list_groups(
    active_only: bool = Query(False),
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> list[AssignmentGroupOut]:
    """List this org's assignment groups (active only when requested).

    Requires ``assignment_groups.view``.
    """
    check_any_permission(principal, {"assignment_groups.view"})
    return [_group_out(g) for g in assignment_service.list_groups(session, principal.organization_id, active_only)]


@router.post("", summary="Create an assignment group", response_model=AssignmentGroupOut, status_code=201)
def create_group(
    body: AssignmentGroupCreate,
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> AssignmentGroupOut:
    """Create an assignment group for this org.

    Requires ``assignment_groups.create``.
    """
    check_any_permission(principal, {"assignment_groups.create"})
    try:
        group = assignment_service.create_group(
            session,
            principal.organization_id,
            name=body.name,
            description=body.description,
            manager_id=body.manager_id,
            supported_categories=body.supported_categories,
            escalation_config=body.escalation_config,
        )
    except AssignmentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _write_group_audit(session, principal, audit_mod.ASSIGNMENT_GROUP_CREATED, group)
    # Build the response BEFORE commit: the RLS context is SET LOCAL to
    # this transaction and dies at commit, so reading ORM attributes
    # afterwards would fail on refresh.
    out = _group_out(group)
    session.commit()
    return out


@router.get("/{group_id}", summary="Get an assignment group", response_model=AssignmentGroupOut)
def get_group(
    group_id: uuid.UUID,
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> AssignmentGroupOut:
    """Get one assignment group.

    Requires ``assignment_groups.view``.
    """
    check_any_permission(principal, {"assignment_groups.view"})
    try:
        group = assignment_service.get_group_or_404(session, principal.organization_id, group_id)
    except AssignmentError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return _group_out(group)


@router.patch("/{group_id}", summary="Update an assignment group", response_model=AssignmentGroupOut)
def update_group(
    group_id: uuid.UUID,
    body: AssignmentGroupUpdate,
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> AssignmentGroupOut:
    """Update a group (name, description, manager, categories,
    escalation config, active status).

    Requires ``assignment_groups.update``.
    """
    check_any_permission(principal, {"assignment_groups.update"})
    try:
        group = assignment_service.get_group_or_404(session, principal.organization_id, group_id)
        group = assignment_service.update_group(
            session,
            group,
            name=body.name,
            description=body.description,
            manager_id=body.manager_id,
            supported_categories=body.supported_categories,
            escalation_config=body.escalation_config,
            is_active=body.is_active,
        )
    except AssignmentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _write_group_audit(session, principal, audit_mod.ASSIGNMENT_GROUP_UPDATED, group)
    # Build the response BEFORE commit (see create_group above).
    out = _group_out(group)
    session.commit()
    return out


@router.delete("/{group_id}", summary="Delete an assignment group", status_code=204)
def delete_group(
    group_id: uuid.UUID,
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> None:
    """Delete a group. Refused while any ticket references it —
    deactivate the group instead.

    Requires ``assignment_groups.update``.
    """
    check_any_permission(principal, {"assignment_groups.update"})
    try:
        group = assignment_service.get_group_or_404(session, principal.organization_id, group_id)
        # Capture the name BEFORE deleting: reading attributes of a
        # deleted instance raises ObjectDeletedError.
        group_name = group.name
        group_id_str = str(group.id)
        assignment_service.delete_group(session, group)
    except AssignmentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    audit_mod.write_audit(
        session,
        organization_id=principal.organization_id,
        actor_id=principal.user_id,
        action=audit_mod.ASSIGNMENT_GROUP_DELETED,
        resource_type="assignment_group",
        resource_id=group_id_str,
        outcome="success",
        metadata={"name": group_name},
    )
    session.commit()


@router.get("/{group_id}/workload", summary="Get a group's workload")
def group_workload(
    group_id: uuid.UUID,
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> dict:
    """Open-ticket counts for a group (open, high-priority, overdue,
    unassigned-in-group) plus the member count.

    Requires ``assignment_groups.view``.
    """
    check_any_permission(principal, {"assignment_groups.view"})
    try:
        group = assignment_service.get_group_or_404(session, principal.organization_id, group_id)
    except AssignmentError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    return assignment_service.group_workload(session, group)


@router.get("/{group_id}/members", summary="List a group's members")
def list_members(
    group_id: uuid.UUID,
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> dict:
    """List the technicians in a group.

    Requires ``assignment_groups.view``.
    """
    check_any_permission(principal, {"assignment_groups.view"})
    try:
        group = assignment_service.get_group_or_404(session, principal.organization_id, group_id)
    except AssignmentError as exc:
        raise HTTPException(status_code=404, detail=str(exc)) from exc
    members = assignment_service.group_members(session, group)
    return {
        "group_id": str(group.id),
        "members": [
            {"user_id": str(m["user_id"]), "full_name": m["full_name"], "email": m["email"]}
            for m in members
        ],
    }


@router.post("/{group_id}/members", summary="Add a member to a group", status_code=201)
def add_member(
    group_id: uuid.UUID,
    body: GroupMemberIn,
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> dict:
    """Add an active org member to a group.

    Requires ``assignment_groups.manage_members``.
    """
    check_any_permission(principal, {"assignment_groups.manage_members"})
    try:
        group = assignment_service.get_group_or_404(session, principal.organization_id, group_id)
        assignment_service.add_group_member(session, group, body.user_id)
    except AssignmentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _write_group_audit(
        session,
        principal,
        audit_mod.ASSIGNMENT_GROUP_MEMBER_ADDED,
        group,
        metadata={"name": group.name, "user_id": str(body.user_id)},
    )
    # Capture the id BEFORE commit (RLS context dies at commit).
    group_id_str = str(group.id)
    session.commit()
    return {"group_id": group_id_str, "user_id": str(body.user_id)}


@router.delete("/{group_id}/members/{user_id}", summary="Remove a member from a group", status_code=204)
def remove_member(
    group_id: uuid.UUID,
    user_id: uuid.UUID,
    principal: Principal = Depends(get_principal),
    session: Session = Depends(get_db),
) -> None:
    """Remove a technician from a group.

    Requires ``assignment_groups.manage_members``.
    """
    check_any_permission(principal, {"assignment_groups.manage_members"})
    try:
        group = assignment_service.get_group_or_404(session, principal.organization_id, group_id)
        assignment_service.remove_group_member(session, group, user_id)
    except AssignmentError as exc:
        raise HTTPException(status_code=400, detail=str(exc)) from exc
    _write_group_audit(
        session,
        principal,
        audit_mod.ASSIGNMENT_GROUP_MEMBER_REMOVED,
        group,
        metadata={"name": group.name, "user_id": str(user_id)},
    )
    session.commit()
