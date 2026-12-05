"""Assignment groups + technician assignment (ticket workstream, specs 2/6/7).

One module owns the assignment lifecycle so the rules are enforced in
exactly one place:
- group CRUD + members + workload (spec 6),
- the eligible-technician query (spec 7) — shared by the Assign modal
  and the @mention autocomplete,
- assign-to-group / assign-to-technician / reassign / return-to-queue
  (spec 2), each writing assignment history (append-only), a timeline
  event, an audit row, and a notification to the new assignee (or the
  group manager for group assignment).

Eligibility requires ALL of: active org membership, active account,
verified email, a ticket-working permission, and group membership
when the ticket is group-assigned. Pending/unverified/deactivated/
suspended users, other-org users, and platform-only admins never
appear. The org is always derived from the authenticated session.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit as audit_mod
from app.deps import Principal
from app.models.platform import Membership, User
from app.models.rbac import Permission, Role, RolePermission, UserRole
from app.models.ticket import Ticket
from app.models.ticket_workstream import (
    AssignmentGroup,
    AssignmentGroupMember,
    TicketAssignmentHistory,
)
from app.services import notification_service, timeline_service

# Any of these codes makes a user a ticket-working technician for
# eligibility purposes (both the spec's dotted codes and the legacy
# colon codes).
TECHNICIAN_PERMISSION_CODES = {
    "tickets:update",
    "tickets:assign",
    "tickets:resolve",
    "tickets.update_assigned",
    "tickets.assign",
    "tickets.resolve",
}


class AssignmentError(ValueError):
    """A business-rule violation (400 to the API caller)."""


# --- Groups -----------------------------------------------------------------


def get_group_or_404(session: Session, org_id: uuid.UUID, group_id: uuid.UUID) -> AssignmentGroup:
    group = session.get(AssignmentGroup, group_id)
    if group is None or group.organization_id != org_id:
        raise AssignmentError("Assignment group not found")
    return group


def list_groups(session: Session, org_id: uuid.UUID, active_only: bool = False) -> list[AssignmentGroup]:
    query = select(AssignmentGroup).where(AssignmentGroup.organization_id == org_id)
    if active_only:
        query = query.where(AssignmentGroup.is_active.is_(True))
    return list(session.execute(query.order_by(AssignmentGroup.name)).scalars())


def create_group(
    session: Session,
    org_id: uuid.UUID,
    *,
    name: str,
    description: str = "",
    manager_id: uuid.UUID | None = None,
    supported_categories: list | None = None,
    escalation_config: dict | None = None,
) -> AssignmentGroup:
    name = name.strip()
    if not name:
        raise AssignmentError("Group name is required")
    existing = session.execute(
        select(AssignmentGroup).where(
            AssignmentGroup.organization_id == org_id, AssignmentGroup.name == name
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise AssignmentError(f"Assignment group '{name}' already exists")
    if manager_id is not None:
        _require_active_member(session, org_id, manager_id)
    group = AssignmentGroup(
        organization_id=org_id,
        name=name,
        description=description,
        manager_id=manager_id,
        supported_categories=list(supported_categories or []),
        escalation_config=dict(escalation_config or {}),
        is_active=True,
    )
    session.add(group)
    session.flush()
    return group


def update_group(
    session: Session,
    group: AssignmentGroup,
    *,
    name: str | None = None,
    description: str | None = None,
    manager_id: uuid.UUID | None = None,
    supported_categories: list | None = None,
    escalation_config: dict | None = None,
    is_active: bool | None = None,
) -> AssignmentGroup:
    if name is not None:
        name = name.strip()
        if not name:
            raise AssignmentError("Group name is required")
        clash = session.execute(
            select(AssignmentGroup).where(
                AssignmentGroup.organization_id == group.organization_id,
                AssignmentGroup.name == name,
                AssignmentGroup.id != group.id,
            )
        ).scalar_one_or_none()
        if clash is not None:
            raise AssignmentError(f"Assignment group '{name}' already exists")
        group.name = name
    if description is not None:
        group.description = description
    if manager_id is not None:
        _require_active_member(session, group.organization_id, manager_id)
        group.manager_id = manager_id
    if supported_categories is not None:
        group.supported_categories = list(supported_categories)
    if escalation_config is not None:
        group.escalation_config = dict(escalation_config)
    if is_active is not None:
        group.is_active = is_active
    session.flush()
    return group


def delete_group(session: Session, group: AssignmentGroup) -> None:
    """Delete a group. Refused while any ticket references it — deactivate
    instead (the tickets keep their history; the group stops receiving
    new assignments)."""
    count = session.execute(
        select(Ticket.id).where(Ticket.assignment_group_id == group.id).limit(1)
    ).first()
    if count is not None:
        raise AssignmentError(
            "This group still has tickets assigned to it — deactivate it instead of deleting"
        )
    session.delete(group)
    session.flush()


def group_members(session: Session, group: AssignmentGroup) -> list[dict]:
    rows = session.execute(
        select(AssignmentGroupMember, User)
        .join(User, User.id == AssignmentGroupMember.user_id)
        .where(AssignmentGroupMember.group_id == group.id)
        .order_by(User.full_name)
    ).all()
    return [
        {"user_id": user.id, "full_name": user.full_name, "email": user.email}
        for _, user in rows
    ]


def add_group_member(session: Session, group: AssignmentGroup, user_id: uuid.UUID) -> AssignmentGroupMember:
    _require_active_member(session, group.organization_id, user_id)
    existing = session.execute(
        select(AssignmentGroupMember).where(
            AssignmentGroupMember.group_id == group.id, AssignmentGroupMember.user_id == user_id
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise AssignmentError("This technician is already a member of the group")
    member = AssignmentGroupMember(
        organization_id=group.organization_id, group_id=group.id, user_id=user_id
    )
    session.add(member)
    session.flush()
    return member


def remove_group_member(session: Session, group: AssignmentGroup, user_id: uuid.UUID) -> None:
    member = session.execute(
        select(AssignmentGroupMember).where(
            AssignmentGroupMember.group_id == group.id, AssignmentGroupMember.user_id == user_id
        )
    ).scalar_one_or_none()
    if member is None:
        raise AssignmentError("This technician is not a member of the group")
    session.delete(member)
    session.flush()


def group_workload(session: Session, group: AssignmentGroup) -> dict:
    """Open counts for a group: tickets currently assigned to it."""
    rows = session.execute(
        select(Ticket).where(Ticket.assignment_group_id == group.id)
    ).scalars()
    rows = list(rows)
    open_rows = [t for t in rows if t.status in ("open", "in_progress", "pending")]
    return {
        "group_id": str(group.id),
        "name": group.name,
        "is_active": group.is_active,
        "member_count": len(group_members(session, group)),
        "open": len(open_rows),
        "unassigned_in_group": len([t for t in open_rows if t.assignee_id is None]),
        "high_priority": len([t for t in open_rows if t.priority in ("high", "critical")]),
        "overdue": len([t for t in open_rows if t.sla_breached]),
        "total": len(rows),
    }


def technician_workload(session: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> dict:
    rows = list(
        session.execute(
            select(Ticket).where(
                Ticket.organization_id == org_id, Ticket.assignee_id == user_id
            )
        ).scalars()
    )
    open_rows = [t for t in rows if t.status in ("open", "in_progress", "pending")]
    return {
        "user_id": str(user_id),
        "assigned_open": len(open_rows),
        "assigned_in_progress": len([t for t in open_rows if t.status == "in_progress"]),
        "overdue": len([t for t in open_rows if t.sla_breached]),
        "high_priority": len([t for t in open_rows if t.priority in ("high", "critical")]),
        "pending": len([t for t in open_rows if t.status == "pending"]),
    }


def _require_active_member(session: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> Membership:
    membership = session.execute(
        select(Membership).where(
            Membership.organization_id == org_id,
            Membership.user_id == user_id,
            Membership.status == "active",
        )
    ).scalar_one_or_none()
    if membership is None:
        raise AssignmentError("User is not an active member of this organization")
    return membership


# --- Eligible technicians (spec 7) ------------------------------------------


def _initials(full_name: str) -> str:
    parts = [p for p in full_name.split() if p]
    if not parts:
        return "?"
    if len(parts) == 1:
        return parts[0][:2].upper()
    return (parts[0][0] + parts[-1][0]).upper()


def eligible_technicians(
    session: Session, org_id: uuid.UUID, group_id: uuid.UUID | None = None
) -> list[dict]:
    """Every user eligible for ticket assignment in this org.

    Eligibility (ALL required): active membership, active account,
    verified email, a ticket-working permission, and membership of the
    given group when one is specified. Sorted by name.
    """
    group_member_ids: set[uuid.UUID] | None = None
    if group_id is not None:
        group = session.get(AssignmentGroup, group_id)
        if group is None or group.organization_id != org_id:
            raise AssignmentError("Assignment group not found")
        group_member_ids = {
            r[0]
            for r in session.execute(
                select(AssignmentGroupMember.user_id).where(AssignmentGroupMember.group_id == group.id)
            ).all()
        }

    # Users holding a ticket-working permission in this org.
    permitted_ids = {
        r[0]
        for r in session.execute(
            select(UserRole.user_id)
            .join(RolePermission, RolePermission.role_id == UserRole.role_id)
            .join(Permission, Permission.id == RolePermission.permission_id)
            .join(Role, Role.id == UserRole.role_id)
            .where(
                UserRole.organization_id == org_id,
                Permission.code.in_(TECHNICIAN_PERMISSION_CODES),
            )
        ).all()
    }

    rows = session.execute(
        select(Membership, User)
        .join(User, User.id == Membership.user_id)
        .where(
            Membership.organization_id == org_id,
            Membership.status == "active",
            User.is_active.is_(True),
            User.email_verified.is_(True),
        )
        .order_by(User.full_name)
    ).all()

    result: list[dict] = []
    for membership, user in rows:
        if user.id not in permitted_ids:
            continue
        if group_member_ids is not None and user.id not in group_member_ids:
            continue
        role_names = [
            r[0]
            for r in session.execute(
                select(Role.name)
                .join(UserRole, UserRole.role_id == Role.id)
                .where(UserRole.organization_id == org_id, UserRole.user_id == user.id)
            ).all()
        ]
        group_names = [
            r[0]
            for r in session.execute(
                select(AssignmentGroup.name)
                .join(AssignmentGroupMember, AssignmentGroupMember.group_id == AssignmentGroup.id)
                .where(
                    AssignmentGroupMember.organization_id == org_id,
                    AssignmentGroupMember.user_id == user.id,
                )
            ).all()
        ]
        result.append(
            {
                "user_id": user.id,
                "full_name": user.full_name,
                "email": user.email,
                "initials": _initials(user.full_name),
                "job_title": ", ".join(role_names),
                "roles": role_names,
                "groups": group_names,
                "status": "active",
            }
        )
    return result


def is_eligible_technician(
    session: Session, org_id: uuid.UUID, user_id: uuid.UUID, group_id: uuid.UUID | None = None
) -> bool:
    """Re-verify eligibility for one user at assignment time."""
    return any(t["user_id"] == user_id for t in eligible_technicians(session, org_id, group_id))


# --- Assignment actions (spec 2) --------------------------------------------


def _record_history(
    session: Session,
    ticket: Ticket,
    *,
    previous_group_id: uuid.UUID | None,
    new_group_id: uuid.UUID | None,
    previous_assignee_id: uuid.UUID | None,
    new_assignee_id: uuid.UUID | None,
    assigned_by_id: uuid.UUID | None,
    reason: str,
    note: str,
) -> None:
    session.add(
        TicketAssignmentHistory(
            organization_id=ticket.organization_id,
            ticket_id=ticket.id,
            previous_group_id=previous_group_id,
            new_group_id=new_group_id,
            previous_assignee_id=previous_assignee_id,
            new_assignee_id=new_assignee_id,
            assigned_by_id=assigned_by_id,
            reason=reason,
            note=note,
        )
    )
    session.flush()


def _notify_assignee(session: Session, ticket: Ticket, user_id: uuid.UUID, title: str, body: str) -> None:
    notification_service.create_notification(
        session,
        organization_id=ticket.organization_id,
        user_id=user_id,
        type="assignment",
        title=title,
        body=body,
        resource_type="ticket",
        resource_id=ticket.id,
        channel="in_app",
    )


def assign_to_group(
    session: Session,
    ticket: Ticket,
    group: AssignmentGroup,
    actor: Principal,
    *,
    reason: str = "",
    note: str = "",
) -> Ticket:
    """Assign a ticket to a group (Unassigned -> Assigned to Group)."""
    if not group.is_active:
        raise AssignmentError("This assignment group is inactive and cannot receive new assignments")
    previous_group_id = ticket.assignment_group_id
    previous_assignee_id = ticket.assignee_id
    ticket.assignment_group_id = group.id
    ticket.assignment_state = "group_assigned"
    _record_history(
        session,
        ticket,
        previous_group_id=previous_group_id,
        new_group_id=group.id,
        previous_assignee_id=previous_assignee_id,
        new_assignee_id=ticket.assignee_id,
        assigned_by_id=actor.user_id,
        reason=reason,
        note=note,
    )
    timeline_service.record_event(
        session,
        organization_id=ticket.organization_id,
        ticket_id=ticket.id,
        event_type=timeline_service.EVENT_GROUP_ASSIGNED,
        actor_id=actor.user_id,
        summary={"group_id": str(group.id), "group_name": group.name, "reason": reason},
    )
    audit_mod.write_audit(
        session,
        organization_id=ticket.organization_id,
        actor_id=actor.user_id,
        action=audit_mod.TICKET_GROUP_ASSIGNED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"group_id": str(group.id), "group_name": group.name, "reason": reason},
    )
    # Notify the group manager (the group's representative) when one is set.
    if group.manager_id is not None:
        _notify_assignee(
            session,
            ticket,
            group.manager_id,
            f"Ticket {ticket.number} assigned to {group.name}",
            f"Ticket {ticket.number} — {ticket.title} was assigned to your group by "
            f"{actor.email}.",
        )
    session.flush()
    return ticket


def assign_to_technician(
    session: Session,
    ticket: Ticket,
    user_id: uuid.UUID,
    actor: Principal,
    *,
    reason: str = "",
    note: str = "",
    reassign: bool = False,
) -> Ticket:
    """Assign (or reassign) a ticket to a technician.

    Eligibility is re-verified here at submit time — the modal's list
    is never trusted. Group membership is required when the ticket is
    group-assigned. The previous assignment is preserved in history.
    """
    group_id = ticket.assignment_group_id
    if not is_eligible_technician(session, ticket.organization_id, user_id, group_id):
        raise AssignmentError("This technician is not eligible for assignment to this ticket")
    previous_group_id = ticket.assignment_group_id
    previous_assignee_id = ticket.assignee_id
    ticket.assignee_id = user_id
    ticket.assignment_state = "technician_assigned"
    _record_history(
        session,
        ticket,
        previous_group_id=previous_group_id,
        new_group_id=ticket.assignment_group_id,
        previous_assignee_id=previous_assignee_id,
        new_assignee_id=user_id,
        assigned_by_id=actor.user_id,
        reason=reason,
        note=note,
    )
    timeline_service.record_event(
        session,
        organization_id=ticket.organization_id,
        ticket_id=ticket.id,
        event_type=timeline_service.EVENT_ASSIGNED,
        actor_id=actor.user_id,
        summary={
            "assignee_id": str(user_id),
            "previous_assignee_id": str(previous_assignee_id) if previous_assignee_id else None,
            "reassign": reassign,
            "reason": reason,
        },
    )
    audit_mod.write_audit(
        session,
        organization_id=ticket.organization_id,
        actor_id=actor.user_id,
        action=audit_mod.TICKET_REASSIGNED if reassign else audit_mod.TICKET_ASSIGNED,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={
            "assignee_id": str(user_id),
            "previous_assignee_id": str(previous_assignee_id) if previous_assignee_id else None,
            "reason": reason,
        },
    )
    _notify_assignee(
        session,
        ticket,
        user_id,
        f"Ticket {ticket.number} assigned to you",
        f"Ticket {ticket.number} — {ticket.title} was assigned to you by {actor.email}.",
    )
    session.flush()
    return ticket


def return_to_queue(
    session: Session, ticket: Ticket, actor: Principal, *, reason: str = ""
) -> Ticket:
    """Return a ticket to the central unassigned queue."""
    previous_group_id = ticket.assignment_group_id
    previous_assignee_id = ticket.assignee_id
    ticket.assignment_group_id = None
    ticket.assignee_id = None
    ticket.assignment_state = "unassigned"
    _record_history(
        session,
        ticket,
        previous_group_id=previous_group_id,
        new_group_id=None,
        previous_assignee_id=previous_assignee_id,
        new_assignee_id=None,
        assigned_by_id=actor.user_id,
        reason=reason,
        note="",
    )
    timeline_service.record_event(
        session,
        organization_id=ticket.organization_id,
        ticket_id=ticket.id,
        event_type=timeline_service.EVENT_RETURNED_TO_QUEUE,
        actor_id=actor.user_id,
        summary={"reason": reason},
    )
    audit_mod.write_audit(
        session,
        organization_id=ticket.organization_id,
        actor_id=actor.user_id,
        action=audit_mod.TICKET_RETURNED_TO_QUEUE,
        resource_type="ticket",
        resource_id=str(ticket.id),
        outcome="success",
        metadata={"reason": reason},
    )
    session.flush()
    return ticket


def user_ids_with_permission(session: Session, org_id: uuid.UUID, code: str) -> list[uuid.UUID]:
    """User ids in this org holding a permission code (for notifications)."""
    return [
        r[0]
        for r in session.execute(
            select(UserRole.user_id)
            .join(RolePermission, RolePermission.role_id == UserRole.role_id)
            .join(Permission, Permission.id == RolePermission.permission_id)
            .where(UserRole.organization_id == org_id, Permission.code == code)
        ).all()
    ]


def notify_queue_admins(session: Session, ticket: Ticket, *, title: str, body: str) -> None:
    """Notify users who manage the queue that a ticket needs attention."""
    admin_ids = set(user_ids_with_permission(session, ticket.organization_id, "tickets.queue.manage"))
    admin_ids.update(user_ids_with_permission(session, ticket.organization_id, "tickets.queue.view"))
    for user_id in sorted(admin_ids):
        notification_service.create_notification(
            session,
            organization_id=ticket.organization_id,
            user_id=user_id,
            type="queue",
            title=title,
            body=body,
            resource_type="ticket",
            resource_id=ticket.id,
            channel="in_app",
        )
