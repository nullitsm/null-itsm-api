"""Ticket visibility tiers (ticket workstream, spec 1).

Every ticket query is filtered server-side by the caller's effective
visibility tier — never by the frontend. Tiers, highest first:

- ``organization`` — all tickets in the org
  (``tickets.view_organization``).
- ``team`` — tickets assigned to, or submitted by, members of the
  caller's team, plus the caller's own tickets
  (``tickets.view_team``).
- ``assigned`` — tickets assigned to, or submitted by, the caller
  (``tickets.view_assigned``).

A caller holding only the legacy ``tickets:read`` (no tier code) is
treated as the organization tier: pre-tier custom roles keep the
access they had. API-key callers have no user identity, so only the
organization tier yields rows for them.

Queue rule (spec 2): a caller holding ``tickets.queue.view`` or
``tickets.queue.manage`` can additionally see UNASSIGNED tickets
(``assignment_state == "unassigned"``) regardless of tier — the
queue is how technicians find unassigned work, and they must be
able to open, be mentioned on, and be notified about those tickets.
Assigned tickets stay tier-gated.
"""

from __future__ import annotations

import uuid

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app.deps import Principal
from app.models.platform import Membership, User
from app.models.rbac import Permission, RolePermission, UserRole
from app.models.ticket import Ticket

TIER_ORGANIZATION = "organization"
TIER_TEAM = "team"
TIER_ASSIGNED = "assigned"
TIER_NONE = "none"


def visibility_tier(principal: Principal) -> str:
    """The caller's effective ticket visibility tier."""
    perms = principal.permissions
    if "tickets.view_organization" in perms:
        return TIER_ORGANIZATION
    if "tickets.view_team" in perms:
        return TIER_TEAM
    if "tickets.view_assigned" in perms:
        return TIER_ASSIGNED
    if "tickets:read" in perms:
        # Legacy compat: pre-tier roles keep org-wide read.
        return TIER_ORGANIZATION
    return TIER_NONE


def _team_member_ids(session: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> set[uuid.UUID] | None:
    """User ids of the caller's team, or None when the caller has no team."""
    membership = session.execute(
        select(Membership).where(
            Membership.organization_id == org_id,
            Membership.user_id == user_id,
            Membership.status == "active",
        )
    ).scalar_one_or_none()
    if membership is None or membership.team_id is None:
        return None
    rows = session.execute(
        select(Membership.user_id).where(
            Membership.organization_id == org_id,
            Membership.team_id == membership.team_id,
            Membership.status == "active",
        )
    ).all()
    return {r[0] for r in rows}


def visible_ticket_condition(session: Session, principal: Principal):
    """SQLAlchemy condition restricting Ticket rows to the caller's tier.

    Returns ``True`` (no restriction) for the organization tier and
    ``False`` (nothing visible) when the caller has no ticket read
    permission at all. Queue viewers additionally see unassigned
    tickets (see the module docstring).
    """
    tier = visibility_tier(principal)
    if tier == TIER_ORGANIZATION:
        return True
    queue_visible = bool(principal.permissions & {"tickets.queue.view", "tickets.queue.manage"})
    unassigned = Ticket.assignment_state == "unassigned"
    if tier == TIER_NONE:
        return unassigned if queue_visible else False
    if principal.user_id is None:
        # API-key caller with a user-scoped tier: no user identity, so
        # no user-scoped tickets are visible.
        return unassigned if queue_visible else False
    own = or_(
        Ticket.assignee_id == principal.user_id,
        Ticket.requester_id == principal.user_id,
    )
    if tier == TIER_ASSIGNED:
        return or_(own, unassigned) if queue_visible else own
    # Team tier: own tickets plus tickets assigned to / submitted by
    # members of the caller's team.
    member_ids = _team_member_ids(session, principal.organization_id, principal.user_id)
    if not member_ids:
        return or_(own, unassigned) if queue_visible else own
    team_visible = or_(
        own,
        Ticket.assignee_id.in_(member_ids),
        Ticket.requester_id.in_(member_ids),
    )
    return or_(team_visible, unassigned) if queue_visible else team_visible


def user_can_view_ticket(session: Session, org_id: uuid.UUID, user_id: uuid.UUID, ticket: Ticket) -> bool:
    """Whether an arbitrary org user may see this ticket.

    Used when validating @mentions: the mentioned user must be an
    active verified org member whose own effective permissions and
    team membership pass the same tier rule as the list filter. The
    caller's session is used, not the mentioned user's — this is a
    server-side check, never a client claim.
    """
    membership = session.execute(
        select(Membership).where(
            Membership.organization_id == org_id,
            Membership.user_id == user_id,
            Membership.status == "active",
        )
    ).scalar_one_or_none()
    if membership is None:
        return False
    user = session.get(User, user_id)
    if user is None or not user.is_active or not user.email_verified:
        return False
    perms = {
        r[0]
        for r in session.execute(
            select(Permission.code)
            .join(RolePermission, RolePermission.permission_id == Permission.id)
            .join(UserRole, UserRole.role_id == RolePermission.role_id)
            .where(UserRole.user_id == user_id, UserRole.organization_id == org_id)
        ).all()
    }
    other = Principal(
        user_id=user_id,
        email=user.email,
        organization_id=org_id,
        organization_slug="",
        permissions=perms,
    )
    return can_view_ticket(session, other, ticket)


def can_view_ticket(session: Session, principal: Principal, ticket: Ticket) -> bool:
    """Whether this caller may see this ticket (same rule as the list filter)."""
    tier = visibility_tier(principal)
    if tier == TIER_ORGANIZATION:
        return True
    # Queue rule: unassigned tickets are visible to queue viewers.
    if ticket.assignment_state == "unassigned" and principal.permissions & {
        "tickets.queue.view",
        "tickets.queue.manage",
    }:
        return True
    if tier == TIER_NONE or principal.user_id is None:
        return False
    if ticket.assignee_id == principal.user_id or ticket.requester_id == principal.user_id:
        return True
    if tier == TIER_ASSIGNED:
        return False
    member_ids = _team_member_ids(session, principal.organization_id, principal.user_id)
    if not member_ids:
        return False
    return ticket.assignee_id in member_ids or ticket.requester_id in member_ids
