"""Intelligent ticket intake (ticket workstream, spec 3).

Guiding principle: requesters enter only what NULL cannot determine.
- Requester profile (name, email, department, team, org, location,
  user id) comes from the authenticated backend context — never from
  the client, never typed in by hand.
- Affected assets come from the CMDB/endpoint inventory: the
  requester picks one of THEIR assigned devices; a technician may
  pick on behalf of another user only with the right permission.
- Impact/urgency are asked in plain language and translated to the
  org's impact/urgency values; priority is calculated on the BACKEND
  from the org's priority matrix. Priority overrides are restricted
  to authorized personnel and audited.
- Every field records its provenance (auto_populated / user_provided /
  system_inferred) and the original submission is preserved for audit.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.endpoints import Endpoint
from app.models.identity_assets import Asset
from app.models.platform import Membership, Organization, User
from app.models.registration import Department, Team

# The default impact x urgency -> priority matrix. Orgs override it
# in organizations.settings["priority_matrix"] (same keys).
DEFAULT_PRIORITY_MATRIX: dict[str, str] = {
    "high:high": "critical",
    "high:medium": "high",
    "high:low": "medium",
    "medium:high": "high",
    "medium:medium": "medium",
    "medium:low": "low",
    "low:high": "medium",
    "low:medium": "low",
    "low:low": "low",
}

VALID_IMPACT = {"low", "medium", "high"}
VALID_URGENCY = {"low", "medium", "high"}
VALID_REQUEST_TYPES = {"incident", "service_request", "problem"}


class IntakeError(ValueError):
    """A business-rule violation (400 to the API caller)."""


def effective_matrix(overrides: dict | None) -> dict[str, str]:
    """The default matrix with stored overrides applied (invalid keys
    or values are ignored)."""
    matrix = dict(DEFAULT_PRIORITY_MATRIX)
    if isinstance(overrides, dict):
        for key, value in overrides.items():
            if key in DEFAULT_PRIORITY_MATRIX and value in ("low", "medium", "high", "critical"):
                matrix[key] = value
    return matrix


def get_priority_matrix(org: Organization) -> dict[str, str]:
    """The org's effective priority matrix (stored overrides on the default)."""
    return effective_matrix((org.settings or {}).get("priority_matrix"))


def get_priority_matrix_overrides(session: Session, org_id: uuid.UUID) -> dict:
    """The org's stored matrix overrides, readable WITHOUT a user
    context. Email intake runs unauthenticated, so the organizations
    SELECT policy (active membership required) hides the org row;
    this uses the SECURITY DEFINER function from migration 0025,
    which returns only that org's overrides."""
    from sqlalchemy import text

    row = session.execute(
        text("SELECT org_priority_matrix_overrides(:org_id)"), {"org_id": org_id}
    ).scalar_one_or_none()
    return row if isinstance(row, dict) else {}


def compute_priority_for_org(session: Session, org_id: uuid.UUID, impact: str, urgency: str) -> str:
    """Matrix priority for an org id (no user context needed)."""
    if impact not in VALID_IMPACT:
        raise IntakeError(f"Invalid impact: {impact}")
    if urgency not in VALID_URGENCY:
        raise IntakeError(f"Invalid urgency: {urgency}")
    matrix = effective_matrix(get_priority_matrix_overrides(session, org_id))
    return matrix[f"{impact}:{urgency}"]


def compute_priority(org: Organization, impact: str, urgency: str) -> str:
    """Backend priority from impact/urgency via the org matrix."""
    if impact not in VALID_IMPACT:
        raise IntakeError(f"Invalid impact: {impact}")
    if urgency not in VALID_URGENCY:
        raise IntakeError(f"Invalid urgency: {urgency}")
    return get_priority_matrix(org)[f"{impact}:{urgency}"]


def requester_context(session: Session, org_id: uuid.UUID, user_id: uuid.UUID) -> dict:
    """The auto-populated requester summary + the requester's devices.

    Everything here comes from the backend: the authenticated user,
    their membership (department/team), and the assets assigned to
    them (with the linked endpoints for OS details). Nothing is
    trusted from the client.
    """
    user = session.get(User, user_id)
    if user is None:
        raise IntakeError("Requester not found")
    membership = session.execute(
        select(Membership).where(
            Membership.organization_id == org_id,
            Membership.user_id == user_id,
            Membership.status == "active",
        )
    ).scalar_one_or_none()
    org = session.get(Organization, org_id)
    department_name = ""
    team_name = ""
    if membership is not None:
        if membership.department_id is not None:
            dept = session.get(Department, membership.department_id)
            department_name = dept.name if dept is not None else ""
        if membership.team_id is not None:
            team = session.get(Team, membership.team_id)
            team_name = team.name if team is not None else ""

    assets = list(
        session.execute(
            select(Asset).where(
                Asset.organization_id == org_id, Asset.assigned_to_id == user_id
            )
        ).scalars()
    )
    devices = []
    location = ""
    for asset in assets:
        endpoint = None
        if asset.id is not None:
            endpoint = session.execute(
                select(Endpoint).where(
                    Endpoint.organization_id == org_id, Endpoint.asset_id == asset.id
                )
            ).scalar_one_or_none()
        if not location and asset.location:
            location = asset.location
        devices.append(
            {
                "asset_id": str(asset.id),
                "asset_tag": asset.asset_tag,
                "name": asset.name,
                "type": asset.type,
                "serial_number": asset.serial_number,
                "location": asset.location,
                "os_name": endpoint.os_name if endpoint is not None else None,
                "os_version": endpoint.os_version if endpoint is not None else None,
                "hostname": endpoint.hostname if endpoint is not None else None,
                "agent_status": endpoint.status if endpoint is not None else None,
            }
        )
    return {
        "user_id": str(user.id),
        "full_name": user.full_name,
        "email": user.email,
        "department": department_name,
        "team": team_name,
        "organization_id": str(org_id),
        "organization_name": org.name if org is not None else "",
        "location": location,
        "devices": devices,
    }


def validate_affected_asset(
    session: Session, org_id: uuid.UUID, asset_id: uuid.UUID, requester_id: uuid.UUID, *, on_behalf: bool
) -> Asset:
    """Validate an affected-asset choice.

    The asset must belong to the org. When the caller picks a device
    for themselves it must be assigned to them; a technician picking
    on behalf of another user (``on_behalf``) may pick any org asset.
    """
    asset = session.get(Asset, asset_id)
    if asset is None or asset.organization_id != org_id:
        raise IntakeError("Affected asset not found in this organization")
    if not on_behalf and asset.assigned_to_id != requester_id:
        raise IntakeError("This device is not assigned to the requester")
    return asset
