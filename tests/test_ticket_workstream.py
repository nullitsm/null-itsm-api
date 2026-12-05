"""Ticket workstream backend tests (specs 1-8).

Covers: assignment groups + seeding, visibility tiers, central queue,
guided intake + priority matrix, assignment lifecycle + eligibility,
unified timeline, email classification + ingest enrichment, @mentions
+ notification center, personalized dashboards, and the Gmail
provider/config surface. Live Gmail verification is NOT covered here
(it needs the user's OAuth grants); the provider code paths that do
not touch Google are.
"""

from __future__ import annotations

import uuid

from sqlalchemy import select

from app.database import set_rls_context, tenant_session
from app.models.identity_assets import Asset
from app.models.platform import Membership, User
from app.models.rbac import Role, UserRole
from app.models.registration import Department, Team
from app.security import hash_password
from app.services.email_ingest import ingest_message
from tests.factories import TEST_PASSWORD

ALICE = "alice@acme.example.com"
TOM = "tom@acme.example.com"
GREG = "greg@globex.example.com"


def _fresh_org(client) -> tuple[str, dict]:
    """Register a brand-new org via the public API and return
    (org_id, admin headers).

    The shared Acme org carries leftover Phase 4 automation rules
    (notably a 'Partial rule' that sets priority='high' on any
    ticket.created with priority='critical'), so tests that assert
    an exact matrix-computed priority must run in a pristine org.
    """
    payload = {
        "org_name": f"Fresh Org {uuid.uuid4().hex[:6]}",
        "org_email": f"contact-{uuid.uuid4().hex[:8]}@example.com",
        "admin_name": "Fresh Admin",
        "admin_email": _uniq("freshadmin"),
        "password": TEST_PASSWORD,
    }
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    headers = {"Authorization": f"Bearer {body['access_token']}"}
    return str(body["organization"]["id"]), headers


def _login(client, email: str) -> dict:
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert resp.status_code == 200, resp.text
    return {"headers": {"Authorization": f"Bearer {resp.json()['access_token']}"}, "tokens": resp.json()}


def _uniq(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}@example.com"


def _make_user(
    org_id: str,
    email: str,
    full_name: str,
    role_name: str,
    *,
    email_verified: bool = True,
    membership_status: str = "active",
) -> uuid.UUID:
    """Create a user + membership + role directly (mirrors factories)."""
    org_uuid = uuid.UUID(org_id)
    user_id = uuid.uuid4()
    with tenant_session(org_uuid) as session:
        set_rls_context(session, org_uuid, user_id)
        user = User(
            id=user_id,
            email=email,
            full_name=full_name,
            password_hash=hash_password(TEST_PASSWORD),
            email_verified=email_verified,
        )
        session.add(user)
        session.flush()
        set_rls_context(session, org_uuid, None)
        session.add(Membership(organization_id=org_uuid, user_id=user_id, status=membership_status))
        roles = session.execute(
            select(Role).where(Role.organization_id == org_uuid, Role.name == role_name)
        ).scalars()
        role = list(roles)
        assert role, f"role {role_name} not found"
        session.add(
            UserRole(organization_id=org_uuid, user_id=user_id, role_id=role[0].id)
        )
        session.flush()
    return user_id


def _make_team(org_id: str) -> tuple[uuid.UUID, uuid.UUID]:
    org_uuid = uuid.UUID(org_id)
    dept_id = uuid.uuid4()
    team_id = uuid.uuid4()
    with tenant_session(org_uuid) as session:
        session.add(Department(id=dept_id, organization_id=org_uuid, name="Service Desk"))
        session.flush()
        session.add(
            Team(id=team_id, organization_id=org_uuid, department_id=dept_id, name="Tier 1")
        )
        session.flush()
    return dept_id, team_id


def _make_asset(org_id: str, user_id: uuid.UUID, tag: str) -> uuid.UUID:
    org_uuid = uuid.UUID(org_id)
    asset_id = uuid.uuid4()
    with tenant_session(org_uuid) as session:
        session.add(
            Asset(
                id=asset_id,
                organization_id=org_uuid,
                asset_tag=tag,
                name="Requester laptop",
                type="laptop",
                assigned_to_id=user_id,
            )
        )
        session.flush()
    return asset_id


def _create_ticket(client, headers: dict, **overrides) -> dict:
    payload = {"title": "Workstream ticket", "description": "test", "priority": "medium", "category": "General"}
    payload.update(overrides)
    resp = client.post("/api/v1/tickets", json=payload, headers=headers)
    assert resp.status_code == 201, resp.text
    return resp.json()


# --- Assignment groups (spec 6) ----------------------------------------------


def test_assignment_groups_crud_and_members(client, acme_admin, acme_tech, org_ids):
    name = f"Test Group {uuid.uuid4().hex[:6]}"
    resp = client.post(
        "/api/v1/assignment-groups",
        json={"name": name, "description": "test group"},
        headers=acme_admin["headers"],
    )
    assert resp.status_code == 201, resp.text
    group = resp.json()
    assert group["name"] == name and group["is_active"] is True

    # Duplicate name in the same org is refused.
    dup = client.post(
        "/api/v1/assignment-groups",
        json={"name": name},
        headers=acme_admin["headers"],
    )
    assert dup.status_code == 400

    # Members: Tom is an active org member; Greg is another org.
    tom_id = client.get("/api/v1/auth/me", headers=acme_tech["headers"]).json()["user_id"]
    add = client.post(
        f"/api/v1/assignment-groups/{group['id']}/members",
        json={"user_id": tom_id},
        headers=acme_admin["headers"],
    )
    assert add.status_code == 201, add.text
    again = client.post(
        f"/api/v1/assignment-groups/{group['id']}/members",
        json={"user_id": tom_id},
        headers=acme_admin["headers"],
    )
    assert again.status_code == 400
    greg_id = client.get("/api/v1/auth/me", headers=_login(client, GREG)["headers"]).json()["user_id"]
    other_org = client.post(
        f"/api/v1/assignment-groups/{group['id']}/members",
        json={"user_id": greg_id},
        headers=acme_admin["headers"],
    )
    assert other_org.status_code == 400

    members = client.get(
        f"/api/v1/assignment-groups/{group['id']}/members", headers=acme_admin["headers"]
    ).json()
    assert [m["user_id"] for m in members["members"]] == [tom_id]

    workload = client.get(
        f"/api/v1/assignment-groups/{group['id']}/workload", headers=acme_admin["headers"]
    ).json()
    assert workload["member_count"] == 1 and workload["open"] == 0

    removed = client.delete(
        f"/api/v1/assignment-groups/{group['id']}/members/{tom_id}", headers=acme_admin["headers"]
    )
    assert removed.status_code == 204

    # Deactivate, then delete (no tickets reference it).
    patched = client.patch(
        f"/api/v1/assignment-groups/{group['id']}",
        json={"is_active": False},
        headers=acme_admin["headers"],
    )
    assert patched.status_code == 200 and patched.json()["is_active"] is False
    deleted = client.delete(f"/api/v1/assignment-groups/{group['id']}", headers=acme_admin["headers"])
    assert deleted.status_code == 204


def test_assignment_group_delete_refused_with_tickets(client, acme_admin, org_ids):
    name = f"Busy Group {uuid.uuid4().hex[:6]}"
    group = client.post(
        "/api/v1/assignment-groups", json={"name": name}, headers=acme_admin["headers"]
    ).json()
    ticket = _create_ticket(client, acme_admin["headers"])
    assigned = client.post(
        f"/api/v1/tickets/{ticket['id']}/assign-group",
        json={"group_id": group["id"]},
        headers=acme_admin["headers"],
    )
    assert assigned.status_code == 200
    refused = client.delete(
        f"/api/v1/assignment-groups/{group['id']}", headers=acme_admin["headers"]
    )
    assert refused.status_code == 400


def test_new_org_gets_twelve_default_groups(client):
    payload = {
        "org_name": f"Defaults Org {uuid.uuid4().hex[:6]}",
        "org_email": f"contact-{uuid.uuid4().hex[:8]}@example.com",
        "website": "https://example.com",
        "industry": "Technology",
        "org_size": "11-50",
        "admin_name": "Test Admin",
        "admin_email": _uniq("admin"),
        "password": TEST_PASSWORD,
    }
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201, resp.text
    headers = {"Authorization": f"Bearer {resp.json()['access_token']}"}
    groups = client.get("/api/v1/assignment-groups", headers=headers).json()
    names = {g["name"] for g in groups}
    for expected in (
        "Service Desk",
        "Endpoint Management",
        "Network Operations",
        "Identity & Access Management",
        "Security Operations",
        "Systems & Cloud Infrastructure",
        "Applications & Business Systems",
        "Database Administration",
        "Collaboration & Communications",
        "IT Infrastructure",
        "IT Operations",
        "Change & Release Management",
    ):
        assert expected in names, f"missing default group: {expected}"
    assert len(groups) == 12


# --- Visibility tiers (spec 1) -----------------------------------------------


def test_visibility_requester_sees_only_own(client, acme_admin, acme_tech, org_ids):
    org_id = org_ids["acme"]
    req_email = _uniq("requester")
    _make_user(org_id, req_email, "Rita Requester", "Employee / Requester")
    req = _login(client, req_email)

    mine = _create_ticket(client, req["headers"], title="My ticket")
    theirs = _create_ticket(client, acme_admin["headers"], title="Alice ticket")
    listed = client.get("/api/v1/tickets", headers=req["headers"]).json()
    ids = {t["id"] for t in listed}
    assert mine["id"] in ids
    assert theirs["id"] not in ids

    # A ticket outside the tier is indistinguishable from missing.
    assert client.get(f"/api/v1/tickets/{theirs['id']}", headers=req["headers"]).status_code == 404
    assert client.get(f"/api/v1/tickets/{mine['id']}", headers=req["headers"]).status_code == 200


def test_visibility_cross_org_is_404(client, acme_admin, globex_admin):
    ticket = _create_ticket(client, acme_admin["headers"], title="Acme only")
    assert client.get(f"/api/v1/tickets/{ticket['id']}", headers=globex_admin["headers"]).status_code == 404


def test_team_tier_sees_teammate_tickets(client, acme_admin, acme_tech, org_ids):
    org_id = org_ids["acme"]
    dept_id, team_id = _make_team(org_id)
    mate_email = _uniq("teammate")
    _make_user(org_id, mate_email, "Mia Mate", "Service Desk Technician")
    mate = _login(client, mate_email)

    tom_id = client.get("/api/v1/auth/me", headers=acme_tech["headers"]).json()["user_id"]
    mate_id = client.get("/api/v1/auth/me", headers=mate["headers"]).json()["user_id"]
    for user_id in (tom_id, mate_id):
        resp = client.patch(
            f"/api/v1/organizations/{org_id}/members/{user_id}",
            json={"status": "active", "department_id": str(dept_id), "team_id": str(team_id)},
            headers=acme_admin["headers"],
        )
        assert resp.status_code == 200, resp.text

    mate_ticket = _create_ticket(client, mate["headers"], title="Mate ticket")
    assigned = client.post(
        f"/api/v1/tickets/{mate_ticket['id']}/assign",
        json={"user_id": mate_id},
        headers=acme_admin["headers"],
    )
    assert assigned.status_code == 200, assigned.text
    # Tom is on the same team: the teammate's ticket is visible to him.
    listed = client.get("/api/v1/tickets", headers=acme_tech["headers"]).json()
    assert mate_ticket["id"] in {t["id"] for t in listed}


def test_internal_notes_hidden_from_requester(client, acme_admin, org_ids):
    org_id = org_ids["acme"]
    req_email = _uniq("requester")
    _make_user(org_id, req_email, "Rita Requester", "Employee / Requester")
    req = _login(client, req_email)
    ticket = _create_ticket(client, req["headers"], title="Note ticket")
    note = client.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "internal only", "is_internal": True},
        headers=acme_admin["headers"],
    )
    assert note.status_code == 201, note.text
    comments = client.get(f"/api/v1/tickets/{ticket['id']}/comments", headers=req["headers"]).json()
    assert all(c["id"] != note.json()["id"] for c in comments)
    staff_comments = client.get(
        f"/api/v1/tickets/{ticket['id']}/comments", headers=acme_admin["headers"]
    ).json()
    assert any(c["id"] == note.json()["id"] for c in staff_comments)

    reply = client.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "visible reply in both views", "is_internal": False},
        headers=req["headers"],
    )
    assert reply.status_code == 201, reply.text
    path = f"/api/v1/tickets/{ticket['id']}/timeline"
    requester = client.get(path, headers=req["headers"])
    staff = client.get(path, headers=acme_admin["headers"])
    assert requester.status_code == staff.status_code == 200

    def comment_entries(result):
        return [entry for entry in result.json()["entries"] if entry["event_type"] == "commented"]

    requester_entries = comment_entries(requester)
    staff_entries = comment_entries(staff)
    assert {(e["id"], e["kind"], e["summary"]["is_internal"]) for e in requester_entries} == {
        (reply.json()["id"], "comment", False),
    }
    assert {(e["id"], e["kind"], e["summary"]["is_internal"]) for e in staff_entries} == {
        (reply.json()["id"], "comment", False),
        (note.json()["id"], "comment", True),
    }
    assert len(requester_entries) == 1
    assert len(staff_entries) == 2


# --- Central queue (spec 2) ---------------------------------------------------


def test_queue_counts_filters_and_bulk_assign(client, acme_admin, acme_tech):
    t1 = _create_ticket(client, acme_admin["headers"], title="Queue one", priority="high")
    t2 = _create_ticket(client, acme_admin["headers"], title="Queue two", priority="low")
    queue = client.get("/api/v1/tickets/queue", headers=acme_admin["headers"]).json()
    ids = {t["id"] for t in queue["tickets"]}
    assert t1["id"] in ids and t2["id"] in ids
    assert queue["counts"]["by_priority"]["high"] >= 1
    assert queue["unassigned"] == queue["total"]

    high = client.get("/api/v1/tickets/queue?priority=high", headers=acme_admin["headers"]).json()
    assert all(t["priority"] == "high" for t in high["tickets"])
    assert t1["id"] in {t["id"] for t in high["tickets"]}

    tom_id = client.get("/api/v1/auth/me", headers=acme_tech["headers"]).json()["user_id"]
    bulk = client.post(
        "/api/v1/tickets/queue/bulk-assign",
        json={"ticket_ids": [t1["id"], t2["id"]], "user_id": tom_id},
        headers=acme_admin["headers"],
    )
    assert bulk.status_code == 200, bulk.text
    assert all(r["status"] == "assigned" for r in bulk.json()["results"])
    after = client.get("/api/v1/tickets/queue", headers=acme_admin["headers"]).json()
    assert t1["id"] not in {t["id"] for t in after["tickets"]}
    assert t2["id"] not in {t["id"] for t in after["tickets"]}

    # Queue viewing requires the queue permission: a requester is refused.
    req_email = _uniq("requester")
    _make_user(org_ids_acme(client, acme_admin), req_email, "Rita Requester", "Employee / Requester")
    req = _login(client, req_email)
    assert client.get("/api/v1/tickets/queue", headers=req["headers"]).status_code == 403


def org_ids_acme(client, acme_admin) -> str:
    return client.get("/api/v1/auth/me", headers=acme_admin["headers"]).json()["organization_id"]


# --- Assignment lifecycle + eligibility (specs 2, 7) --------------------------


def test_assignment_lifecycle_and_history(client, acme_admin, acme_tech, org_ids):
    group = client.post(
        "/api/v1/assignment-groups",
        json={"name": f"Lifecycle {uuid.uuid4().hex[:6]}"},
        headers=acme_admin["headers"],
    ).json()
    ticket = _create_ticket(client, acme_admin["headers"], title="Lifecycle ticket")
    assert ticket["assignment_state"] == "unassigned"

    tom_id = client.get("/api/v1/auth/me", headers=acme_tech["headers"]).json()["user_id"]
    # Tom must be a member of the group before he can take its tickets.
    member = client.post(
        f"/api/v1/assignment-groups/{group['id']}/members",
        json={"user_id": tom_id},
        headers=acme_admin["headers"],
    )
    assert member.status_code == 201, member.text

    grouped = client.post(
        f"/api/v1/tickets/{ticket['id']}/assign-group",
        json={"group_id": group["id"], "reason": "triage"},
        headers=acme_admin["headers"],
    )
    assert grouped.status_code == 200, grouped.text
    assert grouped.json()["assignment_state"] == "group_assigned"
    assert grouped.json()["assignment_group_id"] == group["id"]

    assigned = client.post(
        f"/api/v1/tickets/{ticket['id']}/assign",
        json={"user_id": tom_id},
        headers=acme_admin["headers"],
    )
    assert assigned.status_code == 200, assigned.text
    assert assigned.json()["assignment_state"] == "technician_assigned"
    assert assigned.json()["assignee_id"] == tom_id

    history = client.get(
        f"/api/v1/tickets/{ticket['id']}/assignment-history", headers=acme_admin["headers"]
    ).json()
    assert len(history["history"]) == 2
    assert history["history"][0]["new_group_id"] == group["id"]
    assert history["history"][1]["new_assignee_id"] == tom_id
    assert history["history"][1]["previous_assignee_id"] is None

    returned = client.post(
        f"/api/v1/tickets/{ticket['id']}/return-to-queue",
        json={"reason": "needs triage"},
        headers=acme_admin["headers"],
    )
    assert returned.status_code == 200
    assert returned.json()["assignment_state"] == "unassigned"
    assert returned.json()["assignee_id"] is None
    assert returned.json()["assignment_group_id"] is None


def test_eligible_technicians_excludes_ineligible(client, acme_admin, acme_tech, org_ids):
    org_id = org_ids["acme"]
    pending_email = _uniq("pending")
    _make_user(org_id, pending_email, "Pia Pending", "Service Desk Technician", membership_status="invited")
    unverified_email = _uniq("unverified")
    _make_user(org_id, unverified_email, "Uma Unverified", "Service Desk Technician", email_verified=False)
    suspended_email = _uniq("suspended")
    _make_user(org_id, suspended_email, "Sam Suspended", "Service Desk Technician", membership_status="suspended")

    techs = client.get("/api/v1/tickets/eligible-technicians", headers=acme_admin["headers"]).json()
    emails = {t["email"] for t in techs}
    assert TOM in emails
    assert ALICE in emails  # Org Admin holds ticket-working permissions
    assert pending_email not in emails
    assert unverified_email not in emails
    assert suspended_email not in emails
    assert GREG not in emails  # other org

    # Assigning an ineligible user is refused at submit time.
    ticket = _create_ticket(client, acme_admin["headers"], title="Eligibility ticket")
    # The users table is RLS-hidden without a user context: resolve the
    # id through the SECURITY DEFINER lookup (the same pattern the
    # email ingest uses).
    from sqlalchemy import text

    with tenant_session(uuid.UUID(org_id)) as session:
        row = session.execute(
            text("SELECT * FROM auth_get_user_by_email(:email)"), {"email": pending_email}
        ).mappings().first()
        assert row is not None
        pending_id = str(row["id"])
    refused = client.post(
        f"/api/v1/tickets/{ticket['id']}/assign",
        json={"user_id": pending_id},
        headers=acme_admin["headers"],
    )
    assert refused.status_code == 400


def test_escalate_and_delete_and_timeline(client, acme_admin, acme_tech):
    ticket = _create_ticket(client, acme_admin["headers"], title="Escalate ticket", priority="low")
    for expected in ("medium", "high", "critical", "critical"):
        esc = client.post(f"/api/v1/tickets/{ticket['id']}/escalate", headers=acme_admin["headers"])
        assert esc.status_code == 200, esc.text
        assert esc.json()["priority"] == expected
    tom_id = client.get("/api/v1/auth/me", headers=acme_tech["headers"]).json()["user_id"]
    client.post(
        f"/api/v1/tickets/{ticket['id']}/assign", json={"user_id": tom_id}, headers=acme_admin["headers"]
    )
    client.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "working on it", "is_internal": True},
        headers=acme_admin["headers"],
    )
    timeline = client.get(f"/api/v1/tickets/{ticket['id']}/timeline", headers=acme_admin["headers"]).json()
    kinds = [e["event_type"] for e in timeline["entries"]]
    assert "created" in kinds
    assert kinds.count("escalated") == 4
    assert "assigned" in kinds
    assert "commented" in kinds

    deleted = client.delete(f"/api/v1/tickets/{ticket['id']}", headers=acme_admin["headers"])
    assert deleted.status_code == 204
    assert client.get(f"/api/v1/tickets/{ticket['id']}", headers=acme_admin["headers"]).status_code == 404


# --- Intake + priority matrix (spec 3) ----------------------------------------


def test_intake_context_matrix_priority_and_provenance(client):
    # Fresh org: the shared Acme org has a leftover Phase 4
    # automation rule that rewrites critical -> high on create.
    org_id, admin_headers = _fresh_org(client)
    req_email = _uniq("requester")
    req_id = _make_user(org_id, req_email, "Rita Requester", "Employee / Requester")
    asset_id = _make_asset(org_id, req_id, "ASSET-INTAKE-1")
    req = _login(client, req_email)

    ctx = client.get("/api/v1/tickets/intake/context", headers=req["headers"]).json()
    assert ctx["email"] == req_email
    assert ctx["organization_id"] == org_id
    assert any(d["asset_tag"] == "ASSET-INTAKE-1" for d in ctx["devices"])

    # impact high + urgency high -> critical via the default matrix.
    created = client.post(
        "/api/v1/tickets/intake",
        json={
            "title": "Printer down",
            "description": "cannot print",
            "impact": "high",
            "urgency": "high",
            "affected_asset_id": str(asset_id),
        },
        headers=req["headers"],
    )
    assert created.status_code == 201, created.text
    ticket = created.json()
    assert ticket["priority"] == "critical"
    assert ticket["source"] == "portal"
    assert ticket["field_provenance"]["full_name"] == "auto_populated"
    assert ticket["field_provenance"]["department"] == "auto_populated"
    assert ticket["field_provenance"]["priority"] == "system_inferred"
    assert ticket["original_submission"]["title"] == "Printer down"
    assert ticket["affected_asset_id"] == str(asset_id)

    # A requester-supplied priority is ignored (no override permission).
    ignored = client.post(
        "/api/v1/tickets/intake",
        json={"title": "Low?", "impact": "high", "urgency": "high", "priority": "low"},
        headers=req["headers"],
    )
    assert ignored.status_code == 201
    assert ignored.json()["priority"] == "critical"

    # An admin override is honored.
    overridden = client.post(
        "/api/v1/tickets/intake",
        json={"title": "Admin override", "impact": "high", "urgency": "high", "priority": "low"},
        headers=admin_headers,
    )
    assert overridden.status_code == 201
    assert overridden.json()["priority"] == "low"

    # Another user's device is refused. (The other user must be a
    # real user: assets.assigned_to_id is a foreign key.)
    other_email = _uniq("otheruser")
    _make_user(org_id, other_email, "Olivia Other", "Employee / Requester")
    other_id = client.get("/api/v1/auth/me", headers=_login(client, other_email)["headers"]).json()["user_id"]
    other_asset = _make_asset(org_id, uuid.UUID(other_id), "ASSET-OTHER-1")
    refused = client.post(
        "/api/v1/tickets/intake",
        json={"title": "Not mine", "impact": "low", "urgency": "low", "affected_asset_id": str(other_asset)},
        headers=req["headers"],
    )
    assert refused.status_code == 400


def test_priority_matrix_get_and_put(client, acme_admin, org_ids):
    org_id = org_ids["acme"]
    got = client.get(f"/api/v1/organizations/{org_id}/priority-matrix", headers=acme_admin["headers"]).json()
    assert got["matrix"]["high:high"] == "critical"

    updated = client.put(
        f"/api/v1/organizations/{org_id}/priority-matrix",
        json={"matrix": {"high:high": "high"}},
        headers=acme_admin["headers"],
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["matrix"]["high:high"] == "high"
    assert updated.json()["matrix"]["low:low"] == "low"  # untouched defaults stay

    bad_key = client.put(
        f"/api/v1/organizations/{org_id}/priority-matrix",
        json={"matrix": {"nope:nope": "high"}},
        headers=acme_admin["headers"],
    )
    assert bad_key.status_code == 400
    bad_value = client.put(
        f"/api/v1/organizations/{org_id}/priority-matrix",
        json={"matrix": {"high:high": "urgent"}},
        headers=acme_admin["headers"],
    )
    assert bad_value.status_code == 400
    # Restore the default so later suites see the standard matrix.
    client.put(
        f"/api/v1/organizations/{org_id}/priority-matrix",
        json={"matrix": {}},
        headers=acme_admin["headers"],
    )


# --- Email classification + ingest (spec 4) -----------------------------------


def test_classification_rules_and_ingest(client):
    # Fresh org: the shared Acme org has a leftover Phase 4
    # automation rule that rewrites critical -> high on create.
    org_id, admin_headers = _fresh_org(client)
    # The email sender must be a member of THIS org, or ingest treats
    # the mail as an unknown sender and creates no ticket.
    sender_email = _uniq("sender")
    _make_user(org_id, sender_email, "Sam Sender", "Service Desk Technician")
    rule = client.post(
        "/api/v1/email/classification-rules",
        json={
            "name": "VPN rule",
            "match_conditions": {"subject_contains": ["VPN"]},
            "set_fields": {"category": "Network", "impact": "high", "urgency": "high"},
            "priority_order": 0,
        },
        headers=admin_headers,
    )
    assert rule.status_code == 201, rule.text
    rule_id = rule.json()["id"]

    raw = (
        f"From: Sam Sender <{sender_email}>\r\n".encode()
        + b"To: support@example.com\r\n"
        + b"Subject: VPN is down again\r\n"
        + b"Message-ID: <workstream-vpn-1@example.com>\r\n\r\n"
        + b"The VPN dropped for the whole floor.\r\n"
    )
    with tenant_session(uuid.UUID(org_id)) as session:
        msg = ingest_message(session, uuid.UUID(org_id), None, raw)
        assert msg.ticket_id is not None
        from app.models.ticket import Ticket

        ticket = session.get(Ticket, msg.ticket_id)
        assert ticket.category == "Network"
        assert ticket.priority == "critical"  # high/high via the matrix
        assert ticket.classification["rule_id"] == rule_id
        assert ticket.classification["provenance"] == "rule"
        assert ticket.source == "email"
        assert ticket.assignment_state == "unassigned"

    # Unknown sender: stored, no ticket, review reason set.
    stranger = (
        b"From: Stranger <stranger@example.com>\r\n"
        b"To: support@acme.example.com\r\n"
        b"Subject: Hello\r\n"
        b"Message-ID: <workstream-stranger-1@example.com>\r\n\r\n"
        b"Hi there.\r\n"
    )
    with tenant_session(uuid.UUID(org_id)) as session:
        msg2 = ingest_message(session, uuid.UUID(org_id), None, stranger)
        assert msg2.ticket_id is None
        assert msg2.status == "received"
        assert msg2.review_reason == "unknown_sender"

    # Rule CRUD: update + delete.
    patched = client.patch(
        f"/api/v1/email/classification-rules/{rule_id}",
        json={"is_active": False},
        headers=admin_headers,
    )
    assert patched.status_code == 200 and patched.json()["is_active"] is False
    deleted = client.delete(
        f"/api/v1/email/classification-rules/{rule_id}", headers=admin_headers
    )
    assert deleted.status_code == 204


# --- Mentions + notifications (spec 8) ----------------------------------------


def test_mentions_notify_once_and_revalidate(client, acme_admin, acme_tech, org_ids):
    alice_id = client.get("/api/v1/auth/me", headers=acme_admin["headers"]).json()["user_id"]
    ticket = _create_ticket(client, acme_admin["headers"], title="Mention ticket")

    # Autocomplete returns org technicians who can access the ticket.
    auto = client.get(
        f"/api/v1/tickets/{ticket['id']}/mentions/autocomplete",
        headers=acme_admin["headers"],
    ).json()
    emails = {u["email"] for u in auto}
    assert TOM in emails and ALICE in emails
    assert GREG not in emails

    # Mention Alice twice in one note: one notification, not two.
    comment = client.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "looping in @alice", "is_internal": True, "mentions": [alice_id, alice_id]},
        headers=acme_tech["headers"],
    )
    assert comment.status_code == 201, comment.text
    assert comment.json()["mentions"] == [alice_id]

    unread = client.get("/api/v1/notifications/unread-count", headers=acme_admin["headers"]).json()
    assert unread["by_type"].get("mention", 0) >= 1
    mentions = client.get(
        "/api/v1/notifications?type=mention", headers=acme_admin["headers"]
    ).json()
    assert any(n["title"].startswith("You were mentioned") for n in mentions)

    # Mentioning a user from another org is refused.
    greg_id = client.get("/api/v1/auth/me", headers=_login(client, GREG)["headers"]).json()["user_id"]
    refused = client.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "hi", "is_internal": True, "mentions": [greg_id]},
        headers=acme_tech["headers"],
    )
    assert refused.status_code == 400

    # Public replies never trigger mentions.
    before = client.get("/api/v1/notifications/unread-count", headers=acme_admin["headers"]).json()
    public = client.post(
        f"/api/v1/tickets/{ticket['id']}/comments",
        json={"body": "public reply", "is_internal": False, "mentions": [alice_id]},
        headers=acme_tech["headers"],
    )
    assert public.status_code == 201
    after = client.get("/api/v1/notifications/unread-count", headers=acme_admin["headers"]).json()
    assert after["by_type"].get("mention", 0) == before["by_type"].get("mention", 0)


# --- Dashboards + permissions (spec 1) ----------------------------------------


def test_dashboards_derive_from_permissions(client, acme_admin, acme_tech, org_ids):
    org_id = org_ids["acme"]
    admin_dash = client.get("/api/v1/dashboards/me", headers=acme_admin["headers"]).json()
    admin_keys = {w["key"] for w in admin_dash["widgets"]}
    assert "org_overview" in admin_keys
    assert "queue_overview" in admin_keys
    assert "my_assigned" in admin_keys

    tech_dash = client.get("/api/v1/dashboards/me", headers=acme_tech["headers"]).json()
    tech_keys = {w["key"] for w in tech_dash["widgets"]}
    assert "my_assigned" in tech_keys
    assert "team_workload" in tech_keys
    assert "org_overview" not in tech_keys

    req_email = _uniq("requester")
    _make_user(org_id, req_email, "Rita Requester", "Employee / Requester")
    req = _login(client, req_email)
    req_dash = client.get("/api/v1/dashboards/me", headers=req["headers"]).json()
    req_keys = {w["key"] for w in req_dash["widgets"]}
    assert "my_assigned" in req_keys
    assert "org_overview" not in req_keys
    assert "queue_overview" not in req_keys

    perms = client.get("/api/v1/me/permissions", headers=acme_tech["headers"]).json()
    assert "tickets.view_team" in perms["permissions"]
    assert "tickets" in perms["modules"]


# --- Gmail provider surface (spec 5) ------------------------------------------


def test_gmail_roles_and_mailbox_validation(client, acme_admin):
    roles = client.get("/api/v1/email/mailboxes/roles", headers=acme_admin["headers"]).json()
    assert {r["role"] for r in roles["roles"]} == {"support", "notifications", "tickets"}
    by_role = {r["role"]: r for r in roles["roles"]}
    assert by_role["support"]["address"] == "nullitsmsupport@gmail.com"
    assert by_role["notifications"]["address"] == "notificationsnull@gmail.com"
    assert by_role["tickets"]["address"] == "nulltickets@gmail.com"
    assert all(r["connected"] is False for r in roles["roles"])

    # OAuth is not configured in the test env (no client id) -> 503.
    auth = client.get(
        "/api/v1/email/mailboxes/gmail/authorize?role=tickets", headers=acme_admin["headers"]
    )
    assert auth.status_code == 503

    # Gmail mailboxes authenticate with OAuth, never a password.
    refused = client.post(
        "/api/v1/email/mailboxes",
        json={"name": "Gmail", "protocol": "gmail", "username": "x@gmail.com", "password": "secret"},
        headers=acme_admin["headers"],
    )
    assert refused.status_code == 400
    created = client.post(
        "/api/v1/email/mailboxes",
        json={"name": "Gmail", "protocol": "gmail", "username": "x@gmail.com"},
        headers=acme_admin["headers"],
    )
    assert created.status_code == 201, created.text
    assert created.json()["has_oauth_token"] is False
    assert created.json()["protocol"] == "gmail"

    # IMAP still requires a password.
    no_pass = client.post(
        "/api/v1/email/mailboxes",
        json={"name": "IMAP", "protocol": "imap", "host": "imap.example.com", "username": "u@example.com"},
        headers=acme_admin["headers"],
    )
    assert no_pass.status_code == 400
