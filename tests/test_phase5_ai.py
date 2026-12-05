"""Phase 5 — NULL Intelligence suggestions: human review before any
action, and only a whitelisted action type can be applied.

No suggestion generator is connected (POST /generate is an honest
501); suggestions are recorded for review and applied through the
normal service layer, as the approver, fully audited.
"""

from __future__ import annotations

from tests.test_phase5_subscriptions import _assign_plan, _insert_tiny_plan
from tests.test_registration import _register


def _create_suggestion(client, headers, org_id, **overrides):
    payload = {
        "suggestion_type": "ticket.create",
        "title": "Printer on 3rd floor is offline",
        "summary": "Suggested ticket from the overnight scan.",
        "payload": {"title": "Printer on 3rd floor is offline", "priority": "high"},
        "source": "human",
    }
    payload.update(overrides)
    resp = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions", json=payload, headers=headers
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def _list_tickets(client, headers):
    resp = client.get("/api/v1/tickets", headers=headers)
    assert resp.status_code == 200, resp.text
    return resp.json()


def test_suggestion_lifecycle_approve_apply_creates_ticket(client):
    reg = _register(client, "Phase5 AI Org")
    org_id = reg["org_id"]
    suggestion = _create_suggestion(client, reg["headers"], org_id)
    assert suggestion["status"] == "pending"

    # Apply before approval is refused.
    resp = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/apply",
        headers=reg["headers"],
    )
    assert resp.status_code == 400, resp.text

    # Approve, then apply: a real ticket is created.
    approved = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/approve",
        headers=reg["headers"],
    )
    assert approved.status_code == 200 and approved.json()["status"] == "approved"

    applied = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/apply",
        headers=reg["headers"],
    )
    assert applied.status_code == 200, applied.text
    assert applied.json()["number"].startswith("INC-")

    tickets = _list_tickets(client, reg["headers"])
    assert any(t["number"] == applied.json()["number"] for t in tickets)

    got = client.get(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}",
        headers=reg["headers"],
    ).json()
    assert got["status"] == "applied"
    assert got["applied_resource_id"] == applied.json()["ticket_id"]

    # Applying twice is refused — the suggestion is no longer approved.
    again = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/apply",
        headers=reg["headers"],
    )
    assert again.status_code == 400


def test_reject_blocks_apply(client):
    reg = _register(client, "Phase5 AI Reject Org")
    org_id = reg["org_id"]
    suggestion = _create_suggestion(client, reg["headers"], org_id)
    rejected = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/reject",
        headers=reg["headers"],
    )
    assert rejected.status_code == 200 and rejected.json()["status"] == "rejected"
    resp = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/apply",
        headers=reg["headers"],
    )
    assert resp.status_code == 400


def test_non_whitelisted_type_apply_is_501(client):
    reg = _register(client, "Phase5 AI Whitelist Org")
    org_id = reg["org_id"]
    suggestion = _create_suggestion(
        client, reg["headers"], org_id,
        suggestion_type="patch.deploy",
        title="Deploy patch KB123",
        payload={"patch_id": "KB123"},
    )
    client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/approve",
        headers=reg["headers"],
    )
    resp = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/apply",
        headers=reg["headers"],
    )
    assert resp.status_code == 501, resp.text
    assert "not implemented" in resp.json()["detail"]
    assert "only ticket.create" in resp.json()["detail"]


def test_generate_is_501_no_provider(client):
    reg = _register(client, "Phase5 AI Generate Org")
    resp = client.post(
        f"/api/v1/organizations/{reg['org_id']}/ai/generate", headers=reg["headers"]
    )
    assert resp.status_code == 501, resp.text
    assert "No AI suggestion provider" in resp.json()["detail"]


def test_apply_respects_ticket_cap(client, platform_admin):
    reg = _register(client, "Phase5 AI Cap Org")
    org_id = reg["org_id"]
    _assign_plan(client, platform_admin, org_id, _insert_tiny_plan())
    # Tiny plan allows 2 tickets/month; use both directly.
    for _ in range(2):
        resp = client.post(
            "/api/v1/tickets",
            json={"title": "Filler", "description": "cap", "priority": "low", "category": "Hardware"},
            headers=reg["headers"],
        )
        assert resp.status_code == 201, resp.text
    suggestion = _create_suggestion(client, reg["headers"], org_id)
    client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/approve",
        headers=reg["headers"],
    )
    resp = client.post(
        f"/api/v1/organizations/{org_id}/ai/suggestions/{suggestion['id']}/apply",
        headers=reg["headers"],
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["code"] == "limit_exceeded"


def test_suggestions_are_tenant_isolated(client, acme_admin, globex_admin, org_ids):
    reg = _register(client, "Phase5 AI Isolation Org")
    org_id = reg["org_id"]
    _create_suggestion(client, reg["headers"], org_id)
    # Another org's admin cannot read them (org mismatch, before lookup).
    resp = client.get(
        f"/api/v1/organizations/{org_id}/ai/suggestions", headers=acme_admin["headers"]
    )
    assert resp.status_code == 403
    # And the org cannot see another org's (empty) list either.
    resp = client.get(
        f"/api/v1/organizations/{org_ids['acme']}/ai/suggestions", headers=globex_admin["headers"]
    )
    assert resp.status_code == 403
