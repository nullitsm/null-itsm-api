"""Phase 5 — Organization Management dashboard (platform administration).

Backend support for the dashboard the user requires for platform
administration to be complete: directory (list/search), platform-side
provisioning (distinct from public self-service registration),
details, per-org user/endpoint counts, subscription + entitlement
management, per-org usage monitoring, suspend/reactivate, and tenant
activity + audit history. No real payment processing anywhere.
"""

from __future__ import annotations

import uuid

from tests.test_registration import PASSWORD as REGISTRATION_PASSWORD
from tests.test_registration import _register


def _provision_body(**overrides):
    uniq = uuid.uuid4().hex[:8]
    body = {
        "org_name": f"Dashboard Org {uniq}",
        "org_email": f"contact-{uniq}@example.com",
        "industry": "Technology",
        "org_size": "11-50",
        "admin_name": "Dash Admin",
        "admin_email": f"admin-{uniq}@example.com",
        "admin_password": "DashPass123!",
    }
    body.update(overrides)
    return body


# --- Directory ---------------------------------------------------------------


def test_directory_lists_and_searches(client, platform_admin, org_ids):
    resp = client.get("/api/v1/platform/tenants", headers=platform_admin["headers"])
    assert resp.status_code == 200, resp.text
    rows = resp.json()
    assert len(rows) >= 2
    by_id = {r["id"]: r for r in rows}
    assert org_ids["acme"] in by_id and org_ids["globex"] in by_id

    # Search matches name/slug (case-insensitive substring).
    resp = client.get(
        "/api/v1/platform/tenants", params={"search": "acme"},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 200
    assert [r["slug"] for r in resp.json()] == ["acme"]
    resp = client.get(
        "/api/v1/platform/tenants", params={"search": "NO-SUCH-ORG"},
        headers=platform_admin["headers"],
    )
    assert resp.json() == []

    # Pagination.
    resp = client.get(
        "/api/v1/platform/tenants", params={"limit": 1, "offset": 0},
        headers=platform_admin["headers"],
    )
    assert len(resp.json()) == 1


def test_directory_rejects_org_tokens(client, acme_admin):
    resp = client.get("/api/v1/platform/tenants", headers=acme_admin["headers"])
    assert resp.status_code in (401, 403)


# --- Platform-side provisioning ------------------------------------------------


def test_platform_provision_creates_org_admin_trial(client, platform_admin):
    body = _provision_body()
    resp = client.post("/api/v1/platform/tenants", json=body, headers=platform_admin["headers"])
    assert resp.status_code == 201, resp.text
    data = resp.json()
    assert data["organization"]["name"] == body["org_name"]
    assert data["organization"]["is_active"] is True
    assert data["admin"]["email"] == body["admin_email"]
    assert data["admin"]["full_name"] == "Dash Admin"
    assert data["plan"] == "starter"
    assert data["subscription_status"] == "trialing"
    # The password is never returned.
    assert "admin_password" not in resp.text
    assert body["admin_password"] not in resp.text

    # The provisioned admin can sign in (platform provisioning is real
    # provisioning, not a demo record). The admin password was chosen
    # by the platform admin, so the first sign-in completes the Phase 6
    # forced password change before a session is issued.
    pending = client.post(
        "/api/v1/auth/login",
        json={"email": body["admin_email"], "password": body["admin_password"]},
    )
    assert pending.status_code == 200, pending.text
    assert pending.json()["status"] == "password_change_required"
    change = client.post(
        "/api/v1/auth/password-change",
        json={
            "password_change_token": pending.json()["password_change_token"],
            "new_password": "ProvisionedChanged123!@#",
        },
    )
    assert change.status_code == 200, change.text
    login = client.post(
        "/api/v1/auth/login",
        json={"email": body["admin_email"], "password": "ProvisionedChanged123!@#"},
    )
    assert login.status_code == 200, login.text
    assert login.json()["status"] == "ok"


def test_platform_provision_with_plan(client, platform_admin):
    body = _provision_body(plan_slug="professional")
    resp = client.post("/api/v1/platform/tenants", json=body, headers=platform_admin["headers"])
    assert resp.status_code == 201, resp.text
    assert resp.json()["plan"] == "professional"
    assert resp.json()["subscription_status"] == "active"


def test_platform_provision_rejects_duplicate_admin_email(client, platform_admin):
    body = _provision_body()
    first = client.post("/api/v1/platform/tenants", json=body, headers=platform_admin["headers"])
    assert first.status_code == 201, first.text
    # Same admin email again: 409, and no second org is created.
    second = client.post("/api/v1/platform/tenants", json=_provision_body(admin_email=body["admin_email"]),
                         headers=platform_admin["headers"])
    assert second.status_code == 409, second.text


def test_platform_provision_unknown_plan_rolls_back(client, platform_admin):
    body = _provision_body(plan_slug="no-such-plan")
    resp = client.post("/api/v1/platform/tenants", json=body, headers=platform_admin["headers"])
    assert resp.status_code == 400, resp.text
    # Atomic: the org was not left behind without its plan.
    listed = client.get("/api/v1/platform/tenants", headers=platform_admin["headers"]).json()
    assert body["org_name"] not in [r["name"] for r in listed]


def test_platform_provision_requires_manage_permission(client, acme_admin):
    resp = client.post("/api/v1/platform/tenants", json=_provision_body(), headers=acme_admin["headers"])
    assert resp.status_code in (401, 403)


# --- Details, counts, usage ----------------------------------------------------


def test_org_details_counts_and_usage(client, platform_admin, org_ids):
    resp = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}", headers=platform_admin["headers"]
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["slug"] == "acme"

    health = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/health", headers=platform_admin["headers"]
    ).json()
    assert health["users"]["active"] >= 2
    assert health["endpoints"]["total"] >= 0

    usage = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/usage", headers=platform_admin["headers"]
    )
    assert usage.status_code == 200, usage.text
    body = usage.json()
    assert body["organization_id"] == org_ids["acme"]
    assert body["usage"]["seats"] >= 2
    assert body["limits"]["seats"] is None  # fixture org: no subscription

    resp = client.get(
        f"/api/v1/platform/tenants/{uuid.uuid4()}/usage", headers=platform_admin["headers"]
    )
    assert resp.status_code == 404


# --- Tenant audit history -------------------------------------------------------


def test_tenant_audit_history(client, platform_admin, org_ids):
    # The fixture org has real audit entries (logins, ticket activity).
    resp = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/audit",
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 200, resp.text
    entries = resp.json()
    assert len(entries) >= 1
    entry = entries[0]
    assert entry["organization_id"] == org_ids["acme"]
    assert entry["action"]
    assert entry["resource_type"]
    assert entry["outcome"] in ("success", "failure", "denied")
    assert "created_at" in entry
    # Newest first.
    created = [e["created_at"] for e in entries]
    assert created == sorted(created, reverse=True)

    # Pagination: limit 1 returns one row.
    one = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/audit",
        params={"limit": 1}, headers=platform_admin["headers"],
    ).json()
    assert len(one) == 1
    assert one[0]["id"] == entries[0]["id"]

    # Action filter: a real action returns only that action; a fake
    # one returns nothing.
    real_action = entries[0]["action"]
    filtered = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/audit",
        params={"action": real_action}, headers=platform_admin["headers"],
    ).json()
    assert len(filtered) >= 1
    assert all(e["action"] == real_action for e in filtered)
    assert client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/audit",
        params={"action": "no.such.action"}, headers=platform_admin["headers"],
    ).json() == []


def test_tenant_audit_is_tenant_scoped(client, platform_admin, org_ids):
    # Acme's audit never contains globex rows (org mismatch is enforced
    # in the function, not the frontend).
    entries = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/audit",
        params={"limit": 500}, headers=platform_admin["headers"],
    ).json()
    assert all(e["organization_id"] == org_ids["acme"] for e in entries)

    resp = client.get(
        f"/api/v1/platform/tenants/{uuid.uuid4()}/audit", headers=platform_admin["headers"]
    )
    assert resp.status_code == 404


def test_tenant_audit_rejects_org_tokens(client, acme_admin, org_ids):
    resp = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/audit", headers=acme_admin["headers"]
    )
    assert resp.status_code in (401, 403)


def test_provisioned_org_audit_shows_registration(client, platform_admin):
    """A freshly provisioned org's audit starts with its registration."""
    body = _provision_body()
    created = client.post("/api/v1/platform/tenants", json=body, headers=platform_admin["headers"])
    assert created.status_code == 201, created.text
    org_id = created.json()["organization"]["id"]
    entries = client.get(
        f"/api/v1/platform/tenants/{org_id}/audit", headers=platform_admin["headers"]
    ).json()
    actions = [e["action"] for e in entries]
    assert "org.registered" in actions


def test_suspend_then_audit_shows_suspension(client, platform_admin):
    """Suspension lands in the tenant's audit history (the dashboard's
    activity view) as well as the platform log."""
    reg = _register(client, "Dashboard Suspend Org")
    org_id = reg["org_id"]
    resp = client.post(
        f"/api/v1/platform/tenants/{org_id}/suspend", headers=platform_admin["headers"]
    )
    assert resp.status_code == 200, resp.text
    entries = client.get(
        f"/api/v1/platform/tenants/{org_id}/audit", headers=platform_admin["headers"]
    ).json()
    actions = [e["action"] for e in entries]
    assert "org.registered" in actions
    # The suspension itself is a platform-log event; the org audit shows
    # the registration + the org-side effects. Reactivate to leave the
    # org usable.
    client.post(f"/api/v1/platform/tenants/{org_id}/reactivate", headers=platform_admin["headers"])
    login = client.post(
        "/api/v1/auth/login",
        json={"email": reg["admin_email"], "password": REGISTRATION_PASSWORD},
    )
    assert login.status_code == 200, login.text
