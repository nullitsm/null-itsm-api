"""Phase 5 — multi-tenant admin (platform side): tenant health, usage
overview, suspension/reactivation.

Suspension is tested on a freshly registered org — never on the shared
fixture orgs. Suspended means: login 403, API 403, refresh refused.
Reactivation restores access.
"""

from __future__ import annotations

import uuid

from tests.test_registration import PASSWORD as REGISTRATION_PASSWORD
from tests.test_registration import _register


def test_tenant_health_real_aggregates(client, platform_admin, acme_admin, org_ids):
    resp = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/health", headers=platform_admin["headers"]
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["organization_id"] == org_ids["acme"]
    assert body["users"]["active"] >= 2  # alice + tom
    assert body["tickets"]["total"] >= 0
    assert body["is_active"] is True
    assert body["subscription"]["plan"] is None  # fixture orgs have no subscription
    # Fixture orgs never went through onboarding, so there is no step
    # yet — the shape is present, the value is None.
    assert "current_step" in body["onboarding"]
    assert body["onboarding"]["current_step"] is None


def test_tenant_health_404_unknown_org(client, platform_admin):
    resp = client.get(
        f"/api/v1/platform/tenants/{uuid.uuid4()}/health", headers=platform_admin["headers"]
    )
    assert resp.status_code == 404


def test_tenant_usage_overview(client, platform_admin, org_ids):
    resp = client.get("/api/v1/platform/tenants/usage", headers=platform_admin["headers"])
    assert resp.status_code == 200, resp.text
    by_id = {row["organization_id"]: row for row in resp.json()}
    assert org_ids["acme"] in by_id and org_ids["globex"] in by_id
    acme = by_id[org_ids["acme"]]
    assert acme["usage"]["seats"] >= 2
    assert acme["limits"]["seats"] is None  # no subscription = unlimited


def test_platform_tenant_endpoints_reject_org_tokens(client, acme_admin, org_ids):
    resp = client.get(
        f"/api/v1/platform/tenants/{org_ids['acme']}/health", headers=acme_admin["headers"]
    )
    assert resp.status_code in (401, 403)
    resp = client.get("/api/v1/platform/tenants/usage", headers=acme_admin["headers"])
    assert resp.status_code in (401, 403)


def test_suspend_blocks_login_api_and_refresh_then_reactivate(client, platform_admin):
    reg = _register(client, "Phase5 Suspend Org")
    org_id = reg["org_id"]
    headers = reg["headers"]
    tokens = reg["tokens"]

    # Sanity: the org works before suspension.
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 200, me.text

    resp = client.post(
        f"/api/v1/platform/tenants/{org_id}/suspend", headers=platform_admin["headers"]
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["is_active"] is False
    assert resp.json()["sessions_revoked"] >= 1

    # API calls with the pre-suspension token are refused.
    me = client.get("/api/v1/auth/me", headers=headers)
    assert me.status_code == 403
    assert "suspended" in me.json()["detail"]

    # Login is refused.
    login = client.post(
        "/api/v1/auth/login",
        json={"email": reg["admin_email"], "password": REGISTRATION_PASSWORD},
    )
    assert login.status_code == 403
    assert "suspended" in login.json()["detail"]

    # Refresh of the revoked session is refused.
    refresh = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens["refresh_token"]}
    )
    assert refresh.status_code in (401, 403)

    # Reactivation restores access (users sign in again — the revoked
    # refresh token stays revoked).
    resp = client.post(
        f"/api/v1/platform/tenants/{org_id}/reactivate", headers=platform_admin["headers"]
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["is_active"] is True

    login = client.post(
        "/api/v1/auth/login",
        json={"email": reg["admin_email"], "password": REGISTRATION_PASSWORD},
    )
    assert login.status_code == 200, login.text


def test_suspend_unknown_org_404(client, platform_admin):
    resp = client.post(
        f"/api/v1/platform/tenants/{uuid.uuid4()}/suspend", headers=platform_admin["headers"]
    )
    assert resp.status_code == 404


def test_assign_and_cancel_subscription_via_platform(client, platform_admin):
    reg = _register(client, "Phase5 Plan Org")
    org_id = reg["org_id"]

    resp = client.post(
        f"/api/v1/platform/tenants/{org_id}/subscription",
        json={"plan_slug": "professional", "status": "active"},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["plan"] == "professional"
    assert resp.json()["status"] == "active"

    resp = client.post(
        f"/api/v1/platform/tenants/{org_id}/subscription",
        json={"plan_slug": "no-such-plan", "status": "active"},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 400

    resp = client.post(
        f"/api/v1/platform/tenants/{org_id}/subscription/cancel",
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "cancelled"
    assert resp.json()["cancelled_at"] is not None


def test_cancel_without_subscription_is_404(client, platform_admin, org_ids):
    """Cancelling an org that has no subscription is a 404, not a 500.

    Regression: the SECURITY DEFINER function returns a NULL composite,
    which SELECT * FROM f() expands to one all-NULL row — the service
    must treat that as "no subscription".
    """
    resp = client.post(
        f"/api/v1/platform/tenants/{org_ids['acme']}/subscription/cancel",
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 404, resp.text
