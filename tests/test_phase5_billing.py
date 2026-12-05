"""Phase 5 — billing architecture only.

No provider is configured, so every money-moving endpoint is an
honest 501. The org billing view says so explicitly; the platform
registry lists the providers and their real status.
"""

from __future__ import annotations

import uuid

from tests.test_registration import _register


def test_org_billing_view_reports_unconfigured(client, acme_admin, org_ids):
    resp = client.get(
        f"/api/v1/organizations/{org_ids['acme']}/billing", headers=acme_admin["headers"]
    )
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["billing_configured"] is False
    assert "No billing provider is configured" in body["note"]
    providers = {p["name"]: p for p in body["providers"]}
    assert providers["none"]["status"] == "configured"
    assert providers["stripe"]["status"] == "not_configured"


def test_org_billing_view_shows_trial_subscription(client):
    reg = _register(client, "Phase5 Billing Org")
    resp = client.get(
        f"/api/v1/organizations/{reg['org_id']}/billing", headers=reg["headers"]
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["subscription"]["plan"] == "starter"
    assert resp.json()["subscription"]["status"] == "trialing"


def test_org_cannot_read_other_org_billing(client, acme_admin, org_ids):
    resp = client.get(
        f"/api/v1/organizations/{org_ids['globex']}/billing", headers=acme_admin["headers"]
    )
    assert resp.status_code == 403


def test_platform_billing_providers(client, platform_admin):
    resp = client.get("/api/v1/platform/billing/providers", headers=platform_admin["headers"])
    assert resp.status_code == 200, resp.text
    providers = {p["name"]: p for p in resp.json()}
    assert providers["none"]["status"] == "configured"
    assert "subscriptions" in providers["stripe"]["capabilities"]
    # No secrets are ever exposed in the registry.
    assert all("secret" not in str(p.get("config") or {}) for p in resp.json())


def test_configure_none_ok_stripe_501(client, platform_admin):
    resp = client.post(
        "/api/v1/platform/billing/providers/none/configure",
        json={"config": {"note": "no provider"}},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["name"] == "none"

    resp = client.post(
        "/api/v1/platform/billing/providers/stripe/configure",
        json={"config": {}},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 501, resp.text
    assert "Billing provider 'stripe' is not configured" in resp.json()["detail"]

    resp = client.post(
        "/api/v1/platform/billing/providers/unknown/configure",
        json={"config": {}},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 404


def test_checkout_and_invoice_are_501(client, platform_admin, org_ids):
    resp = client.post(
        "/api/v1/platform/billing/checkout",
        json={"organization_id": org_ids["acme"], "plan_slug": "professional"},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 501, resp.text
    assert "No billing provider is configured" in resp.json()["detail"]

    resp = client.post(
        "/api/v1/platform/billing/invoices",
        params={"org_id": org_ids["acme"]},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 501, resp.text


def test_usage_feed_platform_only(client, platform_admin, acme_admin, org_ids):
    resp = client.get(
        f"/api/v1/platform/billing/usage-feed/{org_ids['acme']}",
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 200, resp.text
    assert isinstance(resp.json(), list)

    # An org token on a platform endpoint is refused.
    resp = client.get(
        f"/api/v1/platform/billing/usage-feed/{org_ids['acme']}",
        headers=acme_admin["headers"],
    )
    assert resp.status_code in (401, 403)

    # Unknown org is a 404, not a leak.
    resp = client.get(
        f"/api/v1/platform/billing/usage-feed/{uuid.uuid4()}",
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 404
