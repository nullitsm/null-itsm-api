"""Phase 5 — subscriptions, entitlements, limits, usage metering.

The plan catalog is seeded; registration assigns a 14-day starter
trial; usage is metered live (seats, endpoints, tickets, storage);
limits deny with a machine-readable 403. Orgs with no subscription
(dev/factory orgs) are unlimited by design.
"""

from __future__ import annotations

import base64
import uuid

from sqlalchemy import create_engine, text

from tests.conftest import TEST_OWNER_URL, TEST_PASSWORD
from tests.test_agents_endpoints import _enroll, _make_enrollment_token
from tests.test_registration import _invite, _register

PASSWORD = TEST_PASSWORD


def _insert_tiny_plan() -> str:
    """A plan with limits of 1 seat / 1 endpoint / 2 tickets / 1 MB.

    The catalog is seeded and has no create endpoint by design; tests
    insert a row directly (owner session), like the factories do.
    """
    slug = f"test-tiny-{uuid.uuid4().hex[:8]}"
    engine = create_engine(TEST_OWNER_URL)
    with engine.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO subscription_plans "
                "(id, slug, name, description, seats_limit, endpoints_limit, "
                " tickets_per_month_limit, storage_mb_limit, features, "
                " price_cents, currency, billing_interval, is_active, sort_order) "
                "VALUES (gen_random_uuid(), :slug, 'Tiny', 'test plan', 1, 1, 2, 1, "
                " '{}'::jsonb, 0, 'USD', 'monthly', true, 99)"
            ),
            {"slug": slug},
        )
    return slug


def _assign_plan(client, platform_admin, org_id: str, slug: str):
    resp = client.post(
        f"/api/v1/platform/tenants/{org_id}/subscription",
        json={"plan_slug": slug, "status": "active"},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 200, resp.text
    return resp.json()


def _make_ticket(client, headers):
    resp = client.post(
        "/api/v1/tickets",
        json={"title": "Printer down", "description": "3rd floor", "priority": "high", "category": "Hardware"},
        headers=headers,
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


class _FakeStorageClient:
    def __init__(self):
        self.puts = []

    def put_object(self, **kwargs):
        self.puts.append(kwargs)


class _FakeStorage:
    configured = True
    bucket = "test-bucket"

    def __init__(self):
        self._client = _FakeStorageClient()


# --- Plan catalog ------------------------------------------------------------


def test_plans_listed(client, acme_admin):
    resp = client.get("/api/v1/subscriptions/plans", headers=acme_admin["headers"])
    assert resp.status_code == 200, resp.text
    plans = {p["slug"]: p for p in resp.json()}
    assert {"starter", "professional", "enterprise"} <= set(plans)
    starter = plans["starter"]
    assert starter["seats_limit"] == 25
    assert starter["endpoints_limit"] == 100
    assert starter["tickets_per_month_limit"] == 1000
    assert starter["price_cents"] == 0
    assert plans["enterprise"]["seats_limit"] is None  # unlimited
    assert plans["enterprise"]["price_cents"] is None  # contact sales


# --- Trial at registration + live usage ---------------------------------------


def test_registration_assigns_starter_trial(client):
    reg = _register(client, "Phase5 Trial Org")
    usage = client.get(
        f"/api/v1/subscriptions/organizations/{reg['org_id']}/usage", headers=reg["headers"]
    )
    assert usage.status_code == 200, usage.text
    body = usage.json()
    assert body["plan"] == "starter"
    assert body["status"] == "trialing"
    assert body["trial_ends_at"] is not None
    assert body["usage"]["seats"] == 1  # the admin
    assert body["limits"]["seats"] == 25
    assert body["remaining"]["seats"] == 24
    assert body["over_limit"]["seats"] is False


def test_usage_counts_live(client):
    reg = _register(client, "Phase5 Usage Org")
    org_id = reg["org_id"]
    _make_ticket(client, reg["headers"])
    _invite(client, reg, f"tech-{uuid.uuid4().hex[:8]}@example.com")
    usage = client.get(f"/api/v1/subscriptions/organizations/{org_id}/usage", headers=reg["headers"]).json()
    assert usage["usage"]["tickets"] == 1
    assert usage["usage"]["seats"] == 2  # admin + pending invitation
    assert usage["usage"]["endpoints"] == 0
    assert usage["usage"]["storage_mb"] == 0

    events = client.get(
        f"/api/v1/subscriptions/organizations/{org_id}/usage/events", headers=reg["headers"]
    ).json()
    dims = {(e["dimension"], e["delta"]) for e in events}
    assert ("tickets", 1) in dims
    assert ("seats", 1) in dims


def test_no_subscription_org_is_unlimited(client, acme_admin, org_ids):
    """Factory orgs have no subscription row: no limits apply."""
    usage = client.get(
        f"/api/v1/subscriptions/organizations/{org_ids['acme']}/usage", headers=acme_admin["headers"]
    )
    assert usage.status_code == 200, usage.text
    body = usage.json()
    assert body["plan"] is None
    assert body["status"] is None
    assert body["limits"] == {"seats": None, "endpoints": None, "tickets": None, "storage_mb": None}
    assert all(v is False for v in body["over_limit"].values())


def test_org_cannot_read_other_org_usage(client, acme_admin, org_ids):
    resp = client.get(
        f"/api/v1/subscriptions/organizations/{org_ids['globex']}/usage", headers=acme_admin["headers"]
    )
    assert resp.status_code == 403


# --- Limit enforcement --------------------------------------------------------


def test_limit_enforcement_403_with_detail(client, platform_admin):
    reg = _register(client, "Phase5 Tiny Org")
    org_id = reg["org_id"]
    slug = _insert_tiny_plan()
    _assign_plan(client, platform_admin, org_id, slug)

    # Seats: admin (1) is the whole plan — one more invite is denied.
    resp = client.post(
        f"/api/v1/organizations/{org_id}/invitations",
        json={"email": f"extra-{uuid.uuid4().hex[:8]}@example.com", "role_ids": [],
              "full_name": "Extra Tech", "department": "Service Desk", "team": "Tier 1"},
        headers=reg["headers"],
    )
    assert resp.status_code == 403, resp.text
    detail = resp.json()["detail"]
    assert detail["code"] == "limit_exceeded"
    assert detail["dimension"] == "seats"
    assert detail["limit"] == 1
    assert detail["current"] == 1

    # Tickets: 2 fit, the 3rd is denied.
    _make_ticket(client, reg["headers"])
    _make_ticket(client, reg["headers"])
    resp = client.post(
        "/api/v1/tickets",
        json={"title": "Third", "description": "over cap", "priority": "low", "category": "Hardware"},
        headers=reg["headers"],
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["dimension"] == "tickets"

    # Endpoints: 1 enrolls, the 2nd is denied.
    token = _make_enrollment_token(client, reg["headers"])
    _enroll(client, token["token"], f"tiny-{uuid.uuid4().hex[:8]}")
    token2 = _make_enrollment_token(client, reg["headers"])
    resp = client.post(
        "/api/v1/agents/enroll",
        json={"enrollment_token": token2["token"],
              "device": {"hostname": f"tiny-{uuid.uuid4().hex[:8]}", "os": "macOS",
                         "os_version": "26.6.2", "arch": "arm64"}},
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["dimension"] == "endpoints"


def test_storage_limit_enforced(client, platform_admin, monkeypatch):
    reg = _register(client, "Phase5 Storage Org")
    org_id = reg["org_id"]
    slug = _insert_tiny_plan()
    _assign_plan(client, platform_admin, org_id, slug)
    ticket = _make_ticket(client, reg["headers"])

    monkeypatch.setattr("app.routers.tickets.get_storage", lambda: _FakeStorage())
    big = base64.b64encode(b"x" * (2 * 1024 * 1024)).decode()
    resp = client.post(
        f"/api/v1/tickets/{ticket['id']}/attachments",
        json={"filename": "big.bin", "content_type": "application/octet-stream", "content_base64": big},
        headers=reg["headers"],
    )
    assert resp.status_code == 403, resp.text
    assert resp.json()["detail"]["dimension"] == "storage_mb"


# --- Snapshots -----------------------------------------------------------------


def test_usage_snapshot_upsert(client):
    reg = _register(client, "Phase5 Snapshot Org")
    org_id = reg["org_id"]
    _make_ticket(client, reg["headers"])
    first = client.post(
        f"/api/v1/subscriptions/organizations/{org_id}/usage/snapshot", headers=reg["headers"]
    )
    assert first.status_code == 200, first.text
    assert first.json()["tickets"] == 1
    second = client.post(
        f"/api/v1/subscriptions/organizations/{org_id}/usage/snapshot", headers=reg["headers"]
    )
    assert second.status_code == 200, second.text
    history = client.get(
        f"/api/v1/subscriptions/organizations/{org_id}/usage/history", headers=reg["headers"]
    ).json()
    assert len(history) == 1  # upsert, not a duplicate row
    assert history[0]["tickets"] == 1
