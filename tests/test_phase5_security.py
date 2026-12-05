"""Phase 5 — security headers + rate limiting.

Headers are asserted on live responses. Rate limits are asserted
behaviorally: the registration endpoint allows 5/minute, so the 6th
rapid registration from the same client is a 429. The limiter is
re-disabled in a finally block — the rest of the suite runs with it
off (see tests/conftest.py).
"""

from __future__ import annotations

import uuid

from app.main import limiter


def test_security_headers_present(client):
    resp = client.get("/health")
    assert resp.status_code == 200
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["x-frame-options"] == "DENY"
    assert resp.headers["referrer-policy"] == "same-origin"
    assert resp.headers["permissions-policy"] == "camera=(), microphone=(), geolocation=()"
    # HSTS is production-only: the test env runs plain HTTP.
    assert "strict-transport-security" not in resp.headers


def test_default_rate_limit_configured():
    """The shared limiter carries a 2000/hour default (code-level check;
    exercising 2000 requests behaviorally is not a useful test)."""
    with open("app/rate_limit.py") as handle:
        source = handle.read()
    assert 'default_limits=["2000/hour"]' in source


def test_registration_rate_limit_enforced_live(client):
    limiter.enabled = True
    try:
        statuses = []
        for i in range(6):
            payload = {
                "org_name": f"Rate Limit Org {i}",
                "org_email": f"contact-{uuid.uuid4().hex[:8]}@example.com",
                "industry": "Technology",
                "org_size": "1-10",
                "admin_name": "Test Admin",
                "admin_email": f"admin-{uuid.uuid4().hex[:8]}@example.com",
                "password": "TestPass123!",
            }
            resp = client.post("/api/v1/auth/register", json=payload)
            statuses.append(resp.status_code)
        assert statuses[:5] == [201] * 5, statuses
        assert statuses[5] == 429, statuses
    finally:
        limiter.enabled = False


def test_invite_endpoints_carry_rate_limits():
    """Both invitation send endpoints are decorated at 10/minute."""
    with open("app/routers/organizations.py") as handle:
        org_source = handle.read()
    with open("app/routers/platform.py") as handle:
        platform_source = handle.read()
    assert '@limiter.limit("10/minute")' in org_source
    assert '@limiter.limit("10/minute")' in platform_source
    with open("app/routers/auth.py") as handle:
        auth_source = handle.read()
    assert '@limiter.limit("5/minute")' in auth_source  # registration + password reset
