"""Phase 6: portal MFA challenge + portal login throttle.

The self-service portal used to reject MFA-enabled users outright
("complete MFA via the main login") and its login had no IP rate limit
or per-account throttle. The portal now mirrors the main login: the
password step returns ``mfa_required`` + a short-lived ``mfa_token``,
and ``POST /portal/auth/mfa`` verifies the TOTP code before minting
the portal session.

Run ONLY via ``bash scripts/run_tests_locked.sh tests/test_phase6_portal_mfa.py``
(shared test DB — never bare pytest while siblings work).
"""

from __future__ import annotations

import uuid

import pytest
from sqlalchemy import select

from app.config import get_settings
from app.database import tenant_session
from app.models.email_portal import PortalSession
from app.services import login_throttle
from tests.factories import TEST_PASSWORD as DEV_PASSWORD

TOM = "tom@acme.example.com"
ALICE = "alice@acme.example.com"


@pytest.fixture()
def throttle_enabled():
    settings = get_settings()
    old = settings.login_throttle_enabled
    settings.login_throttle_enabled = True
    yield
    settings.login_throttle_enabled = old


def _enroll_mfa(client, email: str) -> str:
    """Enrol TOTP MFA for a user via the main login; returns the secret."""
    import pyotp  # noqa: PLC0415 — test-only import, mirrors test_auth.py

    login = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD}).json()
    headers = {"Authorization": f"Bearer {login['access_token']}"}
    enrol = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enrol.status_code == 200, enrol.text
    secret = enrol.json()["secret"]
    verify = client.post(
        "/api/v1/auth/mfa/verify-enrollment", json={"code": pyotp.TOTP(secret).now()}, headers=headers
    )
    assert verify.status_code == 200, verify.text
    assert verify.json()["mfa_enabled"] is True
    return secret


def _disable_mfa(client, email: str, secret: str) -> None:
    import pyotp  # noqa: PLC0415 — test-only import, mirrors test_auth.py

    login = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD}).json()
    assert login["status"] == "mfa_required"
    challenge = client.post(
        "/api/v1/auth/mfa/challenge",
        json={"mfa_token": login["mfa_token"], "code": pyotp.TOTP(secret).now()},
    ).json()
    headers = {"Authorization": f"Bearer {challenge['access_token']}"}
    disable = client.post("/api/v1/auth/mfa/disable", headers=headers)
    assert disable.status_code == 200, disable.text


def _portal_session_count(org_id: str) -> int:
    """PortalSession rows for the org. Callers compare before/after
    counts: other test modules also create portal sessions for Acme."""
    with tenant_session(uuid.UUID(org_id)) as session:
        return len(list(session.execute(select(PortalSession)).scalars()))


def test_portal_mfa_challenge_flow(client, org_ids):
    import pyotp  # noqa: PLC0415 — test-only import, mirrors test_auth.py

    # Alice (org admin) has portal:read, so /portal/me proves the token
    # works end to end; Tom (technician) does not, and would 403 there.
    secret = _enroll_mfa(client, ALICE)
    acme_id = org_ids["acme"]
    before = _portal_session_count(acme_id)
    try:
        # Password step: mfa_required, NO session, NO access token.
        pending = client.post("/api/v1/portal/auth/login", json={"email": ALICE, "password": DEV_PASSWORD})
        assert pending.status_code == 200, pending.text
        assert pending.json()["status"] == "mfa_required"
        assert "access_token" not in pending.json()
        assert _portal_session_count(acme_id) == before

        # Wrong TOTP code is rejected and mints nothing.
        bad = client.post(
            "/api/v1/portal/auth/mfa", json={"mfa_token": pending.json()["mfa_token"], "code": "000000"}
        )
        assert bad.status_code == 401, bad.text
        assert _portal_session_count(acme_id) == before

        # Correct TOTP code mints the portal session.
        good = client.post(
            "/api/v1/portal/auth/mfa",
            json={"mfa_token": pending.json()["mfa_token"], "code": pyotp.TOTP(secret).now()},
        )
        assert good.status_code == 200, good.text
        assert good.json()["status"] == "ok"
        assert good.json()["access_token"]
        assert good.json()["organization_id"] == acme_id
        assert _portal_session_count(acme_id) == before + 1

        # The issued portal token works on portal endpoints.
        me = client.get(
            "/api/v1/portal/me", headers={"Authorization": f"Bearer {good.json()['access_token']}"}
        )
        assert me.status_code == 200, me.text
        assert me.json()["user"]["email"] == ALICE
    finally:
        _disable_mfa(client, ALICE, secret)

    # With MFA disabled again, portal login goes straight through.
    direct = client.post("/api/v1/portal/auth/login", json={"email": ALICE, "password": DEV_PASSWORD})
    assert direct.status_code == 200, direct.text
    assert direct.json()["status"] == "ok"
    assert direct.json()["access_token"]


def test_portal_login_failures_count_toward_throttle(client, throttle_enabled):
    for _ in range(6):
        resp = client.post("/api/v1/portal/auth/login", json={"email": TOM, "password": "wrong-password"})
        assert resp.status_code == 401
    assert login_throttle.failed_attempts(TOM) == 6
    # A successful portal login clears the counter.
    resp = client.post("/api/v1/portal/auth/login", json={"email": TOM, "password": DEV_PASSWORD})
    assert resp.status_code == 200, resp.text
    assert login_throttle.failed_attempts(TOM) == 0


def test_portal_explicit_org_suspended_is_forbidden(client, platform_admin):
    # A freshly provisioned org, so suspending it cannot revoke the
    # session-scoped fixture tokens (suspending Acme would break
    # test_auth's refresh test, which reuses acme_admin's token).
    uniq = uuid.uuid4().hex[:8]
    body = {
        "org_name": f"Portal Suspend Org {uniq}",
        "org_email": f"contact-{uniq}@example.com",
        "industry": "Technology",
        "org_size": "11-50",
        "admin_name": "Portal Admin",
        "admin_email": f"admin-{uniq}@example.com",
        "admin_password": "PortalPass123!",
    }
    provisioned = client.post("/api/v1/platform/tenants", json=body, headers=platform_admin["headers"])
    assert provisioned.status_code == 201, provisioned.text
    org_id = provisioned.json()["organization"]["id"]
    # The provisioned admin must complete the forced password change
    # before any sign-in (Phase 6).
    pending = client.post(
        "/api/v1/auth/login", json={"email": body["admin_email"], "password": body["admin_password"]}
    )
    assert pending.json()["status"] == "password_change_required"
    change = client.post(
        "/api/v1/auth/password-change",
        json={
            "password_change_token": pending.json()["password_change_token"],
            "new_password": "PortalChanged123!@#",
        },
    )
    assert change.status_code == 200, change.text
    suspend = client.post(f"/api/v1/platform/tenants/{org_id}/suspend", headers=platform_admin["headers"])
    assert suspend.status_code == 200, suspend.text
    try:
        # The explicit-org path used to skip the suspension check.
        resp = client.post(
            "/api/v1/portal/auth/login",
            json={
                "email": body["admin_email"],
                "password": "PortalChanged123!@#",
                "organization_id": org_id,
            },
        )
        assert resp.status_code == 403, resp.text
    finally:
        reactivate = client.post(
            f"/api/v1/platform/tenants/{org_id}/reactivate", headers=platform_admin["headers"]
        )
        assert reactivate.status_code == 200, reactivate.text
    # After reactivation the portal login works again.
    resp = client.post(
        "/api/v1/portal/auth/login",
        json={"email": body["admin_email"], "password": "PortalChanged123!@#"},
    )
    assert resp.status_code == 200, resp.text
    assert resp.json()["status"] == "ok"
