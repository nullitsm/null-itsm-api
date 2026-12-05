"""Phase 6 — forced password change for provisioned accounts.

A provisioned administrator (platform-provisioned org admin, or a
platform admin created by another admin) is created with an
admin-chosen password and must change it on first sign-in: login
returns status=password_change_required with a short-lived token that
authorises exactly one POST /password-change call, and no session is
minted until the change is done. Public self-registration is NOT
flagged — the admin chose their own password.
"""

from __future__ import annotations

import hashlib
import secrets
import uuid
from datetime import datetime, timedelta, timezone

import pyotp
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from tests.conftest import TEST_OWNER_URL
from tests.factories import TEST_PASSWORD as DEV_PASSWORD

NEW_PASSWORD = "ChangedPass123!@#"


def _uniq(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}@example.com"


def _provision_org(client, platform_admin, email: str) -> dict:
    resp = client.post(
        "/api/v1/platform/tenants",
        json={
            "org_name": f"Provisioned {_uniq('org')}",
            "org_email": _uniq("org"),
            "admin_name": "Provisioned Admin",
            "admin_email": email,
            "admin_password": DEV_PASSWORD,
        },
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_provisioned_org_admin_must_change_password(client, platform_admin):
    email = _uniq("prov")
    _provision_org(client, platform_admin, email)

    # Login does NOT mint a session: it demands a password change.
    login = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert login.status_code == 200, login.text
    body = login.json()
    assert body["status"] == "password_change_required"
    assert body["password_change_token"]
    assert body["access_token"] is None
    assert body["refresh_token"] is None
    token = body["password_change_token"]

    # The change token is not a session: it cannot call /me.
    me = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {token}"})
    assert me.status_code == 401

    # Change the password, then sign in normally with the new one.
    change = client.post(
        "/api/v1/auth/password-change",
        json={"password_change_token": token, "new_password": NEW_PASSWORD},
    )
    assert change.status_code == 200, change.text
    login2 = client.post("/api/v1/auth/login", json={"email": email, "password": NEW_PASSWORD})
    assert login2.status_code == 200, login2.text
    assert login2.json()["status"] == "ok"
    assert login2.json()["access_token"]

    # The old password no longer works, and the change token is single-use.
    assert client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD}).status_code == 401
    replay = client.post(
        "/api/v1/auth/password-change",
        json={"password_change_token": token, "new_password": "ReplayPass123!@#"},
    )
    assert replay.status_code == 400


def test_platform_admin_created_by_directory_must_change_password(client, platform_admin):
    email = _uniq("plat")
    created = client.post(
        "/api/v1/platform/admins",
        json={"email": email, "full_name": "Test Platform User", "password": DEV_PASSWORD},
        headers=platform_admin["headers"],
    )
    assert created.status_code == 201, created.text

    login = client.post("/api/v1/platform/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert login.status_code == 200, login.text
    body = login.json()
    assert body["status"] == "password_change_required"
    assert body["password_change_token"]
    assert body["access_token"] is None
    token = body["password_change_token"]

    change = client.post(
        "/api/v1/platform/auth/password-change",
        json={"password_change_token": token, "new_password": NEW_PASSWORD},
    )
    assert change.status_code == 200, change.text
    login2 = client.post("/api/v1/platform/auth/login", json={"email": email, "password": NEW_PASSWORD})
    assert login2.status_code == 200, login2.text
    assert login2.json()["status"] == "ok"

    replay = client.post(
        "/api/v1/platform/auth/password-change",
        json={"password_change_token": token, "new_password": "ReplayPass123!@#"},
    )
    assert replay.status_code == 400


def test_public_registration_does_not_require_change(client):
    email = _uniq("selfreg")
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "org_name": f"Self Reg {_uniq('org')}",
            "org_email": _uniq("org"),
            "admin_name": "Self Registered",
            "admin_email": email,
            "password": DEV_PASSWORD,
        },
    )
    assert resp.status_code == 201, resp.text
    login = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert login.status_code == 200, login.text
    assert login.json()["status"] == "ok"


def test_mfa_user_with_flag_changes_after_challenge(client):
    """A flagged user WITH MFA must complete the second factor first,
    then change the password — neither step alone mints a session."""
    from app.database import set_rls_context
    from app.models.platform import Membership, Organization, User
    from app.security import hash_password, new_totp_secret

    email = _uniq("mfaflag")
    secret = new_totp_secret()
    engine = create_engine(TEST_OWNER_URL)
    session = sessionmaker(bind=engine)()
    try:
        org = session.query(Organization).filter(Organization.slug == "acme").one()
        user_id = uuid.uuid4()
        set_rls_context(session, org.id, user_id)
        user = User(
            id=user_id,
            email=email,
            full_name="MFA Flagged",
            password_hash=hash_password(DEV_PASSWORD),
            email_verified=True,
            mfa_enabled=True,
            mfa_secret=secret,
            must_change_password=True,
        )
        session.add(user)
        session.flush()
        session.add(Membership(organization_id=org.id, user_id=user.id, status="active"))
        session.commit()
    finally:
        session.close()

    login = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert login.status_code == 200, login.text
    body = login.json()
    assert body["status"] == "mfa_required"
    assert body["password_change_token"] is None
    assert body["access_token"] is None

    challenge = client.post(
        "/api/v1/auth/mfa/challenge",
        json={"mfa_token": body["mfa_token"], "code": pyotp.TOTP(secret).now()},
    )
    assert challenge.status_code == 200, challenge.text
    body2 = challenge.json()
    assert body2["status"] == "password_change_required"
    assert body2["password_change_token"]
    assert body2["access_token"] is None

    change = client.post(
        "/api/v1/auth/password-change",
        json={"password_change_token": body2["password_change_token"], "new_password": NEW_PASSWORD},
    )
    assert change.status_code == 200, change.text
    # MFA is still enabled after the change: login challenges again,
    # and this time the challenge completes the sign-in.
    login2 = client.post("/api/v1/auth/login", json={"email": email, "password": NEW_PASSWORD})
    assert login2.json()["status"] == "mfa_required"
    challenge2 = client.post(
        "/api/v1/auth/mfa/challenge",
        json={"mfa_token": login2.json()["mfa_token"], "code": pyotp.TOTP(secret).now()},
    )
    assert challenge2.status_code == 200, challenge2.text
    assert challenge2.json()["status"] == "ok"


def test_password_reset_clears_flag(client, platform_admin):
    """A user who resets their own password has chosen it themselves,
    so any outstanding change requirement is satisfied."""
    from app.database import set_rls_context
    from app.models.auth import PasswordReset
    from app.models.platform import User

    email = _uniq("resetflag")
    _provision_org(client, platform_admin, email)
    # The provisioned admin is flagged; give them a reset row directly
    # (the reset email itself is not observable in the test harness).
    token = secrets.token_urlsafe(32)
    engine = create_engine(TEST_OWNER_URL)
    session = sessionmaker(bind=engine)()
    try:
        user = session.query(User).filter(User.email == email).one()
        set_rls_context(session, None, user.id)
        session.add(
            PasswordReset(
                user_id=user.id,
                token_hash=hashlib.sha256(token.encode()).hexdigest(),
                expires_at=datetime.now(timezone.utc) + timedelta(minutes=60),
            )
        )
        session.commit()
    finally:
        session.close()

    confirm = client.post(
        "/api/v1/auth/password-reset/confirm",
        json={"token": token, "new_password": NEW_PASSWORD},
    )
    assert confirm.status_code == 200, confirm.text
    login = client.post("/api/v1/auth/login", json={"email": email, "password": NEW_PASSWORD})
    assert login.status_code == 200, login.text
    assert login.json()["status"] == "ok"
