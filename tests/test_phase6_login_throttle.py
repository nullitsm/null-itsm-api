"""Phase 6 — per-account login throttling + refresh-token reuse detection.

The throttle counts failed logins per email in Redis and applies a
progressive delay (2s doubling, capped at 30s) after 5 free failures.
Reuse detection: a ROTATED refresh token presented again past the
10s grace window is treated as theft and revokes the whole session
family; inside the window it is a concurrent client retry (plain
401); a logged-out token never revokes the family.
"""

from __future__ import annotations

import time
import uuid

import pytest
from sqlalchemy import create_engine, text

from app.config import get_settings
from app.security import hash_token
from app.services import login_throttle
from tests.conftest import TEST_OWNER_URL
from tests.factories import TEST_PASSWORD as DEV_PASSWORD


@pytest.fixture()
def throttle_enabled():
    """Enable the per-account throttle for one test (conftest disables
    it suite-wide). Restores the flag afterwards."""
    settings = get_settings()
    old = settings.login_throttle_enabled
    settings.login_throttle_enabled = True
    try:
        yield
    finally:
        settings.login_throttle_enabled = old


def _uniq(prefix: str) -> str:
    return f"{prefix}-{uuid.uuid4().hex[:8]}@example.com"


# --- Delay schedule (pure unit tests) ---------------------------------------


def test_delay_schedule():
    assert login_throttle.delay_for_failures(0) == 0
    assert login_throttle.delay_for_failures(5) == 0
    assert login_throttle.delay_for_failures(6) == 2
    assert login_throttle.delay_for_failures(7) == 4
    assert login_throttle.delay_for_failures(8) == 8
    assert login_throttle.delay_for_failures(9) == 16
    assert login_throttle.delay_for_failures(10) == 30  # capped
    assert login_throttle.delay_for_failures(50) == 30  # capped


def test_failed_login_count_and_clear(throttle_enabled):
    email = _uniq("throttle")
    assert login_throttle.failed_attempts(email) == 0
    assert login_throttle.record_failed_login(email) == 1
    assert login_throttle.record_failed_login(email) == 2
    assert login_throttle.failed_attempts(email) == 2
    login_throttle.clear_failed_logins(email)
    assert login_throttle.failed_attempts(email) == 0


# --- Throttle through the login endpoint ------------------------------------


def test_login_applies_progressive_delay(client, throttle_enabled):
    email = _uniq("unknown")
    for _ in range(6):
        resp = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password"})
        assert resp.status_code == 401
    assert login_throttle.failed_attempts(email) == 6
    # The 7th attempt pays the 2s delay (6 failures -> delay_for(6) == 2).
    start = time.monotonic()
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password"})
    assert resp.status_code == 401
    assert time.monotonic() - start >= 1.5


def test_successful_login_clears_throttle_counter(client, throttle_enabled):
    email = "alice@acme.example.com"
    for _ in range(6):
        resp = client.post("/api/v1/auth/login", json={"email": email, "password": "wrong-password"})
        assert resp.status_code == 401
    assert login_throttle.failed_attempts(email) == 6
    # A correct password still signs in (delay, not lockout) and clears.
    resp = client.post("/api/v1/auth/login", json={"email": email, "password": DEV_PASSWORD})
    assert resp.status_code == 200, resp.text
    assert login_throttle.failed_attempts(email) == 0


# --- Refresh-token reuse ------------------------------------------------------


def _backdate_revocation(table: str, token_hash: str, seconds: int) -> None:
    engine = create_engine(TEST_OWNER_URL)
    with engine.begin() as conn:
        conn.execute(
            text(f"UPDATE {table} SET revoked_at = now() - interval '{seconds} seconds' WHERE refresh_token_hash = :h"),
            {"h": token_hash},
        )


def _session_reason(table: str, token_hash: str) -> str | None:
    engine = create_engine(TEST_OWNER_URL)
    with engine.connect() as conn:
        return conn.execute(
            text(f"SELECT revoked_reason FROM {table} WHERE refresh_token_hash = :h"),
            {"h": token_hash},
        ).scalar_one_or_none()


def test_refresh_reuse_within_grace_is_plain_rejection(client):
    # Log in fresh: the session-scoped fixture token may already have
    # been rotated by an earlier test (refresh tokens are single-use).
    login = client.post(
        "/api/v1/auth/login", json={"email": "alice@acme.example.com", "password": DEV_PASSWORD}
    ).json()
    old_refresh = login["refresh_token"]
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert resp.status_code == 200, resp.text
    new_refresh = resp.json()["refresh_token"]
    assert _session_reason("sessions", hash_token(old_refresh)) == "rotated"
    # Presenting the rotated token immediately (inside the 10s grace
    # window) is a concurrent retry: 401, family untouched.
    resp2 = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert resp2.status_code == 401
    resp3 = client.post("/api/v1/auth/refresh", json={"refresh_token": new_refresh})
    assert resp3.status_code == 200, resp3.text


def test_refresh_reuse_after_grace_revokes_family(client):
    login = client.post(
        "/api/v1/auth/login", json={"email": "alice@acme.example.com", "password": DEV_PASSWORD}
    ).json()
    old_refresh = login["refresh_token"]
    resp = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert resp.status_code == 200, resp.text
    new_refresh = resp.json()["refresh_token"]
    # Age the rotation past the grace window, then present the old token.
    _backdate_revocation("sessions", hash_token(old_refresh), seconds=60)
    resp2 = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
    assert resp2.status_code == 401
    # The thief's live session (the new token) is dead too.
    resp3 = client.post("/api/v1/auth/refresh", json={"refresh_token": new_refresh})
    assert resp3.status_code == 401


def test_logged_out_token_replay_does_not_revoke_family(client):
    login1 = client.post(
        "/api/v1/auth/login", json={"email": "alice@acme.example.com", "password": DEV_PASSWORD}
    ).json()
    login2 = client.post(
        "/api/v1/auth/login", json={"email": "alice@acme.example.com", "password": DEV_PASSWORD}
    ).json()
    headers1 = {"Authorization": f"Bearer {login1['access_token']}"}
    resp = client.post("/api/v1/auth/logout", json={"refresh_token": login1["refresh_token"]}, headers=headers1)
    assert resp.status_code == 200, resp.text
    assert _session_reason("sessions", hash_token(login1["refresh_token"])) == "logged_out"
    # Replaying the logged-out token is a plain 401; the other device's
    # session survives.
    resp2 = client.post("/api/v1/auth/refresh", json={"refresh_token": login1["refresh_token"]})
    assert resp2.status_code == 401
    resp3 = client.post("/api/v1/auth/refresh", json={"refresh_token": login2["refresh_token"]})
    assert resp3.status_code == 200, resp3.text


def test_platform_refresh_reuse_after_grace_revokes_family(client):
    # Log in fresh: the session-scoped fixture token may already have
    # been rotated by an earlier test (refresh tokens are single-use).
    login = client.post(
        "/api/v1/platform/auth/login",
        json={"email": "platform@null.example.com", "password": DEV_PASSWORD},
    ).json()
    old_refresh = login["refresh_token"]
    resp = client.post("/api/v1/platform/auth/refresh", json={"refresh_token": old_refresh})
    assert resp.status_code == 200, resp.text
    new_refresh = resp.json()["refresh_token"]
    _backdate_revocation("platform_sessions", hash_token(old_refresh), seconds=60)
    resp2 = client.post("/api/v1/platform/auth/refresh", json={"refresh_token": old_refresh})
    assert resp2.status_code == 401
    resp3 = client.post("/api/v1/platform/auth/refresh", json={"refresh_token": new_refresh})
    assert resp3.status_code == 401
