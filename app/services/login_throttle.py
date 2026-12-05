"""Per-account failed-login throttling (Phase 6).

The IP rate limit (10/min on /login) stops distributed guessing, but
it does nothing against a slow, targeted attack on ONE account from a
rotating set of IPs: each attempt comes from a fresh address and the
limit never trips. This module adds a per-account counter in Redis
with progressive delays — the account itself gets slower to attack,
wherever the attempts come from.

Design decisions (see docs/DECISIONS.md):
- Delays, not lockout. A lockout lets anyone deny a victim their
  account by failing logins with the victim's email; a delay only
  costs the attacker time. The delay applies to the ATTEMPT, so the
  legitimate user waits a few seconds too — acceptable, and the
  counter clears on a successful login.
- Failures are counted per email address (SHA-256 of the normalised
  email — the key never contains the address itself), including
  unknown emails, so the throttle cannot be used to probe whether an
  account exists.
- The counter lives in a rolling 15-minute window and resets on
  success. After 5 free failures the delay doubles per failure
  (2s, 4s, 8s, 16s) and caps at 30s.
- Redis is required for the counter. If Redis is unreachable the
  throttle fails OPEN (logs a warning, no delay) — a Redis outage
  must not lock everyone out of signing in. The IP rate limit still
  applies in that case.
"""

from __future__ import annotations

import hashlib
import logging
import time

import redis as redis_lib

from app.config import get_settings

logger = logging.getLogger("null.api")

FREE_FAILURES = 5
WINDOW_SECONDS = 900  # 15 minutes
BASE_DELAY_SECONDS = 2.0
MAX_DELAY_SECONDS = 30.0

_client: redis_lib.Redis | None = None


def _redis() -> redis_lib.Redis:
    global _client
    if _client is None:
        _client = redis_lib.Redis.from_url(get_settings().redis_url, decode_responses=True)
    return _client


def _key(email: str) -> str:
    digest = hashlib.sha256(email.strip().lower().encode("utf-8")).hexdigest()
    return f"null:login-throttle:{digest}"


def delay_for_failures(failures: int) -> float:
    """Progressive delay for a failure count: 0 through the free
    threshold, then 2s doubling per failure, capped at 30s."""
    if failures <= FREE_FAILURES:
        return 0.0
    return min(BASE_DELAY_SECONDS * (2 ** (failures - FREE_FAILURES - 1)), MAX_DELAY_SECONDS)


def failed_attempts(email: str, *, client: redis_lib.Redis | None = None) -> int:
    try:
        count = (client or _redis()).get(_key(email))
    except Exception as exc:  # Redis down: fail open (see module docstring).
        logger.warning("login throttle unavailable (Redis): %s", exc)
        return 0
    return int(count) if count is not None else 0


def record_failed_login(email: str, *, client: redis_lib.Redis | None = None) -> int:
    """Count one failed login for this email. Returns the new count.

    No-op when throttling is disabled: a disabled throttle must not
    accumulate a counter that would penalise the user the moment it is
    re-enabled.
    """
    if not get_settings().login_throttle_enabled:
        return 0
    try:
        conn = client or _redis()
        count = int(conn.incr(_key(email)))
        if count == 1:
            conn.expire(_key(email), WINDOW_SECONDS)
        return count
    except Exception as exc:  # Redis down: fail open.
        logger.warning("login throttle unavailable (Redis): %s", exc)
        return 0


def clear_failed_logins(email: str, *, client: redis_lib.Redis | None = None) -> None:
    try:
        (client or _redis()).delete(_key(email))
    except Exception as exc:  # Redis down: nothing to clear.
        logger.warning("login throttle unavailable (Redis): %s", exc)


def throttle_before_login(email: str, *, client: redis_lib.Redis | None = None) -> None:
    """Sleep the progressive delay for this account, if any. Called at
    the top of the login path, BEFORE the password check, so the
    attacker pays the delay without learning whether the account
    exists. No-op when throttling is disabled or the failure count is
    below the free threshold."""
    if not get_settings().login_throttle_enabled:
        return
    delay = delay_for_failures(failed_attempts(email, client=client))
    if delay > 0:
        logger.info("login throttled: delaying %.0fs for repeated failures", delay)
        time.sleep(delay)
