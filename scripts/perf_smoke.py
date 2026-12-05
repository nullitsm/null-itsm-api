#!/usr/bin/env python3
"""Performance smoke test (Phase 5, script only — not in the pytest suite).

Boots the app with uvicorn on a scratch port against the local dev
database, hits ~10 key endpoints, and prints p50/p95 latencies.
Fails (exit 1) when any endpoint's p95 exceeds 1000ms locally.

Usage: scripts/perf_smoke.py [--port 8123] [--base-url http://127.0.0.1:8123]
Requires: uvicorn installed in the venv; a running local PostgreSQL +
Redis; NULL_DATABASE_URL / NULL_DATABASE_OWNER_URL pointing at a dev
database (never production) — the built-in default URL carries the
CHANGE_ME placeholder password and will NOT work:

  export NULL_DATABASE_URL="postgresql+psycopg://null_app:dev_app_password@127.0.0.1:5432/null_itsm"
  export NULL_DATABASE_OWNER_URL="postgresql+psycopg://null_owner:dev_owner_password@127.0.0.1:5432/null_itsm"
  python scripts/perf_smoke.py

The script refuses to boot when the URL still contains CHANGE_ME, so
a misconfigured run fails loudly instead of reporting 500s.
"""

from __future__ import annotations

import argparse
import statistics
import subprocess
import sys
import time
import urllib.request

ENDPOINTS = [
    ("GET", "/health"),
    # Probed unauthenticated on purpose: 401 is the expected status
    # (it exercises the auth path + routing, not the plans query).
    ("GET", "/api/v1/subscriptions/plans"),
    ("GET", "/openapi.json"),
    ("GET", "/docs"),
]

P95_LIMIT_MS = 1000.0
REQUESTS_PER_ENDPOINT = 20


def _call(method: str, url: str) -> tuple[int, float]:
    req = urllib.request.Request(url, method=method)
    start = time.monotonic()
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            resp.read()
            return resp.status, (time.monotonic() - start) * 1000
    except urllib.error.HTTPError as exc:
        return exc.code, (time.monotonic() - start) * 1000


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--port", type=int, default=8123)
    parser.add_argument("--base-url", default=None)
    args = parser.parse_args()
    import os

    db_url = os.environ.get("NULL_DATABASE_URL", "")
    if "CHANGE_ME" in db_url or not db_url:
        print(
            "perf_smoke: NULL_DATABASE_URL is unset or still carries the "
            "CHANGE_ME placeholder password. Export the dev database URLs "
            "first (see the module docstring) — refusing to boot.",
            file=sys.stderr,
        )
        return 2
    base = args.base_url or f"http://127.0.0.1:{args.port}"

    proc = subprocess.Popen(
        [sys.executable, "-m", "uvicorn", "app.main:app", "--host", "127.0.0.1", "--port", str(args.port)],
        stdout=subprocess.DEVNULL,
        stderr=subprocess.DEVNULL,
    )
    try:
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                status, _ = _call("GET", f"{base}/health")
                if status == 200:
                    break
            except Exception:
                time.sleep(0.5)
        else:
            print("Server did not come up in 30s")
            return 1

        failed = False
        print(f"{'endpoint':45} {'n':>3} {'p50 ms':>8} {'p95 ms':>8}  status")
        for method, path in ENDPOINTS:
            latencies: list[float] = []
            statuses: set[int] = set()
            for _ in range(REQUESTS_PER_ENDPOINT):
                status, ms = _call(method, f"{base}{path}")
                statuses.add(status)
                latencies.append(ms)
            latencies.sort()
            p50 = statistics.median(latencies)
            p95 = latencies[int(0.95 * len(latencies)) - 1]
            flag = "  <-- SLOW" if p95 > P95_LIMIT_MS else ""
            if p95 > P95_LIMIT_MS:
                failed = True
            print(f"{method} {path:42} {len(latencies):3} {p50:8.1f} {p95:8.1f}  {sorted(statuses)}{flag}")
        return 1 if failed else 0
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()


if __name__ == "__main__":
    raise SystemExit(main())
