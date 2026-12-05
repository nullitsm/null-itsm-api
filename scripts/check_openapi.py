#!/usr/bin/env python3
"""Check API documentation completeness (Phase 5).

Two bars:
1. SUMMARY (hard gate): every /api/v1 operation must have a non-empty
   summary in the generated OpenAPI spec. FastAPI auto-derives one from
   the function name, so this fails only if a route is registered in a
   way that suppresses it.
2. DESCRIPTION (ratchet, reported here): the description comes from the
   endpoint's docstring. Most pre-Phase-5 endpoints have none — their
   OpenAPI entries are terse but valid. The pytest ratchet test pins the
   current coverage so it can only improve; a full docstring sweep of
   the older routers is deferred work, not a Phase 5 blocker.

Usage: scripts/check_openapi.py [--json] [--verbose]
Framework routes (/docs, /redoc, /openapi.json) are excluded.
Run from the repo root (uses the venv python).
"""

from __future__ import annotations

import json
import sys

from app.main import app


def openapi_operations() -> list[dict[str, str]]:
    """All /api/v1 operations with their generated summary/description."""
    spec = app.openapi()
    operations: list[dict[str, str]] = []
    for path, methods in spec["paths"].items():
        if not path.startswith("/api/v1"):
            continue
        for method, operation in methods.items():
            operations.append(
                {
                    "method": method.upper(),
                    "path": path,
                    "summary": (operation.get("summary") or "").strip(),
                    "description": (operation.get("description") or "").strip(),
                }
            )
    return operations


def main() -> int:
    operations = openapi_operations()
    missing_summary = [op for op in operations if not op["summary"]]
    missing_description = [op for op in operations if not op["description"]]
    if "--json" in sys.argv:
        print(json.dumps({"operations": len(operations), "missing_summary": missing_summary,
                          "missing_description": missing_description}, indent=2))
    print(f"{len(operations)} /api/v1 operations.")
    print(f"Summaries: {len(operations) - len(missing_summary)}/{len(operations)} present.")
    print(f"Descriptions (docstrings): {len(operations) - len(missing_description)}/{len(operations)} present.")
    if "--verbose" in sys.argv:
        for op in missing_description:
            print(f"  no description: {op['method']:6} {op['path']}")
    if missing_summary:
        print(f"OpenAPI check FAILED: {len(missing_summary)} operations lack a summary:")
        for op in missing_summary:
            print(f"  {op['method']:6} {op['path']}")
        return 1
    print("OpenAPI check passed (summaries complete).")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
