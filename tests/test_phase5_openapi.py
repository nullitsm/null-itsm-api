"""Phase 5 — API docs completeness ratchet.

Every /api/v1 operation must carry a summary in the generated OpenAPI
spec (FastAPI derives one from the function name). Description
coverage (docstrings) is pinned at its Phase 5 baseline — 55 of 554 —
so it can only improve; a full docstring sweep of the older routers is
deferred work, recorded in docs/DECISIONS.md.
"""

from __future__ import annotations

import sys

sys.path.insert(0, "scripts")

from check_openapi import openapi_operations

DESCRIPTION_BASELINE = 55


def test_openapi_summaries_complete():
    operations = openapi_operations()
    assert len(operations) >= 554, f"operation count dropped: {len(operations)}"
    missing = [op for op in operations if not op["summary"]]
    assert missing == [], missing


def test_openapi_description_coverage_ratchet():
    operations = openapi_operations()
    documented = [op for op in operations if op["description"]]
    assert len(documented) >= DESCRIPTION_BASELINE, (
        f"description coverage regressed: {len(documented)} < {DESCRIPTION_BASELINE}"
    )
