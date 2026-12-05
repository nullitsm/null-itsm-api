"""Phase 5 — operations monitoring: live metrics, alert rules, evaluation.

Metrics are measured live (DB latency, Redis, queue depth, counts) —
never invented. A rule on db_latency_ms with threshold 0 always fires
(latency is positive), which makes the fire/resolve cycle testable
without faking a measurement.
"""

from __future__ import annotations

import uuid


def _create_rule(client, platform_admin, **overrides):
    payload = {
        "name": f"rule-{uuid.uuid4().hex[:8]}",
        "metric": "db_latency_ms",
        "comparison": "gt",
        "threshold": 0,
        "window_minutes": 5,
        "channel": "log",
    }
    payload.update(overrides)
    resp = client.post("/api/v1/ops/alert-rules", json=payload, headers=platform_admin["headers"])
    assert resp.status_code == 201, resp.text
    return resp.json()


def test_metrics_are_live_values(client, platform_admin):
    resp = client.get("/api/v1/ops/metrics", headers=platform_admin["headers"])
    assert resp.status_code == 200, resp.text
    body = resp.json()
    assert body["db_latency_ms"] is not None and body["db_latency_ms"] >= 0
    assert body["redis_latency_ms"] is not None and body["redis_latency_ms"] >= 0
    assert isinstance(body["celery_queue_depth"], int) and body["celery_queue_depth"] >= 0
    assert body["uptime_seconds"] >= 0
    assert body["counts"]["organizations"] >= 2


def test_metrics_reject_org_tokens(client, acme_admin):
    resp = client.get("/api/v1/ops/metrics", headers=acme_admin["headers"])
    assert resp.status_code in (401, 403)


def test_alert_rule_crud(client, platform_admin):
    rule = _create_rule(client, platform_admin, threshold=100)
    rule_id = rule["id"]
    assert rule["metric"] == "db_latency_ms"
    assert rule["enabled"] is True

    listed = client.get("/api/v1/ops/alert-rules", headers=platform_admin["headers"]).json()
    assert any(r["id"] == rule_id for r in listed)

    got = client.get(f"/api/v1/ops/alert-rules/{rule_id}", headers=platform_admin["headers"])
    assert got.status_code == 200 and got.json()["threshold"] == 100

    patched = client.patch(
        f"/api/v1/ops/alert-rules/{rule_id}",
        json={"threshold": 250},
        headers=platform_admin["headers"],
    )
    assert patched.status_code == 200 and patched.json()["threshold"] == 250

    deleted = client.delete(f"/api/v1/ops/alert-rules/{rule_id}", headers=platform_admin["headers"])
    assert deleted.status_code == 204
    assert client.get(f"/api/v1/ops/alert-rules/{rule_id}", headers=platform_admin["headers"]).status_code == 404


def test_alert_rule_unknown_metric_rejected(client, platform_admin):
    resp = client.post(
        "/api/v1/ops/alert-rules",
        json={"name": "bad", "metric": "cpu_percent", "comparison": "gt",
              "threshold": 1, "window_minutes": 5, "channel": "log"},
        headers=platform_admin["headers"],
    )
    assert resp.status_code == 400, resp.text


def test_evaluate_fires_then_resolves(client, platform_admin):
    # db_latency_ms is always > 0, so threshold 0 fires.
    rule = _create_rule(client, platform_admin, threshold=0)
    rule_id = rule["id"]

    evaluated = client.post("/api/v1/ops/evaluate", headers=platform_admin["headers"])
    assert evaluated.status_code == 200, evaluated.text
    result = next(r for r in evaluated.json()["results"] if r["rule_id"] == rule_id)
    assert result["fired"] is True
    assert result["observed"] > 0

    alerts = client.get("/api/v1/ops/alerts", headers=platform_admin["headers"]).json()
    mine = [a for a in alerts if a["rule_id"] == rule_id]
    assert len(mine) == 1 and mine[0]["status"] == "firing"

    # Raise the threshold above any real latency: the alert resolves.
    client.patch(
        f"/api/v1/ops/alert-rules/{rule_id}",
        json={"threshold": 999999},
        headers=platform_admin["headers"],
    )
    evaluated = client.post("/api/v1/ops/evaluate", headers=platform_admin["headers"])
    result = next(r for r in evaluated.json()["results"] if r["rule_id"] == rule_id)
    assert result["fired"] is False  # no longer firing; the alert below is resolved

    alerts = client.get(
        "/api/v1/ops/alerts", params={"status": "resolved"}, headers=platform_admin["headers"]
    ).json()
    assert any(a["rule_id"] == rule_id for a in alerts)


def test_webhook_failure_does_not_break_evaluation(client, platform_admin):
    # A webhook pointing at a closed port must fail best-effort, never
    # crash the evaluation or block other rules.
    rule = _create_rule(
        client, platform_admin, threshold=0, channel="webhook",
        webhook_url="http://127.0.0.1:9/ops-hook",
    )
    evaluated = client.post("/api/v1/ops/evaluate", headers=platform_admin["headers"])
    assert evaluated.status_code == 200, evaluated.text
    result = next(r for r in evaluated.json()["results"] if r["rule_id"] == rule["id"])
    assert result["fired"] is True


def test_ops_tasks_run_directly():
    """The beat tasks are callable functions, not just schedule entries."""
    from app.tasks.ops_tasks import evaluate_ops_alerts, snapshot_usage_monthly

    result = evaluate_ops_alerts.apply().get()
    assert result["evaluated"] >= 0
    snap = snapshot_usage_monthly.apply().get()
    assert snap["orgs"] >= 2
    assert snap["snapshots"] == snap["orgs"]
