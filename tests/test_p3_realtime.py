from __future__ import annotations

import json
from datetime import timedelta
from types import SimpleNamespace

from fastapi.testclient import TestClient

from aiops.ai.dsh_pi_sdk import DshPiSdkClient
from aiops.security import isoformat_z, utcnow

from conftest import TEST_API_TOKEN, create_incident, transition


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TEST_API_TOKEN}"}


def _register(client: TestClient, machine_id: str) -> None:
    response = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "name": machine_id,
            "address": f"{machine_id}.example.invalid",
            "transport": "local",
        },
        headers=_headers(),
    )
    assert response.status_code == 200, response.text


def test_job_logs_flow_and_incident_job_log_index(
    client: TestClient, auth_headers: dict[str, str]
):
    _register(client, "log-node")
    response = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "payments",
            "target": "log-node",
            "machine_id": "log-node",
            "severity": "high",
            "fingerprint": "fp-log-flow-1",
            "alert": {"alert_name": "HighErrorRate", "labels": {}},
            "occurred_at": isoformat_z(utcnow() - timedelta(seconds=25)),
        },
        headers=auth_headers,
    )
    assert response.status_code == 201, response.text
    incident_id = response.json()["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING", request_id="log-t1")
    transition(client, auth_headers, incident_id, "AI_ANALYZING", request_id="log-t2")
    transition(
        client,
        auth_headers,
        incident_id,
        "AWAITING_HUMAN",
        approval_id="apr-log-1",
        proposed_action="service.restart",
        approved_params={"service": "payments"},
        request_id="log-t3",
    )
    approved = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": "apr-log-1",
            "approved_action": "service.restart",
            "approved_params": {"service": "payments"},
            "operator": "oncall-a",
        },
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text
    job_id = approved.json()["job"]["job_id"]

    claimed = client.post(
        "/api/v1/machines/log-node/jobs/claim",
        json={"worker_id": "worker-log"},
        headers=auth_headers,
    )
    assert claimed.status_code == 200, claimed.text
    lease_token = claimed.json()["job"]["lease_token"]

    custom_log = client.post(
        f"/api/v1/jobs/{job_id}/logs",
        json={
            "lease_token": lease_token,
            "level": "info",
            "message": "worker note: checking active state",
            "data": {"step": "precheck"},
        },
        headers=auth_headers,
    )
    assert custom_log.status_code == 201, custom_log.text
    bad_log = client.post(
        f"/api/v1/jobs/{job_id}/logs",
        json={
            "lease_token": "wrong-lease-token-123456",
            "message": "should reject",
        },
        headers=auth_headers,
    )
    assert bad_log.status_code == 409
    assert bad_log.json()["code"] == "JOB_LEASE_INVALID"

    completed = client.post(
        f"/api/v1/jobs/{job_id}/complete",
        json={
            "lease_token": lease_token,
            "result": {"health_check": {"healthy": True, "state": "active"}},
            "exit_code": 0,
            "duration_ms": 250,
            "log_summary": "restarted payments and verified active",
        },
        headers=auth_headers,
    )
    assert completed.status_code == 200, completed.text
    logs = client.get(f"/api/v1/jobs/{job_id}/logs", headers=auth_headers)
    assert logs.status_code == 200, logs.text
    messages = [item["message"] for item in logs.json()["items"]]
    assert "job queued" in messages
    assert "job claimed" in messages
    assert "worker note: checking active state" in messages
    assert "restarted payments and verified active" in messages
    incident_logs = client.get(
        f"/api/v1/incidents/{incident_id}/job-logs", headers=auth_headers
    )
    assert incident_logs.status_code == 200, incident_logs.text
    assert incident_logs.json()["items"][-1]["job_id"] == job_id

    metrics = client.get("/metrics").text
    assert 'aiops_ai_suggestions_total{outcome="accepted"} 1' in metrics
    assert 'aiops_incidents_closed_total{outcome="automated_health_check"} 1' in metrics
    assert 'aiops_incident_detection_seconds_bucket{source="alertmanager",le="30"}' in metrics
    assert 'aiops_job_execution_seconds_bucket{le="0.5"} 1' in metrics


def test_events_stream_once_delivers_incident_job_and_log_events(
    client: TestClient, auth_headers: dict[str, str]
):
    since = isoformat_z(utcnow() - timedelta(seconds=1))
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-stream-1"
    )["incident_id"]
    job = client.post(
        "/api/v1/jobs",
        json={
            "action": "service.status",
            "target": "stream-host",
            "params": {"service": "payments"},
            "machine_id": None,
        },
        headers=auth_headers,
    )
    # Manual job target need not resolve to a registered machine for the log query.
    assert job.status_code == 201, job.text
    stream = client.get(
        "/api/v1/events/stream",
        params={
            "once": "true",
            "since": since,
            "incident_id": incident_id,
            "limit": 50,
        },
        headers=auth_headers,
    )
    assert stream.status_code == 200, stream.text
    assert stream.headers["content-type"].startswith("text/event-stream")
    body = stream.text
    assert "event: incident_event" in body
    assert '"incident_id": "' + incident_id + '"' in body
    assert ": stream-end" in body

    all_events = client.get(
        "/api/v1/events/stream",
        params={"once": "true", "since": since, "limit": 50},
        headers=auth_headers,
    )
    assert all_events.status_code == 200
    assert "event: job" in all_events.text
    assert "event: job_log" in all_events.text
    assert "job queued" in all_events.text


def test_manual_close_and_approval_metrics_are_exposed(
    client: TestClient, auth_headers: dict[str, str]
):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-metrics-1"
    )["incident_id"]
    closed = client.post(
        f"/api/v1/incidents/{incident_id}/resolve",
        json={
            "request_id": "metrics-close-1",
            "operator": "oncall-a",
            "manual_close": True,
            "resolution": "manual fix",
        },
        headers=auth_headers,
    )
    assert closed.status_code == 200, closed.text
    second = create_incident(
        client, auth_headers, fingerprint="fp-metrics-2"
    )["incident_id"]
    transition(client, auth_headers, second, "REMEDIATING")
    transition(client, auth_headers, second, "AI_ANALYZING")
    transition(
        client,
        auth_headers,
        second,
        "AWAITING_HUMAN",
        approval_id="apr-metrics-1",
        proposed_action="service.restart",
        approved_params={"service": "payments"},
    )
    rejected = client.post(
        f"/api/v1/incidents/{second}/reject",
        json={
            "approval_id": "apr-metrics-1",
            "operator": "oncall-a",
            "reason": "not safe",
        },
        headers=auth_headers,
    )
    assert rejected.status_code == 200, rejected.text
    metrics = client.get("/metrics").text
    assert 'aiops_incidents_closed_total{outcome="manual_close"} 1' in metrics
    assert 'aiops_ai_suggestions_total{outcome="rejected"} 1' in metrics


def test_dsh_pi_sdk_records_fallback_route_and_token_usage():
    output = {
        "incident_id": "INC-2026-SDK-USAGE",
        "diagnosis": "diagnosis",
        "confidence": 0.8,
        "recommendation": "recommendation",
        "proposed_action": "service.status",
        "risk_level": "low",
        "require_human": False,
        "evidence": [],
        "reasoning_summary": "summary",
    }

    class Harness:
        def __init__(self, route):
            self.route = route

        def run(self, _prompt):
            if self.route[0] == "primary":
                raise RuntimeError("quota")
            return SimpleNamespace(
                final_response=json.dumps(output),
                finish_reason="completed",
                usage=SimpleNamespace(input_tokens=120, output_tokens=45, total_tokens=165),
            )

        def close(self):
            return None

    def factory(client):
        return Harness((client.provider, client.model))

    client = DshPiSdkClient(
        dsh_home="/tmp/dsh-home",
        provider="primary",
        model="quota-model",
        fallback_routes=[("fallback", "good-model")],
        harness_factory=factory,
    )
    try:
        result = client.request_diagnosis({"incident_id": "INC-2026-SDK-USAGE"})
        assert result["incident_id"] == "INC-2026-SDK-USAGE"
        assert client.last_fallback_used is True
        assert client.last_route == ("fallback", "good-model")
        assert client.last_usage == {
            "input_tokens": 120,
            "output_tokens": 45,
            "total_tokens": 165,
        }
    finally:
        client.close()
