from __future__ import annotations

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient

from aiops.api import create_app
from aiops.security import utcnow

from conftest import (
    TEST_API_TOKEN,
    create_incident,
    make_settings,
    transition,
)


def test_health_and_auth(client, auth_headers):
    health = client.get("/health")
    assert health.status_code == 200
    assert health.json()["status"] == "ok"

    missing = client.get("/api/v1/incidents")
    assert missing.status_code == 401
    body = missing.json()
    assert body["code"] == "UNAUTHENTICATED"
    assert body["request_id"]
    assert "message" in body

    wrong = client.get(
        "/api/v1/incidents", headers={"Authorization": "Bearer wrong-token"}
    )
    assert wrong.status_code == 401

    ok = client.get("/api/v1/incidents", headers=auth_headers)
    assert ok.status_code == 200
    assert ok.json()["total"] == 0


def test_create_dedup_timeline_and_filters(client, auth_headers):
    created = create_incident(client, auth_headers)
    assert created["status"] == "RECEIVED"
    assert created["incident_id"].startswith("INC-")
    assert created["duplicate"] is False
    assert created["duplicate_count"] == 0

    duplicate = create_incident(client, auth_headers)
    assert duplicate["incident_id"] == created["incident_id"]
    assert duplicate["duplicate"] is True
    assert duplicate["duplicate_count"] == 1
    assert duplicate["dedup_count"] == 1

    different_source = create_incident(client, auth_headers, source="zabbix")
    assert different_source["incident_id"] != created["incident_id"]

    listing = client.get("/api/v1/incidents", headers=auth_headers)
    assert listing.status_code == 200
    data = listing.json()
    assert data["total"] == 2
    assert len(data["items"]) == 2

    filtered = client.get(
        "/api/v1/incidents",
        params={"service": "payments", "severity": "high", "status": "RECEIVED", "fingerprint": "fp-payments-1"},
        headers=auth_headers,
    ).json()
    assert filtered["total"] == 2

    filtered_source = client.get(
        "/api/v1/incidents", params={"source": "zabbix"}, headers=auth_headers
    ).json()
    assert filtered_source["total"] == 1

    timeline = client.get(
        f"/api/v1/incidents/{created['incident_id']}/timeline", headers=auth_headers
    )
    assert timeline.status_code == 200
    event_types = [event["event_type"] for event in timeline.json()["events"]]
    assert event_types == ["incident_created", "duplicate_received"]
    assert timeline.json()["events"][1]["output"]["dangerous_action_executed"] is False

    detail = client.get(
        f"/api/v1/incidents/{created['incident_id']}", headers=auth_headers
    )
    assert detail.status_code == 200
    assert detail.json()["alert"]["alert_name"] == "HighErrorRate"


def test_create_validation_and_unknown_fields(client, auth_headers):
    response = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "svc",
            "target": "host",
            "severity": "high",
            "fingerprint": "fp",
            "status": "CLOSED",
            "extra": True,
        },
        headers=auth_headers,
    )
    assert response.status_code == 422
    body = response.json()
    assert body["code"] == "VALIDATION_ERROR"
    assert body["request_id"]
    assert body["details"]["errors"]

    missing = client.get("/api/v1/incidents/INC-missing", headers=auth_headers)
    assert missing.status_code == 404
    assert missing.json()["code"] == "INCIDENT_NOT_FOUND"


def test_concurrent_fingerprint_dedup(tmp_path: Path):
    settings = make_settings(tmp_path)
    app = create_app(settings)
    payload = {
        "source": "alertmanager",
        "service": "payments",
        "target": "node-1",
        "severity": "high",
        "fingerprint": "fp-concurrent",
        "alert": {"alert_name": "Concurrent"},
    }
    headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}

    def submit(_: int) -> tuple[int, str]:
        with TestClient(app) as local_client:
            response = local_client.post(
                "/api/v1/incidents", json=payload, headers=headers
            )
            assert response.status_code in {200, 201}, response.text
            return response.status_code, response.json()["incident_id"]

    try:
        with ThreadPoolExecutor(max_workers=6) as pool:
            results = list(pool.map(submit, range(6)))
        ids = {item[1] for item in results}
        statuses = [item[0] for item in results]
        assert len(ids) == 1
        assert statuses.count(201) == 1
        assert statuses.count(200) == 5
        with TestClient(app) as local_client:
            listing = local_client.get("/api/v1/incidents", headers=headers).json()
            assert listing["total"] == 1
            incident = listing["items"][0]
            assert incident["duplicate_count"] == 5
    finally:
        app.state.engine.dispose()


def test_ack_and_resolve_idempotency(client, auth_headers):
    incident = create_incident(client, auth_headers)
    incident_id = incident["incident_id"]

    ack_body = {"request_id": "ack-1", "operator": "oncall-a", "note": "looking"}
    first = client.post(
        f"/api/v1/incidents/{incident_id}/ack", json=ack_body, headers=auth_headers
    )
    assert first.status_code == 200
    assert first.json()["acknowledged"] is True
    assert first.json()["status"] == "RECEIVED"
    replay = client.post(
        f"/api/v1/incidents/{incident_id}/ack", json=ack_body, headers=auth_headers
    )
    assert replay.status_code == 200
    assert replay.json()["idempotent"] is True

    conflict = client.post(
        f"/api/v1/incidents/{incident_id}/ack",
        json={**ack_body, "note": "different payload"},
        headers=auth_headers,
    )
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"

    no_evidence = client.post(
        f"/api/v1/incidents/{incident_id}/resolve",
        json={"request_id": "res-0", "operator": "oncall-a"},
        headers=auth_headers,
    )
    assert no_evidence.status_code == 400
    assert no_evidence.json()["code"] == "RESOLUTION_EVIDENCE_REQUIRED"

    failed_health = client.post(
        f"/api/v1/incidents/{incident_id}/resolve",
        json={
            "request_id": "res-fail",
            "operator": "oncall-a",
            "health_check": {"success": False},
        },
        headers=auth_headers,
    )
    assert failed_health.status_code == 409
    assert failed_health.json()["code"] == "HEALTH_CHECK_FAILED"
    still_received = client.get(
        f"/api/v1/incidents/{incident_id}", headers=auth_headers
    ).json()
    assert still_received["status"] == "RECEIVED"
    assert still_received["closed_at"] is None

    manual = {
        "request_id": "res-manual",
        "operator": "oncall-a",
        "resolution": "manual takeover resolved",
        "manual_close": True,
    }
    closed = client.post(
        f"/api/v1/incidents/{incident_id}/resolve", json=manual, headers=auth_headers
    )
    assert closed.status_code == 200
    assert closed.json()["status"] == "CLOSED"
    assert closed.json()["resolution"]["manual_close"] is True
    assert closed.json()["closed_at"]

    replay_close = client.post(
        f"/api/v1/incidents/{incident_id}/resolve", json=manual, headers=auth_headers
    )
    assert replay_close.status_code == 200
    assert replay_close.json()["idempotent"] is True

    again = client.post(
        f"/api/v1/incidents/{incident_id}/resolve",
        json={**manual, "request_id": "res-manual-2"},
        headers=auth_headers,
    )
    assert again.status_code == 409
    assert again.json()["code"] == "INCIDENT_ALREADY_CLOSED"

    ack_closed = client.post(
        f"/api/v1/incidents/{incident_id}/ack",
        json={"request_id": "ack-closed", "operator": "oncall-a"},
        headers=auth_headers,
    )
    assert ack_closed.status_code == 409
    assert ack_closed.json()["code"] == "INCIDENT_ALREADY_CLOSED"

    blank_operator = client.post(
        f"/api/v1/incidents/{incident_id}/ack",
        json={"request_id": "ack-blank", "operator": "   "},
        headers=auth_headers,
    )
    assert blank_operator.status_code == 422
    assert blank_operator.json()["code"] == "VALIDATION_ERROR"


def test_idempotency_keys_are_scoped_per_incident(client, auth_headers):
    first_id = create_incident(
        client, auth_headers, fingerprint="fp-idem-first"
    )["incident_id"]
    second_id = create_incident(
        client, auth_headers, fingerprint="fp-idem-second"
    )["incident_id"]
    ack_body = {"request_id": "shared-ack", "operator": "oncall-a"}

    first_ack = client.post(
        f"/api/v1/incidents/{first_id}/ack", json=ack_body, headers=auth_headers
    )
    assert first_ack.status_code == 200
    assert first_ack.json()["incident_id"] == first_id
    assert first_ack.json()["idempotent"] is False

    second_ack = client.post(
        f"/api/v1/incidents/{second_id}/ack", json=ack_body, headers=auth_headers
    )
    assert second_ack.status_code == 200
    assert second_ack.json()["incident_id"] == second_id
    assert second_ack.json()["idempotent"] is False

    resolve_body = {
        "request_id": "shared-resolve",
        "operator": "oncall-a",
        "manual_close": True,
    }
    first_close = client.post(
        f"/api/v1/incidents/{first_id}/resolve",
        json=resolve_body,
        headers=auth_headers,
    )
    assert first_close.status_code == 200
    assert first_close.json()["incident_id"] == first_id
    second_close = client.post(
        f"/api/v1/incidents/{second_id}/resolve",
        json=resolve_body,
        headers=auth_headers,
    )
    assert second_close.status_code == 200
    assert second_close.json()["incident_id"] == second_id


def test_deterministic_remediation_and_health_check_flow(client, auth_headers):
    incident_id = create_incident(client, auth_headers)["incident_id"]
    illegal = client.post(
        f"/api/v1/incidents/{incident_id}/transition",
        json={"target_status": "VERIFYING", "request_id": "bad-transition"},
        headers=auth_headers,
    )
    assert illegal.status_code == 409
    assert illegal.json()["code"] == "INVALID_STATE_TRANSITION"

    protected = client.post(
        f"/api/v1/incidents/{incident_id}/transition",
        json={"target_status": "CLOSED", "request_id": "bad-close"},
        headers=auth_headers,
    )
    assert protected.status_code == 400
    assert protected.json()["code"] == "BAD_REQUEST"

    transition(
        client,
        auth_headers,
        incident_id,
        "REMEDIATING",
        request_id="t-rem",
    )
    executed = client.post(
        f"/api/v1/incidents/{incident_id}/execution",
        json={
            "request_id": "exec-1",
            "action": "service.restart",
            "target": "node-1",
            "success": True,
            "exit_code": 0,
            "result": {"restarted": True},
            "duration_ms": 12,
        },
        headers=auth_headers,
    )
    assert executed.status_code == 200
    assert executed.json()["status"] == "VERIFYING"

    verified = client.post(
        f"/api/v1/incidents/{incident_id}/health-check",
        json={
            "request_id": "health-1",
            "action": "service.status",
            "success": True,
            "result": {"healthy": True},
        },
        headers=auth_headers,
    )
    assert verified.status_code == 200
    assert verified.json()["status"] == "CLOSED"
    assert verified.json()["resolution"]["manual_close"] is False
    assert verified.json()["closed_at"]

    timeline = client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=auth_headers
    ).json()["events"]
    event_types = [event["event_type"] for event in timeline]
    assert "incident_created" in event_types
    assert "action_executed" in event_types
    assert "health_check_reported" in event_types
    assert "incident_resolved" in event_types
    assert all(event["incident_id"] == incident_id for event in timeline)
    assert all(event["created_at"] for event in timeline)


def test_resolve_accepts_healthy_health_check_aliases_and_rejects_failed(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-health-alias"
    )["incident_id"]
    failed = client.post(
        f"/api/v1/incidents/{incident_id}/resolve",
        json={
            "request_id": "resolve-health-failed",
            "operator": "oncall-health",
            "health_check": {"healthy": False},
        },
        headers=auth_headers,
    )
    assert failed.status_code == 409
    assert failed.json()["code"] == "HEALTH_CHECK_FAILED"

    resolved = client.post(
        f"/api/v1/incidents/{incident_id}/resolve",
        json={
            "request_id": "resolve-health-ok",
            "operator": "oncall-health",
            "health_check": {"healthy": True, "state": "active"},
        },
        headers=auth_headers,
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["status"] == "CLOSED"
    assert resolved.json()["resolution"]["health_check"]["healthy"] is True

    nested_incident = create_incident(
        client, auth_headers, fingerprint="fp-health-nested"
    )["incident_id"]
    nested = client.post(
        f"/api/v1/incidents/{nested_incident}/resolve",
        json={
            "request_id": "resolve-health-nested",
            "operator": "oncall-health",
            "health_check": {"result": {"health_check": {"healthy": True}}},
        },
        headers=auth_headers,
    )
    assert nested.status_code == 200, nested.text
    assert nested.json()["status"] == "CLOSED"

    string_incident = create_incident(
        client, auth_headers, fingerprint="fp-health-string"
    )["incident_id"]
    string_status = client.post(
        f"/api/v1/incidents/{string_incident}/resolve",
        json={
            "request_id": "resolve-health-string",
            "operator": "oncall-health",
            "health_check": "active",
        },
        headers=auth_headers,
    )
    assert string_status.status_code == 200, string_status.text
    assert string_status.json()["status"] == "CLOSED"

    manual_override_id = create_incident(
        client, auth_headers, fingerprint="fp-health-manual-override"
    )["incident_id"]
    manual_override = client.post(
        f"/api/v1/incidents/{manual_override_id}/resolve",
        json={
            "request_id": "resolve-health-manual",
            "operator": "oncall-health",
            "health_check": {"healthy": False},
            "manual_close": True,
            "note": "operator confirmed service recovered manually",
        },
        headers=auth_headers,
    )
    assert manual_override.status_code == 200, manual_override.text
    assert manual_override.json()["status"] == "CLOSED"
    assert manual_override.json()["resolution"]["manual_close"] is True
    timeline = client.get(
        f"/api/v1/incidents/{manual_override_id}/timeline", headers=auth_headers
    ).json()["events"]
    failed_event = next(
        event for event in timeline if event["event_type"] == "health_check_failed"
    )
    assert failed_event["output"]["manual_close_override"] is True


def test_ai_diagnosis_policy_and_approval_flow(client, auth_headers):
    incident_id = create_incident(client, auth_headers)["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    failed_exec = client.post(
        f"/api/v1/incidents/{incident_id}/execution",
        json={
            "request_id": "exec-fail",
            "action": "service.restart",
            "target": "node-1",
            "success": False,
            "exit_code": 6,
            "result": {},
            "error": {"code": "SCRIPT_FAILED"},
        },
        headers=auth_headers,
    )
    assert failed_exec.status_code == 200
    assert failed_exec.json()["status"] == "AI_ANALYZING"

    diagnosis = {
        "incident_id": incident_id,
        "diagnosis": "worker stuck",
        "confidence": 0.9,
        "recommendation": "restart service",
        "proposed_action": "service.restart",
        "risk_level": "low",
        "require_human": False,
        "evidence": [{"kind": "log", "ref": "logs:12"}],
        "reasoning_summary": "stuck worker needs restart",
    }
    result = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=diagnosis,
        headers=auth_headers,
    )
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["status"] == "AWAITING_HUMAN"
    assert body["ai_diagnosis"]["risk_level"] == "medium"
    assert body["ai_diagnosis"]["require_human"] is True
    assert body["policy"]["risk_level"] == "medium"
    assert body["policy"]["auto_executable"] is False
    approval = body["approval"]
    assert approval["decision"] == "pending"
    approval_id = approval["approval_id"]

    approvals_list = client.get(
        f"/api/v1/incidents/{incident_id}/approvals", headers=auth_headers
    ).json()
    assert approvals_list["total"] == 1

    params = {"service": "payments"}
    from aiops.security import params_hash

    good_hash = params_hash(params)
    bad_hash = params_hash({"service": "other"})
    mismatch = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": approval_id,
            "approved_action": "service.restart",
            "approved_params": params,
            "approved_params_hash": bad_hash,
            "operator": "oncall-a",
        },
        headers=auth_headers,
    )
    assert mismatch.status_code == 409
    assert mismatch.json()["code"] == "APPROVAL_BINDING_MISMATCH"

    # Pending approval has no concrete params bound yet; the first valid binding wins.
    approved = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": approval_id,
            "approved_action": "service.restart",
            "approved_params": params,
            "approved_params_hash": good_hash,
            "operator": "oncall-a",
        },
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "REMEDIATING"
    assert approved.json()["approval"]["decision"] == "approved"
    assert approved.json()["recovery_workflow"]["triggered"] is False

    replay = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": approval_id,
            "approved_action": "service.restart",
            "approved_params": params,
            "approved_params_hash": good_hash,
            "operator": "oncall-a",
        },
        headers=auth_headers,
    )
    assert replay.status_code == 200
    assert replay.json()["idempotent"] is True

    timeline = client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=auth_headers
    ).json()["events"]
    event_types = [event["event_type"] for event in timeline]
    assert event_types.count("approval_approved") == 1
    assert event_types.count("recovery_workflow_requested") == 1


def test_ai_diagnosis_rejections_and_low_risk_auto(client, auth_headers):
    incident_id = create_incident(client, auth_headers)["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    client.post(
        f"/api/v1/incidents/{incident_id}/execution",
        json={
            "request_id": "fail-2",
            "action": "service.restart",
            "target": "node-1",
            "success": False,
            "result": {},
        },
        headers=auth_headers,
    )
    bad = {
        "incident_id": incident_id,
        "diagnosis": "x",
        "confidence": 4.2,
        "recommendation": "r",
        "proposed_action": "service.restart",
        "risk_level": "low",
        "require_human": False,
        "evidence": [],
        "reasoning_summary": "s",
    }
    invalid = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=bad,
        headers=auth_headers,
    )
    assert invalid.status_code == 422
    assert invalid.json()["code"] == "AI_INVALID_OUTPUT"

    unknown = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json={**bad, "confidence": 0.5, "proposed_action": "shell.arbitrary"},
        headers=auth_headers,
    )
    assert unknown.status_code == 422
    assert unknown.json()["code"] == "AI_UNKNOWN_ACTION"

    still_analyzing = client.get(
        f"/api/v1/incidents/{incident_id}", headers=auth_headers
    ).json()
    assert still_analyzing["status"] == "AI_ANALYZING"
    assert still_analyzing["ai_diagnosis"] is None

    low_risk = {
        **bad,
        "confidence": 0.5,
        "proposed_action": "service.status",
        "risk_level": "low",
        "require_human": False,
    }
    auto = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=low_risk,
        headers=auth_headers,
    )
    assert auto.status_code == 200, auto.text
    assert auto.json()["status"] == "REMEDIATING"
    assert auto.json()["policy"]["auto_executable"] is True
    assert auto.json()["approval"] is None


def test_reject_and_approval_request_expiry(client, auth_headers):
    incident_id = create_incident(client, auth_headers)["incident_id"]
    transition(
        client,
        auth_headers,
        incident_id,
        "REMEDIATING",
        request_id="r1",
    )
    transition(
        client,
        auth_headers,
        incident_id,
        "AI_ANALYZING",
        request_id="r2",
    )
    await_body = {
        "target_status": "AWAITING_HUMAN",
        "approval_id": "apr-reject-1",
        "proposed_action": "service.restart",
        "approved_params": {"service": "payments"},
        "approved_params_hash": "sha256:" + "0" * 64,
    }
    bad_binding = client.post(
        f"/api/v1/incidents/{incident_id}/transition",
        json={**await_body, "approved_params_hash": "sha256:" + "1" * 64},
        headers=auth_headers,
    )
    assert bad_binding.status_code == 409
    assert bad_binding.json()["code"] == "APPROVAL_BINDING_MISMATCH"

    transition(
        client,
        auth_headers,
        incident_id,
        "AWAITING_HUMAN",
        approval_id="apr-reject-1",
        proposed_action="service.restart",
        approved_params={"service": "payments"},
    )
    rejected = client.post(
        f"/api/v1/incidents/{incident_id}/reject",
        json={"approval_id": "apr-reject-1", "operator": "oncall-b", "reason": "not safe"},
        headers=auth_headers,
    )
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["status"] == "ESCALATED"
    assert rejected.json()["approval"]["decision"] == "rejected"

    replay = client.post(
        f"/api/v1/incidents/{incident_id}/reject",
        json={"approval_id": "apr-reject-1", "operator": "oncall-b", "reason": "not safe"},
        headers=auth_headers,
    )
    assert replay.status_code == 200
    assert replay.json()["idempotent"] is True

    # Expired pending approval
    incident2 = create_incident(
        client, auth_headers, fingerprint="fp-expiry"
    )["incident_id"]
    transition(client, auth_headers, incident2, "REMEDIATING")
    transition(client, auth_headers, incident2, "AI_ANALYZING")
    soon = (utcnow() + timedelta(milliseconds=60)).isoformat().replace("+00:00", "Z")
    transition(
        client,
        auth_headers,
        incident2,
        "AWAITING_HUMAN",
        approval_id="apr-expired-1",
        proposed_action="service.restart",
        approved_params={"service": "payments"},
        approval_expires_at=soon,
    )
    import time

    time.sleep(0.08)
    expired = client.post(
        f"/api/v1/incidents/{incident2}/approve",
        json={
            "approval_id": "apr-expired-1",
            "approved_action": "service.restart",
            "approved_params": {"service": "payments"},
            "operator": "oncall-b",
        },
        headers=auth_headers,
    )
    assert expired.status_code == 409
    assert expired.json()["code"] == "APPROVAL_EXPIRED"


def test_approval_request_and_binding_endpoints(client, auth_headers):
    incident_id = create_incident(client, auth_headers)["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    transition(client, auth_headers, incident_id, "AI_ANALYZING")
    transition(
        client,
        auth_headers,
        incident_id,
        "AWAITING_HUMAN",
        proposed_action="service.restart",
    )
    request = client.post(
        f"/api/v1/incidents/{incident_id}/approval-requests",
        json={
            "approval_id": "apr-http-1",
            "approved_action": "service.restart",
            "approved_params": {"service": "payments"},
        },
        headers=auth_headers,
    )
    assert request.status_code == 200, request.text
    assert request.json()["approval_id"] == "apr-http-1"
    assert request.json()["approval"]["approval_id"] == "apr-http-1"

    bound = client.post(
        f"/api/v1/incidents/{incident_id}/approval-actions",
        json={"approval_id": "apr-http-1", "notification_action_id": "notify-a-1"},
        headers=auth_headers,
    )
    assert bound.status_code == 200
    assert bound.json()["bound"] is True
    again = client.post(
        f"/api/v1/incidents/{incident_id}/approval-actions",
        json={"approval_id": "apr-http-1", "notification_action_id": "notify-a-1"},
        headers=auth_headers,
    )
    assert again.status_code == 200
    assert again.json()["idempotent"] is True


def test_transition_reuses_pending_approval_only_when_binding_matches(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-reuse-approval"
    )["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    transition(client, auth_headers, incident_id, "AI_ANALYZING")
    created = client.post(
        f"/api/v1/incidents/{incident_id}/approval-requests",
        json={
            "approval_id": "apr-reuse-1",
            "approved_action": "service.restart",
            "approved_params": {"service": "payments"},
        },
        headers=auth_headers,
    )
    assert created.status_code == 200, created.text

    mismatch = client.post(
        f"/api/v1/incidents/{incident_id}/transition",
        json={
            "target_status": "AWAITING_HUMAN",
            "approval_id": "apr-reuse-1",
            "proposed_action": "deploy.run",
        },
        headers=auth_headers,
    )
    assert mismatch.status_code == 409
    assert mismatch.json()["code"] == "APPROVAL_BINDING_MISMATCH"
    still_analyzing = client.get(
        f"/api/v1/incidents/{incident_id}", headers=auth_headers
    ).json()
    assert still_analyzing["status"] == "AI_ANALYZING"

    reused = transition(
        client,
        auth_headers,
        incident_id,
        "AWAITING_HUMAN",
        approval_id="apr-reuse-1",
        proposed_action="service.restart",
    )
    assert reused["status"] == "AWAITING_HUMAN"
    assert reused["approval"]["approval_id"] == "apr-reuse-1"


def test_transition_validation_errors_are_422(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-transition-validation"
    )["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    transition(client, auth_headers, incident_id, "AI_ANALYZING")

    bad_hash = client.post(
        f"/api/v1/incidents/{incident_id}/transition",
        json={
            "target_status": "AWAITING_HUMAN",
            "proposed_action": "service.restart",
            "approved_params": {"service": "payments"},
            "approved_params_hash": "not-a-sha256-digest",
        },
        headers=auth_headers,
    )
    assert bad_hash.status_code == 422
    assert bad_hash.json()["code"] == "VALIDATION_ERROR"

    blank_operator = client.post(
        f"/api/v1/incidents/{incident_id}/transition",
        json={"target_status": "FAILED", "operator": "   "},
        headers=auth_headers,
    )
    assert blank_operator.status_code == 422
    assert blank_operator.json()["code"] == "VALIDATION_ERROR"


def test_audit_export(client, auth_headers):
    incident_id = create_incident(client, auth_headers)["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING", operator="workflow")
    response = client.get(
        "/api/v1/audit/events",
        params={"incident_id": incident_id, "operator": "workflow"},
        headers=auth_headers,
    )
    assert response.status_code == 200
    data = response.json()
    assert data["total"] == 1
    assert data["items"][0]["operator"] == "workflow"
    assert data["items"][0]["event_type"] == "status_transition"

    export = client.get(
        "/api/v1/audit/events",
        params={"incident_id": incident_id, "format": "jsonl"},
        headers=auth_headers,
    )
    assert export.status_code == 200
    lines = [json.loads(line) for line in export.text.strip().splitlines()]
    assert len(lines) == 2
    assert {line["incident_id"] for line in lines} == {incident_id}
