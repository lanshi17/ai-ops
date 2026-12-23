from __future__ import annotations

from aiops.ai.redact import build_ai_input
from aiops.ai.schema import validate_ai_output

from conftest import AI_VALID_OUTPUT, create_incident, transition


def _incident_ai_output(incident_id: str, **overrides):
    body = dict(AI_VALID_OUTPUT)
    body["incident_id"] = incident_id
    body.update(overrides)
    return body


def test_operator_guidance_records_direction_reanalyses_and_is_idempotent(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-guidance-received"
    )["incident_id"]
    payload = {
        "request_id": "guide-1",
        "guidance": "先检查 payments 服务状态和最近日志，不要重启数据库。",
    }
    response = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "AI_ANALYZING"
    assert body["triage_guidance"]["guidance"] == payload["guidance"]
    assert body["triage_guidance"]["operator"] == "service"
    assert body["triage_guidance"]["request_id"] == "guide-1"
    assert body["event"]["event_type"] == "operator_guidance"
    assert body["event"]["output"]["guidance"] == payload["guidance"]
    assert body["transition_event"]["output"]["status"] == "AI_ANALYZING"

    replay = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json=payload,
        headers=auth_headers,
    )
    assert replay.status_code == 200
    assert replay.json()["idempotent"] is True
    timeline = client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=auth_headers
    ).json()["events"]
    assert [event["event_type"] for event in timeline].count("operator_guidance") == 1
    assert any(
        event["event_type"] == "operator_guidance"
        and event["output"]["guidance"] == payload["guidance"]
        for event in timeline
    )

    conflict = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json={**payload, "guidance": "different direction"},
        headers=auth_headers,
    )
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "IDEMPOTENCY_CONFLICT"

    # A new diagnosis can be recorded after the operator redirects the AI.
    diagnosis = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=_incident_ai_output(
            incident_id,
            proposed_action="service.status",
            proposed_params={"service": "payments"},
            risk_level="low",
            require_human=False,
        ),
        headers=auth_headers,
    )
    assert diagnosis.status_code == 200, diagnosis.text


def test_operator_guidance_supersedes_pending_approval(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-guidance-approval"
    )["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    transition(client, auth_headers, incident_id, "AI_ANALYZING")
    diagnosis = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=_incident_ai_output(
            incident_id,
            proposed_action="service.restart",
            proposed_params={"service": "payments"},
            risk_level="low",
            require_human=False,
        ),
        headers=auth_headers,
    )
    assert diagnosis.status_code == 200, diagnosis.text
    assert diagnosis.json()["status"] == "AWAITING_HUMAN"
    approval_id = diagnosis.json()["approval"]["approval_id"]

    response = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json={
            "request_id": "guide-after-approval",
            "guidance": "先只读检查服务状态，不要直接重启。",
        },
        headers=auth_headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "AI_ANALYZING"
    approvals = client.get(
        f"/api/v1/incidents/{incident_id}/approvals", headers=auth_headers
    ).json()["approvals"]
    old = next(item for item in approvals if item["approval_id"] == approval_id)
    assert old["decision"] == "superseded"
    assert "operator triage guidance" in old["reason"]

    # The superseded approval can no longer be approved.
    blocked = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": approval_id,
            "approved_action": "service.restart",
            "approved_params_hash": old["approved_params_hash"],
            "operator": "service",
        },
        headers=auth_headers,
    )
    assert blocked.status_code == 409


def test_operator_guidance_rejects_terminal_and_invalid_input(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-guidance-invalid"
    )["incident_id"]
    empty = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json={"request_id": "guide-empty", "guidance": "   "},
        headers=auth_headers,
    )
    assert empty.status_code == 422
    control = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json={"request_id": "guide-control", "guidance": "bad\x00direction"},
        headers=auth_headers,
    )
    assert control.status_code == 422
    closed = client.post(
        f"/api/v1/incidents/{incident_id}/resolve",
        json={
            "request_id": "guidance-close",
            "manual_close": True,
            "resolution": "closed before guidance",
            "note": "test cleanup",
        },
        headers=auth_headers,
    )
    assert closed.status_code == 200, closed.text
    terminal = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json={"request_id": "guide-closed", "guidance": "重新分析"},
        headers=auth_headers,
    )
    assert terminal.status_code == 409
    assert terminal.json()["code"] == "INCIDENT_ALREADY_CLOSED"


def test_operator_guidance_is_redacted_in_ai_input():
    safe = build_ai_input(
        {
            "incident_id": "INC-2026-GUIDE-AI",
            "operator_guidance": "use token=supersecretvalue and inspect logs",
        }
    )
    assert "supersecretvalue" not in safe["operator_guidance"]
    assert "[REDACTED]" in safe["operator_guidance"]
    assert validate_ai_output(
        _incident_ai_output("INC-2026-GUIDE-AI"),
        expected_incident_id="INC-2026-GUIDE-AI",
    )["incident_id"] == "INC-2026-GUIDE-AI"
