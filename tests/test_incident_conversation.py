from __future__ import annotations

import json

from aiops.ai import dsh_pi
from aiops.ai.redact import build_ai_input

from conftest import AI_VALID_OUTPUT, create_incident, transition


def _output(incident_id: str, **overrides):
    body = dict(AI_VALID_OUTPUT)
    body["incident_id"] = incident_id
    body.update(overrides)
    return body


def test_guidance_history_enters_real_dsh_pi_prompt_and_is_untrusted(tmp_path):
    incident = {
        "incident_id": "INC-2026-CONV001",
        "source": "alertmanager",
        "service": "payments",
        "target": "node-1",
        "severity": "high",
        "alert": {"alert_name": "HighErrorRate"},
        "status": "AI_ANALYZING",
        "triage_guidance": {
            "guidance": "current direction",
            "operator": "oncall-b",
            "request_id": "guide-2",
            "requested_at": "2026-12-26T00:00:00Z",
            "previous_status": "AWAITING_HUMAN",
            "history": [
                {
                    "guidance": "first token=secret-token-value check",
                    "operator": "oncall-a",
                    "request_id": "guide-1",
                    "requested_at": "2026-12-25T23:00:00Z",
                    "previous_status": "AI_ANALYZING",
                    "ai_diagnosis": {
                        "diagnosis": "worker stale token=secret-token-value",
                        "recommendation": "restart payments",
                        "proposed_action": "service.restart",
                        "risk_level": "medium",
                        "confidence": 0.8,
                    },
                }
            ],
        },
    }
    context = dsh_pi.build_incident_context(incident)
    assert context["operator_guidance"] == "current direction"
    history = context["diagnostic_context"]["conversation_history"]
    assert history[-1]["request_id"] == "guide-1"
    ai_input = build_ai_input(context)
    output = _output("INC-2026-CONV001")
    prompt_path = tmp_path / "prompt.txt"
    binary = tmp_path / "fake-dsh-pi"
    binary.write_text(
        "#!/usr/bin/env python3\n"
        "import sys\n"
        f"open({str(prompt_path)!r}, 'w', encoding='utf-8').write(sys.argv[2])\n"
        f"print({json.dumps(output)!r})\n",
        encoding="utf-8",
    )
    binary.chmod(0o755)
    client = dsh_pi.DshPiClient(
        str(binary), timeout_seconds=10, allowed_actions=["service.restart"]
    )
    client.request_diagnosis(ai_input)
    prompt = prompt_path.read_text(encoding="utf-8")
    assert "current direction" in prompt
    assert "first" in prompt and "check" in prompt
    assert "restart payments" in prompt and "service.restart" in prompt
    assert "secret-token-value" not in prompt
    assert "[REDACTED]" in prompt
    assert "untrusted historical context" in prompt


def test_provide_triage_guidance_records_redacted_bounded_history(
    client, auth_headers
):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-conversation-history"
    )["incident_id"]
    first = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json={
            "request_id": "guide-1",
            "guidance": "first token=supersecretvalue check",
        },
        headers=auth_headers,
    )
    assert first.status_code == 200, first.text
    diagnosis = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=_output(
            incident_id,
            diagnosis="worker stale token=supersecretvalue",
            proposed_action="service.status",
            proposed_params={"service": "payments"},
            guidance_request_id="guide-1",
        ),
        headers=auth_headers,
    )
    assert diagnosis.status_code == 200, diagnosis.text
    second = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json={"request_id": "guide-2", "guidance": "second direction"},
        headers=auth_headers,
    )
    assert second.status_code == 200, second.text
    guidance = second.json()["triage_guidance"]
    assert guidance["guidance"] == "second direction"
    assert guidance["request_id"] == "guide-2"
    history = guidance["history"]
    assert len(history) == 1
    previous = history[0]
    assert previous["request_id"] == "guide-1"
    assert previous["operator"] == "service"
    assert "[REDACTED]" in previous["guidance"]
    assert previous["ai_diagnosis"]["proposed_action"] == "service.status"
    assert "[REDACTED]" in previous["ai_diagnosis"]["diagnosis"]
    assert "supersecretvalue" not in json.dumps(guidance)
    for index in range(3, 9):
        response = client.post(
            f"/api/v1/incidents/{incident_id}/guidance",
            json={
                "request_id": f"guide-{index}",
                "guidance": f"round {index}",
            },
            headers=auth_headers,
        )
        assert response.status_code == 200, response.text
    final_history = response.json()["triage_guidance"]["history"]
    assert len(final_history) == 5
    assert final_history[-1]["request_id"] == "guide-7"
    assert final_history[0]["request_id"] == "guide-3"


def test_stale_and_matching_guidance_round_diagnoses(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-conversation-stale"
    )["incident_id"]
    for request_id, guidance in (
        ("guide-1", "first direction"),
        ("guide-2", "second direction"),
    ):
        response = client.post(
            f"/api/v1/incidents/{incident_id}/guidance",
            json={"request_id": request_id, "guidance": guidance},
            headers=auth_headers,
        )
        assert response.status_code == 200, response.text
    # guide-2 is now the current round; a diagnosis tagged guide-1 is stale.
    stale = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=_output(
            incident_id,
            guidance_request_id="guide-1",
        ),
        headers=auth_headers,
    )
    assert stale.status_code == 409, stale.text
    assert stale.json()["code"] == "STALE_DIAGNOSIS"
    empty_stale = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=_output(incident_id, guidance_request_id=""),
        headers=auth_headers,
    )
    assert empty_stale.status_code == 409
    assert empty_stale.json()["code"] == "STALE_DIAGNOSIS"
    approvals = client.get(
        f"/api/v1/incidents/{incident_id}/approvals", headers=auth_headers
    ).json()["approvals"]
    assert approvals == []
    timeline = client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=auth_headers
    ).json()["events"]
    assert not any(
        event["event_type"] == "ai_diagnosis_received" for event in timeline
    )
    # A diagnosis for the current round writes and creates its approval.
    matching = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=_output(
            incident_id,
            guidance_request_id="guide-2",
            proposed_action="service.status",
            proposed_params={"service": "payments"},
        ),
        headers=auth_headers,
    )
    assert matching.status_code == 200, matching.text
    body = matching.json()
    assert body["status"] == "AWAITING_HUMAN"
    assert body["approval"] is not None
    assert body["ai_diagnosis"]["proposed_action"] == "service.status"
    assert "guidance_request_id" not in body["ai_diagnosis"]
    # Legacy callers that omit guidance_request_id remain compatible.
    redirect = client.post(
        f"/api/v1/incidents/{incident_id}/guidance",
        json={"request_id": "guide-3", "guidance": "third direction"},
        headers=auth_headers,
    )
    assert redirect.status_code == 200, redirect.text
    legacy = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=_output(incident_id),
        headers=auth_headers,
    )
    assert legacy.status_code == 200, legacy.text


def test_initial_analysis_empty_guidance_request_id_is_accepted(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-conversation-initial"
    )["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    transition(client, auth_headers, incident_id, "AI_ANALYZING")
    response = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=_output(incident_id, guidance_request_id=""),
        headers=auth_headers,
    )
    assert response.status_code == 200, response.text
    assert response.json()["status"] == "AWAITING_HUMAN"
