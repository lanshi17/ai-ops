from __future__ import annotations

import json

import httpx
import pytest

from aiops.action_wrapper.registry import build_default_registry
from aiops.ai.adapter import OpenClawAdapter
from aiops.ai.client import OpenClawClient, OpenClawError
from aiops.ai.policy import review_ai_output
from aiops.ai.redact import build_ai_input
from aiops.ai.schema import AIValidationError, validate_ai_output
from aiops.config import Settings
from aiops.errors import ApiError

from conftest import AI_VALID_OUTPUT


def ai_payload(incident_id="INC-2026-000001", **overrides):
    body = dict(AI_VALID_OUTPUT)
    body["incident_id"] = incident_id
    body.update(overrides)
    return body


def test_ai_schema_valid_and_rejections():
    valid = validate_ai_output(ai_payload(), expected_incident_id="INC-2026-000001")
    assert valid["proposed_action"] == "service.restart"
    assert valid["confidence"] == 0.82

    cases = []
    missing = ai_payload()
    missing.pop("diagnosis")
    cases.append(missing)
    cases.append(ai_payload(extra="not-allowed"))
    cases.append(ai_payload(confidence=1.5))
    cases.append(ai_payload(confidence="0.5"))
    cases.append(ai_payload(confidence=True))
    cases.append(ai_payload(require_human="true"))
    cases.append(ai_payload(evidence=[{"kind": "log"}]))
    cases.append(ai_payload(evidence=[{"kind": "log", "ref": "   "}]))
    cases.append(ai_payload(evidence="not-a-list"))
    cases.append(ai_payload(risk_level="severe"))
    cases.append(ai_payload(proposed_action="Shell; rm -rf /"))
    for case in cases:
        with pytest.raises(AIValidationError):
            validate_ai_output(case, expected_incident_id="INC-2026-000001")

    with pytest.raises(AIValidationError):
        validate_ai_output(ai_payload("INC-other"), expected_incident_id="INC-2026-000001")


def test_local_policy_escalation_and_unknown_action():
    registry = build_default_registry(Settings())
    low_read_only = review_ai_output(
        ai_payload(
            proposed_action="service.status",
            risk_level="low",
            require_human=False,
        ),
        registry=registry,
    )
    assert low_read_only.risk_level == "low"
    assert low_read_only.require_human is False
    assert low_read_only.auto_executable is True
    assert low_read_only.output["risk_level"] == "low"

    escalated = review_ai_output(
        ai_payload(
            proposed_action="service.restart",
            risk_level="low",
            require_human=False,
        ),
        registry=registry,
    )
    assert escalated.risk_level == "medium"
    assert escalated.require_human is True
    assert escalated.auto_executable is False
    assert escalated.output["risk_level"] == "medium"
    assert escalated.output["require_human"] is True
    assert set(escalated.output) == set(AI_VALID_OUTPUT)

    critical = review_ai_output(
        ai_payload(
            proposed_action="deploy.run",
            risk_level="low",
            require_human=False,
        ),
        registry=registry,
    )
    assert critical.risk_level == "high"
    assert critical.require_human is True

    with pytest.raises(ApiError) as exc_info:
        review_ai_output(ai_payload(proposed_action="shell.exec"), registry=registry)
    assert exc_info.value.code == "AI_UNKNOWN_ACTION"

    with pytest.raises(ApiError) as exc_info:
        review_ai_output(ai_payload(confidence=-1), registry=registry)
    assert exc_info.value.code == "AI_INVALID_OUTPUT"

    redacted = review_ai_output(
        ai_payload(
            diagnosis="failed with token=must-not-persist",
            recommendation="rotate password=hunter2",
            proposed_action="service.status",
            risk_level="low",
            require_human=False,
        ),
        registry=registry,
    )
    serialized = json.dumps(redacted.output)
    assert "must-not-persist" not in serialized
    assert "hunter2" not in serialized
    assert "REDACTED" in serialized


def test_ai_input_redaction_and_size_limits():
    context = {
        "incident_id": "INC-2026-REACT",
        "source": "alertmanager",
        "service": "payments",
        "target": "node-1",
        "severity": "high",
        "alert": {
            "alert_name": "HighErrorRate",
            "labels": {"token": "secret-label-value", "service": "payments"},
        },
        "logs": "Authorization: Bearer abcdef123456 password=hunter2 visible line",
        "metrics": {"api_key": "sk-live-secret", "latency_ms": 420},
        "remediation_result": {"error": "token=supersecretvalue", "success": False},
    }
    safe = build_ai_input(context)
    serialized = json.dumps(safe)
    for secret in (
        "secret-label-value",
        "abcdef123456",
        "hunter2",
        "sk-live-secret",
        "supersecretvalue",
    ):
        assert secret not in serialized
    assert safe["incident_id"] == "INC-2026-REACT"
    assert "visible line" in safe["logs"]
    assert safe["metrics"]["latency_ms"] == 420

    with pytest.raises(ApiError) as exc_info:
        build_ai_input({"incident_id": "INC-1", "unknown_field": "x"})
    assert exc_info.value.code == "VALIDATION_ERROR"

    with pytest.raises(ApiError):
        build_ai_input({"service": "missing-id"})


def make_client(handler) -> OpenClawClient:
    return OpenClawClient(
        "http://openclaw.test",
        api_key="test-openclaw-key",
        agent_id="ops-agent",
        responses_path="/v1/responses",
        timeout_seconds=2,
        max_response_bytes=65536,
        transport=httpx.MockTransport(handler),
    )


def test_adapter_parses_responses_api_fixture_and_redacts_request():
    requests = []
    output = ai_payload("INC-2026-ADAPTER")

    def handler(request: httpx.Request) -> httpx.Response:
        body = json.loads(request.content.decode("utf-8"))
        requests.append(
            {
                "url": str(request.url),
                "headers": dict(request.headers),
                "body": body,
            }
        )
        return httpx.Response(
            200,
            json={
                "output": [
                    {
                        "type": "message",
                        "content": [
                            {"type": "output_text", "text": json.dumps(output)}
                        ],
                    }
                ]
            },
        )

    client = make_client(handler)
    adapter = OpenClawAdapter(client, settings=Settings())
    context = {
        "incident_id": "INC-2026-ADAPTER",
        "source": "alertmanager",
        "service": "payments",
        "target": "node-1",
        "severity": "high",
        "alert": {"labels": {"token": "must-not-send"}},
        "logs": "password=must-not-send",
        "metrics": {"api_key": "must-not-send"},
        "remediation_result": {"success": False},
    }
    result = adapter.evaluate(context)
    assert result.output["incident_id"] == "INC-2026-ADAPTER"
    assert result.output["risk_level"] == "medium"
    assert set(result.output) == set(AI_VALID_OUTPUT)
    assert requests[0]["url"] == "http://openclaw.test/v1/responses"
    assert requests[0]["headers"]["authorization"] == "Bearer test-openclaw-key"
    assert requests[0]["body"]["agent_id"] == "ops-agent"
    sent = json.dumps(requests[0]["body"])
    assert "must-not-send" not in sent
    client.close()


def test_adapter_rejects_invalid_outputs_and_upstream_failures():
    def run_with_response(response_factory):
        def handler(request):
            return response_factory(request)

        client = make_client(handler)
        adapter = OpenClawAdapter(client, settings=Settings())
        return adapter, client

    valid_output = ai_payload("INC-2026-BAD")

    def missing_field(request):
        broken = dict(valid_output)
        broken.pop("recommendation")
        return httpx.Response(200, json=broken)

    adapter, client = run_with_response(missing_field)
    try:
        with pytest.raises(ApiError) as exc_info:
            adapter.diagnose({"incident_id": "INC-2026-BAD"})
        assert exc_info.value.code == "AI_INVALID_OUTPUT"
    finally:
        client.close()

    def invalid_json(request):
        return httpx.Response(200, json={"output_text": "not-json"})

    adapter, client = run_with_response(invalid_json)
    try:
        with pytest.raises(OpenClawError) as exc_info:
            adapter.diagnose({"incident_id": "INC-2026-BAD"})
        assert exc_info.value.code == "AI_INVALID_OUTPUT"
    finally:
        client.close()

    def empty(request):
        return httpx.Response(200, content=b"")

    adapter, client = run_with_response(empty)
    try:
        with pytest.raises(OpenClawError) as exc_info:
            adapter.diagnose({"incident_id": "INC-2026-BAD"})
        assert exc_info.value.code == "AI_EMPTY_RESPONSE"
    finally:
        client.close()

    def upstream_error(request):
        return httpx.Response(503, json={"error": "overloaded"})

    adapter, client = run_with_response(upstream_error)
    try:
        with pytest.raises(OpenClawError) as exc_info:
            adapter.diagnose({"incident_id": "INC-2026-BAD"})
        assert exc_info.value.code == "AI_UPSTREAM_ERROR"
        assert exc_info.value.retryable is True
    finally:
        client.close()

    def timeout(request):
        raise httpx.ReadTimeout("timed out", request=request)

    adapter, client = run_with_response(timeout)
    try:
        with pytest.raises(OpenClawError) as exc_info:
            adapter.diagnose({"incident_id": "INC-2026-BAD"})
        assert exc_info.value.code == "AI_TIMEOUT"
    finally:
        client.close()

    def oversized(request):
        return httpx.Response(200, content=b"{" + b"x" * 1000 + b"}")

    client = OpenClawClient(
        "http://openclaw.test",
        transport=httpx.MockTransport(oversized),
        max_response_bytes=100,
    )
    adapter = OpenClawAdapter(client, settings=Settings())
    try:
        with pytest.raises(OpenClawError) as exc_info:
            adapter.diagnose({"incident_id": "INC-2026-BAD"})
        assert exc_info.value.code == "AI_UPSTREAM_ERROR"
    finally:
        client.close()


def test_ai_output_unknown_action_and_writeback():
    output = ai_payload("INC-2026-WRITE")
    captured = {}

    def openclaw_handler(request):
        return httpx.Response(200, json=output)

    client = make_client(openclaw_handler)
    adapter = OpenClawAdapter(client, settings=Settings())
    adapter.diagnose({"incident_id": "INC-2026-WRITE"})
    client.close()

    def api_handler(request):
        captured["url"] = str(request.url)
        captured["auth"] = request.headers.get("authorization")
        captured["body"] = json.loads(request.content.decode("utf-8"))
        return httpx.Response(200, json={"status": "AWAITING_HUMAN"})

    response = adapter.write_diagnosis(
        "INC-2026-WRITE",
        output,
        api_base_url="http://api.test",
        api_token="api-token-for-test",
        transport=httpx.MockTransport(api_handler),
    )
    assert response == {"status": "AWAITING_HUMAN"}
    assert captured["url"] == "http://api.test/api/v1/incidents/INC-2026-WRITE/ai-diagnosis"
    assert captured["auth"] == "Bearer api-token-for-test"
    assert captured["body"]["proposed_action"] == "service.restart"

    def rejected_handler(request):
        return httpx.Response(422, json={"code": "AI_INVALID_OUTPUT", "message": "bad"})

    with pytest.raises(OpenClawError):
        adapter.write_diagnosis(
            "INC-2026-WRITE",
            output,
            api_base_url="http://api.test",
            api_token="t",
            transport=httpx.MockTransport(rejected_handler),
        )
