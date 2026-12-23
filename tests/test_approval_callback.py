from __future__ import annotations

import json
import subprocess
import time
from datetime import timedelta
from pathlib import Path

import httpx
import pytest
from fastapi.testclient import TestClient

from aiops.api import create_app
from aiops.action_wrapper.registry import ActionDefinition, ActionRegistry
from aiops.approvals.notification import (
    NotificationAdapter,
    NotificationError,
    NotificationHubClient,
    build_approval_notification,
)
from aiops.security import params_hash, sign_callback, utcnow

from conftest import (
    TEST_CALLBACK_SECRET,
    create_incident,
    make_settings,
    transition,
)

REPO = Path(__file__).resolve().parents[1]


def sign_and_post(
    client,
    payload: dict,
    *,
    secret: str = TEST_CALLBACK_SECRET,
    timestamp: str | int | None = None,
    signature: str | None = None,
    raw: bytes | None = None,
):
    raw_body = raw if raw is not None else json.dumps(payload, separators=(",", ":")).encode("utf-8")
    ts = str(int(time.time()) if timestamp is None else timestamp)
    sig = signature
    if sig is None:
        sig = "sha256=" + sign_callback(secret, ts, raw_body)
    headers = {
        "Content-Type": "application/json",
        "X-Notify-Timestamp": ts,
    }
    if sig != "":
        headers["X-Notify-Signature"] = sig
    return client.post(
        "/api/v1/callbacks/notification-hub", content=raw_body, headers=headers
    )


def prepare_awaiting(
    client,
    headers,
    *,
    approval_id: str,
    notification_action_id: str | None = None,
    fingerprint: str = "fp-callback",
    service: str = "payments",
    expires_at=None,
):
    incident_id = create_incident(client, headers, fingerprint=fingerprint)["incident_id"]
    transition(client, headers, incident_id, "REMEDIATING")
    transition(client, headers, incident_id, "AI_ANALYZING")
    extra = {
        "approval_id": approval_id,
        "proposed_action": "service.restart",
        "approved_params": {"service": service},
    }
    if expires_at is not None:
        extra["approval_expires_at"] = expires_at
    transition(client, headers, incident_id, "AWAITING_HUMAN", **extra)
    approvals = client.get(
        f"/api/v1/incidents/{incident_id}/approvals", headers=headers
    ).json()["approvals"]
    assert approvals[0]["approval_id"] == approval_id
    if notification_action_id:
        bind = client.post(
            f"/api/v1/incidents/{incident_id}/approval-actions",
            json={
                "approval_id": approval_id,
                "notification_action_id": notification_action_id,
            },
            headers=headers,
        )
        assert bind.status_code == 200, bind.text
    return incident_id, approvals[0]


def test_notification_confirm_callback_approves_once_with_workflow_trigger(tmp_path):
    workflow_calls = []

    def workflow_handler(request: httpx.Request) -> httpx.Response:
        workflow_calls.append(
            {
                "url": str(request.url),
                "headers": dict(request.headers),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(202, json={"accepted": True})

    settings = make_settings(
        tmp_path,
        stackstorm_recovery_webhook_url="http://stackstorm.test/api/v1/webhooks/aiops/approval-recovery",
    )
    app = create_app(
        settings, stackstorm_transport=httpx.MockTransport(workflow_handler)
    )
    headers = {"Authorization": "Bearer test-api-token"}
    try:
        with TestClient(app) as client:
            incident_id, approval = prepare_awaiting(
                client,
                headers,
                approval_id="apr-notify-1",
                notification_action_id="notify-action-1",
            )
            callback = {
                "event": "notify.action",
                "action": {
                    "id": "notify-action-1",
                    "request_id": "notify-req-1",
                    "title": "approval",
                    "status": "confirmed",
                    "decision": "confirm",
                    "created_at": "2026-12-21T00:00:00Z",
                    "expires_at": approval["expires_at"],
                    "decided_at": "2026-12-21T00:01:00Z",
                },
                "timestamp": "2026-12-21T00:01:00Z",
            }
            first = sign_and_post(client, callback)
            assert first.status_code == 200, first.text
            body = first.json()
            assert body["status"] == "REMEDIATING"
            assert body["approval"]["decision"] == "approved"
            assert body["recovery_workflow"]["triggered"] is True
            assert body["idempotent"] is False
            assert len(workflow_calls) == 1
            workflow_body = workflow_calls[0]["body"]
            assert workflow_body["workflow"] == "approval_recovery"
            assert workflow_body["payload"]["incident_id"] == incident_id
            assert workflow_body["payload"]["approval_id"] == "apr-notify-1"
            assert workflow_body["payload"]["approved_action"] == "service.restart"
            assert workflow_body["payload"]["approved_params"] == {"service": "payments"}
            assert workflow_body["payload"]["approved_params_hash"] == params_hash(
                {"service": "payments"}
            )

            replay = sign_and_post(client, callback)
            assert replay.status_code == 200
            assert replay.json()["idempotent"] is True
            assert len(workflow_calls) == 1

            conflicting = {
                **callback,
                "action": {**callback["action"], "status": "cancelled", "decision": "cancel"},
            }
            conflict = sign_and_post(client, conflicting)
            assert conflict.status_code == 409
            assert conflict.json()["code"] == "ACTION_ALREADY_DECIDED"

            timeline = client.get(
                f"/api/v1/incidents/{incident_id}/timeline", headers=headers
            ).json()["events"]
            event_types = [event["event_type"] for event in timeline]
            assert event_types.count("approval_approved") == 1
            assert event_types.count("recovery_workflow_requested") == 1
    finally:
        app.state.engine.dispose()


def test_callback_signature_timestamp_rejection_and_secret_not_configured(tmp_path):
    settings = make_settings(tmp_path)
    app = create_app(settings)
    headers = {"Authorization": "Bearer test-api-token"}
    try:
        with TestClient(app) as client:
            incident_id, approval = prepare_awaiting(
                client,
                headers,
                approval_id="apr-sig-1",
                notification_action_id="notify-sig-1",
            )
            payload = {
                "event": "notify.action",
                "action": {"id": "notify-sig-1", "decision": "confirm"},
            }
            wrong = sign_and_post(client, payload, signature="sha256=" + "0" * 64)
            assert wrong.status_code == 401
            assert wrong.json()["code"] == "CALLBACK_SIGNATURE_INVALID"

            old = sign_and_post(client, payload, timestamp=int(time.time()) - 3600)
            assert old.status_code == 401
            assert old.json()["code"] == "CALLBACK_TIMESTAMP_INVALID"

            future = sign_and_post(client, payload, timestamp=int(time.time()) + 3600)
            assert future.status_code == 401
            assert future.json()["code"] == "CALLBACK_TIMESTAMP_INVALID"

            missing = sign_and_post(client, payload, signature="")
            assert missing.status_code == 401
            assert missing.json()["code"] == "CALLBACK_SIGNATURE_INVALID"

            status = client.get(
                f"/api/v1/incidents/{incident_id}", headers=headers
            ).json()
            assert status["status"] == "AWAITING_HUMAN"
    finally:
        app.state.engine.dispose()

    no_secret_settings = make_settings(
        tmp_path, database_url=f"sqlite:///{tmp_path / 'no-secret.db'}", callback_secret=None
    )
    no_secret_app = create_app(no_secret_settings)
    try:
        with TestClient(no_secret_app) as client:
            response = sign_and_post(client, {"event": "notify.action", "action": {}})
            assert response.status_code == 503
            assert response.json()["code"] == "CALLBACK_NOT_CONFIGURED"
    finally:
        no_secret_app.state.engine.dispose()


def test_callback_unknown_action_binding_mismatch_and_unsupported_decision(client, auth_headers):
    incident_id, approval = prepare_awaiting(
        client,
        auth_headers,
        approval_id="apr-bind-1",
        notification_action_id="notify-bind-1",
    )
    unknown = sign_and_post(
        client,
        {
            "event": "notify.action",
            "action": {"id": "notify-unknown", "decision": "confirm"},
        },
    )
    assert unknown.status_code == 404
    assert unknown.json()["code"] == "UNKNOWN_ACTION_ID"

    mismatch = sign_and_post(
        client,
        {
            "incident_id": incident_id,
            "action_id": "apr-bind-1",
            "decision": "approve",
            "approved_action": "service.restart",
            "approved_params_hash": params_hash({"service": "wrong"}),
            "operator": "human-1",
            "occurred_at": "2026-12-21T07:10:00Z",
        },
    )
    assert mismatch.status_code == 409
    assert mismatch.json()["code"] == "APPROVAL_BINDING_MISMATCH"

    wrong_action = sign_and_post(
        client,
        {
            "incident_id": incident_id,
            "action_id": "apr-bind-1",
            "decision": "approve",
            "approved_action": "deploy.run",
            "approved_params_hash": params_hash({"service": "payments"}),
            "operator": "human-1",
            "occurred_at": "2026-12-21T07:10:00Z",
        },
    )
    assert wrong_action.status_code == 409
    assert wrong_action.json()["code"] == "APPROVAL_BINDING_MISMATCH"

    wrong_incident = sign_and_post(
        client,
        {
            "incident_id": "INC-2026-OTHER",
            "action_id": "apr-bind-1",
            "decision": "approve",
            "approved_action": "service.restart",
            "approved_params_hash": params_hash({"service": "payments"}),
            "operator": "human-1",
            "occurred_at": "2026-12-21T07:10:00Z",
        },
    )
    assert wrong_incident.status_code == 409
    assert wrong_incident.json()["code"] == "APPROVAL_BINDING_MISMATCH"

    unsupported = sign_and_post(
        client,
        {
            "incident_id": incident_id,
            "action_id": "apr-bind-1",
            "decision": "delete_everything",
            "operator": "human-1",
            "occurred_at": "2026-12-21T07:10:00Z",
        },
    )
    assert unsupported.status_code == 400
    assert unsupported.json()["code"] == "UNSUPPORTED_DECISION"

    still = client.get(
        f"/api/v1/incidents/{incident_id}", headers=auth_headers
    ).json()
    assert still["status"] == "AWAITING_HUMAN"


def test_notification_confirm_requires_concrete_params_binding(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-unbound-callback"
    )["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    transition(client, auth_headers, incident_id, "AI_ANALYZING")
    transition(
        client,
        auth_headers,
        incident_id,
        "AWAITING_HUMAN",
        approval_id="apr-unbound-1",
        proposed_action="service.restart",
    )
    bind = client.post(
        f"/api/v1/incidents/{incident_id}/approval-actions",
        json={
            "approval_id": "apr-unbound-1",
            "notification_action_id": "notify-unbound-1",
        },
        headers=auth_headers,
    )
    assert bind.status_code == 200, bind.text
    approvals = client.get(
        f"/api/v1/incidents/{incident_id}/approvals", headers=auth_headers
    ).json()["approvals"]
    assert approvals[0]["approved_params_hash"] == "sha256:unbound"

    rejected = sign_and_post(
        client,
        {
            "event": "notify.action",
            "action": {"id": "notify-unbound-1", "decision": "confirm"},
        },
    )
    assert rejected.status_code == 409
    assert rejected.json()["code"] == "APPROVAL_BINDING_MISMATCH"
    still = client.get(
        f"/api/v1/incidents/{incident_id}", headers=auth_headers
    ).json()
    assert still["status"] == "AWAITING_HUMAN"
    still_approvals = client.get(
        f"/api/v1/incidents/{incident_id}/approvals", headers=auth_headers
    ).json()["approvals"]
    assert still_approvals[0]["decision"] == "pending"


def test_notification_confirm_binds_empty_params_only_for_truly_parameterless_action(tmp_path):
    registry = ActionRegistry()
    for name, schema in (
        (
            "demo.parameterless",
            {
                "type": "object",
                "properties": {},
                "required": [],
                "additionalProperties": False,
            },
        ),
        (
            "demo.optional",
            {
                "type": "object",
                "properties": {"flag": {"type": "boolean"}},
                "additionalProperties": False,
            },
        ),
    ):
        registry.register(
            ActionDefinition(
                name=name,
                description="callback binding test",
                schema=schema,
                handler=lambda ctx: {},
            )
        )
    settings = make_settings(tmp_path)
    app = create_app(settings, registry=registry)
    headers = {"Authorization": "Bearer test-api-token"}
    try:
        with TestClient(app) as client:
            incident_id = create_incident(
                client, headers, fingerprint="fp-empty-params-callback"
            )["incident_id"]
            transition(client, headers, incident_id, "REMEDIATING")
            transition(client, headers, incident_id, "AI_ANALYZING")
            transition(
                client,
                headers,
                incident_id,
                "AWAITING_HUMAN",
                approval_id="apr-paramless-1",
                proposed_action="demo.parameterless",
            )
            approvals = client.get(
                f"/api/v1/incidents/{incident_id}/approvals", headers=headers
            ).json()["approvals"]
            assert approvals[0]["approved_params_hash"] == params_hash({})
            bound = client.post(
                f"/api/v1/incidents/{incident_id}/approval-actions",
                json={
                    "approval_id": "apr-paramless-1",
                    "notification_action_id": "notify-paramless-1",
                },
                headers=headers,
            )
            assert bound.status_code == 200, bound.text
            approved = sign_and_post(
                client,
                {
                    "event": "notify.action",
                    "action": {"id": "notify-paramless-1", "decision": "confirm"},
                },
            )
            assert approved.status_code == 200, approved.text
            body = approved.json()
            assert body["status"] == "REMEDIATING"
            assert body["approval"]["decision"] == "approved"
            assert body["approval"]["approved_params_hash"] == params_hash({})

            optional_id = create_incident(
                client, headers, fingerprint="fp-optional-params-callback"
            )["incident_id"]
            transition(client, headers, optional_id, "REMEDIATING")
            transition(client, headers, optional_id, "AI_ANALYZING")
            transition(
                client,
                headers,
                optional_id,
                "AWAITING_HUMAN",
                approval_id="apr-optional-1",
                proposed_action="demo.optional",
            )
            optional_approvals = client.get(
                f"/api/v1/incidents/{optional_id}/approvals", headers=headers
            ).json()["approvals"]
            assert optional_approvals[0]["approved_params_hash"] == "sha256:unbound"
            bound_optional = client.post(
                f"/api/v1/incidents/{optional_id}/approval-actions",
                json={
                    "approval_id": "apr-optional-1",
                    "notification_action_id": "notify-optional-1",
                },
                headers=headers,
            )
            assert bound_optional.status_code == 200, bound_optional.text
            rejected = sign_and_post(
                client,
                {
                    "event": "notify.action",
                    "action": {"id": "notify-optional-1", "decision": "confirm"},
                },
            )
            assert rejected.status_code == 409
            assert rejected.json()["code"] == "APPROVAL_BINDING_MISMATCH"
    finally:
        app.state.engine.dispose()


def test_notification_action_callback_rejects_bad_timestamp_and_incident_binding(
    client, auth_headers
):
    incident_id, _ = prepare_awaiting(
        client,
        auth_headers,
        approval_id="apr-notify-binding",
        notification_action_id="notify-binding",
        fingerprint="fp-notify-binding",
    )
    bad_time = sign_and_post(
        client,
        {
            "event": "notify.action",
            "action": {"id": "notify-binding", "decision": "confirm"},
            "timestamp": "not-a-timestamp",
        },
    )
    assert bad_time.status_code == 400
    assert bad_time.json()["code"] == "BAD_REQUEST"

    mismatch = sign_and_post(
        client,
        {
            "incident_id": "INC-2026-OTHER",
            "event": "notify.action",
            "action": {"id": "notify-binding", "decision": "confirm"},
        },
    )
    assert mismatch.status_code == 409
    assert mismatch.json()["code"] == "APPROVAL_BINDING_MISMATCH"
    still = client.get(
        f"/api/v1/incidents/{incident_id}", headers=auth_headers
    ).json()
    assert still["status"] == "AWAITING_HUMAN"


def test_callback_reject_expiry_takeover_close_and_direct_payload(tmp_path):
    settings = make_settings(tmp_path)
    app = create_app(settings)
    headers = {"Authorization": "Bearer test-api-token"}
    try:
        with TestClient(app) as client:
            # Reject via notification-hub cancel mapping
            reject_id, _ = prepare_awaiting(
                client,
                headers,
                approval_id="apr-reject-cb",
                notification_action_id="notify-reject-cb",
                fingerprint="fp-reject-cb",
            )
            rejected = sign_and_post(
                client,
                {
                    "event": "notify.action",
                    "action": {"id": "notify-reject-cb", "decision": "cancel"},
                },
            )
            assert rejected.status_code == 200
            assert rejected.json()["status"] == "ESCALATED"
            assert rejected.json()["approval"]["decision"] == "rejected"

            # Expired action
            soon = (utcnow() + timedelta(milliseconds=60)).isoformat().replace("+00:00", "Z")
            expiry_id, _ = prepare_awaiting(
                client,
                headers,
                approval_id="apr-expire-cb",
                notification_action_id="notify-expire-cb",
                fingerprint="fp-expire-cb",
                expires_at=soon,
            )
            time.sleep(0.08)
            expired = sign_and_post(
                client,
                {
                    "event": "notify.action",
                    "action": {"id": "notify-expire-cb", "decision": "confirm"},
                },
            )
            assert expired.status_code == 409
            assert expired.json()["code"] == "APPROVAL_EXPIRED"
            timeline = client.get(
                f"/api/v1/incidents/{expiry_id}/timeline", headers=headers
            ).json()["events"]
            assert "approval_expired" in [event["event_type"] for event in timeline]
            still = client.get(
                f"/api/v1/incidents/{expiry_id}", headers=headers
            ).json()
            assert still["status"] == "AWAITING_HUMAN"

            # Takeover via direct signed payload
            takeover_id, _ = prepare_awaiting(
                client,
                headers,
                approval_id="apr-takeover",
                fingerprint="fp-takeover",
            )
            takeover_payload = {
                "incident_id": takeover_id,
                "action_id": "apr-takeover",
                "decision": "takeover",
                "approved_action": "service.restart",
                "approved_params_hash": params_hash({"service": "payments"}),
                "operator": "human-takeover",
                "occurred_at": "2026-12-21T07:10:00Z",
            }
            takeover = sign_and_post(client, takeover_payload)
            assert takeover.status_code == 200, takeover.text
            assert takeover.json()["status"] == "AWAITING_HUMAN"
            assert takeover.json()["approval"]["decision"] == "takeover"
            assert takeover.json()["approval"]["approved_by"] == "human-takeover"
            timeline = client.get(
                f"/api/v1/incidents/{takeover_id}/timeline", headers=headers
            ).json()["events"]
            assert "human_takeover" in [event["event_type"] for event in timeline]

            # Close via direct signed payload
            close_id, _ = prepare_awaiting(
                client,
                headers,
                approval_id="apr-close",
                fingerprint="fp-close",
            )
            close_payload = {
                "incident_id": close_id,
                "action_id": "apr-close",
                "decision": "close",
                "approved_action": "service.restart",
                "approved_params_hash": params_hash({"service": "payments"}),
                "operator": "human-closer",
                "occurred_at": "2026-12-21T07:10:00Z",
            }
            closed = sign_and_post(client, close_payload)
            assert closed.status_code == 200, closed.text
            assert closed.json()["status"] == "CLOSED"
            assert closed.json()["resolution"]["manual_close"] is True
            assert closed.json()["resolution"]["operator"] == "human-closer"
            replay = sign_and_post(client, close_payload)
            assert replay.status_code == 200
            assert replay.json()["idempotent"] is True

            # Direct approve payload uses approval_id as action_id
            approve_id, _ = prepare_awaiting(
                client,
                headers,
                approval_id="apr-direct-approve",
                fingerprint="fp-direct-approve",
            )
            approved = sign_and_post(
                client,
                {
                    "incident_id": approve_id,
                    "action_id": "apr-direct-approve",
                    "decision": "approve",
                    "approved_action": "service.restart",
                    "approved_params_hash": params_hash({"service": "payments"}),
                    "operator": "human-direct",
                    "occurred_at": "2026-12-21T07:10:00Z",
                },
            )
            assert approved.status_code == 200, approved.text
            assert approved.json()["status"] == "REMEDIATING"
            assert approved.json()["approval"]["decision"] == "approved"
    finally:
        app.state.engine.dispose()


def test_notification_template_and_hub_client_compatibility():
    incident = {
        "incident_id": "INC-2026-NOTIFY",
        "service": "payments",
        "target": "node-1",
        "severity": "critical",
        "alert": {"alert_name": "HighErrorRate"},
        "ai_diagnosis": {
            "diagnosis": "worker stuck; token=supersecretvalue",
            "recommendation": "restart worker",
            "proposed_action": "service.restart",
            "risk_level": "high",
        },
    }
    approval = {
        "approval_id": "apr-notify-template",
        "approved_action": "service.restart",
        "approved_params_hash": params_hash({"service": "payments"}),
        "expires_at": "2026-12-21T08:00:00Z",
    }
    payload = build_approval_notification(
        incident,
        approval,
        dashboard_url="https://aiops.example.invalid/dashboard/",
        callback_url="https://aiops.example.invalid/api/v1/callbacks/notification-hub",
        channel="default",
        remediation_result={"success": False, "error": "token=must-not-leak"},
        action_ttl_seconds=600,
    )
    content = payload["content"]
    assert "INC-2026-NOTIFY" in content
    assert "HighErrorRate" in content
    assert "node-1" in content
    assert "service.restart" in content
    assert approval["approved_params_hash"] in content
    assert "https://aiops.example.invalid/dashboard/#incident/INC-2026-NOTIFY" in content
    assert "supersecretvalue" not in content
    assert "must-not-leak" not in content
    assert "REDACTED" in content
    assert payload["actions"] is True
    assert payload["action_ttl_seconds"] == 600
    assert payload["callback_url"].startswith("https://")
    assert payload["level"] == "error"
    assert len(payload["title"]) <= 200
    assert len(payload["content"]) <= 5000
    assert len(json.dumps(payload["metadata"]).encode("utf-8")) <= 4096

    seen = []

    def hub_handler(request: httpx.Request) -> httpx.Response:
        seen.append(
            {
                "url": str(request.url),
                "auth": request.headers.get("authorization"),
                "body": json.loads(request.content.decode("utf-8")),
            }
        )
        return httpx.Response(
            200,
            json={
                "accepted": True,
                "delivered": True,
                "action": {"id": "notify-action-created"},
            },
        )

    hub = NotificationHubClient(
        "http://notify.test",
        "notify-token-for-test",
        transport=httpx.MockTransport(hub_handler),
    )
    adapter = NotificationAdapter(
        hub,
        dashboard_url="https://aiops.example.invalid/dashboard/",
        default_channel="default",
        callback_url="https://aiops.example.invalid/api/v1/callbacks/notification-hub",
    )
    response = adapter.send_approval(incident, approval)
    assert response["action"]["id"] == "notify-action-created"
    assert seen[0]["url"] == "http://notify.test/notify"
    assert seen[0]["auth"] == "Bearer notify-token-for-test"
    assert seen[0]["body"]["actions"] is True
    hub.close()

    def hub_failure(request: httpx.Request) -> httpx.Response:
        return httpx.Response(424, json={"delivered": False, "error": "channel down"})

    failing = NotificationHubClient(
        "http://notify.test",
        "token",
        transport=httpx.MockTransport(hub_failure),
    )
    with pytest.raises(NotificationError) as exc_info:
        failing.send(payload)
    assert exc_info.value.code == "NOTIFICATION_FAILED"
    failing.close()

    no_token = NotificationHubClient("http://notify.test", None)
    with pytest.raises(NotificationError) as exc_info:
        no_token.send(payload)
    assert exc_info.value.code == "NOTIFICATION_NOT_CONFIGURED"
    no_token.close()


def test_generic_notification_hub_payload_omits_action_callback_fields():
    incident = {
        "incident_id": "INC-2026-GENERIC",
        "service": "payments",
        "target": "node-1",
        "severity": "critical",
        "alert": {"alert_name": "HighErrorRate"},
    }
    approval = {
        "approval_id": "apr-generic",
        "approved_action": "service.restart",
        "approved_params_hash": params_hash({"service": "payments"}),
        "expires_at": "2026-12-21T08:00:00Z",
    }
    payload = build_approval_notification(
        incident,
        approval,
        dashboard_url="https://aiops.example.invalid/dashboard/",
        callback_url="https://aiops.example.invalid/api/v1/callbacks/notification-hub",
        channel="default",
        include_actions=False,
    )
    allowed = {"title", "content", "level", "channel", "tags", "metadata", "type"}
    assert set(payload) <= allowed
    assert "actions" not in payload
    assert "action_ttl_seconds" not in payload
    assert "callback_url" not in payload
    assert "https://aiops.example.invalid/dashboard/#incident/INC-2026-GENERIC" in payload["content"]

    seen = []

    def hub_handler(request: httpx.Request) -> httpx.Response:
        seen.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(
            200,
            json={"accepted": True, "delivered": True, "request_id": "req-generic"},
        )

    hub = NotificationHubClient(
        "http://notify.test",
        "notify-token-for-test",
        transport=httpx.MockTransport(hub_handler),
    )
    adapter = NotificationAdapter(
        hub,
        dashboard_url="https://aiops.example.invalid/dashboard/",
        default_channel="default",
        actions_enabled=False,
    )
    response = adapter.send_approval(incident, approval)
    assert response["delivered"] is True
    assert seen[0]["channel"] == "default"
    assert "actions" not in seen[0]
    hub.close()
