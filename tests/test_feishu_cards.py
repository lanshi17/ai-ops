from __future__ import annotations

import json
from datetime import timedelta
from typing import Any

import httpx
from fastapi.testclient import TestClient

from aiops.feishu import (
    FeishuApiError,
    FeishuClient,
    build_approval_card,
)
from aiops.security import isoformat_z, params_hash, utcnow
from aiops.triage_worker import TriageStateStore, TriageWorker

from test_triage_worker import (
    FakeDshClient,
    FakeHub,
    FakeIncidentApi,
    FakeWrapper,
    _custom_registry,
    _incident,
    _output,
)


VERIFICATION_TOKEN = "test-feishu-verification-token"
CHAT_ID = "oc_ops_group"
USER_OPEN_ID = "ou_oncall_user"


def _card_app(tmp_path, **overrides):
    from conftest import make_settings
    from aiops.api import create_app

    base = dict(
        feishu_event_verification_token=VERIFICATION_TOKEN,
        feishu_event_encrypt_key=None,
        feishu_allowed_chat_ids=(CHAT_ID,),
        feishu_allowed_open_ids=(USER_OPEN_ID,),
        feishu_app_id="cli_test_app",
        feishu_app_secret="test-app-secret",
        feishu_approval_cards_enabled=True,
        feishu_approval_chat_id=CHAT_ID,
        dashboard_url="https://aiops.example.invalid/dashboard/",
    )
    base.update(overrides)
    settings = make_settings(tmp_path, **base)
    return create_app(settings), settings


def _pending_approval(client: TestClient, headers: dict[str, str], incident_id: str):
    from conftest import create_incident, transition

    approval_id = f"apr-{incident_id[-10:].lower()}"
    transition(client, headers, incident_id, "REMEDIATING", request_id="card-t1")
    transition(client, headers, incident_id, "AI_ANALYZING", request_id="card-t2")
    transition(
        client,
        headers,
        incident_id,
        "AWAITING_HUMAN",
        approval_id=approval_id,
        proposed_action="service.restart",
        approved_params={"service": "payments"},
        request_id="card-t3",
    )
    approvals = client.get(
        f"/api/v1/incidents/{incident_id}/approvals", headers=headers
    ).json()["approvals"]
    return next(item for item in approvals if item["approval_id"] == approval_id)


def _card_event_payload(
    *,
    incident_id: str,
    approval: dict[str, Any],
    decision: str = "approve",
    open_id: str = USER_OPEN_ID,
    chat_id: str = CHAT_ID,
    event_id: str = "evt_card_1",
) -> dict[str, Any]:
    return {
        "schema": "2.0",
        "header": {
            "event_id": event_id,
            "event_type": "card.action.trigger",
            "token": VERIFICATION_TOKEN,
        },
        "event": {
            "operator": {"open_id": open_id},
            "context": {"chat_id": chat_id, "open_message_id": "om_card_1"},
            "action": {
                "value": {
                    "kind": "approval_card",
                    "decision": decision,
                    "incident_id": incident_id,
                    "approval_id": approval["approval_id"],
                    "approved_action": approval["approved_action"],
                    "approved_params_hash": approval["approved_params_hash"],
                }
            },
        },
    }


def test_feishu_card_approve_and_reject_callbacks(tmp_path):
    app, _ = _card_app(tmp_path)
    headers = {"Authorization": "Bearer test-api-token"}
    with TestClient(app) as client:
        from conftest import create_incident

        approved_incident = create_incident(
            client, headers, fingerprint="fp-card-approve-1"
        )["incident_id"]
        approval = _pending_approval(client, headers, approved_incident)
        response = client.post(
            "/api/v1/feishu/events",
            json=_card_event_payload(
                incident_id=approved_incident,
                approval=approval,
                decision="approve",
            ),
        )
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["accepted"] is True
        assert result["decision"] == "approve"
        assert result["actor"] == f"feishu:{USER_OPEN_ID}"
        assert result["status"] == "REMEDIATING"
        incident = client.get(
            f"/api/v1/incidents/{approved_incident}", headers=headers
        ).json()
        assert incident["status"] == "REMEDIATING"
        assert incident["ai_diagnosis"] is None
        approval_after = client.get(
            f"/api/v1/incidents/{approved_incident}/approvals", headers=headers
        ).json()["approvals"][0]
        assert approval_after["decision"] == "approved"
        assert approval_after["approved_by"] == f"feishu:{USER_OPEN_ID}"

        reject_incident = create_incident(
            client, headers, fingerprint="fp-card-reject-1"
        )["incident_id"]
        reject_approval = _pending_approval(client, headers, reject_incident)
        rejected = client.post(
            "/api/v1/feishu/events",
            json=_card_event_payload(
                incident_id=reject_incident,
                approval=reject_approval,
                decision="reject",
                event_id="evt_card_2",
            ),
        )
        assert rejected.status_code == 200, rejected.text
        assert rejected.json()["accepted"] is True
        assert rejected.json()["status"] == "ESCALATED"

        # Unauthorized sender is ignored and does not change the approval.
        denied_incident = create_incident(
            client, headers, fingerprint="fp-card-denied-1"
        )["incident_id"]
        denied_approval = _pending_approval(client, headers, denied_incident)
        denied = client.post(
            "/api/v1/feishu/events",
            json=_card_event_payload(
                incident_id=denied_incident,
                approval=denied_approval,
                open_id="ou_intruder",
                event_id="evt_card_3",
            ),
        )
        assert denied.status_code == 200, denied.text
        assert denied.json() == {"ok": True, "ignored": "sender_not_allowed"}
        still_pending = client.get(
            f"/api/v1/incidents/{denied_incident}", headers=headers
        ).json()
        assert still_pending["status"] == "AWAITING_HUMAN"
    app.state.engine.dispose()


def test_legacy_feishu_card_callback_payload(tmp_path):
    app, _ = _card_app(tmp_path)
    headers = {"Authorization": "Bearer test-api-token"}
    with TestClient(app) as client:
        from conftest import create_incident

        incident_id = create_incident(
            client, headers, fingerprint="fp-card-legacy-1"
        )["incident_id"]
        approval = _pending_approval(client, headers, incident_id)
        legacy = {
            "open_id": USER_OPEN_ID,
            "open_chat_id": CHAT_ID,
            "token": VERIFICATION_TOKEN,
            "action": {
                "value": {
                    "kind": "approval_card",
                    "decision": "approve",
                    "incident_id": incident_id,
                    "approval_id": approval["approval_id"],
                    "approved_action": approval["approved_action"],
                    "approved_params_hash": approval["approved_params_hash"],
                }
            },
        }
        response = client.post("/api/v1/feishu/events", json=legacy)
        assert response.status_code == 200, response.text
        assert response.json()["accepted"] is True
        bad = client.post(
            "/api/v1/feishu/events",
            json={**legacy, "token": "wrong-token"},
        )
        assert bad.status_code == 403
    app.state.engine.dispose()


def test_build_approval_card_and_send_card_http():
    incident = {
        "incident_id": "INC-2026-CARD1",
        "service": "payments",
        "target": "node-1",
        "machine_id": "node-1",
        "severity": "high",
        "alert": {"alert_name": "HighErrorRate"},
        "ai_diagnosis": {"diagnosis": "secret-free diagnosis", "recommendation": "restart"},
    }
    approval = {
        "approval_id": "apr-card-1",
        "approved_action": "service.restart",
        "approved_params_hash": "sha256:" + "a" * 64,
        "expires_at": "2026-12-24T12:15:00Z",
    }
    card = build_approval_card(
        incident,
        approval,
        dashboard_url="https://aiops.example.invalid/dashboard/",
    )
    assert card["header"]["title"]["content"].startswith("AIOps 审批")
    actions = card["elements"][1]["actions"]
    approve_value = actions[0]["value"]
    reject_value = actions[1]["value"]
    assert approve_value["kind"] == "approval_card"
    assert approve_value["decision"] == "approve"
    assert approve_value["approval_id"] == "apr-card-1"
    assert approve_value["approved_params_hash"] == approval["approved_params_hash"]
    assert reject_value["decision"] == "reject"
    assert actions[2]["multi_url"]["url"].endswith("/dashboard/incidents/INC-2026-CARD1")

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/open-apis/auth/v3/tenant_access_token/internal":
            return httpx.Response(
                200,
                json={"code": 0, "tenant_access_token": "t-token", "expire": 7200},
            )
        if request.url.path == "/open-apis/im/v1/messages":
            return httpx.Response(
                200, json={"code": 0, "data": {"message_id": "om_card_sent"}}
            )
        return httpx.Response(404, json={"code": 1, "msg": "not found"})

    client = FeishuClient(
        "app-id",
        "app-secret",
        transport=httpx.MockTransport(handler),
    )
    try:
        message_id = client.send_card(CHAT_ID, card)
    finally:
        client.close()
    assert message_id == "om_card_sent"
    send_request = next(
        req for req in requests if req.url.path == "/open-apis/im/v1/messages"
    )
    assert send_request.url.params["receive_id_type"] == "chat_id"
    body = json.loads(send_request.content.decode("utf-8"))
    assert body["receive_id"] == CHAT_ID
    assert body["msg_type"] == "interactive"
    sent_card = json.loads(body["content"])
    assert sent_card["header"]["title"]["content"].startswith("AIOps 审批")

    failing = FeishuClient(
        "app-id",
        "app-secret",
        transport=httpx.MockTransport(
            lambda request: httpx.Response(200, json={"code": 0, "tenant_access_token": "t"})
            if "tenant_access_token" in str(request.url)
            else httpx.Response(400, json={"code": 99, "msg": "bad card"})
        ),
    )
    try:
        try:
            failing.send_card(CHAT_ID, card)
        except FeishuApiError as exc:
            assert "Feishu card send failed" in str(exc)
        else:  # pragma: no cover
            raise AssertionError("expected FeishuApiError")
    finally:
        failing.close()


def test_worker_sends_feishu_approval_card_instead_of_hub(tmp_path):
    from conftest import make_settings
    from aiops.action_wrapper.registry import build_default_registry

    now = utcnow()
    registry = build_default_registry(make_settings(tmp_path))
    settings = make_settings(
        tmp_path,
        triage_notification_channel="feishu",
        notification_actions_enabled=False,
        feishu_approval_cards_enabled=True,
        feishu_approval_chat_id=CHAT_ID,
    )
    incident = _incident(now)
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="service.restart",
            risk_level="low",
            require_human=True,
        )
    )
    dsh.output["proposed_params"] = {"service": "payments"}

    class CardClient:
        def __init__(self):
            self.sent = []
            self.fail = False

        def send_card(self, chat_id, card):
            if self.fail:
                raise FeishuApiError("card failed")
            self.sent.append((chat_id, card))
            return "om_card_1"

        def close(self):
            return None

    cards = CardClient()
    hub = FakeHub()
    worker = TriageWorker(
        settings,
        api=api,
        registry=registry,
        dsh_client=dsh,
        action_wrapper=FakeWrapper(),
        notification_hub=hub,
        state_store=TriageStateStore(str(tmp_path / "card-state.db")),
        feishu_card_client=cards,
    )
    try:
        summary = worker.poll_once(now=now)
        cards.fail = True
        # A fresh incident retries approval card delivery without falling back.
        assert summary["notified"] == 1
        assert len(cards.sent) == 1
        chat_id, card = cards.sent[0]
        assert chat_id == CHAT_ID
        assert card["elements"][1]["actions"][0]["value"]["kind"] == "approval_card"
        assert hub.sent == []
    finally:
        worker.close()


def test_worker_feishu_card_failure_retries_without_hub(tmp_path):
    from conftest import make_settings
    from aiops.action_wrapper.registry import build_default_registry

    now = utcnow()
    registry = build_default_registry(make_settings(tmp_path))
    settings = make_settings(
        tmp_path,
        triage_notification_channel="feishu",
        notification_actions_enabled=False,
        feishu_approval_cards_enabled=True,
        feishu_approval_chat_id=CHAT_ID,
    )
    incident = _incident(now)
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="service.restart",
            risk_level="low",
            require_human=True,
        )
    )
    dsh.output["proposed_params"] = {"service": "payments"}

    class FlakyCards:
        def __init__(self):
            self.fail = True
            self.sent = []

        def send_card(self, chat_id, card):
            if self.fail:
                raise FeishuApiError("card upstream down")
            self.sent.append((chat_id, card))
            return "om_card_2"

        def close(self):
            return None

    cards = FlakyCards()
    hub = FakeHub()
    worker = TriageWorker(
        settings,
        api=api,
        registry=registry,
        dsh_client=dsh,
        action_wrapper=FakeWrapper(),
        notification_hub=hub,
        state_store=TriageStateStore(str(tmp_path / "retry-card-state.db")),
        feishu_card_client=cards,
    )
    try:
        first = worker.poll_once(now=now)
        state = worker.state.get(incident["incident_id"])
        assert first["notified"] == 0 and first["errors"]
        assert state["stage"] == "notify_approval" and state["attempts"] == 1
        cards.fail = False
        second = worker.poll_once(now=now)
        assert second["notified"] == 1
        assert len(cards.sent) == 1
        assert hub.sent == []
    finally:
        worker.close()
