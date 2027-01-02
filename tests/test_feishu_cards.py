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
    card_content = card["elements"][0]["text"]["content"]
    assert f"@机器人 INC-2026-CARD1" in card_content
    assert "替代当前待审批方案" in card_content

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


def test_feishu_card_action_requires_configured_approval_chat_and_user(tmp_path):
    headers = {"Authorization": "Bearer test-api-token"}
    app, _ = _card_app(tmp_path, feishu_approval_chat_id="oc_other_approval")
    with TestClient(app) as client:
        from conftest import create_incident

        incident_id = create_incident(
            client, headers, fingerprint="fp-card-wrong-chat-1"
        )["incident_id"]
        approval = _pending_approval(client, headers, incident_id)
        rejected = client.post(
            "/api/v1/feishu/events",
            json=_card_event_payload(
                incident_id=incident_id,
                approval=approval,
                chat_id=CHAT_ID,
                event_id="evt_card_wrong_chat",
            ),
        )
        assert rejected.status_code == 200, rejected.text
        assert rejected.json() == {"ok": True, "ignored": "chat_not_allowed"}
        still_pending = client.get(
            f"/api/v1/incidents/{incident_id}", headers=headers
        ).json()
        assert still_pending["status"] == "AWAITING_HUMAN"
    app.state.engine.dispose()

    # Existing contract: a configured chat allowlist is sufficient even when
    # the user allowlist is empty (sender filtering is opt-in).
    chat_only = tmp_path / "chat-only-allowlist"
    chat_only.mkdir(parents=True, exist_ok=True)
    app2, _ = _card_app(chat_only, feishu_allowed_open_ids=())
    with TestClient(app2) as client:
        from conftest import create_incident

        incident_id = create_incident(
            client, headers, fingerprint="fp-card-chat-only-1"
        )["incident_id"]
        approval = _pending_approval(client, headers, incident_id)
        accepted = client.post(
            "/api/v1/feishu/events",
            json=_card_event_payload(
                incident_id=incident_id,
                approval=approval,
                open_id="ou_other_user",
                event_id="evt_card_chat_only",
            ),
        )
        assert accepted.status_code == 200, accepted.text
        assert accepted.json()["accepted"] is True
        updated = client.get(
            f"/api/v1/incidents/{incident_id}", headers=headers
        ).json()
        assert updated["status"] == "REMEDIATING"
    app2.state.engine.dispose()

    compat = tmp_path / "card-open-chat"
    compat.mkdir(parents=True, exist_ok=True)
    app3, _ = _card_app(compat)
    with TestClient(app3) as client:
        from conftest import create_incident

        conflict_incident = create_incident(
            client, headers, fingerprint="fp-card-chat-conflict-1"
        )["incident_id"]
        conflict_approval = _pending_approval(client, headers, conflict_incident)
        conflict_payload = _card_event_payload(
            incident_id=conflict_incident,
            approval=conflict_approval,
            event_id="evt_card_chat_conflict",
        )
        conflict_payload["event"]["context"]["open_chat_id"] = "oc_other"
        conflict = client.post("/api/v1/feishu/events", json=conflict_payload)
        assert conflict.status_code == 200, conflict.text
        assert conflict.json() == {"ok": True, "ignored": "conflicting_chat_id"}
        still_pending = client.get(
            f"/api/v1/incidents/{conflict_incident}", headers=headers
        ).json()
        assert still_pending["status"] == "AWAITING_HUMAN"

        open_chat_incident = create_incident(
            client, headers, fingerprint="fp-card-open-chat-1"
        )["incident_id"]
        open_chat_approval = _pending_approval(client, headers, open_chat_incident)
        open_chat_payload = _card_event_payload(
            incident_id=open_chat_incident,
            approval=open_chat_approval,
            event_id="evt_card_context_open_chat",
        )
        open_chat_payload["event"]["context"] = {
            "open_chat_id": CHAT_ID,
            "open_message_id": "om_card_1",
        }
        approved = client.post("/api/v1/feishu/events", json=open_chat_payload)
        assert approved.status_code == 200, approved.text
        assert approved.json()["accepted"] is True
        updated = client.get(
            f"/api/v1/incidents/{open_chat_incident}", headers=headers
        ).json()
        assert updated["status"] == "REMEDIATING"
    app3.state.engine.dispose()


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


def _thread_reply_payload(
    *,
    message_id: str,
    root_id: str,
    text: str = "@_user_1 继续只读排查",
) -> dict[str, Any]:
    return {
        "schema": "2.0",
        "header": {
            "event_id": f"evt_{message_id}",
            "event_type": "im.message.receive_v1",
            "token": VERIFICATION_TOKEN,
        },
        "event": {
            "sender": {
                "sender_id": {"open_id": USER_OPEN_ID},
                "sender_type": "user",
            },
            "message": {
                "message_id": message_id,
                "chat_id": CHAT_ID,
                "chat_type": "group",
                "message_type": "text",
                "content": json.dumps({"text": text}, ensure_ascii=False),
                "mentions": [
                    {
                        "key": "@_user_1",
                        "name": "运维机器人",
                        "id": {"open_id": "ou_ops_bot"},
                    }
                ],
                "root_id": root_id,
                "parent_id": None,
            },
        },
    }


class _BindingIncidentApi(FakeIncidentApi):
    def __init__(self, registry, settings, incident):
        super().__init__(registry, settings, incident)
        self.feishu_thread_bindings: list[tuple[str, str, str]] = []
        self.feishu_thread_error: Exception | None = None

    def bind_feishu_thread(
        self, incident_id: str, *, chat_id: str, message_id: str
    ) -> dict[str, Any]:
        if self.feishu_thread_error is not None:
            raise self.feishu_thread_error
        self.feishu_thread_bindings.append((incident_id, chat_id, message_id))
        return {
            "ok": True,
            "incident_id": incident_id,
            "chat_id": chat_id,
            "message_id": message_id,
        }


class _ThreadCardClient:
    def __init__(self, message_id: str | None = "om_card_bind_1") -> None:
        self.message_id = message_id
        self.sent: list[tuple[str, dict[str, Any]]] = []

    def send_card(self, chat_id: str, card: dict[str, Any]) -> str | None:
        self.sent.append((chat_id, card))
        return self.message_id

    def close(self) -> None:
        return None


def test_feishu_thread_binding_api_authorization_validation_and_idempotency(tmp_path):
    from conftest import create_incident

    app, _ = _card_app(tmp_path)
    headers = {"Authorization": "Bearer test-api-token"}
    with TestClient(app) as client:
        first_id = create_incident(
            client, headers, fingerprint="fp-thread-bind-1"
        )["incident_id"]
        second_id = create_incident(
            client, headers, fingerprint="fp-thread-bind-2"
        )["incident_id"]
        path = f"/api/v1/incidents/{first_id}/feishu-thread"
        payload = {"chat_id": CHAT_ID, "message_id": "om_card_out_1"}

        assert client.post(path, json=payload).status_code == 401

        created_user = client.post(
            "/api/v1/users",
            json={
                "username": "thread-admin",
                "display_name": "Thread Admin",
                "role": "admin",
            },
            headers=headers,
        )
        assert created_user.status_code == 200, created_user.text
        token_info = client.post(
            f"/api/v1/users/{created_user.json()['user_id']}/tokens",
            json={"label": "thread-binding-test"},
            headers=headers,
        )
        assert token_info.status_code == 200, token_info.text
        user_headers = {"Authorization": f"Bearer {token_info.json()['token']}"}
        denied_user = client.post(path, json=payload, headers=user_headers)
        assert denied_user.status_code == 403, denied_user.text
        assert denied_user.json()["code"] == "FORBIDDEN"

        wrong_chat = client.post(
            path,
            json={"chat_id": "oc_other", "message_id": "om_wrong_chat"},
            headers=headers,
        )
        assert wrong_chat.status_code == 403, wrong_chat.text
        assert wrong_chat.json()["code"] == "FORBIDDEN"

        for bad_message_id in ("", "   ", "om bad", "x" * 129):
            invalid = client.post(
                path,
                json={"chat_id": CHAT_ID, "message_id": bad_message_id},
                headers=headers,
            )
            assert invalid.status_code == 422, invalid.text
        extra = client.post(
            path,
            json={**payload, "incident_id": second_id},
            headers=headers,
        )
        assert extra.status_code == 422, extra.text

        missing_incident = client.post(
            "/api/v1/incidents/INC-2026-MISSING/feishu-thread",
            json=payload,
            headers=headers,
        )
        assert missing_incident.status_code == 404, missing_incident.text

        bound = client.post(path, json=payload, headers=headers)
        assert bound.status_code == 200, bound.text
        assert bound.json() == {
            "ok": True,
            "incident_id": first_id,
            "chat_id": CHAT_ID,
            "message_id": "om_card_out_1",
            "duplicate": False,
            "idempotent": False,
        }

        repeated = client.post(path, json=payload, headers=headers)
        assert repeated.status_code == 200, repeated.text
        assert repeated.json() == {
            "ok": True,
            "incident_id": first_id,
            "chat_id": CHAT_ID,
            "message_id": "om_card_out_1",
            "duplicate": True,
            "idempotent": True,
        }

        conflict = client.post(
            f"/api/v1/incidents/{second_id}/feishu-thread",
            json=payload,
            headers=headers,
        )
        assert conflict.status_code == 409, conflict.text
        assert conflict.json()["code"] == "CONFLICT"

        reply = client.post(
            "/api/v1/feishu/events",
            json=_thread_reply_payload(
                message_id="om_reply_to_card_1",
                root_id="om_card_out_1",
            ),
        )
        assert reply.status_code == 200, reply.text
        assert reply.json()["guidance"] is True
        assert reply.json()["incident_id"] == first_id

        second_bind = client.post(
            f"/api/v1/incidents/{second_id}/feishu-thread",
            json={"chat_id": CHAT_ID, "message_id": "om_card_out_2"},
            headers=headers,
        )
        assert second_bind.status_code == 200, second_bind.text
        assert second_bind.json()["incident_id"] == second_id
    app.state.engine.dispose()


def test_feishu_thread_binding_requires_configured_approval_chat_and_allowlist(
    tmp_path,
):
    from conftest import create_incident

    headers = {"Authorization": "Bearer test-api-token"}
    no_approval_dir = tmp_path / "no-approval-chat"
    no_approval_dir.mkdir()
    app, _ = _card_app(no_approval_dir, feishu_approval_chat_id=None)
    with TestClient(app) as client:
        incident_id = create_incident(
            client, headers, fingerprint="fp-thread-no-approval"
        )["incident_id"]
        denied = client.post(
            f"/api/v1/incidents/{incident_id}/feishu-thread",
            json={"chat_id": CHAT_ID, "message_id": "om_no_approval"},
            headers=headers,
        )
        assert denied.status_code == 403, denied.text
        assert denied.json()["code"] == "FORBIDDEN"
    app.state.engine.dispose()

    not_allowlisted_dir = tmp_path / "not-allowlisted"
    not_allowlisted_dir.mkdir()
    app2, _ = _card_app(
        not_allowlisted_dir,
        feishu_approval_chat_id=CHAT_ID,
        feishu_allowed_chat_ids=("oc_other",),
    )
    with TestClient(app2) as client:
        incident_id = create_incident(
            client, headers, fingerprint="fp-thread-not-allowlisted"
        )["incident_id"]
        denied = client.post(
            f"/api/v1/incidents/{incident_id}/feishu-thread",
            json={"chat_id": CHAT_ID, "message_id": "om_not_allowlisted"},
            headers=headers,
        )
        assert denied.status_code == 403, denied.text
        assert denied.json()["code"] == "FORBIDDEN"
    app2.state.engine.dispose()


def test_feishu_thread_binding_concurrent_requests_are_idempotent(tmp_path):
    from concurrent.futures import ThreadPoolExecutor

    from conftest import create_incident

    app, _ = _card_app(tmp_path)
    headers = {"Authorization": "Bearer test-api-token"}
    with TestClient(app) as client:
        incident_id = create_incident(
            client, headers, fingerprint="fp-thread-concurrent"
        )["incident_id"]
        path = f"/api/v1/incidents/{incident_id}/feishu-thread"
        payload = {"chat_id": CHAT_ID, "message_id": "om_card_concurrent"}

        def bind(_index: int):
            return client.post(path, json=payload, headers=headers)

        with ThreadPoolExecutor(max_workers=4) as pool:
            responses = list(pool.map(bind, range(4)))
        assert all(response.status_code == 200 for response in responses), [
            response.text for response in responses
        ]
        assert all(
            response.json()["incident_id"] == incident_id
            for response in responses
        )
        assert sum(
            1 for response in responses if response.json()["duplicate"] is False
        ) == 1
        assert sum(
            1 for response in responses if response.json()["duplicate"] is True
        ) == 3
    app.state.engine.dispose()


def test_incident_api_client_binds_feishu_thread_over_http():
    from aiops.triage_worker import IncidentApiClient

    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        return httpx.Response(
            200,
            json={
                "ok": True,
                "incident_id": "INC-2026-HTTP1",
                "chat_id": CHAT_ID,
                "message_id": "om_http_card",
            },
        )

    client = IncidentApiClient(
        "https://aiops.example.invalid",
        "service-token",
        transport=httpx.MockTransport(handler),
    )
    try:
        result = client.bind_feishu_thread(
            "INC-2026-HTTP1",
            chat_id=CHAT_ID,
            message_id="om_http_card",
        )
    finally:
        client.close()
    assert result["ok"] is True
    assert len(requests) == 1
    request = requests[0]
    assert request.method == "POST"
    assert (
        request.url.path
        == "/api/v1/incidents/INC-2026-HTTP1/feishu-thread"
    )
    assert request.headers["authorization"] == "Bearer service-token"
    assert json.loads(request.content.decode("utf-8")) == {
        "chat_id": CHAT_ID,
        "message_id": "om_http_card",
    }


def test_worker_binds_feishu_approval_card_message_id(tmp_path):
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
    api = _BindingIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="service.restart",
            risk_level="low",
            require_human=True,
        )
    )
    dsh.output["proposed_params"] = {"service": "payments"}
    cards = _ThreadCardClient("om_approval_bind_1")
    worker = TriageWorker(
        settings,
        api=api,
        registry=registry,
        dsh_client=dsh,
        action_wrapper=FakeWrapper(),
        notification_hub=FakeHub(),
        state_store=TriageStateStore(str(tmp_path / "approval-bind-state.db")),
        feishu_card_client=cards,
    )
    try:
        summary = worker.poll_once(now=now)
    finally:
        worker.close()
    assert summary["notified"] == 1
    assert len(cards.sent) == 1
    assert api.feishu_thread_bindings == [
        (incident["incident_id"], CHAT_ID, "om_approval_bind_1")
    ]


def test_worker_feishu_card_binding_failure_warns_without_resending_card(
    tmp_path, caplog
):
    import logging

    from conftest import make_settings
    from aiops.action_wrapper.registry import build_default_registry
    from aiops.triage_worker import TriageApiError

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
    api = _BindingIncidentApi(registry, settings, incident)
    api.feishu_thread_error = TriageApiError(
        "FORBIDDEN",
        "fixture-sensitive-value chat_id=oc_ops_group message_id=om_secret_card",
        403,
    )
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="service.restart",
            risk_level="low",
            require_human=True,
        )
    )
    dsh.output["proposed_params"] = {"service": "payments"}
    cards = _ThreadCardClient("om_secret_card")
    worker = TriageWorker(
        settings,
        api=api,
        registry=registry,
        dsh_client=dsh,
        action_wrapper=FakeWrapper(),
        notification_hub=FakeHub(),
        state_store=TriageStateStore(str(tmp_path / "approval-failure-state.db")),
        feishu_card_client=cards,
    )
    try:
        with caplog.at_level(logging.WARNING, logger="aiops.triage_worker"):
            summary = worker.poll_once(now=now)
        again = worker.poll_once(now=now)
        state = worker.state.get(incident["incident_id"])
    finally:
        worker.close()
    assert summary["notified"] == 1
    assert again["notified"] == 0
    assert len(cards.sent) == 1
    assert state["stage"] == "done"
    messages = "\n".join(record.getMessage() for record in caplog.records)
    assert "feishu card thread binding failed" in messages
    assert "TriageApiError" in messages
    assert "code=FORBIDDEN" in messages
    assert "status=403" in messages
    for sensitive in (
        "fixture-sensitive-value",
        CHAT_ID,
        "om_secret_card",
    ):
        assert sensitive not in messages


def test_worker_binds_feishu_diagnostic_card_message_id(tmp_path):
    from conftest import make_settings
    from aiops.action_wrapper.registry import build_default_registry
    from aiops.ai.client import OpenClawError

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
    api = _BindingIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(error=OpenClawError("AI_INVALID_OUTPUT", "bad JSON output"))
    cards = _ThreadCardClient("om_diag_bind_1")
    hub = FakeHub()
    worker = TriageWorker(
        settings,
        api=api,
        registry=registry,
        dsh_client=dsh,
        action_wrapper=FakeWrapper(),
        notification_hub=hub,
        state_store=TriageStateStore(str(tmp_path / "diag-bind-state.db")),
        feishu_card_client=cards,
    )
    try:
        summary = worker.poll_once(now=now)
    finally:
        worker.close()
    assert summary["escalated"] == 1
    assert api.incident["status"] == "ESCALATED"
    assert len(cards.sent) == 1
    assert api.feishu_thread_bindings == [
        (incident["incident_id"], CHAT_ID, "om_diag_bind_1")
    ]


class _E2ECardClient:
    def __init__(self) -> None:
        self.sent: list[tuple[str, dict[str, Any]]] = []

    def send_card(self, chat_id: str, card: dict[str, Any]) -> str:
        self.sent.append((chat_id, card))
        return f"om_e2e_card_{len(self.sent)}"

    def close(self) -> None:
        return None


def _e2e_worker(tmp_path, client, settings, incident_id, cards, wrapper, hub):
    from aiops.action_wrapper.registry import build_default_registry
    from aiops.triage_worker import IncidentApiClient

    api = IncidentApiClient(settings.api_base_url, settings.api_token)
    api._client = client
    api._owns_client = False
    dsh = FakeDshClient(
        _output(
            incident_id,
            proposed_action="service.restart",
            risk_level="low",
            require_human=True,
            proposed_params={"service": "payments"},
        )
    )
    return TriageWorker(
        settings,
        api=api,
        registry=build_default_registry(settings),
        dsh_client=dsh,
        action_wrapper=wrapper,
        notification_hub=hub,
        state_store=TriageStateStore(str(tmp_path / "e2e-state.db")),
        feishu_card_client=cards,
    )


def test_feishu_guidance_reapproval_job_recovery_end_to_end(tmp_path, auth_headers):
    from test_feishu_events import FakeReplyClient, _event_payload
    from test_p0_closed_loop import _create_machine_incident, _register_machine

    app, settings = _card_app(
        tmp_path,
        triage_machine_id="node-1",
        triage_notification_channel="feishu",
        notification_actions_enabled=False,
    )
    app.state.feishu_client = FakeReplyClient()
    cards, hub, wrapper = _E2ECardClient(), FakeHub(), FakeWrapper()
    with TestClient(app) as client:
        _register_machine(client, auth_headers, "node-1")
        incident_id = _create_machine_incident(
            client, auth_headers, machine_id="node-1", fingerprint="fp-feishu-e2e-1"
        )
        worker = _e2e_worker(
            tmp_path, client, settings, incident_id, cards, wrapper, hub
        )
        try:
            first = worker.poll_once()
            assert first["awaiting_human"] == 1
            assert len(cards.sent) == 1 and hub.sent == []
            old_approval = cards.sent[0][1]["elements"][1]["actions"][0]["value"]
            assert old_approval["kind"] == "approval_card"
            incident = client.get(
                f"/api/v1/incidents/{incident_id}", headers=auth_headers
            ).json()
            assert incident["status"] == "AWAITING_HUMAN"
            assert incident["ai_diagnosis"]["proposed_action"] == "service.restart"
            guidance = client.post(
                "/api/v1/feishu/events",
                json=_event_payload(
                    message_id="om_e2e_guidance_1",
                    event_id="evt_e2e_guidance_1",
                    text=f"@_user_1 {incident_id} 先检查日志",
                ),
            )
            assert guidance.status_code == 200, guidance.text
            assert guidance.json()["guidance"] is True
            assert guidance.json()["replied"] is True
            assert incident_id in app.state.feishu_client.replies[-1][1]
            stale = client.post(
                "/api/v1/feishu/events",
                json=_card_event_payload(
                    incident_id=incident_id,
                    approval=old_approval,
                    event_id="evt_e2e_old_card",
                ),
            )
            assert stale.status_code == 200 and stale.json()["accepted"] is False
            after_stale = client.get(
                f"/api/v1/incidents/{incident_id}", headers=auth_headers
            ).json()
            assert after_stale["status"] == "AI_ANALYZING"
            second = worker.poll_once()
            assert second["diagnosed"] == 1 and second["awaiting_human"] == 1
            assert len(cards.sent) == 2
            new_approval = cards.sent[1][1]["elements"][1]["actions"][0]["value"]
            assert new_approval["approval_id"] != old_approval["approval_id"]
            approved = client.post(
                "/api/v1/feishu/events",
                json=_card_event_payload(
                    incident_id=incident_id,
                    approval=new_approval,
                    event_id="evt_e2e_new_card",
                ),
            )
            assert approved.status_code == 200 and approved.json()["accepted"] is True
            assert approved.json()["status"] == "REMEDIATING"
            jobs = client.get(
                f"/api/v1/jobs?incident_id={incident_id}", headers=auth_headers
            ).json()["items"]
            assert len(jobs) == 1 and jobs[0]["action"] == "service.restart"
            assert jobs[0]["status"] == "QUEUED"
            third = worker.poll_once()
            assert third["jobs_claimed"] == 1 and third["executed"] == 1
            assert len(wrapper.calls) == 1
            assert wrapper.calls[0]["incident_id"] == incident_id
            closed = client.get(
                f"/api/v1/incidents/{incident_id}", headers=auth_headers
            ).json()
            assert closed["status"] == "CLOSED"
            assert closed["resolution"]["health_check"]["result"]["healthy"] is True
            assert len(cards.sent) == 3 and cards.sent[-1][0] == CHAT_ID
            result_card = cards.sent[-1][1]
            assert "action" not in {e.get("tag") for e in result_card["elements"]}
            assert "处置结果" in result_card["header"]["title"]["content"]
            content = result_card["elements"][0]["text"]["content"]
            assert incident_id in content and "service.restart" in content
            assert "健康检查已确认恢复" in content
            fourth = worker.poll_once()
            assert fourth["executed"] == 0 and fourth["notified"] == 0
            assert len(wrapper.calls) == 1 and len(cards.sent) == 3
            assert hub.sent == []
        finally:
            worker.close()
    app.state.engine.dispose()
