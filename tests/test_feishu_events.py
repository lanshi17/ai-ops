from __future__ import annotations

import base64
import hashlib
import json
import os
from pathlib import Path
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from aiops.api import create_app
from aiops.feishu import (
    FeishuApiError,
    FeishuClient,
    decrypt_feishu_payload,
)
from conftest import TEST_API_TOKEN, make_settings

VERIFICATION_TOKEN = "test-feishu-verification-token"
ENCRYPT_KEY = "test-feishu-encrypt-key"
BOT_OPEN_ID = "ou_ops_bot"
CHAT_ID = "oc_ops_group"
USER_OPEN_ID = "ou_oncall_user"


def _app(tmp_path: Path, **overrides: Any):
    tmp_path.mkdir(parents=True, exist_ok=True)
    base = dict(
        feishu_event_verification_token=VERIFICATION_TOKEN,
        feishu_event_encrypt_key=ENCRYPT_KEY,
        feishu_allowed_chat_ids=(CHAT_ID,),
        feishu_allowed_open_ids=(USER_OPEN_ID,),
        feishu_approval_chat_id=CHAT_ID,
        feishu_bot_open_id=BOT_OPEN_ID,
        feishu_default_target="lanshi-dev",
        feishu_default_service="feishu-ops",
        feishu_default_severity="high",
        feishu_app_id="cli_test_app",
        feishu_app_secret="test-app-secret",
        dashboard_url="https://aiops.example.invalid/dashboard/",
    )
    base.update(overrides)
    settings = make_settings(tmp_path, **base)
    return create_app(settings), settings


def _event_payload(
    *,
    message_id: str = "om_message_1",
    event_id: str = "evt_event_1",
    chat_id: str = CHAT_ID,
    open_id: str = USER_OPEN_ID,
    bot_open_id: str = BOT_OPEN_ID,
    text: str = "@_user_1 检查 payments 服务并给出只读验证步骤",
    token: str = VERIFICATION_TOKEN,
    event_type: str = "im.message.receive_v1",
    message_type: str = "text",
    chat_type: str = "group",
    sender_type: str = "user",
    mentions: Any = "default",
    root_id: str | None = None,
    parent_id: str | None = None,
) -> dict[str, Any]:
    if mentions == "default":
        mentions = [{"key": "@_user_1", "name": "运维机器人", "id": {"open_id": bot_open_id}}]
    return {
        "schema": "2.0",
        "header": {
            "event_id": event_id,
            "event_type": event_type,
            "token": token,
        },
        "event": {
            "sender": {
                "sender_id": {"open_id": open_id},
                "sender_type": sender_type,
            },
            "message": {
                "message_id": message_id,
                "chat_id": chat_id,
                "chat_type": chat_type,
                "message_type": message_type,
                "content": json.dumps({"text": text}, ensure_ascii=False),
                "mentions": mentions,
                "root_id": root_id,
                "parent_id": parent_id,
            },
        },
    }


def _encrypt_event(payload: dict[str, Any]) -> bytes:
    from cryptography.hazmat.primitives import padding
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

    key = hashlib.sha256(ENCRYPT_KEY.encode("utf-8")).digest()
    iv = os.urandom(16)
    padder = padding.PKCS7(128).padder()
    padded = padder.update(json.dumps(payload, ensure_ascii=False).encode("utf-8")) + padder.finalize()
    encryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).encryptor()
    ciphertext = encryptor.update(padded) + encryptor.finalize()
    encrypted = base64.b64encode(iv + ciphertext).decode("ascii")
    return json.dumps({"encrypt": encrypted}, separators=(",", ":")).encode("utf-8")


def _signed_headers(body: bytes, *, timestamp: str = "1798020000", nonce: str = "nonce-1") -> dict[str, str]:
    signature = hashlib.sha256(
        (timestamp + nonce + ENCRYPT_KEY).encode("utf-8") + body
    ).hexdigest()
    return {
        "Content-Type": "application/json",
        "X-Lark-Request-Timestamp": timestamp,
        "X-Lark-Request-Nonce": nonce,
        "X-Lark-Signature": signature,
    }


class FakeReplyClient:
    def __init__(self, error: Exception | None = None) -> None:
        self.error = error
        self.replies: list[tuple[str, str]] = []

    def reply_text(self, message_id: str, text: str) -> str | None:
        if self.error:
            raise self.error
        self.replies.append((message_id, text))
        return f"om_reply_{len(self.replies)}"


def test_feishu_url_verification_challenge_and_token_guard(tmp_path):
    app, _ = _app(tmp_path)
    with TestClient(app) as client:
        ok = client.post(
            "/api/v1/feishu/events",
            json={"type": "url_verification", "challenge": "challenge-123", "token": VERIFICATION_TOKEN},
        )
        assert ok.status_code == 200, ok.text
        assert ok.json() == {"challenge": "challenge-123"}

        bad = client.post(
            "/api/v1/feishu/events",
            json={"type": "url_verification", "challenge": "challenge-123", "token": "wrong"},
        )
        assert bad.status_code == 403
        assert bad.json() == {"ok": False, "error": "FEISHU_EVENT_REJECTED"}
    app.state.engine.dispose()

    unconfigured, _ = _app(tmp_path / "missing", feishu_event_verification_token=None)
    with TestClient(unconfigured) as client:
        response = client.post(
            "/api/v1/feishu/events",
            json={"type": "url_verification", "challenge": "x", "token": "x"},
        )
        assert response.status_code == 503
        assert response.json()["error"] == "FEISHU_NOT_CONFIGURED"
    unconfigured.state.engine.dispose()


def test_feishu_guidance_rejections_do_not_create_or_mutate(tmp_path):
    app, _ = _app(
        tmp_path, feishu_allowed_chat_ids=(CHAT_ID, "oc_other")
    )
    fake_reply = FakeReplyClient()
    app.state.feishu_client = fake_reply
    auth = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
    with TestClient(app) as client:
        incident_a = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(message_id="om_a", event_id="evt_a"),
        ).json()["incident_id"]
        incident_b = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(message_id="om_b", event_id="evt_b"),
        ).json()["incident_id"]
        reply_count = len(fake_reply.replies)

        def reject(**kwargs):
            response = client.post(
                "/api/v1/feishu/events", json=_event_payload(**kwargs)
            )
            assert response.status_code == 200, response.text
            return response.json()

        assert reject(
            message_id="om_cross_1",
            chat_id="oc_other",
            text=f"@_user_1 {incident_a} 检查",
        ) == {"ok": True, "ignored": "feishu_origin_chat_mismatch"}
        assert reject(
            message_id="om_cross_2",
            chat_id="oc_other",
            text="@_user_1 检查",
            root_id="om_a",
        ) == {"ok": True, "ignored": "thread_chat_mismatch"}
        assert reject(
            message_id="om_unknown",
            text="@_user_1 检查",
            parent_id="om_missing",
        ) == {"ok": True, "ignored": "unknown_thread_reply"}
        assert reject(
            message_id="om_bad_id",
            text="@_user_1 INC-2026-NOPE 检查",
        ) == {"ok": True, "ignored": "invalid_incident_reference"}
        assert reject(
            message_id="om_empty",
            text=f"@_user_1 {incident_a}",
        ) == {"ok": True, "ignored": "empty_guidance"}
        assert reject(
            message_id="om_conflict",
            text="@_user_1 检查",
            root_id="om_a",
            parent_id="om_b",
        ) == {"ok": True, "ignored": "conflicting_incident_association"}
        assert reject(
            message_id="om_conflict_ref",
            text=f"@_user_1 {incident_b} 检查",
            root_id="om_a",
        ) == {"ok": True, "ignored": "conflicting_incident_association"}

        closed = client.post(
            f"/api/v1/incidents/{incident_b}/resolve",
            json={
                "request_id": "feishu-close-1",
                "manual_close": True,
                "resolution": "closed for test",
                "note": "test cleanup",
            },
            headers=auth,
        )
        assert closed.status_code == 200, closed.text
        assert reject(
            message_id="om_closed",
            text=f"@_user_1 {incident_b} 继续检查",
        ) == {"ok": True, "ignored": "incident_closed"}

        assert len(fake_reply.replies) == reply_count
        incidents = client.get(
            "/api/v1/incidents?source=feishu", headers=auth
        ).json()
        assert incidents["total"] == 2
        incident = client.get(
            f"/api/v1/incidents/{incident_a}", headers=auth
        ).json()
        assert incident["triage_guidance"] is None
        assert incident["status"] == "RECEIVED"
    app.state.engine.dispose()


def test_feishu_guidance_text_is_not_approval_authorization(tmp_path):
    from conftest import create_incident, transition

    app, _ = _app(tmp_path)
    fake_reply = FakeReplyClient()
    app.state.feishu_client = fake_reply
    auth = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
    with TestClient(app) as client:
        incident_id = create_incident(
            client, auth, fingerprint="fp-feishu-text-approval"
        )["incident_id"]
        transition(client, auth, incident_id, "REMEDIATING", request_id="t-1")
        transition(client, auth, incident_id, "AI_ANALYZING", request_id="t-2")
        transition(
            client,
            auth,
            incident_id,
            "AWAITING_HUMAN",
            approval_id="apr-feishu-1",
            proposed_action="service.restart",
            approved_params={"service": "payments"},
            request_id="t-3",
        )
        response = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(
                message_id="om_text_approval",
                event_id="evt_text_approval",
                text=f"@_user_1 {incident_id} 批准重启",
            ),
        )
        assert response.status_code == 200, response.text
        assert response.json()["guidance"] is True
        incident = client.get(
            f"/api/v1/incidents/{incident_id}", headers=auth
        ).json()
        assert incident["status"] == "AI_ANALYZING"
        approvals = client.get(
            f"/api/v1/incidents/{incident_id}/approvals", headers=auth
        ).json()["approvals"]
        assert approvals[0]["decision"] == "superseded"
        assert approvals[0]["approved_by"] is None
    app.state.engine.dispose()


def test_machine_guidance_requires_approval_chat_and_user_allowlist(tmp_path):
    from aiops.infrastructure.persistence.models import FeishuMessageReceipt
    from aiops.security import utcnow
    from conftest import create_incident

    headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
    app, _ = _app(
        tmp_path,
        feishu_allowed_chat_ids=(CHAT_ID, "oc_other"),
        feishu_approval_chat_id=CHAT_ID,
    )
    app.state.feishu_client = FakeReplyClient()
    with TestClient(app) as client:
        incident_id = create_incident(
            client, headers, fingerprint="fp-machine-guidance-1"
        )["incident_id"]
        session = app.state.session_factory()
        try:
            session.add(
                FeishuMessageReceipt(
                    message_id="om_machine_root",
                    event_id="evt_machine_root",
                    chat_id="oc_other",
                    sender_open_id=USER_OPEN_ID,
                    incident_id=incident_id,
                    created_at=utcnow(),
                )
            )
            session.commit()
        finally:
            session.close()

        def reject(**kwargs):
            response = client.post(
                "/api/v1/feishu/events", json=_event_payload(**kwargs)
            )
            assert response.status_code == 200, response.text
            return response.json()

        assert reject(
            message_id="om_machine_ref_other_chat",
            event_id="evt_machine_ref_other_chat",
            chat_id="oc_other",
            text=f"@_user_1 {incident_id} 检查",
        ) == {"ok": True, "ignored": "chat_not_allowed"}
        assert reject(
            message_id="om_machine_thread_other_chat",
            event_id="evt_machine_thread_other_chat",
            chat_id="oc_other",
            text="@_user_1 检查",
            root_id="om_machine_root",
        ) == {"ok": True, "ignored": "chat_not_allowed"}
        incident = client.get(
            f"/api/v1/incidents/{incident_id}", headers=headers
        ).json()
        assert incident["triage_guidance"] is None
        assert incident["status"] == "RECEIVED"
    app.state.engine.dispose()

    no_open = tmp_path / "machine-no-open-ids"
    no_open.mkdir(parents=True, exist_ok=True)
    app2, _ = _app(
        no_open,
        feishu_approval_chat_id=CHAT_ID,
        feishu_allowed_open_ids=(),
    )
    with TestClient(app2) as client:
        incident_id = create_incident(
            client, headers, fingerprint="fp-machine-guidance-2"
        )["incident_id"]
        rejected = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(
                message_id="om_machine_no_open_ids",
                event_id="evt_machine_no_open_ids",
                open_id="ou_any_sender",
                text=f"@_user_1 {incident_id} 检查",
            ),
        )
        assert rejected.status_code == 200, rejected.text
        assert rejected.json() == {"ok": True, "ignored": "allowlist_not_configured"}
        incident = client.get(
            f"/api/v1/incidents/{incident_id}", headers=headers
        ).json()
        assert incident["triage_guidance"] is None
    app2.state.engine.dispose()


def test_encrypted_feishu_group_mention_creates_incident_and_replies(tmp_path):
    app, _ = _app(tmp_path)
    fake_reply = FakeReplyClient()
    app.state.feishu_client = fake_reply
    payload = _event_payload()
    body = _encrypt_event(payload)
    headers = _signed_headers(body)
    with TestClient(app) as client:
        response = client.post("/api/v1/feishu/events", content=body, headers=headers)
        assert response.status_code == 200, response.text
        result = response.json()
        assert result["ok"] is True
        assert result["replied"] is True
        assert result["duplicate"] is False
        incident_id = result["incident_id"]
        assert incident_id.startswith("INC-")
        assert fake_reply.replies == [
            (
                "om_message_1",
                f"已创建 Incident {incident_id}，dsh-pi 自动分诊已开始。\n"
                f"处理链接：https://aiops.example.invalid/dashboard/incidents/{incident_id}\n"
                f"继续追问（可复制）：@机器人 {incident_id} <提示词>\n"
                "发送提示词会让 dsh-pi 重新分析并替代当前待审批方案，不代表批准。",
            )
        ]

        auth = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
        incidents = client.get("/api/v1/incidents?source=feishu", headers=auth).json()
        assert incidents["total"] == 1
        incident = incidents["items"][0]
        assert incident["incident_id"] == incident_id
        assert incident["source"] == "feishu"
        assert incident["service"] == "feishu-ops"
        assert incident["target"] == "lanshi-dev"
        assert incident["severity"] == "high"
        assert incident["status"] == "RECEIVED"
        alert = incident["alert"]
        assert alert["alert_name"] == "FeishuOperatorRequest"
        assert alert["kind"] == "feishu_operator_request"
        assert alert["description"] == "检查 payments 服务并给出只读验证步骤"
        assert alert["feishu_chat_id"] == CHAT_ID
        assert alert["feishu_message_id"] == "om_message_1"
        assert alert["feishu_sender_open_id"] == USER_OPEN_ID

        # Feishu retries the same event: return the same incident without a second reply.
        duplicate = client.post("/api/v1/feishu/events", content=body, headers=headers)
        assert duplicate.status_code == 200
        assert duplicate.json() == {
            "ok": True,
            "duplicate": True,
            "incident_id": incident_id,
            "replied": False,
        }
        assert len(fake_reply.replies) == 1
        incidents = client.get("/api/v1/incidents?source=feishu", headers=auth).json()
        assert incidents["total"] == 1
    app.state.engine.dispose()


def test_feishu_signature_and_decryption_rejections(tmp_path):
    app, _ = _app(tmp_path)
    fake_reply = FakeReplyClient()
    app.state.feishu_client = fake_reply
    body = _encrypt_event(_event_payload())
    bad_headers = _signed_headers(body)
    bad_headers["X-Lark-Signature"] = "0" * 64
    with TestClient(app) as client:
        tampered = client.post("/api/v1/feishu/events", content=body, headers=bad_headers)
        assert tampered.status_code == 403
        missing = client.post("/api/v1/feishu/events", content=body, headers={"Content-Type": "application/json"})
        assert missing.status_code == 403

        plain_wrong_token = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(token="wrong-token"),
        )
        assert plain_wrong_token.status_code == 403
        auth = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
        assert client.get("/api/v1/incidents?source=feishu", headers=auth).json()["total"] == 0
        assert fake_reply.replies == []

    with pytest.raises(Exception):
        decrypt_feishu_payload(ENCRYPT_KEY, "not-base64")
    app.state.engine.dispose()


def test_encrypted_url_verification_without_signature_headers_succeeds(tmp_path):
    """Feishu's initial encrypted URL challenge may omit X-Lark-Signature."""

    app, _ = _app(tmp_path)
    body = _encrypt_event(
        {
            "type": "url_verification",
            "challenge": "challenge-without-signature",
            "token": VERIFICATION_TOKEN,
        }
    )
    with TestClient(app) as client:
        response = client.post(
            "/api/v1/feishu/events",
            content=body,
            headers={"Content-Type": "application/json"},
        )
        assert response.status_code == 200, response.text
        assert response.json() == {"challenge": "challenge-without-signature"}

        # Real event pushes with Encrypt Key configured must still be signed.
        event_body = _encrypt_event(_event_payload(message_id="om_unsigned"))
        unsigned = client.post(
            "/api/v1/feishu/events",
            content=event_body,
            headers={"Content-Type": "application/json"},
        )
        assert unsigned.status_code == 403
        assert unsigned.json() == {"ok": False, "error": "FEISHU_EVENT_REJECTED"}
    app.state.engine.dispose()


@pytest.mark.parametrize(
    "overrides,expected",
    [
        ({"mentions": []}, "bot_not_mentioned"),
        ({"mentions": [{"key": "@_user_1", "id": {"open_id": "ou_other_bot"}}]}, "other_bot_or_user_mentioned"),
        ({"chat_id": "oc_other"}, "chat_not_allowed"),
        ({"open_id": "ou_other_user"}, "sender_not_allowed"),
        ({"chat_type": "p2p"}, "not_a_group_message"),
        ({"sender_type": "app"}, "not_a_user_sender"),
        ({"message_type": "image"}, "unsupported_message_type"),
        ({"event_type": "im.chat.member.user.added_v1"}, "unsupported_event"),
        ({"text": "@_user_1"}, "empty_message"),
    ],
)
def test_feishu_unauthorized_or_irrelevant_messages_are_ignored(tmp_path, overrides, expected):
    app, _ = _app(tmp_path)
    fake_reply = FakeReplyClient()
    app.state.feishu_client = fake_reply
    payload = _event_payload(**overrides)
    with TestClient(app) as client:
        response = client.post("/api/v1/feishu/events", json=payload)
        assert response.status_code == 200, response.text
        assert response.json() == {"ok": True, "ignored": expected}
        auth = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
        assert client.get("/api/v1/incidents?source=feishu", headers=auth).json()["total"] == 0
        assert fake_reply.replies == []
    app.state.engine.dispose()


def test_feishu_allowlist_must_be_configured(tmp_path):
    app, _ = _app(tmp_path, feishu_allowed_chat_ids=(), feishu_allowed_open_ids=())
    app.state.feishu_client = FakeReplyClient()
    with TestClient(app) as client:
        response = client.post("/api/v1/feishu/events", json=_event_payload())
        assert response.status_code == 200
        assert response.json() == {"ok": True, "ignored": "allowlist_not_configured"}
    app.state.engine.dispose()


def test_feishu_reply_failure_keeps_created_incident(tmp_path):
    app, _ = _app(tmp_path)
    app.state.feishu_client = FakeReplyClient(error=RuntimeError("reply upstream down"))
    with TestClient(app) as client:
        response = client.post("/api/v1/feishu/events", json=_event_payload())
        assert response.status_code == 200, response.text
        body = response.json()
        assert body["ok"] is True
        assert body["replied"] is False
        assert "reply_error" in body
        assert body["incident_id"].startswith("INC-")
        incident = client.get(
            f"/api/v1/incidents/{body['incident_id']}",
            headers={"Authorization": f"Bearer {TEST_API_TOKEN}"},
        )
        assert incident.status_code == 200
        assert incident.json()["status"] == "RECEIVED"
    app.state.engine.dispose()


def test_feishu_client_caches_token_and_replies_in_thread():
    requests: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:
        requests.append(request)
        if request.url.path == "/open-apis/auth/v3/tenant_access_token/internal":
            return httpx.Response(200, json={"code": 0, "tenant_access_token": "t-token", "expire": 7200})
        if request.url.path == "/open-apis/im/v1/messages/om_1/reply":
            return httpx.Response(200, json={"code": 0, "data": {"message_id": "om_reply"}})
        return httpx.Response(404, json={"code": 404, "msg": "not found"})

    client = FeishuClient(
        "cli_test",
        "secret",
        transport=httpx.MockTransport(handler),
    )
    try:
        assert client.reply_text("om_1", "已创建 Incident INC-1") == "om_reply"
        assert client.reply_text("om_1", "再次回复") == "om_reply"
    finally:
        client.close()
    assert [item.url.path for item in requests] == [
        "/open-apis/auth/v3/tenant_access_token/internal",
        "/open-apis/im/v1/messages/om_1/reply",
        "/open-apis/im/v1/messages/om_1/reply",
    ]
    assert json.loads(requests[0].read()) == {
        "app_id": "cli_test",
        "app_secret": "secret",
    }
    assert requests[1].headers["authorization"] == "Bearer t-token"
    body = json.loads(requests[1].content.decode("utf-8"))
    assert body["msg_type"] == "text"
    assert json.loads(body["content"]) == {"text": "已创建 Incident INC-1"}


def test_feishu_client_reports_api_errors():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(400, json={"code": 99991663, "msg": "bad app"})

    client = FeishuClient("cli_test", "secret", transport=httpx.MockTransport(handler))
    try:
        with pytest.raises(FeishuApiError):
            client.reply_text("om_1", "hello")
    finally:
        client.close()


def test_feishu_incident_mention_guidance_and_thread_followups(tmp_path):
    app, _ = _app(tmp_path)
    fake_reply = FakeReplyClient()
    app.state.feishu_client = fake_reply
    auth = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
    with TestClient(app) as client:
        created = client.post("/api/v1/feishu/events", json=_event_payload()).json()
        incident_id = created["incident_id"]
        fake_reply.replies.clear()
        guidance = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(
                message_id="om_guidance_1",
                event_id="evt_guidance_1",
                text=f"@_user_1 {incident_id} 先只读检查最近日志",
            ),
        )
        assert guidance.status_code == 200, guidance.text
        body = guidance.json()
        assert body["ok"] is True
        assert body["duplicate"] is False
        assert body["guidance"] is True
        assert body["incident_id"] == incident_id
        assert body["replied"] is True
        incident = client.get(
            f"/api/v1/incidents/{incident_id}", headers=auth
        ).json()
        assert incident["status"] == "AI_ANALYZING"
        assert incident["triage_guidance"]["operator"] == f"feishu:{USER_OPEN_ID}"
        assert (
            incident["triage_guidance"]["request_id"]
            == "feishu-guidance:om_guidance_1"
        )
        assert incident["triage_guidance"]["guidance"] == "先只读检查最近日志"
        timeline = client.get(
            f"/api/v1/incidents/{incident_id}/timeline", headers=auth
        ).json()["events"]
        assert [
            event["event_type"] for event in timeline
        ].count("operator_guidance") == 1
        assert "替代当前待审批方案" in fake_reply.replies[-1][1]

        duplicate = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(
                message_id="om_guidance_1",
                event_id="evt_guidance_1",
                text=f"@_user_1 {incident_id} 先只读检查最近日志",
            ),
        )
        assert duplicate.json()["duplicate"] is True
        assert duplicate.json()["replied"] is False
        assert len(fake_reply.replies) == 1

        followup = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(
                message_id="om_follow_1",
                event_id="evt_follow_1",
                text="@_user_1 再检查磁盘空间",
                root_id="om_message_1",
            ),
        )
        assert followup.status_code == 200, followup.text
        assert followup.json()["guidance"] is True
        assert followup.json()["incident_id"] == incident_id
        nested = client.post(
            "/api/v1/feishu/events",
            json=_event_payload(
                message_id="om_follow_2",
                event_id="evt_follow_2",
                text="@_user_1 补充查看网络",
                parent_id="om_follow_1",
            ),
        )
        assert nested.status_code == 200, nested.text
        assert nested.json()["guidance"] is True
        incidents = client.get(
            "/api/v1/incidents?source=feishu", headers=auth
        ).json()
        assert incidents["total"] == 1
        timeline = client.get(
            f"/api/v1/incidents/{incident_id}/timeline", headers=auth
        ).json()["events"]
        assert [
            event["event_type"] for event in timeline
        ].count("operator_guidance") == 3
    app.state.engine.dispose()
