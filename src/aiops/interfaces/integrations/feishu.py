"""Inbound Feishu app bot events: verification, incident trigger, and reply."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import threading
import time
from typing import Any, Mapping
from urllib.parse import quote

import httpx
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from aiops.infrastructure.integrations.approvals.feishu_card import build_approval_card
from aiops.infrastructure.integrations.approvals.feishu_client import FEISHU_REPLY_TIMEOUT_SECONDS, FeishuApiError, FeishuClient, FeishuError, FeishuNotConfigured
from aiops.infrastructure.integrations.approvals.notification import dashboard_incident_url
from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.infrastructure.persistence.models import FeishuMessageReceipt
from aiops.contracts.schemas import ALLOWED_SEVERITIES, ApproveRequest, IncidentCreate, RejectRequest
from aiops.infrastructure.security import constant_time_equal, isoformat_z, redact_text, utcnow
from aiops.application.services.service import IncidentService

logger = logging.getLogger("aiops.feishu")

MAX_MESSAGE_CHARS = 2000
_MENTION_KEY_RE = re.compile(r"@_user_\d+")


class FeishuVerificationError(FeishuError):
    pass


def _header(headers: Mapping[str, Any], name: str) -> str:
    lowered = name.lower()
    for key, value in headers.items():
        if str(key).lower() == lowered:
            return str(value).strip()
    return ""


def decrypt_feishu_payload(encrypt_key: str, encrypted: str) -> dict[str, Any]:
    """Decrypt a Feishu encrypted event (AES-256-CBC, PKCS7, IV prefix)."""

    try:
        from cryptography.hazmat.primitives import padding
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:  # pragma: no cover - dependency is declared
        raise FeishuNotConfigured("cryptography is required for encrypted Feishu events") from exc
    try:
        raw = base64.b64decode(encrypted, validate=True)
    except (ValueError, TypeError) as exc:
        raise FeishuVerificationError("Feishu encrypted payload is not valid base64") from exc
    if len(raw) < 32 or len(raw) % 16 != 0:
        raise FeishuVerificationError("Feishu encrypted payload has invalid length")
    key = hashlib.sha256(encrypt_key.encode("utf-8")).digest()
    iv = raw[:16]
    ciphertext = raw[16:]
    try:
        decryptor = Cipher(algorithms.AES(key), modes.CBC(iv)).decryptor()
        padded = decryptor.update(ciphertext) + decryptor.finalize()
        unpadder = padding.PKCS7(128).unpadder()
        plain = unpadder.update(padded) + unpadder.finalize()
        payload = json.loads(plain.decode("utf-8"))
    except Exception as exc:  # noqa: BLE001 - normalize malformed encrypted events
        raise FeishuVerificationError("Feishu encrypted payload could not be decrypted") from exc
    if not isinstance(payload, dict):
        raise FeishuVerificationError("Feishu event payload must be a JSON object")
    return payload


def verify_feishu_signature(
    raw_body: bytes, headers: Mapping[str, Any], encrypt_key: str
) -> None:
    timestamp = _header(headers, "X-Lark-Request-Timestamp")
    nonce = _header(headers, "X-Lark-Request-Nonce")
    provided = _header(headers, "X-Lark-Signature")
    if not timestamp or not nonce or not provided:
        raise FeishuVerificationError("Missing Feishu signature headers")
    expected = hashlib.sha256(
        (timestamp + nonce + encrypt_key).encode("utf-8") + raw_body
    ).hexdigest()
    if not constant_time_equal(provided.lower(), expected):
        raise FeishuVerificationError("Invalid Feishu event signature")


def parse_feishu_event(
    raw_body: bytes,
    headers: Mapping[str, Any],
    settings: Settings,
) -> dict[str, Any]:
    """Verify, decrypt, and normalize one Feishu event request."""

    token = settings.feishu_event_verification_token
    if not token:
        raise FeishuNotConfigured("Feishu event verification token is not configured")
    encrypt_key = settings.feishu_event_encrypt_key
    has_signature = bool(_header(headers, "X-Lark-Signature"))
    if encrypt_key and has_signature:
        verify_feishu_signature(raw_body, headers, encrypt_key)
    try:
        payload = json.loads(raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise FeishuVerificationError("Feishu event body is not valid JSON") from exc
    if not isinstance(payload, dict):
        raise FeishuVerificationError("Feishu event body must be a JSON object")
    encrypted_payload = "encrypt" in payload
    if "encrypt" in payload:
        if not encrypt_key:
            raise FeishuVerificationError("Encrypted Feishu event received without encrypt key")
        if has_signature:
            verify_feishu_signature(raw_body, headers, encrypt_key)
        encrypted = payload.get("encrypt")
        if not isinstance(encrypted, str) or not encrypted:
            raise FeishuVerificationError("Feishu encrypted payload is empty")
        payload = decrypt_feishu_payload(encrypt_key, encrypted)
    if payload.get("type") == "url_verification":
        received = payload.get("token")
        if not isinstance(received, str) or not constant_time_equal(received, token):
            raise FeishuVerificationError("Invalid Feishu verification token")
        challenge = payload.get("challenge")
        if not isinstance(challenge, str) or not challenge:
            raise FeishuVerificationError("Feishu challenge is missing")
        return {"kind": "challenge", "challenge": challenge}

    # Feishu's initial encrypted URL-verification challenge has no signature
    # header; the decryptable payload and inner Verification Token authenticate
    # that handshake. Real event pushes still require the signature header.
    if encrypted_payload and encrypt_key and not has_signature:
        raise FeishuVerificationError("Missing Feishu signature headers")

    # Legacy interactive-card callback payloads carry the verification token in
    # the body and have no event header.
    if isinstance(payload.get("action"), dict) and (
        payload.get("open_id") or isinstance(payload.get("operator"), dict)
    ):
        received = payload.get("token")
        if not isinstance(received, str) or not constant_time_equal(received, token):
            raise FeishuVerificationError("Invalid Feishu verification token")
        return {
            "kind": "card_action",
            "event_id": str(payload.get("event_id") or "")[:128] or None,
            "event_type": "card.action.trigger",
            "event": payload,
        }

    header = payload.get("header")
    if not isinstance(header, dict):
        raise FeishuVerificationError("Feishu event header is missing")
    received = header.get("token")
    if not isinstance(received, str) or not constant_time_equal(received, token):
        raise FeishuVerificationError("Invalid Feishu verification token")
    event = payload.get("event")
    if not isinstance(event, dict):
        raise FeishuVerificationError("Feishu event body is missing")
    return {
        "kind": "event",
        "event_id": str(header.get("event_id") or "")[:128] or None,
        "event_type": str(header.get("event_type") or ""),
        "event": event,
    }


def _clean_text(value: str) -> str:
    return re.sub(r"\s+", " ", value).strip()


def normalize_feishu_message(
    envelope: Mapping[str, Any], settings: Settings
) -> tuple[dict[str, Any] | None, str]:
    if envelope.get("kind") != "event":
        return None, "not_an_event"
    if envelope.get("event_type") != "im.message.receive_v1":
        return None, "unsupported_event"
    event = envelope.get("event")
    if not isinstance(event, Mapping):
        return None, "missing_event"
    sender = event.get("sender")
    message = event.get("message")
    if not isinstance(sender, Mapping) or not isinstance(message, Mapping):
        return None, "missing_sender_or_message"
    if sender.get("sender_type") != "user":
        return None, "not_a_user_sender"
    if message.get("message_type") != "text":
        return None, "unsupported_message_type"
    if message.get("chat_type") != "group":
        return None, "not_a_group_message"
    message_id = str(message.get("message_id") or "").strip()
    chat_id = str(message.get("chat_id") or "").strip()
    sender_id = sender.get("sender_id")
    open_id = str(sender_id.get("open_id") or "").strip() if isinstance(sender_id, Mapping) else ""
    if not message_id or not chat_id or not open_id:
        return None, "missing_message_identity"
    mentions = message.get("mentions")
    if not isinstance(mentions, list) or not mentions:
        return None, "bot_not_mentioned"
    mention_ids = {
        str((item.get("id") or {}).get("open_id") or "")
        for item in mentions
        if isinstance(item, Mapping) and isinstance(item.get("id"), Mapping)
    }
    if settings.feishu_bot_open_id and settings.feishu_bot_open_id not in mention_ids:
        return None, "other_bot_or_user_mentioned"
    try:
        content = json.loads(str(message.get("content") or "{}"))
    except json.JSONDecodeError:
        return None, "invalid_message_content"
    if not isinstance(content, Mapping):
        return None, "invalid_message_content"
    raw_text = content.get("text")
    if not isinstance(raw_text, str):
        return None, "missing_text"
    text = _clean_text(_MENTION_KEY_RE.sub(" ", raw_text))
    if not text:
        return None, "empty_message"
    if len(text) > MAX_MESSAGE_CHARS:
        text = text[:MAX_MESSAGE_CHARS]
    chat_allow = set(settings.feishu_allowed_chat_ids)
    user_allow = set(settings.feishu_allowed_open_ids)
    if not chat_allow and not user_allow:
        return None, "allowlist_not_configured"
    if chat_allow and chat_id not in chat_allow:
        return None, "chat_not_allowed"
    if user_allow and open_id not in user_allow:
        return None, "sender_not_allowed"
    return {
        "message_id": message_id[:128],
        "chat_id": chat_id[:128],
        "chat_type": "group",
        "sender_open_id": open_id[:128],
        "sender_name": str(sender.get("name") or "")[:128] or None,
        "text": text,
        "message_create_time": str(message.get("create_time") or "")[:32] or None,
    }, ""


def normalize_feishu_card_action(
    envelope: Mapping[str, Any], settings: Settings
) -> tuple[dict[str, Any] | None, str]:
    if envelope.get("kind") == "card_action":
        event = envelope.get("event")
        if not isinstance(event, Mapping):
            return None, "missing_event"
        operator_open_id = event.get("open_id") or (
            event.get("operator", {}).get("open_id")
            if isinstance(event.get("operator"), Mapping)
            else ""
        )
        context = event.get("context") if isinstance(event.get("context"), Mapping) else {}
        chat_id = (
            context.get("chat_id")
            or event.get("open_chat_id")
            or event.get("chat_id")
        )
        action = event.get("action")
        message_id = (
            context.get("open_message_id")
            or event.get("open_message_id")
            or event.get("message_id")
            or envelope.get("event_id")
        )
    elif envelope.get("kind") == "event" and str(envelope.get("event_type") or "").startswith(
        "card.action.trigger"
    ):
        event = envelope.get("event")
        if not isinstance(event, Mapping):
            return None, "missing_event"
        operator = event.get("operator") if isinstance(event.get("operator"), Mapping) else {}
        operator_open_id = operator.get("open_id") or event.get("open_id")
        context = event.get("context") if isinstance(event.get("context"), Mapping) else {}
        chat_id = context.get("chat_id") or event.get("chat_id")
        action = event.get("action")
        message_id = context.get("open_message_id") or event.get("message_id")
    else:
        return None, "not_a_card_action"
    if not isinstance(action, Mapping) or not isinstance(action.get("value"), Mapping):
        return None, "missing_card_action_value"
    value = action.get("value")
    kind = str(value.get("kind") or "")
    decision = str(value.get("decision") or "").lower()
    if kind != "approval_card":
        return None, "unsupported_card_action"
    if decision not in {"approve", "reject"}:
        return None, "unsupported_decision"
    approval_id = str(value.get("approval_id") or "").strip()
    incident_id = str(value.get("incident_id") or "").strip()
    approved_action = str(value.get("approved_action") or "").strip()
    approved_params_hash = str(value.get("approved_params_hash") or "").strip()
    if not approval_id or not incident_id or not approved_action:
        return None, "missing_binding_fields"
    chat_allow = set(settings.feishu_allowed_chat_ids)
    user_allow = set(settings.feishu_allowed_open_ids)
    if not chat_allow and not user_allow:
        return None, "allowlist_not_configured"
    if chat_allow and str(chat_id or "") not in chat_allow:
        return None, "chat_not_allowed"
    if user_allow and str(operator_open_id or "") not in user_allow:
        return None, "sender_not_allowed"
    if not operator_open_id:
        return None, "missing_operator"
    return {
        "incident_id": incident_id[:64],
        "approval_id": approval_id[:80],
        "approved_action": approved_action[:128],
        "approved_params_hash": approved_params_hash[:100],
        "decision": decision,
        "operator_open_id": str(operator_open_id)[:100],
        "chat_id": str(chat_id or "")[:128] or None,
        "message_id": str(message_id or "")[:128] or None,
    }, ""


def build_reply_text(incident_id: str, dashboard_url: str) -> str:
    link = dashboard_incident_url(dashboard_url, incident_id)
    return (
        f"已创建 Incident {incident_id}，dsh-pi 自动分诊已开始。\n"
        f"处理链接：{link}"
    )


def reply_client_from_settings(settings: Settings) -> FeishuClient | None:
    if not settings.feishu_app_id or not settings.feishu_app_secret:
        return None
    return FeishuClient(
        settings.feishu_app_id,
        settings.feishu_app_secret,
        api_base_url=settings.feishu_api_base_url,
    )


def handle_feishu_message(
    envelope: Mapping[str, Any],
    settings: Settings,
    session: Session,
    incident_service: IncidentService,
    reply_client: FeishuClient | Any | None = None,
) -> dict[str, Any]:
    message, reason = normalize_feishu_message(envelope, settings)
    if message is None:
        return {"ok": True, "ignored": reason}
    message_id = message["message_id"]
    existing = session.get(FeishuMessageReceipt, message_id)
    if existing is not None:
        return {
            "ok": True,
            "duplicate": True,
            "incident_id": existing.incident_id,
            "replied": False,
        }

    severity = (settings.feishu_default_severity or "medium").strip().lower()
    if severity not in ALLOWED_SEVERITIES:
        severity = "medium"
    now = utcnow()
    alert = {
        "alert_name": "FeishuOperatorRequest",
        "kind": "feishu_operator_request",
        "description": message["text"],
        "text": message["text"],
        "feishu_chat_id": message["chat_id"],
        "feishu_message_id": message_id,
        "feishu_sender_open_id": message["sender_open_id"],
        "feishu_sender_name": message["sender_name"],
        "requested_at": isoformat_z(now),
    }
    if message.get("message_create_time"):
        alert["feishu_message_create_time"] = message["message_create_time"]
    try:
        incident_payload = IncidentCreate(
            source="feishu",
            service=(settings.feishu_default_service or "feishu-ops").strip(),
            target=(settings.feishu_default_target or "lanshi-dev").strip(),
            severity=severity,
            fingerprint=f"feishu:{message_id}"[:256],
            alert=alert,
            occurred_at=now,
        )
    except Exception as exc:  # noqa: BLE001 - invalid deployment config should fail closed
        raise FeishuError("Feishu incident configuration is invalid") from exc
    response, _status_code = incident_service.create_incident(
        incident_payload,
        request_id=(str(envelope.get("event_id") or "")[:128] or f"feishu-{message_id}"),
    )
    incident_id = str(response["incident_id"])
    receipt = FeishuMessageReceipt(
        message_id=message_id,
        event_id=str(envelope.get("event_id") or "")[:128] or None,
        chat_id=message["chat_id"],
        sender_open_id=message["sender_open_id"],
        incident_id=incident_id,
        created_at=now,
    )
    try:
        session.add(receipt)
        session.commit()
    except IntegrityError:
        session.rollback()
        existing = session.get(FeishuMessageReceipt, message_id)
        if existing is not None and existing.incident_id:
            incident_id = existing.incident_id
        return {
            "ok": True,
            "duplicate": True,
            "incident_id": incident_id,
            "replied": False,
        }

    result: dict[str, Any] = {
        "ok": True,
        "duplicate": bool(response.get("duplicate") or response.get("deduplicated")),
        "incident_id": incident_id,
        "replied": False,
    }
    if reply_client is not None:
        try:
            reply_id = reply_client.reply_text(
                message_id, build_reply_text(incident_id, settings.dashboard_url)
            )
            result["replied"] = True
            if reply_id:
                result["reply_message_id"] = reply_id
        except Exception as exc:  # noqa: BLE001 - incident creation must not be rolled back
            error = redact_text(f"{type(exc).__name__}: {exc}", max_length=300)
            logger.warning(
                "feishu reply failed incident=%s error=%s", incident_id, error
            )
            result["reply_error"] = error
    return result


def handle_feishu_card_action(
    envelope: Mapping[str, Any],
    settings: Settings,
    session: Session,
    incident_service: IncidentService,
) -> dict[str, Any]:
    """Apply an approval/reject action from a verified Feishu card callback."""

    action, reason = normalize_feishu_card_action(envelope, settings)
    if action is None:
        return {"ok": True, "ignored": reason}
    actor = f"feishu:{action['operator_open_id']}"[:128]
    approval_id = action["approval_id"]
    incident_id = action["incident_id"]
    concrete_hash = action["approved_params_hash"]
    if not (
        concrete_hash.startswith("sha256:")
        and len(concrete_hash) == 71
        and all(char in "0123456789abcdef" for char in concrete_hash[7:].lower())
    ):
        concrete_hash = None
    try:
        if action["decision"] == "approve":
            service_result = incident_service.approve_incident(
                incident_id,
                ApproveRequest(
                    approval_id=approval_id,
                    approved_action=action["approved_action"],
                    approved_params_hash=concrete_hash,
                    approved_params=None,
                    operator=actor,
                    reason="approved via Feishu interactive card",
                ),
            )
        else:
            service_result = incident_service.reject_incident(
                incident_id,
                RejectRequest(
                    approval_id=approval_id,
                    approved_action=action["approved_action"],
                    approved_params_hash=concrete_hash,
                    operator=actor,
                    reason="rejected via Feishu interactive card",
                ),
            )
    except (ApiError, ValueError) as exc:
        if isinstance(exc, ValueError):
            error_code = "VALIDATION_ERROR"
            error_message = str(exc)
        else:
            error_code = exc.code
            error_message = exc.message
        return {
            "ok": True,
            "accepted": False,
            "error": {
                "code": error_code,
                "message": redact_text(error_message, max_length=200),
            },
            "toast": {
                "type": "error",
                "content": f"审批未完成: {error_code}",
            },
            "actor": actor,
            "decision": action["decision"],
        }
    return {
        "ok": True,
        "accepted": True,
        "incident_id": incident_id,
        "approval_id": approval_id,
        "decision": action["decision"],
        "actor": actor,
        "status": service_result.get("status"),
        "idempotent": bool(service_result.get("idempotent")),
        "toast": {
            "type": "success",
            "content": "已批准，执行任务已入队"
            if action["decision"] == "approve"
            else "已拒绝并升级人工处理",
        },
    }
