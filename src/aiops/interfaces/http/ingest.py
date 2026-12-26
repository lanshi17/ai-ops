"""Normalize untrusted Alertmanager and Zabbix webhook payloads."""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from typing import Any

from pydantic import ValidationError

from aiops.domain.errors import ApiError
from aiops.contracts.schemas import IncidentCreate
from aiops.infrastructure.security import canonical_json, parse_datetime, redact_data, redact_text, utcnow

MAX_ALERTS_PER_WEBHOOK = 100
MAX_WEBHOOK_BYTES = 262144


def _ensure_size(payload: Any) -> None:
    try:
        size = len(json.dumps(payload, ensure_ascii=False).encode("utf-8"))
    except (TypeError, ValueError) as exc:
        raise ApiError("WEBHOOK_INVALID", "Webhook payload is not JSON-serializable") from exc
    if size > MAX_WEBHOOK_BYTES:
        raise ApiError(
            "WEBHOOK_INVALID",
            "Webhook payload exceeds size limit",
            details={"max_bytes": MAX_WEBHOOK_BYTES},
        )


def _clean(value: Any, *, limit: int = 256) -> str:
    if value is None:
        return ""
    text = str(value).replace("\x00", "").strip()
    text = "".join(char for char in text if ord(char) >= 32 and ord(char) != 127)
    return text[:limit]


def _fingerprint(*values: Any) -> str:
    material = canonical_json(values)
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _parse_occurred(value: Any) -> datetime:
    if value is None or value == "":
        return utcnow()
    if isinstance(value, (int, float)):
        try:
            return datetime.fromtimestamp(float(value), tz=timezone.utc)
        except (OverflowError, OSError, ValueError):
            return utcnow()
    if isinstance(value, str):
        text = value.strip()
        if text.isdigit():
            try:
                return datetime.fromtimestamp(int(text), tz=timezone.utc)
            except (OverflowError, OSError, ValueError):
                return utcnow()
        try:
            parsed = parse_datetime(text)
            return parsed or utcnow()
        except ValueError:
            return utcnow()
    return utcnow()


def _validate_create(data: dict[str, Any]) -> IncidentCreate:
    try:
        return IncidentCreate.model_validate(data)
    except ValidationError as exc:
        errors = [
            {
                "path": ".".join(str(part) for part in error.get("loc", ())),
                "reason": error.get("msg", "invalid"),
            }
            for error in exc.errors()[:10]
        ]
        raise ApiError(
            "WEBHOOK_INVALID",
            "Normalized webhook event failed Incident schema validation",
            details={"errors": errors},
        ) from exc


def _normalize_severity(value: Any, mapping: dict[str, str]) -> str:
    text = _clean(value, limit=32).lower()
    if text in mapping:
        return mapping[text]
    if text in {"critical", "high", "medium", "low", "info", "warning"}:
        return text
    return "medium"


def normalize_alertmanager(payload: Any) -> list[IncidentCreate]:
    _ensure_size(payload)
    if not isinstance(payload, dict):
        raise ApiError("WEBHOOK_INVALID", "Alertmanager payload must be a JSON object")
    alerts = payload.get("alerts")
    if not isinstance(alerts, list) or not alerts:
        raise ApiError("WEBHOOK_INVALID", "Alertmanager payload must contain a non-empty alerts array")
    if len(alerts) > MAX_ALERTS_PER_WEBHOOK:
        raise ApiError("WEBHOOK_INVALID", "Too many alerts in one webhook payload")
    severity_map = {
        "critical": "critical",
        "error": "high",
        "warning": "medium",
        "info": "info",
        "low": "low",
        "high": "high",
        "medium": "medium",
    }
    normalized: list[IncidentCreate] = []
    for item in alerts:
        if not isinstance(item, dict):
            raise ApiError("WEBHOOK_INVALID", "Each Alertmanager alert must be an object")
        status = _clean(
            item.get("status", payload.get("status", "firing")), limit=32
        ).lower()
        if status == "suppressed":
            continue
        labels = item.get("labels") if isinstance(item.get("labels"), dict) else {}
        annotations = item.get("annotations") if isinstance(item.get("annotations"), dict) else {}
        alert_name = (
            _clean(labels.get("alertname"), limit=128)
            or _clean(item.get("alertname"), limit=128)
            or "unknown-alert"
        )
        service = (
            _clean(labels.get("service"), limit=256)
            or _clean(labels.get("job"), limit=256)
            or _clean(labels.get("app"), limit=256)
            or alert_name
        )
        target = (
            _clean(labels.get("instance"), limit=256)
            or _clean(labels.get("host"), limit=256)
            or _clean(labels.get("target"), limit=256)
            or _clean(labels.get("pod"), limit=256)
            or "unknown"
        )
        severity_value = labels.get("severity") or item.get("severity") or payload.get("severity")
        severity = _normalize_severity(severity_value or "warning", severity_map)
        fingerprint_value = labels.get("fingerprint") or item.get("fingerprint")
        if isinstance(fingerprint_value, str) and fingerprint_value.strip():
            fingerprint = _clean(fingerprint_value, limit=256)
        else:
            fingerprint = _fingerprint("alertmanager", alert_name, labels, target)
        occurred_at = _parse_occurred(
            item.get("startsAt") or item.get("endsAt") or payload.get("occurred_at")
        )
        alert_payload = {
            "alert_name": alert_name,
            "status": status,
            "labels": redact_data(labels, max_string=256, max_items=40),
            "annotations": redact_data(annotations, max_string=1024, max_items=40),
            "starts_at": _clean(item.get("startsAt"), limit=64),
            "ends_at": _clean(item.get("endsAt"), limit=64),
            "generator_url": _clean(item.get("generatorURL"), limit=512),
            "summary": redact_text(annotations.get("summary") or "", max_length=512),
            "description": redact_text(
                annotations.get("description") or "", max_length=1024
            ),
        }
        normalized.append(
            _validate_create(
                {
                    "source": "alertmanager",
                    "service": service,
                    "target": target,
                    "severity": severity,
                    "fingerprint": fingerprint,
                    "alert": alert_payload,
                    "occurred_at": occurred_at,
                }
            )
        )
    return normalized


def _zabbix_severity(value: Any) -> str:
    if isinstance(value, (int, float)):
        return {
            0: "info",
            1: "info",
            2: "medium",
            3: "medium",
            4: "high",
            5: "critical",
        }.get(int(value), "medium")
    text = _clean(value, limit=32).lower()
    return {
        "not classified": "info",
        "not_classified": "info",
        "information": "info",
        "info": "info",
        "warning": "medium",
        "average": "medium",
        "high": "high",
        "disaster": "critical",
        "critical": "critical",
        "medium": "medium",
        "low": "low",
        "0": "info",
        "1": "info",
        "2": "medium",
        "3": "medium",
        "4": "high",
        "5": "critical",
    }.get(text, "medium")


def _zabbix_problem_status(payload: dict[str, Any]) -> bool:
    if "resolved" in payload and isinstance(payload["resolved"], bool):
        return not payload["resolved"]
    status_value = payload.get("status")
    if status_value is None:
        status_value = payload.get("event_status")
    if isinstance(status_value, bool):
        return status_value
    if isinstance(status_value, (int, float)):
        return int(status_value) != 0
    text = _clean(status_value, limit=32).lower()
    if text in {"", "problem", "firing", "triggered", "1", "true"}:
        return True
    if text in {"resolved", "ok", "recovered", "0", "false"}:
        return False
    return True


def _normalize_zabbix_one(payload: dict[str, Any]) -> IncidentCreate | None:
    # Support both flat webhook payloads and payloads wrapped in "event".
    if isinstance(payload.get("event"), dict):
        merged = {**payload, **payload["event"]}
        if isinstance(payload.get("host"), dict) and not isinstance(merged.get("host"), dict):
            merged["host"] = payload["host"]
        payload = merged
    is_problem = _zabbix_problem_status(payload)
    host_value = payload.get("host")
    host_name = ""
    if isinstance(host_value, dict):
        host_name = _clean(host_value.get("name") or host_value.get("host"), limit=256)
    elif host_value is not None:
        host_name = _clean(host_value, limit=256)
    host_name = (
        host_name
        or _clean(payload.get("host_name"), limit=256)
        or _clean(payload.get("hostname"), limit=256)
        or _clean(payload.get("target"), limit=256)
    )
    trigger_value = payload.get("trigger")
    trigger_name = ""
    if isinstance(trigger_value, dict):
        trigger_name = _clean(
            trigger_value.get("description") or trigger_value.get("name"), limit=256
        )
    elif trigger_value is not None:
        trigger_name = _clean(trigger_value, limit=256)
    trigger_name = (
        trigger_name
        or _clean(payload.get("trigger_name"), limit=256)
        or _clean(payload.get("problem_name"), limit=256)
        or _clean(payload.get("name"), limit=256)
        or _clean(payload.get("problem"), limit=256)
        or "zabbix-problem"
    )
    service = (
        _clean(payload.get("service"), limit=256)
        or trigger_name
        or host_name
        or "zabbix"
    )
    target = host_name or "unknown"
    severity = _zabbix_severity(payload.get("severity", payload.get("trigger_severity")))
    event_id = (
        _clean(payload.get("event_id"), limit=128)
        or _clean(payload.get("eventid"), limit=128)
        or _clean(payload.get("problem_id"), limit=128)
    )
    fingerprint_value = payload.get("fingerprint")
    if isinstance(fingerprint_value, str) and fingerprint_value.strip():
        fingerprint = _clean(fingerprint_value, limit=256)
    else:
        fingerprint = _fingerprint(
            "zabbix", host_name, trigger_name, target
        )
    occurred_at = _parse_occurred(
        payload.get("occurred_at")
        or payload.get("clock")
        or payload.get("timestamp")
        or payload.get("event_time")
    )
    alert_payload = {
        "alert_name": trigger_name,
        "status": "problem" if is_problem else "resolved",
        "host": host_name,
        "event_id": event_id,
        "severity_raw": redact_data(payload.get("severity"), max_string=128),
        "description": _clean(
            payload.get("description") or payload.get("message") or payload.get("problem"),
            limit=1024,
        ),
        "tags": redact_data(payload.get("tags", []), max_string=128, max_items=40),
    }
    return _validate_create(
        {
            "source": "zabbix",
            "service": service,
            "target": target,
            "severity": severity,
            "fingerprint": fingerprint,
            "alert": alert_payload,
            "occurred_at": occurred_at,
        }
    )


def normalize_zabbix(payload: Any) -> list[IncidentCreate]:
    _ensure_size(payload)
    if not isinstance(payload, dict):
        raise ApiError("WEBHOOK_INVALID", "Zabbix payload must be a JSON object")
    if isinstance(payload.get("alerts"), list):
        alerts = payload["alerts"]
        if len(alerts) > MAX_ALERTS_PER_WEBHOOK:
            raise ApiError("WEBHOOK_INVALID", "Too many alerts in one webhook payload")
        normalized: list[IncidentCreate] = []
        for item in alerts:
            if not isinstance(item, dict):
                raise ApiError("WEBHOOK_INVALID", "Each Zabbix alert must be an object")
            event = _normalize_zabbix_one({**payload, **item, "alerts": None})
            if event is not None:
                normalized.append(event)
        return normalized
    event = _normalize_zabbix_one(payload)
    return [event] if event is not None else []


def normalize_webhook(source: str, payload: Any) -> list[IncidentCreate]:
    normalized_source = _clean(source, limit=64).lower()
    if normalized_source == "alertmanager":
        return normalize_alertmanager(payload)
    if normalized_source == "zabbix":
        return normalize_zabbix(payload)
    raise ApiError(
        "WEBHOOK_INVALID",
        "Unsupported webhook source",
        details={"supported": ["alertmanager", "zabbix"]},
    )
