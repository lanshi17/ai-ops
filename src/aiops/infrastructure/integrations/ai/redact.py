"""Build bounded, redacted AI input context."""

from __future__ import annotations

import json
from typing import Any

from aiops.domain.errors import ApiError
from aiops.infrastructure.security import redact_data, redact_text

MAX_AI_INPUT_BYTES = 131072
ALLOWED_INPUT_FIELDS = {
    "incident_id",
    "source",
    "service",
    "target",
    "alert",
    "severity",
    "logs",
    "metrics",
    "remediation_result",
    "operator_guidance",
    "diagnostic_context",
    "knowledge",
}


def _bounded_text(value: Any, limit: int) -> str:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        text = json.dumps(redact_data(value, max_string=limit, max_items=100), ensure_ascii=False)
    else:
        text = redact_text(value, max_length=limit)
    if len(text.encode("utf-8")) > limit:
        text = text.encode("utf-8")[: limit - 3].decode("utf-8", errors="ignore") + "..."
    return text


def build_ai_input(payload: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(payload, dict):
        raise ApiError("VALIDATION_ERROR", "AI context must be an object")
    unknown = sorted(set(payload) - ALLOWED_INPUT_FIELDS)
    if unknown:
        raise ApiError(
            "VALIDATION_ERROR",
            "Unknown AI context fields",
            details={"unknown": unknown},
        )
    incident_id = payload.get("incident_id")
    if not isinstance(incident_id, str) or not incident_id.strip():
        raise ApiError("VALIDATION_ERROR", "incident_id is required for AI context")
    safe: dict[str, Any] = {
        "incident_id": incident_id.strip()[:128],
        "source": _bounded_text(payload.get("source", ""), 128),
        "service": _bounded_text(payload.get("service", ""), 256),
        "target": _bounded_text(payload.get("target", ""), 256),
        "severity": _bounded_text(payload.get("severity", ""), 32),
        "alert": redact_data(payload.get("alert", {}), max_string=1024, max_items=80),
        "logs": _bounded_text(payload.get("logs", ""), 16384),
        "metrics": redact_data(payload.get("metrics", {}), max_string=512, max_items=80),
        "remediation_result": redact_data(
            payload.get("remediation_result", {}), max_string=1024, max_items=80
        ),
        "operator_guidance": _bounded_text(
            payload.get("operator_guidance", ""), 4000
        ),
        "diagnostic_context": redact_data(
            payload.get("diagnostic_context", {}), max_string=1024, max_items=80
        ),
        "knowledge": redact_data(
            payload.get("knowledge", []), max_string=1024, max_items=20
        ),
    }
    serialized = json.dumps(safe, ensure_ascii=False).encode("utf-8")
    if len(serialized) > MAX_AI_INPUT_BYTES:
        raise ApiError(
            "VALIDATION_ERROR",
            "AI input exceeds maximum size",
            details={"max_bytes": MAX_AI_INPUT_BYTES},
        )
    return safe
