"""Normalize signed notification-hub and platform callbacks."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import ValidationError

from aiops.domain.errors import ApiError
from aiops.contracts.schemas import CallbackPayload
from aiops.infrastructure.security import parse_datetime

DECISION_MAP = {
    "confirm": "approve",
    "cancel": "reject",
    "approve": "approve",
    "reject": "reject",
    "takeover": "takeover",
    "close": "close",
}
ALLOWED_DECISIONS = frozenset({"approve", "reject", "takeover", "close"})


@dataclass
class CallbackEnvelope:
    action_id: str
    raw_decision: str
    decision: str
    operator: str
    incident_id: str | None = None
    approved_action: str | None = None
    approved_params_hash: str | None = None
    occurred_at: datetime | None = None
    source: str = "notification-hub"


def normalize_callback_payload(payload: Any) -> CallbackEnvelope:
    if not isinstance(payload, dict):
        raise ApiError("BAD_REQUEST", "Callback payload must be a JSON object")
    if payload.get("event") == "notify.action":
        action = payload.get("action")
        if not isinstance(action, dict):
            raise ApiError("BAD_REQUEST", "notify.action callback is missing action")
        action_id = action.get("id")
        if not isinstance(action_id, str) or not action_id.strip():
            raise ApiError("BAD_REQUEST", "notify.action callback is missing action.id")
        raw = action.get("decision")
        if not raw and action.get("status") == "confirmed":
            raw = "confirm"
        elif not raw and action.get("status") == "cancelled":
            raw = "cancel"
        if not isinstance(raw, str):
            raise ApiError("BAD_REQUEST", "notify.action callback is missing decision")
        raw = raw.strip().lower()
        decision = DECISION_MAP.get(raw)
        if decision is None:
            raise ApiError("UNSUPPORTED_DECISION", f"Unsupported callback decision: {raw}")
        operator = payload.get("operator") or action.get("operator") or "notification-hub-action"
        if not isinstance(operator, str) or not operator.strip():
            raise ApiError("BAD_REQUEST", "Callback operator is invalid")
        occurred_raw = payload.get("timestamp") or action.get("decided_at")
        try:
            occurred = parse_datetime(occurred_raw) if isinstance(occurred_raw, str) else None
        except ValueError as exc:
            raise ApiError("BAD_REQUEST", "Callback timestamp is not valid ISO-8601") from exc
        incident_id = payload.get("incident_id") or action.get("incident_id")
        approved_action = payload.get("approved_action") or action.get("approved_action")
        approved_params_hash = payload.get("approved_params_hash") or action.get(
            "approved_params_hash"
        )
        if incident_id is not None and not isinstance(incident_id, str):
            raise ApiError("BAD_REQUEST", "Callback incident_id is invalid")
        if approved_action is not None and not isinstance(approved_action, str):
            raise ApiError("BAD_REQUEST", "Callback approved_action is invalid")
        if approved_params_hash is not None and not isinstance(approved_params_hash, str):
            raise ApiError("BAD_REQUEST", "Callback approved_params_hash is invalid")
        return CallbackEnvelope(
            action_id=action_id.strip(),
            raw_decision=raw,
            decision=decision,
            operator=operator.strip()[:128],
            incident_id=incident_id.strip()[:64] if isinstance(incident_id, str) else None,
            approved_action=approved_action.strip()[:128]
            if isinstance(approved_action, str)
            else None,
            approved_params_hash=approved_params_hash.strip()[:100]
            if isinstance(approved_params_hash, str)
            else None,
            occurred_at=occurred,
            source="notification-hub",
        )
    try:
        parsed = CallbackPayload.model_validate(payload)
    except ValidationError as exc:
        errors = [
            {
                "path": ".".join(str(part) for part in error.get("loc", ())),
                "reason": error.get("msg", "invalid"),
            }
            for error in exc.errors()[:8]
        ]
        raise ApiError(
            "BAD_REQUEST", "Callback payload failed schema validation", details={"errors": errors}
        ) from exc
    raw = parsed.decision.strip().lower()
    decision = DECISION_MAP.get(raw)
    if decision is None:
        raise ApiError("UNSUPPORTED_DECISION", f"Unsupported callback decision: {raw}")
    return CallbackEnvelope(
        action_id=parsed.action_id,
        raw_decision=raw,
        decision=decision,
        operator=(parsed.operator or "unknown-operator").strip()[:128] or "unknown-operator",
        incident_id=parsed.incident_id,
        approved_action=parsed.approved_action,
        approved_params_hash=parsed.approved_params_hash,
        occurred_at=parsed.occurred_at,
        source="platform-callback",
    )
