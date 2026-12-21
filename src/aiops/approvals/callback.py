"""Normalize signed notification-hub and platform callbacks."""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime
from typing import Any

from pydantic import ValidationError

from ..errors import ApiError
from ..schemas import CallbackPayload
from ..security import parse_datetime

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
        if not isinstance(action_id, str) or not action_id:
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
        occurred = parse_datetime(occurred_raw) if isinstance(occurred_raw, str) else None
        return CallbackEnvelope(
            action_id=action_id,
            raw_decision=raw,
            decision=decision,
            operator=operator.strip()[:128],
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
        operator=(parsed.operator or "unknown-operator").strip()[:128],
        incident_id=parsed.incident_id,
        approved_action=parsed.approved_action,
        approved_params_hash=parsed.approved_params_hash,
        occurred_at=parsed.occurred_at,
        source="platform-callback",
    )

