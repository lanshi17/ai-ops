"""Incident lifecycle state machine.

StackStorm workflow state is separate from Incident state. Incident API is the
authority for the transitions below.
"""

from __future__ import annotations

from aiops.domain.errors import ApiError

RECEIVED = "RECEIVED"
REMEDIATING = "REMEDIATING"
VERIFYING = "VERIFYING"
AI_ANALYZING = "AI_ANALYZING"
AWAITING_HUMAN = "AWAITING_HUMAN"
CLOSED = "CLOSED"
ESCALATED = "ESCALATED"
FAILED = "FAILED"
SUPPRESSED = "SUPPRESSED"

ALL_STATUSES: tuple[str, ...] = (
    RECEIVED,
    REMEDIATING,
    VERIFYING,
    AI_ANALYZING,
    AWAITING_HUMAN,
    CLOSED,
    ESCALATED,
    FAILED,
    SUPPRESSED,
)

TERMINAL_STATUSES = frozenset({CLOSED, SUPPRESSED})

ALLOWED_TRANSITIONS: dict[str, frozenset[str]] = {
    RECEIVED: frozenset({REMEDIATING, AI_ANALYZING, CLOSED, SUPPRESSED, FAILED}),
    REMEDIATING: frozenset({VERIFYING, AI_ANALYZING, CLOSED, FAILED, ESCALATED, SUPPRESSED}),
    VERIFYING: frozenset({CLOSED, AI_ANALYZING, FAILED, ESCALATED}),
    AI_ANALYZING: frozenset({AWAITING_HUMAN, REMEDIATING, CLOSED, FAILED, ESCALATED, SUPPRESSED}),
    AWAITING_HUMAN: frozenset({REMEDIATING, AI_ANALYZING, ESCALATED, CLOSED, FAILED, SUPPRESSED}),
    CLOSED: frozenset(),
    ESCALATED: frozenset({CLOSED, REMEDIATING, AI_ANALYZING}),
    FAILED: frozenset({REMEDIATING, AI_ANALYZING, ESCALATED, CLOSED}),
    SUPPRESSED: frozenset(),
}


def is_terminal(status: str) -> bool:
    return status in TERMINAL_STATUSES


def ensure_valid_status(status: str) -> str:
    if status not in ALL_STATUSES:
        raise ApiError("VALIDATION_ERROR", f"Unknown incident status: {status}")
    return status


def validate_transition(current: str, target: str) -> None:
    ensure_valid_status(current)
    ensure_valid_status(target)
    if target not in ALLOWED_TRANSITIONS[current]:
        raise ApiError(
            "INVALID_STATE_TRANSITION",
            f"Cannot transition incident from {current} to {target}",
            details={"current": current, "target": target},
        )
