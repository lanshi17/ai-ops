"""Transactional outbox helper for cross-module domain events."""

from __future__ import annotations

import secrets
from typing import Any

from sqlalchemy.orm import Session

from aiops.infrastructure.persistence.models import OutboxEvent
from aiops.infrastructure.security import redact_data, utcnow


def append_outbox(
    session: Session,
    *,
    event_type: str,
    aggregate_type: str,
    aggregate_id: str,
    payload: dict[str, Any] | None = None,
) -> OutboxEvent:
    event = OutboxEvent(
        event_id=f"OUT-{secrets.token_hex(8).upper()}",
        event_type=event_type[:64],
        aggregate_type=aggregate_type[:64],
        aggregate_id=str(aggregate_id)[:80],
        payload=redact_data(payload or {}),
        created_at=utcnow(),
    )
    session.add(event)
    session.flush()
    return event
