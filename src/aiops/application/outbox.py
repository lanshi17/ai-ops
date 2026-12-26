"""Transactional outbox dispatch lifecycle for cross-module domain events."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops.domain.time import utcnow
from aiops.infrastructure.persistence.models import OutboxEvent
from aiops.infrastructure.security import redact_text


class OutboxDispatcher:
    """Deliver unpublished outbox rows at least once and acknowledge per row.

    Handlers must be idempotent by ``event_id``: several rows may be committed
    together and a failure leaves already-published siblings acknowledged while
    the failed row remains pending for the next dispatch cycle.
    """

    def __init__(self, session: Session, *, limit: int = 100) -> None:
        self.session = session
        self.limit = max(1, int(limit))

    def pending(self) -> list[OutboxEvent]:
        query = (
            select(OutboxEvent)
            .where(OutboxEvent.published_at.is_(None))
            .order_by(OutboxEvent.id)
            .limit(self.limit)
        )
        return list(self.session.scalars(query))

    def dispatch(
        self, handler: Callable[[OutboxEvent], Any]
    ) -> dict[str, Any]:
        events = self.pending()
        published: list[str] = []
        failures: list[dict[str, str]] = []
        for event in events:
            try:
                handler(event)
            except Exception as exc:  # noqa: BLE001 - record per-event failure and continue
                failures.append(
                    {
                        "event_id": event.event_id,
                        "event_type": event.event_type,
                        "error": redact_text(str(exc), max_length=200),
                    }
                )
                continue
            event.published_at = utcnow()
            published.append(event.event_id)
        if published:
            self.session.commit()
        return {
            "pending": len(events),
            "published": len(published),
            "published_event_ids": published,
            "failed": len(failures),
            "failures": failures,
        }
