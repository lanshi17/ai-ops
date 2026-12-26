"""Transactional outbox dispatch lifecycle for cross-module domain events."""

from __future__ import annotations

import logging
from collections.abc import Callable
from datetime import timedelta
from typing import Any

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from aiops.domain.time import utcnow
from aiops.infrastructure.persistence.models import OutboxEvent
from aiops.infrastructure.security import redact_text

logger = logging.getLogger("aiops.outbox")


def default_outbox_handler(event: OutboxEvent) -> None:
    """Default delivery handler: emit sanitized event metadata to the service log."""

    logger.info(
        "outbox_event_dispatched event_id=%s event_type=%s aggregate_type=%s aggregate_id=%s",
        event.event_id,
        event.event_type,
        event.aggregate_type,
        event.aggregate_id,
    )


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

    def prune_published(
        self, retention_days: int = 30, *, now: Any | None = None
    ) -> int:
        days = max(1, int(retention_days))
        current = now or utcnow()
        cutoff = current - timedelta(days=days)
        result = self.session.execute(
            delete(OutboxEvent).where(
                OutboxEvent.published_at.is_not(None),
                OutboxEvent.published_at < cutoff,
            )
        )
        self.session.commit()
        return int(result.rowcount or 0)


class OutboxWorker:
    """Single-process outbox dispatcher used by the API background loop and tests."""

    def __init__(
        self,
        session_factory: Any,
        handler: Callable[[OutboxEvent], Any] | None = None,
        *,
        limit: int = 100,
        retention_days: int = 30,
    ) -> None:
        self.session_factory = session_factory
        self.handler = handler or default_outbox_handler
        self.limit = max(1, int(limit))
        self.retention_days = max(1, int(retention_days))

    def run_once(self) -> dict[str, Any]:
        session = self.session_factory()
        try:
            dispatcher = OutboxDispatcher(session, limit=self.limit)
            result = dispatcher.dispatch(self.handler)
            result["pruned"] = dispatcher.prune_published(self.retention_days)
            return result
        finally:
            session.close()
