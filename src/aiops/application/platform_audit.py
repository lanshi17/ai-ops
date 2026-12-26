"""Platform administration audit trail (users, tokens, machines, inventories)."""

from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aiops.infrastructure.persistence.models import PlatformAuditEvent
from aiops.infrastructure.security import as_utc, isoformat_z, redact_data, utcnow


def record_platform_event(
    session: Session,
    *,
    actor: str,
    actor_role: str,
    action: str,
    resource_type: str,
    resource_id: str,
    details: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> PlatformAuditEvent:
    event = PlatformAuditEvent(
        actor=actor,
        actor_role=actor_role,
        action=action,
        resource_type=resource_type,
        resource_id=resource_id,
        details=redact_data(details) if details is not None else None,
        request_id=request_id,
        created_at=utcnow(),
    )
    session.add(event)
    session.flush()
    return event


def event_to_dict(event: PlatformAuditEvent) -> dict[str, Any]:
    return {
        "id": event.id,
        "actor": event.actor,
        "actor_role": event.actor_role,
        "action": event.action,
        "resource_type": event.resource_type,
        "resource_id": event.resource_id,
        "details": event.details,
        "request_id": event.request_id,
        "created_at": isoformat_z(event.created_at),
    }


def list_platform_events(
    session: Session,
    *,
    actor: str | None = None,
    action: str | None = None,
    resource_type: str | None = None,
    resource_id: str | None = None,
    from_time: datetime | None = None,
    to_time: datetime | None = None,
    limit: int = 100,
    offset: int = 0,
) -> dict[str, Any]:
    limit = max(1, min(int(limit), 500))
    offset = max(0, int(offset))
    conditions = []
    if actor:
        conditions.append(PlatformAuditEvent.actor == actor)
    if action:
        conditions.append(PlatformAuditEvent.action == action)
    if resource_type:
        conditions.append(PlatformAuditEvent.resource_type == resource_type)
    if resource_id:
        conditions.append(PlatformAuditEvent.resource_id == resource_id)
    if from_time:
        conditions.append(PlatformAuditEvent.created_at >= as_utc(from_time))
    if to_time:
        conditions.append(PlatformAuditEvent.created_at <= as_utc(to_time))
    statement = select(PlatformAuditEvent)
    count_stmt = select(func.count()).select_from(PlatformAuditEvent)
    if conditions:
        statement = statement.where(*conditions)
        count_stmt = count_stmt.where(*conditions)
    total = int(session.scalar(count_stmt) or 0)
    rows = session.scalars(
        statement.order_by(PlatformAuditEvent.created_at.desc(), PlatformAuditEvent.id.desc())
        .offset(offset)
        .limit(limit)
    ).all()
    items = [event_to_dict(row) for row in rows]
    return {
        "items": items,
        "events": items,
        "total": total,
        "limit": limit,
        "offset": offset,
    }
