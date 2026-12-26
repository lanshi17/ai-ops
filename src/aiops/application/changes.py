"""Change tracking and incident-to-change correlation."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import func, or_, select
from sqlalchemy.orm import Session

from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.application.machines import MachineService
from aiops.application.metrics import Metrics
from aiops.infrastructure.persistence.models import ChangeRecord, Incident
from aiops.contracts.schemas import ChangeRecordCreate
from aiops.infrastructure.security import as_utc, isoformat_z, redact_data, utcnow


class ChangeService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        metrics: Metrics | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.metrics = metrics or Metrics()

    @staticmethod
    def to_dict(record: ChangeRecord) -> dict[str, Any]:
        return {
            "change_id": record.change_id,
            "source": record.source,
            "machine_id": record.machine_id,
            "service": record.service,
            "summary": record.summary,
            "details": record.details or {},
            "external_id": record.external_id,
            "changed_at": isoformat_z(record.changed_at),
            "created_by": record.created_by,
            "created_at": isoformat_z(record.created_at),
        }

    def create_change(
        self, request: ChangeRecordCreate, *, actor: str
    ) -> dict[str, Any]:
        if request.machine_id:
            MachineService(
                self.session,
                offline_seconds=self.settings.machine_offline_seconds,
            ).get_machine(request.machine_id)
        now = utcnow()
        record = ChangeRecord(
            change_id=f"CHG-{now.year}-{secrets.token_hex(5).upper()}",
            source=request.source.lower(),
            machine_id=request.machine_id,
            service=request.service,
            summary=request.summary,
            details=redact_data(request.details),
            external_id=request.external_id,
            changed_at=request.changed_at or now,
            created_by=actor[:128],
            created_at=now,
        )
        self.session.add(record)
        self.session.commit()
        self.metrics.inc("aiops_changes_recorded_total", source=record.source)
        return self.to_dict(record)

    def list_changes(
        self,
        *,
        machine_id: str | None = None,
        service: str | None = None,
        source: str | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        conditions = []
        if machine_id:
            conditions.append(ChangeRecord.machine_id == machine_id)
        if service:
            conditions.append(ChangeRecord.service == service)
        if source:
            conditions.append(ChangeRecord.source == source.lower())
        if from_time:
            conditions.append(ChangeRecord.changed_at >= as_utc(from_time))
        if to_time:
            conditions.append(ChangeRecord.changed_at <= as_utc(to_time))
        query = select(ChangeRecord)
        if conditions:
            query = query.where(*conditions)
        total = int(
            self.session.scalar(
                select(func.count()).select_from(query.subquery())
            )
            or 0
        )
        rows = self.session.scalars(
            query.order_by(ChangeRecord.changed_at.desc(), ChangeRecord.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
        return {
            "items": [self.to_dict(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def related_changes(
        self,
        incident_id: str,
        *,
        window_minutes: int = 30,
    ) -> dict[str, Any]:
        incident = self.session.scalar(
            select(Incident).where(Incident.incident_id == incident_id)
        )
        if incident is None:
            raise ApiError("INCIDENT_NOT_FOUND", f"Incident not found: {incident_id}")
        reference = as_utc(incident.occurred_at or incident.created_at)
        window_start = reference - timedelta(minutes=max(1, window_minutes))
        conditions = []
        if incident.machine_id:
            conditions.append(ChangeRecord.machine_id == incident.machine_id)
        if incident.service:
            conditions.append(ChangeRecord.service == incident.service)
        rows = self.session.scalars(
            select(ChangeRecord)
            .where(ChangeRecord.changed_at >= window_start)
            .where(ChangeRecord.changed_at <= reference)
            .where(or_(*conditions) if conditions else True)
            .order_by(ChangeRecord.changed_at.desc())
        ).all() if conditions else []
        return {
            "incident_id": incident.incident_id,
            "machine_id": incident.machine_id,
            "service": incident.service,
            "window_minutes": max(1, window_minutes),
            "window_start": isoformat_z(window_start),
            "window_end": isoformat_z(reference),
            "items": [self.to_dict(row) for row in rows],
            "total": len(rows),
        }
