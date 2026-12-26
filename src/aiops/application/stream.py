"""Realtime SSE event collection and polling for Dashboard updates."""

from __future__ import annotations

import asyncio
from datetime import datetime, timedelta
from typing import Any, AsyncIterator

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops.infrastructure.persistence.models import Incident, IncidentEvent, Job, JobLog
from aiops.infrastructure.security import as_utc, isoformat_z, utcnow


class StreamService:
    def __init__(self, session_factory: Any) -> None:
        self.session_factory = session_factory

    @staticmethod
    def _incident_event_dict(event: IncidentEvent) -> dict[str, Any]:
        return {
            "type": "incident_event",
            "cursor": isoformat_z(event.created_at),
            "id": event.id,
            "incident_id": event.incident_id,
            "event_type": event.event_type,
            "stage": event.stage,
            "operator": event.operator,
            "request_id": event.request_id,
            "created_at": isoformat_z(event.created_at),
        }

    @staticmethod
    def _job_dict(job: Job) -> dict[str, Any]:
        return {
            "type": "job",
            "cursor": isoformat_z(job.updated_at),
            "job_id": job.job_id,
            "incident_id": job.incident_id,
            "machine_id": job.machine_id,
            "action": job.action,
            "target": job.target,
            "status": job.status,
            "attempts": int(job.attempts or 0),
            "error": job.error,
            "updated_at": isoformat_z(job.updated_at),
        }

    @staticmethod
    def _job_log_dict(log: JobLog) -> dict[str, Any]:
        return {
            "type": "job_log",
            "cursor": isoformat_z(log.created_at),
            "id": log.id,
            "job_id": log.job_id,
            "incident_id": log.incident_id,
            "level": log.level,
            "message": log.message,
            "data": log.data or {},
            "created_at": isoformat_z(log.created_at),
        }

    def collect(
        self,
        session: Session,
        *,
        since: datetime,
        limit: int = 200,
        incident_id: str | None = None,
        machine_id: str | None = None,
        machine_scope: frozenset[str] | None = None,
    ) -> list[dict[str, Any]]:
        since_dt = as_utc(since)
        limit = max(1, min(int(limit), 500))
        events: list[dict[str, Any]] = []

        incident_query = (
            select(IncidentEvent)
            .join(Incident, Incident.incident_id == IncidentEvent.incident_id)
            .where(IncidentEvent.created_at > since_dt)
        )
        if incident_id:
            incident_query = incident_query.where(
                IncidentEvent.incident_id == incident_id
            )
        if machine_id:
            incident_query = incident_query.where(Incident.machine_id == machine_id)
        if machine_scope is not None:
            incident_query = incident_query.where(
                Incident.machine_id.in_(tuple(machine_scope))
            )
        rows = session.scalars(
            incident_query.order_by(
                IncidentEvent.created_at.asc(), IncidentEvent.id.asc()
            ).limit(limit)
        ).all()
        events.extend(self._incident_event_dict(row) for row in rows)

        job_query = select(Job).where(Job.updated_at > since_dt)
        if incident_id:
            job_query = job_query.where(Job.incident_id == incident_id)
        if machine_id:
            job_query = job_query.where(Job.machine_id == machine_id)
        if machine_scope is not None:
            job_query = job_query.where(Job.machine_id.in_(tuple(machine_scope)))
        jobs = session.scalars(
            job_query.order_by(Job.updated_at.asc()).limit(limit)
        ).all()
        events.extend(self._job_dict(row) for row in jobs)

        log_query = (
            select(JobLog)
            .join(Job, Job.job_id == JobLog.job_id)
            .where(JobLog.created_at > since_dt)
        )
        if incident_id:
            log_query = log_query.where(JobLog.incident_id == incident_id)
        if machine_id:
            log_query = log_query.where(Job.machine_id == machine_id)
        if machine_scope is not None:
            log_query = log_query.where(Job.machine_id.in_(tuple(machine_scope)))
        logs = session.scalars(
            log_query.order_by(JobLog.created_at.asc(), JobLog.id.asc()).limit(limit)
        ).all()
        events.extend(self._job_log_dict(row) for row in logs)
        events.sort(key=lambda item: (item.get("cursor") or "", item.get("type") or ""))
        return events[:limit]

    async def event_stream(
        self,
        *,
        since: datetime | None = None,
        lookback_seconds: int = 30,
        once: bool = False,
        poll_seconds: float = 1.0,
        max_seconds: float | None = None,
        limit: int = 200,
        incident_id: str | None = None,
        machine_id: str | None = None,
        machine_scope: frozenset[str] | None = None,
    ) -> AsyncIterator[dict[str, Any]]:
        start = as_utc(since) if since is not None else (
            utcnow() - timedelta(seconds=max(0, min(int(lookback_seconds), 300)))
        )
        cursor = start
        deadline = (
            utcnow() + timedelta(seconds=max(0.1, float(max_seconds)))
            if max_seconds is not None
            else None
        )
        while True:
            query_started = utcnow()
            session = self.session_factory()
            try:
                events = self.collect(
                    session,
                    since=cursor,
                    limit=limit,
                    incident_id=incident_id,
                    machine_id=machine_id,
                    machine_scope=machine_scope,
                )
            finally:
                session.close()
            if events:
                last_cursor = max(
                    (item.get("cursor") or "" for item in events), default=""
                )
                if last_cursor:
                    from aiops.infrastructure.security import parse_datetime

                    parsed = parse_datetime(last_cursor)
                    if parsed is not None and parsed > cursor:
                        cursor = parsed
                for event in events:
                    yield event
            if once:
                return
            if deadline is not None and utcnow() >= deadline:
                return
            # Advance the polling cursor only after the query snapshot to avoid
            # duplicating or skipping events committed during the poll.
            if query_started > cursor:
                cursor = query_started
            await asyncio.sleep(max(0.05, float(poll_seconds)))
