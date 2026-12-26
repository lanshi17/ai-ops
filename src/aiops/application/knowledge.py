"""Runbook knowledge base and incident postmortem drafts."""

from __future__ import annotations

import secrets
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.application.metrics import Metrics
from aiops.infrastructure.persistence.models import Incident, IncidentEvent, KnowledgeEntry
from aiops.contracts.schemas import KnowledgeEntryCreate
from aiops.infrastructure.security import isoformat_z, redact_data, redact_text, utcnow


class KnowledgeService:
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
    def to_dict(entry: KnowledgeEntry) -> dict[str, Any]:
        return {
            "entry_id": entry.entry_id,
            "kind": entry.kind,
            "title": entry.title,
            "service": entry.service,
            "alert_name": entry.alert_name,
            "action": entry.action,
            "summary": entry.summary,
            "content": entry.content or {},
            "status": entry.status,
            "source_incident_id": entry.source_incident_id,
            "created_by": entry.created_by,
            "approved_by": entry.approved_by,
            "created_at": isoformat_z(entry.created_at),
            "updated_at": isoformat_z(entry.updated_at),
        }

    def create_entry(
        self,
        request: KnowledgeEntryCreate,
        *,
        actor: str,
        source_incident_id: str | None = None,
        status: str = "draft",
    ) -> dict[str, Any]:
        now = utcnow()
        entry = KnowledgeEntry(
            entry_id=f"KB-{now.year}-{secrets.token_hex(5).upper()}",
            kind=request.kind,
            title=request.title,
            service=request.service,
            alert_name=request.alert_name,
            action=request.action,
            summary=redact_text(request.summary, max_length=2000),
            content=redact_data(request.content),
            status=status,
            source_incident_id=source_incident_id,
            created_by=actor[:128],
            created_at=now,
            updated_at=now,
        )
        self.session.add(entry)
        self.session.commit()
        self.metrics.inc("aiops_knowledge_entries_total", kind=entry.kind)
        return self.to_dict(entry)

    def list_entries(
        self,
        *,
        service: str | None = None,
        alert_name: str | None = None,
        status: str | None = None,
        kind: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        conditions = []
        if service:
            conditions.append(KnowledgeEntry.service == service)
        if alert_name:
            conditions.append(KnowledgeEntry.alert_name == alert_name)
        if status:
            conditions.append(KnowledgeEntry.status == status)
        if kind:
            conditions.append(KnowledgeEntry.kind == kind)
        query = select(KnowledgeEntry)
        if conditions:
            query = query.where(*conditions)
        total = int(
            self.session.scalar(
                select(func.count()).select_from(query.subquery())
            )
            or 0
        )
        rows = self.session.scalars(
            query.order_by(KnowledgeEntry.created_at.desc())
            .offset(offset)
            .limit(limit)
        ).all()
        return {
            "items": [self.to_dict(row) for row in rows],
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_entry(self, entry_id: str) -> dict[str, Any]:
        entry = self.session.scalar(
            select(KnowledgeEntry).where(KnowledgeEntry.entry_id == entry_id)
        )
        if entry is None:
            raise ApiError("NOT_FOUND", f"Knowledge entry not found: {entry_id}")
        return self.to_dict(entry)

    def approve_entry(self, entry_id: str, *, actor: str) -> dict[str, Any]:
        entry = self.session.scalar(
            select(KnowledgeEntry).where(KnowledgeEntry.entry_id == entry_id)
        )
        if entry is None:
            raise ApiError("NOT_FOUND", f"Knowledge entry not found: {entry_id}")
        if entry.status == "approved":
            return self.to_dict(entry)
        if entry.status not in {"draft"}:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Knowledge entry cannot be approved from {entry.status}",
            )
        entry.status = "approved"
        entry.approved_by = actor[:128]
        entry.updated_at = utcnow()
        self.session.commit()
        self.metrics.inc("aiops_knowledge_approved_total")
        return self.to_dict(entry)

    def generate_postmortem(
        self,
        incident_id: str,
        *,
        actor: str,
    ) -> dict[str, Any]:
        incident = self.session.scalar(
            select(Incident).where(Incident.incident_id == incident_id)
        )
        if incident is None:
            raise ApiError("INCIDENT_NOT_FOUND", f"Incident not found: {incident_id}")
        if incident.status != "CLOSED":
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                "Postmortem can only be generated for a CLOSED incident",
            )
        existing = self.session.scalar(
            select(KnowledgeEntry).where(
                KnowledgeEntry.source_incident_id == incident_id,
                KnowledgeEntry.kind == "postmortem",
            )
        )
        if existing is not None:
            result = self.to_dict(existing)
            result["idempotent"] = True
            return result
        events = self.session.scalars(
            select(IncidentEvent)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(IncidentEvent.created_at.asc(), IncidentEvent.id.asc())
        ).all()
        timeline = [
            {
                "event_type": event.event_type,
                "stage": event.stage,
                "operator": event.operator,
                "created_at": isoformat_z(event.created_at),
                "input": event.input,
                "output": event.output,
            }
            for event in events
        ]
        alert = incident.alert if isinstance(incident.alert, dict) else {}
        alert_name = str(alert.get("alert_name") or "")[:128] or None
        diagnosis = (
            incident.ai_diagnosis if isinstance(incident.ai_diagnosis, dict) else {}
        )
        guidance = (
            incident.triage_guidance
            if isinstance(incident.triage_guidance, dict)
            else {}
        )
        resolution = (
            incident.resolution if isinstance(incident.resolution, dict) else {}
        )
        content = {
            "incident_id": incident.incident_id,
            "status": incident.status,
            "service": incident.service,
            "target": incident.target,
            "machine_id": incident.machine_id,
            "severity": incident.severity,
            "alert": alert,
            "ai_diagnosis": diagnosis,
            "triage_guidance": guidance,
            "resolution": resolution,
            "timeline": timeline,
            "generated_at": isoformat_z(utcnow()),
        }
        action = (
            str(diagnosis.get("proposed_action"))
            if diagnosis.get("proposed_action")
            else None
        )
        summary = str(resolution.get("summary") or diagnosis.get("diagnosis") or "")
        now = utcnow()
        entry = KnowledgeEntry(
            entry_id=f"KB-{now.year}-{secrets.token_hex(5).upper()}",
            kind="postmortem",
            title=f"Postmortem {incident.incident_id} — {incident.service}"[:256],
            service=incident.service,
            alert_name=alert_name,
            action=action[:128] if action else None,
            summary=redact_text(summary, max_length=2000),
            content=redact_data(content),
            status="draft",
            source_incident_id=incident_id,
            created_by=actor[:128],
            created_at=now,
            updated_at=now,
        )
        self.session.add(entry)
        self.session.commit()
        self.metrics.inc("aiops_postmortem_drafts_total")
        result = self.to_dict(entry)
        result["idempotent"] = False
        return result
