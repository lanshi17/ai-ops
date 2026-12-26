"""Control-plane watchdog: offline machines, approval expiry, stalled incidents."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops.infrastructure.config import Settings
from aiops.application.jobs import JobService
from aiops.application.metrics import Metrics
from aiops.infrastructure.persistence.models import Incident, IncidentApproval, IncidentEvent, Machine
from aiops.contracts.schemas import IncidentCreate
from aiops.infrastructure.security import as_utc, isoformat_z, utcnow

ACTIVE_STATUSES = (
    "RECEIVED",
    "REMEDIATING",
    "VERIFYING",
    "AI_ANALYZING",
    "AWAITING_HUMAN",
    "ESCALATED",
    "FAILED",
)


class WatchdogService:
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

    def run_once(self, *, now: datetime | None = None) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        summary: dict[str, Any] = {
            "jobs_reclaimed": 0,
            "offline_incidents_created": 0,
            "offline_incidents_existing": 0,
            "offline_incidents_closed": 0,
            "approvals_expired": 0,
            "approval_reminders": 0,
            "stalled_incidents": 0,
            "errors": [],
        }
        try:
            summary["jobs_reclaimed"] = JobService(
                self.session,
                self.settings,
                metrics=self.metrics,
            ).reclaim_expired(now=current)
        except Exception as exc:  # noqa: BLE001 - watchdog must keep scanning
            summary["errors"].append(
                {"scope": "jobs", "error": f"{type(exc).__name__}: {exc}"[:300]}
            )
        self._check_machines(summary, current)
        self._check_approvals(summary, current)
        self._check_stalled(summary, current)
        try:
            self.session.commit()
        except Exception:
            self.session.rollback()
            raise
        return summary

    def _check_machines(self, summary: dict[str, Any], current: datetime) -> None:
        from aiops.application.services.service import IncidentService

        offline_seconds = max(1, int(self.settings.machine_offline_seconds))
        machines = self.session.scalars(
            select(Machine).where(Machine.enabled.is_(True))
        ).all()
        for machine in machines:
            fingerprint = f"machine-offline:{machine.machine_id}"
            active = self.session.scalars(
                select(Incident).where(
                    Incident.source == "watchdog",
                    Incident.fingerprint == fingerprint,
                    Incident.status.in_(ACTIVE_STATUSES),
                )
            ).all()
            if machine.last_seen_at is None:
                continue
            is_offline = as_utc(machine.last_seen_at) < current - timedelta(
                seconds=offline_seconds
            )
            if is_offline:
                if active:
                    summary["offline_incidents_existing"] += 1
                    continue
                incident_service = IncidentService(
                    self.session,
                    self.settings,
                    metrics=self.metrics,
                )
                data = IncidentCreate(
                    source="watchdog",
                    service="machine-heartbeat",
                    target=machine.machine_id,
                    severity="high",
                    fingerprint=fingerprint,
                    machine_id=machine.machine_id,
                    alert={
                        "alert_name": "MachineOffline",
                        "status": "firing",
                        "machine_id": machine.machine_id,
                        "last_seen_at": isoformat_z(machine.last_seen_at),
                        "summary": f"Machine {machine.machine_id} heartbeat is overdue",
                    },
                    occurred_at=current,
                )
                response, status_code = incident_service.create_incident(
                    data, request_id="watchdog"
                )
                if status_code == 201 and not response.get("suppressed"):
                    summary["offline_incidents_created"] += 1
                    self.metrics.inc("aiops_watchdog_offline_incidents_total")
                else:
                    summary["offline_incidents_existing"] += 1
                continue
            # Machine recovered: close active offline incidents automatically.
            for incident in active:
                incident_service = IncidentService(
                    self.session,
                    self.settings,
                    metrics=self.metrics,
                )
                resolution = {
                    "summary": "machine heartbeat recovered",
                    "auto_recovered": True,
                    "machine_id": machine.machine_id,
                    "resolved_at": isoformat_z(current),
                }
                incident.resolution = resolution
                incident_service._apply_transition(
                    incident,
                    "CLOSED",
                    operator="system",
                    request_id="watchdog",
                    details={"reason": "machine heartbeat recovered"},
                    output={"resolution": resolution},
                    event_type="incident_auto_resolved",
                )
                summary["offline_incidents_closed"] += 1
                self.metrics.inc("aiops_watchdog_offline_closed_total")
                self.metrics.inc(
                    "aiops_incidents_closed_total", outcome="auto_recovered"
                )

    def _check_approvals(self, summary: dict[str, Any], current: datetime) -> None:
        from aiops.application.services.service import IncidentService

        pending = self.session.scalars(
            select(IncidentApproval).where(IncidentApproval.decision == "pending")
        ).all()
        reminder_window = max(0, int(self.settings.approval_expiry_reminder_seconds))
        for approval in pending:
            incident = self.session.scalar(
                select(Incident).where(Incident.incident_id == approval.incident_id)
            )
            if incident is None:
                continue
            expires = as_utc(approval.expires_at)
            incident_service = IncidentService(
                self.session, self.settings, metrics=self.metrics
            )
            if expires <= current:
                if incident.status != "AWAITING_HUMAN":
                    continue
                existing_events = self.session.scalars(
                    select(IncidentEvent).where(
                        IncidentEvent.incident_id == incident.incident_id,
                        IncidentEvent.event_type == "approval_expired",
                    )
                ).all()
                already_recorded = any(
                    isinstance(event.input, dict)
                    and event.input.get("approval_id") == approval.approval_id
                    for event in existing_events
                )
                if not already_recorded:
                    incident_service._add_event(
                        incident,
                        "approval_expired",
                        stage="approval",
                        input_data={
                            "approval_id": approval.approval_id,
                            "approved_action": approval.approved_action,
                        },
                        output_data={"expired_at": isoformat_z(approval.expires_at)},
                        operator="system",
                        request_id="watchdog",
                    )
                try:
                    incident_service._apply_transition(
                        incident,
                        "ESCALATED",
                        operator="system",
                        request_id="watchdog",
                        details={
                            "approval_id": approval.approval_id,
                            "reason": "approval expired",
                        },
                        output={"approval_expired": True},
                        event_type="approval_expired_escalated",
                    )
                except Exception as exc:  # noqa: BLE001 - keep scanning other approvals
                    summary["errors"].append(
                        {
                            "scope": f"approval:{approval.approval_id}",
                            "error": f"{type(exc).__name__}: {exc}"[:300],
                        }
                    )
                    continue
                summary["approvals_expired"] += 1
                self.metrics.inc("aiops_watchdog_approvals_expired_total")
                continue
            if (
                incident.status == "AWAITING_HUMAN"
                and approval.reminded_at is None
                and (expires - current).total_seconds() <= reminder_window
            ):
                incident_service._add_event(
                    incident,
                    "approval_expiry_reminder",
                    stage="approval",
                    input_data={
                        "approval_id": approval.approval_id,
                        "expires_at": isoformat_z(approval.expires_at),
                    },
                    output_data={"reminder_window_seconds": reminder_window},
                    operator="system",
                    request_id="watchdog",
                )
                approval.reminded_at = current
                summary["approval_reminders"] += 1
                self.metrics.inc("aiops_watchdog_approval_reminders_total")

    def _check_stalled(self, summary: dict[str, Any], current: datetime) -> None:
        from aiops.application.services.service import IncidentService

        thresholds = {
            "AI_ANALYZING": max(30, int(self.settings.watchdog_stale_ai_seconds)),
            "REMEDIATING": max(
                30, int(self.settings.watchdog_stale_remediating_seconds)
            ),
        }
        incidents = self.session.scalars(
            select(Incident).where(Incident.status.in_(tuple(thresholds)))
        ).all()
        for incident in incidents:
            threshold = thresholds[incident.status]
            if as_utc(incident.updated_at) >= current - timedelta(seconds=threshold):
                continue
            stalled_events = self.session.scalars(
                select(IncidentEvent)
                .where(
                    IncidentEvent.incident_id == incident.incident_id,
                    IncidentEvent.event_type == "incident_stalled",
                )
                .order_by(IncidentEvent.created_at.desc())
            ).all()
            if stalled_events and as_utc(stalled_events[0].created_at) >= as_utc(
                incident.updated_at
            ):
                continue
            IncidentService(
                self.session, self.settings, metrics=self.metrics
            )._add_event(
                incident,
                "incident_stalled",
                stage="watchdog",
                input_data={
                    "status": incident.status,
                    "updated_at": isoformat_z(incident.updated_at),
                },
                output_data={"threshold_seconds": threshold},
                operator="system",
                request_id="watchdog",
            )
            summary["stalled_incidents"] += 1
            self.metrics.inc("aiops_watchdog_stalled_total", status=incident.status)
