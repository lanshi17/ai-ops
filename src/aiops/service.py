"""Incident API domain service: state machine, dedup, approvals, audit."""

from __future__ import annotations

import hashlib
import logging
import secrets
import uuid
from datetime import datetime, timedelta
from typing import Any

import httpx
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from .action_wrapper.registry import ActionRegistry, build_default_registry
from .ai.policy import PolicyResult, review_ai_output
from .approvals.callback import CallbackEnvelope
from .config import Settings
from .errors import ApiError
from .jobs import JobService
from .machines import MachineService
from .metrics import Metrics
from .models import (
    CallbackDelivery,
    IdempotencyRecord,
    Incident,
    IncidentApproval,
    IncidentEvent,
    Job,
    Machine,
    MaintenanceWindow,
)
from .runbook import (
    match_runbook_rule,
    load_runbook_rules,
    safe_rule_error,
    validate_runbook_action,
)
from .schemas import (
    AckRequest,
    ApprovalCreateRequest,
    ApproveRequest,
    BindNotificationActionRequest,
    ExecutionReport,
    HealthCheckReport,
    IncidentCreate,
    RejectRequest,
    ResolveRequest,
    TriageGuidanceRequest,
    TransitionRequest,
)
from .security import (
    as_utc,
    canonical_json,
    isoformat_z,
    normalize_params_hash,
    params_hash,
    redact_data,
    redact_text,
    utcnow,
)
from .state_machine import (
    AI_ANALYZING,
    AWAITING_HUMAN,
    CLOSED,
    ESCALATED,
    FAILED,
    RECEIVED,
    REMEDIATING,
    SUPPRESSED,
    VERIFYING,
    is_terminal,
    validate_transition,
)

UNBOUND_PARAMS_HASH = "sha256:unbound"
DEFAULT_APPROVAL_TTL = timedelta(minutes=15)
ACTIVE_INCIDENT_STATUSES = tuple(
    status for status in (
        RECEIVED,
        REMEDIATING,
        VERIFYING,
        AI_ANALYZING,
        AWAITING_HUMAN,
        ESCALATED,
        FAILED,
    )
)
logger = logging.getLogger("aiops.service")

STAGE_BY_STATUS = {
    RECEIVED: "intake",
    REMEDIATING: "remediation",
    VERIFYING: "verification",
    AI_ANALYZING: "ai",
    AWAITING_HUMAN: "approval",
    CLOSED: "resolution",
    ESCALATED: "escalation",
    FAILED: "failure",
    SUPPRESSED: "suppression",
}


def _json_safe(value: Any) -> Any:
    if isinstance(value, datetime):
        return isoformat_z(value)
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_safe(item) for item in value]
    return value


class IncidentService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        metrics: Metrics | None = None,
        registry: ActionRegistry | None = None,
        stackstorm_transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.metrics = metrics or Metrics()
        self.registry = registry
        self.stackstorm_transport = stackstorm_transport

    # ------------------------------------------------------------------ serialization

    @staticmethod
    def incident_to_dict(incident: Incident) -> dict[str, Any]:
        dedup = int(incident.dedup_count or 0)
        return {
            "incident_id": incident.incident_id,
            "source": incident.source,
            "service": incident.service,
            "target": incident.target,
            "machine_id": incident.machine_id,
            "severity": incident.severity,
            "status": incident.status,
            "fingerprint": incident.fingerprint,
            "alert": incident.alert,
            "triage_guidance": incident.triage_guidance,
            "ai_diagnosis": incident.ai_diagnosis,
            "resolution": incident.resolution,
            "occurred_at": isoformat_z(incident.occurred_at),
            "created_at": isoformat_z(incident.created_at),
            "updated_at": isoformat_z(incident.updated_at),
            "closed_at": isoformat_z(incident.closed_at),
            "duplicate_count": dedup,
            "dedup_count": dedup,
        }

    @staticmethod
    def event_to_dict(event: IncidentEvent) -> dict[str, Any]:
        return {
            "id": event.id,
            "incident_id": event.incident_id,
            "event_type": event.event_type,
            "stage": event.stage,
            "input": event.input,
            "output": event.output,
            "operator": event.operator,
            "request_id": event.request_id,
            "created_at": isoformat_z(event.created_at),
        }

    @staticmethod
    def approval_to_dict(approval: IncidentApproval) -> dict[str, Any]:
        return {
            "approval_id": approval.approval_id,
            "incident_id": approval.incident_id,
            "action_kind": approval.action_kind,
            "approved_action": approval.approved_action,
            "approved_params_hash": approval.approved_params_hash,
            "approved_by": approval.approved_by,
            "decision": approval.decision,
            "expires_at": isoformat_z(approval.expires_at),
            "created_at": isoformat_z(approval.created_at),
            "decided_at": isoformat_z(approval.decided_at),
            "reason": approval.reason,
            "notification_action_id": approval.notification_action_id,
        }

    # ------------------------------------------------------------------ helpers

    def _get_incident(self, incident_id: str) -> Incident:
        incident = self.session.scalar(
            select(Incident).where(Incident.incident_id == incident_id)
        )
        if incident is None:
            raise ApiError(
                "INCIDENT_NOT_FOUND", f"Incident not found: {incident_id}"
            )
        return incident

    def _add_event(
        self,
        incident: Incident,
        event_type: str,
        *,
        stage: str | None = None,
        input_data: Any = None,
        output_data: Any = None,
        operator: str = "system",
        request_id: str | None = None,
        created_at: datetime | None = None,
    ) -> IncidentEvent:
        event = IncidentEvent(
            incident_id=incident.incident_id,
            event_type=event_type,
            stage=stage or STAGE_BY_STATUS.get(incident.status, "system"),
            input=redact_data(input_data) if input_data is not None else None,
            output=redact_data(output_data) if output_data is not None else None,
            operator=operator or "system",
            request_id=request_id,
            created_at=created_at or utcnow(),
        )
        self.session.add(event)
        self.session.flush()
        return event

    def _apply_transition(
        self,
        incident: Incident,
        target: str,
        *,
        operator: str = "system",
        request_id: str | None = None,
        details: dict[str, Any] | None = None,
        output: dict[str, Any] | None = None,
        event_type: str = "status_transition",
    ) -> IncidentEvent:
        previous = incident.status
        validate_transition(previous, target)
        now = utcnow()
        incident.status = target
        incident.updated_at = now
        if target == CLOSED:
            incident.closed_at = now
            created_at = getattr(incident, "created_at", None)
            if created_at is not None:
                self.metrics.observe(
                    "aiops_incident_time_to_close_seconds",
                    max(0.0, (now - as_utc(created_at)).total_seconds()),
                )
        event = self._add_event(
            incident,
            event_type,
            stage=STAGE_BY_STATUS.get(target, "system"),
            input_data={"from": previous, "to": target, **(details or {})},
            output_data={"status": target, **(output or {})},
            operator=operator,
            request_id=request_id,
            created_at=now,
        )
        self.metrics.inc(
            "aiops_incident_transitions_total",
            **{"from": previous, "to": target},
        )
        return event

    @staticmethod
    def _idempotency_full_key(scope: str, key: str) -> str:
        return f"{scope}:{key}"

    @staticmethod
    def _payload_hash(payload: Any) -> str:
        return hashlib.sha256(canonical_json(_json_safe(payload)).encode("utf-8")).hexdigest()

    def _read_idempotency(
        self, scope: str, key: str, payload: Any
    ) -> tuple[dict[str, Any], int] | None:
        full_key = self._idempotency_full_key(scope, key)
        record = self.session.get(IdempotencyRecord, full_key)
        if record is None:
            return None
        request_hash = self._payload_hash(payload)
        if record.request_hash != request_hash:
            raise ApiError(
                "IDEMPOTENCY_CONFLICT",
                "The idempotency key was already used with a different request payload",
                details={"scope": scope},
            )
        response = dict(record.response_json or {})
        response["idempotent"] = True
        return response, int(record.status_code)

    def _write_idempotency(
        self,
        scope: str,
        key: str,
        payload: Any,
        response: dict[str, Any],
        status_code: int,
    ) -> None:
        full_key = self._idempotency_full_key(scope, key)
        existing = self.session.get(IdempotencyRecord, full_key)
        if existing is None:
            self.session.add(
                IdempotencyRecord(
                    key=full_key,
                    scope=scope,
                    request_hash=self._payload_hash(payload),
                    status_code=int(status_code),
                    response_json=_json_safe(response),
                    created_at=utcnow(),
                )
            )
            try:
                self.session.flush()
            except IntegrityError:
                self.session.rollback()
                raise ApiError(
                    "IDEMPOTENCY_CONFLICT",
                    "Concurrent request with the same idempotency key",
                )

    def _require_not_closed(self, incident: Incident) -> None:
        if incident.status == CLOSED:
            raise ApiError("INCIDENT_ALREADY_CLOSED", "Incident is already closed")
        if incident.status == SUPPRESSED:
            raise ApiError(
                "INVALID_STATE_TRANSITION", "Cannot modify a suppressed incident"
            )

    def _normalize_binding(
        self,
        *,
        approved_action: str | None,
        supplied_hash: str | None,
        supplied_params: dict[str, Any] | None,
    ) -> tuple[str | None, str, dict[str, Any] | None]:
        computed = None
        if supplied_params is not None:
            computed = params_hash(supplied_params)
        normalized = None
        if supplied_hash:
            try:
                normalized = normalize_params_hash(supplied_hash)
            except ValueError as exc:
                raise ApiError("VALIDATION_ERROR", str(exc)) from exc
        if computed is not None and normalized is not None and computed != normalized:
            raise ApiError(
                "APPROVAL_BINDING_MISMATCH",
                "approved_params_hash does not match approved_params",
            )
        final_hash = normalized or computed
        return approved_action, final_hash or "", supplied_params

    # ------------------------------------------------------------------ incidents

    def _resolve_machine_id(
        self,
        data: IncidentCreate,
        allowed_machine_ids: frozenset[str] | None = None,
    ) -> str | None:
        if data.machine_id:
            machine = self.session.scalar(
                select(Machine).where(Machine.machine_id == data.machine_id)
            )
            if machine is None:
                raise ApiError(
                    "MACHINE_NOT_FOUND",
                    f"Machine not found: {data.machine_id}",
                )
            if not machine.enabled:
                raise ApiError(
                    "MACHINE_DISABLED",
                    f"Machine is disabled: {machine.machine_id}",
                )
            resolved_machine_id = machine.machine_id
        else:
            machine = MachineService(
                self.session,
                offline_seconds=self.settings.machine_offline_seconds,
            ).resolve(data.target)
            if machine is None:
                if allowed_machine_ids is not None:
                    raise ApiError(
                        "FORBIDDEN",
                        "Machine-scoped user requires an incident assigned to a machine in scope",
                    )
                return None
            if not machine.enabled:
                raise ApiError(
                    "MACHINE_DISABLED",
                    f"Machine is disabled: {machine.machine_id}",
                )
            resolved_machine_id = machine.machine_id
        if allowed_machine_ids is not None and resolved_machine_id not in allowed_machine_ids:
            raise ApiError(
                "FORBIDDEN",
                f"Machine is outside the user's machine scope: {resolved_machine_id}",
                details={"machine_id": resolved_machine_id},
            )
        return resolved_machine_id

    def create_incident(
        self,
        data: IncidentCreate,
        *,
        request_id: str | None = None,
        allowed_machine_ids: frozenset[str] | None = None,
    ) -> tuple[dict[str, Any], int]:
        alert = data.alert if isinstance(data.alert, dict) else {}
        alert_status = str(alert.get("status") or "firing").strip().lower()
        if alert_status == "resolved":
            response = self.resolve_alert(data, request_id=request_id)
            self.session.commit()
            return response, 200
        machine_id = self._resolve_machine_id(
            data, allowed_machine_ids=allowed_machine_ids
        )
        existing = self.session.scalar(
            select(Incident).where(
                Incident.source == data.source,
                Incident.fingerprint == data.fingerprint,
                Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
            )
        )
        if existing is not None:
            response = self._deduplicate(existing, data, request_id=request_id)
            self.session.commit()
            return response, 200
        now = utcnow()
        window = self._matching_maintenance_window(
            data, machine_id=machine_id, reference_time=now
        )
        if window is not None:
            existing_suppressed = self.session.scalar(
                select(Incident)
                .where(
                    Incident.source == data.source,
                    Incident.fingerprint == data.fingerprint,
                    Incident.status == SUPPRESSED,
                    Incident.created_at >= as_utc(window.starts_at),
                    Incident.created_at <= as_utc(window.ends_at),
                )
                .order_by(Incident.created_at.desc())
            )
            if existing_suppressed is not None:
                response = self._deduplicate(
                    existing_suppressed, data, request_id=request_id
                )
                response["suppressed"] = True
                response["maintenance_window"] = self._window_to_dict(window)
                self.session.commit()
                return response, 200
            incident = Incident(
                incident_id=f"INC-{now.year}-{uuid.uuid4().hex[:10].upper()}",
                source=data.source,
                fingerprint=data.fingerprint,
                service=data.service,
                target=data.target,
                machine_id=machine_id,
                severity=data.severity,
                status=SUPPRESSED,
                alert=data.alert,
                occurred_at=data.occurred_at or now,
                created_at=now,
                updated_at=now,
                dedup_count=0,
            )
            self.session.add(incident)
            try:
                self.session.flush()
            except IntegrityError:
                self.session.rollback()
                fallback = self.session.scalar(
                    select(Incident).where(
                        Incident.source == data.source,
                        Incident.fingerprint == data.fingerprint,
                        Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
                    )
                )
                if fallback is not None:
                    response = self._deduplicate(fallback, data, request_id=request_id)
                    self.session.commit()
                    return response, 200
                raise
            self._add_event(
                incident,
                "incident_suppressed",
                stage="suppression",
                input_data={
                    "source": data.source,
                    "fingerprint": data.fingerprint,
                    "window_id": window.window_id,
                },
                output_data={"status": SUPPRESSED, "window_id": window.window_id},
                operator="system",
                request_id=request_id,
                created_at=now,
            )
            response = self.incident_to_dict(incident)
            response.update(
                {
                    "duplicate": False,
                    "deduplicated": False,
                    "suppressed": True,
                    "maintenance_window": self._window_to_dict(window),
                    "idempotent": False,
                }
            )
            self.metrics.inc("aiops_incidents_suppressed_total")
            self.session.commit()
            return response, 200
        incident = Incident(
            incident_id=f"INC-{now.year}-{uuid.uuid4().hex[:10].upper()}",
            source=data.source,
            fingerprint=data.fingerprint,
            service=data.service,
            target=data.target,
            machine_id=machine_id,
            severity=data.severity,
            status=RECEIVED,
            alert=data.alert,
            occurred_at=data.occurred_at or now,
            created_at=now,
            updated_at=now,
            dedup_count=0,
        )
        self.session.add(incident)
        try:
            self.session.flush()
        except IntegrityError:
            self.session.rollback()
            existing = self.session.scalar(
                select(Incident).where(
                    Incident.source == data.source,
                    Incident.fingerprint == data.fingerprint,
                    Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
                )
            )
            if existing is None:
                raise
            response = self._deduplicate(existing, data, request_id=request_id)
            self.session.commit()
            return response, 200
        self._add_event(
            incident,
            "incident_created",
            stage="intake",
            input_data={
                "source": data.source,
                "fingerprint": data.fingerprint,
                "machine_id": machine_id,
            },
            output_data={"status": RECEIVED},
            operator="system",
            request_id=request_id,
            created_at=now,
        )
        response = self.incident_to_dict(incident)
        response.update({"duplicate": False, "deduplicated": False, "idempotent": False})
        runbook_job = self._route_runbook(incident, data, request_id=request_id)
        if runbook_job is not None:
            response["job"] = runbook_job
            response["status"] = incident.status
            response["runbook_routed"] = True
        self.metrics.inc("aiops_incidents_received_total", source=data.source)
        if data.occurred_at is not None:
            self.metrics.observe(
                "aiops_incident_detection_seconds",
                max(0.0, (now - as_utc(data.occurred_at)).total_seconds()),
                source=data.source,
            )
        self.session.commit()
        return response, 201

    @staticmethod
    def _window_to_dict(window: MaintenanceWindow) -> dict[str, Any]:
        return {
            "window_id": window.window_id,
            "name": window.name,
            "machine_id": window.machine_id,
            "service": window.service,
            "alert_name": window.alert_name,
            "starts_at": isoformat_z(window.starts_at),
            "ends_at": isoformat_z(window.ends_at),
            "reason": window.reason,
            "active": bool(window.active),
        }

    def _matching_maintenance_window(
        self,
        data: IncidentCreate,
        *,
        machine_id: str | None,
        reference_time: datetime,
    ) -> MaintenanceWindow | None:
        alert = data.alert if isinstance(data.alert, dict) else {}
        alert_name = alert.get("alert_name")
        windows = self.session.scalars(
            select(MaintenanceWindow).where(
                MaintenanceWindow.active.is_(True),
                MaintenanceWindow.starts_at <= reference_time,
                MaintenanceWindow.ends_at >= reference_time,
            )
        ).all()
        for window in windows:
            if window.machine_id and window.machine_id != machine_id:
                continue
            if window.service and window.service != data.service:
                continue
            if window.alert_name and window.alert_name != alert_name:
                continue
            return window
        return None

    def _route_runbook(
        self,
        incident: Incident,
        data: IncidentCreate,
        *,
        request_id: str | None,
    ) -> dict[str, Any] | None:
        if not self.settings.runbook_rules_path:
            return None
        try:
            rules = load_runbook_rules(self.settings.runbook_rules_path)
        except Exception as exc:  # noqa: BLE001 - bad rule files must not block intake
            logger.warning("runbook_rules_load_failed error=%s", safe_rule_error(exc))
            return None
        alert = data.alert if isinstance(data.alert, dict) else {}
        rule = match_runbook_rule(
            rules,
            source=data.source,
            service=data.service,
            target=data.target,
            severity=data.severity,
            machine_id=incident.machine_id,
            alert=alert,
        )
        if rule is None:
            return None
        registry = self.registry or build_default_registry(self.settings)
        definition = validate_runbook_action(rule, registry)
        if definition is None:
            logger.info(
                "runbook_rule_skipped rule=%s action=%s reason=not_auto_executable",
                rule.get("name"),
                rule.get("action"),
            )
            return None
        params = rule.get("params") if isinstance(rule.get("params"), dict) else {}
        target = rule.get("target") or incident.machine_id or incident.target
        try:
            self._apply_transition(
                incident,
                REMEDIATING,
                operator="system",
                request_id=request_id,
                details={
                    "runbook_rule": rule.get("name"),
                    "action": definition.name,
                },
                event_type="status_transition",
            )
        except ApiError:
            return None
        job_service = JobService(self.session, self.settings, metrics=self.metrics)
        return job_service.create_job(
            action=definition.name,
            target=target,
            params=params,
            incident_id=incident.incident_id,
            source="runbook",
            requested_by="system",
            risk_level=definition.risk_level,
            idempotency_key=f"runbook:{incident.incident_id}",
        )

    def resolve_alert(
        self,
        data: IncidentCreate,
        *,
        request_id: str | None = None,
    ) -> dict[str, Any]:
        now = utcnow()
        incident = self.session.scalar(
            select(Incident)
            .where(
                Incident.source == data.source,
                Incident.fingerprint == data.fingerprint,
                Incident.status.in_(ACTIVE_INCIDENT_STATUSES),
            )
            .order_by(Incident.created_at.desc())
        )
        if incident is None:
            self.metrics.inc("aiops_alert_resolved_total", outcome="ignored")
            return {
                "resolved": True,
                "closed": False,
                "source": data.source,
                "fingerprint": data.fingerprint,
                "incident": None,
                "duplicate": False,
                "deduplicated": False,
                "idempotent": False,
            }
        resolution = {
            "summary": "alert resolved by monitoring source",
            "auto_recovered": True,
            "source": data.source,
            "resolved_at": isoformat_z(now),
            "request_id": request_id,
        }
        incident.resolution = resolution
        event = self._apply_transition(
            incident,
            CLOSED,
            operator="system",
            request_id=request_id,
            details={"reason": "monitoring source resolved alert", "source": data.source},
            output={"resolution": resolution},
            event_type="incident_auto_resolved",
        )
        self.session.execute(
            update(Job)
            .where(
                Job.incident_id == incident.incident_id,
                Job.status.in_(("QUEUED", "CLAIMED", "RUNNING")),
            )
            .values(
                status="CANCELED",
                error={"reason": "alert resolved"},
                lease_token_hash=None,
                lease_expires_at=None,
                finished_at=now,
                updated_at=now,
            )
        )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "resolved": True,
                "closed": True,
                "event": self.event_to_dict(event),
                "duplicate": False,
                "deduplicated": False,
                "idempotent": False,
            }
        )
        self.metrics.inc("aiops_alert_resolved_total", outcome="closed")
        self.metrics.inc("aiops_incidents_closed_total", outcome="auto_recovered")
        return response

    def _deduplicate(
        self, incident: Incident, data: IncidentCreate, *, request_id: str | None
    ) -> dict[str, Any]:
        now = utcnow()
        self.session.execute(
            update(Incident)
            .where(Incident.incident_id == incident.incident_id)
            .values(
                dedup_count=Incident.dedup_count + 1,
                updated_at=now,
            )
        )
        self.session.flush()
        self.session.refresh(incident)
        self._add_event(
            incident,
            "duplicate_received",
            stage="dedup",
            input_data={
                "source": data.source,
                "fingerprint": data.fingerprint,
                "occurred_at": isoformat_z(data.occurred_at),
            },
            output_data={
                "duplicate_count": incident.dedup_count,
                "status": incident.status,
                "dangerous_action_executed": False,
            },
            operator="system",
            request_id=request_id,
            created_at=now,
        )
        response = self.incident_to_dict(incident)
        response.update({"duplicate": True, "deduplicated": True, "idempotent": False})
        self.metrics.inc("aiops_incidents_deduplicated_total", source=data.source)
        return response

    def list_incidents(
        self,
        *,
        service: str | None = None,
        severity: str | None = None,
        status: str | None = None,
        fingerprint: str | None = None,
        source: str | None = None,
        machine_id: str | None = None,
        machine_ids: frozenset[str] | set[str] | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 200))
        offset = max(0, int(offset))
        statement = select(Incident)
        count_stmt = select(func.count()).select_from(Incident)
        conditions = []
        if service:
            conditions.append(Incident.service == service)
        if severity:
            conditions.append(Incident.severity == severity.lower())
        if status:
            conditions.append(Incident.status == status.upper())
        if fingerprint:
            conditions.append(Incident.fingerprint == fingerprint)
        if source:
            conditions.append(Incident.source == source.lower())
        if machine_id:
            conditions.append(Incident.machine_id == machine_id)
        if machine_ids is not None:
            conditions.append(Incident.machine_id.in_(sorted(machine_ids)))
        if from_time:
            conditions.append(Incident.created_at >= as_utc(from_time))
        if to_time:
            conditions.append(Incident.created_at <= as_utc(to_time))
        if conditions:
            statement = statement.where(*conditions)
            count_stmt = count_stmt.where(*conditions)
        total = int(self.session.scalar(count_stmt) or 0)
        rows = self.session.scalars(
            statement.order_by(Incident.created_at.desc(), Incident.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
        items = [self.incident_to_dict(item) for item in rows]
        return {
            "items": items,
            "incidents": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        return self.incident_to_dict(self._get_incident(incident_id))

    def get_timeline(self, incident_id: str) -> dict[str, Any]:
        self._get_incident(incident_id)
        events = self.session.scalars(
            select(IncidentEvent)
            .where(IncidentEvent.incident_id == incident_id)
            .order_by(IncidentEvent.created_at.asc(), IncidentEvent.id.asc())
        ).all()
        items = [self.event_to_dict(event) for event in events]
        return {
            "incident_id": incident_id,
            "events": items,
            "items": items,
            "total": len(items),
        }

    def get_approvals(self, incident_id: str) -> dict[str, Any]:
        self._get_incident(incident_id)
        approvals = self.session.scalars(
            select(IncidentApproval)
            .where(IncidentApproval.incident_id == incident_id)
            .order_by(IncidentApproval.created_at.asc(), IncidentApproval.id.asc())
        ).all()
        items = [self.approval_to_dict(approval) for approval in approvals]
        return {
            "incident_id": incident_id,
            "approvals": items,
            "items": items,
            "total": len(items),
        }

    def list_audit(
        self,
        *,
        incident_id: str | None = None,
        operator: str | None = None,
        event_type: str | None = None,
        stage: str | None = None,
        machine_id: str | None = None,
        machine_ids: frozenset[str] | set[str] | None = None,
        from_time: datetime | None = None,
        to_time: datetime | None = None,
        limit: int = 100,
        offset: int = 0,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        offset = max(0, int(offset))
        conditions = []
        if incident_id:
            conditions.append(IncidentEvent.incident_id == incident_id)
        if operator:
            conditions.append(IncidentEvent.operator == operator)
        if event_type:
            conditions.append(IncidentEvent.event_type == event_type)
        if stage:
            conditions.append(IncidentEvent.stage == stage)
        if machine_id:
            conditions.append(
                IncidentEvent.incident_id.in_(
                    select(Incident.incident_id).where(Incident.machine_id == machine_id)
                )
            )
        if machine_ids is not None:
            conditions.append(
                IncidentEvent.incident_id.in_(
                    select(Incident.incident_id).where(
                        Incident.machine_id.in_(sorted(machine_ids))
                    )
                )
            )
        if from_time:
            conditions.append(IncidentEvent.created_at >= as_utc(from_time))
        if to_time:
            conditions.append(IncidentEvent.created_at <= as_utc(to_time))
        statement = select(IncidentEvent)
        count_stmt = select(func.count()).select_from(IncidentEvent)
        if conditions:
            statement = statement.where(*conditions)
            count_stmt = count_stmt.where(*conditions)
        total = int(self.session.scalar(count_stmt) or 0)
        rows = self.session.scalars(
            statement.order_by(IncidentEvent.created_at.desc(), IncidentEvent.id.desc())
            .offset(offset)
            .limit(limit)
        ).all()
        items = [self.event_to_dict(row) for row in rows]
        return {
            "items": items,
            "events": items,
            "total": total,
            "limit": limit,
            "offset": offset,
        }

    # ------------------------------------------------------------------ ack

    def ack_incident(
        self, incident_id: str, request: AckRequest
    ) -> dict[str, Any]:
        payload = request.model_dump(mode="json")
        scope = f"ack:{incident_id}"
        replay = self._read_idempotency(scope, request.request_id, payload)
        if replay is not None:
            return replay[0]
        incident = self._get_incident(incident_id)
        self._require_not_closed(incident)
        now = utcnow()
        incident.updated_at = now
        event = self._add_event(
            incident,
            "alert_acknowledged",
            stage="ack",
            input_data={"note": request.note},
            output_data={"status": incident.status},
            operator=request.operator,
            request_id=request.request_id,
            created_at=now,
        )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "acknowledged": True,
                "event": self.event_to_dict(event),
                "idempotent": False,
            }
        )
        self._write_idempotency(scope, request.request_id, payload, response, 200)
        self.session.commit()
        return response

    # ------------------------------------------------------------------ approvals

    def _next_approval_id(self) -> str:
        return f"apr-{uuid.uuid4().hex[:16]}"

    def _find_approval(self, approval_id: str) -> IncidentApproval | None:
        return self.session.scalar(
            select(IncidentApproval).where(IncidentApproval.approval_id == approval_id)
        )

    def _find_approval_by_action_id(self, action_id: str) -> IncidentApproval | None:
        return self.session.scalar(
            select(IncidentApproval).where(
                (IncidentApproval.notification_action_id == action_id)
                | (IncidentApproval.approval_id == action_id)
            )
        )

    def _is_truly_parameterless(self, action_name: str) -> bool:
        definition = None
        try:
            registry = self.registry or build_default_registry(self.settings)
            definition = registry.get(action_name)
        except Exception:
            definition = None
        schema = definition.schema if definition is not None else None
        return bool(
            isinstance(schema, dict)
            and not schema.get("required")
            and isinstance(schema.get("properties"), dict)
            and not schema.get("properties")
        )

    def _create_pending_approval(
        self,
        incident: Incident,
        *,
        approval_id: str | None,
        approved_action: str,
        approved_params_hash: str,
        approved_params: dict[str, Any] | None,
        expires_at: datetime | None,
        action_kind: str = "approval",
    ) -> IncidentApproval:
        now = utcnow()
        expiry = as_utc(expires_at) if expires_at is not None else now + DEFAULT_APPROVAL_TTL
        if expiry <= now:
            raise ApiError("APPROVAL_EXPIRED", "Approval expiration must be in the future")
        effective_hash = approved_params_hash or UNBOUND_PARAMS_HASH
        effective_params = approved_params
        if (
            effective_hash == UNBOUND_PARAMS_HASH
            and effective_params is None
            and self._is_truly_parameterless(approved_action)
        ):
            effective_hash = params_hash({})
            effective_params = {}
        approval = IncidentApproval(
            approval_id=approval_id or self._next_approval_id(),
            incident_id=incident.incident_id,
            action_kind=action_kind,
            approved_action=approved_action,
            approved_params_hash=effective_hash,
            approved_params=effective_params,
            approved_by=None,
            decision="pending",
            expires_at=expiry,
            created_at=now,
        )
        self.session.add(approval)
        self.session.flush()
        return approval

    def create_approval_request(
        self, incident_id: str, request: ApprovalCreateRequest
    ) -> dict[str, Any]:
        incident = self._get_incident(incident_id)
        self._require_not_closed(incident)
        action, final_hash, supplied_params = self._normalize_binding(
            approved_action=request.approved_action,
            supplied_hash=request.approved_params_hash,
            supplied_params=request.approved_params,
        )
        if not final_hash:
            raise ApiError(
                "VALIDATION_ERROR",
                "approved_params_hash or approved_params is required",
            )
        existing = self._find_approval(request.approval_id) if request.approval_id else None
        if existing is not None:
            if (
                existing.incident_id == incident_id
                and existing.approved_action == action
                and existing.approved_params_hash == final_hash
                and existing.decision == "pending"
            ):
                approval_dict = self.approval_to_dict(existing)
                data = dict(approval_dict)
                data.update({"approval": approval_dict, "idempotent": True})
                return data
            raise ApiError(
                "CONFLICT", "Approval id already exists with a different binding"
            )
        approval = self._create_pending_approval(
            incident,
            approval_id=request.approval_id,
            approved_action=action or "",
            approved_params_hash=final_hash,
            approved_params=supplied_params,
            expires_at=request.expires_at,
            action_kind=request.action_kind,
        )
        event = self._add_event(
            incident,
            "approval_requested",
            stage="approval",
            input_data={
                "approval_id": approval.approval_id,
                "approved_action": approval.approved_action,
                "approved_params_hash": approval.approved_params_hash,
                "action_kind": approval.action_kind,
            },
            output_data={"expires_at": isoformat_z(approval.expires_at)},
            operator="system",
        )
        self.session.commit()
        data = self.approval_to_dict(approval)
        data.update(
            {
                "incident_id": incident.incident_id,
                "approval": self.approval_to_dict(approval),
                "event": self.event_to_dict(event),
                "idempotent": False,
            }
        )
        return data

    def bind_notification_action(
        self, incident_id: str, request: BindNotificationActionRequest
    ) -> dict[str, Any]:
        incident = self._get_incident(incident_id)
        approval = self._find_approval(request.approval_id)
        if approval is None or approval.incident_id != incident.incident_id:
            raise ApiError("NOT_FOUND", "Approval not found for incident")
        if approval.notification_action_id == request.notification_action_id:
            data = self.approval_to_dict(approval)
            data["bound"] = True
            data["idempotent"] = True
            return data
        if approval.notification_action_id is not None:
            raise ApiError(
                "CONFLICT", "Approval is already bound to another notification action"
            )
        conflict = self.session.scalar(
            select(IncidentApproval).where(
                IncidentApproval.notification_action_id
                == request.notification_action_id
            )
        )
        if conflict is not None:
            raise ApiError(
                "CONFLICT",
                "notification_action_id is already bound to another approval",
            )
        approval.notification_action_id = request.notification_action_id
        event = self._add_event(
            incident,
            "notification_action_bound",
            stage="approval",
            input_data={
                "approval_id": approval.approval_id,
                "notification_action_id": request.notification_action_id,
            },
            output_data={"bound": True},
            operator="system",
        )
        self.session.commit()
        data = self.approval_to_dict(approval)
        data.update(
            {
                "bound": True,
                "event": self.event_to_dict(event),
                "idempotent": False,
            }
        )
        return data

    def _validate_pending_approval(
        self,
        approval: IncidentApproval,
        *,
        incident: Incident,
        action: str | None,
        final_hash: str | None,
        params: dict[str, Any] | None,
    ) -> None:
        if approval.incident_id != incident.incident_id:
            raise ApiError(
                "APPROVAL_BINDING_MISMATCH",
                "Approval is bound to a different incident",
            )
        if approval.decision != "pending":
            raise ApiError(
                "APPROVAL_ALREADY_DECIDED",
                f"Approval decision is already {approval.decision}",
            )
        if as_utc(approval.expires_at) <= utcnow():
            raise ApiError("APPROVAL_EXPIRED", "Approval has expired")
        if action is not None and approval.approved_action != action:
            raise ApiError(
                "APPROVAL_BINDING_MISMATCH",
                "Approved action does not match the pending approval",
                details={"expected_action": approval.approved_action},
            )
        if approval.approved_params_hash != UNBOUND_PARAMS_HASH:
            if final_hash and approval.approved_params_hash != final_hash:
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Approved parameters hash does not match the pending approval",
                )
        else:
            if final_hash:
                approval.approved_params_hash = final_hash
            if params is not None:
                approval.approved_params = params

    def _trigger_recovery_workflow(self, payload: dict[str, Any]) -> dict[str, Any]:
        url = self.settings.stackstorm_recovery_webhook_url
        if not url:
            self.metrics.inc("aiops_workflow_triggers_total", outcome="not_configured")
            return {"triggered": False, "reason": "not_configured"}
        headers = {"Content-Type": "application/json", "User-Agent": "aiops-incident-api/0.1"}
        if self.settings.api_token:
            headers["X-AIOPS-Webhook-Token"] = self.settings.api_token
        try:
            with httpx.Client(
                transport=self.stackstorm_transport, timeout=5.0, trust_env=False
            ) as client:
                response = client.post(
                    url,
                    json={"workflow": "approval_recovery", "payload": payload},
                    headers=headers,
                )
            if response.status_code >= 400:
                self.metrics.inc("aiops_workflow_triggers_total", outcome="failed")
                return {
                    "triggered": False,
                    "reason": "upstream_error",
                    "status_code": response.status_code,
                }
            self.metrics.inc("aiops_workflow_triggers_total", outcome="triggered")
            return {
                "triggered": True,
                "status_code": response.status_code,
                "workflow": "approval_recovery",
            }
        except httpx.HTTPError as exc:
            self.metrics.inc("aiops_workflow_triggers_total", outcome="failed")
            return {
                "triggered": False,
                "reason": "request_failed",
                "error_type": type(exc).__name__,
            }

    def approve_incident(
        self, incident_id: str, request: ApproveRequest
    ) -> dict[str, Any]:
        payload = request.model_dump(mode="json")
        scope = f"approve:{incident_id}"
        replay = self._read_idempotency(scope, request.approval_id, payload)
        if replay is not None:
            return replay[0]
        if request.expires_at is not None and as_utc(request.expires_at) <= utcnow():
            raise ApiError("APPROVAL_EXPIRED", "Approval expiration must be in the future")
        incident = self._get_incident(incident_id)
        action, final_hash, supplied_params = self._normalize_binding(
            approved_action=request.approved_action,
            supplied_hash=request.approved_params_hash,
            supplied_params=request.approved_params,
        )
        if not final_hash:
            raise ApiError(
                "APPROVAL_BINDING_MISMATCH",
                "approved_params_hash or approved_params is required to approve",
            )
        if incident.status != AWAITING_HUMAN:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Incident must be AWAITING_HUMAN to approve, current status is {incident.status}",
                details={"current": incident.status, "target": REMEDIATING},
            )
        approval = self._find_approval(request.approval_id)
        if approval is not None:
            self._validate_pending_approval(
                approval,
                incident=incident,
                action=action,
                final_hash=final_hash,
                params=supplied_params,
            )
        else:
            diagnosis = incident.ai_diagnosis if isinstance(incident.ai_diagnosis, dict) else {}
            proposed = diagnosis.get("proposed_action")
            if proposed and proposed != action:
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Approved action does not match the AI proposal",
                    details={"expected_action": proposed},
                )
            approval = self._create_pending_approval(
                incident,
                approval_id=request.approval_id,
                approved_action=action or "",
                approved_params_hash=final_hash,
                approved_params=supplied_params,
                expires_at=request.expires_at,
                action_kind="approval",
            )
        now = utcnow()
        approval.decision = "approved"
        approval.approved_by = request.actor
        approval.decided_at = now
        approval.reason = request.reason
        if supplied_params is not None:
            approval.approved_params = supplied_params
        if not approval.approved_params_hash or approval.approved_params_hash == UNBOUND_PARAMS_HASH:
            approval.approved_params_hash = final_hash
        event = self._apply_transition(
            incident,
            REMEDIATING,
            operator=request.actor,
            request_id=request.approval_id,
            details={
                "approval_id": approval.approval_id,
                "approved_action": approval.approved_action,
                "approved_params_hash": approval.approved_params_hash,
            },
            output={"approval_decision": "approved"},
            event_type="approval_approved",
        )
        wait_seconds = max(0.0, (now - as_utc(approval.created_at)).total_seconds())
        self.metrics.inc("aiops_approval_wait_seconds_count")
        self.metrics.inc("aiops_approval_wait_seconds_sum", wait_seconds)
        self.metrics.observe("aiops_approval_wait_seconds", wait_seconds)
        self.metrics.inc("aiops_approvals_total", decision="approved")
        self.metrics.inc("aiops_ai_suggestions_total", outcome="accepted")
        workflow_payload = {
            "incident_id": incident.incident_id,
            "approval_id": approval.approval_id,
            "approved_action": approval.approved_action,
            "approved_params": approval.approved_params or {},
            "approved_params_hash": approval.approved_params_hash,
            "operator": request.actor,
            "target": incident.target,
            "machine_id": incident.machine_id,
            "requested_at": isoformat_z(now),
        }
        approval_job = JobService(
            self.session, self.settings, metrics=self.metrics
        ).create_job(
            action=approval.approved_action,
            target=incident.machine_id or incident.target,
            params=approval.approved_params or {},
            incident_id=incident.incident_id,
            source="approval",
            requested_by=request.actor or "operator",
            risk_level="medium",
            idempotency_key=f"approval:{approval.approval_id}",
        )
        trigger = self._trigger_recovery_workflow(workflow_payload)
        workflow_event = self._add_event(
            incident,
            "recovery_workflow_requested",
            stage="approval",
            input_data={
                "approval_id": approval.approval_id,
                "approved_action": approval.approved_action,
                "approved_params_hash": approval.approved_params_hash,
            },
            output_data=trigger,
            operator="system",
            request_id=request.approval_id,
        )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "approval": self.approval_to_dict(approval),
                "event": self.event_to_dict(event),
                "recovery_workflow": trigger,
                "job": approval_job,
                "workflow_event": self.event_to_dict(workflow_event),
                "idempotent": False,
            }
        )
        self._write_idempotency(
            scope, request.approval_id, payload, response, 200
        )
        self.session.commit()
        return response

    def reject_incident(
        self, incident_id: str, request: RejectRequest
    ) -> dict[str, Any]:
        payload = request.model_dump(mode="json")
        scope = f"reject:{incident_id}"
        replay = self._read_idempotency(scope, request.approval_id, payload)
        if replay is not None:
            return replay[0]
        incident = self._get_incident(incident_id)
        if incident.status != AWAITING_HUMAN:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Incident must be AWAITING_HUMAN to reject, current status is {incident.status}",
            )
        action, final_hash, supplied_params = self._normalize_binding(
            approved_action=request.approved_action,
            supplied_hash=request.approved_params_hash,
            supplied_params=None,
        )
        approval = self._find_approval(request.approval_id)
        if approval is not None:
            self._validate_pending_approval(
                approval,
                incident=incident,
                action=action,
                final_hash=final_hash,
                params=supplied_params,
            )
        else:
            diagnosis = incident.ai_diagnosis if isinstance(incident.ai_diagnosis, dict) else {}
            proposed = action or diagnosis.get("proposed_action") or "unspecified"
            if action and diagnosis.get("proposed_action") and proposed != diagnosis.get("proposed_action"):
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Action does not match the AI proposal",
                )
            approval = self._create_pending_approval(
                incident,
                approval_id=request.approval_id,
                approved_action=proposed,
                approved_params_hash=final_hash or UNBOUND_PARAMS_HASH,
                approved_params=None,
                expires_at=utcnow() + DEFAULT_APPROVAL_TTL,
                action_kind="approval",
            )
        now = utcnow()
        approval.decision = "rejected"
        approval.approved_by = request.actor
        approval.decided_at = now
        approval.reason = request.reason
        event = self._apply_transition(
            incident,
            ESCALATED,
            operator=request.actor,
            request_id=request.approval_id,
            details={
                "approval_id": approval.approval_id,
                "approved_action": approval.approved_action,
                "reason": request.reason,
            },
            output={"approval_decision": "rejected"},
            event_type="approval_rejected",
        )
        self.metrics.inc("aiops_approvals_total", decision="rejected")
        self.metrics.inc("aiops_ai_suggestions_total", outcome="rejected")
        response = self.incident_to_dict(incident)
        response.update(
            {
                "approval": self.approval_to_dict(approval),
                "event": self.event_to_dict(event),
                "idempotent": False,
            }
        )
        self._write_idempotency(
            scope, request.approval_id, payload, response, 200
        )
        self.session.commit()
        return response

    # ------------------------------------------------------------------ resolve

    @staticmethod
    def _health_check_passed(
        health_check: dict[str, Any] | bool | str | None,
    ) -> tuple[bool, Any]:
        if health_check is None:
            return False, None
        if isinstance(health_check, bool):
            return health_check, {"passed": health_check}
        if isinstance(health_check, str):
            return (
                health_check.strip().lower()
                in {"passed", "success", "ok", "healthy", "active", "ready"},
                {"status": health_check},
            )
        if isinstance(health_check, dict):
            for key in ("success", "passed", "ok", "healthy", "alive", "ready"):
                if isinstance(health_check.get(key), bool):
                    return health_check[key], health_check
            status_value = health_check.get("status")
            if isinstance(status_value, str):
                return (
                    status_value.strip().lower()
                    in {"passed", "success", "ok", "healthy", "active", "ready"},
                    health_check,
                )
            for nested_key in ("health_check", "result"):
                nested = health_check.get(nested_key)
                if isinstance(nested, (dict, bool, str)):
                    passed, _ = IncidentService._health_check_passed(nested)
                    return passed, health_check
            return False, health_check
        return False, {"raw": health_check}

    def resolve_incident(
        self, incident_id: str, request: ResolveRequest
    ) -> dict[str, Any]:
        payload = request.model_dump(mode="json")
        scope = f"resolve:{incident_id}"
        replay = self._read_idempotency(scope, request.request_id, payload)
        if replay is not None:
            return replay[0]
        incident = self._get_incident(incident_id)
        self._require_not_closed(incident)
        health_ok, health_payload = self._health_check_passed(request.health_check)
        if not request.manual_close and request.health_check is None:
            raise ApiError(
                "RESOLUTION_EVIDENCE_REQUIRED",
                "Resolving an incident requires a passed health check or explicit manual_close",
            )
        now = utcnow()
        if request.health_check is not None and not health_ok:
            event = self._add_event(
                incident,
                "health_check_failed",
                stage="verification",
                input_data={"health_check": health_payload},
                output_data={
                    "passed": False,
                    "status": incident.status,
                    "manual_close_override": bool(request.manual_close),
                },
                operator=request.operator,
                request_id=request.request_id,
                created_at=now,
            )
            if not request.manual_close:
                self.session.commit()
                raise ApiError(
                    "HEALTH_CHECK_FAILED",
                    "Health check did not pass; incident was not closed",
                    details={"event_id": event.id},
                )
        resolution_data: dict[str, Any] = {
            "summary": request.resolution,
            "manual_close": bool(request.manual_close),
            "operator": request.operator,
            "note": request.note,
            "health_check": health_payload,
            "request_id": request.request_id,
            "resolved_at": isoformat_z(now),
        }
        if request.manual_close:
            validate_transition(incident.status, CLOSED)
            event_type = "incident_closed_manually"
        else:
            validate_transition(incident.status, CLOSED)
            if request.health_check is not None:
                self._add_event(
                    incident,
                    "health_check_passed",
                    stage="verification",
                    input_data={"health_check": health_payload},
                    output_data={"passed": True},
                    operator=request.operator,
                    request_id=request.request_id,
                    created_at=now,
                )
            event_type = "incident_resolved"
        incident.resolution = resolution_data
        event = self._apply_transition(
            incident,
            CLOSED,
            operator=request.operator,
            request_id=request.request_id,
            details={"manual_close": request.manual_close, "resolution_recorded": True},
            output={"resolution": resolution_data},
            event_type=event_type,
        )
        self.metrics.inc(
            "aiops_incidents_closed_total",
            outcome="manual_close" if request.manual_close else "health_check",
        )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "event": self.event_to_dict(event),
                "idempotent": False,
            }
        )
        self._write_idempotency(
            scope, request.request_id, payload, response, 200
        )
        self.session.commit()
        return response

    # ------------------------------------------------------------------ workflow reports

    def transition_incident(
        self, incident_id: str, request: TransitionRequest
    ) -> dict[str, Any]:
        payload = request.model_dump(mode="json")
        scope = f"transition:{incident_id}"
        if request.request_id:
            replay = self._read_idempotency(scope, request.request_id, payload)
            if replay is not None:
                return replay[0]
        incident = self._get_incident(incident_id)
        target = request.target_status
        if target == CLOSED:
            raise ApiError(
                "BAD_REQUEST",
                "Use /resolve with health check or explicit manual_close to close an incident",
            )
        validate_transition(incident.status, target)
        approval: IncidentApproval | None = None
        if target == AWAITING_HUMAN:
            action = request.proposed_action
            if not action and isinstance(incident.ai_diagnosis, dict):
                action = incident.ai_diagnosis.get("proposed_action")
            if not action:
                raise ApiError(
                    "VALIDATION_ERROR",
                    "proposed_action is required when entering AWAITING_HUMAN",
                )
            _, final_hash, supplied_params = self._normalize_binding(
                approved_action=action,
                supplied_hash=request.approved_params_hash,
                supplied_params=request.approved_params,
            )
            if request.approval_id:
                existing = self._find_approval(request.approval_id)
                if existing is not None:
                    self._validate_pending_approval(
                        existing,
                        incident=incident,
                        action=action,
                        final_hash=final_hash,
                        params=supplied_params,
                    )
                    approval = existing
                else:
                    approval = self._create_pending_approval(
                        incident,
                        approval_id=request.approval_id,
                        approved_action=action,
                        approved_params_hash=final_hash or UNBOUND_PARAMS_HASH,
                        approved_params=supplied_params,
                        expires_at=request.approval_expires_at,
                    )
            else:
                approval = self._create_pending_approval(
                    incident,
                    approval_id=None,
                    approved_action=action,
                    approved_params_hash=final_hash or UNBOUND_PARAMS_HASH,
                    approved_params=supplied_params,
                    expires_at=request.approval_expires_at,
                )
        if incident.status == AWAITING_HUMAN and target == REMEDIATING:
            if not request.approval_id:
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "A valid approval is required to leave AWAITING_HUMAN",
                )
            bound = self._find_approval(request.approval_id)
            if bound is None or bound.decision != "approved":
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Approval must be approved before starting remediation",
                )
            if as_utc(bound.expires_at) <= utcnow():
                raise ApiError("APPROVAL_EXPIRED", "Approval has expired")
            if bound.incident_id != incident.incident_id:
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Approval is bound to a different incident",
                )
            if request.proposed_action and request.proposed_action != bound.approved_action:
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Action does not match the approved action",
                )
            if bound.approved_params_hash == UNBOUND_PARAMS_HASH:
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Approval has no concrete approved parameters binding",
                )
            _, final_hash, _ = self._normalize_binding(
                approved_action=request.proposed_action or bound.approved_action,
                supplied_hash=request.approved_params_hash,
                supplied_params=request.approved_params,
            )
            if final_hash and bound.approved_params_hash != final_hash:
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Approved parameters hash does not match",
                )
        details = dict(request.details or {})
        if request.approval_id:
            details.setdefault("approval_id", request.approval_id)
        if request.reason:
            details.setdefault("reason", request.reason)
        event = self._apply_transition(
            incident,
            target,
            operator=request.operator,
            request_id=request.request_id,
            details=details,
            output={"approval": self.approval_to_dict(approval)} if approval else None,
            event_type=request.event_type or "status_transition",
        )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "event": self.event_to_dict(event),
                "approval": self.approval_to_dict(approval) if approval else None,
                "idempotent": False,
            }
        )
        if request.request_id:
            self._write_idempotency(
                scope, request.request_id, payload, response, 200
            )
        self.session.commit()
        return response

    def record_execution(
        self, incident_id: str, request: ExecutionReport
    ) -> dict[str, Any]:
        payload = request.model_dump(mode="json")
        scope = f"execution:{incident_id}"
        replay = self._read_idempotency(scope, request.request_id, payload)
        if replay is not None:
            return replay[0]
        incident = self._get_incident(incident_id)
        if incident.status != REMEDIATING:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Incident must be REMEDIATING to record execution, current status is {incident.status}",
            )
        now = utcnow()
        event = self._add_event(
            incident,
            "action_executed",
            stage="remediation",
            input_data={
                "action": request.action,
                "target": request.target,
                "machine_id": incident.machine_id,
                "exit_code": request.exit_code,
                "duration_ms": request.duration_ms,
            },
            output_data={
                "success": request.success,
                "result": request.result,
                "error": request.error,
            },
            operator=request.operator,
            request_id=request.request_id,
            created_at=now,
        )
        self.metrics.inc(
            "aiops_actions_reported_total",
            outcome="success" if request.success else "failure",
        )
        target = VERIFYING if request.success else AI_ANALYZING
        transition_event = self._apply_transition(
            incident,
            target,
            operator=request.operator,
            request_id=request.request_id,
            details={"action": request.action, "success": request.success},
            event_type="status_transition",
        )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "event": self.event_to_dict(event),
                "transition_event": self.event_to_dict(transition_event),
                "idempotent": False,
            }
        )
        self._write_idempotency(
            scope, request.request_id, payload, response, 200
        )
        self.session.commit()
        return response

    def record_health_check(
        self, incident_id: str, request: HealthCheckReport
    ) -> dict[str, Any]:
        payload = request.model_dump(mode="json")
        scope = f"health_check:{incident_id}"
        replay = self._read_idempotency(scope, request.request_id, payload)
        if replay is not None:
            return replay[0]
        incident = self._get_incident(incident_id)
        self._require_not_closed(incident)
        now = utcnow()
        event = self._add_event(
            incident,
            "health_check_reported",
            stage="verification",
            input_data={"action": request.action, "machine_id": incident.machine_id},
            output_data={
                "success": request.success,
                "result": request.result,
                "error": request.error,
            },
            operator=request.operator,
            request_id=request.request_id,
            created_at=now,
        )
        if request.success:
            validate_transition(incident.status, CLOSED)
            resolution = {
                "summary": "health check passed",
                "manual_close": False,
                "operator": request.operator,
                "health_check": {
                    "action": request.action,
                    "success": True,
                    "result": request.result,
                },
                "request_id": request.request_id,
                "resolved_at": isoformat_z(now),
            }
            incident.resolution = resolution
            transition_event = self._apply_transition(
                incident,
                CLOSED,
                operator=request.operator,
                request_id=request.request_id,
                details={"action": request.action, "health_check": True},
                output={"resolution": resolution},
                event_type="incident_resolved",
            )
            self.metrics.inc(
                "aiops_incidents_closed_total", outcome="automated_health_check"
            )
        else:
            transition_event = self._apply_transition(
                incident,
                AI_ANALYZING,
                operator=request.operator,
                request_id=request.request_id,
                details={"action": request.action, "health_check": False},
                event_type="status_transition",
            )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "event": self.event_to_dict(event),
                "transition_event": self.event_to_dict(transition_event),
                "idempotent": False,
            }
        )
        self._write_idempotency(
            scope, request.request_id, payload, response, 200
        )
        self.session.commit()
        return response

    def record_ai_diagnosis(
        self, incident_id: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        incident = self._get_incident(incident_id)
        if incident.status != AI_ANALYZING:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Incident must be AI_ANALYZING to record AI diagnosis, current status is {incident.status}",
            )
        policy: PolicyResult = review_ai_output(
            payload,
            registry=self.registry or build_default_registry(self.settings),
            settings=self.settings,
            expected_incident_id=incident.incident_id,
        )
        now = utcnow()
        incident.ai_diagnosis = policy.output
        incident.updated_at = now
        diagnosis_event = self._add_event(
            incident,
            "ai_diagnosis_received",
            stage="ai",
            input_data={
                "provider": self.settings.ai_provider,
                "agent_id": self.settings.openclaw_agent_id,
            },
            output_data={
                "proposed_action": policy.output["proposed_action"],
                "risk_level": policy.risk_level,
                "require_human": policy.require_human,
                "auto_executable": policy.auto_executable,
                "confidence": policy.output["confidence"],
            },
            operator="system",
            created_at=now,
        )
        self.metrics.inc("aiops_ai_diagnoses_total", outcome="valid")
        self.metrics.observe(
            "aiops_ai_diagnosis_latency_seconds",
            max(0.0, (now - as_utc(incident.created_at)).total_seconds()),
        )
        approval: IncidentApproval | None = None
        auto_job: dict[str, Any] | None = None
        if policy.auto_executable:
            transition_event = self._apply_transition(
                incident,
                REMEDIATING,
                operator="system",
                details={"risk_level": policy.risk_level, "auto_executable": True},
                event_type="status_transition",
            )
            proposed_params = policy.output.get("proposed_params")
            auto_job = JobService(
                self.session, self.settings, metrics=self.metrics
            ).create_job(
                action=policy.output["proposed_action"],
                target=incident.machine_id or incident.target,
                params=proposed_params if isinstance(proposed_params, dict) else {},
                incident_id=incident.incident_id,
                source="ai",
                requested_by="system",
                risk_level=policy.risk_level,
                idempotency_key=f"ai:{incident.incident_id}:{transition_event.id}",
            )
            next_status = REMEDIATING
        else:
            proposed_params = policy.output.get("proposed_params")
            bound_params = proposed_params if isinstance(proposed_params, dict) else None
            bound_hash = (
                params_hash(bound_params)
                if bound_params is not None
                else UNBOUND_PARAMS_HASH
            )
            transition_event = self._apply_transition(
                incident,
                AWAITING_HUMAN,
                operator="system",
                details={
                    "risk_level": policy.risk_level,
                    "require_human": True,
                    "proposed_action": policy.output["proposed_action"],
                },
                event_type="status_transition",
            )
            approval = self._create_pending_approval(
                incident,
                approval_id=None,
                approved_action=policy.output["proposed_action"],
                approved_params_hash=bound_hash,
                approved_params=bound_params,
                expires_at=now + DEFAULT_APPROVAL_TTL,
            )
            next_status = AWAITING_HUMAN
        response = self.incident_to_dict(incident)
        response.update(
            {
                "event": self.event_to_dict(diagnosis_event),
                "transition_event": self.event_to_dict(transition_event),
                "approval": self.approval_to_dict(approval) if approval else None,
                "job": auto_job,
                "policy": policy.metadata(),
                "next_status": next_status,
                "idempotent": False,
            }
        )
        self.session.commit()
        return response

    def provide_triage_guidance(
        self, incident_id: str, request: TriageGuidanceRequest
    ) -> dict[str, Any]:
        payload = request.model_dump(mode="json")
        scope = f"guidance:{incident_id}"
        replay = self._read_idempotency(scope, request.request_id, payload)
        if replay is not None:
            return replay[0]
        incident = self._get_incident(incident_id)
        self._require_not_closed(incident)
        now = utcnow()
        operator = request.operator or "system"
        guidance = redact_text(request.guidance, max_length=2000)
        if not guidance:
            raise ApiError("VALIDATION_ERROR", "guidance must not be empty")
        previous_status = incident.status

        for approval in self.session.scalars(
            select(IncidentApproval).where(
                IncidentApproval.incident_id == incident.incident_id,
                IncidentApproval.decision == "pending",
            )
        ).all():
            approval.decision = "superseded"
            approval.decided_at = now
            approval.reason = "superseded by operator triage guidance"
            self.metrics.inc("aiops_ai_suggestions_total", outcome="superseded")

        incident.triage_guidance = {
            "guidance": guidance,
            "operator": operator,
            "request_id": request.request_id,
            "requested_at": isoformat_z(now),
            "previous_status": previous_status,
        }
        incident.updated_at = now
        transition_event: IncidentEvent | None = None
        if incident.status != AI_ANALYZING:
            transition_event = self._apply_transition(
                incident,
                AI_ANALYZING,
                operator=operator,
                request_id=request.request_id,
                details={"reason": "operator triage guidance"},
                event_type="status_transition",
            )
        guidance_event = self._add_event(
            incident,
            "operator_guidance",
            stage="human",
            input_data={
                "operator": operator,
                "request_id": request.request_id,
                "previous_status": previous_status,
            },
            output_data={"guidance": guidance, "status": AI_ANALYZING},
            operator=operator,
            request_id=request.request_id,
            created_at=now,
        )
        response = self.incident_to_dict(incident)
        response.update(
            {
                "event": self.event_to_dict(guidance_event),
                "transition_event": (
                    self.event_to_dict(transition_event)
                    if transition_event is not None
                    else None
                ),
                "idempotent": False,
            }
        )
        self._write_idempotency(
            scope, request.request_id, payload, response, 200
        )
        self.session.commit()
        return response

    # ------------------------------------------------------------------ notification callbacks

    def process_callback(self, envelope: CallbackEnvelope) -> dict[str, Any]:
        approval = self._find_approval_by_action_id(envelope.action_id)
        if approval is None:
            raise ApiError(
                "UNKNOWN_ACTION_ID",
                "Callback action_id does not match any approval action",
            )
        incident = self._get_incident(approval.incident_id)
        if envelope.incident_id and envelope.incident_id != incident.incident_id:
            raise ApiError(
                "APPROVAL_BINDING_MISMATCH",
                "Callback incident_id does not match the approval context",
            )
        existing_deliveries = self.session.scalars(
            select(CallbackDelivery).where(
                CallbackDelivery.action_id == envelope.action_id
            )
        ).all()
        for delivery in existing_deliveries:
            if delivery.decision == envelope.decision:
                result = dict(delivery.result_json or {})
                result["idempotent"] = True
                return result
            raise ApiError(
                "ACTION_ALREADY_DECIDED",
                "A different decision was already processed for this action",
            )
        now = utcnow()
        if approval.decision != "pending":
            expected = {
                "approved": "approve",
                "rejected": "reject",
                "takeover": "takeover",
                "closed": "close",
            }.get(approval.decision)
            if expected == envelope.decision:
                result = self._callback_result_dict(
                    incident,
                    approval,
                    decision=envelope.decision,
                    operator=envelope.operator,
                    event=None,
                    workflow=None,
                )
                result["idempotent"] = True
                return result
            raise ApiError(
                "ACTION_ALREADY_DECIDED",
                f"Approval has already been decided as {approval.decision}",
            )
        if as_utc(approval.expires_at) <= now:
            self._add_event(
                incident,
                "approval_expired",
                stage="approval",
                input_data={
                    "approval_id": approval.approval_id,
                    "action_id": envelope.action_id,
                },
                output_data={"expired_at": isoformat_z(approval.expires_at)},
                operator=envelope.operator,
            )
            self.session.commit()
            raise ApiError("APPROVAL_EXPIRED", "Approval action has expired")
        if envelope.approved_action and envelope.approved_action != approval.approved_action:
            raise ApiError(
                "APPROVAL_BINDING_MISMATCH",
                "Callback approved_action does not match the bound approval",
            )
        bound_hash = approval.approved_params_hash
        if envelope.approved_params_hash:
            try:
                supplied_hash = normalize_params_hash(envelope.approved_params_hash)
            except ValueError as exc:
                raise ApiError("VALIDATION_ERROR", str(exc)) from exc
            if bound_hash != UNBOUND_PARAMS_HASH and bound_hash != supplied_hash:
                raise ApiError(
                    "APPROVAL_BINDING_MISMATCH",
                    "Callback approved_params_hash does not match the bound approval",
                )
            if bound_hash == UNBOUND_PARAMS_HASH:
                if (
                    approval.approved_params is not None
                    and params_hash(approval.approved_params) != supplied_hash
                ):
                    raise ApiError(
                        "APPROVAL_BINDING_MISMATCH",
                        "Callback approved_params_hash does not match the stored approval parameters",
                    )
                approval.approved_params_hash = supplied_hash
        elif bound_hash == UNBOUND_PARAMS_HASH:
            if envelope.decision == "approve":
                if approval.approved_params is None:
                    if not self._is_truly_parameterless(approval.approved_action):
                        raise ApiError(
                            "APPROVAL_BINDING_MISMATCH",
                            "Approval must bind approved parameters before approval",
                        )
                    approval.approved_params = {}
                    approval.approved_params_hash = params_hash({})
                else:
                    approval.approved_params_hash = params_hash(approval.approved_params)

        workflow: dict[str, Any] | None = None
        approval_job: dict[str, Any] | None = None
        event: IncidentEvent
        if envelope.decision == "approve":
            if incident.status != AWAITING_HUMAN:
                raise ApiError(
                    "INVALID_STATE_TRANSITION",
                    f"Incident must be AWAITING_HUMAN to approve, current status is {incident.status}",
                )
            approval.decision = "approved"
            approval.approved_by = envelope.operator
            approval.decided_at = now
            event = self._apply_transition(
                incident,
                REMEDIATING,
                operator=envelope.operator,
                request_id=envelope.action_id,
                details={
                    "approval_id": approval.approval_id,
                    "approved_action": approval.approved_action,
                    "approved_params_hash": approval.approved_params_hash,
                    "source": envelope.source,
                },
                output={"approval_decision": "approved"},
                event_type="approval_approved",
            )
            workflow_payload = {
                "incident_id": incident.incident_id,
                "approval_id": approval.approval_id,
                "approved_action": approval.approved_action,
                "approved_params": approval.approved_params or {},
                "approved_params_hash": approval.approved_params_hash,
                "operator": envelope.operator,
                "target": incident.target,
                "machine_id": incident.machine_id,
                "requested_at": isoformat_z(now),
            }
            approval_job = JobService(
                self.session, self.settings, metrics=self.metrics
            ).create_job(
                action=approval.approved_action,
                target=incident.machine_id or incident.target,
                params=approval.approved_params or {},
                incident_id=incident.incident_id,
                source="approval",
                requested_by=envelope.operator or "operator",
                risk_level="medium",
                idempotency_key=f"approval:{approval.approval_id}",
            )
            workflow = self._trigger_recovery_workflow(workflow_payload)
            self._add_event(
                incident,
                "recovery_workflow_requested",
                stage="approval",
                input_data={
                    "approval_id": approval.approval_id,
                    "approved_action": approval.approved_action,
                    "approved_params_hash": approval.approved_params_hash,
                },
                output_data=workflow,
                operator="system",
                request_id=envelope.action_id,
            )
            self.metrics.inc("aiops_callbacks_total", outcome="processed", decision="approve")
            self.metrics.inc("aiops_ai_suggestions_total", outcome="accepted")
        elif envelope.decision == "reject":
            if incident.status != AWAITING_HUMAN:
                raise ApiError(
                    "INVALID_STATE_TRANSITION",
                    f"Incident must be AWAITING_HUMAN to reject, current status is {incident.status}",
                )
            approval.decision = "rejected"
            approval.approved_by = envelope.operator
            approval.decided_at = now
            event = self._apply_transition(
                incident,
                ESCALATED,
                operator=envelope.operator,
                request_id=envelope.action_id,
                details={
                    "approval_id": approval.approval_id,
                    "reason": "rejected via callback",
                    "source": envelope.source,
                },
                output={"approval_decision": "rejected"},
                event_type="approval_rejected",
            )
            self.metrics.inc("aiops_callbacks_total", outcome="processed", decision="reject")
            self.metrics.inc("aiops_ai_suggestions_total", outcome="rejected")
        elif envelope.decision == "takeover":
            self._require_not_closed(incident)
            approval.decision = "takeover"
            approval.approved_by = envelope.operator
            approval.decided_at = now
            event = self._add_event(
                incident,
                "human_takeover",
                stage="approval",
                input_data={
                    "approval_id": approval.approval_id,
                    "action_id": envelope.action_id,
                    "source": envelope.source,
                },
                output_data={"operator": envelope.operator, "status": incident.status},
                operator=envelope.operator,
                request_id=envelope.action_id,
                created_at=now,
            )
            incident.updated_at = now
            self.metrics.inc("aiops_human_takeovers_total")
            self.metrics.inc("aiops_callbacks_total", outcome="processed", decision="takeover")
        elif envelope.decision == "close":
            self._require_not_closed(incident)
            approval.decision = "closed"
            approval.approved_by = envelope.operator
            approval.decided_at = now
            resolution = {
                "summary": "manual close via signed callback",
                "manual_close": True,
                "operator": envelope.operator,
                "health_check": None,
                "request_id": envelope.action_id,
                "resolved_at": isoformat_z(now),
            }
            incident.resolution = resolution
            event = self._apply_transition(
                incident,
                CLOSED,
                operator=envelope.operator,
                request_id=envelope.action_id,
                details={"manual_close": True, "source": envelope.source},
                output={"resolution": resolution},
                event_type="incident_closed_manually",
            )
            self.metrics.inc("aiops_callbacks_total", outcome="processed", decision="close")
            self.metrics.inc("aiops_incidents_closed_total", outcome="callback_close")
        else:
            raise ApiError(
                "UNSUPPORTED_DECISION", f"Unsupported decision: {envelope.decision}"
            )
        response = self._callback_result_dict(
            incident,
            approval,
            decision=envelope.decision,
            operator=envelope.operator,
            event=event,
            workflow=workflow,
            job=approval_job,
        )
        self.session.add(
            CallbackDelivery(
                action_id=envelope.action_id,
                decision=envelope.decision,
                incident_id=incident.incident_id,
                request_hash=self._payload_hash(_json_safe(response)),
                result_json=_json_safe(response),
                created_at=now,
                processed_at=now,
            )
        )
        try:
            self.session.flush()
        except IntegrityError:
            self.session.rollback()
            raise ApiError(
                "ACTION_ALREADY_DECIDED", "Callback was processed concurrently"
            )
        self.session.commit()
        return response

    def _callback_result_dict(
        self,
        incident: Incident,
        approval: IncidentApproval,
        *,
        decision: str,
        operator: str,
        event: IncidentEvent | None,
        workflow: dict[str, Any] | None,
        job: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        response = self.incident_to_dict(incident)
        response.update(
            {
                "approval": self.approval_to_dict(approval),
                "operator": operator,
                "decision": decision,
                "idempotent": False,
            }
        )
        if event is not None:
            response["event"] = self.event_to_dict(event)
        if workflow is not None:
            response["recovery_workflow"] = workflow
        if job is not None:
            response["job"] = job
        return response
