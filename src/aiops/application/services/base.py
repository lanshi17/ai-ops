"""IncidentService domain mixin: service_base.py."""

from __future__ import annotations

from aiops.application.services.common import hashlib, logging, secrets, uuid, datetime, timedelta, Any, httpx, func, select, update, IntegrityError, Session, ActionRegistry, build_default_registry, PolicyResult, review_ai_output, CallbackEnvelope, Settings, ApiError, JobService, MachineService, Metrics, CallbackDelivery, IdempotencyRecord, Incident, IncidentApproval, IncidentEvent, Job, Machine, MaintenanceWindow, match_runbook_rule, load_runbook_rules, safe_rule_error, validate_runbook_action, AckRequest, ApprovalCreateRequest, ApproveRequest, BindNotificationActionRequest, ExecutionReport, HealthCheckReport, IncidentCreate, RejectRequest, ResolveRequest, TriageGuidanceRequest, TransitionRequest, as_utc, canonical_json, isoformat_z, normalize_params_hash, params_hash, redact_data, redact_text, utcnow, AI_ANALYZING, AWAITING_HUMAN, CLOSED, ESCALATED, FAILED, RECEIVED, REMEDIATING, SUPPRESSED, VERIFYING, is_terminal, validate_transition, UNBOUND_PARAMS_HASH, DEFAULT_APPROVAL_TTL, ACTIVE_INCIDENT_STATUSES, logger, STAGE_BY_STATUS, _json_safe
from aiops.domain.dsh_pi import DEFAULT_DSH_PI_PERMISSION_MODE, normalize_dsh_pi_permission_mode
from aiops.infrastructure.persistence.outbox import append_outbox


class IncidentServiceBase:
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

    def _emit_outbox(
        self,
        event_type: str,
        *,
        aggregate_type: str,
        aggregate_id: str,
        payload: dict[str, Any] | None = None,
    ) -> Any:
        return append_outbox(
            self.session,
            event_type=event_type,
            aggregate_type=aggregate_type,
            aggregate_id=aggregate_id,
            payload=payload or {},
        )

    def _emit_approval_decision(
        self,
        approval: IncidentApproval,
        *,
        decision: str,
        operator: str | None = None,
        request_id: str | None = None,
        reason: str | None = None,
    ) -> Any:
        return self._emit_outbox(
            "ApprovalDecided",
            aggregate_type="IncidentApproval",
            aggregate_id=approval.approval_id,
            payload={
                "incident_id": approval.incident_id,
                "approval_id": approval.approval_id,
                "decision": decision,
                "operator": operator,
                "request_id": request_id,
                "reason": reason,
            },
        )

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
            "dsh_pi_permission_mode": normalize_dsh_pi_permission_mode(
                incident.dsh_pi_permission_mode
            ),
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
        self._emit_outbox(
            "IncidentTransitioned",
            aggregate_type="Incident",
            aggregate_id=incident.incident_id,
            payload={
                "incident_id": incident.incident_id,
                "from_status": previous,
                "to_status": target,
                "event_type": event_type,
                "operator": operator,
                "request_id": request_id,
                "details": details or {},
                "output": output or {},
            },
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
