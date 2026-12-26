"""IncidentService domain mixin: service_execution.py."""

from __future__ import annotations

from aiops.application.services.common import hashlib, logging, secrets, uuid, datetime, timedelta, Any, httpx, func, select, update, IntegrityError, Session, ActionRegistry, build_default_registry, PolicyResult, review_ai_output, CallbackEnvelope, Settings, ApiError, JobService, MachineService, Metrics, CallbackDelivery, IdempotencyRecord, Incident, IncidentApproval, IncidentEvent, Job, Machine, MaintenanceWindow, match_runbook_rule, load_runbook_rules, safe_rule_error, validate_runbook_action, AckRequest, ApprovalCreateRequest, ApproveRequest, BindNotificationActionRequest, ExecutionReport, HealthCheckReport, IncidentCreate, RejectRequest, ResolveRequest, TriageGuidanceRequest, TransitionRequest, as_utc, canonical_json, isoformat_z, normalize_params_hash, params_hash, redact_data, redact_text, utcnow, AI_ANALYZING, AWAITING_HUMAN, CLOSED, ESCALATED, FAILED, RECEIVED, REMEDIATING, SUPPRESSED, VERIFYING, is_terminal, validate_transition, UNBOUND_PARAMS_HASH, DEFAULT_APPROVAL_TTL, ACTIVE_INCIDENT_STATUSES, logger, STAGE_BY_STATUS, _json_safe


MAX_GUIDANCE_HISTORY_ROUNDS = 5


def _bounded_redaction(value: Any, limit: int) -> Any:
    if value is None:
        return ""
    if isinstance(value, (dict, list)):
        return redact_data(value, max_string=limit, max_items=50)
    return redact_text(str(value), max_length=limit) or ""


def _diagnosis_snapshot(diagnosis: Any) -> dict[str, Any] | None:
    if not isinstance(diagnosis, dict):
        return None
    snapshot: dict[str, Any] = {}
    for key in ("diagnosis", "recommendation", "reasoning_summary"):
        if diagnosis.get(key) is not None:
            snapshot[key] = _bounded_redaction(diagnosis.get(key), 1000)
    for key in ("proposed_action", "risk_level"):
        if diagnosis.get(key) is not None:
            snapshot[key] = _bounded_redaction(diagnosis.get(key), 128)
    confidence = diagnosis.get("confidence")
    if isinstance(confidence, (int, float)) and not isinstance(confidence, bool):
        snapshot["confidence"] = confidence
    return snapshot or None


def _guidance_history(
    previous: Any, diagnosis: Any, previous_status: Any = None
) -> list[dict[str, Any]]:
    history: list[dict[str, Any]] = []
    snapshot = _diagnosis_snapshot(diagnosis)
    if isinstance(previous, dict):
        unanswered = (
            previous_status == AI_ANALYZING
            if previous_status is not None
            else previous.get("previous_status") == AI_ANALYZING
        )
        answered_snapshot = None if unanswered else snapshot
        prior = previous.get("history")
        if isinstance(prior, list):
            for item in prior[-MAX_GUIDANCE_HISTORY_ROUNDS:]:
                if not isinstance(item, dict):
                    continue
                history.append(
                    {
                        "guidance": _bounded_redaction(item.get("guidance", ""), 2000),
                        "operator": _bounded_redaction(item.get("operator", ""), 128),
                        "request_id": _bounded_redaction(item.get("request_id", ""), 128),
                        "requested_at": item.get("requested_at"),
                        "previous_status": item.get("previous_status"),
                        "ai_diagnosis": _diagnosis_snapshot(item.get("ai_diagnosis")),
                    }
                )
        history.append(
            {
                "guidance": _bounded_redaction(previous.get("guidance", ""), 2000),
                "operator": _bounded_redaction(previous.get("operator", ""), 128),
                "request_id": _bounded_redaction(previous.get("request_id", ""), 128),
                "requested_at": previous.get("requested_at"),
                "previous_status": previous.get("previous_status"),
                "ai_diagnosis": answered_snapshot,
            }
        )
    elif snapshot is not None:
        history.append(
            {
                "guidance": "",
                "operator": "system",
                "request_id": "",
                "requested_at": None,
                "previous_status": None,
                "ai_diagnosis": snapshot,
            }
        )
    return history[-MAX_GUIDANCE_HISTORY_ROUNDS:]


class IncidentExecutionMixin:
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
        body = dict(payload) if isinstance(payload, dict) else {}
        has_guidance_request_id = "guidance_request_id" in body
        supplied_guidance_request_id = body.pop("guidance_request_id", None)
        incident = self._get_incident(incident_id)
        self.session.refresh(incident, with_for_update=True)
        guidance = (
            incident.triage_guidance
            if isinstance(incident.triage_guidance, dict)
            else None
        )
        current_guidance_request_id = (
            str(guidance.get("request_id") or "") if guidance is not None else ""
        )
        if (
            has_guidance_request_id
            and supplied_guidance_request_id != current_guidance_request_id
        ):
            raise ApiError(
                "STALE_DIAGNOSIS",
                "AI diagnosis belongs to a stale guidance round",
                status_code=409,
                details={
                    "current_guidance_request_id": current_guidance_request_id
                },
            )
        if incident.status != AI_ANALYZING:
            raise ApiError(
                "INVALID_STATE_TRANSITION",
                f"Incident must be AI_ANALYZING to record AI diagnosis, current status is {incident.status}",
            )
        policy: PolicyResult = review_ai_output(
            body,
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
        self.session.refresh(incident, with_for_update=True)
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
            self._emit_approval_decision(
                approval,
                decision="superseded",
                operator=operator,
                request_id=request.request_id,
                reason=approval.reason,
            )
            self.metrics.inc("aiops_ai_suggestions_total", outcome="superseded")

        incident.triage_guidance = {
            "guidance": guidance,
            "operator": operator,
            "request_id": request.request_id,
            "requested_at": isoformat_z(now),
            "previous_status": previous_status,
            "history": _guidance_history(
                incident.triage_guidance, incident.ai_diagnosis, previous_status
            ),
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
