"""IncidentService domain mixin: service_lifecycle.py."""

from __future__ import annotations

from aiops.application.services.common import hashlib, logging, secrets, uuid, datetime, timedelta, Any, httpx, func, select, update, IntegrityError, Session, ActionRegistry, build_default_registry, PolicyResult, review_ai_output, CallbackEnvelope, Settings, ApiError, JobService, MachineService, Metrics, CallbackDelivery, IdempotencyRecord, Incident, IncidentApproval, IncidentEvent, Job, Machine, MaintenanceWindow, match_runbook_rule, load_runbook_rules, safe_rule_error, validate_runbook_action, AckRequest, ApprovalCreateRequest, ApproveRequest, BindNotificationActionRequest, ExecutionReport, HealthCheckReport, IncidentCreate, RejectRequest, ResolveRequest, TriageGuidanceRequest, TransitionRequest, as_utc, canonical_json, isoformat_z, normalize_params_hash, params_hash, redact_data, redact_text, utcnow, AI_ANALYZING, AWAITING_HUMAN, CLOSED, ESCALATED, FAILED, RECEIVED, REMEDIATING, SUPPRESSED, VERIFYING, is_terminal, validate_transition, UNBOUND_PARAMS_HASH, DEFAULT_APPROVAL_TTL, ACTIVE_INCIDENT_STATUSES, logger, STAGE_BY_STATUS, _json_safe


class IncidentLifecycleMixin:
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
        self._emit_outbox(
            "ApprovalRequested",
            aggregate_type="IncidentApproval",
            aggregate_id=approval.approval_id,
            payload={
                "incident_id": incident.incident_id,
                "approval_id": approval.approval_id,
                "approved_action": approval.approved_action,
                "approved_params_hash": approval.approved_params_hash,
                "action_kind": approval.action_kind,
            },
        )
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
        self._emit_approval_decision(
            approval,
            decision="approved",
            operator=request.actor,
            request_id=request.approval_id,
            reason=request.reason,
        )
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
        self._emit_approval_decision(
            approval,
            decision="rejected",
            operator=request.actor,
            request_id=request.approval_id,
            reason=request.reason,
        )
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
                    passed, _ = IncidentLifecycleMixin._health_check_passed(nested)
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
