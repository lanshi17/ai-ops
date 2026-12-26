"""IncidentService domain mixin: service_callbacks.py."""

from __future__ import annotations

from aiops.application.services.common import hashlib, logging, secrets, uuid, datetime, timedelta, Any, httpx, func, select, update, IntegrityError, Session, ActionRegistry, build_default_registry, PolicyResult, review_ai_output, CallbackEnvelope, Settings, ApiError, JobService, MachineService, Metrics, CallbackDelivery, IdempotencyRecord, Incident, IncidentApproval, IncidentEvent, Job, Machine, MaintenanceWindow, match_runbook_rule, load_runbook_rules, safe_rule_error, validate_runbook_action, AckRequest, ApprovalCreateRequest, ApproveRequest, BindNotificationActionRequest, ExecutionReport, HealthCheckReport, IncidentCreate, RejectRequest, ResolveRequest, TriageGuidanceRequest, TransitionRequest, as_utc, canonical_json, isoformat_z, normalize_params_hash, params_hash, redact_data, redact_text, utcnow, AI_ANALYZING, AWAITING_HUMAN, CLOSED, ESCALATED, FAILED, RECEIVED, REMEDIATING, SUPPRESSED, VERIFYING, is_terminal, validate_transition, UNBOUND_PARAMS_HASH, DEFAULT_APPROVAL_TTL, ACTIVE_INCIDENT_STATUSES, logger, STAGE_BY_STATUS, _json_safe


class IncidentCallbackMixin:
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
            self._emit_approval_decision(
                approval,
                decision="approved",
                operator=envelope.operator,
                request_id=envelope.action_id,
            )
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
            self._emit_approval_decision(
                approval,
                decision="rejected",
                operator=envelope.operator,
                request_id=envelope.action_id,
            )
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
            self._emit_approval_decision(
                approval,
                decision="takeover",
                operator=envelope.operator,
                request_id=envelope.action_id,
            )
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
            self._emit_approval_decision(
                approval,
                decision="closed",
                operator=envelope.operator,
                request_id=envelope.action_id,
            )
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
