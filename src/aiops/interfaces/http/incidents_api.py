"""Incident lifecycle, workflow and approval API router."""

from __future__ import annotations

import re
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Query, Request
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy.exc import IntegrityError

from aiops.domain.errors import ApiError
from aiops.application.identity import Principal
from aiops.contracts.schemas import AckRequest, ApprovalCreateRequest, ApproveRequest, BindNotificationActionRequest, DshPiPermissionDecisionRequest, DshPiPermissionModeRequest, DshPiPermissionRequestCreate, ExecutionReport, HealthCheckReport, IncidentCreate, RejectRequest, ResolveRequest, TriageGuidanceRequest, TransitionRequest
from aiops.application.services.service import IncidentService
from aiops.infrastructure.persistence.models import FeishuMessageReceipt
from aiops.infrastructure.security import utcnow


_FEISHU_THREAD_ID_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.:-]{0,127}$")


class FeishuThreadBindRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    chat_id: str = Field(min_length=1, max_length=128)
    message_id: str = Field(min_length=1, max_length=128)

    @field_validator("chat_id", "message_id")
    @classmethod
    def validate_id(cls, value: str, info: Any) -> str:
        text = value.strip()
        if not text or len(text) > 128:
            raise ValueError(f"{info.field_name} must be between 1 and 128 characters")
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in text):
            raise ValueError(f"{info.field_name} must not contain whitespace or control characters")
        if not _FEISHU_THREAD_ID_RE.fullmatch(text):
            raise ValueError(f"{info.field_name} has invalid format")
        return text


def _feishu_thread_binding_response(
    receipt: FeishuMessageReceipt,
    *,
    incident_id: str,
    chat_id: str,
    duplicate: bool,
) -> dict[str, Any]:
    if receipt.incident_id != incident_id or (receipt.chat_id or "") != chat_id:
        raise ApiError(
            "CONFLICT",
            "Feishu message is already bound to another incident or chat",
        )
    return {
        "ok": True,
        "incident_id": receipt.incident_id,
        "chat_id": receipt.chat_id,
        "message_id": receipt.message_id,
        "duplicate": duplicate,
        "idempotent": duplicate,
    }


def build_incidents_router(
    *,
    authenticate,
    require_role,
    _bind_actor,
    get_service,
    _get_scoped_incident,
    _machine_scope,
    _request_id,
) -> APIRouter:
    router = APIRouter()
    # ---------------------------------------------------------------- incidents

    @router.post("/api/v1/incidents")
    def create_incident(
        payload: IncidentCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        service: IncidentService = Depends(get_service),
    ) -> JSONResponse:
        require_role(principal, "operator")
        allowed_machine_ids = _machine_scope(principal)
        result, status_code = service.create_incident(
            payload,
            request_id=_request_id(request),
            allowed_machine_ids=allowed_machine_ids,
        )
        return JSONResponse(status_code=status_code, content=result)

    @router.get("/api/v1/incidents")
    def list_incidents(
        request: Request,
        principal: Principal = Depends(authenticate),
        service: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        status: str | None = Query(default=None),
        fingerprint: str | None = Query(default=None),
        source: str | None = Query(default=None),
        machine_id: str | None = Query(default=None),
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        start: datetime | None = Query(default=None),
        end: datetime | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        scope = _machine_scope(principal)
        if machine_id and scope is not None and machine_id not in scope:
            raise ApiError(
                "FORBIDDEN",
                "Machine is outside the user's machine scope",
                details={"machine_id": machine_id},
            )
        return api.list_incidents(
            service=service,
            severity=severity,
            status=status,
            fingerprint=fingerprint,
            source=source,
            machine_id=machine_id,
            machine_ids=scope,
            from_time=from_time or start,
            to_time=to_time or end,
            limit=limit,
            offset=offset,
        )

    @router.get("/api/v1/incidents/{incident_id}")
    def get_incident(
        incident_id: str,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return _get_scoped_incident(principal, api, incident_id)

    @router.post("/api/v1/incidents/{incident_id}/ack")
    def ack_incident(
        incident_id: str,
        payload: AckRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        _bind_actor(payload, principal, default_actor="service")
        return api.ack_incident(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/approve")
    def approve_incident(
        incident_id: str,
        payload: ApproveRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        _bind_actor(
            payload,
            principal,
            fields=("operator", "approved_by"),
            default_actor=None,
        )
        if not payload.actor:
            payload.operator = "service"
        return api.approve_incident(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/reject")
    def reject_incident(
        incident_id: str,
        payload: RejectRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        _bind_actor(
            payload,
            principal,
            fields=("operator", "approved_by"),
            default_actor=None,
        )
        if not payload.actor:
            payload.operator = "service"
        return api.reject_incident(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/resolve")
    def resolve_incident(
        incident_id: str,
        payload: ResolveRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        _bind_actor(payload, principal, default_actor="service")
        return api.resolve_incident(incident_id, payload)

    @router.get("/api/v1/incidents/{incident_id}/timeline")
    def timeline(
        incident_id: str,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        _get_scoped_incident(principal, api, incident_id)
        return api.get_timeline(incident_id)

    @router.post("/api/v1/incidents/{incident_id}/guidance")
    def provide_triage_guidance(
        incident_id: str,
        payload: TriageGuidanceRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        _bind_actor(payload, principal, fields=("operator",), default_actor="service")
        return api.provide_triage_guidance(incident_id, payload)

    @router.get("/api/v1/incidents/{incident_id}/approvals")
    def approvals(
        incident_id: str,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        _get_scoped_incident(principal, api, incident_id)
        return api.get_approvals(incident_id)

    @router.patch("/api/v1/incidents/{incident_id}/dsh-pi/permission-mode")
    def set_dsh_pi_permission_mode(
        incident_id: str,
        payload: DshPiPermissionModeRequest,
        request: Request,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.set_dsh_pi_permission_mode(
            incident_id,
            payload.permission_mode,
            actor=principal.username,
            request_id=_request_id(request),
        )

    @router.get("/api/v1/incidents/{incident_id}/dsh-pi/permission-requests")
    def list_dsh_pi_permission_requests(
        incident_id: str,
        status: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        _get_scoped_incident(principal, api, incident_id)
        return api.list_dsh_pi_permission_requests(
            incident_id, status=status, limit=limit, offset=offset
        )

    @router.get(
        "/api/v1/incidents/{incident_id}/dsh-pi/permission-requests/{request_id}"
    )
    def get_dsh_pi_permission_request(
        incident_id: str,
        request_id: str,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        _get_scoped_incident(principal, api, incident_id)
        return api.get_dsh_pi_permission_request(incident_id, request_id)

    @router.post("/api/v1/incidents/{incident_id}/dsh-pi/permission-requests")
    def create_dsh_pi_permission_request(
        incident_id: str,
        payload: DshPiPermissionRequestCreate,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.create_dsh_pi_permission_request(
            incident_id,
            request_id=payload.request_id,
            session_id=payload.session_id,
            tool_name=payload.tool_name,
            call_id=payload.call_id,
            reason=payload.reason,
            ttl_seconds=payload.ttl_seconds,
            actor=principal.username,
        )

    @router.post(
        "/api/v1/incidents/{incident_id}/dsh-pi/permission-requests/{request_id}/decision"
    )
    def decide_dsh_pi_permission_request(
        incident_id: str,
        request_id: str,
        payload: DshPiPermissionDecisionRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.decide_dsh_pi_permission_request(
            incident_id,
            request_id,
            decision=payload.decision,
            actor=principal.username,
        )

    # ---------------------------------------------------------------- workflow/service endpoints

    @router.post("/api/v1/incidents/{incident_id}/transition")
    def transition_incident(
        incident_id: str,
        payload: TransitionRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        _bind_actor(payload, principal, system_default=True, default_actor=None)
        return api.transition_incident(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/execution")
    def record_execution(
        incident_id: str,
        payload: ExecutionReport,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        _bind_actor(payload, principal, system_default=True, default_actor=None)
        return api.record_execution(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/health-check")
    def record_health_check(
        incident_id: str,
        payload: HealthCheckReport,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        _bind_actor(payload, principal, system_default=True, default_actor=None)
        return api.record_health_check(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/ai-diagnosis")
    def record_ai_diagnosis(
        incident_id: str,
        payload: dict[str, Any],
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.record_ai_diagnosis(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/approval-requests")
    def create_approval_request(
        incident_id: str,
        payload: ApprovalCreateRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.create_approval_request(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/approval-actions")
    def bind_notification_action(
        incident_id: str,
        payload: BindNotificationActionRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.bind_notification_action(incident_id, payload)

    @router.post("/api/v1/incidents/{incident_id}/feishu-thread")
    def bind_feishu_thread(
        incident_id: str,
        payload: FeishuThreadBindRequest,
        request: Request,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        if principal.auth_method != "service_token":
            raise ApiError("FORBIDDEN", "Service token is required")
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        settings = request.app.state.settings
        approval_chat = str(settings.feishu_approval_chat_id or "").strip()
        allowed_chats = {
            str(item or "").strip()
            for item in settings.feishu_allowed_chat_ids
            if str(item or "").strip()
        }
        chat_id = payload.chat_id
        message_id = payload.message_id
        if not approval_chat:
            raise ApiError("FORBIDDEN", "Feishu approval chat is not configured")
        if chat_id != approval_chat:
            raise ApiError("FORBIDDEN", "Feishu chat is not the configured approval chat")
        if chat_id not in allowed_chats:
            raise ApiError("FORBIDDEN", "Feishu chat is not allowlisted")

        session = api.session
        existing = session.get(FeishuMessageReceipt, message_id)
        if existing is not None:
            return _feishu_thread_binding_response(
                existing,
                incident_id=incident_id,
                chat_id=chat_id,
                duplicate=True,
            )
        receipt = FeishuMessageReceipt(
            message_id=message_id,
            event_id=None,
            chat_id=chat_id,
            sender_open_id=None,
            incident_id=incident_id,
            created_at=utcnow(),
        )
        try:
            session.add(receipt)
            session.commit()
        except IntegrityError:
            session.rollback()
            existing = session.get(FeishuMessageReceipt, message_id)
            if existing is None:
                raise ApiError(
                    "CONFLICT",
                    "Feishu message binding conflicted; retry the request",
                )
            return _feishu_thread_binding_response(
                existing,
                incident_id=incident_id,
                chat_id=chat_id,
                duplicate=True,
            )
        return {
            "ok": True,
            "incident_id": incident_id,
            "chat_id": chat_id,
            "message_id": message_id,
            "duplicate": False,
            "idempotent": False,
        }

    return router
