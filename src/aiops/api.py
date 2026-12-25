"""FastAPI application for the Unified AIOps Incident API."""

from __future__ import annotations

import json
import logging
import os
import threading
from datetime import datetime
from pathlib import Path
from typing import Any, Generator

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import (
    FileResponse,
    HTMLResponse,
    JSONResponse,
    PlainTextResponse,
    RedirectResponse,
    Response,
    StreamingResponse,
)
from fastapi.staticfiles import StaticFiles
from jsonschema import Draft202012Validator
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .action_wrapper.registry import ActionRegistry, build_default_registry
from .approvals.callback import normalize_callback_payload
from .automation import RolloutService, SchedulerService
from .catalog import CatalogService
from .changes import ChangeService
from .config import REPO_ROOT, Settings
from .db import Base, create_db_engine, create_session_factory, ensure_sqlite_compatibility
from .errors import ApiError, error_payload
from .feishu import (
    FeishuClient,
    FeishuError,
    FeishuNotConfigured,
    FeishuVerificationError,
    handle_feishu_card_action,
    handle_feishu_message,
    parse_feishu_event,
)
from .identity import (
    SESSION_COOKIE_NAME,
    Principal,
    UserService,
    ensure_admin_account,
    require_role,
)
from .ingest import normalize_webhook
from .jobs import JobService
from .knowledge import KnowledgeService
from .machine_config import load_machine_registry
from .machines import MachineService
from .maintenance import MaintenanceWindowService
from .metrics import Metrics
from .platform_audit import list_platform_events
from .passwords import PasswordHashError, validate_password_hash
from .schemas import (
    AdminLoginRequest,
    AckRequest,
    ApprovalCreateRequest,
    ApproveRequest,
    BatchRolloutCreate,
    BindNotificationActionRequest,
    BreakGlassCreate,
    ChangeRecordCreate,
    ExecutionReport,
    HealthCheckReport,
    IncidentCreate,
    JobCancelRequest,
    JobClaimRequest,
    JobCompleteRequest,
    JobCreate,
    JobFailRequest,
    JobHeartbeatRequest,
    JobLogCreate,
    KnowledgeEntryCreate,
    MachineCreate,
    MachineUpdate,
    MaintenanceWindowCreate,
    ScheduledOpCreate,
    SecretReferenceCreate,
    RejectRequest,
    ResolveRequest,
    TokenCreate,
    TriageGuidanceRequest,
    TransitionRequest,
    UserCreate,
    UserUpdate,
)
from .security import (
    constant_time_equal,
    isoformat_z,
    new_request_id,
    parse_datetime,
    verify_callback_signature,
)
from .service import IncidentService
from .secrets import BreakGlassService, SecretReferenceService
from .stream import StreamService
from .watchdog import WatchdogService

logger = logging.getLogger("aiops.api")


def _request_id(request: Request) -> str:
    existing = getattr(request.state, "request_id", None)
    if existing:
        return str(existing)
    return new_request_id()


def _extract_bearer(authorization: str | None, x_api_key: str | None = None) -> str | None:
    if x_api_key and x_api_key.strip():
        return x_api_key.strip()
    if authorization:
        text_value = authorization.strip()
        if text_value.lower().startswith("bearer "):
            return text_value[7:].strip() or None
    return None


def _auth_error(request_id: str) -> JSONResponse:
    body = error_payload("UNAUTHENTICATED", "Missing or invalid API token", request_id)
    return JSONResponse(
        status_code=401,
        content=body,
        headers={"WWW-Authenticate": "Bearer"},
    )


def _request_is_https(request: Request) -> bool:
    forwarded = request.headers.get("x-forwarded-proto", "")
    first = forwarded.split(",", 1)[0].strip().lower()
    return request.url.scheme == "https" or first == "https"


def _bind_actor(
    payload: Any,
    principal: Principal,
    *,
    fields: tuple[str, ...] = ("operator",),
    set_fields: tuple[str, ...] = ("operator",),
    system_default: bool = False,
    default_actor: str | None = "service",
) -> None:
    """Bind request actor fields to the authenticated user principal.

    The legacy deployment/service token keeps the existing workflow behaviour
    where StackStorm and callbacks may supply an explicit operator label. User
    tokens are authoritative: matching payload actors are accepted, anything
    else is rejected, and omitted actors are filled from the token identity.
    """

    if principal.auth_method in {"user_token", "admin_session"}:
        for field in fields:
            value = getattr(payload, field, None)
            if value is None:
                continue
            allowed_system = system_default and value == "system"
            if value != principal.username and not allowed_system:
                raise ApiError(
                    "FORBIDDEN",
                    f"{field} must match the authenticated user",
                    details={"authenticated_user": principal.username},
                )
        for field in set_fields:
            if hasattr(payload, field):
                setattr(payload, field, principal.username)
        return
    if default_actor is not None:
        for field in set_fields:
            if hasattr(payload, field) and getattr(payload, field, None) is None:
                setattr(payload, field, default_actor)


def _machine_scope(principal: Principal) -> frozenset[str] | None:
    """Return a restricted machine set; admins/service tokens are global."""

    if principal.role == "admin" or principal.auth_method == "service_token":
        return None
    if not principal.machine_scope:
        return None
    return frozenset(principal.machine_scope)


def _require_machine_access(principal: Principal, machine_id: str) -> None:
    scope = _machine_scope(principal)
    if scope is not None and machine_id not in scope:
        raise ApiError(
            "FORBIDDEN",
            "Machine is outside the user's machine scope",
            details={"machine_id": machine_id},
        )


def _get_scoped_incident(
    principal: Principal, api: IncidentService, incident_id: str
) -> dict[str, Any]:
    incident = api.get_incident(incident_id)
    scope = _machine_scope(principal)
    if scope is not None and incident.get("machine_id") not in scope:
        raise ApiError(
            "FORBIDDEN",
            "Incident is outside the user's machine scope",
            details={"incident_id": incident_id},
        )
    return incident


def create_app(
    settings: Settings | None = None,
    *,
    registry: ActionRegistry | None = None,
    stackstorm_transport: Any | None = None,
    init_db: bool | None = None,
) -> FastAPI:
    config = settings or Settings.from_env()
    engine = create_db_engine(config.database_url)
    session_factory = create_session_factory(engine)
    if init_db is None:
        init_db = os.environ.get("AIOPS_SKIP_CREATE_ALL") != "1"
    if init_db:
        Base.metadata.create_all(engine)
        ensure_sqlite_compatibility(engine)
    if config.admin_password_hash or config.admin_username:
        if not config.admin_username or not config.admin_password_hash:
            raise RuntimeError(
                "AIOPS_ADMIN_USERNAME and AIOPS_ADMIN_PASSWORD_HASH must be set together"
            )
        try:
            validate_password_hash(config.admin_password_hash)
        except PasswordHashError as exc:
            raise RuntimeError(
                "AIOPS_ADMIN_PASSWORD_HASH must be a valid scrypt password hash"
            ) from exc
        admin_session = session_factory()
        try:
            ensure_admin_account(
                admin_session,
                username=config.admin_username,
                password_hash=config.admin_password_hash,
                display_name=config.admin_display_name,
            )
        except (ValueError, ApiError) as exc:
            raise RuntimeError(f"Invalid administrator bootstrap configuration: {exc}") from exc
        finally:
            admin_session.close()
    if config.machine_registry:
        registry_config = load_machine_registry(config.machine_registry)
        sync_session = session_factory()
        try:
            MachineService(
                sync_session,
                offline_seconds=config.machine_offline_seconds,
            ).sync_registry(registry_config)
        finally:
            sync_session.close()
    metrics = Metrics()
    app = FastAPI(
        title="Unified AIOps Platform — Incident API",
        version=__version__,
        description="Incident lifecycle, deduplication, timeline, approvals, audit, and callbacks.",
    )
    app.state.settings = config
    app.state.engine = engine
    app.state.session_factory = session_factory
    app.state.metrics = metrics
    app.state.registry = registry
    app.state.stackstorm_transport = stackstorm_transport
    app.state.feishu_client = None

    @app.middleware("http")
    async def request_context(request: Request, call_next):  # type: ignore[no-untyped-def]
        supplied_id = request.headers.get("X-Request-ID", "").strip()
        request_id = (
            supplied_id[:128]
            if supplied_id and all(32 <= ord(char) < 127 for char in supplied_id)
            else new_request_id()
        )
        request.state.request_id = request_id
        content_length = request.headers.get("content-length")
        if content_length:
            try:
                declared = int(content_length)
            except ValueError:
                declared = 0
            if declared > config.max_request_bytes:
                return JSONResponse(
                    status_code=413,
                    content=error_payload(
                        "REQUEST_TOO_LARGE",
                        "Request body exceeds configured limit",
                        request_id,
                        details={"max_bytes": config.max_request_bytes},
                    ),
                    headers={"X-Request-ID": request_id},
                )
        try:
            response = await call_next(request)
        except ApiError:
            raise
        response.headers["X-Request-ID"] = request_id
        return response

    @app.exception_handler(ApiError)
    async def api_error_handler(request: Request, exc: ApiError) -> JSONResponse:
        request_id = _request_id(request)
        headers = {"X-Request-ID": request_id}
        if exc.code in {"UNAUTHENTICATED", "FORBIDDEN_ACTION"}:
            headers["WWW-Authenticate"] = "Bearer"
        return JSONResponse(
            status_code=exc.status_code,
            content=exc.payload(request_id),
            headers=headers,
        )

    @app.exception_handler(RequestValidationError)
    async def validation_error_handler(
        request: Request, exc: RequestValidationError
    ) -> JSONResponse:
        request_id = _request_id(request)
        details = [
            {
                "path": ".".join(str(part) for part in error.get("loc", ())),
                "reason": str(error.get("msg", "invalid"))[:300],
                "type": str(error.get("type", "value_error"))[:100],
            }
            for error in exc.errors()[:20]
        ]
        return JSONResponse(
            status_code=422,
            content=error_payload(
                "VALIDATION_ERROR",
                "Request validation failed",
                request_id,
                details={"errors": details},
            ),
            headers={"X-Request-ID": request_id},
        )

    @app.exception_handler(StarletteHTTPException)
    async def http_error_handler(
        request: Request, exc: StarletteHTTPException
    ) -> JSONResponse:
        request_id = _request_id(request)
        code = {
            404: "NOT_FOUND",
            405: "METHOD_NOT_ALLOWED",
            413: "REQUEST_TOO_LARGE",
        }.get(exc.status_code, "BAD_REQUEST" if exc.status_code < 500 else "INTERNAL_ERROR")
        message = str(exc.detail) if exc.detail else "Request failed"
        return JSONResponse(
            status_code=exc.status_code,
            content=error_payload(code, message, request_id),
            headers={"X-Request-ID": request_id},
        )

    @app.exception_handler(Exception)
    async def unhandled_error_handler(request: Request, exc: Exception) -> JSONResponse:
        request_id = _request_id(request)
        logger.error(
            "unhandled_api_error request_id=%s error_type=%s",
            request_id,
            type(exc).__name__,
        )
        return JSONResponse(
            status_code=500,
            content=error_payload(
                "INTERNAL_ERROR", "Internal server error", request_id
            ),
            headers={"X-Request-ID": request_id},
        )

    def authenticate(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> Principal:
        config: Settings = request.app.state.settings
        expected = config.api_token
        provided = _extract_bearer(authorization, x_api_key)
        if expected and provided and constant_time_equal(provided, expected):
            principal = Principal(
                username="service",
                role="admin",
                auth_method="service_token",
                display_name="deployment service token",
            )
            request.state.principal = principal
            return principal
        if provided:
            session: Session = request.app.state.session_factory()
            try:
                principal = UserService(session).authenticate_token(provided)
                if principal is not None:
                    session.commit()
                    request.state.principal = principal
                    return principal
                session.rollback()
            finally:
                session.close()
            if not expected:
                raise ApiError(
                    "AUTH_NOT_CONFIGURED",
                    "Incident API authentication token is not configured",
                )
            raise ApiError("UNAUTHENTICATED", "Missing or invalid API token")
        cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
        if (
            cookie_token
            and config.admin_username
            and config.admin_password_hash
        ):
            session = request.app.state.session_factory()
            try:
                principal = UserService(session).authenticate_session(
                    cookie_token,
                    required_username=config.admin_username,
                )
                if principal is not None:
                    request.state.principal = principal
                    return principal
            finally:
                session.close()
        if not expected:
            raise ApiError(
                "AUTH_NOT_CONFIGURED",
                "Incident API authentication token is not configured",
            )
        raise ApiError("UNAUTHENTICATED", "Missing or invalid API token")

    def require_webhook_auth(
        request: Request,
        authorization: str | None = Header(default=None),
        x_aiops_webhook_token: str | None = Header(default=None, alias="X-AIOPS-Webhook-Token"),
        x_webhook_token: str | None = Header(default=None, alias="X-Webhook-Token"),
    ) -> None:
        expected = request.app.state.settings.effective_webhook_token
        if not expected:
            raise ApiError(
                "AUTH_NOT_CONFIGURED",
                "Webhook authentication token is not configured",
            )
        provided = x_aiops_webhook_token or x_webhook_token or _extract_bearer(authorization)
        if not constant_time_equal(provided, expected):
            raise ApiError("UNAUTHENTICATED", "Missing or invalid webhook token")

    def get_service(request: Request) -> Generator[IncidentService, None, None]:
        session: Session = request.app.state.session_factory()
        service = IncidentService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
            registry=request.app.state.registry,
            stackstorm_transport=request.app.state.stackstorm_transport,
        )
        try:
            yield service
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_session(request: Request) -> Generator[Session, None, None]:
        session: Session = request.app.state.session_factory()
        try:
            yield session
        except Exception:
            session.rollback()
            raise
        finally:
            session.close()

    def get_machine_service(
        request: Request,
        session: Session = Depends(get_session),
    ) -> MachineService:
        return MachineService(
            session,
            offline_seconds=request.app.state.settings.machine_offline_seconds,
        )

    def get_job_service(
        request: Request,
        session: Session = Depends(get_session),
    ) -> JobService:
        return JobService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        )

    # ---------------------------------------------------------------- health/metrics

    @app.get("/health")
    def health(request: Request) -> JSONResponse:
        database_status = "ok"
        try:
            with request.app.state.engine.connect() as connection:
                connection.execute(text("SELECT 1"))
        except Exception:
            database_status = "error"
        healthy = database_status == "ok"
        return JSONResponse(
            status_code=200 if healthy else 503,
            content={
                "status": "ok" if healthy else "degraded",
                "service": "aiops-incident-api",
                "version": __version__,
                "database": database_status,
            },
        )

    @app.get("/metrics")
    def metrics_endpoint(request: Request) -> PlainTextResponse:
        return PlainTextResponse(
            request.app.state.metrics.render(),
            media_type="text/plain; version=0.0.4; charset=utf-8",
        )

    @app.get("/", include_in_schema=False)
    def root() -> RedirectResponse:
        return RedirectResponse(url="/dashboard/", status_code=307)

    # ---------------------------------------------------------------- incidents

    @app.post("/api/v1/incidents")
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

    @app.get("/api/v1/incidents")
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

    @app.get("/api/v1/incidents/{incident_id}")
    def get_incident(
        incident_id: str,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return _get_scoped_incident(principal, api, incident_id)

    @app.post("/api/v1/incidents/{incident_id}/ack")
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

    @app.post("/api/v1/incidents/{incident_id}/approve")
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

    @app.post("/api/v1/incidents/{incident_id}/reject")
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

    @app.post("/api/v1/incidents/{incident_id}/resolve")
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

    @app.get("/api/v1/incidents/{incident_id}/timeline")
    def timeline(
        incident_id: str,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        _get_scoped_incident(principal, api, incident_id)
        return api.get_timeline(incident_id)

    @app.post("/api/v1/incidents/{incident_id}/guidance")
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

    @app.get("/api/v1/incidents/{incident_id}/approvals")
    def approvals(
        incident_id: str,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        _get_scoped_incident(principal, api, incident_id)
        return api.get_approvals(incident_id)

    # ---------------------------------------------------------------- workflow/service endpoints

    @app.post("/api/v1/incidents/{incident_id}/transition")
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

    @app.post("/api/v1/incidents/{incident_id}/execution")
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

    @app.post("/api/v1/incidents/{incident_id}/health-check")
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

    @app.post("/api/v1/incidents/{incident_id}/ai-diagnosis")
    def record_ai_diagnosis(
        incident_id: str,
        payload: dict[str, Any],
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.record_ai_diagnosis(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/approval-requests")
    def create_approval_request(
        incident_id: str,
        payload: ApprovalCreateRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.create_approval_request(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/approval-actions")
    def bind_notification_action(
        incident_id: str,
        payload: BindNotificationActionRequest,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        return api.bind_notification_action(incident_id, payload)

    # ---------------------------------------------------------------- identity/users

    @app.post("/api/v1/auth/login")
    def admin_login(
        payload: AdminLoginRequest,
        request: Request,
        response: Response,
    ) -> dict[str, Any]:
        config: Settings = request.app.state.settings
        if not config.admin_username or not config.admin_password_hash:
            raise ApiError(
                "AUTH_NOT_CONFIGURED",
                "Dashboard administrator login is not configured",
            )
        session: Session = request.app.state.session_factory()
        try:
            result = UserService(session).login_admin(
                username=payload.username,
                password=payload.password,
                required_username=config.admin_username,
                ttl_seconds=config.session_ttl_seconds,
                request_id=_request_id(request),
            )
        finally:
            session.close()
        response.set_cookie(
            key=SESSION_COOKIE_NAME,
            value=result["session_token"],
            max_age=config.session_ttl_seconds,
            path="/",
            httponly=True,
            samesite="lax",
            secure=_request_is_https(request),
        )
        response.headers["Cache-Control"] = "no-store"
        body = result["principal"].to_dict()
        body["expires_at"] = isoformat_z(result["expires_at"])
        return body

    @app.post("/api/v1/auth/logout")
    def admin_logout(request: Request, response: Response) -> dict[str, Any]:
        cookie_token = request.cookies.get(SESSION_COOKIE_NAME)
        if cookie_token:
            session: Session = request.app.state.session_factory()
            try:
                UserService(session).revoke_session(
                    cookie_token, request_id=_request_id(request)
                )
            finally:
                session.close()
        response.delete_cookie(
            key=SESSION_COOKIE_NAME,
            path="/",
            httponly=True,
            samesite="lax",
            secure=_request_is_https(request),
        )
        response.headers["Cache-Control"] = "no-store"
        return {"ok": True}

    @app.get("/api/v1/auth/whoami")
    def whoami(
        response: Response,
        principal: Principal = Depends(authenticate),
    ) -> dict[str, Any]:
        response.headers["Cache-Control"] = "no-store"
        return principal.to_dict()

    @app.post("/api/v1/users")
    def create_user(
        payload: UserCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).create_user(
            username=payload.username,
            display_name=payload.display_name,
            role=payload.role,
            active=payload.active,
            machine_scope=payload.machine_scope,
            actor=principal,
            request_id=_request_id(request),
        )

    @app.get("/api/v1/users")
    def list_users(
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).list_users()

    @app.get("/api/v1/users/{user_id}")
    def get_user(
        user_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).get_user(user_id)

    @app.patch("/api/v1/users/{user_id}")
    def update_user(
        user_id: str,
        payload: UserUpdate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        fields = payload.model_fields_set
        return UserService(session).update_user(
            user_id,
            display_name=payload.display_name if "display_name" in fields else None,
            role=payload.role if "role" in fields else None,
            active=payload.active if "active" in fields else None,
            machine_scope=payload.machine_scope if "machine_scope" in fields else None,
            actor=principal,
            request_id=_request_id(request),
        )

    @app.get("/api/v1/users/{user_id}/tokens")
    def list_user_tokens(
        user_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).list_tokens(user_id)

    @app.post("/api/v1/users/{user_id}/tokens")
    def create_user_token(
        user_id: str,
        payload: TokenCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).create_token(
            user_id,
            label=payload.label,
            expires_at=payload.expires_at,
            actor=principal,
            request_id=_request_id(request),
        )

    @app.delete("/api/v1/users/{user_id}/tokens/{token_id}")
    def revoke_user_token(
        user_id: str,
        token_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return UserService(session).revoke_token(
            user_id,
            token_id,
            actor=principal,
            request_id=_request_id(request),
        )

    # ---------------------------------------------------------------- machines

    @app.get("/api/v1/machines")
    def list_machines(
        enabled: bool | None = Query(default=None),
        transport: str | None = Query(default=None),
        environment: str | None = Query(default=None),
        tag: str | None = Query(default=None),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        result = machines.list_machines(
            enabled=enabled,
            transport=transport,
            environment=environment,
            tag=tag,
        )
        scope = _machine_scope(principal)
        if scope is not None:
            items = [
                item for item in result["items"] if item["machine_id"] in scope
            ]
            result["items"] = items
            result["machines"] = items
            result["total"] = len(items)
        return result

    @app.get("/api/v1/machines/{machine_id}")
    def get_machine(
        machine_id: str,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_machine(machine_id)

    @app.post("/api/v1/machines")
    def create_machine(
        payload: MachineCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return machines.create_machine(
            machine_id=payload.machine_id,
            name=payload.name,
            address=payload.address,
            transport=payload.transport,
            environment=payload.environment,
            tags=payload.tags,
            aliases=payload.aliases,
            enabled=payload.enabled,
            description=payload.description,
            ssh_user=payload.ssh_user,
            ssh_port=payload.ssh_port,
            ssh_key_env=payload.ssh_key_env,
            manifest_path=payload.manifest_path,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @app.patch("/api/v1/machines/{machine_id}")
    def update_machine(
        machine_id: str,
        payload: MachineUpdate,
        request: Request,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        fields = payload.model_fields_set
        return machines.update_machine(
            machine_id,
            name=payload.name if "name" in fields else None,
            description=payload.description if "description" in fields else None,
            enabled=payload.enabled if "enabled" in fields else None,
            environment=payload.environment if "environment" in fields else None,
            tags=payload.tags if "tags" in fields else None,
            aliases=payload.aliases if "aliases" in fields else None,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @app.post("/api/v1/machines/{machine_id}/heartbeat")
    def machine_heartbeat(
        machine_id: str,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _require_machine_access(principal, machine_id)
        return machines.heartbeat(machine_id)

    @app.post("/api/v1/machines/{machine_id}/inventory")
    def report_machine_inventory(
        machine_id: str,
        payload: dict[str, Any],
        request: Request,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _require_machine_access(principal, machine_id)
        return machines.record_inventory(
            machine_id,
            payload,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
            max_bytes=request.app.state.settings.max_request_bytes,
        )

    @app.get("/api/v1/machines/{machine_id}/inventory")
    def get_machine_inventory(
        machine_id: str,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_inventory(machine_id)

    @app.get("/api/v1/machines/{machine_id}/inventory/history")
    def machine_inventory_history(
        machine_id: str,
        limit: int = Query(default=50, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_history(
            machine_id, limit=limit, offset=offset
        )

    @app.get("/api/v1/machines/{machine_id}/inventory/snapshots")
    def machine_inventory_snapshots(
        machine_id: str,
        limit: int = Query(default=20, ge=1, le=100),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_inventory_snapshots(
            machine_id, limit=limit, offset=offset
        )

    @app.get("/api/v1/machines/{machine_id}/inventory/snapshots/{snapshot_id}")
    def machine_inventory_snapshot_detail(
        machine_id: str,
        snapshot_id: int,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_inventory_snapshot(machine_id, snapshot_id)

    @app.get("/api/v1/machines/{machine_id}/inventory/diff")
    def machine_inventory_diff(
        machine_id: str,
        from_snapshot_id: int | None = Query(default=None, ge=1),
        to_snapshot_id: int | None = Query(default=None, ge=1),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.get_inventory_diff(
            machine_id,
            from_snapshot_id=from_snapshot_id,
            to_snapshot_id=to_snapshot_id,
        )

    @app.get("/api/v1/machines/{machine_id}/scripts")
    def list_machine_scripts(
        machine_id: str,
        status: str | None = Query(default=None),
        policy_category: str | None = Query(default=None),
        q: str | None = Query(default=None),
        limit: int = Query(default=200, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_machine_scripts(
            machine_id,
            status=status,
            policy_category=policy_category,
            q=q,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/v1/machines/{machine_id}/actions")
    def list_machine_actions(
        machine_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        machines: MachineService = Depends(get_machine_service),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return machines.list_machine_actions(
            machine_id,
            request.app.state.settings,
        )

    # ---------------------------------------------------------------- jobs

    @app.post("/api/v1/jobs")
    def create_job(
        payload: JobCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> JSONResponse:
        require_role(principal, "operator")
        _bind_actor(
            payload,
            principal,
            fields=("requested_by",),
            set_fields=("requested_by",),
            default_actor=None,
        )
        if not payload.requested_by:
            payload.requested_by = principal.username
        registry = request.app.state.registry or build_default_registry(
            request.app.state.settings
        )
        definition = registry.get(payload.action)
        if definition is None:
            raise ApiError("UNKNOWN_ACTION_ID", f"Action is not registered: {payload.action}")
        validator = Draft202012Validator(definition.schema)
        if not validator.is_valid(payload.params):
            raise ApiError(
                "VALIDATION_ERROR",
                "Job params do not match the registered Action schema",
            )
        if payload.machine_id:
            _require_machine_access(principal, payload.machine_id)
        if payload.incident_id:
            incident = IncidentService(
                jobs.session,
                request.app.state.settings,
                metrics=request.app.state.metrics,
                registry=request.app.state.registry,
            ).get_incident(payload.incident_id)
            scope = _machine_scope(principal)
            if scope is not None and incident.get("machine_id") not in scope:
                raise ApiError(
                    "FORBIDDEN",
                    "Incident is outside the user's machine scope",
                    details={"incident_id": payload.incident_id},
                )
        job = jobs.create_job(
            action=payload.action,
            target=payload.target,
            params=payload.params,
            incident_id=payload.incident_id,
            machine_id=payload.machine_id,
            source="manual",
            requested_by=payload.requested_by or principal.username,
            risk_level=payload.risk_level,
            idempotency_key=payload.idempotency_key,
            lease_seconds=payload.lease_seconds,
            max_attempts=payload.max_attempts,
        )
        jobs.session.commit()
        return JSONResponse(status_code=201, content=job)

    @app.get("/api/v1/jobs")
    def list_jobs(
        principal: Principal = Depends(authenticate),
        status: str | None = Query(default=None),
        incident_id: str | None = Query(default=None),
        machine_id: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        if machine_id:
            _require_machine_access(principal, machine_id)
        result = jobs.list_jobs(
            status=status,
            incident_id=incident_id,
            machine_id=machine_id,
            limit=limit,
            offset=offset,
        )
        scope = _machine_scope(principal)
        if scope is not None:
            result["items"] = [
                item
                for item in result["items"]
                if item.get("machine_id") is None or item.get("machine_id") in scope
            ]
        return result

    @app.get("/api/v1/jobs/{job_id}")
    def get_job(
        job_id: str,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        job = jobs.get_job(job_id)
        scope = _machine_scope(principal)
        if (
            scope is not None
            and job.get("machine_id") is not None
            and job.get("machine_id") not in scope
        ):
            raise ApiError("FORBIDDEN", "Job is outside the user's machine scope")
        return job

    @app.post("/api/v1/machines/{machine_id}/jobs/claim")
    def claim_machine_job(
        machine_id: str,
        payload: JobClaimRequest | None = None,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _require_machine_access(principal, machine_id)
        return jobs.claim_job(machine_id, request=payload)

    @app.post("/api/v1/jobs/{job_id}/heartbeat")
    def heartbeat_job(
        job_id: str,
        payload: JobHeartbeatRequest,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        job = jobs.get_job(job_id)
        if job.get("machine_id"):
            _require_machine_access(principal, job["machine_id"])
        return jobs.heartbeat_job(job_id, payload)

    @app.post("/api/v1/jobs/{job_id}/complete")
    def complete_job(
        job_id: str,
        payload: JobCompleteRequest,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        job = jobs.get_job(job_id)
        if job.get("machine_id"):
            _require_machine_access(principal, job["machine_id"])
        return jobs.complete_job(job_id, payload)

    @app.post("/api/v1/jobs/{job_id}/fail")
    def fail_job(
        job_id: str,
        payload: JobFailRequest,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        job = jobs.get_job(job_id)
        if job.get("machine_id"):
            _require_machine_access(principal, job["machine_id"])
        return jobs.fail_job(job_id, payload)

    @app.post("/api/v1/jobs/{job_id}/cancel")
    def cancel_job(
        job_id: str,
        payload: JobCancelRequest | None = None,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        job = jobs.get_job(job_id)
        if job.get("machine_id"):
            _require_machine_access(principal, job["machine_id"])
        return jobs.cancel_job(job_id, payload.reason if payload else None)

    @app.get("/api/v1/jobs/{job_id}/logs")
    def list_job_logs(
        job_id: str,
        principal: Principal = Depends(authenticate),
        after_id: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=500),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        job = jobs.get_job(job_id)
        if job.get("machine_id"):
            _require_machine_access(principal, job["machine_id"])
        return jobs.list_logs(job_id, after_id=after_id, limit=limit)

    @app.post("/api/v1/jobs/{job_id}/logs")
    def append_job_log(
        job_id: str,
        payload: JobLogCreate,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> JSONResponse:
        require_role(principal, "operator")
        job = jobs.get_job(job_id)
        if job.get("machine_id"):
            _require_machine_access(principal, job["machine_id"])
        log = jobs.append_job_log(job_id, payload)
        return JSONResponse(status_code=201, content=log)

    @app.get("/api/v1/incidents/{incident_id}/job-logs")
    def list_incident_job_logs(
        incident_id: str,
        principal: Principal = Depends(authenticate),
        after_id: int = Query(default=0, ge=0),
        limit: int = Query(default=200, ge=1, le=500),
        api: IncidentService = Depends(get_service),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        _get_scoped_incident(principal, api, incident_id)
        return jobs.list_incident_logs(incident_id, after_id=after_id, limit=limit)

    @app.get("/api/v1/events/stream")
    async def events_stream(
        request: Request,
        principal: Principal = Depends(authenticate),
        last_event_id: str | None = Header(default=None, alias="Last-Event-ID"),
        since: datetime | None = Query(default=None),
        lookback_seconds: int = Query(default=30, ge=0, le=300),
        once: bool = Query(default=False),
        poll_seconds: float = Query(default=1.0, ge=0.05, le=10),
        max_seconds: float | None = Query(default=None, ge=0.1, le=120),
        limit: int = Query(default=200, ge=1, le=500),
        incident_id: str | None = Query(default=None),
        machine_id: str | None = Query(default=None),
    ) -> StreamingResponse:
        if machine_id:
            _require_machine_access(principal, machine_id)
        if incident_id:
            scope_session = request.app.state.session_factory()
            try:
                _get_scoped_incident(
                    principal,
                    IncidentService(
                        scope_session,
                        request.app.state.settings,
                        metrics=request.app.state.metrics,
                        registry=request.app.state.registry,
                    ),
                    incident_id,
                )
            finally:
                scope_session.close()
        effective_since = since
        if effective_since is None and last_event_id:
            try:
                effective_since = parse_datetime(last_event_id.strip())
            except ValueError:
                effective_since = None
        service = StreamService(request.app.state.session_factory)

        async def _generate():
            async for event in service.event_stream(
                since=effective_since,
                lookback_seconds=lookback_seconds,
                once=once,
                poll_seconds=poll_seconds,
                max_seconds=max_seconds,
                limit=limit,
                incident_id=incident_id,
                machine_id=machine_id,
                machine_scope=_machine_scope(principal),
            ):
                data = json.dumps(event, ensure_ascii=False, sort_keys=True)
                cursor = str(event.get("cursor") or "")
                yield f"id: {cursor}\nevent: {event['type']}\ndata: {data}\n\n"
            yield ": stream-end\n\n"

        return StreamingResponse(
            _generate(),
            media_type="text/event-stream",
            headers={
                "Cache-Control": "no-cache",
                "Connection": "keep-alive",
                "X-Accel-Buffering": "no",
            },
        )

    # ---------------------------------------------------------------- maintenance windows

    @app.post("/api/v1/maintenance-windows")
    def create_maintenance_window(
        payload: MaintenanceWindowCreate,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        if payload.machine_id:
            _require_machine_access(principal, payload.machine_id)
        window = MaintenanceWindowService(session).create_window(
            payload, actor=principal.username
        )
        return JSONResponse(status_code=201, content=window)

    @app.get("/api/v1/maintenance-windows")
    def list_maintenance_windows(
        principal: Principal = Depends(authenticate),
        active: bool = Query(default=False),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        result = MaintenanceWindowService(session).list_windows(
            active_only=active, limit=limit, offset=offset
        )
        scope = _machine_scope(principal)
        if scope is not None:
            result["items"] = [
                item
                for item in result["items"]
                if item.get("machine_id") is None or item.get("machine_id") in scope
            ]
        return result

    @app.delete("/api/v1/maintenance-windows/{window_id}")
    def delete_maintenance_window(
        window_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        return MaintenanceWindowService(session).deactivate_window(window_id)

    # ---------------------------------------------------------------- watchdog

    @app.post("/api/v1/watchdog/run")
    def run_watchdog(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        return WatchdogService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).run_once()

    # ---------------------------------------------------------------- asset/service catalog

    @app.get("/api/v1/catalog/assets")
    def catalog_assets(
        request: Request,
        principal: Principal = Depends(authenticate),
        limit: int = Query(default=200, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return CatalogService(
            session,
            offline_seconds=request.app.state.settings.machine_offline_seconds,
        ).list_assets(
            machine_ids=_machine_scope(principal),
            limit=limit,
            offset=offset,
        )

    @app.get("/api/v1/catalog/services")
    def catalog_services(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return CatalogService(
            session,
            offline_seconds=request.app.state.settings.machine_offline_seconds,
        ).list_services(machine_ids=_machine_scope(principal))

    @app.get("/api/v1/catalog/machines/{machine_id}/drift")
    def catalog_machine_drift(
        machine_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        from_snapshot_id: int | None = Query(default=None),
        to_snapshot_id: int | None = Query(default=None),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        _require_machine_access(principal, machine_id)
        return CatalogService(
            session,
            offline_seconds=request.app.state.settings.machine_offline_seconds,
        ).get_drift(
            machine_id,
            from_snapshot_id=from_snapshot_id,
            to_snapshot_id=to_snapshot_id,
        )

    # ---------------------------------------------------------------- audit

    # ---------------------------------------------------------------- schedules / rollouts

    @app.post("/api/v1/schedules")
    def create_schedule(
        payload: ScheduledOpCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        schedule = SchedulerService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
            registry=request.app.state.registry,
        ).create_schedule(payload, actor=principal.username)
        return JSONResponse(status_code=201, content=schedule)

    @app.get("/api/v1/schedules")
    def list_schedules(
        request: Request,
        principal: Principal = Depends(authenticate),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return SchedulerService(
            session, request.app.state.settings
        ).list_schedules(limit=limit, offset=offset)

    @app.delete("/api/v1/schedules/{schedule_id}")
    def disable_schedule(
        schedule_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        return SchedulerService(
            session, request.app.state.settings
        ).disable_schedule(schedule_id)

    @app.post("/api/v1/schedules/run-due")
    def run_due_schedules(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        return SchedulerService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
            registry=request.app.state.registry,
        ).run_due()

    @app.post("/api/v1/rollouts")
    def create_rollout(
        payload: BatchRolloutCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        rollout = RolloutService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
            registry=request.app.state.registry,
        ).create_rollout(payload, actor=principal.username)
        return JSONResponse(status_code=201, content=rollout)

    @app.get("/api/v1/rollouts/{rollout_id}")
    def get_rollout(
        rollout_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return RolloutService(
            session, request.app.state.settings
        ).get_rollout(rollout_id)

    @app.post("/api/v1/rollouts/{rollout_id}/advance")
    def advance_rollout(
        rollout_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        return RolloutService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
            registry=request.app.state.registry,
        ).advance_rollout(rollout_id)

    @app.post("/api/v1/rollouts/{rollout_id}/cancel")
    def cancel_rollout(
        rollout_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        return RolloutService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
            registry=request.app.state.registry,
        ).cancel_rollout(rollout_id)

    # ---------------------------------------------------------------- change tracking

    @app.post("/api/v1/changes")
    def create_change(
        payload: ChangeRecordCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        if payload.machine_id:
            _require_machine_access(principal, payload.machine_id)
        record = ChangeService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).create_change(payload, actor=principal.username)
        return JSONResponse(status_code=201, content=record)

    @app.get("/api/v1/changes")
    def list_changes(
        request: Request,
        principal: Principal = Depends(authenticate),
        machine_id: str | None = Query(default=None),
        service: str | None = Query(default=None),
        source: str | None = Query(default=None),
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        if machine_id:
            _require_machine_access(principal, machine_id)
        result = ChangeService(
            session, request.app.state.settings
        ).list_changes(
            machine_id=machine_id,
            service=service,
            source=source,
            from_time=from_time,
            to_time=to_time,
            limit=limit,
            offset=offset,
        )
        scope = _machine_scope(principal)
        if scope is not None:
            result["items"] = [
                item
                for item in result["items"]
                if item.get("machine_id") is None or item.get("machine_id") in scope
            ]
        return result

    @app.get("/api/v1/incidents/{incident_id}/changes")
    def incident_related_changes(
        incident_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        window_minutes: int = Query(default=30, ge=1, le=1440),
        api: IncidentService = Depends(get_service),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        _get_scoped_incident(principal, api, incident_id)
        return ChangeService(
            session, request.app.state.settings
        ).related_changes(incident_id, window_minutes=window_minutes)

    # ---------------------------------------------------------------- knowledge & postmortems

    @app.post("/api/v1/knowledge")
    def create_knowledge_entry(
        payload: KnowledgeEntryCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        entry = KnowledgeService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).create_entry(payload, actor=principal.username)
        return JSONResponse(status_code=201, content=entry)

    @app.get("/api/v1/knowledge")
    def list_knowledge_entries(
        request: Request,
        principal: Principal = Depends(authenticate),
        service: str | None = Query(default=None),
        alert_name: str | None = Query(default=None),
        status: str | None = Query(default=None),
        kind: str | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return KnowledgeService(
            session, request.app.state.settings
        ).list_entries(
            service=service,
            alert_name=alert_name,
            status=status,
            kind=kind,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/v1/knowledge/{entry_id}")
    def get_knowledge_entry(
        entry_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return KnowledgeService(
            session, request.app.state.settings
        ).get_entry(entry_id)

    @app.post("/api/v1/knowledge/{entry_id}/approve")
    def approve_knowledge_entry(
        entry_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return KnowledgeService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).approve_entry(entry_id, actor=principal.username)

    @app.post("/api/v1/incidents/{incident_id}/postmortem")
    def generate_incident_postmortem(
        incident_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        api: IncidentService = Depends(get_service),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        _get_scoped_incident(principal, api, incident_id)
        entry = KnowledgeService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).generate_postmortem(incident_id, actor=principal.username)
        return JSONResponse(status_code=201 if not entry.get("idempotent") else 200, content=entry)

    # ---------------------------------------------------------------- secret references & break-glass

    @app.post("/api/v1/secrets/references")
    def create_secret_reference(
        payload: SecretReferenceCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "admin")
        reference = SecretReferenceService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).create_reference(
            payload,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )
        return JSONResponse(status_code=201, content=reference)

    @app.get("/api/v1/secrets/references")
    def list_secret_references(
        request: Request,
        active: bool | None = Query(default=None),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return SecretReferenceService(
            session, request.app.state.settings
        ).list_references(active=active)

    @app.delete("/api/v1/secrets/references/{ref_id}")
    def deactivate_secret_reference(
        ref_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return SecretReferenceService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).deactivate_reference(
            ref_id,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @app.post("/api/v1/break-glass")
    def request_break_glass(
        payload: BreakGlassCreate,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> JSONResponse:
        require_role(principal, "operator")
        if payload.machine_id:
            _require_machine_access(principal, payload.machine_id)
        grant = BreakGlassService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).request_grant(
            payload,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )
        return JSONResponse(status_code=201, content=grant)

    @app.get("/api/v1/break-glass")
    def list_break_glass_grants(
        request: Request,
        status: str | None = Query(default=None),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return BreakGlassService(
            session, request.app.state.settings
        ).list_grants(status=status)

    @app.post("/api/v1/break-glass/{grant_id}/approve")
    def approve_break_glass(
        grant_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return BreakGlassService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).approve_grant(
            grant_id,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @app.post("/api/v1/break-glass/{grant_id}/use")
    def use_break_glass(
        grant_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        return BreakGlassService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).use_grant(
            grant_id,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @app.post("/api/v1/break-glass/{grant_id}/revoke")
    def revoke_break_glass(
        grant_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return BreakGlassService(
            session,
            request.app.state.settings,
            metrics=request.app.state.metrics,
        ).revoke_grant(
            grant_id,
            actor=principal.username,
            actor_role=principal.role,
            request_id=_request_id(request),
        )

    @app.get("/api/v1/audit/events")
    def audit_events(
        principal: Principal = Depends(authenticate),
        incident_id: str | None = Query(default=None),
        operator: str | None = Query(default=None),
        event_type: str | None = Query(default=None),
        stage: str | None = Query(default=None),
        machine_id: str | None = Query(default=None),
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        format: str = Query(default="json"),
        api: IncidentService = Depends(get_service),
    ) -> Any:
        scope = _machine_scope(principal)
        if machine_id and scope is not None and machine_id not in scope:
            raise ApiError(
                "FORBIDDEN",
                "Machine is outside the user's machine scope",
                details={"machine_id": machine_id},
            )
        result = api.list_audit(
            incident_id=incident_id,
            operator=operator,
            event_type=event_type,
            stage=stage,
            machine_id=machine_id,
            machine_ids=scope,
            from_time=from_time,
            to_time=to_time,
            limit=limit,
            offset=offset,
        )
        if format.lower() == "jsonl":
            lines = "\n".join(
                json.dumps(item, ensure_ascii=False, separators=(",", ":"))
                for item in result["items"]
            )
            if lines:
                lines += "\n"
            return Response(content=lines, media_type="application/x-ndjson")
        return result

    @app.get("/api/v1/audit/platform")
    def platform_audit_events(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
        actor: str | None = Query(default=None),
        action: str | None = Query(default=None),
        resource_type: str | None = Query(default=None),
        resource_id: str | None = Query(default=None),
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return list_platform_events(
            session,
            actor=actor,
            action=action,
            resource_type=resource_type,
            resource_id=resource_id,
            from_time=from_time,
            to_time=to_time,
            limit=limit,
            offset=offset,
        )

    # ---------------------------------------------------------------- webhooks

    async def _ingest_webhook(
        source: str, request: Request, service: IncidentService
    ) -> JSONResponse:
        raw = await request.body()
        if len(raw) > request.app.state.settings.max_request_bytes:
            raise ApiError("REQUEST_TOO_LARGE", "Webhook body exceeds configured limit")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError("WEBHOOK_INVALID", "Webhook body is not valid JSON") from exc
        normalized = normalize_webhook(source, payload)
        incidents: list[dict[str, Any]] = []
        created = 0
        deduplicated = 0
        resolved = 0
        suppressed = 0
        for item in normalized:
            response, status_code = service.create_incident(
                item, request_id=_request_id(request)
            )
            incidents.append(response)
            if status_code == 201:
                created += 1
            elif response.get("resolved"):
                resolved += 1
            elif response.get("suppressed"):
                suppressed += 1
            elif response.get("deduplicated") or response.get("duplicate"):
                deduplicated += 1
        return JSONResponse(
            status_code=201 if created > 0 else 200,
            content={
                "source": source,
                "normalized": len(normalized),
                "created": created,
                "deduplicated": deduplicated,
                "resolved": resolved,
                "suppressed": suppressed,
                "incidents": incidents,
            },
        )

    @app.post("/api/v1/webhooks/alertmanager", dependencies=[Depends(require_webhook_auth)])
    async def webhook_alertmanager(
        request: Request, service: IncidentService = Depends(get_service)
    ) -> JSONResponse:
        return await _ingest_webhook("alertmanager", request, service)

    @app.post("/api/v1/webhooks/zabbix", dependencies=[Depends(require_webhook_auth)])
    async def webhook_zabbix(
        request: Request, service: IncidentService = Depends(get_service)
    ) -> JSONResponse:
        return await _ingest_webhook("zabbix", request, service)

    # ---------------------------------------------------------------- Feishu bot events

    @app.post("/api/v1/feishu/events")
    async def feishu_events(
        request: Request,
        service: IncidentService = Depends(get_service),
    ) -> Response:
        settings_obj: Settings = request.app.state.settings
        raw = await request.body()
        if len(raw) > settings_obj.max_request_bytes:
            raise ApiError("REQUEST_TOO_LARGE", "Feishu event body exceeds configured limit")
        try:
            envelope = parse_feishu_event(raw, request.headers, settings_obj)
        except FeishuNotConfigured as exc:
            return JSONResponse(
                status_code=503,
                content={
                    "ok": False,
                    "error": "FEISHU_NOT_CONFIGURED",
                    "message": str(exc),
                },
            )
        except FeishuVerificationError as exc:
            logger.warning(
                "feishu_event_rejected request_id=%s reason=%s",
                _request_id(request),
                str(exc),
            )
            return JSONResponse(
                status_code=403,
                content={"ok": False, "error": "FEISHU_EVENT_REJECTED"},
            )
        if envelope["kind"] == "challenge":
            return JSONResponse(status_code=200, content={"challenge": envelope["challenge"]})
        if envelope.get("kind") == "card_action" or str(
            envelope.get("event_type") or ""
        ).startswith("card.action.trigger"):
            try:
                card_result = handle_feishu_card_action(
                    envelope,
                    settings_obj,
                    service.session,
                    service,
                )
            except FeishuError as exc:
                logger.error(
                    "feishu_card_failed request_id=%s error_type=%s",
                    _request_id(request),
                    type(exc).__name__,
                )
                return JSONResponse(
                    status_code=200,
                    content={
                        "ok": True,
                        "accepted": False,
                        "error": {"code": "FEISHU_CARD_PROCESSING_FAILED"},
                        "toast": {
                            "type": "error",
                            "content": "审批卡片处理失败，请重试或打开 Dashboard",
                        },
                    },
                )
            return JSONResponse(status_code=200, content=card_result)
        client = getattr(request.app.state, "feishu_client", None)
        temporary_client: FeishuClient | None = None
        if client is None and settings_obj.feishu_app_id and settings_obj.feishu_app_secret:
            temporary_client = FeishuClient(
                settings_obj.feishu_app_id,
                settings_obj.feishu_app_secret,
                api_base_url=settings_obj.feishu_api_base_url,
            )
            client = temporary_client
        try:
            result = handle_feishu_message(
                envelope,
                settings_obj,
                service.session,
                service,
                reply_client=client,
            )
        except FeishuError as exc:
            logger.error(
                "feishu_event_failed request_id=%s error_type=%s",
                _request_id(request),
                type(exc).__name__,
            )
            return JSONResponse(
                status_code=500,
                content={"ok": False, "error": "FEISHU_EVENT_PROCESSING_FAILED"},
            )
        finally:
            if temporary_client is not None:
                temporary_client.close()
        return JSONResponse(status_code=200, content=result)

    # ---------------------------------------------------------------- callbacks

    @app.post("/api/v1/callbacks/notification-hub")
    async def notification_callback(
        request: Request, service: IncidentService = Depends(get_service)
    ) -> dict[str, Any]:
        raw = await request.body()
        settings_obj: Settings = request.app.state.settings
        if len(raw) > settings_obj.max_request_bytes:
            raise ApiError("REQUEST_TOO_LARGE", "Callback body exceeds configured limit")
        timestamp = request.headers.get("X-Notify-Timestamp") or request.headers.get(
            "X-AIOPS-Timestamp"
        )
        signature = request.headers.get("X-Notify-Signature") or request.headers.get(
            "X-AIOPS-Signature"
        )
        ok, error_code, message = verify_callback_signature(
            settings_obj.callback_secret,
            timestamp,
            raw,
            signature,
            tolerance_seconds=settings_obj.callback_tolerance_seconds,
        )
        if not ok:
            request.app.state.metrics.inc(
                "aiops_callbacks_total", outcome="rejected", decision="invalid_signature"
            )
            raise ApiError(error_code or "CALLBACK_SIGNATURE_INVALID", message or "Callback rejected")
        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ApiError("BAD_REQUEST", "Callback body is not valid JSON") from exc
        envelope = normalize_callback_payload(payload)
        try:
            result = service.process_callback(envelope)
        except ApiError:
            request.app.state.metrics.inc(
                "aiops_callbacks_total", outcome="rejected", decision=envelope.decision
            )
            raise
        if result.get("idempotent"):
            request.app.state.metrics.inc(
                "aiops_callbacks_total", outcome="replay", decision=envelope.decision
            )
        return result

    # ---------------------------------------------------------------- dashboard

    dashboard_dir = Path(config.repository_root) / "dashboard"
    if not dashboard_dir.is_dir():
        dashboard_dir = REPO_ROOT / "dashboard"
    if dashboard_dir.is_dir():
        @app.get("/dashboard/incidents/{incident_id}", include_in_schema=False)
        def dashboard_incident_page(incident_id: str) -> FileResponse:
            return FileResponse(dashboard_dir / "incident.html")

        @app.get("/dashboard/machines/{machine_id}", include_in_schema=False)
        def dashboard_machine_page(machine_id: str) -> FileResponse:
            return FileResponse(dashboard_dir / "machine.html")

        app.mount(
            "/dashboard",
            StaticFiles(directory=str(dashboard_dir), html=True),
            name="dashboard",
        )

        @app.get("/dashboard", include_in_schema=False)
        def dashboard_redirect() -> RedirectResponse:
            return RedirectResponse(url="/dashboard/", status_code=307)
    else:

        @app.get("/dashboard", include_in_schema=False)
        def dashboard_missing() -> HTMLResponse:
            return HTMLResponse(
                "<h1>Incident Dashboard</h1><p>Dashboard assets are not installed.</p>",
                status_code=503,
            )

    watchdog_stop = threading.Event()
    if config.watchdog_enabled or config.scheduler_enabled:
        enabled_intervals = []
        if config.watchdog_enabled:
            enabled_intervals.append(config.watchdog_interval_seconds)
        if config.scheduler_enabled:
            enabled_intervals.append(config.scheduler_interval_seconds)
        loop_interval = min(enabled_intervals) if enabled_intervals else 60.0

        def _watchdog_loop() -> None:  # pragma: no cover - background thread
            while not watchdog_stop.wait(loop_interval):
                wd_session = session_factory()
                try:
                    if config.watchdog_enabled:
                        WatchdogService(
                            wd_session, config, metrics=metrics
                        ).run_once()
                    if config.scheduler_enabled:
                        SchedulerService(
                            wd_session,
                            config,
                            metrics=metrics,
                            registry=getattr(app.state, "registry", None),
                        ).run_due()
                        RolloutService(
                            wd_session,
                            config,
                            metrics=metrics,
                            registry=getattr(app.state, "registry", None),
                        ).advance_active()
                except Exception:
                    logger.exception("watchdog_cycle_failed")
                finally:
                    wd_session.close()

        watchdog_thread = threading.Thread(
            target=_watchdog_loop, name="aiops-watchdog", daemon=True
        )
        watchdog_thread.start()
        app.state.watchdog_thread = watchdog_thread
    app.state.watchdog_stop = watchdog_stop

    return app
