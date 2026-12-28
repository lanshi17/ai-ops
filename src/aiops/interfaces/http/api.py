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
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from jsonschema import Draft202012Validator
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from aiops import __version__
from aiops.infrastructure.execution.action_wrapper.registry import ActionRegistry, build_default_registry
from aiops.infrastructure.integrations.approvals.callback import normalize_callback_payload
from aiops.application.automation import RolloutService, SchedulerService
from aiops.application.catalog import CatalogService
from aiops.application.changes import ChangeService
from aiops.infrastructure.config import REPO_ROOT, Settings
from aiops.infrastructure.persistence.db import Base, create_db_engine, create_session_factory, ensure_sqlite_compatibility
from aiops.domain.errors import ApiError, error_payload
from aiops.interfaces.integrations.feishu import FeishuClient, FeishuError, FeishuNotConfigured, FeishuVerificationError, handle_feishu_card_action, handle_feishu_message, parse_feishu_event
from aiops.application.identity import SESSION_COOKIE_NAME, Principal, UserService, ensure_admin_account, require_role
from aiops.interfaces.http.ingest import normalize_webhook
from aiops.application.jobs import JobService
from aiops.application.knowledge import KnowledgeService
from aiops.infrastructure.machine_config import load_machine_registry
from aiops.application.machines import MachineService
from aiops.application.maintenance import MaintenanceWindowService
from aiops.application.metrics import Metrics
from aiops.application.outbox import OutboxWorker
from aiops.application.platform_audit import list_platform_events
from aiops.infrastructure.passwords import PasswordHashError, validate_password_hash
from aiops.contracts.schemas import AdminLoginRequest, AckRequest, ApprovalCreateRequest, ApproveRequest, BatchRolloutCreate, BindNotificationActionRequest, BreakGlassCreate, ChangeRecordCreate, ExecutionReport, HealthCheckReport, IncidentCreate, JobCancelRequest, JobClaimRequest, JobCompleteRequest, JobCreate, JobFailRequest, JobHeartbeatRequest, JobLogCreate, KnowledgeEntryCreate, MachineCreate, MachineUpdate, MaintenanceWindowCreate, ScheduledOpCreate, SecretReferenceCreate, RejectRequest, ResolveRequest, TokenCreate, TriageGuidanceRequest, TransitionRequest, UserCreate, UserUpdate
from aiops.infrastructure.security import constant_time_equal, isoformat_z, new_request_id, parse_datetime, utcnow, verify_callback_signature
from aiops.application.services.service import IncidentService
from aiops.application.secrets import BreakGlassService, SecretReferenceService
from aiops.application.stream import StreamService
from aiops.application.watchdog import WatchdogService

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
    app.state.started_at = utcnow()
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

    from aiops.interfaces.http.incidents_api import build_incidents_router

    app.include_router(
        build_incidents_router(
            authenticate=authenticate,
            require_role=require_role,
            _bind_actor=_bind_actor,
            get_service=get_service,
            _get_scoped_incident=_get_scoped_incident,
            _machine_scope=_machine_scope,
            _request_id=_request_id,
        )
    )

    from aiops.interfaces.http.identity_api import build_identity_router
    from aiops.interfaces.http.machines_api import build_machines_router

    app.include_router(
        build_identity_router(
            authenticate=authenticate,
            require_role=require_role,
            _request_id=_request_id,
            _request_is_https=_request_is_https,
            get_session=get_session,
        )
    )
    app.include_router(
        build_machines_router(
            authenticate=authenticate,
            require_role=require_role,
            get_machine_service=get_machine_service,
            _machine_scope=_machine_scope,
            _require_machine_access=_require_machine_access,
            _request_id=_request_id,
        )
    )
    from aiops.interfaces.http.ops_api import build_operations_router

    app.include_router(
        build_operations_router(
            authenticate=authenticate,
            require_role=require_role,
            _bind_actor=_bind_actor,
            get_service=get_service,
            get_session=get_session,
            get_job_service=get_job_service,
            _get_scoped_incident=_get_scoped_incident,
            _machine_scope=_machine_scope,
            _require_machine_access=_require_machine_access,
            _request_id=_request_id,
        )
    )

    from aiops.interfaces.http.audit_api import build_audit_router

    app.include_router(
        build_audit_router(
            authenticate=authenticate,
            require_role=require_role,
            get_service=get_service,
            get_session=get_session,
            _machine_scope=_machine_scope,
        )
    )

    from aiops.interfaces.http.integrations_api import build_integrations_router

    app.include_router(
        build_integrations_router(
            get_service=get_service,
            _request_id=_request_id,
            require_webhook_auth=require_webhook_auth,
        )
    )

    from aiops.interfaces.http.network_security_api import (
        build_network_security_router,
    )

    app.include_router(
        build_network_security_router(
            authenticate=authenticate,
            require_role=require_role,
            require_webhook_auth=require_webhook_auth,
            get_service=get_service,
            get_session=get_session,
            _machine_scope=_machine_scope,
            _require_machine_access=_require_machine_access,
            _request_id=_request_id,
        )
    )

    # ---------------------------------------------------------------- dashboard

    dashboard_dir = Path(config.repository_root) / "dashboard"
    if not dashboard_dir.is_dir():
        dashboard_dir = REPO_ROOT / "dashboard"
    if dashboard_dir.is_dir():
        @app.get("/dashboard/incidents/list", include_in_schema=False)
        @app.get("/dashboard/incidents/list/", include_in_schema=False)
        def dashboard_incidents_list_page() -> FileResponse:
            return FileResponse(dashboard_dir / "incidents" / "list" / "index.html")

        @app.get("/dashboard/machines/list", include_in_schema=False)
        @app.get("/dashboard/machines/list/", include_in_schema=False)
        def dashboard_machines_list_page() -> FileResponse:
            return FileResponse(dashboard_dir / "machines" / "list" / "index.html")

        @app.get("/dashboard/incidents/{incident_id}", include_in_schema=False)
        def dashboard_incident_page(incident_id: str) -> FileResponse:
            return FileResponse(dashboard_dir / "incident.html")

        @app.get("/dashboard/machines/{machine_id}", include_in_schema=False)
        def dashboard_machine_page(machine_id: str) -> FileResponse:
            return FileResponse(dashboard_dir / "machine.html")

        @app.get(
            "/dashboard/machines/{machine_id}/{section}",
            include_in_schema=False,
        )
        def dashboard_machine_section_page(
            machine_id: str, section: str
        ) -> FileResponse:
            if section not in {
                "scripts",
                "runtime",
                "secrets",
                "notes",
                "history",
                "actions",
                "resources",
            }:
                raise StarletteHTTPException(status_code=404)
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
    if (
        config.watchdog_enabled
        or config.scheduler_enabled
        or config.outbox_dispatch_enabled
    ):
        enabled_intervals = []
        if config.watchdog_enabled:
            enabled_intervals.append(config.watchdog_interval_seconds)
        if config.scheduler_enabled:
            enabled_intervals.append(config.scheduler_interval_seconds)
        if config.outbox_dispatch_enabled:
            enabled_intervals.append(config.outbox_dispatch_interval_seconds)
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
                    if config.outbox_dispatch_enabled:
                        OutboxWorker(
                            session_factory,
                            limit=config.outbox_dispatch_batch_size,
                            retention_days=config.outbox_retention_days,
                        ).run_once()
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
