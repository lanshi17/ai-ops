"""FastAPI application for the Unified AIOps Incident API."""

from __future__ import annotations

import json
import logging
import os
from datetime import datetime
from pathlib import Path
from typing import Any, Generator

from fastapi import Depends, FastAPI, Header, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, RedirectResponse, Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from sqlalchemy.orm import Session
from starlette.exceptions import HTTPException as StarletteHTTPException

from . import __version__
from .action_wrapper.registry import ActionRegistry
from .approvals.callback import normalize_callback_payload
from .config import REPO_ROOT, Settings
from .db import Base, create_db_engine, create_session_factory
from .errors import ApiError, error_payload
from .ingest import normalize_webhook
from .metrics import Metrics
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
    TransitionRequest,
)
from .security import constant_time_equal, new_request_id, verify_callback_signature
from .service import IncidentService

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

    def require_auth(
        request: Request,
        authorization: str | None = Header(default=None),
        x_api_key: str | None = Header(default=None, alias="X-API-Key"),
    ) -> None:
        expected = request.app.state.settings.api_token
        if not expected:
            raise ApiError(
                "AUTH_NOT_CONFIGURED",
                "Incident API authentication token is not configured",
            )
        provided = _extract_bearer(authorization, x_api_key)
        if not constant_time_equal(provided, expected):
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

    @app.post("/api/v1/incidents", dependencies=[Depends(require_auth)])
    def create_incident(
        payload: IncidentCreate,
        request: Request,
        service: IncidentService = Depends(get_service),
    ) -> JSONResponse:
        result, status_code = service.create_incident(
            payload, request_id=_request_id(request)
        )
        return JSONResponse(status_code=status_code, content=result)

    @app.get("/api/v1/incidents", dependencies=[Depends(require_auth)])
    def list_incidents(
        request: Request,
        service: str | None = Query(default=None),
        severity: str | None = Query(default=None),
        status: str | None = Query(default=None),
        fingerprint: str | None = Query(default=None),
        source: str | None = Query(default=None),
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        start: datetime | None = Query(default=None),
        end: datetime | None = Query(default=None),
        limit: int = Query(default=50, ge=1, le=200),
        offset: int = Query(default=0, ge=0),
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.list_incidents(
            service=service,
            severity=severity,
            status=status,
            fingerprint=fingerprint,
            source=source,
            from_time=from_time or start,
            to_time=to_time or end,
            limit=limit,
            offset=offset,
        )

    @app.get("/api/v1/incidents/{incident_id}", dependencies=[Depends(require_auth)])
    def get_incident(
        incident_id: str, api: IncidentService = Depends(get_service)
    ) -> dict[str, Any]:
        return api.get_incident(incident_id)

    @app.post("/api/v1/incidents/{incident_id}/ack", dependencies=[Depends(require_auth)])
    def ack_incident(
        incident_id: str,
        payload: AckRequest,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.ack_incident(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/approve", dependencies=[Depends(require_auth)])
    def approve_incident(
        incident_id: str,
        payload: ApproveRequest,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.approve_incident(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/reject", dependencies=[Depends(require_auth)])
    def reject_incident(
        incident_id: str,
        payload: RejectRequest,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.reject_incident(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/resolve", dependencies=[Depends(require_auth)])
    def resolve_incident(
        incident_id: str,
        payload: ResolveRequest,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.resolve_incident(incident_id, payload)

    @app.get("/api/v1/incidents/{incident_id}/timeline", dependencies=[Depends(require_auth)])
    def timeline(
        incident_id: str, api: IncidentService = Depends(get_service)
    ) -> dict[str, Any]:
        return api.get_timeline(incident_id)

    @app.get("/api/v1/incidents/{incident_id}/approvals", dependencies=[Depends(require_auth)])
    def approvals(
        incident_id: str, api: IncidentService = Depends(get_service)
    ) -> dict[str, Any]:
        return api.get_approvals(incident_id)

    # ---------------------------------------------------------------- workflow/service endpoints

    @app.post("/api/v1/incidents/{incident_id}/transition", dependencies=[Depends(require_auth)])
    def transition_incident(
        incident_id: str,
        payload: TransitionRequest,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.transition_incident(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/execution", dependencies=[Depends(require_auth)])
    def record_execution(
        incident_id: str,
        payload: ExecutionReport,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.record_execution(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/health-check", dependencies=[Depends(require_auth)])
    def record_health_check(
        incident_id: str,
        payload: HealthCheckReport,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.record_health_check(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/ai-diagnosis", dependencies=[Depends(require_auth)])
    def record_ai_diagnosis(
        incident_id: str,
        payload: dict[str, Any],
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.record_ai_diagnosis(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/approval-requests", dependencies=[Depends(require_auth)])
    def create_approval_request(
        incident_id: str,
        payload: ApprovalCreateRequest,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.create_approval_request(incident_id, payload)

    @app.post("/api/v1/incidents/{incident_id}/approval-actions", dependencies=[Depends(require_auth)])
    def bind_notification_action(
        incident_id: str,
        payload: BindNotificationActionRequest,
        api: IncidentService = Depends(get_service),
    ) -> dict[str, Any]:
        return api.bind_notification_action(incident_id, payload)

    # ---------------------------------------------------------------- audit

    @app.get("/api/v1/audit/events", dependencies=[Depends(require_auth)])
    def audit_events(
        incident_id: str | None = Query(default=None),
        operator: str | None = Query(default=None),
        event_type: str | None = Query(default=None),
        stage: str | None = Query(default=None),
        from_time: datetime | None = Query(default=None, alias="from"),
        to_time: datetime | None = Query(default=None, alias="to"),
        limit: int = Query(default=100, ge=1, le=500),
        offset: int = Query(default=0, ge=0),
        format: str = Query(default="json"),
        api: IncidentService = Depends(get_service),
    ) -> Any:
        result = api.list_audit(
            incident_id=incident_id,
            operator=operator,
            event_type=event_type,
            stage=stage,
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
        for item in normalized:
            response, status_code = service.create_incident(
                item, request_id=_request_id(request)
            )
            incidents.append(response)
            if status_code == 201:
                created += 1
            else:
                deduplicated += 1
        return JSONResponse(
            status_code=201 if created > 0 else 200,
            content={
                "source": source,
                "normalized": len(normalized),
                "created": created,
                "deduplicated": deduplicated,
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

    return app
