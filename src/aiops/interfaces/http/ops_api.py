"""Operations API router: jobs, windows, catalog, schedules, rollouts, changes, governance."""

from __future__ import annotations

import json
from datetime import datetime
from typing import Any

from fastapi import APIRouter, Depends, Header, Query, Request
from fastapi.responses import JSONResponse, StreamingResponse
from jsonschema import Draft202012Validator
from sqlalchemy.orm import Session

from aiops.infrastructure.execution.action_wrapper.registry import build_default_registry
from aiops.application.automation import RolloutService, SchedulerService
from aiops.application.catalog import CatalogService
from aiops.application.changes import ChangeService
from aiops.domain.errors import ApiError
from aiops.application.identity import Principal
from aiops.application.jobs import JobService
from aiops.application.knowledge import KnowledgeService
from aiops.application.maintenance import MaintenanceWindowService
from aiops.application.overview import DashboardOverviewService
from aiops.contracts.schemas import BatchRolloutCreate, BreakGlassCreate, ChangeRecordCreate, JobCancelRequest, JobClaimRequest, JobCompleteRequest, JobCreate, JobFailRequest, JobHeartbeatRequest, JobLogCreate, KnowledgeEntryCreate, MaintenanceWindowCreate, ScheduledOpCreate, SecretReferenceCreate
from aiops.application.secrets import BreakGlassService, SecretReferenceService
from aiops.infrastructure.security import parse_datetime
from aiops.application.services.service import IncidentService
from aiops.application.stream import StreamService
from aiops.application.watchdog import WatchdogService


def build_operations_router(
    *,
    authenticate,
    require_role,
    _bind_actor,
    get_service,
    get_session,
    get_job_service,
    _get_scoped_incident,
    _machine_scope,
    _require_machine_access,
    _request_id,
) -> APIRouter:
    router = APIRouter()
    # ---------------------------------------------------------------- dashboard overview

    @router.get("/api/v1/dashboard/overview")
    def dashboard_overview(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return DashboardOverviewService(
            session,
            request.app.state.settings,
            started_at=getattr(request.app.state, "started_at", None),
        ).build(machine_scope=_machine_scope(principal))

    @router.get("/api/v1/dashboard/incidents/summary")
    def dashboard_incidents_summary(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return DashboardOverviewService(
            session,
            request.app.state.settings,
            started_at=getattr(request.app.state, "started_at", None),
        ).incidents_summary(machine_scope=_machine_scope(principal))

    @router.get("/api/v1/dashboard/machines/summary")
    def dashboard_machines_summary(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return DashboardOverviewService(
            session,
            request.app.state.settings,
            started_at=getattr(request.app.state, "started_at", None),
        ).machines_summary(machine_scope=_machine_scope(principal))

    @router.get("/api/v1/dashboard/users/summary")
    def dashboard_users_summary(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "admin")
        return DashboardOverviewService(
            session,
            request.app.state.settings,
            started_at=getattr(request.app.state, "started_at", None),
        ).users_summary()

    @router.get("/api/v1/dashboard/audit/summary")
    def dashboard_audit_summary(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return DashboardOverviewService(
            session,
            request.app.state.settings,
            started_at=getattr(request.app.state, "started_at", None),
        ).audit_summary(machine_scope=_machine_scope(principal))

    # ---------------------------------------------------------------- jobs

    @router.post("/api/v1/jobs")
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

    @router.get("/api/v1/jobs")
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

    @router.get("/api/v1/jobs/{job_id}")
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

    @router.post("/api/v1/machines/{machine_id}/jobs/claim")
    def claim_machine_job(
        machine_id: str,
        payload: JobClaimRequest | None = None,
        principal: Principal = Depends(authenticate),
        jobs: JobService = Depends(get_job_service),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        _require_machine_access(principal, machine_id)
        return jobs.claim_job(machine_id, request=payload)

    @router.post("/api/v1/jobs/{job_id}/heartbeat")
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

    @router.post("/api/v1/jobs/{job_id}/complete")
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

    @router.post("/api/v1/jobs/{job_id}/fail")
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

    @router.post("/api/v1/jobs/{job_id}/cancel")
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

    @router.get("/api/v1/jobs/{job_id}/logs")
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

    @router.post("/api/v1/jobs/{job_id}/logs")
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

    @router.get("/api/v1/incidents/{incident_id}/job-logs")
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

    @router.get("/api/v1/events/stream")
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

    @router.post("/api/v1/maintenance-windows")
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

    @router.get("/api/v1/maintenance-windows")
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

    @router.delete("/api/v1/maintenance-windows/{window_id}")
    def delete_maintenance_window(
        window_id: str,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        require_role(principal, "operator")
        return MaintenanceWindowService(session).deactivate_window(window_id)

    # ---------------------------------------------------------------- watchdog

    @router.post("/api/v1/watchdog/run")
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

    @router.get("/api/v1/catalog/assets")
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

    @router.get("/api/v1/catalog/services")
    def catalog_services(
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return CatalogService(
            session,
            offline_seconds=request.app.state.settings.machine_offline_seconds,
        ).list_services(machine_ids=_machine_scope(principal))

    @router.get("/api/v1/catalog/machines/{machine_id}/drift")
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

    # ---------------------------------------------------------------- schedules / rollouts

    @router.post("/api/v1/schedules")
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

    @router.get("/api/v1/schedules")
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

    @router.delete("/api/v1/schedules/{schedule_id}")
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

    @router.post("/api/v1/schedules/run-due")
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

    @router.post("/api/v1/rollouts")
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

    @router.get("/api/v1/rollouts/{rollout_id}")
    def get_rollout(
        rollout_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return RolloutService(
            session, request.app.state.settings
        ).get_rollout(rollout_id)

    @router.post("/api/v1/rollouts/{rollout_id}/advance")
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

    @router.post("/api/v1/rollouts/{rollout_id}/cancel")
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

    @router.post("/api/v1/changes")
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

    @router.get("/api/v1/changes")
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

    @router.get("/api/v1/incidents/{incident_id}/changes")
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

    @router.post("/api/v1/knowledge")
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

    @router.get("/api/v1/knowledge")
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

    @router.get("/api/v1/knowledge/{entry_id}")
    def get_knowledge_entry(
        entry_id: str,
        request: Request,
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return KnowledgeService(
            session, request.app.state.settings
        ).get_entry(entry_id)

    @router.post("/api/v1/knowledge/{entry_id}/approve")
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

    @router.post("/api/v1/incidents/{incident_id}/postmortem")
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

    @router.post("/api/v1/secrets/references")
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

    @router.get("/api/v1/secrets/references")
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

    @router.delete("/api/v1/secrets/references/{ref_id}")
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

    @router.post("/api/v1/break-glass")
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

    @router.get("/api/v1/break-glass")
    def list_break_glass_grants(
        request: Request,
        status: str | None = Query(default=None),
        principal: Principal = Depends(authenticate),
        session: Session = Depends(get_session),
    ) -> dict[str, Any]:
        return BreakGlassService(
            session, request.app.state.settings
        ).list_grants(status=status)

    @router.post("/api/v1/break-glass/{grant_id}/approve")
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

    @router.post("/api/v1/break-glass/{grant_id}/use")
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

    @router.post("/api/v1/break-glass/{grant_id}/revoke")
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


    return router
