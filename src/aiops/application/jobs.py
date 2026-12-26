"""Control-plane Job dispatch with lease-based pull claims."""

from __future__ import annotations

import hashlib
import secrets
from datetime import datetime, timedelta
from typing import Any

from sqlalchemy import or_, select, update
from sqlalchemy.orm import Session

from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.application.metrics import Metrics
from aiops.infrastructure.persistence.outbox import append_outbox
from aiops.infrastructure.persistence.models import Incident, IncidentEvent, Job, JobLog, Machine
from aiops.application.machines import MachineService
from aiops.contracts.schemas import JobClaimRequest, JobCompleteRequest, JobFailRequest, JobHeartbeatRequest, JobLogCreate
from aiops.infrastructure.security import as_utc, isoformat_z, params_hash, redact_data, redact_text, utcnow
from aiops.domain.state_machine import AI_ANALYZING, CLOSED, ESCALATED, REMEDIATING, VERIFYING, validate_transition

QUEUED = "QUEUED"
CLAIMED = "CLAIMED"
RUNNING = "RUNNING"
SUCCEEDED = "SUCCEEDED"
FAILED = "FAILED"
CANCELED = "CANCELED"
EXPIRED = "EXPIRED"
ACTIVE_JOB_STATUSES = (QUEUED, CLAIMED, RUNNING)
TERMINAL_JOB_STATUSES = (SUCCEEDED, FAILED, CANCELED, EXPIRED)


def _token_hash(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


class JobService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        metrics: Metrics | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.metrics = metrics or Metrics()

    @staticmethod
    def job_to_dict(job: Job, *, lease_token: str | None = None) -> dict[str, Any]:
        data: dict[str, Any] = {
            "job_id": job.job_id,
            "incident_id": job.incident_id,
            "machine_id": job.machine_id,
            "source": job.source,
            "action": job.action,
            "target": job.target,
            "params": job.params or {},
            "params_hash": job.params_hash,
            "risk_level": job.risk_level,
            "status": job.status,
            "attempts": int(job.attempts or 0),
            "max_attempts": int(job.max_attempts or 1),
            "requested_by": job.requested_by,
            "result": job.result,
            "error": job.error,
            "exit_code": job.exit_code,
            "log_summary": job.log_summary,
            "lease_expires_at": isoformat_z(job.lease_expires_at),
            "created_at": isoformat_z(job.created_at),
            "updated_at": isoformat_z(job.updated_at),
            "claimed_at": isoformat_z(job.claimed_at),
            "started_at": isoformat_z(job.started_at),
            "finished_at": isoformat_z(job.finished_at),
        }
        if lease_token is not None:
            data["lease_token"] = lease_token
        return data

    @staticmethod
    def log_to_dict(log: JobLog) -> dict[str, Any]:
        return {
            "id": log.id,
            "job_id": log.job_id,
            "incident_id": log.incident_id,
            "level": log.level,
            "message": log.message,
            "data": log.data or {},
            "created_at": isoformat_z(log.created_at),
        }

    def _append_log(
        self,
        job: Job,
        level: str,
        message: str,
        data: dict[str, Any] | None = None,
    ) -> JobLog:
        log = JobLog(
            job_id=job.job_id,
            incident_id=job.incident_id,
            level=level,
            message=redact_text(message, max_length=2000),
            data=redact_data(data) if data is not None else None,
            created_at=utcnow(),
        )
        self.session.add(log)
        self.session.flush()
        return log

    def _get_job(self, job_id: str) -> Job:
        job = self.session.scalar(select(Job).where(Job.job_id == job_id))
        if job is None:
            raise ApiError("JOB_NOT_FOUND", f"Job not found: {job_id}")
        return job

    def create_job(
        self,
        *,
        action: str,
        target: str,
        params: dict[str, Any] | None = None,
        incident_id: str | None = None,
        machine_id: str | None = None,
        source: str = "manual",
        requested_by: str = "system",
        risk_level: str = "medium",
        idempotency_key: str | None = None,
        lease_seconds: int | None = None,
        max_attempts: int | None = None,
    ) -> dict[str, Any]:
        if idempotency_key:
            existing = self.session.scalar(
                select(Job).where(Job.idempotency_key == idempotency_key)
            )
            if existing is not None:
                return self.job_to_dict(existing)
        resolved_machine_id = machine_id
        resolved_target = target
        try:
            machine = MachineService(self.session).resolve(target)
        except Exception:  # pragma: no cover - defensive; resolve should not raise
            machine = None
        if resolved_machine_id is None and machine is not None:
            resolved_machine_id = machine.machine_id
            resolved_target = machine.machine_id
        elif machine is not None and resolved_machine_id == machine.machine_id:
            resolved_target = machine.machine_id
        if resolved_machine_id is not None:
            machine_row = self.session.scalar(
                select(Machine).where(Machine.machine_id == resolved_machine_id)
            )
            if machine_row is None:
                raise ApiError(
                    "MACHINE_NOT_FOUND",
                    f"Machine not found: {resolved_machine_id}",
                )
            resolved_target = machine_row.machine_id
        now = utcnow()
        job_params = params if isinstance(params, dict) else {}
        job = Job(
            job_id=f"JOB-{now.year}-{secrets.token_hex(6).upper()}",
            incident_id=incident_id,
            machine_id=resolved_machine_id,
            source=source[:32],
            action=action,
            target=resolved_target,
            params=redact_data(job_params),
            params_hash=params_hash(job_params),
            risk_level=risk_level,
            status=QUEUED,
            idempotency_key=idempotency_key,
            lease_seconds=int(lease_seconds or self.settings.job_lease_seconds),
            attempts=0,
            max_attempts=int(max_attempts or self.settings.job_max_attempts),
            requested_by=requested_by[:128],
            created_at=now,
            updated_at=now,
        )
        self.session.add(job)
        self.session.flush()
        self._append_log(
            job,
            "info",
            "job queued",
            {
                "source": source,
                "action": action,
                "target": resolved_target,
                "machine_id": resolved_machine_id,
            },
        )
        append_outbox(
            self.session,
            event_type="JobQueued",
            aggregate_type="Job",
            aggregate_id=job.job_id,
            payload={
                "job_id": job.job_id,
                "incident_id": job.incident_id,
                "machine_id": job.machine_id,
                "action": job.action,
                "source": job.source,
            },
        )
        self.metrics.inc("aiops_jobs_created_total", source=source)
        return self.job_to_dict(job)

    def get_job(self, job_id: str) -> dict[str, Any]:
        return self.job_to_dict(self._get_job(job_id))

    def list_jobs(
        self,
        *,
        status: str | None = None,
        incident_id: str | None = None,
        machine_id: str | None = None,
        limit: int = 50,
        offset: int = 0,
    ) -> dict[str, Any]:
        conditions = []
        if status:
            conditions.append(Job.status == status)
        if incident_id:
            conditions.append(Job.incident_id == incident_id)
        if machine_id:
            conditions.append(Job.machine_id == machine_id)
        query = select(Job)
        if conditions:
            query = query.where(*conditions)
        rows = self.session.scalars(
            query.order_by(Job.created_at.desc()).limit(limit).offset(offset)
        ).all()
        return {
            "items": [self.job_to_dict(row) for row in rows],
            "limit": limit,
            "offset": offset,
        }

    def reclaim_expired(self, *, now: datetime | None = None) -> int:
        current = as_utc(now or utcnow())
        jobs = self.session.scalars(
            select(Job).where(
                Job.status.in_((CLAIMED, RUNNING)),
                Job.lease_expires_at.is_not(None),
                Job.lease_expires_at <= current,
            )
        ).all()
        count = 0
        for job in jobs:
            if int(job.attempts or 0) >= int(job.max_attempts or 1):
                job.status = EXPIRED
                job.finished_at = current
                self.metrics.inc("aiops_jobs_expired_total", outcome="max_attempts")
                self._append_log(
                    job,
                    "error",
                    "lease expired and max attempts reached; job expired",
                    {"attempts": int(job.attempts or 0), "max_attempts": int(job.max_attempts or 1)},
                )
            else:
                job.status = QUEUED
                self.metrics.inc("aiops_jobs_reclaimed_total")
                self._append_log(
                    job,
                    "warning",
                    "lease expired; job requeued",
                    {"attempts": int(job.attempts or 0), "max_attempts": int(job.max_attempts or 1)},
                )
            job.lease_token_hash = None
            job.lease_expires_at = None
            job.updated_at = current
            count += 1
        if count:
            self.session.commit()
        return count

    def claim_job(
        self,
        machine_id: str,
        *,
        request: JobClaimRequest | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        self.reclaim_expired(now=current)
        machine = self.session.scalar(
            select(Machine).where(Machine.machine_id == machine_id)
        )
        if machine is None:
            raise ApiError("MACHINE_NOT_FOUND", f"Machine not found: {machine_id}")
        if not machine.enabled:
            raise ApiError("MACHINE_DISABLED", f"Machine is disabled: {machine_id}")
        identifiers = {
            machine.machine_id,
            machine.name,
            machine.address,
            *(machine.aliases or []),
        }
        lease_seconds = int(
            (request.lease_seconds if request and request.lease_seconds else None)
            or self.settings.job_lease_seconds
        )
        for _ in range(5):
            candidate = self.session.scalar(
                select(Job)
                .where(
                    Job.status == QUEUED,
                    or_(
                        Job.machine_id == machine_id,
                        Job.machine_id.is_(None) & Job.target.in_(identifiers),
                    ),
                )
                .order_by(Job.created_at)
                .limit(1)
            )
            if candidate is None:
                return {"job": None}
            lease_token = secrets.token_urlsafe(32)
            result = self.session.execute(
                update(Job)
                .where(Job.job_id == candidate.job_id, Job.status == QUEUED)
                .values(
                    status=CLAIMED,
                    machine_id=machine_id,
                    lease_token_hash=_token_hash(lease_token),
                    lease_expires_at=current + timedelta(seconds=lease_seconds),
                    lease_seconds=lease_seconds,
                    attempts=Job.attempts + 1,
                    claimed_at=current,
                    updated_at=current,
                )
            )
            if result.rowcount == 0:
                self.session.rollback()
                continue
            self.session.commit()
            job = self._get_job(candidate.job_id)
            worker_id = request.worker_id if request and request.worker_id else None
            self._append_log(
                job,
                "info",
                "job claimed",
                {"worker_id": worker_id, "lease_seconds": lease_seconds, "attempts": job.attempts},
            )
            append_outbox(
                self.session,
                event_type="JobClaimed",
                aggregate_type="Job",
                aggregate_id=job.job_id,
                payload={
                    "job_id": job.job_id,
                    "machine_id": machine_id,
                    "worker_id": worker_id,
                },
            )
            self.session.commit()
            self.metrics.inc("aiops_jobs_claimed_total")
            return {"job": self.job_to_dict(job, lease_token=lease_token)}
        return {"job": None}

    def _validate_lease(
        self, job: Job, lease_token: str, *, now: datetime, allow_terminal: bool = False
    ) -> None:
        if not lease_token or job.lease_token_hash != _token_hash(lease_token):
            raise ApiError("JOB_LEASE_INVALID", "Job lease token does not match")
        if job.status not in (CLAIMED, RUNNING):
            if allow_terminal and job.status in TERMINAL_JOB_STATUSES:
                raise ApiError("JOB_STATE_INVALID", f"Job is already {job.status}")
            raise ApiError("JOB_STATE_INVALID", f"Job is not active: {job.status}")
        if job.lease_expires_at is None or as_utc(job.lease_expires_at) <= now:
            raise ApiError("JOB_LEASE_EXPIRED", "Job lease has expired")

    def heartbeat_job(
        self,
        job_id: str,
        request: JobHeartbeatRequest,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        job = self._get_job(job_id)
        self._validate_lease(job, request.lease_token, now=current)
        lease_seconds = int(request.lease_seconds or job.lease_seconds or self.settings.job_lease_seconds)
        job.lease_expires_at = current + timedelta(seconds=lease_seconds)
        job.status = RUNNING if job.status == CLAIMED else job.status
        job.started_at = job.started_at or current
        job.updated_at = current
        self.session.commit()
        return self.job_to_dict(job)

    def _apply_incident_result(
        self,
        job: Job,
        *,
        success: bool,
        result: dict[str, Any],
        error: dict[str, Any] | str | None,
        exit_code: int | None,
        duration_ms: int | None,
        request_id: str,
    ) -> None:
        if not job.incident_id:
            return
        incident = self.session.scalar(
            select(Incident).where(Incident.incident_id == job.incident_id)
        )
        if incident is None or incident.status != "REMEDIATING":
            return
        now = utcnow()
        self._add_incident_event(
            incident,
            "action_executed",
            stage="remediation",
            input_data={
                "action": job.action,
                "target": job.target,
                "machine_id": incident.machine_id,
                "exit_code": exit_code,
                "duration_ms": duration_ms,
            },
            output_data={
                "success": success,
                "result": redact_data(result),
                "error": redact_data(error) if error is not None else None,
            },
            operator="system",
            request_id=request_id,
            created_at=now,
        )
        self.metrics.inc(
            "aiops_actions_reported_total",
            outcome="success" if success else "failure",
        )
        target = VERIFYING if success else AI_ANALYZING
        try:
            self._transition_incident(
                incident,
                target,
                operator="system",
                request_id=request_id,
                details={"action": job.action, "success": success},
                event_type="status_transition",
            )
        except ApiError:
            return
        if not success:
            error_code = error.get("code") if isinstance(error, dict) else None
            if error_code in {
                "NOT_REMEDIATION_ACTION",
                "INVALID_PARAMS",
                "AUTO_EXECUTION_DISABLED",
            }:
                try:
                    self._transition_incident(
                        incident,
                        ESCALATED,
                        operator="system",
                        request_id=request_id,
                        details={
                            "reason": "job policy rejected",
                            "error_code": str(error_code),
                        },
                        event_type="status_transition",
                    )
                except ApiError:
                    return
            self.session.commit()
            return
        health = result.get("health_check") if isinstance(result, dict) else None
        if not isinstance(health, dict):
            health = {"healthy": True, "source": "action_wrapper"}
        health_ok = bool(health.get("healthy", True))
        health_request_id = f"{request_id}-health"
        self._add_incident_event(
            incident,
            "health_check_reported",
            stage="verification",
            input_data={"action": job.action, "machine_id": incident.machine_id},
            output_data={
                "success": health_ok,
                "result": redact_data(health),
                "error": None,
            },
            operator="system",
            request_id=health_request_id,
            created_at=now,
        )
        try:
            if health_ok:
                resolution = {
                    "summary": "health check passed",
                    "manual_close": False,
                    "operator": "system",
                    "health_check": {
                        "action": job.action,
                        "success": True,
                        "result": health,
                    },
                    "request_id": health_request_id,
                    "resolved_at": isoformat_z(now),
                }
                incident.resolution = resolution
                self._transition_incident(
                    incident,
                    CLOSED,
                    operator="system",
                    request_id=health_request_id,
                    details={"action": job.action, "health_check": True},
                    output={"resolution": resolution},
                    event_type="incident_resolved",
                )
                self.metrics.inc(
                    "aiops_incidents_closed_total",
                    outcome="automated_health_check",
                )
            else:
                self._transition_incident(
                    incident,
                    AI_ANALYZING,
                    operator="system",
                    request_id=health_request_id,
                    details={"action": job.action, "health_check": False},
                    event_type="status_transition",
                )
        except ApiError:
            return
        self.session.commit()

    def _add_incident_event(
        self,
        incident: Incident,
        event_type: str,
        *,
        stage: str,
        input_data: Any,
        output_data: Any,
        operator: str,
        request_id: str,
        created_at: datetime,
    ) -> IncidentEvent:
        event = IncidentEvent(
            incident_id=incident.incident_id,
            event_type=event_type,
            stage=stage,
            input=redact_data(input_data) if input_data is not None else None,
            output=redact_data(output_data) if output_data is not None else None,
            operator=operator or "system",
            request_id=request_id,
            created_at=created_at,
        )
        self.session.add(event)
        incident.updated_at = created_at
        self.session.flush()
        return event

    def _transition_incident(
        self,
        incident: Incident,
        target: str,
        *,
        operator: str,
        request_id: str,
        details: dict[str, Any],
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
        stage = {
            "REMEDIATING": "remediation",
            "VERIFYING": "verification",
            "AI_ANALYZING": "ai",
            "AWAITING_HUMAN": "approval",
            "CLOSED": "resolution",
            "ESCALATED": "escalation",
            "FAILED": "failure",
            "SUPPRESSED": "suppression",
        }.get(target, "system")
        event = self._add_incident_event(
            incident,
            event_type,
            stage=stage,
            input_data={"from": previous, "to": target, **details},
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

    def complete_job(
        self,
        job_id: str,
        request: JobCompleteRequest,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        job = self._get_job(job_id)
        self._validate_lease(job, request.lease_token, now=current)
        job.status = SUCCEEDED
        job.result = redact_data(request.result)
        job.error = None
        job.exit_code = request.exit_code
        job.log_summary = request.log_summary
        job.lease_token_hash = None
        job.lease_expires_at = None
        job.finished_at = current
        job.updated_at = current
        self._append_log(
            job,
            "info",
            request.log_summary or "job succeeded",
            {"exit_code": request.exit_code, "duration_ms": request.duration_ms},
        )
        append_outbox(
            self.session,
            event_type="JobCompleted",
            aggregate_type="Job",
            aggregate_id=job.job_id,
            payload={
                "job_id": job.job_id,
                "incident_id": job.incident_id,
                "action": job.action,
                "exit_code": request.exit_code,
            },
        )
        self.session.commit()
        self._apply_incident_result(
            job,
            success=True,
            result=request.result,
            error=None,
            exit_code=request.exit_code,
            duration_ms=request.duration_ms,
            request_id=f"job-{job.job_id}",
        )
        self.metrics.inc("aiops_jobs_completed_total", outcome="success")
        if request.duration_ms is not None:
            self.metrics.observe(
                "aiops_job_execution_seconds", request.duration_ms / 1000.0
            )
        return self.job_to_dict(job)

    def fail_job(
        self,
        job_id: str,
        request: JobFailRequest,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        job = self._get_job(job_id)
        self._validate_lease(job, request.lease_token, now=current)
        error_value = request.error
        if isinstance(error_value, dict):
            error_payload = redact_data(error_value)
        else:
            error_payload = {"message": redact_text(str(error_value), max_length=500)}
        job.status = FAILED
        job.result = redact_data(request.result)
        job.error = error_payload
        job.exit_code = request.exit_code
        job.log_summary = request.log_summary
        job.lease_token_hash = None
        job.lease_expires_at = None
        job.finished_at = current
        job.updated_at = current
        self._append_log(
            job,
            "error",
            request.log_summary
            or f"job failed: {error_payload.get('code') or error_payload.get('message') or 'error'}",
            {
                "exit_code": request.exit_code,
                "duration_ms": request.duration_ms,
                "error": error_payload,
            },
        )
        append_outbox(
            self.session,
            event_type="JobFailed",
            aggregate_type="Job",
            aggregate_id=job.job_id,
            payload={
                "job_id": job.job_id,
                "incident_id": job.incident_id,
                "action": job.action,
                "error": error_payload,
            },
        )
        self.session.commit()
        self._apply_incident_result(
            job,
            success=False,
            result=request.result,
            error=error_payload,
            exit_code=request.exit_code,
            duration_ms=request.duration_ms,
            request_id=f"job-{job.job_id}",
        )
        self.metrics.inc("aiops_jobs_completed_total", outcome="failure")
        if request.duration_ms is not None:
            self.metrics.observe(
                "aiops_job_execution_seconds", request.duration_ms / 1000.0
            )
        return self.job_to_dict(job)

    def cancel_job(self, job_id: str, reason: str | None = None) -> dict[str, Any]:
        job = self._get_job(job_id)
        if job.status not in ACTIVE_JOB_STATUSES:
            raise ApiError("JOB_STATE_INVALID", f"Job cannot be cancelled from {job.status}")
        now = utcnow()
        job.status = CANCELED
        job.error = {"reason": redact_text(reason or "cancelled", max_length=500)}
        job.lease_token_hash = None
        job.lease_expires_at = None
        job.finished_at = now
        job.updated_at = now
        self._append_log(
            job,
            "warning",
            "job canceled",
            {"reason": redact_text(reason or "cancelled", max_length=500)},
        )
        self.session.commit()
        self.metrics.inc("aiops_jobs_canceled_total")
        return self.job_to_dict(job)

    def append_job_log(
        self,
        job_id: str,
        request: JobLogCreate,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        job = self._get_job(job_id)
        self._validate_lease(job, request.lease_token, now=current)
        log = JobLog(
            job_id=job.job_id,
            incident_id=job.incident_id,
            level=request.level,
            message=redact_text(request.message, max_length=2000),
            data=redact_data(request.data) if request.data else None,
            created_at=current,
        )
        self.session.add(log)
        job.updated_at = current
        self.session.commit()
        return self.log_to_dict(log)

    def list_logs(
        self,
        job_id: str,
        *,
        after_id: int = 0,
        limit: int = 200,
    ) -> dict[str, Any]:
        self._get_job(job_id)
        limit = max(1, min(int(limit), 500))
        rows = self.session.scalars(
            select(JobLog)
            .where(JobLog.job_id == job_id, JobLog.id > max(0, int(after_id)))
            .order_by(JobLog.id.asc())
            .limit(limit)
        ).all()
        return {
            "job_id": job_id,
            "items": [self.log_to_dict(row) for row in rows],
            "limit": limit,
        }

    def list_incident_logs(
        self,
        incident_id: str,
        *,
        after_id: int = 0,
        limit: int = 200,
    ) -> dict[str, Any]:
        limit = max(1, min(int(limit), 500))
        rows = self.session.scalars(
            select(JobLog)
            .where(
                JobLog.incident_id == incident_id,
                JobLog.id > max(0, int(after_id)),
            )
            .order_by(JobLog.id.asc())
            .limit(limit)
        ).all()
        return {
            "incident_id": incident_id,
            "items": [self.log_to_dict(row) for row in rows],
            "limit": limit,
        }
