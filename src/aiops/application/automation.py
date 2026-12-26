"""Centralized Cron schedules and canary batch rollouts with automatic breaker."""

from __future__ import annotations

import secrets
from datetime import datetime, timedelta
from typing import Any

from jsonschema import Draft202012Validator
from sqlalchemy import select
from sqlalchemy.orm import Session

from aiops.infrastructure.execution.action_wrapper.registry import ActionRegistry, build_default_registry
from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.application.jobs import JobService, ACTIVE_JOB_STATUSES
from aiops.application.machines import MachineService
from aiops.application.metrics import Metrics
from aiops.infrastructure.persistence.models import BatchRollout, ScheduledOp
from aiops.contracts.schemas import BatchRolloutCreate, ScheduledOpCreate
from aiops.infrastructure.security import as_utc, isoformat_z, redact_data, utcnow


CRON_RANGES = (
    (0, 59),
    (0, 23),
    (1, 31),
    (1, 12),
    (0, 6),
)


def _parse_cron_field(expr: str, low: int, high: int) -> set[int]:
    values: set[int] = set()
    for part in str(expr).strip().split(","):
        if not part:
            raise ValueError("cron field contains an empty list item")
        base, _, step_text = part.partition("/")
        step = 1
        if step_text:
            if not step_text.isdigit() or int(step_text) <= 0:
                raise ValueError("cron step must be a positive integer")
            step = int(step_text)
        if base in {"*", "?"}:
            start, end = low, high
        elif "-" in base:
            left, right = base.split("-", 1)
            if not left.isdigit() or not right.isdigit():
                raise ValueError("cron range must contain integers")
            start, end = int(left), int(right)
        else:
            if not base.isdigit():
                raise ValueError("cron field must contain numbers, *, ranges or steps")
            start = end = int(base)
        if start < low or end > high or start > end:
            raise ValueError("cron range is out of bounds")
        values.update(range(start, end + 1, step))
    if not values:
        raise ValueError("cron field produced no values")
    return values


def parse_cron(expr: str) -> tuple[set[int], set[int], set[int], set[int], set[int]]:
    fields = str(expr).strip().split()
    if len(fields) != 5:
        raise ValueError("cron expression must have 5 fields")
    return tuple(  # type: ignore[return-value]
        _parse_cron_field(field, low, high)
        for field, (low, high) in zip(fields, CRON_RANGES)
    )


def cron_next(expr: str, base: datetime) -> datetime:
    minutes, hours, days, months, weekdays = parse_cron(expr)
    current = as_utc(base).replace(second=0, microsecond=0) + timedelta(minutes=1)
    for _ in range(366 * 24 * 60):
        if (
            current.minute in minutes
            and current.hour in hours
            and current.day in days
            and current.month in months
            and ((current.weekday() + 1) % 7) in weekdays
        ):
            return current
        current += timedelta(minutes=1)
    raise ValueError("cron expression has no matching time in the next year")


def validate_cron_expr(expr: str) -> None:
    try:
        cron_next(expr, utcnow())
    except ValueError as exc:
        raise ApiError("VALIDATION_ERROR", str(exc)) from exc


def _registry_or_default(registry: ActionRegistry | None, settings: Settings) -> ActionRegistry:
    return registry or build_default_registry(settings)


class SchedulerService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        metrics: Metrics | None = None,
        registry: ActionRegistry | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.metrics = metrics or Metrics()
        self.registry = registry

    @staticmethod
    def to_dict(op: ScheduledOp) -> dict[str, Any]:
        return {
            "schedule_id": op.schedule_id,
            "name": op.name,
            "cron": op.cron,
            "action": op.action,
            "target": op.target,
            "params": op.params or {},
            "enabled": bool(op.enabled),
            "next_run_at": isoformat_z(op.next_run_at),
            "last_run_at": isoformat_z(op.last_run_at),
            "last_job_id": op.last_job_id,
            "created_by": op.created_by,
            "created_at": isoformat_z(op.created_at),
            "updated_at": isoformat_z(op.updated_at),
        }

    def _get_schedule(self, schedule_id: str) -> ScheduledOp:
        op = self.session.scalar(
            select(ScheduledOp).where(ScheduledOp.schedule_id == schedule_id)
        )
        if op is None:
            raise ApiError("NOT_FOUND", f"Scheduled op not found: {schedule_id}")
        return op

    def create_schedule(
        self, request: ScheduledOpCreate, *, actor: str
    ) -> dict[str, Any]:
        registry = _registry_or_default(self.registry, self.settings)
        definition = registry.get(request.action)
        if definition is None:
            raise ApiError("UNKNOWN_ACTION_ID", f"Action is not registered: {request.action}")
        if definition.requires_human or not definition.auto_execute:
            raise ApiError(
                "FORBIDDEN_ACTION",
                "Scheduled actions must be registered auto-executable low-risk actions",
            )
        validator = Draft202012Validator(definition.schema)
        if not validator.is_valid(request.params):
            raise ApiError(
                "VALIDATION_ERROR",
                "Scheduled op params do not match the registered Action schema",
            )
        validate_cron_expr(request.cron)
        now = utcnow()
        try:
            next_run = cron_next(request.cron, now)
        except ValueError as exc:
            raise ApiError("VALIDATION_ERROR", str(exc)) from exc
        op = ScheduledOp(
            schedule_id=f"SCH-{now.year}-{secrets.token_hex(5).upper()}",
            name=request.name,
            cron=request.cron.strip(),
            action=request.action,
            target=request.target,
            params=redact_data(request.params),
            enabled=request.enabled,
            next_run_at=next_run,
            created_by=actor[:128],
            created_at=now,
            updated_at=now,
        )
        self.session.add(op)
        self.session.commit()
        return self.to_dict(op)

    def list_schedules(self, *, limit: int = 100, offset: int = 0) -> dict[str, Any]:
        rows = self.session.scalars(
            select(ScheduledOp)
            .order_by(ScheduledOp.next_run_at)
            .limit(limit)
            .offset(offset)
        ).all()
        return {"items": [self.to_dict(row) for row in rows], "limit": limit, "offset": offset}

    def disable_schedule(self, schedule_id: str) -> dict[str, Any]:
        op = self._get_schedule(schedule_id)
        op.enabled = False
        op.updated_at = utcnow()
        self.session.commit()
        return self.to_dict(op)

    def run_due(self, *, now: datetime | None = None) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        summary: dict[str, Any] = {"due": 0, "jobs_created": 0, "errors": []}
        rows = self.session.scalars(
            select(ScheduledOp).where(
                ScheduledOp.enabled.is_(True),
                ScheduledOp.next_run_at <= current,
            )
        ).all()
        job_service = JobService(
            self.session, self.settings, metrics=self.metrics
        )
        registry = _registry_or_default(self.registry, self.settings)
        for op in rows:
            summary["due"] += 1
            definition = registry.get(op.action)
            if definition is None:
                summary["errors"].append(
                    {"schedule_id": op.schedule_id, "error": "action_not_registered"}
                )
                op.next_run_at = cron_next(op.cron, current)
                op.updated_at = current
                continue
            params = op.params if isinstance(op.params, dict) else {}
            if not Draft202012Validator(definition.schema).is_valid(params):
                summary["errors"].append(
                    {"schedule_id": op.schedule_id, "error": "invalid_params"}
                )
                op.next_run_at = cron_next(op.cron, current)
                op.updated_at = current
                continue
            try:
                job = job_service.create_job(
                    action=op.action,
                    target=op.target,
                    params=params,
                    source="schedule",
                    requested_by=op.created_by,
                    risk_level=definition.risk_level,
                    idempotency_key=f"schedule:{op.schedule_id}:{isoformat_z(op.next_run_at)}",
                )
                op.last_job_id = job["job_id"]
                summary["jobs_created"] += 1
                self.metrics.inc("aiops_scheduled_jobs_total")
            except ApiError as exc:
                summary["errors"].append(
                    {"schedule_id": op.schedule_id, "error": exc.code}
                )
            op.last_run_at = current
            op.updated_at = current
            op.next_run_at = cron_next(op.cron, current)
        self.session.commit()
        return summary


class RolloutService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        metrics: Metrics | None = None,
        registry: ActionRegistry | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.metrics = metrics or Metrics()
        self.registry = registry

    @staticmethod
    def to_dict(rollout: BatchRollout) -> dict[str, Any]:
        batches = rollout.batches if isinstance(rollout.batches, list) else []
        return {
            "rollout_id": rollout.rollout_id,
            "name": rollout.name,
            "action": rollout.action,
            "params": rollout.params or {},
            "targets": list(rollout.targets or []),
            "batches": batches,
            "batch_size": int(rollout.batch_size or 1),
            "status": rollout.status,
            "current_batch": int(rollout.current_batch or 0),
            "total_batches": len(batches),
            "failure_reason": rollout.failure_reason,
            "created_by": rollout.created_by,
            "created_at": isoformat_z(rollout.created_at),
            "updated_at": isoformat_z(rollout.updated_at),
            "finished_at": isoformat_z(rollout.finished_at),
        }

    def _get_rollout(self, rollout_id: str) -> BatchRollout:
        rollout = self.session.scalar(
            select(BatchRollout).where(BatchRollout.rollout_id == rollout_id)
        )
        if rollout is None:
            raise ApiError("NOT_FOUND", f"Rollout not found: {rollout_id}")
        return rollout

    def get_rollout(self, rollout_id: str) -> dict[str, Any]:
        return self.to_dict(self._get_rollout(rollout_id))

    def _validate_action(self, action: str, params: dict[str, Any]) -> Any:
        registry = _registry_or_default(self.registry, self.settings)
        definition = registry.get(action)
        if definition is None:
            raise ApiError("UNKNOWN_ACTION_ID", f"Action is not registered: {action}")
        if definition.requires_human or not definition.auto_execute:
            raise ApiError(
                "FORBIDDEN_ACTION",
                "Rollout actions must be registered auto-executable low-risk actions",
            )
        if not Draft202012Validator(definition.schema).is_valid(params):
            raise ApiError(
                "VALIDATION_ERROR",
                "Rollout params do not match the registered Action schema",
            )
        return definition

    def _start_batch(self, rollout: BatchRollout, index: int, *, now: datetime) -> None:
        batches = [dict(batch) for batch in rollout.batches]
        batch = batches[index]
        definition = self._validate_action(
            rollout.action, rollout.params if isinstance(rollout.params, dict) else {}
        )
        job_service = JobService(
            self.session, self.settings, metrics=self.metrics
        )
        job_ids: list[str] = []
        for target in batch.get("targets", []):
            job = job_service.create_job(
                action=rollout.action,
                target=str(target),
                params=rollout.params if isinstance(rollout.params, dict) else {},
                source="rollout",
                requested_by=rollout.created_by,
                risk_level=definition.risk_level,
                idempotency_key=f"rollout:{rollout.rollout_id}:{index}:{target}",
            )
            job_ids.append(job["job_id"])
        batch["job_ids"] = job_ids
        batch["status"] = "RUNNING"
        batches[index] = batch
        rollout.batches = batches
        rollout.current_batch = index
        rollout.status = "RUNNING"
        rollout.updated_at = now
        self.metrics.inc("aiops_rollout_batches_started_total")

    def create_rollout(
        self, request: BatchRolloutCreate, *, actor: str
    ) -> dict[str, Any]:
        definition = self._validate_action(request.action, request.params)
        machines = MachineService(
            self.session,
            offline_seconds=self.settings.machine_offline_seconds,
        )
        for target in request.targets:
            machines.get_machine(target)
        targets = list(request.targets)
        batches: list[dict[str, Any]] = []
        cursor = 0
        if request.canary and len(targets) > 1:
            batches.append(
                {
                    "index": 0,
                    "targets": [targets[0]],
                    "job_ids": [],
                    "status": "PENDING",
                }
            )
            cursor = 1
        while cursor < len(targets):
            chunk = targets[cursor : cursor + request.batch_size]
            batches.append(
                {
                    "index": len(batches),
                    "targets": chunk,
                    "job_ids": [],
                    "status": "PENDING",
                }
            )
            cursor += request.batch_size
        now = utcnow()
        rollout = BatchRollout(
            rollout_id=f"ROL-{now.year}-{secrets.token_hex(5).upper()}",
            name=request.name,
            action=request.action,
            params=redact_data(request.params),
            targets=targets,
            batches=batches,
            batch_size=request.batch_size,
            status="PENDING",
            current_batch=0,
            created_by=actor[:128],
            created_at=now,
            updated_at=now,
        )
        self.session.add(rollout)
        self.session.flush()
        self._start_batch(rollout, 0, now=now)
        self.session.commit()
        self.metrics.inc("aiops_rollouts_created_total")
        return self.to_dict(rollout)

    def advance_rollout(
        self, rollout_id: str, *, now: datetime | None = None
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        rollout = self._get_rollout(rollout_id)
        if rollout.status in {"SUCCEEDED", "FAILED", "CANCELED"}:
            return self.to_dict(rollout)
        batches = [dict(batch) for batch in rollout.batches]
        if not batches:
            rollout.status = "FAILED"
            rollout.failure_reason = "no batches"
            rollout.finished_at = current
            self.session.commit()
            return self.to_dict(rollout)
        index = max(0, min(int(rollout.current_batch or 0), len(batches) - 1))
        batch = batches[index]
        if batch.get("status") == "PENDING":
            self._start_batch(rollout, index, now=current)
            self.session.commit()
            return self.to_dict(rollout)
        job_service = JobService(
            self.session, self.settings, metrics=self.metrics
        )
        statuses: list[str] = []
        for job_id in batch.get("job_ids", []):
            try:
                statuses.append(str(job_service.get_job(job_id).get("status")))
            except ApiError:
                statuses.append("EXPIRED")
        failed = [
            job_id
            for job_id, status in zip(batch.get("job_ids", []), statuses)
            if status in {"FAILED", "CANCELED", "EXPIRED"}
        ]
        if failed:
            batch["status"] = "FAILED"
            batches[index] = batch
            rollout.batches = batches
            rollout.status = "FAILED"
            rollout.failure_reason = f"batch {index} failed jobs: {', '.join(failed)}"
            rollout.finished_at = current
            rollout.updated_at = current
            self.session.commit()
            self.metrics.inc("aiops_rollouts_failed_total")
            return self.to_dict(rollout)
        if any(status not in {"SUCCEEDED"} for status in statuses):
            return self.to_dict(rollout)
        batch["status"] = "SUCCEEDED"
        batches[index] = batch
        rollout.batches = batches
        if index + 1 < len(batches):
            self._start_batch(rollout, index + 1, now=current)
        else:
            rollout.status = "SUCCEEDED"
            rollout.finished_at = current
            rollout.updated_at = current
            self.metrics.inc("aiops_rollouts_succeeded_total")
        self.session.commit()
        return self.to_dict(rollout)

    def advance_active(self, *, now: datetime | None = None) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        rows = self.session.scalars(
            select(BatchRollout).where(
                BatchRollout.status.in_(("PENDING", "RUNNING"))
            )
        ).all()
        summary = {"checked": 0, "advanced": 0, "errors": []}
        for rollout in rows:
            summary["checked"] += 1
            before_status = rollout.status
            before_batch = rollout.current_batch
            try:
                updated = self.advance_rollout(rollout.rollout_id, now=current)
                if (
                    updated["status"] != before_status
                    or updated["current_batch"] != before_batch
                ):
                    summary["advanced"] += 1
            except Exception as exc:  # noqa: BLE001 - keep scanning other rollouts
                summary["errors"].append(
                    {"rollout_id": rollout.rollout_id, "error": type(exc).__name__}
                )
        return summary

    def cancel_rollout(self, rollout_id: str) -> dict[str, Any]:
        rollout = self._get_rollout(rollout_id)
        if rollout.status in {"SUCCEEDED", "FAILED", "CANCELED"}:
            return self.to_dict(rollout)
        now = utcnow()
        job_service = JobService(self.session, self.settings, metrics=self.metrics)
        for batch in rollout.batches or []:
            for job_id in batch.get("job_ids", []):
                try:
                    job_service.cancel_job(job_id, "rollout canceled")
                except ApiError:
                    pass
            batch["status"] = "CANCELED"
        rollout.status = "CANCELED"
        rollout.failure_reason = "canceled by operator"
        rollout.finished_at = now
        rollout.updated_at = now
        self.session.commit()
        self.metrics.inc("aiops_rollouts_canceled_total")
        return self.to_dict(rollout)
