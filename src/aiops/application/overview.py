"""Read-only aggregate data for the Dashboard data panel.

The overview deliberately queries only persisted control-plane tables so the
panel stays useful after API restarts; AI usage is derived from recorded
incident diagnosis events rather than worker-local logs.
"""

from __future__ import annotations

import os
import resource
from collections import Counter, defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from sqlalchemy import func, or_, select, text
from sqlalchemy.orm import Session

from aiops.application.jobs import ACTIVE_JOB_STATUSES, FAILED, SUCCEEDED, CANCELED
from aiops.application.machines import MachineService, machine_status
from aiops.domain.state_machine import (
    AI_ANALYZING,
    ALL_STATUSES,
    AWAITING_HUMAN,
    CLOSED,
    ESCALATED,
    FAILED as INCIDENT_FAILED,
    SUPPRESSED,
)
from aiops.infrastructure.config import Settings
from aiops.infrastructure.persistence.models import (
    Incident,
    IncidentApproval,
    IncidentEvent,
    Job,
    Machine,
    MachineInventory,
    User,
    UserToken,
)
from aiops.infrastructure.security import as_utc, isoformat_z, utcnow


def _round_seconds(value: float | None) -> float | None:
    if value is None:
        return None
    return round(max(0.0, float(value)), 3)


def _duration_seconds(start: Any, end: Any) -> float | None:
    if start is None or end is None:
        return None
    try:
        return max(0.0, (as_utc(end) - as_utc(start)).total_seconds())
    except (TypeError, ValueError):
        return None


def _percentile(values: list[float], fraction: float) -> float | None:
    if not values:
        return None
    ordered = sorted(values)
    if len(ordered) == 1:
        return ordered[0]
    position = (len(ordered) - 1) * fraction
    lower = int(position)
    upper = min(lower + 1, len(ordered) - 1)
    if lower == upper:
        return ordered[lower]
    weight = position - lower
    return ordered[lower] + (ordered[upper] - ordered[lower]) * weight


def _latency_summary(values: list[float]) -> dict[str, Any]:
    cleaned = [max(0.0, float(value)) for value in values]
    return {
        "samples": len(cleaned),
        "avg_seconds": _round_seconds(sum(cleaned) / len(cleaned)) if cleaned else None,
        "p95_seconds": _round_seconds(_percentile(cleaned, 0.95)),
    }


def _scope_filter(statement: Any, model: Any, scope: frozenset[str] | None) -> Any:
    if scope is not None:
        statement = statement.where(model.machine_id.in_(tuple(scope)))
    return statement


def _process_resources(started_at: datetime | None, session: Session) -> dict[str, Any]:
    memory_mb: float | None = None
    try:
        page_size = os.sysconf("SC_PAGE_SIZE")
        with open("/proc/self/statm", encoding="utf-8") as handle:
            parts = handle.read().split()
        if len(parts) >= 2:
            memory_mb = round(int(parts[1]) * page_size / (1024 * 1024), 2)
    except (AttributeError, OSError, ValueError):
        try:
            max_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
            # Linux reports KiB, macOS reports bytes.
            divisor = 1024 * 1024 if os.uname().sysname == "Darwin" else 1024
            memory_mb = round(max_rss / divisor, 2)
        except (AttributeError, OSError, ValueError):
            memory_mb = None
    cpu_seconds: float | None = None
    try:
        usage = resource.getrusage(resource.RUSAGE_SELF)
        cpu_seconds = round(usage.ru_utime + usage.ru_stime, 2)
    except (AttributeError, OSError, ValueError):
        cpu_seconds = None
    database_status = "ok"
    try:
        session.execute(text("SELECT 1"))
    except Exception:
        database_status = "error"
    uptime_seconds = None
    if started_at is not None:
        uptime_seconds = _round_seconds(
            (utcnow() - as_utc(started_at)).total_seconds()
        )
    return {
        "process_memory_mb": memory_mb,
        "process_cpu_seconds": cpu_seconds,
        "process_uptime_seconds": uptime_seconds,
        "process_started_at": isoformat_z(started_at),
        "database_status": database_status,
    }


class DashboardOverviewService:
    def __init__(
        self,
        session: Session,
        settings: Settings,
        *,
        started_at: datetime | None = None,
    ) -> None:
        self.session = session
        self.settings = settings
        self.started_at = started_at

    def _incidents(self, scope: frozenset[str] | None, current: datetime) -> dict[str, Any]:
        status_stmt = _scope_filter(
            select(Incident.status, func.count()).group_by(Incident.status),
            Incident,
            scope,
        )
        by_status = {status: 0 for status in ALL_STATUSES}
        for status, count in self.session.execute(status_stmt).all():
            by_status[str(status)] = int(count)
        total = sum(by_status.values())
        active = total - by_status.get(CLOSED, 0) - by_status.get(SUPPRESSED, 0)
        since_24h = current - timedelta(hours=24)
        created_24h = self.session.scalar(
            _scope_filter(
                select(func.count()).select_from(Incident).where(
                    Incident.created_at >= since_24h
                ),
                Incident,
                scope,
            )
        )
        closed_24h = self.session.scalar(
            _scope_filter(
                select(func.count()).select_from(Incident).where(
                    Incident.closed_at.isnot(None),
                    Incident.closed_at >= since_24h,
                ),
                Incident,
                scope,
            )
        )

        start_date = (current - timedelta(days=6)).date()
        since_trend = datetime(
            start_date.year, start_date.month, start_date.day, tzinfo=timezone.utc
        )
        trend_rows = self.session.execute(
            _scope_filter(
                select(Incident.created_at, Incident.closed_at).where(
                    or_(
                        Incident.created_at >= since_trend,
                        Incident.closed_at >= since_trend,
                    )
                ),
                Incident,
                scope,
            )
        ).all()
        trend_dates = [
            (start_date + timedelta(days=offset)).isoformat() for offset in range(7)
        ]
        created_by_day = Counter()
        closed_by_day = Counter()
        for created_at, closed_at in trend_rows:
            if created_at is not None:
                day = as_utc(created_at).date().isoformat()
                if day in trend_dates:
                    created_by_day[day] += 1
            if closed_at is not None:
                day = as_utc(closed_at).date().isoformat()
                if day in trend_dates:
                    closed_by_day[day] += 1
        trend = [
            {
                "date": day,
                "created": int(created_by_day.get(day, 0)),
                "closed": int(closed_by_day.get(day, 0)),
            }
            for day in trend_dates
        ]

        return {
            "total": total,
            "active": active,
            "by_status": by_status,
            "last_24h_created": int(created_24h or 0),
            "last_24h_closed": int(closed_24h or 0),
            "escalated": by_status.get(ESCALATED, 0),
            "awaiting_human": by_status.get(AWAITING_HUMAN, 0),
            "failed": by_status.get(INCIDENT_FAILED, 0),
            "ai_analyzing": by_status.get(AI_ANALYZING, 0),
            "trend": trend,
        }

    def _approvals(self, scope: frozenset[str] | None, current: datetime) -> dict[str, Any]:
        decision_stmt = _scope_filter(
            select(IncidentApproval.decision, func.count())
            .join(Incident, Incident.incident_id == IncidentApproval.incident_id)
            .group_by(IncidentApproval.decision),
            Incident,
            scope,
        )
        decisions = {"pending": 0, "approved": 0, "rejected": 0, "superseded": 0}
        for decision, count in self.session.execute(decision_stmt).all():
            decisions[str(decision)] = int(count)
        pending_rows = self.session.execute(
            _scope_filter(
                select(IncidentApproval.created_at, IncidentApproval.expires_at).where(
                    IncidentApproval.decision == "pending"
                ),
                Incident,
                scope,
            ).join(Incident, Incident.incident_id == IncidentApproval.incident_id)
        ).all()
        expired = 0
        oldest_created: datetime | None = None
        for created_at, expires_at in pending_rows:
            if expires_at is not None and as_utc(expires_at) <= current:
                expired += 1
            if created_at is not None and (
                oldest_created is None or as_utc(created_at) < as_utc(oldest_created)
            ):
                oldest_created = created_at
        decided_rows = self.session.execute(
            _scope_filter(
                select(
                    IncidentApproval.created_at,
                    IncidentApproval.decided_at,
                )
                .join(Incident, Incident.incident_id == IncidentApproval.incident_id)
                .where(
                    IncidentApproval.decision != "pending",
                    IncidentApproval.decided_at.isnot(None),
                )
                .order_by(IncidentApproval.decided_at.desc())
                .limit(500),
                Incident,
                scope,
            )
        ).all()
        wait_values = [
            value
            for created_at, decided_at in decided_rows
            if (value := _duration_seconds(created_at, decided_at)) is not None
        ]
        return {
            "decisions": decisions,
            "pending": decisions.get("pending", 0),
            "expired_pending": expired,
            "oldest_pending_created_at": isoformat_z(oldest_created),
            "wait": _latency_summary(wait_values),
        }

    def _machines(self, scope: frozenset[str] | None, current: datetime) -> dict[str, Any]:
        statement = select(Machine).order_by(Machine.machine_id)
        if scope is not None:
            statement = statement.where(Machine.machine_id.in_(tuple(scope)))
        machines = self.session.scalars(statement).all()
        machine_ids = [machine.machine_id for machine in machines]
        inventories: dict[str, MachineInventory] = {}
        if machine_ids:
            for inventory in self.session.scalars(
                select(MachineInventory).where(
                    MachineInventory.machine_id.in_(machine_ids)
                )
            ).all():
                inventories[inventory.machine_id] = inventory

        items: list[dict[str, Any]] = []
        status_counts = Counter()
        enabled_count = 0
        inventory_ok = 0
        inventory_attention = 0
        inventory_missing = 0
        runtime_ok = 0
        runtime_attention = 0
        runtime_unknown = 0
        secret_findings_total = 0
        for machine in machines:
            status = machine_status(
                machine,
                offline_seconds=self.settings.machine_offline_seconds,
                now=current,
            )
            status_counts[status] += 1
            if machine.enabled:
                enabled_count += 1
            inventory = inventories.get(machine.machine_id)
            report = (
                inventory.report if inventory and isinstance(inventory.report, dict) else {}
            )
            inv_ok: bool | None = None
            runtime_value: bool | None = None
            secret_findings: int | None = None
            counts: dict[str, int] = {}
            if inventory is not None:
                inv_ok = bool(report.get("inventory_ok", inventory.ok))
                raw_runtime = report.get("runtime_ok")
                if isinstance(raw_runtime, bool):
                    runtime_value = raw_runtime
                if inv_ok:
                    inventory_ok += 1
                else:
                    inventory_attention += 1
                if runtime_value is True:
                    runtime_ok += 1
                elif runtime_value is False:
                    runtime_attention += 1
                else:
                    runtime_unknown += 1
                secret_scan = report.get("secret_scan")
                if isinstance(secret_scan, dict) and isinstance(
                    secret_scan.get("findings_count"), int
                ):
                    secret_findings = int(secret_scan["findings_count"])
                    secret_findings_total += secret_findings
                if isinstance(inventory.counts, dict):
                    counts = {
                        str(key): int(value)
                        for key, value in inventory.counts.items()
                        if isinstance(value, (int, float)) and not isinstance(value, bool)
                    }
            else:
                inventory_missing += 1
                runtime_unknown += 1
            items.append(
                {
                    "machine_id": machine.machine_id,
                    "name": machine.name,
                    "transport": machine.transport,
                    "environment": machine.environment,
                    "enabled": bool(machine.enabled),
                    "status": status,
                    "last_seen_at": isoformat_z(machine.last_seen_at),
                    "inventory_received_at": (
                        isoformat_z(inventory.received_at)
                        if inventory is not None
                        else None
                    ),
                    "inventory_ok": inv_ok,
                    "runtime_ok": runtime_value,
                    "secret_findings_count": secret_findings,
                    "counts": counts,
                }
            )
        return {
            "items": items,
            "total": len(machines),
            "enabled": enabled_count,
            "by_status": {
                key: int(status_counts.get(key, 0))
                for key in ("online", "offline", "registered", "disabled")
            },
            "online": int(status_counts.get("online", 0)),
            "offline": int(status_counts.get("offline", 0)),
            "registered": int(status_counts.get("registered", 0)),
            "disabled": int(status_counts.get("disabled", 0)),
            "inventory_ok": inventory_ok,
            "inventory_attention": inventory_attention,
            "inventory_missing": inventory_missing,
            "runtime_ok": runtime_ok,
            "runtime_attention": runtime_attention,
            "runtime_unknown": runtime_unknown,
            "secret_findings_total": secret_findings_total,
        }

    def _jobs(self, scope: frozenset[str] | None, current: datetime) -> dict[str, Any]:
        status_stmt = _scope_filter(
            select(Job.status, func.count()).group_by(Job.status),
            Job,
            scope,
        )
        by_status = {
            key: int(value)
            for key, value in self.session.execute(status_stmt).all()
        }
        source_stmt = _scope_filter(
            select(Job.source, Job.status, func.count()).group_by(
                Job.source, Job.status
            ),
            Job,
            scope,
        )
        source_status: dict[str, dict[str, int]] = defaultdict(dict)
        for source, status, count in self.session.execute(source_stmt).all():
            source_status[str(source)][str(status)] = int(count)
        by_source = {
            source: {
                "total": sum(statuses.values()),
                "by_status": dict(statuses),
            }
            for source, statuses in sorted(source_status.items())
        }

        since_24h = current - timedelta(hours=24)
        recent_stmt = _scope_filter(
            select(Job.status, Job.started_at, Job.claimed_at, Job.created_at, Job.finished_at)
            .where(
                or_(Job.finished_at >= since_24h, Job.claimed_at >= since_24h),
            )
            .order_by(Job.updated_at.desc())
            .limit(500),
            Job,
            scope,
        )
        recent_rows = self.session.execute(recent_stmt).all()
        recent_finished = Counter()
        execution_seconds: list[float] = []
        queue_seconds: list[float] = []
        for status, started_at, claimed_at, created_at, finished_at in recent_rows:
            if finished_at is not None and as_utc(finished_at) >= since_24h:
                recent_finished[str(status)] += 1
            if status in (SUCCEEDED, FAILED):
                duration = _duration_seconds(
                    started_at or claimed_at or created_at, finished_at
                )
                if duration is not None:
                    execution_seconds.append(duration)
            if claimed_at is not None:
                queue_wait = _duration_seconds(created_at, claimed_at)
                if queue_wait is not None:
                    queue_seconds.append(queue_wait)
        succeeded = int(recent_finished.get(SUCCEEDED, 0))
        failed = int(recent_finished.get(FAILED, 0))
        canceled = int(recent_finished.get(CANCELED, 0))
        denominator = succeeded + failed
        return {
            "total": sum(by_status.values()),
            "active": sum(int(by_status.get(status, 0)) for status in ACTIVE_JOB_STATUSES),
            "by_status": by_status,
            "by_source": by_source,
            "last_24h": {
                "succeeded": succeeded,
                "failed": failed,
                "canceled": canceled,
                "success_rate": round(succeeded / denominator, 4)
                if denominator
                else None,
            },
            "execution": _latency_summary(execution_seconds),
            "queue_wait": _latency_summary(queue_seconds),
        }

    def _ai_agents(
        self, scope: frozenset[str] | None, current: datetime
    ) -> dict[str, Any]:
        diagnoses_total = self.session.scalar(
            _scope_filter(
                select(func.count()).select_from(Incident).where(
                    Incident.ai_diagnosis.isnot(None)
                ),
                Incident,
                scope,
            )
        )
        since_30d = current - timedelta(days=30)
        event_stmt = (
            select(IncidentEvent, Incident.created_at)
            .join(Incident, Incident.incident_id == IncidentEvent.incident_id)
            .where(
                IncidentEvent.event_type == "ai_diagnosis_received",
                IncidentEvent.created_at >= since_30d,
            )
            .order_by(IncidentEvent.created_at.desc())
            .limit(2000)
        )
        event_stmt = _scope_filter(event_stmt, Incident, scope)
        event_rows = self.session.execute(event_stmt).all()
        providers = Counter()
        actions = Counter()
        risks = Counter()
        require_human = 0
        auto_executable = 0
        latency_values: list[float] = []
        for event, incident_created_at in event_rows:
            input_data = event.input if isinstance(event.input, dict) else {}
            output_data = event.output if isinstance(event.output, dict) else {}
            provider = str(input_data.get("provider") or "unknown")
            agent_id = str(input_data.get("agent_id") or "unknown")
            providers[f"{provider} / {agent_id}"] += 1
            action = output_data.get("proposed_action")
            if action:
                actions[str(action)] += 1
            risk = str(output_data.get("risk_level") or "unknown")
            risks[risk] += 1
            if output_data.get("require_human") is True:
                require_human += 1
            if output_data.get("auto_executable") is True:
                auto_executable += 1
            duration = _duration_seconds(incident_created_at, event.created_at)
            if duration is not None:
                latency_values.append(duration)

        ai_approval_stmt = _scope_filter(
            select(IncidentApproval.decision, func.count())
            .join(Incident, Incident.incident_id == IncidentApproval.incident_id)
            .where(Incident.ai_diagnosis.isnot(None))
            .group_by(IncidentApproval.decision),
            Incident,
            scope,
        )
        ai_approvals = {
            str(decision): int(count)
            for decision, count in self.session.execute(ai_approval_stmt).all()
        }
        ai_jobs_stmt = _scope_filter(
            select(Job.status, func.count())
            .where(Job.source == "ai")
            .group_by(Job.status),
            Job,
            scope,
        )
        ai_jobs = {
            str(status): int(count)
            for status, count in self.session.execute(ai_jobs_stmt).all()
        }
        return {
            "window_days": 30,
            "diagnoses_total": int(diagnoses_total or 0),
            "diagnosis_events_30d": len(event_rows),
            "providers": [
                {"label": label, "count": count}
                for label, count in providers.most_common()
            ],
            "actions": [
                {"action": action, "count": count}
                for action, count in actions.most_common(10)
            ],
            "risk_levels": dict(risks),
            "require_human": require_human,
            "auto_executable": auto_executable,
            "approval_decisions": ai_approvals,
            "jobs": {
                "total": sum(ai_jobs.values()),
                "by_status": ai_jobs,
                "active": sum(
                    count
                    for status, count in ai_jobs.items()
                    if status in ACTIVE_JOB_STATUSES
                ),
            },
            "latency": _latency_summary(latency_values),
        }

    def incidents_summary(
        self,
        *,
        machine_scope: frozenset[str] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        incidents = self._incidents(machine_scope, current)
        severity_order = ("critical", "high", "medium", "low", "info", "warning")
        by_severity = {severity: 0 for severity in severity_order}
        for severity, count in self.session.execute(
            _scope_filter(
                select(Incident.severity, func.count()).group_by(Incident.severity),
                Incident,
                machine_scope,
            )
        ).all():
            by_severity[str(severity)] = int(count)
        top_services = [
            {"label": str(service), "count": int(count)}
            for service, count in self.session.execute(
                _scope_filter(
                    select(Incident.service, func.count())
                    .group_by(Incident.service)
                    .order_by(func.count().desc())
                    .limit(5),
                    Incident,
                    machine_scope,
                )
            ).all()
        ]
        return {
            "schema_version": 1,
            "generated_at": isoformat_z(current),
            "scope": {
                "restricted": machine_scope is not None,
                "machine_ids": sorted(machine_scope)
                if machine_scope is not None
                else None,
            },
            "total": incidents["total"],
            "active": incidents["active"],
            "by_status": incidents["by_status"],
            "by_severity": by_severity,
            "last_24h_created": incidents["last_24h_created"],
            "last_24h_closed": incidents["last_24h_closed"],
            "awaiting_human": incidents["awaiting_human"],
            "escalated": incidents["escalated"],
            "failed": incidents["failed"],
            "ai_analyzing": incidents["ai_analyzing"],
            "trend": incidents["trend"],
            "top_services": top_services,
        }

    def machines_summary(
        self,
        *,
        machine_scope: frozenset[str] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        machines = self._machines(machine_scope, current)
        transports = Counter(
            str(item.get("transport") or "unknown") for item in machines["items"]
        )
        environments = Counter(
            str(item.get("environment") or "unknown") for item in machines["items"]
        )
        resource_map = MachineService(
            self.session,
            offline_seconds=self.settings.machine_offline_seconds,
        ).latest_resource_map(
            [str(item["machine_id"]) for item in machines["items"]],
            stale_seconds=self.settings.machine_offline_seconds,
            now=current,
        )

        def average(values: list[float]) -> float | None:
            return round(sum(values) / len(values), 2) if values else None

        def maximum(values: list[float]) -> float | None:
            return round(max(values), 2) if values else None

        cpu_values = [
            float(item["cpu_usage_percent"])
            for item in resource_map.values()
            if item.get("cpu_usage_percent") is not None
        ]
        memory_values = [
            float(item["memory_usage_percent"])
            for item in resource_map.values()
            if item.get("memory_usage_percent") is not None
        ]
        disk_values = [
            float(item["disk_usage_percent"])
            for item in resource_map.values()
            if item.get("disk_usage_percent") is not None
        ]
        gpu_util_values = [
            float(item["gpu"]["avg_utilization_percent"])
            for item in resource_map.values()
            if item.get("gpu", {}).get("count", 0) > 0
            and item["gpu"].get("avg_utilization_percent") is not None
        ]
        gpu_mem_values = [
            float(item["gpu"]["avg_memory_usage_percent"])
            for item in resource_map.values()
            if item.get("gpu", {}).get("count", 0) > 0
            and item["gpu"].get("avg_memory_usage_percent") is not None
        ]
        rate_rx = [
            float(item["network_rate"]["rx_bytes_per_sec"])
            for item in resource_map.values()
            if item.get("network_rate", {}).get("rx_bytes_per_sec") is not None
        ]
        rate_tx = [
            float(item["network_rate"]["tx_bytes_per_sec"])
            for item in resource_map.values()
            if item.get("network_rate", {}).get("tx_bytes_per_sec") is not None
        ]
        per_machine = []
        for machine_id in sorted(resource_map):
            item = resource_map[machine_id]
            per_machine.append(
                {
                    "machine_id": machine_id,
                    "collected_at": item["collected_at"],
                    "source": item["source"],
                    "stale": item["stale"],
                    "cpu_usage_percent": item["cpu_usage_percent"],
                    "cpu_cores": item["cpu"]["cores"],
                    "load_1": item["cpu"]["load_1"],
                    "memory_usage_percent": item["memory_usage_percent"],
                    "disk_usage_percent": item["disk_usage_percent"],
                    "gpu_count": item["gpu"]["count"],
                    "gpu_avg_utilization_percent": item["gpu"]["avg_utilization_percent"],
                    "gpu_avg_memory_usage_percent": item["gpu"]["avg_memory_usage_percent"],
                    "network_rx_bytes": item["network"]["rx_bytes_total"],
                    "network_tx_bytes": item["network"]["tx_bytes_total"],
                    "network_rx_bytes_per_sec": item["network_rate"]["rx_bytes_per_sec"],
                    "network_tx_bytes_per_sec": item["network_rate"]["tx_bytes_per_sec"],
                }
            )
        latest_collected = [
            item["collected_at"] for item in resource_map.values()
        ]
        resources_summary = {
            "machines_reporting": len(resource_map),
            "machines_stale": sum(
                1 for item in resource_map.values() if item.get("stale")
            ),
            "avg_cpu_usage_percent": average(cpu_values),
            "max_cpu_usage_percent": maximum(cpu_values),
            "avg_memory_usage_percent": average(memory_values),
            "max_memory_usage_percent": maximum(memory_values),
            "avg_disk_usage_percent": average(disk_values),
            "max_disk_usage_percent": maximum(disk_values),
            "gpu_total": sum(
                int(item["gpu"]["count"]) for item in resource_map.values()
            ),
            "gpu_avg_utilization_percent": average(gpu_util_values),
            "gpu_avg_memory_usage_percent": average(gpu_mem_values),
            "network_rx_bytes_total": sum(
                int(item["network"]["rx_bytes_total"] or 0)
                for item in resource_map.values()
            ),
            "network_tx_bytes_total": sum(
                int(item["network"]["tx_bytes_total"] or 0)
                for item in resource_map.values()
            ),
            "network_rx_bytes_per_sec": (
                round(sum(rate_rx), 2) if rate_rx else None
            ),
            "network_tx_bytes_per_sec": (
                round(sum(rate_tx), 2) if rate_tx else None
            ),
            "latest_collected_at": (
                max(latest_collected) if latest_collected else None
            ),
            "per_machine": per_machine,
        }
        return {
            "schema_version": 1,
            "generated_at": isoformat_z(current),
            "scope": {
                "restricted": machine_scope is not None,
                "machine_ids": sorted(machine_scope)
                if machine_scope is not None
                else None,
            },
            "total": machines["total"],
            "enabled": machines["enabled"],
            "online": machines["online"],
            "offline": machines["offline"],
            "registered": machines["registered"],
            "disabled": machines["disabled"],
            "by_status": machines["by_status"],
            "by_transport": dict(sorted(transports.items())),
            "by_environment": dict(sorted(environments.items())),
            "inventory_ok": machines["inventory_ok"],
            "inventory_attention": machines["inventory_attention"],
            "inventory_missing": machines["inventory_missing"],
            "runtime_ok": machines["runtime_ok"],
            "runtime_attention": machines["runtime_attention"],
            "runtime_unknown": machines["runtime_unknown"],
            "secret_findings_total": machines["secret_findings_total"],
            "resources": resources_summary,
        }

    def users_summary(
        self,
        *,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        users = self.session.scalars(
            select(User).order_by(User.created_at.asc(), User.id.asc())
        ).all()
        by_role = {"viewer": 0, "operator": 0, "admin": 0}
        active = 0
        inactive = 0
        scoped = 0
        unscoped = 0
        for user in users:
            by_role[str(user.role)] = by_role.get(str(user.role), 0) + 1
            if user.active:
                active += 1
            else:
                inactive += 1
            if user.machine_scope:
                scoped += 1
            else:
                unscoped += 1
        tokens = self.session.scalars(select(UserToken)).all()
        token_active = 0
        token_expired = 0
        token_revoked = 0
        for token in tokens:
            if token.revoked_at is not None:
                token_revoked += 1
            elif token.expires_at is not None and as_utc(token.expires_at) <= current:
                token_expired += 1
            else:
                token_active += 1
        return {
            "schema_version": 1,
            "generated_at": isoformat_z(current),
            "total": len(users),
            "active": active,
            "inactive": inactive,
            "by_role": by_role,
            "scoped": scoped,
            "unscoped": unscoped,
            "credentials": {
                "total": len(tokens),
                "active": token_active,
                "expired": token_expired,
                "revoked": token_revoked,
            },
        }

    def audit_summary(
        self,
        *,
        machine_scope: frozenset[str] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        scope_ids = tuple(sorted(machine_scope)) if machine_scope is not None else None

        def filtered(statement: Any) -> Any:
            statement = statement.join(
                Incident, Incident.incident_id == IncidentEvent.incident_id
            )
            if scope_ids is not None:
                statement = statement.where(Incident.machine_id.in_(scope_ids))
            return statement

        total = int(
            self.session.scalar(
                filtered(
                    select(func.count()).select_from(IncidentEvent)
                )
            )
            or 0
        )
        by_stage = {
            str(stage): int(count)
            for stage, count in self.session.execute(
                filtered(
                    select(IncidentEvent.stage, func.count()).group_by(
                        IncidentEvent.stage
                    )
                )
            ).all()
        }
        by_event_type = {
            str(event_type): int(count)
            for event_type, count in self.session.execute(
                filtered(
                    select(IncidentEvent.event_type, func.count())
                    .group_by(IncidentEvent.event_type)
                    .order_by(func.count().desc())
                    .limit(10)
                )
            ).all()
        }
        by_operator = {
            str(operator): int(count)
            for operator, count in self.session.execute(
                filtered(
                    select(IncidentEvent.operator, func.count())
                    .group_by(IncidentEvent.operator)
                    .order_by(func.count().desc())
                    .limit(10)
                )
            ).all()
        }
        since_24h = current - timedelta(hours=24)
        last_24h = int(
            self.session.scalar(
                filtered(
                    select(func.count())
                    .select_from(IncidentEvent)
                    .where(IncidentEvent.created_at >= since_24h)
                )
            )
            or 0
        )
        start_date = (current - timedelta(days=6)).date()
        since_trend = datetime(
            start_date.year, start_date.month, start_date.day, tzinfo=timezone.utc
        )
        trend_dates = [
            (start_date + timedelta(days=offset)).isoformat() for offset in range(7)
        ]
        counts_by_day = Counter()
        for (created_at,) in self.session.execute(
            filtered(
                select(IncidentEvent.created_at).where(
                    IncidentEvent.created_at >= since_trend
                )
            )
        ).all():
            if created_at is not None:
                day = as_utc(created_at).date().isoformat()
                if day in trend_dates:
                    counts_by_day[day] += 1
        trend = [
            {"date": day, "count": int(counts_by_day.get(day, 0))}
            for day in trend_dates
        ]
        return {
            "schema_version": 1,
            "generated_at": isoformat_z(current),
            "scope": {
                "restricted": machine_scope is not None,
                "machine_ids": sorted(machine_scope)
                if machine_scope is not None
                else None,
            },
            "total": total,
            "last_24h": last_24h,
            "by_stage": by_stage,
            "by_event_type": by_event_type,
            "by_operator": by_operator,
            "trend": trend,
        }

    def build(
        self,
        *,
        machine_scope: frozenset[str] | None = None,
        now: datetime | None = None,
    ) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        incidents = self._incidents(machine_scope, current)
        approvals = self._approvals(machine_scope, current)
        machines = self._machines(machine_scope, current)
        jobs = self._jobs(machine_scope, current)
        ai_agents = self._ai_agents(machine_scope, current)

        detection_values = [
            value
            for row in self.session.execute(
                _scope_filter(
                    select(Incident.occurred_at, Incident.created_at)
                    .order_by(Incident.created_at.desc())
                    .limit(500),
                    Incident,
                    machine_scope,
                )
            ).all()
            if (value := _duration_seconds(row[0], row[1])) is not None
        ]
        close_values = [
            value
            for created_at, closed_at in self.session.execute(
                _scope_filter(
                    select(Incident.created_at, Incident.closed_at)
                    .where(Incident.closed_at.isnot(None))
                    .order_by(Incident.closed_at.desc())
                    .limit(500),
                    Incident,
                    machine_scope,
                )
            ).all()
            if (value := _duration_seconds(created_at, closed_at)) is not None
        ]

        reasons: list[str] = []
        if machines["offline"]:
            reasons.append(f"{machines['offline']} 台机器离线")
        if machines["runtime_attention"]:
            reasons.append(f"{machines['runtime_attention']} 台机器 runtime 异常")
        if machines["secret_findings_total"]:
            reasons.append(f"{machines['secret_findings_total']} 个脱敏凭据发现")
        if approvals["expired_pending"]:
            reasons.append(f"{approvals['expired_pending']} 个待审批已过期")
        if incidents["escalated"]:
            reasons.append(f"{incidents['escalated']} 个故障已升级")
        if incidents["failed"]:
            reasons.append(f"{incidents['failed']} 个故障失败")
        if jobs["last_24h"]["failed"]:
            reasons.append(f"近 24 小时 {jobs['last_24h']['failed']} 个任务失败")
        state = "healthy" if not reasons else "attention"

        performance = {
            "latency": {
                "ai_diagnosis": _latency_summary(
                    [
                        value
                        for row in self.session.execute(
                            _scope_filter(
                                select(IncidentEvent, Incident.created_at)
                                .join(
                                    Incident,
                                    Incident.incident_id == IncidentEvent.incident_id,
                                )
                                .where(
                                    IncidentEvent.event_type
                                    == "ai_diagnosis_received"
                                )
                                .order_by(IncidentEvent.created_at.desc())
                                .limit(500),
                                Incident,
                                machine_scope,
                            )
                        ).all()
                        if (value := _duration_seconds(row[1], row[0].created_at))
                        is not None
                    ]
                ),
                "alert_detection": _latency_summary(detection_values),
                "incident_close": _latency_summary(close_values),
                "approval_wait": approvals["wait"],
                "job_execution": jobs["execution"],
                "job_queue_wait": jobs["queue_wait"],
            },
            "resources": _process_resources(self.started_at, self.session),
        }
        return {
            "schema_version": 1,
            "generated_at": isoformat_z(current),
            "scope": {
                "restricted": machine_scope is not None,
                "machine_ids": sorted(machine_scope) if machine_scope is not None else None,
            },
            "health": {
                "state": state,
                "reasons": reasons,
                "incidents": incidents,
                "approvals": approvals,
                "machines": {key: value for key, value in machines.items() if key != "items"},
                "jobs": {key: value for key, value in jobs.items() if key not in {"execution", "queue_wait"}},
            },
            "performance": performance,
            "agents": {
                "machines": machines,
                "ai": ai_agents,
            },
        }
