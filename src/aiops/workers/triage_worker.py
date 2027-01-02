"""Host-side auto-triage worker: dsh-pi diagnosis, safe remediation, escalation."""

from __future__ import annotations

import argparse
import json
import logging
import os
import signal
import sqlite3
import sys
import threading
import time
import uuid
from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Sequence

import httpx
from jsonschema import Draft202012Validator

from aiops.infrastructure.execution.action_wrapper.registry import ActionDefinition, ActionRegistry, build_default_registry
from aiops.infrastructure.execution.action_wrapper.wrapper import ActionWrapper
from aiops.infrastructure.integrations.ai.adapter import OpenClawAdapter
from aiops.infrastructure.integrations.ai.client import OpenClawError
from aiops.infrastructure.integrations.ai.context_collector import DiagnosticContextCollector
from aiops.infrastructure.integrations.ai.dsh_pi import DshPiClient, build_incident_context
from aiops.infrastructure.integrations.ai.dsh_pi_sdk import DshPiSdkClient, parse_model_routes
from aiops.infrastructure.integrations.approvals.notification import (
    NotificationAdapter,
    NotificationError,
    NotificationHubClient,
    build_recovery_feedback_card,
    build_recovery_feedback_notification,
    build_triage_diagnostic_card,
    build_triage_escalation_notification,
)
from aiops.infrastructure.config import Settings
from aiops.domain.errors import ApiError
from aiops.infrastructure.integrations.approvals.feishu_card import build_approval_card
from aiops.infrastructure.integrations.approvals.feishu_client import FeishuClient, FeishuError
from aiops.infrastructure.security import as_utc, isoformat_z, parse_datetime, redact_data, redact_text, utcnow

logger = logging.getLogger("aiops.triage_worker")

NON_REMEDIATION_ACTIONS = frozenset({"notify.send"})
QUOTA_RETRY_CODES = frozenset({"AI_QUOTA_EXHAUSTED", "AI_RATE_LIMITED"})
CYCLE_STATUSES = ("RECEIVED", "AI_ANALYZING")


class TriageApiError(RuntimeError):
    def __init__(self, code: str, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.code = code
        self.message = message
        self.status_code = status_code


class IncidentApiClient:
    """Small Incident API client used by the triage worker."""

    def __init__(
        self,
        base_url: str,
        token: str | None,
        *,
        timeout_seconds: float = 20.0,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.base_url = base_url.rstrip("/")
        self.token = token
        self._owns_client = transport is None
        self._client = httpx.Client(
            base_url=self.base_url,
            timeout=httpx.Timeout(timeout_seconds),
            transport=transport,
            trust_env=False,
        )

    def close(self) -> None:
        if self._owns_client:
            self._client.close()

    def _headers(self) -> dict[str, str]:
        headers = {"Content-Type": "application/json", "Accept": "application/json"}
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def _request(
        self,
        method: str,
        path: str,
        *,
        params: dict[str, Any] | None = None,
        body: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        try:
            response = self._client.request(
                method,
                path,
                params=params,
                json=body,
                headers=self._headers(),
            )
        except httpx.HTTPError as exc:
            raise TriageApiError(
                "TRIAGE_API_UNAVAILABLE", f"Incident API request failed: {type(exc).__name__}"
            ) from exc
        try:
            data = response.json()
        except ValueError:
            data = None
        if response.status_code >= 400:
            code = data.get("code") if isinstance(data, dict) else None
            message = data.get("message") if isinstance(data, dict) else None
            raise TriageApiError(
                str(code or "TRIAGE_API_ERROR"),
                redact_text(str(message or f"HTTP {response.status_code}"), max_length=300),
                response.status_code,
            )
        if not isinstance(data, dict):
            raise TriageApiError("TRIAGE_API_ERROR", "Incident API returned non-JSON")
        return data

    def list_incidents(self, *, status: str, limit: int = 50) -> list[dict[str, Any]]:
        data = self._request(
            "GET",
            "/api/v1/incidents",
            params={"status": status, "limit": str(limit)},
        )
        items = data.get("items")
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        return self._request("GET", f"/api/v1/incidents/{incident_id}")

    def get_approvals(self, incident_id: str) -> list[dict[str, Any]]:
        data = self._request("GET", f"/api/v1/incidents/{incident_id}/approvals")
        items = data.get("approvals")
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def create_dsh_pi_permission_request(
        self,
        incident_id: str,
        *,
        session_id: str | None,
        tool_name: str,
        call_id: str | None,
        reason: str | None,
        ttl_seconds: int = 600,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "tool_name": tool_name,
            "ttl_seconds": int(ttl_seconds),
        }
        if session_id:
            body["session_id"] = session_id
        if call_id:
            body["call_id"] = call_id
        if reason:
            body["reason"] = reason
        return self._request(
            "POST",
            f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests",
            body=body,
        )

    def get_dsh_pi_permission_request(
        self, incident_id: str, request_id: str
    ) -> dict[str, Any]:
        return self._request(
            "GET",
            f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests/{request_id}",
        )

    def decide_dsh_pi_permission_request(
        self, incident_id: str, request_id: str, *, decision: str
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            (
                f"/api/v1/incidents/{incident_id}/dsh-pi/"
                f"permission-requests/{request_id}/decision"
            ),
            body={"decision": decision},
        )

    def transition(
        self,
        incident_id: str,
        target_status: str,
        *,
        request_id: str,
        reason: str | None = None,
        operator: str = "system",
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "target_status": target_status,
            "operator": operator,
            "request_id": request_id,
        }
        if reason:
            body["reason"] = reason
        return self._request(
            "POST", f"/api/v1/incidents/{incident_id}/transition", body=body
        )

    def record_diagnosis(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        body = dict(payload)
        if "guidance_request_id" not in body:
            body["guidance_request_id"] = ""
        return self._request(
            "POST", f"/api/v1/incidents/{incident_id}/ai-diagnosis", body=body
        )

    def record_execution(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST", f"/api/v1/incidents/{incident_id}/execution", body=payload
        )

    def record_health_check(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        return self._request(
            "POST", f"/api/v1/incidents/{incident_id}/health-check", body=payload
        )

    def bind_feishu_thread(
        self, incident_id: str, chat_id: str, message_id: str
    ) -> dict[str, Any]:
        return self._request(
            "POST",
            f"/api/v1/incidents/{incident_id}/feishu-thread",
            body={"chat_id": chat_id, "message_id": message_id},
        )

    def claim_job(
        self,
        machine_id: str,
        *,
        worker_id: str | None = None,
        lease_seconds: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {}
        if worker_id:
            body["worker_id"] = worker_id
        if lease_seconds:
            body["lease_seconds"] = int(lease_seconds)
        data = self._request(
            "POST", f"/api/v1/machines/{machine_id}/jobs/claim", body=body
        )
        job = data.get("job")
        return {"job": job if isinstance(job, dict) else None}

    def create_job(
        self,
        *,
        action: str,
        target: str,
        params: dict[str, Any] | None = None,
        incident_id: str | None = None,
        machine_id: str | None = None,
        source: str | None = None,
        requested_by: str = "system",
        risk_level: str = "medium",
        idempotency_key: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "action": action,
            "target": target,
            "params": params if isinstance(params, dict) else {},
            "risk_level": risk_level,
        }
        if incident_id:
            body["incident_id"] = incident_id
        if machine_id:
            body["machine_id"] = machine_id
        if requested_by:
            body["requested_by"] = requested_by
        if idempotency_key:
            body["idempotency_key"] = idempotency_key
        return self._request("POST", "/api/v1/jobs", body=body)

    def heartbeat_job(
        self,
        job_id: str,
        lease_token: str,
        *,
        lease_seconds: int | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {"lease_token": lease_token}
        if lease_seconds:
            body["lease_seconds"] = int(lease_seconds)
        return self._request("POST", f"/api/v1/jobs/{job_id}/heartbeat", body=body)

    def complete_job(
        self,
        job_id: str,
        lease_token: str,
        *,
        result: dict[str, Any],
        exit_code: int,
        duration_ms: int,
        log_summary: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "lease_token": lease_token,
            "result": result,
            "exit_code": int(exit_code),
            "duration_ms": int(duration_ms),
        }
        if log_summary:
            body["log_summary"] = log_summary
        return self._request("POST", f"/api/v1/jobs/{job_id}/complete", body=body)

    def fail_job(
        self,
        job_id: str,
        lease_token: str,
        *,
        error: dict[str, Any],
        result: dict[str, Any],
        exit_code: int,
        duration_ms: int,
        log_summary: str | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "lease_token": lease_token,
            "error": error,
            "result": result,
            "exit_code": int(exit_code),
            "duration_ms": int(duration_ms),
        }
        if log_summary:
            body["log_summary"] = log_summary
        return self._request("POST", f"/api/v1/jobs/{job_id}/fail", body=body)

    def search_knowledge(
        self,
        *,
        service: str | None = None,
        alert_name: str | None = None,
        limit: int = 5,
    ) -> list[dict[str, Any]]:
        params: dict[str, str] = {"status": "approved", "limit": str(limit)}
        if service:
            params["service"] = service
        if alert_name:
            params["alert_name"] = alert_name
        data = self._request("GET", "/api/v1/knowledge", params=params)
        items = data.get("items")
        return [item for item in items if isinstance(item, dict)] if isinstance(items, list) else []

    def append_job_log(
        self,
        job_id: str,
        lease_token: str,
        *,
        level: str = "info",
        message: str,
        data: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        body: dict[str, Any] = {
            "lease_token": lease_token,
            "level": level,
            "message": message,
            "data": data or {},
        }
        return self._request("POST", f"/api/v1/jobs/{job_id}/logs", body=body)


class TriageStateStore:
    """Local durable state for idempotent worker stages and notification retries."""

    def __init__(self, path: str) -> None:
        if path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
        self.path = path
        self._connection = sqlite3.connect(path, check_same_thread=False)
        feedback_path = f"{path}.feedback" if path != ":memory:" else ":memory:"
        self._feedback_connection = sqlite3.connect(feedback_path, check_same_thread=False)
        self._feedback_connection.execute("PRAGMA busy_timeout=5000")
        self._connection.execute("PRAGMA busy_timeout=5000")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS triage_state (
                incident_id TEXT PRIMARY KEY,
                stage TEXT NOT NULL,
                action TEXT,
                target TEXT,
                params_json TEXT,
                approval_id TEXT,
                reason TEXT,
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                updated_at TEXT NOT NULL
            )
            """
        )
        self._feedback_connection.execute(
            """
            CREATE TABLE IF NOT EXISTS recovery_feedback (
                incident_id TEXT PRIMARY KEY,
                job_id TEXT,
                action TEXT,
                target TEXT,
                context_json TEXT,
                status TEXT NOT NULL DEFAULT 'pending',
                attempts INTEGER NOT NULL DEFAULT 0,
                last_error TEXT,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        self._connection.commit()
        self._feedback_connection.commit()

    def close(self) -> None:
        self._connection.close()
        self._feedback_connection.close()

    def get(self, incident_id: str) -> dict[str, Any] | None:
        row = self._connection.execute(
            "SELECT incident_id, stage, action, target, params_json, approval_id, "
            "reason, attempts, last_error, updated_at FROM triage_state WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        if row is None:
            return None
        params = None
        if row[4]:
            try:
                params = json.loads(row[4])
            except (TypeError, ValueError):
                params = None
        return {
            "incident_id": row[0],
            "stage": row[1],
            "action": row[2],
            "target": row[3],
            "params": params,
            "approval_id": row[5],
            "reason": row[6],
            "attempts": int(row[7] or 0),
            "last_error": row[8],
            "updated_at": row[9],
        }

    def put(self, record: dict[str, Any]) -> dict[str, Any]:
        params = record.get("params")
        params_json = (
            json.dumps(params, ensure_ascii=False, sort_keys=True)
            if params is not None
            else None
        )
        updated = isoformat_z(utcnow())
        self._connection.execute(
            """
            INSERT INTO triage_state (
                incident_id, stage, action, target, params_json, approval_id,
                reason, attempts, last_error, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                stage=excluded.stage,
                action=excluded.action,
                target=excluded.target,
                params_json=excluded.params_json,
                approval_id=excluded.approval_id,
                reason=excluded.reason,
                attempts=excluded.attempts,
                last_error=excluded.last_error,
                updated_at=excluded.updated_at
            """,
            (
                record["incident_id"],
                record["stage"],
                record.get("action"),
                record.get("target"),
                params_json,
                record.get("approval_id"),
                record.get("reason"),
                int(record.get("attempts") or 0),
                record.get("last_error"),
                updated,
            ),
        )
        self._connection.commit()
        return {**record, "updated_at": updated}

    def pending(self) -> list[dict[str, Any]]:
        rows = self._connection.execute(
            "SELECT incident_id FROM triage_state WHERE stage != 'done' ORDER BY updated_at"
        ).fetchall()
        result = []
        for (incident_id,) in rows:
            item = self.get(incident_id)
            if item is not None:
                result.append(item)
        return result

    def get_recovery_feedback(self, incident_id: str) -> dict[str, Any] | None:
        row = self._feedback_connection.execute(
            "SELECT incident_id, job_id, action, target, context_json, status, "
            "attempts, last_error, created_at, updated_at FROM recovery_feedback "
            "WHERE incident_id = ?",
            (incident_id,),
        ).fetchone()
        if row is None:
            return None
        context = None
        if row[4]:
            try:
                context = json.loads(row[4])
            except (TypeError, ValueError):
                context = None
        return {
            "incident_id": row[0],
            "job_id": row[1],
            "action": row[2],
            "target": row[3],
            "context": context,
            "status": row[5],
            "attempts": int(row[6] or 0),
            "last_error": row[7],
            "created_at": row[8],
            "updated_at": row[9],
        }

    def put_recovery_feedback(self, record: dict[str, Any]) -> dict[str, Any]:
        existing = self.get_recovery_feedback(record["incident_id"])
        now = isoformat_z(utcnow())
        created_at = (
            record.get("created_at")
            or (existing or {}).get("created_at")
            or now
        )
        context = record.get("context")
        context_json = (
            json.dumps(redact_data(context), ensure_ascii=False, sort_keys=True)
            if context is not None
            else None
        )
        self._feedback_connection.execute(
            """
            INSERT INTO recovery_feedback (
                incident_id, job_id, action, target, context_json, status,
                attempts, last_error, created_at, updated_at
            ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            ON CONFLICT(incident_id) DO UPDATE SET
                job_id=excluded.job_id,
                action=excluded.action,
                target=excluded.target,
                context_json=excluded.context_json,
                status=excluded.status,
                attempts=excluded.attempts,
                last_error=excluded.last_error,
                updated_at=excluded.updated_at
            """,
            (
                record["incident_id"],
                record.get("job_id"),
                record.get("action"),
                record.get("target"),
                context_json,
                record.get("status") or "pending",
                int(record.get("attempts") or 0),
                record.get("last_error"),
                created_at,
                now,
            ),
        )
        self._feedback_connection.commit()
        return {**record, "created_at": created_at, "updated_at": now}

    def delete_recovery_feedback(self, incident_id: str) -> None:
        self._feedback_connection.execute(
            "DELETE FROM recovery_feedback WHERE incident_id = ?",
            (incident_id,),
        )
        self._feedback_connection.commit()

    def pending_recovery_feedback(self) -> list[dict[str, Any]]:
        rows = self._feedback_connection.execute(
            "SELECT incident_id FROM recovery_feedback "
            "WHERE status = 'pending' ORDER BY updated_at"
        ).fetchall()
        result = []
        for (incident_id,) in rows:
            item = self.get_recovery_feedback(incident_id)
            if item is not None:
                result.append(item)
        return result

    def prune_finished(
        self, retention_days: int = 7, *, now: datetime | None = None
    ) -> int:
        """Delete terminal local triage rows older than the retention window."""

        days = max(1, int(retention_days))
        current = now or utcnow()
        cutoff = isoformat_z(current - timedelta(days=days))
        cursor = self._connection.execute(
            "DELETE FROM triage_state WHERE stage = 'done' AND updated_at < ?",
            (cutoff,),
        )
        self._connection.commit()
        feedback_cursor = self._feedback_connection.execute(
            "DELETE FROM recovery_feedback WHERE status = 'sent' AND updated_at < ?",
            (cutoff,),
        )
        self._feedback_connection.commit()
        return int(cursor.rowcount or 0) + int(feedback_cursor.rowcount or 0)


def _is_auto_remediation(definition: ActionDefinition | None) -> bool:
    if definition is None:
        return False
    return not definition.read_only and definition.name not in NON_REMEDIATION_ACTIONS


def _build_dsh_client(settings: Settings, registry: ActionRegistry) -> Any:
    backend = (settings.dsh_pi_backend or "cli").strip().lower()
    if backend == "sdk":
        fallback_routes = parse_model_routes(settings.dsh_pi_fallback_models)
        return DshPiSdkClient(
            dsh_home=settings.dsh_pi_sdk_home,
            profile=settings.dsh_pi_profile,
            patches=settings.dsh_pi_patches,
            provider=settings.dsh_pi_provider,
            model=settings.dsh_pi_model,
            fallback_routes=fallback_routes,
            reasoning_effort=settings.dsh_pi_reasoning_effort,
            max_tokens=settings.dsh_pi_max_tokens,
            dsh_bin=settings.dsh_pi_sdk_bin or settings.dsh_pi_bin,
            cwd=settings.repository_root,
            timeout_seconds=settings.dsh_pi_timeout_seconds,
            max_output_bytes=settings.dsh_pi_max_output_bytes,
            allowed_actions=registry.names(),
            action_catalog=registry.describe(),
            permission_mode=settings.dsh_pi_permission_mode,
        )
    if backend != "cli":
        raise ValueError("AIOPS_DSH_PI_BACKEND must be 'sdk' or 'cli'")
    return DshPiClient(
        settings.dsh_pi_bin,
        home=settings.dsh_pi_home,
        timeout_seconds=settings.dsh_pi_timeout_seconds,
        max_output_bytes=settings.dsh_pi_max_output_bytes,
        allowed_actions=registry.names(),
        action_catalog=registry.describe(),
    )


class TriageWorker:
    def __init__(
        self,
        settings: Settings,
        *,
        api: IncidentApiClient,
        registry: ActionRegistry,
        dsh_client: Any,
        action_wrapper: ActionWrapper,
        notification_hub: Any,
        state_store: TriageStateStore,
        notification_adapter: NotificationAdapter | None = None,
        context_collector: Any | None = None,
        feishu_card_client: Any | None = None,
    ) -> None:
        self.settings = settings
        self.api = api
        self.registry = registry
        self.dsh_client = dsh_client
        self.action_wrapper = action_wrapper
        self.notification_hub = notification_hub
        self.state = state_store
        if context_collector is not None:
            self.context_collector = context_collector
        elif settings.diagnostic_context_enabled:
            self.context_collector = DiagnosticContextCollector(
                timeout_seconds=settings.diagnostic_context_timeout_seconds,
                max_output_bytes=settings.diagnostic_context_max_output_bytes,
                max_items=settings.diagnostic_context_max_items,
            )
        else:
            self.context_collector = None
        self.feishu_card_client = feishu_card_client
        self.adapter = OpenClawAdapter(
            dsh_client, registry=registry, settings=settings
        )
        self.notification_adapter = notification_adapter or NotificationAdapter(
            notification_hub,
            dashboard_url=settings.dashboard_url,
            default_channel=self._notification_channel(),
            actions_enabled=settings.notification_actions_enabled,
        )

    @classmethod
    def from_settings(cls, settings: Settings) -> "TriageWorker":
        if not settings.api_token:
            raise ValueError("AIOPS_API_TOKEN is required for the triage worker")
        if not settings.triage_machine_id:
            raise ValueError(
                "AIOPS_TRIAGE_MACHINE_ID (or AIOPS_MACHINE_ID) is required for job dispatch"
            )
        registry = build_default_registry(settings)
        dsh_client = _build_dsh_client(settings, registry)
        api = IncidentApiClient(settings.api_base_url, settings.api_token)
        notification_hub = NotificationHubClient(
            settings.notification_hub_url,
            settings.notification_hub_token,
            timeout_seconds=10.0,
        )
        wrapper = ActionWrapper(settings=settings, registry=registry)
        state = TriageStateStore(settings.triage_state_db_path)
        state.prune_finished(settings.triage_state_retention_days)
        return cls(
            settings,
            api=api,
            registry=registry,
            dsh_client=dsh_client,
            action_wrapper=wrapper,
            notification_hub=notification_hub,
            state_store=state,
        )

    def close(self) -> None:
        close = getattr(self.dsh_client, "close", None)
        if callable(close):
            close()
        self.api.close()
        close_notification = getattr(self.notification_hub, "close", None)
        if callable(close_notification):
            close_notification()
        close_state = getattr(self.state, "close", None)
        if callable(close_state):
            close_state()

    def _notification_channel(self) -> str | None:
        return (
            self.settings.triage_notification_channel
            or self.settings.notification_channel
            or None
        )

    def _set_state(self, incident_id: str, **fields: Any) -> dict[str, Any]:
        record = self.state.get(incident_id) or {
            "incident_id": incident_id,
            "stage": "diagnosing",
            "action": None,
            "target": None,
            "params": None,
            "approval_id": None,
            "reason": None,
            "attempts": 0,
            "last_error": None,
        }
        record.update(fields)
        record["incident_id"] = incident_id
        return self.state.put(record)

    def _retry_delay_seconds(self, attempts: int) -> float:
        exponent = max(1, int(attempts)) - 1
        delay = float(self.settings.triage_quota_retry_base_seconds) * (2**exponent)
        return min(delay, float(self.settings.triage_quota_retry_max_seconds))

    def _retry_due(self, state: dict[str, Any], now: datetime) -> bool:
        attempts = int(state.get("attempts") or 0)
        if attempts <= 0:
            return True
        try:
            updated = parse_datetime(state.get("updated_at"))
        except (TypeError, ValueError):
            return True
        if updated is None:
            return True
        due = updated + timedelta(seconds=self._retry_delay_seconds(attempts))
        return as_utc(now) >= due

    def _is_recent(self, incident: dict[str, Any], now: datetime) -> bool:
        candidates = []
        try:
            candidates.append(parse_datetime(incident.get("created_at")))
        except ValueError:
            pass
        guidance = incident.get("triage_guidance")
        if isinstance(guidance, dict):
            try:
                requested = parse_datetime(guidance.get("requested_at"))
                if requested is not None:
                    candidates.append(requested)
            except ValueError:
                pass
        if not candidates:
            return False
        latest = max(as_utc(item) for item in candidates)
        return (now - latest).total_seconds() <= self.settings.triage_max_age_seconds

    def _error_summary(self, message: str) -> str:
        token = self.settings.api_token or ""
        text = redact_text(str(message), max_length=500)
        if token:
            text = text.replace(token, "[REDACTED]")
        return text

    def _transition(self, incident_id: str, target: str, request_id: str, reason: str) -> dict[str, Any]:
        return self.api.transition(
            incident_id,
            target,
            request_id=request_id,
            reason=reason[:1000],
        )

    @staticmethod
    def _request_id(prefix: str, incident_id: str) -> str:
        return f"{prefix}-{incident_id}-{uuid.uuid4().hex[:12]}"

    def _ensure_ai_analyzing(self, incident: dict[str, Any]) -> str:
        incident_id = incident["incident_id"]
        status = str(incident.get("status") or "")
        if status == "RECEIVED":
            self._transition(
                incident_id,
                "REMEDIATING",
                self._request_id("triage-start", incident_id),
                "auto-triage claimed incident",
            )
            status = "REMEDIATING"
        if status in {"REMEDIATING", "VERIFYING"}:
            self._transition(
                incident_id,
                "AI_ANALYZING",
                self._request_id("triage-analyze", incident_id),
                "dsh-pi auto-triage",
            )
            status = "AI_ANALYZING"
        if status != "AI_ANALYZING":
            raise TriageApiError(
                "INVALID_STATE_TRANSITION",
                f"auto-triage cannot analyze incident in status {status}",
            )
        return status

    def _escalate_incident(
        self,
        incident_id: str,
        *,
        reason: str,
        summary: dict[str, Any],
    ) -> None:
        try:
            incident = self.api.get_incident(incident_id)
        except TriageApiError as exc:
            self._record_cycle_error(summary, incident_id, exc)
            return
        status = str(incident.get("status") or "")
        if status in {"CLOSED", "SUPPRESSED"}:
            self._set_state(incident_id, stage="done", reason=reason)
            return
        if status == "RECEIVED":
            try:
                self._transition(
                    incident_id,
                    "REMEDIATING",
                    self._request_id("triage-start", incident_id),
                    "auto-triage escalation",
                )
                status = "REMEDIATING"
            except TriageApiError as exc:
                self._record_cycle_error(summary, incident_id, exc)
                return
        if status != "ESCALATED":
            try:
                self._transition(
                    incident_id,
                    "ESCALATED",
                    self._request_id("triage-escalate", incident_id),
                    reason,
                )
            except TriageApiError as exc:
                if exc.code != "INVALID_STATE_TRANSITION":
                    self._record_cycle_error(summary, incident_id, exc)
                    return
        state = self._set_state(
            incident_id,
            stage="notify_escalation",
            reason=reason,
            attempts=0,
            last_error=None,
        )
        summary["escalated"] = int(summary.get("escalated", 0)) + 1
        self._notify_escalation(state, summary)

    def _record_cycle_error(
        self, summary: dict[str, Any], incident_id: str, exc: BaseException
    ) -> None:
        summary.setdefault("errors", []).append(
            {
                "incident_id": incident_id,
                "error": self._error_summary(f"{type(exc).__name__}: {exc}"),
            }
        )

    def _notify_escalation(self, state: dict[str, Any], summary: dict[str, Any]) -> bool:
        incident_id = state["incident_id"]
        try:
            incident = self.api.get_incident(incident_id)
            status = str(incident.get("status") or "")
            if status != "ESCALATED":
                self._set_state(
                    incident_id,
                    stage="done",
                    last_error=f"incident status changed to {status}",
                )
                return True
            diagnosis = incident.get("ai_diagnosis")
            reason = state.get("reason") or "dsh-pi 未能安全处理该告警"
            if self._feishu_card_mode_ready():
                self._send_feishu_diagnostic_card(
                    incident,
                    reason=reason,
                    diagnosis=diagnosis if isinstance(diagnosis, dict) else None,
                    action=state.get("action"),
                )
            else:
                payload = build_triage_escalation_notification(
                    incident,
                    reason=reason,
                    dashboard_url=self.settings.dashboard_url,
                    channel=self._notification_channel(),
                    diagnosis=diagnosis if isinstance(diagnosis, dict) else None,
                    action=state.get("action"),
                )
                self.notification_hub.send(payload)
        except (TriageApiError, NotificationError) as exc:
            attempts = int(state.get("attempts") or 0) + 1
            self._set_state(
                incident_id,
                stage="notify_escalation",
                attempts=attempts,
                last_error=self._error_summary(f"{type(exc).__name__}: {exc}"),
            )
            self._record_cycle_error(summary, incident_id, exc)
            return False
        self._set_state(incident_id, stage="done", attempts=0, last_error=None)
        summary["notified"] = int(summary.get("notified", 0)) + 1
        return True

    def _notify_approval(self, state: dict[str, Any], summary: dict[str, Any]) -> bool:
        incident_id = state["incident_id"]
        try:
            incident = self.api.get_incident(incident_id)
            status = str(incident.get("status") or "")
            if status == "CLOSED":
                self._set_state(incident_id, stage="done")
                return True
            if status != "AWAITING_HUMAN":
                if status == "ESCALATED":
                    state = self._set_state(incident_id, stage="notify_escalation")
                    return self._notify_escalation(state, summary)
                self._set_state(
                    incident_id,
                    stage="done",
                    last_error=f"incident status changed to {status}",
                )
                return True
            approvals = self.api.get_approvals(incident_id)
            approval_id = state.get("approval_id")
            if approval_id:
                approval = next(
                    (
                        item
                        for item in approvals
                        if item.get("approval_id") == approval_id
                        and item.get("decision") == "pending"
                    ),
                    None,
                )
            else:
                approval = next(
                    (item for item in approvals if item.get("decision") == "pending"),
                    None,
                )
            if approval is None:
                self._set_state(incident_id, stage="done")
                return True
            if self._feishu_card_mode_ready():
                self._send_feishu_approval_card(incident, approval)
            else:
                self.notification_adapter.send_approval(
                    incident,
                    approval,
                    remediation_result={
                        "diagnosis": (incident.get("ai_diagnosis") or {}).get("diagnosis")
                        if isinstance(incident.get("ai_diagnosis"), dict)
                        else None
                    },
                    channel=self._notification_channel(),
                )
        except (TriageApiError, NotificationError) as exc:
            attempts = int(state.get("attempts") or 0) + 1
            self._set_state(
                incident_id,
                stage="notify_approval",
                attempts=attempts,
                last_error=self._error_summary(f"{type(exc).__name__}: {exc}"),
            )
            self._record_cycle_error(summary, incident_id, exc)
            return False
        self._set_state(incident_id, stage="done", attempts=0, last_error=None)
        summary["notified"] = int(summary.get("notified", 0)) + 1
        return True

    def _feishu_card_chat_id(self) -> str | None:
        return (
            self.settings.feishu_approval_chat_id
            or (self.settings.feishu_allowed_chat_ids[0]
                if self.settings.feishu_allowed_chat_ids
                else None)
        )

    def _feishu_card_mode_ready(self) -> bool:
        if not self.settings.feishu_approval_cards_enabled:
            return False
        if not self._feishu_card_chat_id():
            return False
        if self.feishu_card_client is not None:
            return True
        return bool(self.settings.feishu_app_id and self.settings.feishu_app_secret)

    def _send_feishu_card(
        self,
        card: dict[str, Any],
        *,
        chat_id: str | None = None,
    ) -> tuple[str, str | None]:
        chat_id = chat_id or self._feishu_card_chat_id()
        if not chat_id:
            raise NotificationError(
                "FEISHU_CARD_NOT_CONFIGURED",
                "Feishu approval card chat id is not configured",
                503,
            )
        client = self.feishu_card_client
        owned = False
        if client is None:
            if not self.settings.feishu_app_id or not self.settings.feishu_app_secret:
                raise NotificationError(
                    "FEISHU_CARD_NOT_CONFIGURED",
                    "Feishu app credentials are not configured for approval cards",
                    503,
                )
            client = FeishuClient(
                self.settings.feishu_app_id,
                self.settings.feishu_app_secret,
                api_base_url=self.settings.feishu_api_base_url,
            )
            owned = True
        try:
            message_id = client.send_card(chat_id, card)
        except FeishuError as exc:
            raise NotificationError(
                "FEISHU_CARD_FAILED",
                redact_text(str(exc), max_length=300),
                502,
            ) from exc
        finally:
            if owned:
                close = getattr(client, "close", None)
                if callable(close):
                    close()
        return chat_id, str(message_id) if message_id else None

    def _bind_feishu_thread(
        self,
        incident_id: str,
        *,
        chat_id: str,
        message_id: str | None,
    ) -> None:
        if not incident_id:
            return
        if not message_id:
            logger.warning(
                "feishu card sent without message id incident=%s",
                incident_id,
            )
            return
        bind = getattr(self.api, "bind_feishu_thread", None)
        if not callable(bind):
            logger.warning(
                "feishu card thread binding unavailable incident=%s error_type=AttributeError",
                incident_id,
            )
            return
        try:
            bind(incident_id, chat_id=chat_id, message_id=message_id)
        except Exception as exc:  # noqa: BLE001 - binding must not resend a delivered card
            logger.warning(
                "feishu card thread binding failed incident=%s error_type=%s code=%s status=%s",
                incident_id,
                type(exc).__name__,
                str(getattr(exc, "code", "") or "")[:64],
                getattr(exc, "status_code", None),
            )

    def _send_feishu_approval_card(
        self,
        incident: dict[str, Any],
        approval: dict[str, Any],
    ) -> None:
        card = build_approval_card(
            incident,
            approval,
            dashboard_url=self.settings.dashboard_url,
        )
        chat_id, message_id = self._send_feishu_card(card)
        self._bind_feishu_thread(
            str(incident.get("incident_id") or ""),
            chat_id=chat_id,
            message_id=message_id,
        )

    @staticmethod
    def _confirmed_recovery_outcome(incident: dict[str, Any]) -> str | None:
        if str(incident.get("status") or "") != "CLOSED":
            return None
        resolution = incident.get("resolution")
        if not isinstance(resolution, dict) or bool(resolution.get("manual_close")):
            return None
        health = resolution.get("health_check")
        if not isinstance(health, dict) or health.get("success") is not True:
            return None
        result = health.get("result") if isinstance(health.get("result"), dict) else {}
        if result.get("healthy") is True and result.get("source") != "action_wrapper":
            return "recovered"
        return "action_completed"

    def _recovery_context(
        self,
        incident: dict[str, Any],
        *,
        action: str,
        target: Any,
        outcome: str,
    ) -> dict[str, Any]:
        alert = incident.get("alert") if isinstance(incident.get("alert"), dict) else {}
        diagnosis = (
            incident.get("ai_diagnosis")
            if isinstance(incident.get("ai_diagnosis"), dict)
            else {}
        )
        snapshot = redact_data(
            {
                "incident_id": incident.get("incident_id"),
                "machine_id": incident.get("machine_id"),
                "target": incident.get("target") or target,
                "severity": incident.get("severity"),
                "service": incident.get("service"),
                "alert": {
                    "alert_name": alert.get("alert_name")
                    or alert.get("alertname")
                    or alert.get("kind")
                },
                "ai_diagnosis": {
                    "diagnosis": diagnosis.get("diagnosis"),
                    "recommendation": diagnosis.get("recommendation"),
                    "proposed_action": diagnosis.get("proposed_action"),
                    "risk_level": diagnosis.get("risk_level"),
                },
            }
        )
        return {
            "incident": snapshot,
            "action": action,
            "target": target,
            "outcome": outcome,
            "recovered": outcome == "recovered",
        }

    def _queue_recovery_feedback(
        self,
        *,
        incident_id: str | None,
        job_id: str,
        action: Any,
        target: Any,
        summary: dict[str, Any],
    ) -> None:
        if not incident_id or not callable(getattr(self.api, "get_incident", None)):
            return
        existing = self.state.get_recovery_feedback(incident_id)
        if existing is not None and existing.get("status") in {"pending", "sent"}:
            return
        try:
            incident = self.api.get_incident(incident_id)
        except TriageApiError as exc:
            self.state.put_recovery_feedback(
                {
                    "incident_id": incident_id,
                    "job_id": job_id,
                    "action": action,
                    "target": target,
                    "context": None,
                    "status": "pending",
                    "attempts": 1,
                    "last_error": self._error_summary(f"{type(exc).__name__}: {exc}"),
                }
            )
            return
        if not isinstance(incident, dict) or str(incident.get("incident_id")) != incident_id:
            return
        outcome = self._confirmed_recovery_outcome(incident)
        if outcome is None:
            return
        action_name = str(action or "")
        context = self._recovery_context(
            incident, action=action_name, target=target, outcome=outcome
        )
        self.state.put_recovery_feedback(
            {
                "incident_id": incident_id,
                "job_id": job_id,
                "action": action_name,
                "target": target,
                "context": context,
                "status": "pending",
                "attempts": 0,
                "last_error": None,
            }
        )

    def _send_recovery_feedback(self, context: dict[str, Any]) -> None:
        incident = context.get("incident") if isinstance(context.get("incident"), dict) else {}
        action = str(context.get("action") or "")
        target = context.get("target")
        recovered = context.get("outcome") == "recovered"
        if self._feishu_card_mode_ready():
            card = build_recovery_feedback_card(
                incident,
                action=action,
                recovered=recovered,
                dashboard_url=self.settings.dashboard_url,
                target=target,
            )
            self._send_feishu_card(card)
            return
        payload = build_recovery_feedback_notification(
            incident,
            action=action,
            recovered=recovered,
            dashboard_url=self.settings.dashboard_url,
            target=target,
            channel=self._notification_channel(),
        )
        self.notification_hub.send(payload)

    def _process_recovery_feedback(self, summary: dict[str, Any]) -> None:
        for row in self.state.pending_recovery_feedback():
            incident_id = row["incident_id"]
            context = row.get("context")
            current = dict(row)
            try:
                if not isinstance(context, dict):
                    if not callable(getattr(self.api, "get_incident", None)):
                        continue
                    incident = self.api.get_incident(incident_id)
                    if (
                        not isinstance(incident, dict)
                        or str(incident.get("incident_id")) != incident_id
                    ):
                        self.state.delete_recovery_feedback(incident_id)
                        continue
                    outcome = self._confirmed_recovery_outcome(incident)
                    if outcome is None:
                        self.state.delete_recovery_feedback(incident_id)
                        continue
                    context = self._recovery_context(
                        incident,
                        action=str(row.get("action") or ""),
                        target=row.get("target"),
                        outcome=outcome,
                    )
                    current = self.state.put_recovery_feedback(
                        {**current, "context": context}
                    )
                self._send_recovery_feedback(context)
            except (TriageApiError, NotificationError) as exc:
                attempts = int(current.get("attempts") or 0) + 1
                self.state.put_recovery_feedback(
                    {
                        **current,
                        "context": context if isinstance(context, dict) else None,
                        "status": "pending",
                        "attempts": attempts,
                        "last_error": self._error_summary(
                            f"{type(exc).__name__}: {exc}"
                        ),
                    }
                )
                self._record_cycle_error(summary, incident_id, exc)
                continue
            self.state.put_recovery_feedback(
                {
                    **current,
                    "context": context,
                    "status": "sent",
                    "attempts": int(current.get("attempts") or 0),
                    "last_error": None,
                }
            )
            summary["notified"] = int(summary.get("notified", 0)) + 1

    def _send_feishu_diagnostic_card(
        self,
        incident: dict[str, Any],
        *,
        reason: str,
        diagnosis: dict[str, Any] | None,
        action: Any,
    ) -> None:
        if not self._feishu_card_mode_ready():
            return
        card = build_triage_diagnostic_card(
            incident,
            reason=reason,
            dashboard_url=self.settings.dashboard_url,
            diagnosis=diagnosis,
            action=str(action) if action else None,
        )
        chat_id, message_id = self._send_feishu_card(card)
        self._bind_feishu_thread(
            str(incident.get("incident_id") or ""),
            chat_id=chat_id,
            message_id=message_id,
        )

    def _diagnose_incident(self, incident: dict[str, Any], summary: dict[str, Any]) -> None:
        incident_id = incident["incident_id"]
        previous_state = self.state.get(incident_id)
        retry_attempts = 0
        previous_error = None
        if previous_state is not None and previous_state.get("stage") == "diagnosing":
            retry_attempts = int(previous_state.get("attempts") or 0)
            previous_error = previous_state.get("last_error")
        self._set_state(
            incident_id,
            stage="diagnosing",
            attempts=retry_attempts,
            last_error=previous_error,
        )
        try:
            self._ensure_ai_analyzing(incident)
        except TriageApiError as exc:
            self._record_cycle_error(summary, incident_id, exc)
            return
        guidance = incident.get("triage_guidance")
        guidance_request_id = (
            str(guidance.get("request_id") or "")
            if isinstance(guidance, dict)
            else ""
        )
        context = build_incident_context(incident)
        permission_mode = str(
            incident.get("dsh_pi_permission_mode")
            or self.settings.dsh_pi_permission_mode
            or "workspace-write"
        )
        configure_permission = getattr(self.dsh_client, "configure_permission", None)
        if callable(configure_permission):
            configure_permission(
                incident_id=incident_id,
                permission_mode=permission_mode,
                approval_handler=lambda payload, current_incident=incident_id: (
                    self._handle_dsh_pi_permission(current_incident, payload)
                ),
            )
        trusted_diagnostic = context.get("diagnostic_context")
        trusted_diagnostic = (
            dict(trusted_diagnostic) if isinstance(trusted_diagnostic, dict) else {}
        )
        trusted_history = trusted_diagnostic.get("conversation_history")
        if self.context_collector is not None:
            try:
                collected = self.context_collector.collect(incident)
            except Exception as exc:  # noqa: BLE001 - context collection is best-effort
                summary.setdefault("errors", []).append(
                    {
                        "incident_id": incident_id,
                        "error": self._error_summary(
                            f"diagnostic context: {type(exc).__name__}: {exc}"
                        ),
                    }
                )
            else:
                if isinstance(collected, dict):
                    merged = dict(trusted_diagnostic)
                    for key, value in collected.items():
                        if key != "conversation_history":
                            merged[key] = value
                    if trusted_history is not None:
                        merged["conversation_history"] = trusted_history
                    context["diagnostic_context"] = merged
        if callable(getattr(self.api, "search_knowledge", None)):
            try:
                alert = incident.get("alert") if isinstance(incident.get("alert"), dict) else {}
                knowledge = self.api.search_knowledge(
                    service=str(incident.get("service") or "") or None,
                    alert_name=str(alert.get("alert_name") or "") or None,
                    limit=5,
                )
                if knowledge:
                    context["knowledge"] = [
                        {
                            "entry_id": item.get("entry_id"),
                            "title": item.get("title"),
                            "summary": item.get("summary"),
                            "action": item.get("action"),
                            "content": item.get("content"),
                        }
                        for item in knowledge
                    ]
            except TriageApiError:
                pass
        result = None
        last_exc: BaseException | None = None
        for attempt in range(2):
            summary["ai_calls"] = int(summary.get("ai_calls", 0)) + 1
            try:
                result = self.adapter.evaluate(context)
                break
            except (OpenClawError, ApiError) as exc:
                last_exc = exc
                retryable = getattr(exc, "code", None) in {
                    "AI_INVALID_OUTPUT",
                    "AI_EMPTY_RESPONSE",
                }
                if attempt == 0 and retryable:
                    continue
                break
            except Exception as exc:  # noqa: BLE001 - unexpected SDK failure must page a human
                last_exc = exc
                break
        if result is not None:
            if bool(getattr(self.dsh_client, "last_fallback_used", False)):
                summary["ai_fallbacks"] = int(summary.get("ai_fallbacks", 0)) + 1
            usage = getattr(self.dsh_client, "last_usage", None)
            if isinstance(usage, dict):
                input_tokens = int(usage.get("input_tokens") or 0)
                output_tokens = int(usage.get("output_tokens") or 0)
                summary["ai_tokens_input"] = (
                    int(summary.get("ai_tokens_input", 0)) + input_tokens
                )
                summary["ai_tokens_output"] = (
                    int(summary.get("ai_tokens_output", 0)) + output_tokens
                )
            route = getattr(self.dsh_client, "last_route", None)
            if isinstance(route, (tuple, list)) and len(route) == 2:
                summary["ai_last_route"] = f"{route[0]}/{route[1]}"
        else:
            summary["ai_errors"] = int(summary.get("ai_errors", 0)) + 1
        if result is None:
            if isinstance(last_exc, (OpenClawError, ApiError)):
                reason = f"dsh-pi 诊断失败: {last_exc.code}: {last_exc.message}"
            else:
                reason = "dsh-pi 诊断异常: " + (
                    f"{type(last_exc).__name__}: {self._error_summary(str(last_exc))}"
                    if last_exc is not None
                    else "unknown error"
                )
            error_code = getattr(last_exc, "code", None)
            if error_code in QUOTA_RETRY_CODES:
                attempts = retry_attempts + 1
                max_attempts = max(
                    1, int(self.settings.triage_quota_retry_max_attempts)
                )
                if attempts < max_attempts:
                    delay = self._retry_delay_seconds(attempts)
                    self._set_state(
                        incident_id,
                        stage="diagnosing",
                        attempts=attempts,
                        last_error=self._error_summary(reason),
                        reason=(
                            f"dsh-pi 模型额度/限流失败，将在 {delay:.0f}s 后自动重试"
                            f"（连续失败 {attempts}/{max_attempts} 次）"
                        ),
                    )
                    summary["retrying"] = int(summary.get("retrying", 0)) + 1
                    return
                reason = (
                    f"{reason}（已连续 {attempts} 次遇到额度/限流失败）"
                )
            self._escalate_incident(incident_id, reason=reason, summary=summary)
            return
        output = result.output
        diagnosis_payload = dict(output)
        diagnosis_payload.pop("guidance_request_id", None)
        if guidance_request_id:
            diagnosis_payload["guidance_request_id"] = guidance_request_id
        try:
            written = self.api.record_diagnosis(incident_id, diagnosis_payload)
        except TriageApiError as exc:
            self._record_cycle_error(summary, incident_id, exc)
            return
        summary["diagnosed"] = int(summary.get("diagnosed", 0)) + 1
        next_status = written.get("next_status")
        approval = written.get("approval") if isinstance(written.get("approval"), dict) else None
        target = str(incident.get("target") or "")
        if next_status == "AWAITING_HUMAN":
            summary["awaiting_human"] = int(summary.get("awaiting_human", 0)) + 1
            state = self._set_state(
                incident_id,
                stage="notify_approval",
                action=output.get("proposed_action"),
                target=target,
                params=output.get("proposed_params"),
                approval_id=(approval or {}).get("approval_id"),
                reason="dsh-pi 诊断需要人工审批",
                attempts=0,
                last_error=None,
            )
            self._notify_approval(state, summary)
            return
        if next_status == "REMEDIATING":
            server_job = written.get("job") if isinstance(written.get("job"), dict) else None
            if server_job is not None:
                self._set_state(
                    incident_id,
                    stage="done",
                    action=output.get("proposed_action"),
                    target=target,
                    params=output.get("proposed_params"),
                    reason="低风险修复已由控制面入队 Job",
                    attempts=0,
                    last_error=None,
                )
                summary["jobs_queued"] = int(summary.get("jobs_queued", 0)) + 1
                return
            self._enqueue_remediation_job(
                incident_id,
                action=output.get("proposed_action"),
                target=target,
                params=output.get("proposed_params"),
                summary=summary,
            )
            return
        self._escalate_incident(
            incident_id,
            reason=f"dsh-pi 诊断后的状态不可自动处理: {next_status}",
            summary=summary,
        )

    def _handle_dsh_pi_permission(
        self, incident_id: str, payload: dict[str, Any]
    ) -> str:
        """Create a pending permission request and block until the UI decides."""

        create = getattr(self.api, "create_dsh_pi_permission_request", None)
        get_request = getattr(self.api, "get_dsh_pi_permission_request", None)
        if not callable(create) or not callable(get_request):
            logger.warning(
                "dsh-pi permission approval API is unavailable; rejecting request"
            )
            return "rejected"
        tool_name = str(payload.get("toolName") or payload.get("tool_name") or "unknown")
        session_id = payload.get("sessionId") or payload.get("session_id")
        call_id = payload.get("callId") or payload.get("call_id")
        reason = payload.get("reason")
        timeout_seconds = max(
            1.0, float(self.settings.dsh_pi_permission_timeout_seconds)
        )
        poll_seconds = max(
            0.05, float(self.settings.dsh_pi_permission_poll_seconds)
        )
        try:
            current = create(
                incident_id,
                session_id=str(session_id) if session_id else None,
                tool_name=tool_name,
                call_id=str(call_id) if call_id else None,
                reason=str(reason) if reason else None,
                ttl_seconds=int(max(5, timeout_seconds)),
            )
        except Exception as exc:  # noqa: BLE001 - fail closed if request cannot be surfaced
            logger.warning(
                "dsh-pi permission request creation failed: %s",
                type(exc).__name__,
            )
            return "rejected"
        request_id = str(current.get("request_id") or "")
        if not request_id:
            return "rejected"
        deadline = time.monotonic() + timeout_seconds
        while True:
            status = str(current.get("status") or "pending")
            if status == "approved":
                return "allowed-once"
            if status == "rejected":
                return "rejected"
            if status in {"expired", "cancelled"}:
                return "cancelled"
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                decide = getattr(
                    self.api, "decide_dsh_pi_permission_request", None
                )
                if callable(decide):
                    try:
                        decide(incident_id, request_id, decision="cancelled")
                    except Exception:  # noqa: BLE001 - best effort cancellation
                        pass
                return "cancelled"
            time.sleep(min(poll_seconds, remaining))
            try:
                current = get_request(incident_id, request_id)
            except Exception:  # noqa: BLE001 - fail closed on API errors
                return "cancelled"

    def _execute_auto_remediation(self, state: dict[str, Any], summary: dict[str, Any]) -> None:
        self._enqueue_remediation_job(
            state["incident_id"],
            action=state.get("action"),
            target=state.get("target"),
            params=state.get("params"),
            summary=summary,
        )

    def _enqueue_remediation_job(
        self,
        incident_id: str,
        *,
        action: Any,
        target: Any,
        params: Any,
        summary: dict[str, Any],
    ) -> None:
        create_job = getattr(self.api, "create_job", None)
        if not callable(create_job) or not isinstance(action, str) or not action:
            self._escalate_incident(
                incident_id,
                reason="诊断后的修复动作未能进入 Job 队列，需要人工处理",
                summary=summary,
            )
            return
        if not isinstance(target, str) or not target:
            try:
                incident = self.api.get_incident(incident_id)
            except TriageApiError as exc:
                self._record_cycle_error(summary, incident_id, exc)
                return
            target = str(incident.get("target") or "")
        try:
            create_job(
                incident_id=incident_id,
                action=action,
                target=target,
                params=params if isinstance(params, dict) else {},
                source="ai",
                requested_by="system",
            )
        except TriageApiError as exc:
            self._record_cycle_error(summary, incident_id, exc)
            return
        except (AttributeError, TypeError):
            self._escalate_incident(
                incident_id,
                reason="Job API 不支持创建修复任务，需要人工处理",
                summary=summary,
            )
            return
        self._set_state(
            incident_id,
            stage="done",
            action=action,
            target=target,
            params=params if isinstance(params, dict) else {},
            reason="修复动作已入队 Job",
            attempts=0,
            last_error=None,
        )
        summary["jobs_queued"] = int(summary.get("jobs_queued", 0)) + 1

    def _jobs_enabled(self) -> bool:
        return bool(self.settings.triage_machine_id) and callable(
            getattr(self.api, "claim_job", None)
        )

    def _process_jobs(self, summary: dict[str, Any]) -> None:
        if not self._jobs_enabled():
            return
        machine_id = str(self.settings.triage_machine_id)
        for _ in range(10):
            try:
                response = self.api.claim_job(
                    machine_id,
                    worker_id=f"triage-worker:{machine_id}",
                    lease_seconds=self.settings.job_lease_seconds,
                )
            except TriageApiError as exc:
                self._record_cycle_error(summary, "job-claim", exc)
                return
            job = response.get("job") if isinstance(response, dict) else None
            if not isinstance(job, dict):
                return
            summary["jobs_claimed"] = int(summary.get("jobs_claimed", 0)) + 1
            self._execute_job(job, summary)

    def _fail_job(
        self,
        job_id: str,
        lease_token: str,
        *,
        error: dict[str, Any],
        result: dict[str, Any],
        exit_code: int,
        duration_ms: int,
        summary: dict[str, Any],
        incident_id: str | None,
    ) -> bool:
        try:
            self.api.fail_job(
                job_id,
                lease_token,
                error=error,
                result=result,
                exit_code=exit_code,
                duration_ms=duration_ms,
                log_summary=redact_text(
                    f"job={job_id} error={error.get('code', 'FAILED')}", max_length=500
                ),
            )
            summary["jobs_failed"] = int(summary.get("jobs_failed", 0)) + 1
            return True
        except TriageApiError as exc:
            self._record_cycle_error(summary, incident_id or job_id, exc)
            return False

    def _execute_job(self, job: dict[str, Any], summary: dict[str, Any]) -> None:
        job_id = str(job.get("job_id") or "")
        lease_token = str(job.get("lease_token") or "")
        action = job.get("action")
        target = job.get("target")
        incident_id = job.get("incident_id") if isinstance(job.get("incident_id"), str) else None
        params = job.get("params") if isinstance(job.get("params"), dict) else {}
        if (
            not job_id
            or not lease_token
            or not isinstance(action, str)
            or not isinstance(target, str)
        ):
            summary["errors"].append(
                {"incident_id": incident_id, "error": "claimed job is missing required fields"}
            )
            return
        try:
            self.api.heartbeat_job(
                job_id,
                lease_token,
                lease_seconds=self.settings.job_lease_seconds,
            )
        except TriageApiError as exc:
            self._record_cycle_error(summary, incident_id or job_id, exc)
            return
        append_log = getattr(self.api, "append_job_log", None)
        if callable(append_log):
            try:
                append_log(
                    job_id,
                    lease_token,
                    level="info",
                    message=f"worker started action {action}",
                    data={
                        "action": action,
                        "target": target,
                        "incident_id": incident_id,
                    },
                )
            except TriageApiError as exc:
                # Log streaming is best-effort; execution must continue.
                self._record_cycle_error(summary, incident_id or job_id, exc)
        if not self.settings.triage_execute_actions:
            error = {
                "code": "AUTO_EXECUTION_DISABLED",
                "message": "自动执行已禁用，Job 需要人工处理",
            }
            failed = self._fail_job(
                job_id,
                lease_token,
                error=error,
                result={},
                exit_code=0,
                duration_ms=0,
                summary=summary,
                incident_id=incident_id,
            )
            self._notify_policy_escalation(incident_id, action, error, failed, summary)
            return
        definition = self.registry.get(action)
        if not _is_auto_remediation(definition):
            error = {
                "code": "NOT_REMEDIATION_ACTION",
                "message": f"动作 {action} 不是可自动修复动作",
            }
            failed = self._fail_job(
                job_id,
                lease_token,
                error=error,
                result={},
                exit_code=0,
                duration_ms=0,
                summary=summary,
                incident_id=incident_id,
            )
            self._notify_policy_escalation(incident_id, action, error, failed, summary)
            return
        assert definition is not None
        validator = Draft202012Validator(definition.schema)
        if not validator.is_valid(params):
            error = {
                "code": "INVALID_PARAMS",
                "message": f"动作 {action} 的参数未通过本地 Schema 校验",
            }
            failed = self._fail_job(
                job_id,
                lease_token,
                error=error,
                result={},
                exit_code=0,
                duration_ms=0,
                summary=summary,
                incident_id=incident_id,
            )
            self._notify_policy_escalation(incident_id, action, error, failed, summary)
            return
        payload = {
            "incident_id": incident_id or f"job-{job_id}",
            "action": action,
            "target": target,
            "params": params,
        }
        try:
            output, exit_code = self.action_wrapper.execute(payload)
        except Exception as exc:  # noqa: BLE001 - wrapper should always return JSON
            output = {
                "success": False,
                "result": {},
                "error": {"code": "EXECUTION_FAILED", "message": type(exc).__name__},
                "duration_ms": 0,
            }
            exit_code = 6
        success = bool(isinstance(output, dict) and output.get("success"))
        result_data = output.get("result") if isinstance(output, dict) else {}
        if not isinstance(result_data, dict):
            result_data = {}
        duration_ms = int(output.get("duration_ms") or 0) if isinstance(output, dict) else 0
        code_value = int(exit_code) if isinstance(exit_code, int) else 0
        if success:
            try:
                self.api.complete_job(
                    job_id,
                    lease_token,
                    result=result_data,
                    exit_code=code_value,
                    duration_ms=duration_ms,
                    log_summary=redact_text(f"action={action} success=true", max_length=500),
                )
                summary["jobs_completed"] = int(summary.get("jobs_completed", 0)) + 1
                summary["executed"] = int(summary.get("executed", 0)) + 1
                self._queue_recovery_feedback(
                    incident_id=incident_id,
                    job_id=job_id,
                    action=action,
                    target=target,
                    summary=summary,
                )
            except TriageApiError as exc:
                self._record_cycle_error(summary, incident_id or job_id, exc)
            return
        raw_error = output.get("error") if isinstance(output, dict) else None
        error_payload = (
            raw_error
            if isinstance(raw_error, dict)
            else {"code": "EXECUTION_FAILED", "message": "action failed"}
        )
        self._fail_job(
            job_id,
            lease_token,
            error=error_payload,
            result=result_data,
            exit_code=code_value,
            duration_ms=duration_ms,
            summary=summary,
            incident_id=incident_id,
        )

    def _notify_policy_escalation(
        self,
        incident_id: str | None,
        action: Any,
        error: dict[str, Any],
        failed: bool,
        summary: dict[str, Any],
    ) -> None:
        if (
            not failed
            or not incident_id
            or not callable(getattr(self.api, "get_incident", None))
        ):
            return
        reason = f"Job 动作 {action} 被本地策略拒绝: {error.get('message', '')}"
        self._escalate_incident(incident_id, reason=reason, summary=summary)

    def _resume_pending(
        self, summary: dict[str, Any], current: datetime | None = None
    ) -> None:
        current = as_utc(current or utcnow())
        for state in self.state.pending():
            stage = state.get("stage")
            try:
                if stage == "diagnosing":
                    incident = self.api.get_incident(state["incident_id"])
                    status = str(incident.get("status") or "")
                    if status in {"RECEIVED", "AI_ANALYZING"}:
                        if not self._is_recent(incident, current):
                            self._escalate_incident(
                                state["incident_id"],
                                reason="Incident 超出自动分诊时间窗，需要人工处理",
                                summary=summary,
                            )
                        elif self._retry_due(state, current):
                            self._diagnose_incident(incident, summary)
                    elif status == "AWAITING_HUMAN":
                        pending = self._set_state(
                            state["incident_id"], stage="notify_approval"
                        )
                        self._notify_approval(pending, summary)
                    elif status == "REMEDIATING" and isinstance(incident.get("ai_diagnosis"), dict):
                        diagnosis = incident["ai_diagnosis"]
                        pending = self._set_state(
                            state["incident_id"],
                            stage="auto_execute",
                            action=diagnosis.get("proposed_action"),
                            target=incident.get("target"),
                            params=diagnosis.get("proposed_params"),
                        )
                        self._execute_auto_remediation(pending, summary)
                    elif status in {"CLOSED", "SUPPRESSED"}:
                        self._set_state(state["incident_id"], stage="done")
                elif stage == "auto_execute":
                    self._execute_auto_remediation(state, summary)
                elif stage == "notify_approval":
                    self._notify_approval(state, summary)
                elif stage == "notify_escalation":
                    self._notify_escalation(state, summary)
            except Exception as exc:  # noqa: BLE001 - keep polling; state remains pending
                self._record_cycle_error(summary, state["incident_id"], exc)

    def poll_once(self, *, now: datetime | None = None) -> dict[str, Any]:
        current = as_utc(now or utcnow())
        summary: dict[str, Any] = {
            "pending": 0,
            "diagnosed": 0,
            "executed": 0,
            "awaiting_human": 0,
            "escalated": 0,
            "notified": 0,
            "retrying": 0,
            "errors": [],
        }
        self._resume_pending(summary, current)
        self._process_jobs(summary)
        seen: set[str] = set()
        for status in CYCLE_STATUSES:
            try:
                incidents = self.api.list_incidents(status=status, limit=50)
            except TriageApiError as exc:
                summary["errors"].append(
                    {"incident_id": None, "error": self._error_summary(str(exc))}
                )
                continue
            for incident in incidents:
                incident_id = incident.get("incident_id")
                if not isinstance(incident_id, str) or incident_id in seen:
                    continue
                seen.add(incident_id)
                summary["pending"] = int(summary["pending"]) + 1
                if not self._is_recent(incident, current):
                    continue
                state = self.state.get(incident_id)
                if (
                    state is not None
                    and state.get("stage") == "diagnosing"
                    and not self._retry_due(state, current)
                ):
                    continue
                if state is not None and state.get("stage") in {
                    "done",
                    "auto_execute",
                    "notify_approval",
                    "notify_escalation",
                } and incident.get("status") != "AI_ANALYZING":
                    continue
                self._diagnose_incident(incident, summary)
        self._process_jobs(summary)
        self._process_recovery_feedback(summary)
        return summary


def _run_cycle(worker: TriageWorker, *, once: bool) -> int:
    summary = worker.poll_once()
    sys.stdout.write(
        json.dumps(
            {"event": "triage_cycle", **summary},
            ensure_ascii=False,
            sort_keys=True,
        )
        + "\n"
    )
    sys.stdout.flush()
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Auto-triage worker for AIOps incidents")
    parser.add_argument("--once", action="store_true", help="Run one poll cycle and exit")
    parser.add_argument("--interval", type=float, default=None)
    parser.add_argument("--max-age", type=int, default=None)
    parser.add_argument("--state-db", default=None)
    args = parser.parse_args(argv)
    settings = Settings.from_env()
    if args.interval is not None:
        settings = replace(settings, triage_poll_interval_seconds=max(0.5, args.interval))
    if args.max_age is not None:
        settings = replace(settings, triage_max_age_seconds=max(60, args.max_age))
    if args.state_db:
        settings = replace(settings, triage_state_db_path=args.state_db)
    try:
        worker = TriageWorker.from_settings(settings)
    except ValueError as exc:
        sys.stderr.write(
            json.dumps(
                {"event": "triage_config_error", "error": redact_text(str(exc), max_length=300)},
                ensure_ascii=False,
            )
            + "\n"
        )
        return 2
    stop = threading.Event()

    def _stop(_signum: int, _frame: Any) -> None:
        stop.set()

    try:
        signal.signal(signal.SIGTERM, _stop)
        signal.signal(signal.SIGINT, _stop)
    except (ValueError, OSError):
        pass
    try:
        if args.once:
            return _run_cycle(worker, once=True)
        while not stop.is_set():
            try:
                _run_cycle(worker, once=False)
            except Exception as exc:  # noqa: BLE001 - daemon must keep polling
                sys.stderr.write(
                    json.dumps(
                        {
                            "event": "triage_cycle_error",
                            "error": redact_text(
                                f"{type(exc).__name__}: {exc}", max_length=300
                            ),
                        },
                        ensure_ascii=False,
                    )
                    + "\n"
                )
            stop.wait(settings.triage_poll_interval_seconds)
        return 0
    finally:
        worker.close()


if __name__ == "__main__":
    raise SystemExit(main())
