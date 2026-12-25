from __future__ import annotations

import json
import threading
import time
from dataclasses import replace
from datetime import timedelta
from types import SimpleNamespace
from typing import Any

import httpx
import pytest
from fastapi.testclient import TestClient

from aiops.action_wrapper.registry import ActionDefinition, ActionRegistry, build_default_registry
from aiops.ai import dsh_pi
from aiops.ai.client import OpenClawError
from aiops.ai.dsh_pi_sdk import (
    DshPiSdkClient,
    parse_diagnosis_json,
    parse_model_routes,
)
from aiops.ai.policy import review_ai_output
from aiops.api import create_app
from aiops.approvals.notification import (
    NotificationError,
    build_triage_escalation_notification,
)
from aiops.security import isoformat_z, params_hash, utcnow
from aiops.triage_worker import TriageStateStore, TriageWorker

from conftest import (
    AI_VALID_OUTPUT,
    TEST_API_TOKEN,
    create_incident,
    make_settings,
    transition,
)


def _output(incident_id: str, **overrides: Any) -> dict[str, Any]:
    body = dict(AI_VALID_OUTPUT)
    body["incident_id"] = incident_id
    body.update(overrides)
    return body


class FakeIncidentApi:
    def __init__(self, registry: ActionRegistry, settings: Any, incident: dict[str, Any]) -> None:
        self.registry = registry
        self.settings = settings
        self.incident = incident
        self.approvals: list[dict[str, Any]] = []
        self.transitions: list[tuple[str, str, str]] = []
        self.diagnoses: list[dict[str, Any]] = []
        self.executions: list[dict[str, Any]] = []
        self.health_checks: list[dict[str, Any]] = []
        self.jobs: list[dict[str, Any]] = []

    def list_incidents(self, *, status: str, limit: int = 50) -> list[dict[str, Any]]:
        if self.incident["status"] == status:
            return [dict(self.incident)]
        return []

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        assert incident_id == self.incident["incident_id"]
        return dict(self.incident)

    def get_approvals(self, incident_id: str) -> list[dict[str, Any]]:
        assert incident_id == self.incident["incident_id"]
        return [dict(item) for item in self.approvals]

    def transition(
        self,
        incident_id: str,
        target_status: str,
        *,
        request_id: str,
        reason: str | None = None,
        operator: str = "system",
    ) -> dict[str, Any]:
        assert incident_id == self.incident["incident_id"]
        self.transitions.append((target_status, request_id, reason or ""))
        self.incident["status"] = target_status
        return dict(self.incident)

    def record_diagnosis(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert incident_id == self.incident["incident_id"]
        assert self.incident["status"] == "AI_ANALYZING"
        policy = review_ai_output(
            payload,
            registry=self.registry,
            settings=self.settings,
            expected_incident_id=incident_id,
        )
        self.diagnoses.append(policy.output)
        self.incident["ai_diagnosis"] = policy.output
        approval = None
        job = None
        if policy.auto_executable:
            self.incident["status"] = "REMEDIATING"
            next_status = "REMEDIATING"
            job = self.create_job(
                incident_id=incident_id,
                action=policy.output["proposed_action"],
                target=self.incident["target"],
                params=policy.output.get("proposed_params") or {},
            )
        else:
            self.incident["status"] = "AWAITING_HUMAN"
            next_status = "AWAITING_HUMAN"
            proposed_params = policy.output.get("proposed_params")
            approval = {
                "approval_id": "apr-test-1",
                "approved_action": policy.output["proposed_action"],
                "approved_params_hash": (
                    params_hash(proposed_params)
                    if isinstance(proposed_params, dict)
                    else "sha256:unbound"
                ),
                "approved_params": proposed_params,
                "decision": "pending",
                "expires_at": isoformat_z(utcnow() + timedelta(minutes=15)),
            }
            self.approvals = [approval]
        return {
            "incident_id": incident_id,
            "status": self.incident["status"],
            "next_status": next_status,
            "approval": approval,
            "job": job,
            "policy": policy.metadata(),
        }

    def create_job(
        self,
        *,
        incident_id: str | None = None,
        action: str,
        target: str,
        params: dict[str, Any] | None = None,
        **_: Any,
    ) -> dict[str, Any]:
        job_id = f"JOB-TEST-{len(self.jobs) + 1}"
        self.jobs.append(
            {
                "job_id": job_id,
                "incident_id": incident_id or self.incident["incident_id"],
                "machine_id": target,
                "action": action,
                "target": target,
                "params": params if isinstance(params, dict) else {},
                "lease_token": f"lease-token-{job_id}",
                "attempts": 1,
                "status": "QUEUED",
            }
        )
        return {"job_id": job_id, "status": "QUEUED"}

    def claim_job(self, machine_id: str, **_: Any) -> dict[str, Any]:
        for job in self.jobs:
            if job["status"] == "QUEUED" and job["target"] == machine_id:
                job["status"] = "CLAIMED"
                return {"job": dict(job)}
        return {"job": None}

    def heartbeat_job(
        self, job_id: str, lease_token: str, **_: Any
    ) -> dict[str, Any]:
        job = self._job(job_id, lease_token)
        job["status"] = "RUNNING"
        return {"job_id": job_id, "status": "RUNNING"}

    def complete_job(
        self,
        job_id: str,
        lease_token: str,
        *,
        result: dict[str, Any],
        exit_code: int,
        duration_ms: int,
        **_: Any,
    ) -> dict[str, Any]:
        job = self._job(job_id, lease_token)
        job["status"] = "SUCCEEDED"
        incident_id = job["incident_id"]
        self.record_execution(
            incident_id,
            {
                "success": True,
                "action": job["action"],
                "target": job["target"],
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "result": result,
            },
        )
        health = result.get("health_check") if isinstance(result, dict) else None
        if not isinstance(health, dict):
            health = {"healthy": True}
        self.record_health_check(
            incident_id,
            {"success": bool(health.get("healthy", True)), "result": health},
        )
        return {"job_id": job_id, "status": "SUCCEEDED"}

    def fail_job(
        self,
        job_id: str,
        lease_token: str,
        *,
        error: dict[str, Any],
        result: dict[str, Any],
        exit_code: int,
        duration_ms: int,
        **_: Any,
    ) -> dict[str, Any]:
        job = self._job(job_id, lease_token)
        job["status"] = "FAILED"
        incident_id = job["incident_id"]
        self.record_execution(
            incident_id,
            {
                "success": False,
                "action": job["action"],
                "target": job["target"],
                "exit_code": exit_code,
                "duration_ms": duration_ms,
                "result": result,
                "error": error,
            },
        )
        if isinstance(error, dict) and error.get("code") in {
            "NOT_REMEDIATION_ACTION",
            "INVALID_PARAMS",
            "AUTO_EXECUTION_DISABLED",
        }:
            self.incident["status"] = "ESCALATED"
        return {"job_id": job_id, "status": "FAILED"}

    def _job(self, job_id: str, lease_token: str) -> dict[str, Any]:
        job = next(item for item in self.jobs if item["job_id"] == job_id)
        assert job["lease_token"] == lease_token
        return job

    def record_execution(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert incident_id == self.incident["incident_id"]
        assert self.incident["status"] == "REMEDIATING"
        self.executions.append(dict(payload))
        self.incident["status"] = "VERIFYING" if payload["success"] else "AI_ANALYZING"
        return dict(self.incident)

    def record_health_check(self, incident_id: str, payload: dict[str, Any]) -> dict[str, Any]:
        assert incident_id == self.incident["incident_id"]
        self.health_checks.append(dict(payload))
        if payload["success"]:
            self.incident["status"] = "CLOSED"
        return dict(self.incident)

    def close(self) -> None:
        return None


class FakeDshClient:
    def __init__(self, output: dict[str, Any] | None = None, *, error: Exception | None = None) -> None:
        self.output = output
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def request_diagnosis(self, ai_input: dict[str, Any]) -> dict[str, Any]:
        self.calls.append(dict(ai_input))
        if self.error is not None:
            raise self.error
        assert self.output is not None
        return dict(self.output)

    def close(self) -> None:
        return None


class FakeWrapper:
    def __init__(self, *, success: bool = True, error: dict[str, Any] | None = None) -> None:
        self.success = success
        self.error = error
        self.calls: list[dict[str, Any]] = []

    def execute(self, payload: dict[str, Any]) -> tuple[dict[str, Any], int]:
        self.calls.append(dict(payload))
        if self.success:
            return {
                "success": True,
                "result": {"repaired": True, "health_check": {"healthy": True}},
                "error": None,
                "duration_ms": 12,
            }, 0
        return {
            "success": False,
            "result": {},
            "error": self.error or {"code": "SCRIPT_FAILED", "message": "repair failed"},
            "duration_ms": 8,
        }, 6


class FakeHub:
    def __init__(self, *, fail: bool = False) -> None:
        self.fail = fail
        self.sent: list[dict[str, Any]] = []

    def send(self, payload: dict[str, Any]) -> dict[str, Any]:
        if self.fail:
            raise NotificationError("NOTIFICATION_FAILED", "synthetic notification failure", 503)
        self.sent.append(dict(payload))
        return {
            "accepted": True,
            "delivered": True,
            "request_id": "notify-test-1",
            "summary": {"total": 1, "succeeded": 1, "failed": 0},
        }

    def close(self) -> None:
        return None


def _incident(now, **overrides: Any) -> dict[str, Any]:
    incident = {
        "incident_id": "INC-2026-TRIAGE001",
        "source": "script-audit",
        "service": "script-management",
        "target": "lanshi-dev",
        "machine_id": "lanshi-dev",
        "severity": "high",
        "status": "RECEIVED",
        "alert": {
            "alert_name": "ScriptRuntimeReferenceUncovered",
            "kind": "runtime_binding_uncovered",
            "path": "/home/ops/missing.sh",
        },
        "created_at": isoformat_z(now),
        "ai_diagnosis": None,
    }
    incident.update(overrides)
    return incident


def _worker(
    tmp_path,
    *,
    registry: ActionRegistry,
    settings: Any,
    api: FakeIncidentApi,
    dsh: FakeDshClient,
    wrapper: FakeWrapper,
    hub: FakeHub,
    state_path: str | None = None,
) -> TriageWorker:
    settings = replace(
        settings,
        triage_machine_id=settings.triage_machine_id or "lanshi-dev",
    )
    store = TriageStateStore(state_path or str(tmp_path / "triage-state.db"))
    return TriageWorker(
        settings,
        api=api,
        registry=registry,
        dsh_client=dsh,
        action_wrapper=wrapper,
        notification_hub=hub,
        state_store=store,
    )


def _custom_registry() -> ActionRegistry:
    registry = ActionRegistry()
    registry.register(
        ActionDefinition(
            name="test.repair",
            description="Synthetic low-risk repair action for tests.",
            schema={
                "type": "object",
                "properties": {"service": {"type": "string", "minLength": 1}},
                "required": ["service"],
                "additionalProperties": False,
            },
            handler=lambda ctx: {"repaired": ctx.params.get("service")},
            risk_level="low",
            requires_human=False,
            auto_execute=True,
            read_only=False,
            category="test",
        )
    )
    return registry


def test_worker_escalates_ai_recommendation_to_feishu_approval(tmp_path):
    now = utcnow()
    registry = build_default_registry(make_settings(tmp_path))
    settings = make_settings(
        tmp_path,
        notification_actions_enabled=False,
        triage_notification_channel="feishu",
    )
    incident = _incident(now)
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="service.restart",
            risk_level="low",
            require_human=False,
            proposed_params={"service": "payments"},
        )
    )
    wrapper = FakeWrapper()
    hub = FakeHub()
    worker = _worker(tmp_path, registry=registry, settings=settings, api=api, dsh=dsh, wrapper=wrapper, hub=hub)
    try:
        summary = worker.poll_once(now=now)
        stage = worker.state.get(incident["incident_id"])["stage"]
    finally:
        worker.close()
    assert api.incident["status"] == "AWAITING_HUMAN"
    assert api.diagnoses and api.diagnoses[0]["risk_level"] == "medium"
    assert api.approvals and api.approvals[0]["approved_params"] == {"service": "payments"}
    assert api.approvals[0]["approved_params_hash"] == params_hash({"service": "payments"})
    assert wrapper.calls == []
    assert len(hub.sent) == 1
    payload = hub.sent[0]
    assert payload["channel"] == "feishu"
    assert "待审批动作: service.restart" in payload["content"]
    assert "/dashboard/incidents/INC-2026-TRIAGE001" in payload["content"]
    assert "actions" not in payload
    assert summary["awaiting_human"] == 1 and summary["notified"] == 1
    assert stage == "done"


def test_worker_executes_allowed_low_risk_action_and_closes(tmp_path):
    now = utcnow()
    registry = _custom_registry()
    settings = make_settings(tmp_path, triage_notification_channel="feishu")
    incident = _incident(now)
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="test.repair",
            risk_level="low",
            require_human=False,
        )
    )
    dsh.output["proposed_params"] = {"service": "payments"}
    wrapper = FakeWrapper()
    hub = FakeHub()
    worker = _worker(tmp_path, registry=registry, settings=settings, api=api, dsh=dsh, wrapper=wrapper, hub=hub)
    try:
        summary = worker.poll_once(now=now)
        stage = worker.state.get(incident["incident_id"])["stage"]
    finally:
        worker.close()
    assert api.incident["status"] == "CLOSED"
    assert wrapper.calls == [
        {
            "incident_id": incident["incident_id"],
            "action": "test.repair",
            "target": "lanshi-dev",
            "params": {"service": "payments"},
        }
    ]
    assert api.executions[0]["success"] is True
    assert api.health_checks[0]["success"] is True
    assert hub.sent == []
    assert summary["executed"] == 1 and summary["notified"] == 0
    assert stage == "done"


def test_worker_routes_action_failure_back_to_ai_analysis(tmp_path):
    now = utcnow()
    registry = _custom_registry()
    settings = make_settings(tmp_path, triage_notification_channel="feishu")
    incident = _incident(now)
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="test.repair",
            risk_level="low",
            require_human=False,
        )
    )
    dsh.output["proposed_params"] = {"service": "payments"}
    wrapper = FakeWrapper(success=False, error={"code": "SCRIPT_FAILED", "message": "boom"})
    hub = FakeHub()
    worker = _worker(tmp_path, registry=registry, settings=settings, api=api, dsh=dsh, wrapper=wrapper, hub=hub)
    try:
        summary = worker.poll_once(now=now)
        stage = worker.state.get(incident["incident_id"])["stage"]
    finally:
        worker.close()
    assert api.incident["status"] == "AI_ANALYZING"
    assert api.executions[0]["success"] is False
    assert hub.sent == []
    assert summary["jobs_failed"] == 1 and summary["notified"] == 0
    assert stage == "done"


def test_worker_escalates_on_dsh_pi_error_without_execution(tmp_path):
    now = utcnow()
    registry = build_default_registry(make_settings(tmp_path))
    settings = make_settings(tmp_path, triage_notification_channel="feishu")
    incident = _incident(now)
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(error=OpenClawError("AI_INVALID_OUTPUT", "bad JSON output"))
    wrapper = FakeWrapper()
    hub = FakeHub()
    worker = _worker(tmp_path, registry=registry, settings=settings, api=api, dsh=dsh, wrapper=wrapper, hub=hub)
    try:
        summary = worker.poll_once(now=now)
        api.incident["status"] = "AI_ANALYZING"
        api.incident["triage_guidance"] = {
            "guidance": "retry with a different direction",
            "requested_at": isoformat_z(now),
        }
        summary2 = worker.poll_once(now=now)
    finally:
        worker.close()
    assert api.incident["status"] == "ESCALATED"
    assert wrapper.calls == []
    assert len(hub.sent) == 2
    assert "dsh-pi 诊断失败" in hub.sent[0]["content"]
    assert "bad JSON output" in hub.sent[0]["content"]
    assert summary["escalated"] == 1 and summary["notified"] == 1
    assert summary2["escalated"] == 1 and summary2["notified"] == 1
    escalation_ids = [
        request_id
        for target, request_id, _ in api.transitions
        if target == "ESCALATED"
    ]
    assert len(escalation_ids) == 2
    assert escalation_ids[0] != escalation_ids[1]


def test_worker_skips_non_remediation_actions_and_escalates(tmp_path):
    now = utcnow()
    registry = build_default_registry(make_settings(tmp_path))
    settings = make_settings(tmp_path, triage_notification_channel="feishu")
    incident = _incident(now)
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="service.status",
            risk_level="low",
            require_human=False,
        )
    )
    dsh.output["proposed_params"] = {"service": "payments"}
    wrapper = FakeWrapper()
    hub = FakeHub()
    worker = _worker(tmp_path, registry=registry, settings=settings, api=api, dsh=dsh, wrapper=wrapper, hub=hub)
    try:
        worker.poll_once(now=now)
    finally:
        worker.close()
    assert api.incident["status"] == "ESCALATED"
    assert wrapper.calls == []
    assert len(hub.sent) == 1
    assert "不是可自动修复动作" in hub.sent[0]["content"]


def test_notification_failure_retries_on_next_poll(tmp_path):
    now = utcnow()
    registry = build_default_registry(make_settings(tmp_path))
    settings = make_settings(
        tmp_path,
        notification_actions_enabled=False,
        triage_notification_channel="feishu",
    )
    incident = _incident(now)
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(_output(incident["incident_id"], proposed_action="service.restart"))
    hub = FakeHub(fail=True)
    worker = _worker(tmp_path, registry=registry, settings=settings, api=api, dsh=dsh, wrapper=FakeWrapper(), hub=hub)
    try:
        first = worker.poll_once(now=now)
        pending = worker.state.get(incident["incident_id"])
        assert pending["stage"] == "notify_approval" and pending["attempts"] == 1
        assert hub.sent == [] and first["errors"]
        hub.fail = False
        second = worker.poll_once(now=now)
        assert worker.state.get(incident["incident_id"])["stage"] == "done"
        assert len(hub.sent) == 1 and second["notified"] == 1
    finally:
        worker.close()


def test_old_incidents_are_not_auto_processed(tmp_path):
    now = utcnow()
    registry = build_default_registry(make_settings(tmp_path))
    settings = make_settings(
        tmp_path, triage_max_age_seconds=60, triage_notification_channel="feishu"
    )
    incident = _incident(now - timedelta(hours=2))
    api = FakeIncidentApi(registry, settings, incident)
    dsh = FakeDshClient(_output(incident["incident_id"]))
    hub = FakeHub()
    worker = _worker(tmp_path, registry=registry, settings=settings, api=api, dsh=dsh, wrapper=FakeWrapper(), hub=hub)
    try:
        summary = worker.poll_once(now=now)
    finally:
        worker.close()
    assert api.incident["status"] == "RECEIVED"
    assert dsh.calls == [] and hub.sent == []
    assert summary["pending"] == 1 and summary["diagnosed"] == 0


def test_worker_resumes_pending_auto_execute_after_restart(tmp_path):
    now = utcnow()
    registry = _custom_registry()
    settings = make_settings(tmp_path, triage_notification_channel="feishu")
    incident = _incident(now, status="REMEDIATING")
    api = FakeIncidentApi(registry, settings, incident)
    state_path = str(tmp_path / "restart-state.db")
    store = TriageStateStore(state_path)
    store.put(
        {
            "incident_id": incident["incident_id"],
            "stage": "auto_execute",
            "action": "test.repair",
            "target": "lanshi-dev",
            "params": {"service": "payments"},
            "approval_id": None,
            "reason": "interrupted",
            "attempts": 0,
            "last_error": None,
        }
    )
    store.close()
    wrapper = FakeWrapper()
    hub = FakeHub()
    worker = _worker(
        tmp_path,
        registry=registry,
        settings=settings,
        api=api,
        dsh=FakeDshClient(),
        wrapper=wrapper,
        hub=hub,
        state_path=state_path,
    )
    try:
        summary = worker.poll_once(now=now)
        stage = worker.state.get(incident["incident_id"])["stage"]
    finally:
        worker.close()
    assert api.incident["status"] == "CLOSED"
    assert wrapper.calls and summary["executed"] == 1
    assert stage == "done"


def test_dsh_pi_sdk_client_parses_fenced_json_and_passes_schema_catalog():
    output = _output("INC-2026-SDK001", proposed_params={"service": "payments"})
    calls: dict[str, Any] = {}

    class FakeHarness:
        def run(self, prompt: str) -> SimpleNamespace:
            calls["prompt"] = prompt
            return SimpleNamespace(
                final_response="diagnosis:\n```json\n" + json.dumps(output) + "\n```",
                finish_reason="completed",
            )

        def close(self) -> None:
            calls["closed"] = True

    registry = build_default_registry(make_settings(__import__("pathlib").Path("/tmp")))
    client = DshPiSdkClient(
        dsh_home="/tmp/dsh-home",
        profile="sdk",
        dsh_bin="/opt/dsh-pi/bin/dsh-pi",
        provider="opencode-go",
        model="deepseek-v4.1-flash",
        allowed_actions=registry.names(),
        action_catalog=registry.describe(),
        harness_factory=lambda _client: FakeHarness(),
    )
    context = {
        "incident_id": "INC-2026-SDK001",
        "source": "alertmanager",
        "service": "payments",
        "target": "node-1",
        "severity": "high",
        "alert": {"alert_name": "HighErrorRate"},
    }
    result = client.request_diagnosis(context)
    client.close()
    assert result["incident_id"] == "INC-2026-SDK001"
    assert "proposed_params" in calls["prompt"]
    assert "service.restart" in calls["prompt"]
    assert "Local action catalog" in calls["prompt"]
    assert "secret" not in calls["prompt"].lower()
    assert calls["closed"] is True


def test_dsh_pi_sdk_client_timeout_and_parse_errors():
    class SlowHarness:
        def run(self, prompt: str) -> SimpleNamespace:
            time.sleep(0.5)
            return SimpleNamespace(final_response="{}", finish_reason="completed")

        def close(self) -> None:
            return None

    client = DshPiSdkClient(
        dsh_home="/tmp/dsh-home",
        timeout_seconds=0.05,
        harness_factory=lambda _client: SlowHarness(),
    )
    with pytest.raises(OpenClawError) as exc_info:
        client.request_diagnosis({"incident_id": "INC-1"})
    assert exc_info.value.code == "AI_TIMEOUT"
    assert parse_diagnosis_json("prefix ```json\n{\"a\": 1}\n``` suffix") == {"a": 1}
    with pytest.raises(OpenClawError) as exc_info:
        parse_diagnosis_json("not json")
    assert exc_info.value.code == "AI_INVALID_OUTPUT"


def test_dsh_pi_sdk_client_falls_back_when_model_route_is_exhausted():
    output = _output("INC-2026-SDK-FALLBACK", proposed_action="service.status")
    created: list[tuple[str, str]] = []
    closed: list[tuple[str, str]] = []

    class Harness:
        def __init__(self, provider: str, model: str) -> None:
            self.route = (provider, model)

        def run(self, _prompt: str) -> SimpleNamespace:
            if self.route[0] == "primary":
                raise RuntimeError("provider quota exhausted")
            return SimpleNamespace(
                final_response=json.dumps(output),
                finish_reason="completed",
            )

        def close(self) -> None:
            closed.append(self.route)

    def factory(client: DshPiSdkClient) -> Harness:
        route = (client.provider, client.model)
        created.append(route)
        return Harness(*route)

    client = DshPiSdkClient(
        dsh_home="/tmp/dsh-home",
        provider="primary",
        model="exhausted-model",
        fallback_routes=[
            ("fallback", "available-model"),
            ("unused", "unused-model"),
        ],
        harness_factory=factory,
    )
    result = client.request_diagnosis({"incident_id": "INC-2026-SDK-FALLBACK"})
    assert result["incident_id"] == "INC-2026-SDK-FALLBACK"
    assert created == [
        ("primary", "exhausted-model"),
        ("fallback", "available-model"),
    ]
    assert closed == [("primary", "exhausted-model")]
    client.close()
    assert closed == [
        ("primary", "exhausted-model"),
        ("fallback", "available-model"),
    ]


def test_dsh_pi_sdk_client_raises_last_error_after_all_routes_fail():
    created: list[tuple[str, str]] = []

    class FailingHarness:
        def __init__(self, route: tuple[str, str]) -> None:
            self.route = route

        def run(self, _prompt: str) -> SimpleNamespace:
            return SimpleNamespace(final_response="", finish_reason="error")

        def close(self) -> None:
            return None

    def factory(client: DshPiSdkClient) -> FailingHarness:
        route = (client.provider, client.model)
        created.append(route)
        return FailingHarness(route)

    client = DshPiSdkClient(
        dsh_home="/tmp/dsh-home",
        provider="first",
        model="m1",
        fallback_routes=[("second", "m2")],
        harness_factory=factory,
    )
    try:
        with pytest.raises(OpenClawError) as exc_info:
            client.request_diagnosis({"incident_id": "INC-2026-SDK-ALL-FAIL"})
        assert exc_info.value.code == "AI_UPSTREAM_ERROR"
        assert "second/m2" in exc_info.value.message
        assert created == [("first", "m1"), ("second", "m2")]
    finally:
        client.close()


def test_dsh_pi_sdk_client_falls_back_when_route_start_fails():
    output = _output("INC-2026-SDK-START-FALLBACK")
    created: list[tuple[str, str]] = []

    class Harness:
        def run(self, _prompt: str) -> SimpleNamespace:
            return SimpleNamespace(
                final_response=json.dumps(output),
                finish_reason="completed",
            )

        def close(self) -> None:
            return None

    def factory(client: DshPiSdkClient) -> Harness:
        route = (client.provider, client.model)
        created.append(route)
        if route[0] == "broken-provider":
            raise RuntimeError("provider has no configured model")
        return Harness()

    client = DshPiSdkClient(
        dsh_home="/tmp/dsh-home",
        provider="broken-provider",
        model="missing-model",
        fallback_routes=[("healthy", "good-model")],
        harness_factory=factory,
    )
    try:
        result = client.request_diagnosis({"incident_id": "INC-2026-SDK-START-FALLBACK"})
        assert result["incident_id"] == "INC-2026-SDK-START-FALLBACK"
        assert created == [
            ("broken-provider", "missing-model"),
            ("healthy", "good-model"),
        ]
    finally:
        client.close()


def test_parse_model_routes_and_env_config(monkeypatch):
    assert parse_model_routes(
        [
            "opencode-go:deepseek-v4.1-flash",
            " antdigital:deepseek-v4.1-flash-1214 ",
            "",
        ]
    ) == (
        ("opencode-go", "deepseek-v4.1-flash"),
        ("antdigital", "deepseek-v4.1-flash-1214"),
    )
    with pytest.raises(ValueError, match="provider:model"):
        parse_model_routes(["missing-separator"])
    monkeypatch.setenv(
        "AIOPS_DSH_PI_FALLBACK_MODELS",
        "opencode-go:deepseek-v4.1-flash,antdigital:deepseek-v4.1-flash-1214",
    )
    from aiops.config import Settings

    settings = Settings.from_env()
    assert settings.dsh_pi_fallback_models == (
        "opencode-go:deepseek-v4.1-flash",
        "antdigital:deepseek-v4.1-flash-1214",
    )


def test_proposed_params_validate_against_action_schema_and_bind_approval(client, auth_headers):
    settings = make_settings(__import__("pathlib").Path("/tmp"))  # noqa: F841
    # Policy negative: parameters that fail the local action schema are rejected.
    with pytest.raises(Exception) as exc_info:
        review_ai_output(
            _output(
                "INC-2026-PARAM",
                proposed_action="service.restart",
                proposed_params={"wrong": "shape"},
            ),
            registry=build_default_registry(make_settings(__import__("pathlib").Path("/tmp"))),
        )
    assert getattr(exc_info.value, "code", None) == "AI_INVALID_OUTPUT"

    incident_id = create_incident(client, auth_headers, fingerprint="fp-proposed-params")[
        "incident_id"
    ]
    transition(client, auth_headers, incident_id, "REMEDIATING")
    transition(client, auth_headers, incident_id, "AI_ANALYZING")
    payload = _output(
        incident_id,
        diagnosis="worker stuck",
        proposed_action="service.restart",
        proposed_params={"service": "payments"},
        risk_level="low",
        require_human=False,
    )
    response = client.post(
        f"/api/v1/incidents/{incident_id}/ai-diagnosis",
        json=payload,
        headers=auth_headers,
    )
    assert response.status_code == 200, response.text
    body = response.json()
    assert body["status"] == "AWAITING_HUMAN"
    approval = body["approval"]
    expected_hash = params_hash({"service": "payments"})
    assert approval["approved_params_hash"] == expected_hash
    approved = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": approval["approval_id"],
            "approved_action": "service.restart",
            "approved_params_hash": expected_hash,
            "operator": "oncall-a",
        },
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "REMEDIATING"


def test_triage_escalation_payload_is_generic_and_redacts_secrets():
    incident = _incident(utcnow())
    payload = build_triage_escalation_notification(
        incident,
        reason="dsh-pi 无法自动修复: token=supersecretvalue",
        dashboard_url="https://aiops.lanshi.dev/dashboard/",
        channel="feishu",
        diagnosis={
            "diagnosis": "配置缺失",
            "recommendation": "人工检查",
            "proposed_action": "service.restart",
            "risk_level": "medium",
        },
        action="service.restart",
    )
    assert set(payload) <= {
        "title",
        "content",
        "level",
        "type",
        "tags",
        "metadata",
        "channel",
    }
    assert payload["channel"] == "feishu"
    assert "人工介入" in payload["title"]
    assert "service.restart" in payload["content"]
    assert "/dashboard/incidents/INC-2026-TRIAGE001" in payload["content"]
    assert "supersecretvalue" not in json.dumps(payload)


def test_worker_reprocesses_ai_analyzing_after_operator_guidance(tmp_path):
    now = utcnow()
    registry = build_default_registry(make_settings(tmp_path))
    settings = make_settings(
        tmp_path,
        notification_actions_enabled=False,
        triage_notification_channel="feishu",
    )
    guidance = "先检查服务状态和最近日志，不要重启数据库。"
    incident = _incident(
        now,
        status="AI_ANALYZING",
        created_at=isoformat_z(now - timedelta(hours=2)),
        triage_guidance={
            "guidance": guidance,
            "operator": "oncall-a",
            "request_id": "guide-1",
            "requested_at": isoformat_z(now),
            "previous_status": "AWAITING_HUMAN",
        },
    )
    api = FakeIncidentApi(registry, settings, incident)
    state_path = str(tmp_path / "guidance-state.db")
    store = TriageStateStore(state_path)
    store.put(
        {
            "incident_id": incident["incident_id"],
            "stage": "done",
            "action": None,
            "target": "lanshi-dev",
            "params": None,
            "approval_id": None,
            "reason": None,
            "attempts": 0,
            "last_error": None,
        }
    )
    store.close()
    dsh = FakeDshClient(
        _output(
            incident["incident_id"],
            proposed_action="service.restart",
            risk_level="low",
            require_human=False,
            proposed_params={"service": "payments"},
        )
    )
    hub = FakeHub()
    worker = _worker(
        tmp_path,
        registry=registry,
        settings=settings,
        api=api,
        dsh=dsh,
        wrapper=FakeWrapper(),
        hub=hub,
        state_path=state_path,
    )
    try:
        summary = worker.poll_once(now=now)
        stage = worker.state.get(incident["incident_id"])["stage"]
    finally:
        worker.close()
    assert dsh.calls and dsh.calls[0]["operator_guidance"] == guidance
    assert api.incident["triage_guidance"]["guidance"] == guidance
    assert api.incident["status"] == "AWAITING_HUMAN"
    assert summary["diagnosed"] == 1 and summary["notified"] == 1
    assert stage == "done"
