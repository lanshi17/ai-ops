from __future__ import annotations

import sys
import time
from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient

from aiops.action_wrapper.machine_router import RemoteScriptExecutor
from aiops.action_wrapper.registry import ActionDefinition, ActionRegistry
from aiops.api import create_app
from aiops.config import Settings
from aiops.machine_config import MachineDefinition
from aiops.models import IncidentEvent, Job
from aiops.runners import LinuxRunner, RunnerError
from aiops.security import isoformat_z, utcnow
from aiops.triage_worker import TriageStateStore, TriageWorker

from conftest import (
    TEST_API_TOKEN,
    create_incident,
    make_settings,
    transition,
)

WEBHOOK_HEADERS = {"X-AIOPS-Webhook-Token": "test-webhook-token"}


def _register_machine(client: TestClient, headers: dict[str, str], machine_id: str) -> None:
    response = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "name": machine_id,
            "address": "127.0.0.1",
            "transport": "local",
        },
        headers=headers,
    )
    assert response.status_code in {200, 201}, response.text


def _create_machine_incident(
    client: TestClient,
    headers: dict[str, str],
    *,
    machine_id: str,
    fingerprint: str,
) -> str:
    response = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "payments",
            "target": machine_id,
            "machine_id": machine_id,
            "severity": "high",
            "fingerprint": fingerprint,
            "alert": {
                "alert_name": "HighErrorRate",
                "labels": {"alertname": "HighErrorRate"},
            },
            "occurred_at": "2026-12-24T07:00:00Z",
        },
        headers=headers,
    )
    assert response.status_code == 201, response.text
    return response.json()["incident_id"]


def test_approval_enqueues_job_and_claim_lease_closes_incident(
    client: TestClient, auth_headers: dict[str, str]
):
    _register_machine(client, auth_headers, "node-1")
    incident_id = _create_machine_incident(
        client, auth_headers, machine_id="node-1", fingerprint="fp-job-1"
    )
    transition(client, auth_headers, incident_id, "REMEDIATING", request_id="job-t1")
    transition(client, auth_headers, incident_id, "AI_ANALYZING", request_id="job-t2")
    transition(
        client,
        auth_headers,
        incident_id,
        "AWAITING_HUMAN",
        approval_id="apr-job-1",
        proposed_action="service.restart",
        approved_params={"service": "payments"},
        request_id="job-t3",
    )
    approved = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": "apr-job-1",
            "approved_action": "service.restart",
            "approved_params": {"service": "payments"},
            "operator": "oncall-a",
        },
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text
    payload = approved.json()
    assert payload["status"] == "REMEDIATING"
    assert payload["recovery_workflow"]["triggered"] is False
    job = payload["job"]
    assert job["status"] == "QUEUED"
    assert job["machine_id"] == "node-1"
    assert job["action"] == "service.restart"
    job_id = job["job_id"]

    claimed = client.post(
        "/api/v1/machines/node-1/jobs/claim",
        json={"worker_id": "worker-1", "lease_seconds": 60},
        headers=auth_headers,
    )
    assert claimed.status_code == 200, claimed.text
    claimed_job = claimed.json()["job"]
    assert claimed_job["job_id"] == job_id
    lease_token = claimed_job["lease_token"]

    second_claim = client.post(
        "/api/v1/machines/node-1/jobs/claim", json={}, headers=auth_headers
    )
    assert second_claim.status_code == 200
    assert second_claim.json()["job"] is None

    heartbeat = client.post(
        f"/api/v1/jobs/{job_id}/heartbeat",
        json={"lease_token": lease_token},
        headers=auth_headers,
    )
    assert heartbeat.status_code == 200, heartbeat.text
    assert heartbeat.json()["status"] == "RUNNING"

    complete = client.post(
        f"/api/v1/jobs/{job_id}/complete",
        json={
            "lease_token": lease_token,
            "result": {"state": "active", "health_check": {"healthy": True}},
            "exit_code": 0,
            "duration_ms": 15,
            "log_summary": "restarted service",
        },
        headers=auth_headers,
    )
    assert complete.status_code == 200, complete.text
    assert complete.json()["status"] == "SUCCEEDED"
    incident = client.get(f"/api/v1/incidents/{incident_id}", headers=auth_headers).json()
    assert incident["status"] == "CLOSED"
    timeline = client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=auth_headers
    ).json()
    event_types = [item["event_type"] for item in timeline["events"]]
    assert "action_executed" in event_types
    assert "health_check_reported" in event_types

    replay = client.post(
        f"/api/v1/jobs/{job_id}/complete",
        json={
            "lease_token": lease_token,
            "result": {"state": "active"},
            "exit_code": 0,
        },
        headers=auth_headers,
    )
    assert replay.status_code == 409
    assert replay.json()["code"] == "JOB_LEASE_INVALID"


def test_job_lease_expiry_reclaim_and_max_attempts(
    app, client: TestClient, auth_headers: dict[str, str]
):
    _register_machine(client, auth_headers, "node-2")
    created = client.post(
        "/api/v1/jobs",
        json={
            "action": "service.status",
            "target": "node-2",
            "params": {"service": "payments"},
            "idempotency_key": "manual-1",
        },
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    job_id = created.json()["job_id"]
    duplicate = client.post(
        "/api/v1/jobs",
        json={
            "action": "service.status",
            "target": "node-2",
            "params": {"service": "payments"},
            "idempotency_key": "manual-1",
        },
        headers=auth_headers,
    )
    assert duplicate.status_code == 201
    assert duplicate.json()["job_id"] == job_id

    claim = client.post(
        "/api/v1/machines/node-2/jobs/claim",
        json={"lease_seconds": 10},
        headers=auth_headers,
    )
    assert claim.status_code == 200, claim.text
    first_token = claim.json()["job"]["lease_token"]
    session = app.state.session_factory()
    try:
        job = session.get(Job, 1)
        job.lease_expires_at = utcnow() - timedelta(seconds=1)
        session.commit()
    finally:
        session.close()

    reclaimed = client.post(
        "/api/v1/machines/node-2/jobs/claim",
        json={"lease_seconds": 10},
        headers=auth_headers,
    )
    assert reclaimed.status_code == 200, reclaimed.text
    second = reclaimed.json()["job"]
    assert second["job_id"] == job_id
    assert second["attempts"] == 2
    assert second["lease_token"] != first_token
    stale_complete = client.post(
        f"/api/v1/jobs/{job_id}/complete",
        json={"lease_token": first_token, "result": {}, "exit_code": 0},
        headers=auth_headers,
    )
    assert stale_complete.status_code == 409
    assert stale_complete.json()["code"] == "JOB_LEASE_INVALID"

    single = client.post(
        "/api/v1/jobs",
        json={
            "action": "service.status",
            "target": "node-2",
            "params": {"service": "payments"},
            "max_attempts": 1,
            "lease_seconds": 10,
        },
        headers=auth_headers,
    )
    assert single.status_code == 201
    single_id = single.json()["job_id"]
    single_claim = client.post(
        "/api/v1/machines/node-2/jobs/claim",
        json={"lease_seconds": 10},
        headers=auth_headers,
    )
    assert single_claim.json()["job"]["job_id"] == single_id
    session = app.state.session_factory()
    try:
        from sqlalchemy import select

        job = session.scalar(select(Job).where(Job.job_id == single_id))
        job.lease_expires_at = utcnow() - timedelta(seconds=1)
        session.commit()
    finally:
        session.close()
    watchdog = client.post("/api/v1/watchdog/run", headers=auth_headers)
    assert watchdog.status_code == 200, watchdog.text
    assert watchdog.json()["jobs_reclaimed"] >= 1
    single_after = client.get(f"/api/v1/jobs/{single_id}", headers=auth_headers).json()
    assert single_after["status"] == "EXPIRED"


class _FakeJobApi:
    def __init__(self, job: dict[str, Any]) -> None:
        self.job: dict[str, Any] | None = job
        self.completed: list[dict[str, Any]] = []
        self.failed: list[dict[str, Any]] = []
        self.heartbeats: list[dict[str, Any]] = []

    def claim_job(self, machine_id, *, worker_id=None, lease_seconds=None):
        assert machine_id == "node-1"
        job = self.job
        self.job = None
        return {"job": job}

    def heartbeat_job(self, job_id, lease_token, *, lease_seconds=None):
        self.heartbeats.append({"job_id": job_id, "lease_token": lease_token})
        return {}

    def complete_job(self, job_id, lease_token, **kwargs):
        self.completed.append({"job_id": job_id, "lease_token": lease_token, **kwargs})
        return {}

    def fail_job(self, job_id, lease_token, **kwargs):
        self.failed.append({"job_id": job_id, "lease_token": lease_token, **kwargs})
        return {}

    def list_incidents(self, *, status, limit=50):
        return []

    def close(self):
        return None


class _FakeDsh:
    def close(self):
        return None


class _FakeHub:
    def close(self):
        return None


class _FakeWrapper:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def execute(self, payload):
        self.calls.append(dict(payload))
        return {
            "success": True,
            "result": {"repaired": True, "health_check": {"healthy": True}},
            "error": None,
            "duration_ms": 7,
        }, 0


def test_worker_pulls_job_and_reports_completion(tmp_path: Path):
    registry = ActionRegistry()
    registry.register(
        ActionDefinition(
            name="test.repair",
            description="Synthetic job action",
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
    settings = make_settings(
        tmp_path,
        triage_machine_id="node-1",
        triage_execute_actions=True,
        notification_actions_enabled=False,
    )
    api = _FakeJobApi(
        {
            "job_id": "JOB-2026-ABC",
            "incident_id": "INC-2026-JOB",
            "machine_id": "node-1",
            "action": "test.repair",
            "target": "node-1",
            "params": {"service": "payments"},
            "lease_token": "lease-token-123456",
            "attempts": 1,
        }
    )
    wrapper = _FakeWrapper()
    worker = TriageWorker(
        settings,
        api=api,  # type: ignore[arg-type]
        registry=registry,
        dsh_client=_FakeDsh(),
        action_wrapper=wrapper,  # type: ignore[arg-type]
        notification_hub=_FakeHub(),
        state_store=TriageStateStore(str(tmp_path / "state.db")),
    )
    try:
        summary = worker.poll_once(now=utcnow())
    finally:
        worker.close()
    assert summary["jobs_claimed"] == 1
    assert summary["jobs_completed"] == 1
    assert wrapper.calls == [
        {
            "incident_id": "INC-2026-JOB",
            "action": "test.repair",
            "target": "node-1",
            "params": {"service": "payments"},
        }
    ]
    assert len(api.heartbeats) == 1
    assert len(api.completed) == 1
    assert api.completed[0]["result"]["repaired"] is True
    assert api.failed == []


def test_closed_incident_recurrence_and_resolved_event_lifecycle(
    client: TestClient, auth_headers: dict[str, str]
):
    firing = {
        "alerts": [
            {
                "status": "firing",
                "labels": {
                    "alertname": "DiskFull",
                    "service": "storage",
                    "instance": "node-9",
                    "fingerprint": "fp-close-1",
                    "severity": "high",
                },
            }
        ]
    }
    created = client.post(
        "/api/v1/webhooks/alertmanager", json=firing, headers=WEBHOOK_HEADERS
    )
    assert created.status_code == 201, created.text
    incident_id = created.json()["incidents"][0]["incident_id"]

    resolved_payload = {
        "alerts": [
            {
                "status": "resolved",
                "labels": {
                    "alertname": "DiskFull",
                    "service": "storage",
                    "instance": "node-9",
                    "fingerprint": "fp-close-1",
                    "severity": "high",
                },
            }
        ]
    }
    resolved = client.post(
        "/api/v1/webhooks/alertmanager",
        json=resolved_payload,
        headers=WEBHOOK_HEADERS,
    )
    assert resolved.status_code == 200, resolved.text
    assert resolved.json()["resolved"] == 1
    incident = client.get(f"/api/v1/incidents/{incident_id}", headers=auth_headers).json()
    assert incident["status"] == "CLOSED"
    assert incident["resolution"]["auto_recovered"] is True

    recurrent = client.post(
        "/api/v1/webhooks/alertmanager", json=firing, headers=WEBHOOK_HEADERS
    )
    assert recurrent.status_code == 201, recurrent.text
    assert recurrent.json()["created"] == 1
    new_id = recurrent.json()["incidents"][0]["incident_id"]
    assert new_id != incident_id
    assert recurrent.json()["incidents"][0]["status"] == "RECEIVED"


def test_maintenance_window_suppresses_and_resumes(
    client: TestClient, auth_headers: dict[str, str]
):
    now = utcnow()
    window_response = client.post(
        "/api/v1/maintenance-windows",
        json={
            "name": "payments deploy",
            "service": "payments",
            "alert_name": "HighErrorRate",
            "starts_at": isoformat_z(now - timedelta(minutes=5)),
            "ends_at": isoformat_z(now + timedelta(hours=1)),
            "reason": "release window",
        },
        headers=auth_headers,
    )
    assert window_response.status_code == 201, window_response.text
    window_id = window_response.json()["window_id"]

    first = create_incident(
        client, auth_headers, fingerprint="fp-maint-1"
    )
    assert first["status"] == "SUPPRESSED"
    assert first["suppressed"] is True
    repeat = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "payments",
            "target": "node-1",
            "severity": "high",
            "fingerprint": "fp-maint-1",
            "alert": {"alert_name": "HighErrorRate", "labels": {}},
            "occurred_at": "2026-12-21T07:00:00Z",
        },
        headers=auth_headers,
    )
    assert repeat.status_code == 200
    assert repeat.json()["suppressed"] is True

    deactivated = client.delete(
        f"/api/v1/maintenance-windows/{window_id}", headers=auth_headers
    )
    assert deactivated.status_code == 200
    assert deactivated.json()["active"] is False
    resumed = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "payments",
            "target": "node-1",
            "severity": "high",
            "fingerprint": "fp-maint-1",
            "alert": {"alert_name": "HighErrorRate", "labels": {}},
            "occurred_at": "2026-12-21T07:00:00Z",
        },
        headers=auth_headers,
    )
    assert resumed.status_code == 201, resumed.text
    assert resumed.json()["status"] == "RECEIVED"


def test_runbook_routes_deterministic_job_and_failure_enters_ai(tmp_path: Path):
    registry = ActionRegistry()
    registry.register(
        ActionDefinition(
            name="test.repair",
            description="Deterministic runbook action",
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
    rules_path = tmp_path / "runbook.yaml"
    rules_path.write_text(
        """
rules:
  - name: repair-payments
    match:
      alert_name: HighErrorRate
      service: payments
    action: test.repair
    params:
      service: payments
""",
        encoding="utf-8",
    )
    settings = make_settings(
        tmp_path, runbook_rules_path=str(rules_path)
    )
    app = create_app(settings, registry=registry)
    headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
    try:
        with TestClient(app) as client:
            _register_machine(client, headers, "node-1")
            response = client.post(
                "/api/v1/incidents",
                json={
                    "source": "alertmanager",
                    "service": "payments",
                    "target": "node-1",
                    "machine_id": "node-1",
                    "severity": "high",
                    "fingerprint": "fp-runbook-1",
                    "alert": {
                        "alert_name": "HighErrorRate",
                        "labels": {"alertname": "HighErrorRate"},
                    },
                    "occurred_at": "2026-12-24T07:00:00Z",
                },
                headers=headers,
            )
            assert response.status_code == 201, response.text
            body = response.json()
            assert body["status"] == "REMEDIATING"
            assert body["runbook_routed"] is True
            job = body["job"]
            assert job["source"] == "runbook"
            assert job["action"] == "test.repair"
            assert job["params"] == {"service": "payments"}
            claimed = client.post(
                "/api/v1/machines/node-1/jobs/claim", json={}, headers=headers
            ).json()["job"]
            assert claimed["job_id"] == job["job_id"]
            failed = client.post(
                f"/api/v1/jobs/{job['job_id']}/fail",
                json={
                    "lease_token": claimed["lease_token"],
                    "error": {"code": "SCRIPT_FAILED", "message": "repair failed"},
                    "result": {},
                    "exit_code": 6,
                },
                headers=headers,
            )
            assert failed.status_code == 200, failed.text
            incident = client.get(
                f"/api/v1/incidents/{body['incident_id']}", headers=headers
            ).json()
            assert incident["status"] == "AI_ANALYZING"
    finally:
        app.state.engine.dispose()


def test_watchdog_offline_approval_expiry_and_stalled(
    app, client: TestClient, auth_headers: dict[str, str]
):
    _register_machine(client, auth_headers, "node-3")
    session = app.state.session_factory()
    try:
        from sqlalchemy import select

        machine = session.scalar(
            select(__import__("aiops.models", fromlist=["Machine"]).Machine).where(
                __import__("aiops.models", fromlist=["Machine"]).Machine.machine_id
                == "node-3"
            )
        )
        machine.last_seen_at = utcnow() - timedelta(seconds=1000)
        session.commit()
    finally:
        session.close()

    first = client.post("/api/v1/watchdog/run", headers=auth_headers)
    assert first.status_code == 200, first.text
    assert first.json()["offline_incidents_created"] == 1
    second = client.post("/api/v1/watchdog/run", headers=auth_headers)
    assert second.status_code == 200
    assert second.json()["offline_incidents_created"] == 0
    assert second.json()["offline_incidents_existing"] == 1

    listing = client.get(
        "/api/v1/incidents",
        params={"source": "watchdog"},
        headers=auth_headers,
    ).json()
    assert listing["total"] == 1
    assert listing["items"][0]["status"] == "RECEIVED"
    offline_incident_id = listing["items"][0]["incident_id"]

    heartbeat = client.post(
        "/api/v1/machines/node-3/heartbeat", headers=auth_headers
    )
    assert heartbeat.status_code == 200, heartbeat.text
    recovered = client.post("/api/v1/watchdog/run", headers=auth_headers)
    assert recovered.json()["offline_incidents_closed"] == 1
    offline_incident = client.get(
        f"/api/v1/incidents/{offline_incident_id}", headers=auth_headers
    ).json()
    assert offline_incident["status"] == "CLOSED"

    # Approval expiry escalation
    approval_incident = create_incident(
        client, auth_headers, fingerprint="fp-watchdog-approval"
    )["incident_id"]
    transition(client, auth_headers, approval_incident, "REMEDIATING")
    transition(client, auth_headers, approval_incident, "AI_ANALYZING")
    transition(
        client,
        auth_headers,
        approval_incident,
        "AWAITING_HUMAN",
        approval_id="apr-watchdog-1",
        proposed_action="service.restart",
        approved_params={"service": "payments"},
    )
    session = app.state.session_factory()
    try:
        from aiops.models import IncidentApproval

        approval = session.scalar(
            select(IncidentApproval).where(
                IncidentApproval.approval_id == "apr-watchdog-1"
            )
        )
        approval.expires_at = utcnow() - timedelta(seconds=10)
        session.commit()
    finally:
        session.close()
    expired = client.post("/api/v1/watchdog/run", headers=auth_headers)
    assert expired.json()["approvals_expired"] == 1
    expired_incident = client.get(
        f"/api/v1/incidents/{approval_incident}", headers=auth_headers
    ).json()
    assert expired_incident["status"] == "ESCALATED"
    replay_expired = client.post("/api/v1/watchdog/run", headers=auth_headers)
    assert replay_expired.json()["approvals_expired"] == 0

    # Stalled AI incident
    stalled_id = create_incident(
        client, auth_headers, fingerprint="fp-watchdog-stalled"
    )["incident_id"]
    transition(client, auth_headers, stalled_id, "REMEDIATING")
    transition(client, auth_headers, stalled_id, "AI_ANALYZING")
    session = app.state.session_factory()
    try:
        from aiops.models import Incident

        incident = session.scalar(
            select(Incident).where(Incident.incident_id == stalled_id)
        )
        incident.updated_at = utcnow() - timedelta(hours=1)
        session.commit()
    finally:
        session.close()
    stalled = client.post("/api/v1/watchdog/run", headers=auth_headers)
    assert stalled.json()["stalled_incidents"] == 1
    session = app.state.session_factory()
    try:
        events = session.scalars(
            select(IncidentEvent).where(
                IncidentEvent.incident_id == stalled_id,
                IncidentEvent.event_type == "incident_stalled",
            )
        ).all()
        assert len(events) == 1
    finally:
        session.close()
    stalled_replay = client.post("/api/v1/watchdog/run", headers=auth_headers)
    assert stalled_replay.json()["stalled_incidents"] == 0


class _FakeStream:
    def __init__(self, data: bytes, exit_status: int) -> None:
        self._data = data
        self.channel = SimpleNamespace(recv_exit_status=lambda: exit_status)

    def read(self) -> bytes:
        return self._data


class _FakeSSHClient:
    instances: list["_FakeSSHClient"] = []

    def __init__(self) -> None:
        self.loaded_host_keys: str | None = None
        self.system_loaded = False
        self.policy: Any = None
        self.connected: dict[str, Any] | None = None
        self.commands: list[str] = []
        _FakeSSHClient.instances.append(self)

    def load_host_keys(self, path: str) -> None:
        self.loaded_host_keys = path

    def load_system_host_keys(self) -> None:
        self.system_loaded = True

    def set_missing_host_key_policy(self, policy: Any) -> None:
        self.policy = policy

    def connect(self, **kwargs: Any) -> None:
        self.connected = kwargs

    def exec_command(self, command: str, timeout: float | None = None):
        self.commands.append(command)
        return None, _FakeStream(b"active\n", 0), _FakeStream(b"", 0)

    def close(self) -> None:
        return None


class _FakeRejectPolicy:
    pass


def test_ssh_runner_and_machine_router_use_strict_host_key_policy(monkeypatch):
    _FakeSSHClient.instances.clear()
    fake_paramiko = SimpleNamespace(
        SSHClient=_FakeSSHClient,
        RejectPolicy=_FakeRejectPolicy,
        AutoAddPolicy=lambda: None,
    )
    monkeypatch.setitem(sys.modules, "paramiko", fake_paramiko)
    runner = LinuxRunner(
        allowed_hosts=("remote-1",),
        known_hosts_path="/tmp/aiops-known-hosts",
    )
    result = runner.service_status("remote-1", "nginx")
    assert result["healthy"] is True
    client = _FakeSSHClient.instances[0]
    assert isinstance(client.policy, _FakeRejectPolicy)
    assert client.loaded_host_keys == "/tmp/aiops-known-hosts"

    _FakeSSHClient.instances.clear()
    settings = Settings(
        ssh_known_hosts="/tmp/aiops-known-hosts-router",
        machine_registry=None,
    )
    machine = MachineDefinition(
        machine_id="remote-1",
        name="remote-1",
        address="remote-1.example",
        transport="ssh",
        ssh_user="aiops",
    )
    executor = RemoteScriptExecutor(machine, settings)
    connected = executor._connect(5)
    assert connected is _FakeSSHClient.instances[0]
    assert isinstance(connected.policy, _FakeRejectPolicy)
    assert connected.loaded_host_keys == "/tmp/aiops-known-hosts-router"
    source_linux = Path("src/aiops/runners/linux.py").read_text(encoding="utf-8")
    source_router = Path("src/aiops/action_wrapper/machine_router.py").read_text(
        encoding="utf-8"
    )
    assert "AutoAddPolicy" not in source_linux
    assert "AutoAddPolicy" not in source_router
