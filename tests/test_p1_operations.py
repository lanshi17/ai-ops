from __future__ import annotations

from datetime import timedelta
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from aiops.action_wrapper.registry import ActionDefinition, ActionRegistry
from aiops.action_wrapper.wrapper import ActionWrapper
from aiops.ai.context_collector import DiagnosticContextCollector
from aiops.api import create_app
from aiops.automation import cron_next, parse_cron, SchedulerService
from aiops.models import ScheduledOp
from aiops.security import isoformat_z, utcnow

from conftest import TEST_API_TOKEN, create_incident, make_settings


def _headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TEST_API_TOKEN}"}


def _register(client: TestClient, machine_id: str) -> None:
    response = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "name": machine_id,
            "address": f"{machine_id}.example.invalid",
            "transport": "local",
        },
        headers=_headers(),
    )
    assert response.status_code == 200, response.text


def _inventory_report(
    machine_id: str,
    *,
    services: list[Any],
    ports: list[Any],
    containers: list[Any],
    certificates: list[Any],
    dependencies: list[Any],
) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "machine_id": machine_id,
        "generated_at": "2026-12-24T08:00:00Z",
        "counts": {"scanned": 1},
        "policy_categories": {},
        "policy_rule_count": 0,
        "roots": ["/srv"],
        "manifest_scripts": [],
        "scripts": [],
        "unreadable": [],
        "action_catalog": [],
        "ok": True,
        "inventory_ok": True,
        "runtime_ok": None,
        "runtime_bindings": None,
        "secret_ok": None,
        "secret_scan": None,
        "services": services,
        "listening_ports": ports,
        "containers": containers,
        "certificates": certificates,
        "dependencies": dependencies,
    }


def test_diagnostic_context_collector_uses_fixed_argv_and_redacts():
    calls: list[tuple[list[str], float]] = []

    def runner(argv: list[str], timeout: float):
        calls.append((argv, timeout))
        if argv[0] == "systemctl":
            return SimpleNamespace(
                returncode=0,
                stdout="active (running) password=supersecretpossword",
                stderr="",
            )
        if argv[0] == "journalctl":
            return SimpleNamespace(returncode=0, stdout="log line", stderr="")
        if argv[0] == "df":
            raise FileNotFoundError("df")
        return SimpleNamespace(returncode=0, stdout="ok", stderr="")

    collector = DiagnosticContextCollector(
        timeout_seconds=3,
        max_output_bytes=256,
        max_items=8,
        command_runner=runner,
    )
    context = collector.collect(
        {
            "target": "localhost",
            "service": "payments",
            "alert": {"labels": {"service": "payments"}},
        }
    )
    assert context["read_only"] is True
    assert context["target_type"] == "linux"
    commands = [argv for argv, _ in calls]
    assert ["uname", "-a"] in commands
    assert ["systemctl", "status", "payments", "--no-pager", "-n", "20"] in commands
    assert ["journalctl", "-u", "payments", "-n", "50", "--no-pager"] in commands
    status_item = next(item for item in context["items"] if item["name"] == "linux_service_status")
    assert "supersecretpossword" not in status_item["output"]
    missing = next(item for item in context["items"] if item["name"] == "linux_disk")
    assert missing["ok"] is False and missing["error"] == "unavailable"

    docker_context = collector.collect(
        {
            "target": "docker-host",
            "alert": {
                "labels": {"target_type": "docker", "container": "web-1"},
            },
        }
    )
    assert docker_context["target_type"] == "docker"
    docker_commands = [item["argv"] for item in docker_context["items"]]
    assert ["docker", "logs", "--tail", "50", "web-1"] in docker_commands


def test_worker_injects_diagnostic_context_before_ai(monkeypatch, tmp_path: Path):
    from aiops.action_wrapper.registry import ActionDefinition, ActionRegistry
    from aiops.triage_worker import TriageStateStore, TriageWorker
    from conftest import AI_VALID_OUTPUT

    now = utcnow()
    incident = {
        "incident_id": "INC-2026-CTX001",
        "source": "alertmanager",
        "service": "payments",
        "target": "lanshi-dev",
        "machine_id": "lanshi-dev",
        "severity": "high",
        "status": "RECEIVED",
        "alert": {"alert_name": "HighErrorRate", "labels": {}},
        "created_at": isoformat_z(now),
        "ai_diagnosis": None,
    }

    class FakeApi:
        def __init__(self):
            self.status = "RECEIVED"
            self.approvals: list[dict[str, Any]] = []

        def list_incidents(self, *, status, limit=50):
            return [dict(incident, status=self.status)] if status == self.status else []

        def get_incident(self, incident_id):
            return dict(incident, status=self.status)

        def transition(self, incident_id, target_status, *, request_id, reason=None, operator="system"):
            self.status = target_status
            incident["status"] = target_status
            return dict(incident)

        def record_diagnosis(self, incident_id, payload):
            policy = {"risk_level": "medium", "require_human": True, "auto_executable": False, "metadata": {}}
            from aiops.ai.policy import review_ai_output

            result = review_ai_output(
                payload,
                registry=registry,
                settings=settings,
                expected_incident_id=incident_id,
            )
            self.status = "AWAITING_HUMAN"
            incident["status"] = "AWAITING_HUMAN"
            approval = {
                "approval_id": "apr-ctx-1",
                "approved_action": payload["proposed_action"],
                "approved_params_hash": "sha256:unbound",
                "approved_params": payload.get("proposed_params"),
                "decision": "pending",
                "expires_at": isoformat_z(now + timedelta(minutes=15)),
            }
            self.approvals = [approval]
            return {
                "incident_id": incident_id,
                "status": "AWAITING_HUMAN",
                "next_status": "AWAITING_HUMAN",
                "approval": approval,
                "policy": result.metadata(),
                "job": None,
            }

        def get_approvals(self, incident_id):
            return [dict(item) for item in self.approvals]

        def search_knowledge(self, *, service=None, alert_name=None, limit=5):
            assert service == "payments"
            return [
                {
                    "entry_id": "KB-2026-TEST",
                    "title": "Known runbook",
                    "summary": "restart payments then verify",
                    "action": "service.restart",
                    "content": {"steps": ["restart"]},
                }
            ]

        def close(self):
            return None

    class FakeDsh:
        def __init__(self):
            self.calls: list[dict[str, Any]] = []

        def request_diagnosis(self, ai_input):
            self.calls.append(dict(ai_input))
            return {
                **AI_VALID_OUTPUT,
                "incident_id": incident["incident_id"],
                "proposed_action": "service.restart",
                "proposed_params": {"service": "payments"},
                "risk_level": "medium",
                "require_human": True,
            }

        def close(self):
            return None

    class FakeHub:
        def send(self, payload):
            return {
                "accepted": True,
                "delivered": True,
                "request_id": "notify-ctx-1",
                "summary": {"total": 1, "succeeded": 1, "failed": 0},
            }

        def close(self):
            return None

    registry = ActionRegistry()
    registry.register(
        ActionDefinition(
            name="service.restart",
            description="restart",
            schema={
                "type": "object",
                "properties": {"service": {"type": "string"}},
                "required": ["service"],
                "additionalProperties": False,
            },
            handler=lambda ctx: {},
            risk_level="medium",
            requires_human=True,
            auto_execute=False,
            read_only=False,
            category="test",
        )
    )
    settings = make_settings(
        tmp_path,
        notification_actions_enabled=False,
        diagnostic_context_enabled=False,
    )
    dsh = FakeDsh()
    collector = SimpleNamespace(
        collect=lambda incident: {
            "target_type": "linux",
            "read_only": True,
            "items": [{"name": "linux_uptime", "ok": True, "output": "up 1 day"}],
        }
    )
    worker = TriageWorker(
        settings,
        api=FakeApi(),
        registry=registry,
        dsh_client=dsh,
        action_wrapper=ActionWrapper(settings=settings, registry=registry),
        notification_hub=FakeHub(),
        state_store=TriageStateStore(str(tmp_path / "state.db")),
        context_collector=collector,
    )
    try:
        worker.poll_once(now=now)
    finally:
        worker.close()
    assert dsh.calls
    assert dsh.calls[0]["diagnostic_context"]["items"][0]["name"] == "linux_uptime"
    assert dsh.calls[0]["knowledge"][0]["entry_id"] == "KB-2026-TEST"


def test_catalog_assets_services_and_drift(client: TestClient):
    _register(client, "host-cat")
    first = _inventory_report(
        "host-cat",
        services=[{"name": "payments", "version": "1.0"}],
        ports=[{"port": 8080, "protocol": "tcp"}],
        containers=[{"name": "web-1", "image": "nginx:1"}],
        certificates=[{"name": "api", "not_after": "2027-01-01T00:00:00Z"}],
        dependencies=[{"from": "payments", "to": "postgres"}],
    )
    uploaded = client.post(
        "/api/v1/machines/host-cat/inventory",
        json=first,
        headers=_headers(),
    )
    assert uploaded.status_code == 200, uploaded.text
    assets = client.get("/api/v1/catalog/assets", headers=_headers())
    assert assets.status_code == 200, assets.text
    item = next(
        entry for entry in assets.json()["items"] if entry["machine_id"] == "host-cat"
    )
    assert item["counts"]["services"] == 1
    assert item["catalog"]["containers"][0]["name"] == "web-1"
    services = client.get("/api/v1/catalog/services", headers=_headers())
    assert services.status_code == 200, services.text
    payments = next(
        entry for entry in services.json()["items"] if entry["service"] == "payments"
    )
    assert "host-cat" in payments["machines"]
    assert payments["dependencies"][0]["to"] == "postgres"

    second = _inventory_report(
        "host-cat",
        services=[{"name": "payments", "version": "1.1"}],
        ports=[{"port": 8081, "protocol": "tcp"}],
        containers=[{"name": "web-1", "image": "nginx:1"}],
        certificates=[],
        dependencies=[{"from": "payments", "to": "postgres"}],
    )
    uploaded_again = client.post(
        "/api/v1/machines/host-cat/inventory",
        json=second,
        headers=_headers(),
    )
    assert uploaded_again.status_code == 200, uploaded_again.text
    drift = client.get(
        "/api/v1/catalog/machines/host-cat/drift", headers=_headers()
    )
    assert drift.status_code == 200, drift.text
    body = drift.json()
    assert body["available"] is True
    assert body["drift"] is True
    assert body["sections"]["listening_ports"]["added"][0]["port"] == 8081
    assert body["sections"]["listening_ports"]["removed"][0]["port"] == 8080
    assert body["sections"]["certificates"]["removed"][0]["name"] == "api"


def test_cron_parser_and_scheduled_ops_create_jobs(app, client: TestClient):
    minutes, hours, days, months, weekdays = parse_cron("*/15 2 * * 1-5")
    assert sorted(minutes) == [0, 15, 30, 45]
    assert hours == {2}
    assert weekdays == {1, 2, 3, 4, 5}
    base = utcnow().replace(second=0, microsecond=0)
    next_run = cron_next("*/15 * * * *", base)
    assert next_run > base
    assert next_run.minute in {0, 15, 30, 45}

    _register(client, "host-cron")
    created = client.post(
        "/api/v1/schedules",
        json={
            "name": "nightly status",
            "cron": "*/15 * * * *",
            "action": "service.status",
            "target": "host-cron",
            "params": {"service": "payments"},
        },
        headers=_headers(),
    )
    assert created.status_code == 201, created.text
    schedule_id = created.json()["schedule_id"]
    listing = client.get("/api/v1/schedules", headers=_headers())
    assert listing.status_code == 200, listing.text
    assert any(item["schedule_id"] == schedule_id for item in listing.json()["items"])

    session = app.state.session_factory()
    try:
        op = session.scalar(
            select(ScheduledOp).where(ScheduledOp.schedule_id == schedule_id)
        )
        due_at = op.next_run_at + timedelta(seconds=1)
        summary = SchedulerService(
            session, app.state.settings
        ).run_due(now=due_at)
        assert summary["jobs_created"] == 1
        session.refresh(op)
        job_id = op.last_job_id
        assert job_id
        assert op.next_run_at > due_at
    finally:
        session.close()
    jobs = client.get("/api/v1/jobs", headers=_headers()).json()
    assert any(item["job_id"] == job_id and item["source"] == "schedule" for item in jobs["items"])

    disabled = client.delete(f"/api/v1/schedules/{schedule_id}", headers=_headers())
    assert disabled.status_code == 200
    assert disabled.json()["enabled"] is False


def test_batch_rollout_canary_advance_and_circuit_breaker(tmp_path: Path):
    registry = ActionRegistry()
    registry.register(
        ActionDefinition(
            name="test.repair",
            description="rollout action",
            schema={
                "type": "object",
                "properties": {"service": {"type": "string"}},
                "required": ["service"],
                "additionalProperties": False,
            },
            handler=lambda ctx: {"repaired": True},
            risk_level="low",
            requires_human=False,
            auto_execute=True,
            read_only=False,
            category="test",
        )
    )
    settings = make_settings(tmp_path)
    app = create_app(settings, registry=registry)
    headers = _headers()
    try:
        with TestClient(app) as client:
            for machine_id in ("node-1", "node-2", "node-3"):
                _register(client, machine_id)
            created = client.post(
                "/api/v1/rollouts",
                json={
                    "name": "payments restart",
                    "action": "test.repair",
                    "targets": ["node-1", "node-2", "node-3"],
                    "params": {"service": "payments"},
                    "batch_size": 1,
                    "canary": True,
                },
                headers=headers,
            )
            assert created.status_code == 201, created.text
            rollout = created.json()
            rollout_id = rollout["rollout_id"]
            assert rollout["total_batches"] == 3
            assert rollout["batches"][0]["targets"] == ["node-1"]
            assert rollout["status"] == "RUNNING"
            first_job_id = rollout["batches"][0]["job_ids"][0]

            claimed = client.post(
                "/api/v1/machines/node-1/jobs/claim",
                json={},
                headers=headers,
            ).json()["job"]
            assert claimed["job_id"] == first_job_id
            completed = client.post(
                f"/api/v1/jobs/{first_job_id}/complete",
                json={
                    "lease_token": claimed["lease_token"],
                    "result": {"health_check": {"healthy": True}},
                    "exit_code": 0,
                },
                headers=headers,
            )
            assert completed.status_code == 200, completed.text
            advanced = client.post(
                f"/api/v1/rollouts/{rollout_id}/advance", headers=headers
            )
            assert advanced.status_code == 200, advanced.text
            body = advanced.json()
            assert body["current_batch"] == 1
            assert body["batches"][0]["status"] == "SUCCEEDED"
            assert body["batches"][1]["targets"] == ["node-2"]
            assert body["batches"][1]["job_ids"]

            second_job_id = body["batches"][1]["job_ids"][0]
            claimed2 = client.post(
                "/api/v1/machines/node-2/jobs/claim",
                json={},
                headers=headers,
            ).json()["job"]
            assert claimed2["job_id"] == second_job_id
            failed = client.post(
                f"/api/v1/jobs/{second_job_id}/fail",
                json={
                    "lease_token": claimed2["lease_token"],
                    "error": {"code": "HEALTH_CHECK_FAILED", "message": "bad"},
                    "exit_code": 6,
                },
                headers=headers,
            )
            assert failed.status_code == 200, failed.text
            tripped = client.post(
                f"/api/v1/rollouts/{rollout_id}/advance", headers=headers
            )
            assert tripped.status_code == 200, tripped.text
            broken = tripped.json()
            assert broken["status"] == "FAILED"
            assert broken["batches"][1]["status"] == "FAILED"
            assert broken["batches"][2]["status"] == "PENDING"
            assert broken["batches"][2]["job_ids"] == []
            fetched = client.get(
                f"/api/v1/rollouts/{rollout_id}", headers=headers
            )
            assert fetched.status_code == 200
            assert fetched.json()["status"] == "FAILED"
    finally:
        app.state.engine.dispose()


def test_change_correlation_and_high_risk_rollback_requirement(client: TestClient):
    _register(client, "host-change")
    now = utcnow()
    recorded = client.post(
        "/api/v1/changes",
        json={
            "source": "deploy",
            "machine_id": "host-change",
            "service": "payments",
            "summary": "deploy payments v1.2",
            "details": {"version": "1.2"},
            "changed_at": isoformat_z(now - timedelta(minutes=10)),
        },
        headers=_headers(),
    )
    assert recorded.status_code == 201, recorded.text
    change_id = recorded.json()["change_id"]
    incident = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "payments",
            "target": "host-change",
            "machine_id": "host-change",
            "severity": "high",
            "fingerprint": "fp-change-1",
            "alert": {"alert_name": "HighErrorRate", "labels": {}},
            "occurred_at": isoformat_z(now),
        },
        headers=_headers(),
    )
    assert incident.status_code == 201, incident.text
    incident_id = incident.json()["incident_id"]
    related = client.get(
        f"/api/v1/incidents/{incident_id}/changes",
        params={"window_minutes": 30},
        headers=_headers(),
    )
    assert related.status_code == 200, related.text
    body = related.json()
    assert body["total"] == 1
    assert body["items"][0]["change_id"] == change_id
    changes = client.get(
        "/api/v1/changes",
        params={"machine_id": "host-change", "service": "payments"},
        headers=_headers(),
    )
    assert changes.status_code == 200
    assert changes.json()["total"] == 1

    def handler(ctx):
        return {"changed": True}

    schema = {"type": "object", "properties": {}, "additionalProperties": False}
    registry = ActionRegistry()
    registry.register(
        ActionDefinition(
            name="high.write",
            description="high risk write",
            schema=schema,
            handler=handler,
            risk_level="high",
            requires_human=True,
            auto_execute=False,
            read_only=False,
        )
    )
    settings = make_settings(Path("/tmp"))
    wrapper = ActionWrapper(
        registry=registry,
        settings=settings,
        allowed_targets=("localhost",),
        idempotency_store=None,
    )
    output, exit_code = wrapper.execute(
        {
            "incident_id": "INC-HIGH-1",
            "action": "high.write",
            "target": "localhost",
            "params": {},
        }
    )
    assert exit_code != 0
    assert output["error"]["code"] == "ROLLBACK_NOT_DEFINED"

    registry2 = ActionRegistry()
    registry2.register(
        ActionDefinition(
            name="high.write",
            description="high risk write with rollback",
            schema=schema,
            handler=handler,
            risk_level="high",
            requires_human=True,
            auto_execute=False,
            read_only=False,
            rollback_action="high.restore",
        )
    )
    wrapper2 = ActionWrapper(
        registry=registry2,
        settings=settings,
        allowed_targets=("localhost",),
        idempotency_store=None,
    )
    output2, exit_code2 = wrapper2.execute(
        {
            "incident_id": "INC-HIGH-2",
            "action": "high.write",
            "target": "localhost",
            "params": {},
        }
    )
    assert exit_code2 == 0
    assert output2["success"] is True
