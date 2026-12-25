from __future__ import annotations

from datetime import timedelta
from typing import Any

import pytest
from sqlalchemy import select

from aiops.action_wrapper.registry import ActionDefinition, ActionRegistry
from aiops.config import Settings
from aiops.models import OutboxEvent
from aiops.security import isoformat_z, utcnow
from aiops.triage_worker import TriageStateStore, TriageWorker

from conftest import AI_VALID_OUTPUT, make_settings


class _Registry:
    def __init__(self) -> None:
        self.registry = ActionRegistry()
        self.registry.register(
            ActionDefinition(
                name="test.repair",
                description="Synthetic job-routed repair action",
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


class _FakeJobApi:
    def __init__(self, incident: dict[str, Any]) -> None:
        self.incident = incident
        self.created: list[dict[str, Any]] = []

    def list_incidents(self, *, status: str, limit: int = 50):
        return [dict(self.incident)] if self.incident["status"] == status else []

    def get_incident(self, incident_id: str):
        return dict(self.incident)

    def transition(self, incident_id, target_status, *, request_id, reason=None, operator="system"):
        self.incident["status"] = target_status
        return dict(self.incident)

    def record_diagnosis(self, incident_id: str, payload: dict[str, Any]):
        self.incident["status"] = "REMEDIATING"
        return {
            "incident_id": incident_id,
            "status": "REMEDIATING",
            "next_status": "REMEDIATING",
            "approval": None,
            "job": None,
            "policy": {"risk_level": "low", "auto_executable": True},
        }

    def claim_job(self, machine_id, **kwargs):
        return {"job": None}

    def complete_job(self, job_id, lease_token, **kwargs):
        return {"job_id": job_id, "status": "SUCCEEDED"}

    def fail_job(self, job_id, lease_token, **kwargs):
        return {"job_id": job_id, "status": "FAILED"}

    def create_job(self, **kwargs):
        self.created.append(dict(kwargs))
        return {"job_id": "JOB-2026-CONV", "status": "QUEUED"}

    def close(self) -> None:
        return None


class _FakeDsh:
    def __init__(self, incident_id: str) -> None:
        self.incident_id = incident_id

    def request_diagnosis(self, ai_input: dict[str, Any]):
        return {
            **AI_VALID_OUTPUT,
            "incident_id": self.incident_id,
            "proposed_action": "test.repair",
            "proposed_params": {"service": "payments"},
            "risk_level": "low",
            "require_human": False,
        }

    def close(self) -> None:
        return None


class _FakeWrapper:
    def __init__(self) -> None:
        self.calls: list[dict[str, Any]] = []

    def execute(self, payload):
        self.calls.append(dict(payload))
        return {"success": True, "result": {"health_check": {"healthy": True}}}, 0


class _FakeHub:
    def send(self, payload):
        return {"accepted": True}

    def close(self) -> None:
        return None


def test_from_settings_requires_machine_id_for_job_dispatch():
    settings = Settings(api_token="token", triage_machine_id=None)
    with pytest.raises(ValueError, match="AIOPS_TRIAGE_MACHINE_ID"):
        TriageWorker.from_settings(settings)


def test_job_api_worker_routes_remediation_to_job_without_direct_execution(tmp_path):
    now = utcnow()
    incident = {
        "incident_id": "INC-2026-CONVERGENCE",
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
    api = _FakeJobApi(incident)
    registry_holder = _Registry()
    settings = make_settings(
        tmp_path,
        triage_machine_id="lanshi-dev",
        diagnostic_context_enabled=False,
        notification_actions_enabled=False,
    )
    wrapper = _FakeWrapper()
    worker = TriageWorker(
        settings,
        api=api,  # type: ignore[arg-type]
        registry=registry_holder.registry,
        dsh_client=_FakeDsh(incident["incident_id"]),
        action_wrapper=wrapper,  # type: ignore[arg-type]
        notification_hub=_FakeHub(),
        state_store=TriageStateStore(str(tmp_path / "state.db")),
    )
    try:
        summary = worker.poll_once(now=now)
    finally:
        worker.close()
    assert wrapper.calls == []
    assert summary["jobs_queued"] == 1
    assert summary.get("executed", 0) == 0
    assert len(api.created) == 1
    created = api.created[0]
    assert created["incident_id"] == incident["incident_id"]
    assert created["action"] == "test.repair"
    assert created["target"] == "lanshi-dev"
    assert created["params"] == {"service": "payments"}


def test_job_lifecycle_writes_transactional_outbox_events(
    app, client, auth_headers
):
    machine = client.post(
        "/api/v1/machines",
        json={
            "machine_id": "node-outbox",
            "name": "node-outbox",
            "address": "node-outbox.example.invalid",
            "transport": "local",
        },
        headers=auth_headers,
    )
    assert machine.status_code == 200, machine.text
    created = client.post(
        "/api/v1/jobs",
        json={
            "action": "service.status",
            "target": "node-outbox",
            "params": {"service": "payments"},
        },
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    job_id = created.json()["job_id"]
    claimed = client.post(
        "/api/v1/machines/node-outbox/jobs/claim", json={}, headers=auth_headers
    )
    assert claimed.status_code == 200, claimed.text
    job = claimed.json()["job"]
    assert job["job_id"] == job_id
    completed = client.post(
        f"/api/v1/jobs/{job_id}/complete",
        json={
            "lease_token": job["lease_token"],
            "result": {"healthy": True},
            "exit_code": 0,
        },
        headers=auth_headers,
    )
    assert completed.status_code == 200, completed.text
    session = app.state.session_factory()
    try:
        rows = session.scalars(
            select(OutboxEvent)
            .where(OutboxEvent.aggregate_id == job_id)
            .order_by(OutboxEvent.id)
        ).all()
        assert [row.event_type for row in rows] == [
            "JobQueued",
            "JobClaimed",
            "JobCompleted",
        ]
        assert all(row.aggregate_type == "Job" for row in rows)
    finally:
        session.close()
