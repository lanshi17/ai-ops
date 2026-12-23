from __future__ import annotations

from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest
from fastapi.testclient import TestClient

from aiops.api import create_app
from aiops.config import Settings
from aiops.passwords import hash_password


TEST_API_TOKEN = "test-api-token"
TEST_WEBHOOK_TOKEN = "test-webhook-token"
TEST_CALLBACK_SECRET = "test-callback-secret"
TEST_ADMIN_USERNAME = "test-admin"
TEST_ADMIN_PASSWORD = "correct horse battery staple"
TEST_ADMIN_PASSWORD_HASH = hash_password(
    TEST_ADMIN_PASSWORD, salt=b"0123456789abcdef"
)


def make_settings(tmp_path: Path, **overrides: Any) -> Settings:
    base = Settings(
        database_url=f"sqlite:///{tmp_path / 'aiops.db'}",
        api_token=TEST_API_TOKEN,
        webhook_token=TEST_WEBHOOK_TOKEN,
        callback_secret=TEST_CALLBACK_SECRET,
        action_state_db_path=str(tmp_path / "action_state.db"),
        allowed_targets=("localhost", "local"),
        linux_allowed_hosts=("localhost", "local"),
        repository_root=str(Path(__file__).resolve().parents[1]),
        dashboard_url="http://127.0.0.1:8080/dashboard/",
    )
    return replace(base, **overrides) if overrides else base


@pytest.fixture()
def settings(tmp_path: Path) -> Settings:
    return make_settings(tmp_path)


@pytest.fixture()
def app(settings: Settings):
    application = create_app(settings)
    yield application
    application.state.engine.dispose()


@pytest.fixture()
def client(app):
    with TestClient(app) as test_client:
        yield test_client


@pytest.fixture()
def auth_headers() -> dict[str, str]:
    return {"Authorization": f"Bearer {TEST_API_TOKEN}"}


def create_incident(
    client: TestClient,
    headers: dict[str, str],
    *,
    source: str = "alertmanager",
    service: str = "payments",
    target: str = "node-1",
    severity: str = "high",
    fingerprint: str = "fp-payments-1",
    alert: dict[str, Any] | None = None,
    request_id: str | None = None,
) -> dict[str, Any]:
    body: dict[str, Any] = {
        "source": source,
        "service": service,
        "target": target,
        "severity": severity,
        "fingerprint": fingerprint,
        "alert": alert
        if alert is not None
        else {"alert_name": "HighErrorRate", "labels": {"alertname": "HighErrorRate"}},
        "occurred_at": "2026-12-21T07:00:00Z",
    }
    hdrs = dict(headers)
    if request_id:
        hdrs["X-Request-ID"] = request_id
    response = client.post("/api/v1/incidents", json=body, headers=hdrs)
    assert response.status_code in {200, 201}, response.text
    return response.json()


def transition(
    client: TestClient,
    headers: dict[str, str],
    incident_id: str,
    target_status: str,
    **extra: Any,
) -> dict[str, Any]:
    body = {"target_status": target_status, **extra}
    response = client.post(
        f"/api/v1/incidents/{incident_id}/transition", json=body, headers=headers
    )
    assert response.status_code == 200, response.text
    return response.json()


AI_VALID_OUTPUT = {
    "incident_id": "INC-REPLACE",
    "diagnosis": "Service is unhealthy after deterministic restart failed",
    "confidence": 0.82,
    "recommendation": "Restart the service and verify active state",
    "proposed_action": "service.restart",
    "risk_level": "medium",
    "require_human": True,
    "evidence": [{"kind": "log", "ref": "redacted-ref-1"}],
    "reasoning_summary": "Restart failed and logs show a stale worker.",
}
