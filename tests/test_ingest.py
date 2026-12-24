from __future__ import annotations

from fastapi.testclient import TestClient

from aiops.api import create_app
from aiops.errors import ApiError
from aiops.ingest import normalize_alertmanager, normalize_zabbix

from conftest import TEST_WEBHOOK_TOKEN, make_settings


ALERTMANAGER_PAYLOAD = {
    "version": "4",
    "status": "firing",
    "receiver": "aiops",
    "alerts": [
        {
            "status": "firing",
            "labels": {
                "alertname": "HighErrorRate",
                "severity": "warning",
                "job": "payments",
                "instance": "payments-1:8080",
            },
            "annotations": {
                "summary": "High error rate",
                "description": "token=supersecretvalue should be redacted",
            },
            "startsAt": "2026-12-21T07:00:00Z",
        },
        {
            "status": "resolved",
            "labels": {
                "alertname": "HighErrorRate",
                "severity": "warning",
                "job": "payments",
                "instance": "payments-2:8080",
            },
            "startsAt": "2026-12-21T06:00:00Z",
        },
    ],
}


def test_alertmanager_normalization_and_redaction():
    events = normalize_alertmanager(ALERTMANAGER_PAYLOAD)
    assert len(events) == 2
    event = events[0]
    assert event.source == "alertmanager"
    assert event.service == "payments"
    assert event.target == "payments-1:8080"
    assert event.severity == "medium"
    assert event.alert["alert_name"] == "HighErrorRate"
    assert "supersecretvalue" not in str(event.alert)
    resolved_event = events[1]
    assert resolved_event.alert["status"] == "resolved"
    assert resolved_event.target == "payments-2:8080"

    again = normalize_alertmanager(ALERTMANAGER_PAYLOAD)
    assert again[0].fingerprint == event.fingerprint

    explicit = normalize_alertmanager(
        {
            "alerts": [
                {
                    "status": "firing",
                    "labels": {
                        "alertname": "DiskFull",
                        "fingerprint": "explicit-fp",
                        "severity": "critical",
                        "host": "node-9",
                        "service": "storage",
                    },
                }
            ]
        }
    )
    assert explicit[0].fingerprint == "explicit-fp"
    assert explicit[0].severity == "critical"
    assert explicit[0].target == "node-9"


def test_alertmanager_invalid_payloads():
    for payload in [None, [], {}, {"alerts": []}, {"alerts": ["bad"]}]:
        try:
            normalize_alertmanager(payload)
        except ApiError as exc:
            assert exc.code == "WEBHOOK_INVALID"
        else:  # pragma: no cover
            raise AssertionError(f"expected WEBHOOK_INVALID for {payload!r}")


def test_zabbix_normalization_variants():
    flat = {
        "host": "db-01",
        "trigger": "PostgreSQL replication lag",
        "severity": 5,
        "status": "PROBLEM",
        "event_id": "evt-42",
        "service": "postgres",
        "clock": 1797836400,
        "description": "lag over threshold",
    }
    events = normalize_zabbix(flat)
    assert len(events) == 1
    event = events[0]
    assert event.source == "zabbix"
    assert event.service == "postgres"
    assert event.target == "db-01"
    assert event.severity == "critical"
    assert event.fingerprint == normalize_zabbix(flat)[0].fingerprint
    assert event.alert["event_id"] == "evt-42"

    nested = normalize_zabbix(
        {
            "event": {
                "name": "Nginx down",
                "severity": "disaster",
                "status": "PROBLEM",
                "eventid": "evt-43",
            },
            "host": {"name": "web-01"},
        }
    )[0]
    assert nested.service == "Nginx down"
    assert nested.target == "web-01"
    assert nested.severity == "critical"

    resolved = normalize_zabbix(
        {"host": "db-01", "trigger": "Old", "status": "RESOLVED", "event_id": "evt-old"}
    )
    assert len(resolved) == 1
    assert resolved[0].alert["status"] == "resolved"

    resolved_am = normalize_alertmanager(
        {
            "status": "resolved",
            "alerts": [
                {
                    "labels": {
                        "alertname": "OldAlert",
                        "job": "payments",
                        "instance": "payments-1",
                    }
                }
            ],
        }
    )
    assert len(resolved_am) == 1
    assert resolved_am[0].alert["status"] == "resolved"


def test_webhook_endpoints_create_and_dedup(tmp_path):
    settings = make_settings(tmp_path)
    app = create_app(settings)
    headers = {"Authorization": "Bearer test-api-token"}
    webhook_headers = {"X-AIOPS-Webhook-Token": TEST_WEBHOOK_TOKEN}
    try:
        with TestClient(app) as client:
            unauthorized = client.post(
                "/api/v1/webhooks/alertmanager", json=ALERTMANAGER_PAYLOAD
            )
            assert unauthorized.status_code == 401

            first = client.post(
                "/api/v1/webhooks/alertmanager",
                json=ALERTMANAGER_PAYLOAD,
                headers=webhook_headers,
            )
            assert first.status_code == 201, first.text
            body = first.json()
            assert body["source"] == "alertmanager"
            assert body["created"] == 1
            assert body["normalized"] == 2
            assert body["resolved"] == 1
            incident_id = body["incidents"][0]["incident_id"]

            second = client.post(
                "/api/v1/webhooks/alertmanager",
                json=ALERTMANAGER_PAYLOAD,
                headers=webhook_headers,
            )
            assert second.status_code == 200
            assert second.json()["deduplicated"] == 1
            assert second.json()["incidents"][0]["incident_id"] == incident_id
            assert second.json()["incidents"][0]["duplicate_count"] == 1

            zabbix = client.post(
                "/api/v1/webhooks/zabbix",
                json={"host": "db-01", "trigger": "Lag", "severity": 4},
                headers={"Authorization": f"Bearer {TEST_WEBHOOK_TOKEN}"},
            )
            assert zabbix.status_code == 201
            assert zabbix.json()["incidents"][0]["source"] == "zabbix"

            invalid = client.post(
                "/api/v1/webhooks/alertmanager",
                content=b"not-json",
                headers={**webhook_headers, "Content-Type": "application/json"},
            )
            assert invalid.status_code == 400
            assert invalid.json()["code"] == "WEBHOOK_INVALID"

            listing = client.get("/api/v1/incidents", headers=headers).json()
            assert listing["total"] == 2
    finally:
        app.state.engine.dispose()
