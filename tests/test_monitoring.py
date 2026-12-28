from __future__ import annotations

from datetime import datetime, timedelta, timezone
from typing import Any

from fastapi.testclient import TestClient

from aiops.infrastructure.security import isoformat_z, utcnow
from conftest import TEST_API_TOKEN


def _headers(token: str = TEST_API_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _register(client: TestClient, machine_id: str) -> None:
    response = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "name": machine_id,
            "address": f"{machine_id}.example.invalid",
            "transport": "ssh",
        },
        headers=_headers(),
    )
    assert response.status_code == 200, response.text


def _resource_payload(
    *,
    collected_at: datetime | None = None,
    cpu: float = 12.5,
    memory: float = 50.0,
    disk: float = 40.0,
    gpu_util: float = 25.0,
    rx_bytes: int = 1000,
    tx_bytes: int = 2000,
) -> dict[str, Any]:
    current = collected_at or utcnow()
    return {
        "schema_version": 1,
        "collected_at": isoformat_z(current),
        "source": "ssh",
        "hostname": "monitor-host",
        "os": "Linux",
        "kernel": "Linux 6.8",
        "cpu": {
            "usage_percent": cpu,
            "load_1": 0.5,
            "load_5": 0.4,
            "load_15": 0.3,
            "cores": 8,
        },
        "memory": {
            "total_bytes": 16 * 1024**3,
            "used_bytes": 8 * 1024**3,
            "available_bytes": 8 * 1024**3,
            "usage_percent": memory,
            "swap_total_bytes": 2 * 1024**3,
            "swap_used_bytes": 0,
            "swap_usage_percent": 0,
        },
        "disk": {
            "mount_point": "/",
            "total_bytes": 100 * 1024**3,
            "used_bytes": 40 * 1024**3,
            "available_bytes": 60 * 1024**3,
            "usage_percent": disk,
        },
        "gpu": {
            "available": True,
            "count": 1,
            "devices": [
                {
                    "index": 0,
                    "name": "NVIDIA Test GPU",
                    "memory_total_mb": 16384,
                    "memory_used_mb": 4096,
                    "utilization_percent": gpu_util,
                    "temperature_c": 42.5,
                }
            ],
        },
        "network": {
            "interfaces": [
                {
                    "name": "eth0",
                    "rx_bytes": rx_bytes,
                    "tx_bytes": tx_bytes,
                    "rx_packets": 10,
                    "tx_packets": 20,
                    "rx_errors": 0,
                    "tx_errors": 0,
                }
            ],
            "rx_bytes_total": rx_bytes,
            "tx_bytes_total": tx_bytes,
        },
        "uptime_seconds": 3600.5,
    }


def _attack_report(*, today: datetime | None = None) -> dict[str, Any]:
    current = today or utcnow()
    day = current.date().isoformat()
    previous = (current.date() - timedelta(days=1)).isoformat()
    occurred = isoformat_z(current)
    return {
        "schema_version": 1,
        "collected_at": occurred,
        "source": "ssh",
        "window_days": 7,
        "daily": [
            {
                "day": day,
                "attempts": 5,
                "blocked": 5,
                "unique_sources": 2,
                "unique_blocked_sources": 2,
                "top_sources": [
                    {"ip": "203.0.113.10", "count": 3},
                    {"ip": "198.51.100.7", "count": 2},
                ],
                "source_ips": ["203.0.113.10", "198.51.100.7"],
                "by_type": {"ufw_block": 4, "ssh_auth_failure": 1},
                "by_sensor": {"ufw": 4, "sshd": 1},
                "by_action": {"block": 4, "rejected": 1},
            },
            {
                "day": previous,
                "attempts": 2,
                "blocked": 2,
                "unique_sources": 1,
                "unique_blocked_sources": 1,
                "top_sources": [{"ip": "203.0.113.10", "count": 2}],
                "source_ips": ["203.0.113.10"],
                "by_type": {"ufw_block": 2},
                "by_sensor": {"ufw": 2},
                "by_action": {"block": 2},
            },
        ],
        "events": [
            {
                "external_id": f"collector:host-a:{day}:ufw:203.0.113.10",
                "sensor": "ufw",
                "event_type": "ufw_block",
                "severity": "high",
                "action": "blocked",
                "src_ip": "203.0.113.10",
                "occurred_at": occurred,
                "occurrences": 3,
                "details": {"day": day, "aggregated": True},
            }
        ],
    }


def test_machine_resources_upload_idempotency_rate_scope_and_summary(
    client: TestClient, auth_headers: dict[str, str]
):
    _register(client, "host-a")
    _register(client, "host-b")
    assert client.post(
        "/api/v1/machines/host-a/resources", json=_resource_payload()
    ).status_code == 401

    collected = datetime(2026, 12, 28, 8, 0, tzinfo=timezone.utc)
    first = client.post(
        "/api/v1/machines/host-a/resources",
        json=_resource_payload(collected_at=collected),
        headers=auth_headers,
    )
    assert first.status_code == 201, first.text
    body = first.json()
    assert body["idempotent"] is False
    assert body["snapshot_id"] > 0
    assert body["gpu"]["count"] == 1
    assert body["cpu_usage_percent"] == 12.5
    assert body["audit_event_id"]

    duplicate = client.post(
        "/api/v1/machines/host-a/resources",
        json=_resource_payload(collected_at=collected),
        headers=auth_headers,
    )
    assert duplicate.status_code == 200, duplicate.text
    assert duplicate.json()["idempotent"] is True

    second_collected = collected + timedelta(seconds=10)
    second = client.post(
        "/api/v1/machines/host-a/resources",
        json=_resource_payload(
            collected_at=second_collected,
            cpu=55.0,
            memory=60.0,
            disk=70.0,
            gpu_util=75.0,
            rx_bytes=11000,
            tx_bytes=12000,
        ),
        headers=auth_headers,
    )
    assert second.status_code == 201, second.text
    assert second.json()["network_rate"] == {
        "rx_bytes_per_sec": 1000.0,
        "tx_bytes_per_sec": 1000.0,
    }

    listing = client.get("/api/v1/machines/host-a/resources", headers=auth_headers)
    assert listing.status_code == 200, listing.text
    listed = listing.json()
    assert listed["available"] is True
    assert listed["total"] == 2
    assert listed["latest"]["cpu_usage_percent"] == 55.0
    assert listed["latest"]["gpu"]["avg_utilization_percent"] == 75.0
    assert len(listed["items"]) == 2

    summary = client.get(
        "/api/v1/dashboard/machines/summary", headers=auth_headers
    )
    assert summary.status_code == 200, summary.text
    resources = summary.json()["resources"]
    assert resources["machines_reporting"] == 1
    assert resources["avg_cpu_usage_percent"] == 55.0
    assert resources["gpu_total"] == 1
    assert resources["gpu_avg_utilization_percent"] == 75.0
    assert resources["per_machine"][0]["machine_id"] == "host-a"

    audit = client.get(
        "/api/v1/audit/platform",
        params={"action": "machine_resources_reported"},
        headers=auth_headers,
    )
    assert audit.status_code == 200, audit.text
    assert audit.json()["total"] == 2

    invalid = _resource_payload()
    invalid["network"]["interfaces"][0]["name"] = "bad name;"
    assert client.post(
        "/api/v1/machines/host-a/resources", json=invalid, headers=auth_headers
    ).status_code == 422
    invalid_memory = _resource_payload()
    invalid_memory["memory"]["usage_percent"] = 120
    assert client.post(
        "/api/v1/machines/host-a/resources",
        json=invalid_memory,
        headers=auth_headers,
    ).status_code == 422

    created = client.post(
        "/api/v1/users",
        json={"username": "resource-op", "role": "operator", "machine_scope": ["host-a"]},
        headers=auth_headers,
    ).json()
    issued = client.post(
        f"/api/v1/users/{created['user_id']}/tokens",
        json={"label": "resource-scope"},
        headers=auth_headers,
    ).json()
    scoped_headers = _headers(issued["token"])
    assert client.post(
        "/api/v1/machines/host-a/resources",
        json=_resource_payload(collected_at=second_collected + timedelta(seconds=10)),
        headers=scoped_headers,
    ).status_code == 201
    assert client.post(
        "/api/v1/machines/host-b/resources",
        json=_resource_payload(collected_at=second_collected + timedelta(seconds=10)),
        headers=scoped_headers,
    ).status_code == 403
    assert client.get(
        "/api/v1/machines/host-b/resources", headers=scoped_headers
    ).status_code == 403
    scoped_summary = client.get(
        "/api/v1/dashboard/machines/summary", headers=scoped_headers
    ).json()
    assert scoped_summary["resources"]["machines_reporting"] == 1
    assert scoped_summary["resources"]["per_machine"][0]["machine_id"] == "host-a"


def test_daily_network_attack_report_aggregation_overview_and_scope(
    client: TestClient, auth_headers: dict[str, str]
):
    _register(client, "host-a")
    _register(client, "host-b")
    assert client.post(
        "/api/v1/machines/host-a/network-attacks", json=_attack_report()
    ).status_code == 401

    now = utcnow()
    report = client.post(
        "/api/v1/machines/host-a/network-attacks",
        json=_attack_report(today=now),
        headers=auth_headers,
    )
    assert report.status_code == 201, report.text
    body = report.json()
    assert body["daily_created"] == 2
    assert body["events_created"] == 1
    assert body["totals"]["blocked"] == 7

    duplicate = client.post(
        "/api/v1/machines/host-a/network-attacks",
        json=_attack_report(today=now),
        headers=auth_headers,
    )
    assert duplicate.status_code == 200, duplicate.text
    assert duplicate.json()["daily_updated"] == 2
    assert duplicate.json()["events_updated"] == 1
    assert duplicate.json()["totals"]["blocked"] == 7

    events = client.get(
        "/api/v1/network-security/events",
        params={"sensor": "ufw"},
        headers=auth_headers,
    )
    assert events.status_code == 200, events.text
    items = events.json()["items"]
    assert len(items) == 1
    assert items[0]["status"] == "mitigated"
    assert items[0]["occurrences"] == 3
    assert items[0]["machine_id"] == "host-a"
    assert items[0]["details"]["aggregated"] is True
    incidents = client.get("/api/v1/incidents", headers=auth_headers)
    assert incidents.json()["total"] == 0

    daily = client.get(
        "/api/v1/network-security/attacks",
        params={"days": 7},
        headers=auth_headers,
    )
    assert daily.status_code == 200, daily.text
    data = daily.json()
    assert data["totals"]["attempts"] == 7
    assert data["totals"]["blocked"] == 7
    assert data["today"]["attempts"] == 5
    assert data["today"]["blocked"] == 5
    assert data["today"]["unique_sources"] == 2
    assert len(data["daily"]) == 7
    assert data["top_sources"][0] == {"label": "203.0.113.10", "count": 5}
    assert data["top_event_types"][0] == {"label": "ufw_block", "count": 6}
    assert data["machines"][0]["machine_id"] == "host-a"

    machine_daily = client.get(
        "/api/v1/machines/host-a/network-attacks", headers=auth_headers
    )
    assert machine_daily.status_code == 200, machine_daily.text
    assert machine_daily.json()["totals"]["blocked"] == 7

    overview = client.get("/api/v1/network-security/overview", headers=auth_headers)
    assert overview.status_code == 200, overview.text
    attacks = overview.json()["attacks"]
    assert attacks["window"]["blocked"] == 7
    assert attacks["today"]["blocked"] == 5
    assert attacks["top_sources"][0]["label"] == "203.0.113.10"
    assert len(attacks["trend"]) == 7

    invalid = _attack_report(today=now)
    invalid["daily"][0]["blocked"] = 9
    assert client.post(
        "/api/v1/machines/host-a/network-attacks",
        json=invalid,
        headers=auth_headers,
    ).status_code == 422
    duplicate_day = _attack_report(today=now)
    duplicate_day["daily"][1]["day"] = duplicate_day["daily"][0]["day"]
    assert client.post(
        "/api/v1/machines/host-a/network-attacks",
        json=duplicate_day,
        headers=auth_headers,
    ).status_code == 422

    created = client.post(
        "/api/v1/users",
        json={"username": "attack-op", "role": "operator", "machine_scope": ["host-a"]},
        headers=auth_headers,
    ).json()
    issued = client.post(
        f"/api/v1/users/{created['user_id']}/tokens",
        json={"label": "attack-scope"},
        headers=auth_headers,
    ).json()
    scoped = _headers(issued["token"])
    scoped_daily = client.get(
        "/api/v1/network-security/attacks", headers=scoped
    ).json()
    assert scoped_daily["totals"]["blocked"] == 7
    assert client.get(
        "/api/v1/machines/host-b/network-attacks", headers=scoped
    ).status_code == 403
    assert client.post(
        "/api/v1/machines/host-b/network-attacks",
        json=_attack_report(today=now),
        headers=scoped,
    ).status_code == 403
