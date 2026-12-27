from __future__ import annotations

from typing import Any

from fastapi.testclient import TestClient

from conftest import TEST_API_TOKEN, create_incident


def _headers(token: str = TEST_API_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _register(client: TestClient, machine_id: str, headers: dict[str, str]) -> None:
    response = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "name": machine_id,
            "address": f"{machine_id}.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    )
    assert response.status_code == 200, response.text


def _inventory_report(machine_id: str) -> dict[str, Any]:
    return {
        "schema_version": 1,
        "machine_id": machine_id,
        "generated_at": "2026-12-27T10:00:00Z",
        "manifest": None,
        "policy": None,
        "policy_rule_count": 0,
        "roots": [],
        "counts": {"scanned": 1},
        "policy_categories": {},
        "unreadable_policy_categories": {},
        "manifest_scripts": [],
        "duplicate_groups": [],
        "scripts": [],
        "unreadable": [],
        "action_catalog": [],
        "ok": True,
        "inventory_ok": True,
        "runtime_ok": True,
        "runtime_bindings": None,
        "secret_ok": None,
        "secret_scan": None,
    }


def _create_user(
    client: TestClient,
    headers: dict[str, str],
    username: str,
    role: str,
    *,
    scope: list[str] | None = None,
    active: bool = True,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "username": username,
        "role": role,
        "active": active,
    }
    if scope is not None:
        payload["machine_scope"] = scope
    response = client.post("/api/v1/users", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def _issue_access(
    client: TestClient, headers: dict[str, str], user_id: str
) -> str:
    response = client.post(
        f"/api/v1/users/{user_id}/tokens",
        json={"label": "dashboard-summary"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()["token"]


def test_dashboard_module_summaries_require_auth_and_return_stats(
    client: TestClient, auth_headers: dict[str, str]
):
    paths = (
        "/api/v1/dashboard/incidents/summary",
        "/api/v1/dashboard/machines/summary",
        "/api/v1/dashboard/users/summary",
        "/api/v1/dashboard/audit/summary",
    )
    for path in paths:
        response = client.get(path)
        assert response.status_code == 401, path

    _register(client, "host-a", auth_headers)
    _register(client, "host-b", auth_headers)
    assert client.post(
        "/api/v1/machines/host-a/heartbeat", headers=auth_headers
    ).status_code == 200
    uploaded = client.post(
        "/api/v1/machines/host-a/inventory",
        json=_inventory_report("host-a"),
        headers=auth_headers,
    )
    assert uploaded.status_code == 200, uploaded.text

    create_incident(
        client,
        auth_headers,
        service="payments",
        target="host-a",
        severity="high",
        fingerprint="summary-incident-a",
    )
    create_incident(
        client,
        auth_headers,
        service="orders",
        target="host-b",
        severity="medium",
        fingerprint="summary-incident-b",
    )

    created_users = [
        _create_user(client, auth_headers, "summary-admin", "admin"),
        _create_user(
            client,
            auth_headers,
            "summary-op",
            "operator",
            scope=["host-a"],
        ),
        _create_user(client, auth_headers, "summary-viewer", "viewer"),
        _create_user(
            client,
            auth_headers,
            "summary-inactive",
            "viewer",
            active=False,
        ),
    ]
    _issue_access(client, auth_headers, created_users[1]["user_id"])
    viewer_access = _issue_access(
        client, auth_headers, created_users[2]["user_id"]
    )
    viewer_headers = _headers(viewer_access)
    assert client.get(
        "/api/v1/dashboard/users/summary", headers=viewer_headers
    ).status_code == 403

    incidents = client.get(
        "/api/v1/dashboard/incidents/summary", headers=auth_headers
    )
    assert incidents.status_code == 200, incidents.text
    incident_body = incidents.json()
    assert incident_body["total"] == 2
    assert incident_body["active"] == 2
    assert incident_body["by_status"]["RECEIVED"] == 2
    assert incident_body["by_severity"]["high"] == 1
    assert incident_body["by_severity"]["medium"] == 1
    assert incident_body["last_24h_created"] == 2
    assert len(incident_body["trend"]) == 7
    assert incident_body["trend"][-1]["created"] == 2
    assert {item["label"] for item in incident_body["top_services"]} == {
        "payments",
        "orders",
    }
    assert incident_body["scope"] == {"restricted": False, "machine_ids": None}

    machines = client.get(
        "/api/v1/dashboard/machines/summary", headers=auth_headers
    )
    assert machines.status_code == 200, machines.text
    machine_body = machines.json()
    assert machine_body["total"] == 2
    assert machine_body["enabled"] == 2
    assert machine_body["online"] == 1
    assert machine_body["registered"] == 1
    assert machine_body["by_status"] == {
        "online": 1,
        "offline": 0,
        "registered": 1,
        "disabled": 0,
    }
    assert machine_body["by_transport"] == {"ssh": 2}
    assert machine_body["by_environment"] == {"production": 2}
    assert machine_body["inventory_ok"] == 1
    assert machine_body["inventory_missing"] == 1
    assert machine_body["runtime_ok"] == 1
    assert machine_body["runtime_unknown"] == 1

    users = client.get(
        "/api/v1/dashboard/users/summary", headers=auth_headers
    )
    assert users.status_code == 200, users.text
    user_body = users.json()
    assert user_body["total"] == 4
    assert user_body["active"] == 3
    assert user_body["inactive"] == 1
    assert user_body["by_role"] == {"viewer": 2, "operator": 1, "admin": 1}
    assert user_body["scoped"] == 1
    assert user_body["unscoped"] == 3
    assert user_body["credentials"] == {
        "total": 2,
        "active": 2,
        "expired": 0,
        "revoked": 0,
    }

    audit = client.get(
        "/api/v1/dashboard/audit/summary", headers=auth_headers
    )
    assert audit.status_code == 200, audit.text
    audit_body = audit.json()
    assert audit_body["total"] == 2
    assert audit_body["last_24h"] == 2
    assert audit_body["by_stage"].get("intake") == 2
    assert audit_body["by_event_type"].get("incident_created") == 2
    assert "system" in audit_body["by_operator"]
    assert len(audit_body["trend"]) == 7
    assert audit_body["trend"][-1]["count"] == 2


def test_dashboard_module_summaries_respect_machine_scope(
    client: TestClient, auth_headers: dict[str, str]
):
    _register(client, "host-a", auth_headers)
    _register(client, "host-b", auth_headers)
    for machine_id in ("host-a", "host-b"):
        uploaded = client.post(
            f"/api/v1/machines/{machine_id}/inventory",
            json=_inventory_report(machine_id),
            headers=auth_headers,
        )
        assert uploaded.status_code == 200, uploaded.text
    create_incident(
        client,
        auth_headers,
        service="payments",
        target="host-a",
        severity="high",
        fingerprint="scoped-summary-a",
    )
    create_incident(
        client,
        auth_headers,
        service="orders",
        target="host-b",
        severity="medium",
        fingerprint="scoped-summary-b",
    )
    viewer = _create_user(
        client,
        auth_headers,
        "dash-scope-viewer",
        "viewer",
        scope=["host-a"],
    )
    viewer_headers = _headers(
        _issue_access(client, auth_headers, viewer["user_id"])
    )

    incidents = client.get(
        "/api/v1/dashboard/incidents/summary", headers=viewer_headers
    )
    assert incidents.status_code == 200, incidents.text
    incident_body = incidents.json()
    assert incident_body["scope"] == {
        "restricted": True,
        "machine_ids": ["host-a"],
    }
    assert incident_body["total"] == 1
    assert incident_body["by_severity"]["high"] == 1
    assert incident_body["by_severity"]["medium"] == 0
    assert {item["label"] for item in incident_body["top_services"]} == {
        "payments"
    }

    machines = client.get(
        "/api/v1/dashboard/machines/summary", headers=viewer_headers
    )
    assert machines.status_code == 200, machines.text
    assert machines.json()["total"] == 1
    assert machines.json()["scope"]["machine_ids"] == ["host-a"]

    audit = client.get(
        "/api/v1/dashboard/audit/summary", headers=viewer_headers
    )
    assert audit.status_code == 200, audit.text
    audit_body = audit.json()
    assert audit_body["scope"]["machine_ids"] == ["host-a"]
    assert audit_body["total"] == 1
    assert audit_body["by_event_type"].get("incident_created") == 1

    users = client.get(
        "/api/v1/dashboard/users/summary", headers=viewer_headers
    )
    assert users.status_code == 403
