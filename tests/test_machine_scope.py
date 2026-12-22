from __future__ import annotations

from fastapi.testclient import TestClient

from conftest import TEST_API_TOKEN, create_incident


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def create_user(client: TestClient, headers: dict[str, str], username: str, role: str, scope=None):
    payload = {"username": username, "role": role}
    if scope is not None:
        payload["machine_scope"] = scope
    response = client.post("/api/v1/users", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    return response.json()


def create_token(client: TestClient, headers: dict[str, str], user_id: str) -> str:
    response = client.post(
        f"/api/v1/users/{user_id}/tokens",
        json={"label": "scope-test"},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()["token"]


def create_machine(client: TestClient, headers: dict[str, str], machine_id: str):
    response = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "address": f"{machine_id}.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_machine_scope_user_management_and_machine_access(client, auth_headers):
    create_machine(client, auth_headers, "host-a")
    create_machine(client, auth_headers, "host-b")
    invalid_scope = client.post(
        "/api/v1/users",
        json={"username": "bad-scope", "role": "operator", "machine_scope": ["Bad ID"]},
        headers=auth_headers,
    )
    assert invalid_scope.status_code == 422
    deduped = create_user(
        client,
        auth_headers,
        "op-a",
        "operator",
        ["HOST-A", "host-a", "host-b"],
    )
    assert deduped["machine_scope"] == ["host-a", "host-b"]
    op_a = create_user(client, auth_headers, "op-only-a", "operator", ["host-a"])
    viewer_a = create_user(client, auth_headers, "viewer-a", "viewer", ["host-a"])
    admin_scope = create_user(
        client, auth_headers, "admin-scoped", "admin", ["host-a"]
    )
    unscoped = create_user(client, auth_headers, "op-all", "operator")
    assert unscoped["machine_scope"] == []

    op_a_headers = bearer(create_token(client, auth_headers, op_a["user_id"]))
    viewer_a_headers = bearer(create_token(client, auth_headers, viewer_a["user_id"]))
    admin_scope_headers = bearer(
        create_token(client, auth_headers, admin_scope["user_id"])
    )
    unscoped_headers = bearer(create_token(client, auth_headers, unscoped["user_id"]))
    whoami = client.get("/api/v1/auth/whoami", headers=op_a_headers).json()
    assert whoami["machine_scope"] == ["host-a"]

    assert [
        item["machine_id"]
        for item in client.get("/api/v1/machines", headers=op_a_headers).json()["items"]
    ] == ["host-a"]
    assert [
        item["machine_id"]
        for item in client.get("/api/v1/machines", headers=viewer_a_headers).json()["items"]
    ] == ["host-a"]
    assert len(client.get("/api/v1/machines", headers=unscoped_headers).json()["items"]) == 2
    # Admin role is global even when a scope list is recorded.
    assert len(client.get("/api/v1/machines", headers=admin_scope_headers).json()["items"]) == 2
    assert client.get("/api/v1/machines/host-a", headers=op_a_headers).status_code == 200
    forbidden = client.get("/api/v1/machines/host-b", headers=op_a_headers)
    assert forbidden.status_code == 403
    assert forbidden.json()["code"] == "FORBIDDEN"
    assert forbidden.json()["details"]["machine_id"] == "host-b"
    for path in (
        "/api/v1/machines/host-b/scripts",
        "/api/v1/machines/host-b/actions",
        "/api/v1/machines/host-b/inventory",
    ):
        assert client.get(path, headers=op_a_headers).status_code == 403
    assert client.post(
        "/api/v1/machines/host-b/heartbeat", headers=op_a_headers
    ).status_code == 403
    assert client.post(
        "/api/v1/machines/host-b/inventory", json={}, headers=op_a_headers
    ).status_code == 403
    assert client.post(
        "/api/v1/machines/host-a/heartbeat", headers=op_a_headers
    ).status_code == 200
    # Access check precedes body validation on in-scope machines.
    assert client.post(
        "/api/v1/machines/host-a/inventory", json={}, headers=op_a_headers
    ).status_code == 422
    # Viewer remains read-only even inside scope.
    assert client.get("/api/v1/machines/host-a", headers=viewer_a_headers).status_code == 200
    assert client.post(
        "/api/v1/machines/host-a/heartbeat", headers=viewer_a_headers
    ).status_code == 403

    updated = client.patch(
        f"/api/v1/users/{op_a['user_id']}",
        json={"machine_scope": ["host-b"]},
        headers=auth_headers,
    )
    assert updated.status_code == 200, updated.text
    assert updated.json()["machine_scope"] == ["host-b"]
    assert [
        item["machine_id"]
        for item in client.get("/api/v1/machines", headers=op_a_headers).json()["items"]
    ] == ["host-b"]
    assert client.get("/api/v1/machines/host-a", headers=op_a_headers).status_code == 403
    cleared = client.patch(
        f"/api/v1/users/{op_a['user_id']}",
        json={"machine_scope": []},
        headers=auth_headers,
    )
    assert cleared.status_code == 200
    assert len(client.get("/api/v1/machines", headers=op_a_headers).json()["items"]) == 2


def test_machine_scope_incident_and_audit_isolation(client, auth_headers):
    create_machine(client, auth_headers, "host-a")
    create_machine(client, auth_headers, "host-b")
    op_a = create_user(client, auth_headers, "op-a2", "operator", ["host-a"])
    viewer_a = create_user(client, auth_headers, "viewer-a2", "viewer", ["host-a"])
    unscoped = create_user(client, auth_headers, "op-all2", "operator")
    op_a_headers = bearer(create_token(client, auth_headers, op_a["user_id"]))
    viewer_a_headers = bearer(create_token(client, auth_headers, viewer_a["user_id"]))
    unscoped_headers = bearer(create_token(client, auth_headers, unscoped["user_id"]))

    incident_a = create_incident(
        client, auth_headers, target="host-a", fingerprint="fp-scope-a"
    )
    incident_b = create_incident(
        client, auth_headers, target="host-b", fingerprint="fp-scope-b"
    )
    legacy = create_incident(
        client, auth_headers, target="legacy-node", fingerprint="fp-scope-legacy"
    )
    assert incident_a["machine_id"] == "host-a"
    assert incident_b["machine_id"] == "host-b"
    assert legacy["machine_id"] is None

    listing = client.get("/api/v1/incidents", headers=op_a_headers).json()
    assert listing["total"] == 1
    assert listing["items"][0]["incident_id"] == incident_a["incident_id"]
    assert client.get("/api/v1/incidents", headers=viewer_a_headers).json()["total"] == 1
    assert client.get("/api/v1/incidents", headers=unscoped_headers).json()["total"] == 3
    assert client.get("/api/v1/incidents", headers=auth_headers).json()["total"] == 3
    assert client.get(
        "/api/v1/incidents",
        params={"machine_id": "host-b"},
        headers=op_a_headers,
    ).status_code == 403
    filtered = client.get(
        "/api/v1/incidents",
        params={"machine_id": "host-a"},
        headers=op_a_headers,
    ).json()
    assert filtered["total"] == 1
    assert filtered["items"][0]["incident_id"] == incident_a["incident_id"]

    for incident in (incident_b, legacy):
        incident_id = incident["incident_id"]
        assert client.get(
            f"/api/v1/incidents/{incident_id}", headers=op_a_headers
        ).status_code == 403
        assert client.get(
            f"/api/v1/incidents/{incident_id}/timeline", headers=op_a_headers
        ).status_code == 403
        assert client.get(
            f"/api/v1/incidents/{incident_id}/approvals", headers=op_a_headers
        ).status_code == 403
        assert client.post(
            f"/api/v1/incidents/{incident_id}/ack",
            json={"request_id": f"ack-{incident_id}"},
            headers=op_a_headers,
        ).status_code == 403
        assert client.post(
            f"/api/v1/incidents/{incident_id}/transition",
            json={"target_status": "REMEDIATING", "request_id": f"tr-{incident_id}"},
            headers=op_a_headers,
        ).status_code == 403
    assert client.get(
        f"/api/v1/incidents/{incident_a['incident_id']}", headers=op_a_headers
    ).status_code == 200
    acked = client.post(
        f"/api/v1/incidents/{incident_a['incident_id']}/ack",
        json={"request_id": "ack-scope-a"},
        headers=op_a_headers,
    )
    assert acked.status_code == 200, acked.text
    assert acked.json()["status"] == "RECEIVED"
    assert client.post(
        f"/api/v1/incidents/{incident_a['incident_id']}/ack",
        json={"request_id": "ack-viewer"},
        headers=viewer_a_headers,
    ).status_code == 403

    # Scoped creation requires resolving to an in-scope machine before insert.
    explicit_a = client.post(
        "/api/v1/incidents",
        json={
            "source": "script-audit",
            "service": "script-management",
            "target": "host-a",
            "machine_id": "host-a",
            "severity": "medium",
            "fingerprint": "fp-scope-create-a",
        },
        headers=op_a_headers,
    )
    assert explicit_a.status_code == 201, explicit_a.text
    assert explicit_a.json()["machine_id"] == "host-a"
    auto_a = client.post(
        "/api/v1/incidents",
        json={
            "source": "script-audit",
            "service": "script-management",
            "target": "host-a",
            "severity": "medium",
            "fingerprint": "fp-scope-create-auto-a",
        },
        headers=op_a_headers,
    )
    assert auto_a.status_code == 201, auto_a.text
    assert auto_a.json()["machine_id"] == "host-a"
    for body in (
        {
            "source": "script-audit",
            "service": "script-management",
            "target": "host-b",
            "machine_id": "host-b",
            "severity": "medium",
            "fingerprint": "fp-scope-create-b",
        },
        {
            "source": "script-audit",
            "service": "script-management",
            "target": "host-b",
            "severity": "medium",
            "fingerprint": "fp-scope-create-auto-b",
        },
        {
            "source": "script-audit",
            "service": "script-management",
            "target": "legacy-node",
            "severity": "medium",
            "fingerprint": "fp-scope-create-legacy",
        },
    ):
        denied = client.post("/api/v1/incidents", json=body, headers=op_a_headers)
        assert denied.status_code == 403, denied.text
        assert denied.json()["code"] == "FORBIDDEN"
    assert client.get("/api/v1/incidents", headers=op_a_headers).json()["total"] == 3

    audit = client.get(
        "/api/v1/audit/events",
        params={"limit": 200},
        headers=op_a_headers,
    )
    assert audit.status_code == 200
    allowed_ids = {
        incident_a["incident_id"],
        explicit_a.json()["incident_id"],
        auto_a.json()["incident_id"],
    }
    assert {item["incident_id"] for item in audit.json()["items"]} == allowed_ids
    assert client.get(
        "/api/v1/audit/events",
        params={"machine_id": "host-b"},
        headers=op_a_headers,
    ).status_code == 403
    assert client.get(
        "/api/v1/audit/events",
        params={"machine_id": "host-a"},
        headers=viewer_a_headers,
    ).status_code == 200
    all_audit = client.get(
        "/api/v1/audit/events",
        params={"limit": 200},
        headers=auth_headers,
    ).json()
    assert {incident_b["incident_id"], legacy["incident_id"]} <= {
        item["incident_id"] for item in all_audit["items"]
    }
