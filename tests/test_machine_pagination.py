from __future__ import annotations

from datetime import timedelta

from sqlalchemy import select

from aiops.models import Machine
from aiops.security import utcnow


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _create_machine(client, headers: dict[str, str], machine_id: str, **extra):
    payload = {
        "machine_id": machine_id,
        "address": f"{machine_id}.example.invalid",
        "transport": "ssh",
        **extra,
    }
    response = client.post(
        "/api/v1/machines",
        json=payload,
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_machine_list_pagination_and_scope(client, auth_headers):
    for machine_id in ("host-a", "host-b", "host-c"):
        _create_machine(client, auth_headers, machine_id)

    first = client.get(
        "/api/v1/machines",
        params={"limit": 2, "offset": 0},
        headers=auth_headers,
    )
    assert first.status_code == 200, first.text
    body = first.json()
    assert body["total"] == 3
    assert body["limit"] == 2 and body["offset"] == 0
    assert [item["machine_id"] for item in body["items"]] == ["host-a", "host-b"]

    second = client.get(
        "/api/v1/machines",
        params={"limit": 2, "offset": 2},
        headers=auth_headers,
    ).json()
    assert second["total"] == 3
    assert [item["machine_id"] for item in second["items"]] == ["host-c"]

    assert client.get(
        "/api/v1/machines", params={"limit": 0}, headers=auth_headers
    ).status_code == 422
    assert client.get(
        "/api/v1/machines", params={"offset": -1}, headers=auth_headers
    ).status_code == 422

    user = client.post(
        "/api/v1/users",
        json={"username": "page-viewer", "role": "viewer", "machine_scope": ["host-b"]},
        headers=auth_headers,
    )
    assert user.status_code == 200, user.text
    issued = client.post(
        f"/api/v1/users/{user.json()['user_id']}/tokens",
        json={"label": "pagination"},
        headers=auth_headers,
    ).json()["token"]
    scoped = client.get(
        "/api/v1/machines",
        params={"limit": 1, "offset": 0},
        headers=_bearer(issued),
    ).json()
    assert scoped["total"] == 1
    assert [item["machine_id"] for item in scoped["items"]] == ["host-b"]


def test_machine_list_search_and_filters(app, client, auth_headers):
    _create_machine(
        client,
        auth_headers,
        "gpu-online",
        name="GPU Render Host",
        transport="ssh",
        environment="production",
        tags=["gpu", "render"],
        aliases=["render-node"],
    )
    _create_machine(
        client,
        auth_headers,
        "dev-local",
        name="Local Dev",
        transport="local",
        environment="staging",
        tags=["dev"],
    )
    _create_machine(
        client,
        auth_headers,
        "old-offline",
        name="Old SSH",
        transport="ssh",
        environment="production",
        enabled=False,
    )
    _create_machine(
        client,
        auth_headers,
        "offline-node",
        name="Offline Node",
        transport="ssh",
        environment="production",
    )
    assert client.post(
        "/api/v1/machines/gpu-online/heartbeat", headers=auth_headers
    ).status_code == 200
    assert client.post(
        "/api/v1/machines/offline-node/heartbeat", headers=auth_headers
    ).status_code == 200
    session = app.state.session_factory()
    try:
        machine = session.scalar(
            select(Machine).where(Machine.machine_id == "offline-node")
        )
        assert machine is not None
        machine.last_seen_at = utcnow() - timedelta(seconds=1000)
        session.commit()
    finally:
        session.close()

    def ids(params):
        response = client.get(
            "/api/v1/machines",
            params=params,
            headers=auth_headers,
        )
        assert response.status_code == 200, response.text
        return [item["machine_id"] for item in response.json()["items"]]

    assert ids({"q": "render-node"}) == ["gpu-online"]
    assert ids({"q": "gpu render"}) == ["gpu-online"]
    assert ids({"q": "staging"}) == ["dev-local"]
    assert ids({"status": "online"}) == ["gpu-online"]
    assert ids({"status": "offline"}) == ["offline-node"]
    assert ids({"status": "registered"}) == ["dev-local"]
    assert ids({"status": "disabled"}) == ["old-offline"]
    assert ids(
        {
            "q": "gpu",
            "status": "online",
            "environment": "production",
            "transport": "ssh",
        }
    ) == ["gpu-online"]
    assert ids(
        {
            "status": "registered",
            "environment": "staging",
            "transport": "local",
        }
    ) == ["dev-local"]
    assert ids({"q": "missing-machine"}) == []
    assert client.get(
        "/api/v1/machines",
        params={"status": "unknown"},
        headers=auth_headers,
    ).status_code == 422
    assert client.get(
        "/api/v1/machines",
        params={"q": "x" * 201},
        headers=auth_headers,
    ).status_code == 422

    scoped_user = client.post(
        "/api/v1/users",
        json={
            "username": "filter-scoped-viewer",
            "role": "viewer",
            "machine_scope": ["gpu-online"],
        },
        headers=auth_headers,
    )
    assert scoped_user.status_code == 200, scoped_user.text
    scoped_access_value = client.post(
        f"/api/v1/users/{scoped_user.json()['user_id']}/tokens",
        json={"label": "machine-filter-scope"},
        headers=auth_headers,
    ).json()["token"]
    scoped_headers = _bearer(scoped_access_value)
    scoped_filtered = client.get(
        "/api/v1/machines",
        params={"q": "offline", "status": "offline"},
        headers=scoped_headers,
    )
    assert scoped_filtered.status_code == 200, scoped_filtered.text
    assert scoped_filtered.json()["total"] == 0
    assert scoped_filtered.json()["items"] == []
    scoped_online = client.get(
        "/api/v1/machines",
        params={"status": "online"},
        headers=scoped_headers,
    ).json()
    assert [item["machine_id"] for item in scoped_online["items"]] == [
        "gpu-online"
    ]


def test_machine_detail_collection_pagination(client, auth_headers):
    machine_id = "host-paged"
    _create_machine(client, auth_headers, machine_id)
    report = {
        "schema_version": 1,
        "machine_id": machine_id,
        "generated_at": "2026-12-26T12:00:00Z",
        "manifest": None,
        "policy": None,
        "policy_rule_count": 0,
        "roots": [],
        "counts": {
            "scanned": 3,
            "managed": 1,
            "ignored": 2,
            "duplicate": 0,
            "unmanaged": 0,
            "unreadable": 2,
            "duplicate_groups": 2,
        },
        "policy_categories": {},
        "unreadable_policy_categories": {"root_owned_dependency": 2},
        "manifest_scripts": [],
        "duplicate_groups": [
            {"sha256": "a" * 64, "paths": ["/tools/a.sh", "/tools/b.sh"]},
            {"sha256": "b" * 64, "paths": ["/tools/c.sh", "/tools/d.sh"]},
        ],
        "scripts": [
            {"path": "/tools/a.sh", "status": "managed", "sha256": "a" * 64},
            {"path": "/tools/b.py", "status": "ignored", "sha256": "b" * 64},
            {"path": "/tools/c.sh", "status": "ignored", "sha256": "c" * 64},
        ],
        "unreadable": [
            {
                "path": "/protected/a.py",
                "error": "PermissionError",
                "policy_category": "root_owned_dependency",
                "policy_reason": "root owned",
            },
            {
                "path": "/protected/b.py",
                "error": "PermissionError",
                "policy_category": "root_owned_dependency",
                "policy_reason": "root owned",
            },
        ],
        "ok": False,
        "inventory_ok": False,
        "runtime_ok": False,
        "runtime_bindings": {
            "schema_version": 1,
            "generated_at": "2026-12-26T12:00:00Z",
            "inventory": f"machine:{machine_id}",
            "references_count": 2,
            "classification_counts": {"missing_path": 2},
            "uncovered_references": [
                {"source_type": "systemd", "unit": "a.service", "path": "/tools/missing-a.sh"},
                {"source_type": "cron", "unit": "crontab", "path": "/tools/missing-b.sh"},
            ],
            "references": [],
            "ok": False,
        },
        "secret_ok": False,
        "secret_scan": {
            "schema_version": 1,
            "generated_at": "2026-12-26T12:00:00Z",
            "scanned_files": 3,
            "findings_count": 2,
            "findings": [
                {
                    "path": "/tools/a.sh",
                    "line": 1,
                    "kind": "sensitive_assignment",
                    "key": "password",
                    "severity": "high",
                    "fingerprint": "secret-scan-" + "a" * 24,
                },
                {
                    "path": "/tools/b.py",
                    "line": 2,
                    "kind": "sensitive_assignment",
                    "key": "api_key",
                    "severity": "high",
                    "fingerprint": "secret-scan-" + "b" * 24,
                },
            ],
            "unreadable": [
                {"path": "/protected/a.py", "error_type": "PermissionError"},
                {"path": "/protected/b.py", "error_type": "PermissionError"},
            ],
            "counts_by_severity": {"high": 2},
            "counts_by_kind": {"sensitive_assignment": 2},
            "ok": False,
        },
        "action_catalog": [
            {"name": "action.one", "machine_id": machine_id, "risk_level": "low"},
            {"name": "action.two", "machine_id": machine_id, "risk_level": "medium"},
            {"name": "action.three", "machine_id": machine_id, "risk_level": "high"},
        ],
        "action_catalog_error": None,
    }
    upload = client.post(
        f"/api/v1/machines/{machine_id}/inventory", json=report, headers=auth_headers
    )
    assert upload.status_code == 200, upload.text

    scripts = client.get(
        f"/api/v1/machines/{machine_id}/scripts",
        params={"limit": 2, "offset": 1, "include_details": "false"},
        headers=auth_headers,
    ).json()
    assert scripts["total"] == 3
    assert scripts["limit"] == 2 and scripts["offset"] == 1
    assert [item["path"] for item in scripts["items"]] == [
        "/tools/b.py",
        "/tools/c.sh",
    ]
    assert scripts["runtime_bindings"]["uncovered_references"] == []
    assert scripts["secret_scan"]["findings"] == []
    assert scripts["unreadable"] == []
    assert scripts["duplicate_groups"] == []
    assert scripts["manifest_scripts"] == []

    actions = client.get(
        f"/api/v1/machines/{machine_id}/actions",
        params={"limit": 2, "offset": 0},
        headers=auth_headers,
    ).json()
    assert actions["total"] == 3
    assert actions["limit"] == 2 and actions["offset"] == 0
    assert [item["name"] for item in actions["items"]] == [
        "action.one",
        "action.two",
    ]
    actions_last = client.get(
        f"/api/v1/machines/{machine_id}/actions",
        params={"limit": 2, "offset": 2},
        headers=auth_headers,
    ).json()
    assert actions_last["total"] == 3
    assert [item["name"] for item in actions_last["items"]] == ["action.three"]

    collection_cases = [
        ("runtime-findings", "unit", ["a.service", "crontab"]),
        ("secret-findings", "path", ["/tools/a.sh", "/tools/b.py"]),
        ("secret-unreadable", "path", ["/protected/a.py", "/protected/b.py"]),
        ("unreadable", "path", ["/protected/a.py", "/protected/b.py"]),
        ("duplicate-groups", "sha256", ["a" * 64, "b" * 64]),
    ]
    for kind, field, expected in collection_cases:
        first = client.get(
            f"/api/v1/machines/{machine_id}/inventory/{kind}",
            params={"limit": 1, "offset": 0},
            headers=auth_headers,
        )
        assert first.status_code == 200, (kind, first.text)
        first_body = first.json()
        assert first_body["total"] == 2
        assert first_body["limit"] == 1 and first_body["offset"] == 0
        assert first_body["items"][0][field] == expected[0]
        if kind.startswith("runtime"):
            assert "uncovered_references" not in first_body["runtime_bindings"]
        if kind.startswith("secret"):
            assert "findings" not in first_body["secret_scan"]
            assert first_body["secret_scan"]["unreadable_count"] == 2
        second = client.get(
            f"/api/v1/machines/{machine_id}/inventory/{kind}",
            params={"limit": 1, "offset": 1},
            headers=auth_headers,
        ).json()
        assert second["total"] == 2
        assert second["items"][0][field] == expected[1]

    assert client.get(
        f"/api/v1/machines/{machine_id}/inventory/unreadable",
        params={"limit": 0},
        headers=auth_headers,
    ).status_code == 422
    assert client.get(
        "/api/v1/machines/missing-paged/inventory/unreadable",
        headers=auth_headers,
    ).status_code == 404


def test_machine_patch_network_identity_fields(client, auth_headers):
    _create_machine(client, auth_headers, "host-ssh")
    updated = client.patch(
        "/api/v1/machines/host-ssh",
        json={
            "address": "203.0.113.10",
            "transport": "ssh",
            "ssh_user": "ops",
            "ssh_port": 2202,
            "ssh_key_env": "AIOPS_SSH_KEY_HOST_SSH",
            "manifest_path": "/config/host-ssh.manifest.yaml",
            "aliases": ["ssh-aliased-host"],
            "tags": ["linux", "ssh"],
        },
        headers=auth_headers,
    )
    assert updated.status_code == 200, updated.text
    body = updated.json()
    assert body["address"] == "203.0.113.10"
    assert body["transport"] == "ssh"
    assert body["ssh_user"] == "ops"
    assert body["ssh_port"] == 2202
    assert body["ssh_key_env"] == "AIOPS_SSH_KEY_HOST_SSH"
    assert body["manifest_path"] == "/config/host-ssh.manifest.yaml"
    assert body["aliases"] == ["ssh-aliased-host"]
    assert body["tags"] == ["linux", "ssh"]

    bad_port = client.patch(
        "/api/v1/machines/host-ssh",
        json={"ssh_port": 0},
        headers=auth_headers,
    )
    assert bad_port.status_code == 422
