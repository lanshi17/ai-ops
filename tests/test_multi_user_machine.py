from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import httpx
from fastapi.testclient import TestClient

from aiops.api import create_app
from aiops.approvals.notification import build_approval_notification
from aiops.script_inventory import build_inventory, main as inventory_main
from aiops.security import params_hash

from conftest import TEST_API_TOKEN, create_incident, make_settings, transition


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def create_user(client: TestClient, headers: dict[str, str], username: str, role: str) -> dict:
    response = client.post(
        "/api/v1/users",
        json={"username": username, "display_name": username.title(), "role": role},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()


def create_token(client: TestClient, headers: dict[str, str], user_id: str, label: str) -> dict:
    response = client.post(
        f"/api/v1/users/{user_id}/tokens",
        json={"label": label},
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_users_tokens_rbac_and_actor_binding(client, auth_headers, settings):
    whoami = client.get("/api/v1/auth/whoami", headers=auth_headers)
    assert whoami.status_code == 200
    assert whoami.json()["username"] == "service"
    assert whoami.json()["role"] == "admin"
    assert whoami.json()["auth_method"] == "service_token"

    viewer = create_user(client, auth_headers, "viewer1", "viewer")
    operator = create_user(client, auth_headers, "operator1", "operator")
    admin = create_user(client, auth_headers, "owner1", "admin")
    assert viewer["role"] == "viewer"
    assert operator["active"] is True
    duplicate = client.post(
        "/api/v1/users",
        json={"username": "viewer1", "role": "viewer"},
        headers=auth_headers,
    )
    assert duplicate.status_code == 409
    assert duplicate.json()["code"] == "CONFLICT"

    viewer_token_info = create_token(client, auth_headers, viewer["user_id"], "dashboard")
    operator_token_info = create_token(client, auth_headers, operator["user_id"], "cli")
    admin_token_info = create_token(client, auth_headers, admin["user_id"], "admin-cli")
    for info in (viewer_token_info, operator_token_info, admin_token_info):
        assert info["token"].startswith("aiops_")
        assert info["token_type"] == "Bearer"
        assert info["token_id"].startswith("tok-")
        assert "token_hash" not in info

    # Plaintext tokens are never stored or listed.
    plaintexts = {
        viewer_token_info["token"],
        operator_token_info["token"],
        admin_token_info["token"],
    }
    listing = client.get(
        f"/api/v1/users/{viewer['user_id']}/tokens", headers=auth_headers
    )
    assert listing.status_code == 200
    listing_text = json.dumps(listing.json())
    for token in plaintexts:
        assert token not in listing_text
    db_path = Path(settings.database_url.removeprefix("sqlite:///"))
    with sqlite3.connect(db_path) as connection:
        rows = connection.execute("SELECT token_hash, token_prefix FROM user_tokens").fetchall()
    assert rows
    stored_text = json.dumps(rows)
    for token in plaintexts:
        assert token not in stored_text
    assert all(len(row[0]) == 64 for row in rows)
    assert all(row[1].startswith("aiops_") for row in rows)

    viewer_headers = bearer(viewer_token_info["token"])
    operator_headers = bearer(operator_token_info["token"])
    admin_headers = bearer(admin_token_info["token"])
    assert client.get("/api/v1/incidents", headers=viewer_headers).status_code == 200
    viewer_write = client.post(
        "/api/v1/incidents",
        json={
            "source": "alertmanager",
            "service": "svc",
            "target": "host-a",
            "severity": "high",
            "fingerprint": "fp-viewer",
        },
        headers=viewer_headers,
    )
    assert viewer_write.status_code == 403
    assert viewer_write.json()["code"] == "FORBIDDEN"
    assert client.post(
        "/api/v1/users", json={"username": "nope", "role": "viewer"}, headers=operator_headers
    ).status_code == 403
    assert client.post(
        "/api/v1/machines",
        json={"machine_id": "host-x", "transport": "local"},
        headers=operator_headers,
    ).status_code == 403
    assert client.get("/api/v1/users", headers=operator_headers).status_code == 403
    assert client.get("/api/v1/auth/whoami", headers=operator_headers).json()["role"] == "operator"

    incident = create_incident(client, operator_headers, fingerprint="fp-actor")
    incident_id = incident["incident_id"]
    spoofed = client.post(
        f"/api/v1/incidents/{incident_id}/ack",
        json={"request_id": "ack-spoof", "operator": "someone-else"},
        headers=operator_headers,
    )
    assert spoofed.status_code == 403
    assert spoofed.json()["code"] == "FORBIDDEN"
    ack = client.post(
        f"/api/v1/incidents/{incident_id}/ack",
        json={"request_id": "ack-actor", "note": "authenticated identity"},
        headers=operator_headers,
    )
    assert ack.status_code == 200, ack.text
    timeline = client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=operator_headers
    ).json()["events"]
    assert timeline[-1]["event_type"] == "alert_acknowledged"
    assert timeline[-1]["operator"] == "operator1"

    # Approval actor is also bound to the token identity.
    transition(client, operator_headers, incident_id, "REMEDIATING")
    transition(client, operator_headers, incident_id, "AI_ANALYZING")
    transition(
        client,
        operator_headers,
        incident_id,
        "AWAITING_HUMAN",
        approval_id="apr-actor",
        proposed_action="service.restart",
        approved_params={"service": "nginx"},
    )
    bad_approval = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": "apr-actor",
            "approved_action": "service.restart",
            "approved_params_hash": params_hash({"service": "nginx"}),
            "operator": "not-operator1",
        },
        headers=operator_headers,
    )
    assert bad_approval.status_code == 403
    approval = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": "apr-actor",
            "approved_action": "service.restart",
            "approved_params_hash": params_hash({"service": "nginx"}),
        },
        headers=operator_headers,
    )
    assert approval.status_code == 200, approval.text
    assert approval.json()["approval"]["approved_by"] == "operator1"

    # Token revocation, expiry, user deactivation and last-admin protection.
    revoke = client.delete(
        f"/api/v1/users/{viewer['user_id']}/tokens/{viewer_token_info['token_id']}",
        headers=auth_headers,
    )
    assert revoke.status_code == 200
    assert revoke.json()["revoked"] is True
    assert client.get("/api/v1/incidents", headers=viewer_headers).status_code == 401

    expired_create = client.post(
        f"/api/v1/users/{operator['user_id']}/tokens",
        json={
            "label": "expired",
            "expires_at": (datetime.now(timezone.utc) - timedelta(seconds=5)).isoformat(),
        },
        headers=auth_headers,
    )
    assert expired_create.status_code == 422

    short_token = client.post(
        f"/api/v1/users/{operator['user_id']}/tokens",
        json={
            "label": "short",
            "expires_at": (datetime.now(timezone.utc) + timedelta(seconds=1)).isoformat(),
        },
        headers=auth_headers,
    ).json()["token"]
    import time

    time.sleep(1.2)
    assert client.get("/api/v1/incidents", headers=bearer(short_token)).status_code == 401

    deactivated = client.patch(
        f"/api/v1/users/{operator['user_id']}",
        json={"active": False},
        headers=auth_headers,
    )
    assert deactivated.status_code == 200
    assert client.get("/api/v1/incidents", headers=operator_headers).status_code == 401
    assert client.post(
        f"/api/v1/users/{operator['user_id']}/tokens",
        json={"label": "inactive"},
        headers=auth_headers,
    ).status_code == 409

    last_admin = client.patch(
        f"/api/v1/users/{admin['user_id']}",
        json={"role": "viewer"},
        headers=auth_headers,
    )
    assert last_admin.status_code == 409
    assert last_admin.json()["code"] == "CONFLICT"
    create_user(client, auth_headers, "owner2", "admin")
    demoted = client.patch(
        f"/api/v1/users/{admin['user_id']}",
        json={"role": "viewer"},
        headers=auth_headers,
    )
    assert demoted.status_code == 200
    assert client.get("/api/v1/users", headers=admin_headers).status_code == 403
    assert client.get("/api/v1/users", headers=auth_headers).status_code == 200

    platform_audit = client.get("/api/v1/audit/platform", headers=auth_headers)
    assert platform_audit.status_code == 200
    audit_text = json.dumps(platform_audit.json())
    actions = {item["action"] for item in platform_audit.json()["items"]}
    assert {"user_created", "token_created", "token_revoked", "user_updated"} <= actions
    for token in plaintexts:
        assert token not in audit_text
    assert client.get("/api/v1/audit/platform", headers=viewer_headers).status_code == 401


def write_machine_registry(path: Path, *, include_ssh: bool = True) -> Path:
    lines = [
        "schema_version: 1",
        "machines:",
        "  - machine_id: host-a",
        "    name: host-a",
        "    address: host-a.example.invalid",
        "    transport: ssh",
        "    environment: production",
        "    tags: [linux, service]",
        "    aliases: [prod-a]",
        "    enabled: true",
        "    ssh_user: ops",
        "    ssh_port: 22",
        "    ssh_key_env: AIOPS_SSH_KEY_HOST_A",
    ]
    if include_ssh:
        lines.extend(
            [
                "  - machine_id: host-b",
                "    name: host-b",
                "    address: host-b.example.invalid",
                "    transport: ssh",
                "    enabled: false",
            ]
        )
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def test_machine_registry_sync_and_api(tmp_path):
    registry = write_machine_registry(tmp_path / "machines.yaml")
    settings = make_settings(tmp_path, machine_registry=str(registry))
    app = create_app(settings)
    headers = bearer(TEST_API_TOKEN)
    try:
        with TestClient(app) as client:
            listing = client.get("/api/v1/machines", headers=headers)
            assert listing.status_code == 200
            items = listing.json()["items"]
            assert [item["machine_id"] for item in items] == ["host-a", "host-b"]
            host_a = items[0]
            assert host_a["transport"] == "ssh"
            assert host_a["environment"] == "production"
            assert host_a["tags"] == ["linux", "service"]
            assert host_a["status"] == "registered"
            assert host_a["registered_via"] == "registry"
            host_b = items[1]
            assert host_b["enabled"] is False
            assert host_b["status"] == "disabled"

            filtered = client.get(
                "/api/v1/machines", params={"enabled": "true", "transport": "ssh"}, headers=headers
            ).json()
            assert [item["machine_id"] for item in filtered["items"]] == ["host-a"]
            tagged = client.get(
                "/api/v1/machines", params={"tag": "service"}, headers=headers
            ).json()
            assert [item["machine_id"] for item in tagged["items"]] == ["host-a"]

            created = client.post(
                "/api/v1/machines",
                json={
                    "machine_id": "host-c",
                    "name": "host-c",
                    "address": "host-c.example.invalid",
                    "transport": "ssh",
                    "environment": "staging",
                    "tags": ["linux", "staging"],
                    "aliases": ["stage-c"],
                    "ssh_user": "ops",
                    "ssh_key_env": "AIOPS_SSH_KEY_HOST_C",
                    "manifest_path": "data/machines/host-c.manifest.yaml",
                },
                headers=headers,
            )
            assert created.status_code == 200, created.text
            assert created.json()["machine_id"] == "host-c"
            assert created.json()["status"] == "registered"

            duplicate = client.post(
                "/api/v1/machines",
                json={"machine_id": "host-a", "transport": "local"},
                headers=headers,
            )
            assert duplicate.status_code == 409
            invalid = client.post(
                "/api/v1/machines",
                json={"machine_id": "Bad ID", "transport": "local"},
                headers=headers,
            )
            assert invalid.status_code == 422
            conflict_alias = client.post(
                "/api/v1/machines",
                json={"machine_id": "host-d", "transport": "local", "aliases": ["prod-a"]},
                headers=headers,
            )
            assert conflict_alias.status_code == 409

            updated = client.patch(
                "/api/v1/machines/host-c",
                json={"enabled": False, "tags": ["staging"], "name": "host-c-renamed"},
                headers=headers,
            )
            assert updated.status_code == 200, updated.text
            assert updated.json()["enabled"] is False
            assert updated.json()["tags"] == ["staging"]
            assert updated.json()["name"] == "host-c-renamed"

            platform = client.get(
                "/api/v1/audit/platform",
                params={"resource_type": "machine"},
                headers=headers,
            ).json()
            actions = [item["action"] for item in platform["items"]]
            assert "machine_registered" in actions
            assert "machine_updated" in actions
            assert "machine_synced" in actions
    finally:
        app.state.engine.dispose()

    # Restarting against the same DB re-synchronises idempotently.
    app2 = create_app(settings)
    try:
        with TestClient(app2) as client:
            listing = client.get("/api/v1/machines", headers=headers).json()
            assert listing["total"] == 3
            assert {item["machine_id"] for item in listing["items"]} == {
                "host-a",
                "host-b",
                "host-c",
            }
            audit = client.get(
                "/api/v1/audit/platform",
                params={"action": "machine_synced"},
                headers=headers,
            ).json()
            assert audit["total"] == 2  # created host-a + host-b only once
    finally:
        app2.state.engine.dispose()


def test_machine_inventory_upload_and_heartbeat(tmp_path, capsys):
    settings = make_settings(tmp_path)
    app = create_app(settings)
    headers = bearer(TEST_API_TOKEN)
    try:
        with TestClient(app) as client:
            machine = client.post(
                "/api/v1/machines",
                json={
                    "machine_id": "host-inv",
                    "address": "host-inv.example.invalid",
                    "transport": "ssh",
                    "tags": ["inventory"],
                },
                headers=headers,
            )
            assert machine.status_code == 200, machine.text
            heartbeat = client.post(
                "/api/v1/machines/host-inv/heartbeat", headers=headers
            )
            assert heartbeat.status_code == 200
            assert heartbeat.json()["status"] == "online"
            assert heartbeat.json()["last_seen_at"] is not None

            script_root = tmp_path / "scripts"
            script_root.mkdir()
            (script_root / "one.sh").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
            (script_root / "two.py").write_text("print('x')\n", encoding="utf-8")
            report = build_inventory(
                roots=[script_root],
                machine_id="host-inv",
            )
            assert report["machine_id"] == "host-inv"
            cli_code = inventory_main(
                ["--machine-id", "host-inv", "--root", str(script_root)]
            )
            assert cli_code == 0
            cli_report = json.loads(capsys.readouterr().out)
            assert cli_report["machine_id"] == "host-inv"
            assert cli_report["schema_version"] == 1
            uploaded = client.post(
                "/api/v1/machines/host-inv/inventory",
                json=report,
                headers=headers,
            )
            assert uploaded.status_code == 200, uploaded.text
            body = uploaded.json()
            assert body["inventory_summary"]["ok"] is True
            assert body["inventory_summary"]["counts"]["scanned"] == 2
            assert body["latest_inventory"]["ok"] is True

            fetched = client.get("/api/v1/machines/host-inv/inventory", headers=headers)
            assert fetched.status_code == 200
            assert fetched.json()["inventory"]["machine_id"] == "host-inv"
            detail = client.get("/api/v1/machines/host-inv", headers=headers).json()
            assert detail["status"] == "online"
            assert detail["latest_inventory"]["counts"]["scanned"] == 2

            runtime_bindings = {
                "schema_version": 1,
                "generated_at": "2026-12-22T11:30:00Z",
                "inventory": "machine:host-inv",
                "references_count": 1,
                "classification_counts": {"managed": 1},
                "uncovered_references": [],
                "references": [{"source_type": "systemd", "script_path_candidate": "/x.sh"}],
                "ok": True,
            }
            with_runtime = dict(
                report,
                runtime_bindings=runtime_bindings,
                inventory_ok=True,
                runtime_ok=True,
                ok=True,
            )
            runtime_upload = client.post(
                "/api/v1/machines/host-inv/inventory",
                json=with_runtime,
                headers=headers,
            )
            assert runtime_upload.status_code == 200, runtime_upload.text
            runtime_summary = runtime_upload.json()["inventory_summary"]
            assert runtime_summary["runtime_ok"] is True
            assert runtime_summary["runtime_uncovered_count"] == 0
            runtime_fetch = client.get(
                "/api/v1/machines/host-inv/inventory", headers=headers
            ).json()
            assert runtime_fetch["inventory"]["runtime_bindings"]["ok"] is True

            bad_runtime_version = dict(
                with_runtime,
                runtime_bindings=dict(runtime_bindings, schema_version=2),
            )
            assert client.post(
                "/api/v1/machines/host-inv/inventory",
                json=bad_runtime_version,
                headers=headers,
            ).status_code == 422
            bad_runtime_unknown = dict(
                with_runtime,
                runtime_bindings=dict(runtime_bindings, unexpected="x"),
            )
            assert client.post(
                "/api/v1/machines/host-inv/inventory",
                json=bad_runtime_unknown,
                headers=headers,
            ).status_code == 422
            bad_runtime_flag = dict(with_runtime, runtime_ok=False)
            assert client.post(
                "/api/v1/machines/host-inv/inventory",
                json=bad_runtime_flag,
                headers=headers,
            ).status_code == 422
            bad_runtime_uncovered = dict(
                with_runtime,
                runtime_bindings=dict(runtime_bindings, uncovered_references="not-a-list"),
            )
            assert client.post(
                "/api/v1/machines/host-inv/inventory",
                json=bad_runtime_uncovered,
                headers=headers,
            ).status_code == 422

            mismatch = dict(report, machine_id="other")
            assert client.post(
                "/api/v1/machines/host-inv/inventory", json=mismatch, headers=headers
            ).status_code == 422
            bad_schema = dict(report, schema_version=2)
            assert client.post(
                "/api/v1/machines/host-inv/inventory", json=bad_schema, headers=headers
            ).status_code == 422
            bad_counts = dict(report, counts={"scanned": -1})
            assert client.post(
                "/api/v1/machines/host-inv/inventory", json=bad_counts, headers=headers
            ).status_code == 422
            unknown_field = dict(report, unexpected="x")
            assert client.post(
                "/api/v1/machines/host-inv/inventory", json=unknown_field, headers=headers
            ).status_code == 422
            missing_machine = client.post(
                "/api/v1/machines/host-missing/inventory", json=report, headers=headers
            )
            assert missing_machine.status_code == 404
            assert client.get(
                "/api/v1/machines/host-missing/inventory", headers=headers
            ).status_code == 404

            viewer = create_user(client, headers, "inv-viewer", "viewer")
            viewer_token = create_token(client, headers, viewer["user_id"], "viewer")
            viewer_headers = bearer(viewer_token["token"])
            assert client.get(
                "/api/v1/machines/host-inv/inventory", headers=viewer_headers
            ).status_code == 200
            assert client.post(
                "/api/v1/machines/host-inv/heartbeat", headers=viewer_headers
            ).status_code == 403
            assert client.post(
                "/api/v1/machines/host-inv/inventory", json=report, headers=viewer_headers
            ).status_code == 403

            # Request-size guard rejects oversized inventory bodies.
            huge = dict(report, policy="x" * (settings.max_request_bytes + 1000))
            too_large = client.post(
                "/api/v1/machines/host-inv/inventory", json=huge, headers=headers
            )
            assert too_large.status_code == 413
    finally:
        app.state.engine.dispose()


def test_incident_machine_scope_and_filters(tmp_path):
    captured_payloads: list[dict] = []

    def handler(request: httpx.Request) -> httpx.Response:
        captured_payloads.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(202, json={"accepted": True})

    settings = make_settings(
        tmp_path,
        stackstorm_recovery_webhook_url="http://stackstorm.test/api/v1/webhooks/aiops/approval-recovery",
        allowed_targets=("localhost", "local"),
    )
    app = create_app(settings, stackstorm_transport=httpx.MockTransport(handler))
    headers = bearer(TEST_API_TOKEN)
    try:
        with TestClient(app) as client:
            for machine_id, extra in (
                ("host-one", {"aliases": ["node-one"]}),
                ("host-two", {"address": "host-two.example.invalid", "transport": "ssh"}),
                (
                    "host-off",
                    {
                        "address": "host-off.example.invalid",
                        "transport": "ssh",
                        "enabled": False,
                    },
                ),
            ):
                response = client.post(
                    "/api/v1/machines",
                    json={"machine_id": machine_id, **extra},
                    headers=headers,
                )
                assert response.status_code == 200, response.text

            created = create_incident(
                client,
                headers,
                target="node-one",
                fingerprint="fp-machine-one",
                alert={"alert_name": "NodeDown", "machine_id": "host-one"},
            )
            # Explicit machine_id is accepted and unknown/disabled machines fail closed.
            explicit = client.post(
                "/api/v1/incidents",
                json={
                    "source": "alertmanager",
                    "service": "payments",
                    "target": "node-one",
                    "machine_id": "host-one",
                    "severity": "high",
                    "fingerprint": "fp-machine-explicit",
                },
                headers=headers,
            )
            assert explicit.status_code == 201, explicit.text
            assert explicit.json()["machine_id"] == "host-one"

            unknown = client.post(
                "/api/v1/incidents",
                json={
                    "source": "alertmanager",
                    "service": "payments",
                    "target": "node-x",
                    "machine_id": "host-unknown",
                    "severity": "high",
                    "fingerprint": "fp-machine-unknown",
                },
                headers=headers,
            )
            assert unknown.status_code == 404
            assert unknown.json()["code"] == "MACHINE_NOT_FOUND"
            disabled = client.post(
                "/api/v1/incidents",
                json={
                    "source": "alertmanager",
                    "service": "payments",
                    "target": "host-off",
                    "severity": "high",
                    "fingerprint": "fp-machine-disabled",
                },
                headers=headers,
            )
            assert disabled.status_code == 409
            assert disabled.json()["code"] == "MACHINE_DISABLED"

            # Legacy/unmatched targets remain valid without machine_id.
            legacy = create_incident(
                client, headers, target="legacy-node", fingerprint="fp-legacy"
            )
            assert legacy["machine_id"] is None

            by_machine = client.get(
                "/api/v1/incidents",
                params={"machine_id": "host-one"},
                headers=headers,
            ).json()
            assert by_machine["total"] == 2
            assert {item["machine_id"] for item in by_machine["items"]} == {"host-one"}
            all_incidents = client.get("/api/v1/incidents", headers=headers).json()
            assert all_incidents["total"] == 3

            # Audit filter joins incident machine scope.
            audit = client.get(
                "/api/v1/audit/events",
                params={"machine_id": "host-one"},
                headers=headers,
            ).json()
            assert audit["total"] >= 2
            assert {item["incident_id"] for item in audit["items"]} == {
                created["incident_id"],
                explicit.json()["incident_id"],
            }

            # Recovery workflow payload carries the machine identifier.
            incident_id = explicit.json()["incident_id"]
            transition(
                client,
                headers,
                incident_id,
                "REMEDIATING",
                operator="workflow",
            )
            transition(
                client,
                headers,
                incident_id,
                "AI_ANALYZING",
                operator="workflow",
            )
            transition(
                client,
                headers,
                incident_id,
                "AWAITING_HUMAN",
                operator="workflow",
                approval_id="apr-machine",
                proposed_action="service.restart",
                approved_params={"service": "nginx"},
            )
            approved = client.post(
                f"/api/v1/incidents/{incident_id}/approve",
                json={
                    "approval_id": "apr-machine",
                    "approved_action": "service.restart",
                    "approved_params_hash": params_hash({"service": "nginx"}),
                    "operator": "oncall",
                },
                headers=headers,
            )
            assert approved.status_code == 200, approved.text
            assert captured_payloads
            assert captured_payloads[-1]["payload"]["machine_id"] == "host-one"
            assert captured_payloads[-1]["payload"]["target"] == "node-one"
    finally:
        app.state.engine.dispose()


def test_machine_scripts_and_actions_catalog_api(tmp_path):
    import hashlib

    settings = make_settings(tmp_path)
    app = create_app(settings)
    headers = bearer(TEST_API_TOKEN)
    script = tmp_path / "catalog-script.sh"
    marker = tmp_path / "must-not-run.marker"
    script.write_text(
        f"#!/usr/bin/env bash\ntouch {marker}\nexit 0\n",
        encoding="utf-8",
    )
    digest = hashlib.sha256(script.read_bytes()).hexdigest()
    manifest = tmp_path / "catalog.manifest.yaml"
    manifest.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scripts": [
                    {
                        "action": "test.echo",
                        "script": str(script),
                        "sha256": digest,
                        "reference": "scripts/catalog-script.sh",
                        "source": "catalog-test",
                        "category": "test",
                        "description": "catalog test action",
                        "risk_level": "low",
                        "requires_human": False,
                        "auto_execute": True,
                        "read_only": True,
                        "deduplicate": False,
                        "timeout_seconds": 7,
                        "schema": {
                            "type": "object",
                            "properties": {
                                "message": {"type": "string", "minLength": 1, "maxLength": 50}
                            },
                            "required": ["message"],
                            "additionalProperties": False,
                        },
                        "argv": [{"param": "message"}],
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    try:
        with TestClient(app) as client:
            created = client.post(
                "/api/v1/machines",
                json={
                    "machine_id": "host-catalog",
                    "address": "catalog.example.invalid",
                    "transport": "ssh",
                    "manifest_path": str(manifest),
                },
                headers=headers,
            )
            assert created.status_code == 200, created.text
            runtime_bindings = {
                "schema_version": 1,
                "generated_at": "2026-12-22T12:00:00Z",
                "inventory": "machine:host-catalog",
                "references_count": 1,
                "classification_counts": {"missing_path": 1},
                "uncovered_references": [
                    {
                        "source_type": "systemd",
                        "unit": "/etc/systemd/system/gap.service",
                        "directive": "ExecStart",
                        "script_path_candidate": "/home/ops/missing.sh",
                        "inventory_classification": "missing_path",
                    }
                ],
                "references": [],
                "ok": False,
            }
            secret_scan = {
                "schema_version": 1,
                "generated_at": "2026-12-22T12:00:00Z",
                "scanned_files": 3,
                "findings_count": 1,
                "findings": [
                    {
                        "path": "/home/ops/c.sh",
                        "line": 2,
                        "kind": "sensitive_assignment",
                        "key": "password",
                        "severity": "high",
                        "fingerprint": "secret-scan-" + "d" * 24,
                    }
                ],
                "unreadable": [
                    {
                        "path": "/usr/local/bin/send_sms.py",
                        "error_type": "PermissionError",
                    }
                ],
                "counts_by_severity": {"high": 1},
                "counts_by_kind": {"sensitive_assignment": 1},
                "ok": False,
            }
            report = {
                "schema_version": 1,
                "machine_id": "host-catalog",
                "generated_at": "2026-12-22T12:00:00Z",
                "manifest": str(manifest),
                "policy": "data/policy.yaml",
                "policy_rule_count": 1,
                "roots": [],
                "counts": {
                    "scanned": 3,
                    "managed": 1,
                    "ignored": 1,
                    "duplicate": 1,
                    "unmanaged": 0,
                },
                "policy_categories": {"security_blocked": 1},
                "unreadable_policy_categories": {"root_owned_dependency": 1},
                "manifest_scripts": [
                    {
                        "action": "test.echo",
                        "path": str(script),
                        "reference": "scripts/catalog-script.sh",
                        "status": "ok",
                    }
                ],
                "duplicate_groups": [
                    {
                        "sha256": "c" * 64,
                        "paths": ["/home/ops/a.sh", "/home/ops/c.sh"],
                        "managed_paths": ["/home/ops/a.sh"],
                        "dispositioned_paths": [],
                        "unreviewed_paths": ["/home/ops/c.sh"],
                    }
                ],
                "scripts": [
                    {
                        "path": "/home/ops/a.sh",
                        "status": "managed",
                        "sha256": "a" * 64,
                        "duplicate_count": 1,
                    },
                    {
                        "path": "/home/ops/b.py",
                        "status": "ignored",
                        "policy_category": "security_blocked",
                        "policy_reason": "hardcoded credential",
                        "sha256": "b" * 64,
                        "duplicate_count": 1,
                    },
                    {
                        "path": "/home/ops/c.sh",
                        "status": "duplicate",
                        "sha256": "c" * 64,
                        "duplicate_count": 2,
                    },
                ],
                "unreadable": [
                    {
                        "path": "/usr/local/bin/send_sms.py",
                        "error": "PermissionError",
                        "policy_category": "root_owned_dependency",
                        "policy_reason": "root-owned dependency",
                    }
                ],
                "ok": False,
                "inventory_ok": True,
                "runtime_ok": False,
                "runtime_bindings": runtime_bindings,
                "secret_ok": False,
                "secret_scan": secret_scan,
            }
            upload = client.post(
                "/api/v1/machines/host-catalog/inventory",
                json=report,
                headers=headers,
            )
            assert upload.status_code == 200, upload.text
            assert upload.json()["inventory_summary"]["runtime_uncovered_count"] == 1
            assert upload.json()["inventory_summary"]["secret_ok"] is False
            assert upload.json()["inventory_summary"]["secret_findings_count"] == 1
            assert upload.json()["inventory_summary"]["secret_unreadable_count"] == 1
            assert upload.json()["inventory_summary"]["unreadable_count"] == 1
            assert upload.json()["inventory_summary"]["unreadable_policy_categories"] == {
                "root_owned_dependency": 1
            }

            scripts = client.get(
                "/api/v1/machines/host-catalog/scripts", headers=headers
            )
            assert scripts.status_code == 200, scripts.text
            body = scripts.json()
            assert body["total"] == 3
            assert [item["path"] for item in body["items"]] == [
                "/home/ops/a.sh",
                "/home/ops/b.py",
                "/home/ops/c.sh",
            ]
            assert body["counts"]["scanned"] == 3
            assert body["policy_categories"] == {"security_blocked": 1}
            assert body["unreadable_policy_categories"] == {
                "root_owned_dependency": 1
            }
            assert body["unreadable"][0]["policy_category"] == "root_owned_dependency"
            assert body["duplicate_groups"][0]["unreviewed_paths"] == ["/home/ops/c.sh"]
            assert body["inventory_ok"] is True
            assert body["runtime_ok"] is False
            assert body["runtime_bindings"]["ok"] is False
            assert len(body["runtime_bindings"]["uncovered_references"]) == 1
            assert body["secret_ok"] is False
            assert body["secret_scan"]["findings_count"] == 1
            assert body["secret_scan"]["findings"][0]["key"] == "password"
            assert body["secret_scan"]["unreadable"][0]["error_type"] == "PermissionError"
            assert body["manifest_scripts"][0]["action"] == "test.echo"
            assert "scripts" in body and len(body["scripts"]) == 3

            bad_secret_value = dict(
                report,
                secret_scan=dict(
                    secret_scan,
                    findings=[
                        dict(
                            secret_scan["findings"][0],
                            value="synthetic-secret-must-not-be-stored",
                        )
                    ],
                ),
            )
            rejected_secret = client.post(
                "/api/v1/machines/host-catalog/inventory",
                json=bad_secret_value,
                headers=headers,
            )
            assert rejected_secret.status_code == 422
            assert rejected_secret.json()["code"] == "VALIDATION_ERROR"
            bad_unreadable = dict(
                report,
                unreadable=[
                    {
                        "path": "/usr/local/bin/send_sms.py",
                        "error": "PermissionError",
                        "value": "synthetic-must-not-be-stored",
                    }
                ],
            )
            assert client.post(
                "/api/v1/machines/host-catalog/inventory",
                json=bad_unreadable,
                headers=headers,
            ).status_code == 422
            bad_secret_flag = dict(report, secret_ok=True)
            assert client.post(
                "/api/v1/machines/host-catalog/inventory",
                json=bad_secret_flag,
                headers=headers,
            ).status_code == 422

            ignored = client.get(
                "/api/v1/machines/host-catalog/scripts",
                params={"status": "IGNORED"},
                headers=headers,
            ).json()
            assert ignored["total"] == 1
            assert ignored["items"][0]["path"] == "/home/ops/b.py"
            blocked = client.get(
                "/api/v1/machines/host-catalog/scripts",
                params={"policy_category": "security_blocked"},
                headers=headers,
            ).json()
            assert blocked["total"] == 1
            assert blocked["items"][0]["policy_category"] == "security_blocked"
            queried = client.get(
                "/api/v1/machines/host-catalog/scripts",
                params={"q": "c.sh"},
                headers=headers,
            ).json()
            assert queried["total"] == 1
            assert queried["items"][0]["path"] == "/home/ops/c.sh"
            paged = client.get(
                "/api/v1/machines/host-catalog/scripts",
                params={"limit": 1, "offset": 1},
                headers=headers,
            ).json()
            assert paged["total"] == 3
            assert paged["limit"] == 1 and paged["offset"] == 1
            assert [item["path"] for item in paged["items"]] == ["/home/ops/b.py"]

            actions = client.get(
                "/api/v1/machines/host-catalog/actions", headers=headers
            )
            assert actions.status_code == 200, actions.text
            action_body = actions.json()
            assert action_body["machine_id"] == "host-catalog"
            assert action_body["total"] == 1
            action = action_body["items"][0]
            assert action["name"] == "test.echo"
            assert action["machine_id"] == "host-catalog"
            assert action["risk_level"] == "low"
            assert action["requires_human"] is False
            assert action["auto_execute"] is True
            assert action["read_only"] is True
            assert action["deduplicate"] is False
            assert action["timeout_seconds"] == 7.0
            assert action["schema"]["properties"]["message"]["type"] == "string"
            assert action["source_script"] == "scripts/catalog-script.sh"
            assert str(script) not in actions.text
            assert marker.exists() is False

            # Missing inventory / manifest fail with stable errors.
            no_inventory = client.post(
                "/api/v1/machines",
                json={
                    "machine_id": "host-noinv",
                    "address": "noinv.example.invalid",
                    "transport": "ssh",
                },
                headers=headers,
            )
            assert no_inventory.status_code == 200, no_inventory.text
            assert client.get(
                "/api/v1/machines/host-noinv/scripts", headers=headers
            ).status_code == 404
            no_manifest = client.get(
                "/api/v1/machines/host-noinv/actions", headers=headers
            )
            assert no_manifest.status_code == 503
            assert no_manifest.json()["code"] == "MACHINE_MANIFEST_UNAVAILABLE"
            bad_manifest_machine = client.post(
                "/api/v1/machines",
                json={
                    "machine_id": "host-badmanifest",
                    "address": "badmanifest.example.invalid",
                    "transport": "ssh",
                    "manifest_path": str(tmp_path / "missing.manifest.yaml"),
                },
                headers=headers,
            )
            assert bad_manifest_machine.status_code == 200, bad_manifest_machine.text
            bad_manifest = client.get(
                "/api/v1/machines/host-badmanifest/actions", headers=headers
            )
            assert bad_manifest.status_code == 503
            assert bad_manifest.json()["code"] == "MACHINE_MANIFEST_UNAVAILABLE"

            # Viewer can read both catalogs; anonymous requests are rejected.
            viewer = create_user(client, headers, "catalog-viewer", "viewer")
            viewer_token = create_token(client, headers, viewer["user_id"], "viewer")
            viewer_headers = bearer(viewer_token["token"])
            assert client.get(
                "/api/v1/machines/host-catalog/scripts", headers=viewer_headers
            ).status_code == 200
            assert client.get(
                "/api/v1/machines/host-catalog/actions", headers=viewer_headers
            ).status_code == 200
            assert client.get(
                "/api/v1/machines/host-catalog/scripts"
            ).status_code == 401
            assert client.get(
                "/api/v1/machines/host-catalog/actions"
            ).status_code == 401
    finally:
        app.state.engine.dispose()


def test_approval_notification_includes_machine_identity():
    payload = build_approval_notification(
        {
            "incident_id": "INC-2026-MACHINE",
            "service": "payments",
            "target": "node-one",
            "machine_id": "host-one",
            "severity": "high",
            "alert": {"alert_name": "NodeDown"},
        },
        {
            "approval_id": "apr-machine",
            "approved_action": "service.restart",
            "approved_params_hash": params_hash({"service": "nginx"}),
            "expires_at": "2026-12-22T12:00:00Z",
        },
        dashboard_url="https://aiops.example.invalid/dashboard/",
    )
    assert "机器: host-one" in payload["content"]
    assert payload["metadata"]["machine_id"] == "host-one"
