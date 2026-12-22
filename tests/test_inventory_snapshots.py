from __future__ import annotations

import json

from conftest import TEST_API_TOKEN
from test_inventory_history import _bearer, _report


def _upload(client, machine_id: str, report: dict, headers: dict):
    response = client.post(
        f"/api/v1/machines/{machine_id}/inventory",
        json=report,
        headers=headers,
    )
    assert response.status_code == 200, response.text
    return response.json()


def test_inventory_snapshots_and_diff_roundtrip(client):
    headers = _bearer(TEST_API_TOKEN)
    created = client.post(
        "/api/v1/machines",
        json={
            "machine_id": "host-snap",
            "address": "snap.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    )
    assert created.status_code == 200, created.text
    first = _upload(
        client,
        "host-snap",
        _report("host-snap", scanned=2, managed=1, with_gap=True),
        headers,
    )
    first_snapshot = first["snapshot_id"]
    assert isinstance(first_snapshot, int)
    assert first["inventory_changes"]["available"] is False
    assert first["inventory_changes"]["first_report"] is True
    assert first["inventory_changes"]["changed"] is False
    snapshots = client.get(
        "/api/v1/machines/host-snap/inventory/snapshots", headers=headers
    )
    assert snapshots.status_code == 200, snapshots.text
    listing = snapshots.json()
    assert listing["total"] == 1
    assert listing["items"][0]["snapshot_id"] == first_snapshot
    assert listing["items"][0]["counts"]["scanned"] == 2
    assert "report" not in listing["items"][0]
    detail = client.get(
        f"/api/v1/machines/host-snap/inventory/snapshots/{first_snapshot}",
        headers=headers,
    )
    assert detail.status_code == 200, detail.text
    assert detail.json()["inventory"]["counts"]["scanned"] == 2
    assert detail.json()["snapshot"]["report_sha256"]
    assert client.get(
        "/api/v1/machines/host-snap/inventory/snapshots/999999", headers=headers
    ).status_code == 404

    second = _upload(
        client,
        "host-snap",
        _report("host-snap", scanned=3, managed=2, with_gap=False),
        headers,
    )
    second_snapshot = second["snapshot_id"]
    assert second_snapshot > first_snapshot
    changes = second["inventory_changes"]
    assert changes["available"] is True
    assert changes["changed"] is True
    assert changes["runtime_ok_changed"] is True
    assert changes["masked_scan_ok_changed"] is True
    count_map = {
        item["key"]: (item["from"], item["to"]) for item in changes["counts_changes"]
    }
    assert count_map["scanned"] == (2, 3)
    assert count_map["managed"] == (1, 2)
    assert count_map["unmanaged"] == (1, 0)
    assert count_map["duplicate_groups"] == (1, 0)
    assert "scripts_added" in changes

    listing = client.get(
        "/api/v1/machines/host-snap/inventory/snapshots", headers=headers
    ).json()
    assert listing["total"] == 2
    assert [item["snapshot_id"] for item in listing["items"]] == [
        second_snapshot,
        first_snapshot,
    ]
    paged = client.get(
        "/api/v1/machines/host-snap/inventory/snapshots",
        params={"limit": 1, "offset": 1},
        headers=headers,
    ).json()
    assert paged["total"] == 2
    assert paged["items"][0]["snapshot_id"] == first_snapshot
    diff = client.get(
        "/api/v1/machines/host-snap/inventory/diff", headers=headers
    )
    assert diff.status_code == 200, diff.text
    diff_body = diff.json()
    assert diff_body["available"] is True
    assert diff_body["from_snapshot_id"] == first_snapshot
    assert diff_body["to_snapshot_id"] == second_snapshot
    assert diff_body["changes"]["changed"] is True
    explicit = client.get(
        "/api/v1/machines/host-snap/inventory/diff",
        params={
            "from_snapshot_id": first_snapshot,
            "to_snapshot_id": second_snapshot,
        },
        headers=headers,
    ).json()
    assert explicit["available"] is True
    assert explicit["changes"]["changed"] is True
    no_previous = client.get(
        "/api/v1/machines/host-snap/inventory/diff",
        params={"to_snapshot_id": first_snapshot},
        headers=headers,
    ).json()
    assert no_previous["available"] is False
    assert no_previous["changes"] is None
    assert client.get(
        "/api/v1/machines/host-snap/inventory/diff",
        params={"from_snapshot_id": 999999},
        headers=headers,
    ).status_code == 404
    assert client.get(
        "/api/v1/machines/host-snap/inventory/snapshots",
        params={"limit": 101},
        headers=headers,
    ).status_code == 422
    assert client.get(
        "/api/v1/machines/no-snap/inventory/snapshots", headers=headers
    ).status_code == 404
    # History details keep aggregate change counts only (no script paths).
    history = client.get(
        "/api/v1/machines/host-snap/inventory/history", headers=headers
    ).json()
    newest = history["items"][0]
    assert newest["details"]["inventory_changes"]["changed"] is True
    assert newest["details"]["inventory_changes"]["counts_changes"] >= 4
    assert "/home/ops" not in json.dumps(history)
    assert "/usr/local/bin" not in json.dumps(history)

    viewer = client.post(
        "/api/v1/users",
        json={
            "username": "snap-viewer",
            "role": "viewer",
            "machine_scope": ["host-snap"],
        },
        headers=headers,
    )
    assert viewer.status_code == 200, viewer.text
    viewer_token = client.post(
        f"/api/v1/users/{viewer.json()['user_id']}/tokens",
        json={"label": "snap"},
        headers=headers,
    ).json()["token"]
    viewer_headers = _bearer(viewer_token)
    assert client.get(
        "/api/v1/machines/host-snap/inventory/snapshots", headers=viewer_headers
    ).status_code == 200
    other = client.post(
        "/api/v1/machines",
        json={
            "machine_id": "host-snap-other",
            "address": "snap-other.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    )
    assert other.status_code == 200
    assert client.get(
        "/api/v1/machines/host-snap-other/inventory/snapshots",
        headers=viewer_headers,
    ).status_code == 403


def test_inventory_diff_detects_scripts_manifest_and_catalog_changes(client):
    headers = _bearer(TEST_API_TOKEN)
    created = client.post(
        "/api/v1/machines",
        json={
            "machine_id": "host-diff",
            "address": "diff.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    )
    assert created.status_code == 200
    first = _report("host-diff", scanned=1, managed=1, with_gap=True)
    first["scripts"] = [
        {
            "path": "/home/ops/old.sh",
            "status": "managed",
            "sha256": "a" * 64,
            "duplicate_count": 1,
        }
    ]
    first["manifest_scripts"] = [
        {
            "action": "test.echo",
            "path": "/home/ops/old.sh",
            "reference": "scripts/old.sh",
            "status": "ok",
            "actual_sha256": "a" * 64,
        }
    ]
    second = _report("host-diff", scanned=2, managed=1, with_gap=False)
    second["scripts"] = [
        {
            "path": "/home/ops/new.sh",
            "status": "unmanaged",
            "sha256": "b" * 64,
            "duplicate_count": 1,
        },
        {
            "path": "/home/ops/old.sh",
            "status": "ignored",
            "policy_category": "out_of_scope",
            "sha256": "a" * 64,
            "duplicate_count": 1,
        },
    ]
    second["manifest_scripts"] = [
        {
            "action": "test.echo",
            "path": "/home/ops/old.sh",
            "reference": "scripts/old.sh",
            "status": "drift",
            "actual_sha256": "c" * 64,
        },
        {
            "action": "test.new",
            "path": "/home/ops/new.sh",
            "reference": "scripts/new.sh",
            "status": "ok",
            "actual_sha256": "b" * 64,
        },
    ]
    second["action_catalog"] = [
        {
            "name": "test.new",
            "machine_id": "host-diff",
            "manifest_reference": "scripts/new.sh",
            "schema": {"type": "object"},
            "risk_level": "low",
        }
    ]
    _upload(client, "host-diff", first, headers)
    result = _upload(client, "host-diff", second, headers)
    diff = result["inventory_changes"]
    assert diff["changed"] is True
    assert diff["scripts_added"] == ["/home/ops/new.sh"]
    assert diff["scripts_removed"] == []
    assert diff["scripts_status_changed"] == [
        {"path": "/home/ops/old.sh", "from": "managed", "to": "ignored"}
    ]
    assert diff["manifest_added"] == ["test.new"]
    assert diff["manifest_removed"] == []
    assert diff["manifest_changed"][0]["action"] == "test.echo"
    assert diff["manifest_changed"][0]["from"]["status"] == "ok"
    assert diff["manifest_changed"][0]["to"]["status"] == "drift"
    assert diff["action_catalog_added"] == ["test.new"]
    assert diff["action_catalog_removed"] == ["test.echo"]
    api_diff = client.get(
        "/api/v1/machines/host-diff/inventory/diff", headers=headers
    ).json()
    assert api_diff["changes"]["scripts_added"] == ["/home/ops/new.sh"]
    history = client.get(
        "/api/v1/machines/host-diff/inventory/history", headers=headers
    ).json()
    summary = history["items"][0]["details"]["inventory_changes"]
    assert summary == {
        "available": True,
        "first_report": False,
        "changed": True,
        "scripts_added": 1,
        "scripts_removed": 0,
        "scripts_status_changed": 1,
        "scripts_metadata_changed": 1,
        "manifest_added": 1,
        "manifest_removed": 0,
        "manifest_changed": 1,
        "action_catalog_added": 1,
        "action_catalog_removed": 1,
        "action_catalog_changed": 0,
        "counts_changes": 5,
        "runtime_ok_changed": True,
        "masked_scan_ok_changed": True,
    }
    assert "/home/ops" not in json.dumps(history["items"][0]["details"])


def test_inventory_diff_detects_script_manifest_and_catalog_metadata(client):
    headers = _bearer(TEST_API_TOKEN)
    assert client.post(
        "/api/v1/machines",
        json={
            "machine_id": "host-meta",
            "address": "meta.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    ).status_code == 200
    base_catalog = {
        "name": "test.echo",
        "description": "old description",
        "timeout_seconds": 7.0,
        "retry_policy": {
            "max_attempts": 1,
            "backoff_seconds": 0,
            "decided_by": "stackstorm",
        },
        "idempotency_key": None,
        "health_check": False,
        "risk_level": "low",
        "requires_human": False,
        "auto_execute": True,
        "read_only": False,
        "deduplicate": True,
        "targets": None,
        "category": "test",
        "source_script": "scripts/old.sh",
        "schema": {"type": "object"},
        "machine_id": "host-meta",
        "manifest_reference": "scripts/old.sh",
    }
    first = _report("host-meta", scanned=1, managed=0, with_gap=False)
    first["scripts"] = [
        {
            "path": "/home/ops/old.sh",
            "status": "ignored",
            "policy_category": "third_party_tools",
            "policy_reason": "vendor tool",
            "sha256": "a" * 64,
            "duplicate_count": 1,
            "executable": True,
        }
    ]
    first["manifest_scripts"] = [
        {
            "action": "test.echo",
            "path": "/home/ops/old.sh",
            "reference": "scripts/old.sh",
            "source": "meta-test",
            "category": "test",
            "status": "ok",
            "expected_sha256": "a" * 64,
            "actual_sha256": "a" * 64,
        }
    ]
    first["action_catalog"] = [base_catalog]
    second = _report("host-meta", scanned=1, managed=0, with_gap=False)
    second["scripts"] = [
        {
            "path": "/home/ops/old.sh",
            "status": "ignored",
            "policy_category": "runtime_drift",
            "policy_reason": "installed copy differs",
            "sha256": "b" * 64,
            "duplicate_count": 2,
            "executable": False,
        }
    ]
    second["manifest_scripts"] = [
        {
            "action": "test.echo",
            "path": "/home/ops/old.sh",
            "reference": "scripts/old.sh",
            "source": "meta-test-v2",
            "category": "host-maintenance",
            "status": "ok",
            "expected_sha256": "b" * 64,
            "actual_sha256": "b" * 64,
        }
    ]
    second["action_catalog"] = [
        {
            **base_catalog,
            "description": "new description",
            "risk_level": "high",
            "requires_human": True,
            "auto_execute": False,
            "schema": {"type": "object", "required": ["message"]},
            "manifest_reference": "scripts/new.sh",
        }
    ]
    _upload(client, "host-meta", first, headers)
    uploaded = _upload(client, "host-meta", second, headers)
    diff = uploaded["inventory_changes"]
    assert diff["changed"] is True
    assert diff["scripts_status_changed"] == []
    assert diff["scripts_metadata_changed"] == [
        {
            "path": "/home/ops/old.sh",
            "fields": [
                "policy_category",
                "policy_reason",
                "sha256",
                "duplicate_count",
                "executable",
            ],
            "from": {
                "policy_category": "third_party_tools",
                "policy_reason": "vendor tool",
                "sha256": "a" * 64,
                "duplicate_count": 1,
                "executable": True,
            },
            "to": {
                "policy_category": "runtime_drift",
                "policy_reason": "installed copy differs",
                "sha256": "b" * 64,
                "duplicate_count": 2,
                "executable": False,
            },
        }
    ]
    assert diff["manifest_changed"] == [
        {
            "action": "test.echo",
            "fields": [
                "expected_sha256",
                "actual_sha256",
                "source",
                "category",
            ],
            "from": {
                "expected_sha256": "a" * 64,
                "actual_sha256": "a" * 64,
                "source": "meta-test",
                "category": "test",
            },
            "to": {
                "expected_sha256": "b" * 64,
                "actual_sha256": "b" * 64,
                "source": "meta-test-v2",
                "category": "host-maintenance",
            },
        }
    ]
    assert diff["action_catalog_changed"] == [
        {
            "name": "test.echo",
            "changed_fields": [
                "auto_execute",
                "description",
                "manifest_reference",
                "requires_human",
                "risk_level",
                "schema",
            ],
        }
    ]
    assert diff["summary"]["scripts_metadata_changed"] == 1
    assert diff["summary"]["manifest_changed"] == 1
    assert diff["summary"]["action_catalog_changed"] == 1
    api_diff = client.get(
        "/api/v1/machines/host-meta/inventory/diff", headers=headers
    ).json()
    assert api_diff["changes"]["scripts_metadata_changed"][0]["path"] == "/home/ops/old.sh"
    assert api_diff["changes"]["action_catalog_changed"][0]["changed_fields"] == [
        "auto_execute",
        "description",
        "manifest_reference",
        "requires_human",
        "risk_level",
        "schema",
    ]
    history = client.get(
        "/api/v1/machines/host-meta/inventory/history", headers=headers
    ).json()
    details = history["items"][0]["details"]
    summary = details["inventory_changes"]
    assert summary["scripts_metadata_changed"] == 1
    assert summary["manifest_changed"] == 1
    assert summary["action_catalog_changed"] == 1
    rendered = json.dumps(details)
    assert "/home/ops/old.sh" not in rendered
    assert "third_party_tools" not in rendered
    assert '"schema"' not in rendered


def test_snapshot_retention_keeps_latest_versions(client, monkeypatch):
    import aiops.machines as machines_module

    monkeypatch.setattr(machines_module, "SNAPSHOT_RETENTION", 2)
    headers = _bearer(TEST_API_TOKEN)
    assert client.post(
        "/api/v1/machines",
        json={
            "machine_id": "host-retain",
            "address": "retain.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    ).status_code == 200
    ids = []
    for scanned in (1, 2, 3):
        uploaded = _upload(
            client,
            "host-retain",
            _report("host-retain", scanned=scanned, managed=scanned, with_gap=False),
            headers,
        )
        ids.append(uploaded["snapshot_id"])
    listing = client.get(
        "/api/v1/machines/host-retain/inventory/snapshots", headers=headers
    ).json()
    assert listing["total"] == 2
    assert [item["snapshot_id"] for item in listing["items"]] == [ids[2], ids[1]]
    assert [item["counts"]["scanned"] for item in listing["items"]] == [3, 2]
    diff = client.get(
        "/api/v1/machines/host-retain/inventory/diff", headers=headers
    ).json()
    assert diff["available"] is True
    assert diff["from_snapshot_id"] == ids[1]
    assert diff["to_snapshot_id"] == ids[2]
    count_map = {
        item["key"]: (item["from"], item["to"])
        for item in diff["changes"]["counts_changes"]
    }
    assert count_map["scanned"] == (2, 3)
