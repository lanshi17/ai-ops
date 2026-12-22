from __future__ import annotations

import json

from conftest import TEST_API_TOKEN


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _report(machine_id: str, *, scanned: int, managed: int, with_gap: bool):
    generated_at = "2026-12-22T14:20:00Z" if with_gap else "2026-12-22T14:25:00Z"
    runtime = {
        "schema_version": 1,
        "generated_at": generated_at,
        "inventory": f"machine:{machine_id}",
        "references_count": 1 if with_gap else 0,
        "classification_counts": {"missing_path": 1} if with_gap else {},
        "uncovered_references": (
            [
                {
                    "source_type": "systemd",
                    "unit": "/etc/systemd/system/gap.service",
                    "directive": "ExecStart",
                    "script_path_candidate": "/home/ops/private-gap.sh",
                    "inventory_classification": "missing_path",
                }
            ]
            if with_gap
            else []
        ),
        "references": [],
        "ok": not with_gap,
    }
    secret_scan = {
        "schema_version": 1,
        "generated_at": generated_at,
        "scanned_files": scanned,
        "findings_count": 1 if with_gap else 0,
        "findings": (
            [
                {
                    "path": "/home/ops/secret-holder.sh",
                    "line": 2,
                    "kind": "sensitive_assignment",
                    "key": "api_token",
                    "severity": "high",
                    "fingerprint": "secret-scan-" + "a" * 24,
                }
            ]
            if with_gap
            else []
        ),
        "unreadable": [],
        "counts_by_severity": {"high": 1} if with_gap else {},
        "counts_by_kind": {"sensitive_assignment": 1} if with_gap else {},
        "ok": not with_gap,
    }
    catalog = (
        [
            {
                "name": "test.echo",
                "description": "echo",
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
                "read_only": True,
                "deduplicate": False,
                "targets": None,
                "category": "test",
                "source_script": "scripts/echo.sh",
                "schema": {"type": "object"},
                "machine_id": machine_id,
                "manifest_reference": "scripts/echo.sh",
            }
        ]
        if with_gap
        else []
    )
    return {
        "schema_version": 1,
        "machine_id": machine_id,
        "generated_at": generated_at,
        "manifest": None,
        "policy": None,
        "policy_rule_count": 0,
        "roots": [],
        "counts": {
            "scanned": scanned,
            "managed": managed,
            "ignored": scanned - managed,
            "duplicate": 0,
            "unmanaged": 1 if with_gap else 0,
            "unreadable": 1 if with_gap else 0,
            "duplicate_groups": 1 if with_gap else 0,
            "unreviewed_duplicate_groups": 0,
        },
        "policy_categories": {},
        "unreadable_policy_categories": {"root_owned_dependency": 1} if with_gap else {},
        "manifest_scripts": [],
        "duplicate_groups": [],
        "action_catalog": catalog,
        "action_catalog_error": None,
        "scripts": [],
        "unreadable": (
            [
                {
                    "path": "/usr/local/bin/send_sms.py",
                    "error": "PermissionError",
                    "policy_category": "root_owned_dependency",
                    "policy_reason": "root-owned dependency",
                }
            ]
            if with_gap
            else []
        ),
        "ok": not with_gap,
        "inventory_ok": True,
        "runtime_ok": not with_gap,
        "runtime_bindings": runtime,
        "secret_ok": not with_gap,
        "secret_scan": secret_scan,
    }


def test_inventory_history_tracks_uploads_and_redacts_details(client):
    headers = _bearer(TEST_API_TOKEN)
    created = client.post(
        "/api/v1/machines",
        json={
            "machine_id": "host-history",
            "address": "history.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    )
    assert created.status_code == 200, created.text
    first = client.post(
        "/api/v1/machines/host-history/inventory",
        json=_report("host-history", scanned=2, managed=1, with_gap=True),
        headers=headers,
    )
    assert first.status_code == 200, first.text
    first_snapshot = first.json()["snapshot_id"]
    second = client.post(
        "/api/v1/machines/host-history/inventory",
        json=_report("host-history", scanned=3, managed=2, with_gap=False),
        headers=headers,
    )
    assert second.status_code == 200, second.text
    second_snapshot = second.json()["snapshot_id"]
    history = client.get(
        "/api/v1/machines/host-history/inventory/history", headers=headers
    )
    assert history.status_code == 200, history.text
    body = history.json()
    assert body["machine_id"] == "host-history"
    assert body["total"] == 2
    assert body["limit"] == 50 and body["offset"] == 0
    assert len(body["items"]) == 2 and len(body["events"]) == 2
    newest, older = body["items"]
    assert newest["id"] > older["id"]
    assert newest["action"] == "machine_inventory_reported"
    assert newest["resource_type"] == "machine"
    assert newest["resource_id"] == "host-history"
    assert newest["actor"]
    assert newest["details"]["counts"]["scanned"] == 3
    assert newest["details"]["counts"]["managed"] == 2
    assert newest["details"]["counts"]["unmanaged"] == 0
    assert newest["details"]["runtime_ok"] is True
    assert newest["details"]["runtime_uncovered_count"] == 0
    assert newest["details"]["masked_scan_ok"] is True
    assert newest["details"]["masked_findings_count"] == 0
    assert newest["details"]["action_catalog_count"] == 0
    assert newest["details"]["unreadable_count"] == 0
    assert newest["details"]["snapshot_id"] == second_snapshot
    assert older["details"]["counts"]["scanned"] == 2
    assert older["details"]["counts"]["unmanaged"] == 1
    assert older["details"]["runtime_ok"] is False
    assert older["details"]["runtime_uncovered_count"] == 1
    assert older["details"]["masked_scan_ok"] is False
    assert older["details"]["masked_findings_count"] == 1
    assert older["details"]["masked_unreadable_count"] == 0
    assert older["details"]["unreadable_count"] == 1
    assert older["details"]["unreadable_policy_categories"] == {
        "root_owned_dependency": 1
    }
    assert older["details"]["action_catalog_count"] == 1
    assert older["details"]["duplicate_groups"] == 1
    assert older["details"]["unreviewed_duplicate_groups"] == 0
    assert older["details"]["inventory_ok"] is True
    assert older["details"]["ok"] is False
    assert older["details"]["snapshot_id"] == first_snapshot
    rendered = json.dumps(body)
    assert "/home/ops" not in rendered
    assert "/usr/local/bin" not in rendered
    assert "fingerprint" not in rendered and "argv" not in rendered and '"value"' not in rendered

    paged = client.get(
        "/api/v1/machines/host-history/inventory/history",
        params={"limit": 1, "offset": 1},
        headers=headers,
    )
    assert paged.status_code == 200
    assert paged.json()["total"] == 2
    assert paged.json()["limit"] == 1 and paged.json()["offset"] == 1
    assert paged.json()["items"][0]["details"]["counts"]["scanned"] == 2
    assert client.get(
        "/api/v1/machines/host-history/inventory/history",
        params={"limit": 0},
        headers=headers,
    ).status_code == 422
    assert client.get(
        "/api/v1/machines/missing-history/inventory/history",
        headers=headers,
    ).status_code == 404

    viewer = client.post(
        "/api/v1/users",
        json={
            "username": "history-viewer",
            "role": "viewer",
            "machine_scope": ["host-history"],
        },
        headers=headers,
    )
    assert viewer.status_code == 200, viewer.text
    token = client.post(
        f"/api/v1/users/{viewer.json()['user_id']}/tokens",
        json={"label": "history"},
        headers=headers,
    ).json()["token"]
    viewer_headers = _bearer(token)
    scoped_history = client.get(
        "/api/v1/machines/host-history/inventory/history",
        headers=viewer_headers,
    )
    assert scoped_history.status_code == 200
    assert scoped_history.json()["total"] == 2
    other = client.post(
        "/api/v1/machines",
        json={
            "machine_id": "host-other",
            "address": "other-history.example.invalid",
            "transport": "ssh",
        },
        headers=headers,
    )
    assert other.status_code == 200
    forbidden = client.get(
        "/api/v1/machines/host-other/inventory/history",
        headers=viewer_headers,
    )
    assert forbidden.status_code == 403
    assert forbidden.json()["code"] == "FORBIDDEN"
