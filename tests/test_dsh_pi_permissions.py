from __future__ import annotations

from conftest import create_incident


def test_dsh_pi_permission_mode_switch_and_event(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-dsh-pi-mode"
    )["incident_id"]
    current = client.get(f"/api/v1/incidents/{incident_id}", headers=auth_headers)
    assert current.status_code == 200, current.text
    assert current.json()["dsh_pi_permission_mode"] == "workspace-write"

    changed = client.patch(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-mode",
        json={"permission_mode": "read-only"},
        headers=auth_headers,
    )
    assert changed.status_code == 200, changed.text
    body = changed.json()
    assert body["dsh_pi_permission_mode"] == "read-only"
    assert body["idempotent"] is False
    assert body["event"]["event_type"] == "dsh_pi_permission_mode_changed"

    same = client.patch(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-mode",
        json={"permission_mode": "read-only"},
        headers=auth_headers,
    )
    assert same.status_code == 200, same.text
    assert same.json()["idempotent"] is True

    timeline = client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=auth_headers
    ).json()["events"]
    assert [event["event_type"] for event in timeline].count(
        "dsh_pi_permission_mode_changed"
    ) == 1

    invalid = client.patch(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-mode",
        json={"permission_mode": "unsafe"},
        headers=auth_headers,
    )
    assert invalid.status_code == 422


def test_dsh_pi_permission_request_create_paginate_and_decide(client, auth_headers):
    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-dsh-pi-permission"
    )["incident_id"]
    first = client.post(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests",
        json={
            "request_id": "perm-1",
            "session_id": "session-1",
            "tool_name": "bash",
            "call_id": "call-1",
            "reason": "run diagnostic command",
            "ttl_seconds": 600,
        },
        headers=auth_headers,
    )
    assert first.status_code == 200, first.text
    first_body = first.json()
    assert first_body["request_id"] == "perm-1"
    assert first_body["status"] == "pending"
    assert first_body["tool_name"] == "bash"
    assert first_body["idempotent"] is False

    duplicate = client.post(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests",
        json={"request_id": "perm-1", "tool_name": "bash"},
        headers=auth_headers,
    )
    assert duplicate.status_code == 200, duplicate.text
    assert duplicate.json()["idempotent"] is True

    second = client.post(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests",
        json={
            "request_id": "perm-2",
            "tool_name": "write_file",
            "reason": "write output",
        },
        headers=auth_headers,
    )
    assert second.status_code == 200, second.text

    listing = client.get(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests",
        params={"limit": 1, "offset": 0},
        headers=auth_headers,
    )
    assert listing.status_code == 200, listing.text
    page = listing.json()
    assert page["total"] == 2
    assert page["limit"] == 1 and page["offset"] == 0
    assert page["items"][0]["request_id"] == "perm-2"
    next_page = client.get(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests",
        params={"limit": 1, "offset": 1},
        headers=auth_headers,
    ).json()
    assert next_page["items"][0]["request_id"] == "perm-1"

    detail = client.get(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests/perm-1",
        headers=auth_headers,
    )
    assert detail.status_code == 200, detail.text
    assert detail.json()["request_id"] == "perm-1"

    approved = client.post(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests/perm-1/decision",
        json={"decision": "approved"},
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["operator"] == "service"
    assert approved.json()["decided_at"]
    assert approved.json()["event"]["event_type"] == "dsh_pi_permission_decided"

    conflict = client.post(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests/perm-1/decision",
        json={"decision": "rejected"},
        headers=auth_headers,
    )
    assert conflict.status_code == 409
    assert conflict.json()["code"] == "CONFLICT"

    rejected = client.post(
        f"/api/v1/incidents/{incident_id}/dsh-pi/permission-requests/perm-2/decision",
        json={"decision": "rejected"},
        headers=auth_headers,
    )
    assert rejected.status_code == 200, rejected.text
    assert rejected.json()["status"] == "rejected"

    timeline = client.get(
        f"/api/v1/incidents/{incident_id}/timeline", headers=auth_headers
    ).json()["events"]
    event_types = [event["event_type"] for event in timeline]
    assert event_types.count("dsh_pi_permission_requested") == 2
    assert event_types.count("dsh_pi_permission_decided") == 2
