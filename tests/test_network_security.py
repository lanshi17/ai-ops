from __future__ import annotations

from datetime import timedelta
from typing import Any

from fastapi.testclient import TestClient
from sqlalchemy import select

from aiops.infrastructure.persistence.models import NetworkBlockRule
from aiops.infrastructure.security import isoformat_z, utcnow
from conftest import TEST_API_TOKEN, TEST_WEBHOOK_TOKEN


def _headers(token: str = TEST_API_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _webhook_headers() -> dict[str, str]:
    header_name = "X-AIOPS-Webhook-" + "Token"
    return {header_name: TEST_WEBHOOK_TOKEN}


def _register(client: TestClient, machine_id: str, headers: dict[str, str] | None = None) -> None:
    response = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "name": machine_id,
            "address": f"{machine_id}.example.invalid",
            "transport": "ssh",
        },
        headers=headers or _headers(),
    )
    assert response.status_code == 200, response.text


def _create_user(
    client: TestClient,
    headers: dict[str, str],
    username: str,
    role: str,
    scope: list[str] | None = None,
) -> dict[str, str]:
    payload: dict[str, Any] = {"username": username, "role": role}
    if scope is not None:
        payload["machine_scope"] = scope
    created = client.post("/api/v1/users", json=payload, headers=headers)
    assert created.status_code == 200, created.text
    user_id = created.json()["user_id"]
    issued = client.post(
        f"/api/v1/users/{user_id}/tokens",
        json={"label": "network-security-test"},
        headers=headers,
    )
    assert issued.status_code == 200, issued.text
    return _headers(issued.json()["token"])


def _inventory_report(
    machine_id: str,
    *,
    ports: list[Any] | None = None,
    services: list[Any] | None = None,
    certificates: list[Any] | None = None,
    firewall_rules: list[Any] | None = None,
    firewall_key: str = "firewall_rules",
) -> dict[str, Any]:
    report: dict[str, Any] = {
        "schema_version": 1,
        "machine_id": machine_id,
        "generated_at": "2026-12-27T08:00:00Z",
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
        "runtime_ok": None,
        "runtime_bindings": None,
        "secret_ok": None,
        "secret_scan": None,
        "services": services or [],
        "listening_ports": ports or [],
        "containers": [],
        "certificates": certificates or [],
        "dependencies": [],
    }
    report[firewall_key] = firewall_rules or []
    return report


def _manual_event(**overrides: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "sensor": "manual",
        "event_type": "port_scan",
        "severity": "medium",
        "src_ip": "203.0.113.10",
        "dst_ip": "10.0.0.5",
        "dst_port": 22,
        "protocol": "tcp",
        "action": "detected",
    }
    payload.update(overrides)
    return payload


def test_network_security_ingestion_dedup_incident_and_validation(
    client: TestClient, auth_headers: dict[str, str]
):
    _register(client, "edge-1")

    anonymous = client.post(
        "/api/v1/webhooks/network-security",
        json={
            "schema_version": 1,
            "sensor": "waf",
            "events": [{"event_type": "probe", "severity": "low"}],
        },
    )
    assert anonymous.status_code == 401
    invalid_json = client.post(
        "/api/v1/webhooks/network-security",
        content="{not-json",
        headers={**_webhook_headers(), "Content-Type": "application/json"},
    )
    assert invalid_json.status_code == 400
    assert invalid_json.json()["code"] == "WEBHOOK_INVALID"
    unknown_field = client.post(
        "/api/v1/webhooks/network-security",
        json={
            "schema_version": 1,
            "sensor": "waf",
            "events": [],
            "unexpected": True,
        },
        headers=_webhook_headers(),
    )
    assert unknown_field.status_code == 400
    assert unknown_field.json()["code"] == "WEBHOOK_INVALID"
    invalid_event = client.post(
        "/api/v1/webhooks/network-security",
        json={
            "schema_version": 1,
            "sensor": "waf",
            "events": [
                {
                    "event_type": "probe",
                    "severity": "high",
                    "src_ip": "999.1.1.1",
                }
            ],
        },
        headers=_webhook_headers(),
    )
    assert invalid_event.status_code == 400
    assert invalid_event.json()["code"] == "WEBHOOK_INVALID"

    payload = {
        "schema_version": 1,
        "sensor": "firewall",
        "events": [
            {
                "external_id": "evt-1",
                "event_type": "port_scan",
                "severity": "high",
                "src_ip": "203.0.113.10",
                "dst_ip": "10.0.0.5",
                "dst_port": 6379,
                "protocol": "tcp",
                "action": "blocked",
                "machine_id": "edge-1",
                "rule_id": "rule-1",
                "occurred_at": "2026-12-27T08:00:00Z",
                "details": {"password": "s3cr3t"},
            },
            {
                "external_id": "evt-2",
                "event_type": "brute_force",
                "severity": "medium",
                "src_ip": "198.51.100.7",
                "dst_port": 22,
                "occurred_at": "2026-12-27T08:01:00Z",
            },
        ],
    }
    created = client.post(
        "/api/v1/webhooks/network-security",
        json=payload,
        headers=_webhook_headers(),
    )
    assert created.status_code == 201, created.text
    assert "s3cr3t" not in created.text
    body = created.json()
    assert body["source"] == "network-security"
    assert body["normalized"] == 2
    assert body["created"] == 2
    assert body["deduplicated"] == 0
    assert body["incidents_created"] == 1
    first_event = body["events"][0]
    second_event = body["events"][1]
    assert first_event["created"] is True
    assert first_event["duplicate"] is False
    assert first_event["event"]["source"] == "webhook"
    assert first_event["event"]["details"]["password"] == "[REDACTED]"
    assert first_event["event"]["occurrences"] == 1
    incident_id = first_event["incident_id"]
    assert incident_id and first_event["incident_created"] is True
    assert second_event["incident_id"] is None
    assert second_event["incident_created"] is False

    incident = client.get(f"/api/v1/incidents/{incident_id}", headers=auth_headers)
    assert incident.status_code == 200, incident.text
    incident_body = incident.json()
    assert incident_body["source"] == "network-security"
    assert incident_body["machine_id"] == "edge-1"
    assert incident_body["severity"] == "high"
    assert incident_body["alert"]["event_id"] == first_event["event"]["event_id"]
    assert incident_body["alert"]["labels"]["src_ip"] == "203.0.113.10"

    duplicate = client.post(
        "/api/v1/webhooks/network-security",
        json=payload,
        headers=_webhook_headers(),
    )
    assert duplicate.status_code == 200, duplicate.text
    duplicate_body = duplicate.json()
    assert duplicate_body["created"] == 0
    assert duplicate_body["deduplicated"] == 2
    assert duplicate_body["incidents_created"] == 0
    assert duplicate_body["events"][0]["duplicate"] is True
    assert duplicate_body["events"][0]["event"]["occurrences"] == 2
    assert duplicate_body["events"][0]["event"]["event_id"] == first_event["event"]["event_id"]
    assert duplicate_body["events"][0]["incident_id"] == incident_id
    assert duplicate_body["events"][1]["event"]["occurrences"] == 2

    manual_payload = _manual_event(
        event_type="malware_c2",
        severity="critical",
        src_ip="203.0.113.99",
        dst_port=443,
        machine_id="edge-1",
        external_id="manual-1",
        details={"api_key": "s3cr3t"},
    )
    manual = client.post(
        "/api/v1/network-security/events",
        json=manual_payload,
        headers=auth_headers,
    )
    assert manual.status_code == 201, manual.text
    assert "s3cr3t" not in manual.text
    manual_body = manual.json()
    assert manual_body["created"] is True
    assert manual_body["event"]["source"] == "manual"
    assert manual_body["event"]["details"]["api_key"] == "[REDACTED]"
    assert manual_body["event"]["created_by"] == "service"
    assert manual_body["incident_id"]
    assert manual_body["incident_created"] is True
    manual_duplicate = client.post(
        "/api/v1/network-security/events",
        json=manual_payload,
        headers=auth_headers,
    )
    assert manual_duplicate.status_code == 200
    assert manual_duplicate.json()["duplicate"] is True
    assert manual_duplicate.json()["incident_id"] == manual_body["incident_id"]
    assert manual_duplicate.json()["incident_created"] is False
    assert manual_duplicate.json()["event"]["occurrences"] == 2

    low = client.post(
        "/api/v1/network-security/events",
        json=_manual_event(
            severity="low",
            external_id="manual-low",
            machine_id="edge-1",
        ),
        headers=auth_headers,
    )
    assert low.status_code == 201, low.text
    assert low.json()["incident_id"] is None
    assert low.json()["incident_created"] is False

    incidents = client.get(
        "/api/v1/incidents",
        params={"source": "network-security", "limit": 50},
        headers=auth_headers,
    )
    assert incidents.status_code == 200
    assert incidents.json()["total"] == 2

    invalid_events = [
        (_manual_event(src_ip="not-an-ip"), 422),
        (_manual_event(severity="urgent"), 422),
        (_manual_event(dst_port=70000), 422),
        (_manual_event(unexpected="field"), 422),
        (_manual_event(details={"blob": "x" * 17000}), 422),
        (_manual_event(machine_id="missing-machine"), 404),
    ]
    for payload_item, expected_status in invalid_events:
        response = client.post(
            "/api/v1/network-security/events",
            json=payload_item,
            headers=auth_headers,
        )
        assert response.status_code == expected_status, (payload_item, response.text)
    missing_machine = client.post(
        "/api/v1/network-security/events",
        json=_manual_event(machine_id="missing-machine"),
        headers=auth_headers,
    )
    assert missing_machine.json()["code"] == "MACHINE_NOT_FOUND"


def test_network_security_event_status_scope_and_audit(
    client: TestClient, auth_headers: dict[str, str]
):
    _register(client, "host-a")
    _register(client, "host-b")
    op_headers = _create_user(
        client, auth_headers, "ns-op", "operator", ["host-a"]
    )
    viewer_headers = _create_user(
        client, auth_headers, "ns-viewer", "viewer", ["host-a"]
    )

    without_machine = client.post(
        "/api/v1/network-security/events",
        json=_manual_event(external_id="scope-missing"),
        headers=op_headers,
    )
    assert without_machine.status_code == 403
    assert without_machine.json()["code"] == "FORBIDDEN"
    wrong_machine = client.post(
        "/api/v1/network-security/events",
        json=_manual_event(external_id="scope-wrong", machine_id="host-b"),
        headers=op_headers,
    )
    assert wrong_machine.status_code == 403
    assert wrong_machine.json()["code"] == "FORBIDDEN"

    scoped_event = client.post(
        "/api/v1/network-security/events",
        json=_manual_event(
            external_id="scope-a",
            machine_id="host-a",
            severity="medium",
        ),
        headers=op_headers,
    )
    assert scoped_event.status_code == 201, scoped_event.text
    event_id = scoped_event.json()["event_id"]
    other_event = client.post(
        "/api/v1/network-security/events",
        json=_manual_event(
            external_id="scope-b",
            machine_id="host-b",
            severity="medium",
        ),
        headers=auth_headers,
    )
    assert other_event.status_code == 201, other_event.text
    other_id = other_event.json()["event_id"]

    assert client.get(
        f"/api/v1/network-security/events/{event_id}", headers=viewer_headers
    ).status_code == 200
    forbidden_event = client.get(
        f"/api/v1/network-security/events/{other_id}", headers=viewer_headers
    )
    assert forbidden_event.status_code == 403
    assert forbidden_event.json()["code"] == "FORBIDDEN"
    scoped_list = client.get(
        "/api/v1/network-security/events", headers=viewer_headers
    ).json()
    assert scoped_list["total"] == 1
    assert scoped_list["items"][0]["event_id"] == event_id
    assert client.get(
        "/api/v1/network-security/events",
        params={"machine_id": "host-b"},
        headers=viewer_headers,
    ).status_code == 403

    viewer_update = client.post(
        f"/api/v1/network-security/events/{event_id}/status",
        json={"status": "acknowledged"},
        headers=viewer_headers,
    )
    assert viewer_update.status_code == 403

    ack = client.post(
        f"/api/v1/network-security/events/{event_id}/status",
        json={"status": "acknowledged", "note": "confirming attack source"},
        headers=op_headers,
    )
    assert ack.status_code == 200, ack.text
    assert ack.json()["status"] == "acknowledged"
    assert ack.json()["previous_status"] == "open"
    assert ack.json()["acknowledged_by"] == "ns-op"
    assert ack.json()["status_note"] == "confirming attack source"
    assert ack.json()["idempotent"] is False
    ack_again = client.post(
        f"/api/v1/network-security/events/{event_id}/status",
        json={"status": "acknowledged"},
        headers=op_headers,
    )
    assert ack_again.status_code == 200
    assert ack_again.json()["idempotent"] is True
    invalid_target = client.post(
        f"/api/v1/network-security/events/{event_id}/status",
        json={"status": "open"},
        headers=op_headers,
    )
    assert invalid_target.status_code == 422
    mitigated = client.post(
        f"/api/v1/network-security/events/{event_id}/status",
        json={"status": "mitigated"},
        headers=op_headers,
    )
    assert mitigated.status_code == 200
    closed = client.post(
        f"/api/v1/network-security/events/{event_id}/status",
        json={"status": "closed"},
        headers=op_headers,
    )
    assert closed.status_code == 200
    assert closed.json()["closed_at"] is not None
    terminal = client.post(
        f"/api/v1/network-security/events/{event_id}/status",
        json={"status": "false_positive"},
        headers=op_headers,
    )
    assert terminal.status_code == 409
    assert terminal.json()["code"] == "INVALID_STATE_TRANSITION"

    audit = client.get(
        "/api/v1/audit/platform",
        params={
            "action": "network_security_event_status_changed",
            "resource_type": "network_security_event",
            "resource_id": event_id,
            "limit": 20,
        },
        headers=auth_headers,
    )
    assert audit.status_code == 200, audit.text
    actions = audit.json()["items"]
    assert len(actions) == 3
    transitions = {(item["details"]["from"], item["details"]["to"]) for item in actions}
    assert transitions == {
        ("open", "acknowledged"),
        ("acknowledged", "mitigated"),
        ("mitigated", "closed"),
    }
    assert all(item["actor"] == "ns-op" for item in actions)
    ingest_audit = client.get(
        "/api/v1/audit/platform",
        params={
            "action": "network_security_event_ingested",
            "resource_id": event_id,
        },
        headers=auth_headers,
    )
    assert len(ingest_audit.json()["items"]) == 1


def test_network_security_exposure_findings_firewall_and_drift(
    client: TestClient, auth_headers: dict[str, str]
):
    _register(client, "net-host")
    now = utcnow()
    first_report = _inventory_report(
        "net-host",
        ports=[
            {
                "port": 6379,
                "address": "0.0.0.0",
                "protocol": "tcp",
                "process": "redis",
            },
            {"port": 22, "address": "127.0.0.1", "protocol": "tcp", "process": "sshd"},
            {"port": 443, "address": "0.0.0.0", "protocol": "tcp", "process": "nginx"},
        ],
        services=[{"name": "redis", "version": "7"}],
        certificates=[
            {"name": "api", "expires_at": isoformat_z(now + timedelta(days=10))},
            {"name": "old", "expires_at": isoformat_z(now - timedelta(days=1))},
        ],
        firewall_rules=[
            {
                "name": "allow-any-ssh",
                "action": "allow",
                "source": "0.0.0.0/0",
                "port": 22,
                "protocol": "tcp",
            },
            {
                "name": "allow-all",
                "action": "allow",
                "source": "any",
                "port": "any",
            },
            {
                "name": "deny-all",
                "action": "deny",
                "source": "0.0.0.0/0",
                "port": "any",
            },
            {
                "name": "allow-https",
                "action": "allow",
                "source": "0.0.0.0/0",
                "port": 443,
                "protocol": "tcp",
            },
        ],
    )
    upload_first = client.post(
        "/api/v1/machines/net-host/inventory",
        json=first_report,
        headers=auth_headers,
    )
    assert upload_first.status_code == 200, upload_first.text
    assert upload_first.json()["inventory"]["firewall_rules"][0]["name"] == "allow-any-ssh"

    exposure = client.get(
        "/api/v1/network-security/exposure", headers=auth_headers
    )
    assert exposure.status_code == 200, exposure.text
    exposure_body = exposure.json()
    assert exposure_body["total"] == 1
    item = exposure_body["items"][0]
    assert item["machine_id"] == "net-host"
    assert item["counts"]["listening_ports"] == 3
    assert item["counts"]["services"] == 1
    assert item["counts"]["certificates"] == 2
    assert item["counts"]["firewall_rules"] == 4
    assert item["finding_counts"] == {"total": 5, "high_risk": 4}

    detail = client.get(
        "/api/v1/network-security/exposure/net-host", headers=auth_headers
    )
    assert detail.status_code == 200, detail.text
    detail_body = detail.json()
    assert detail_body["available"] is True
    assert len(detail_body["sections"]["firewall_rules"]) == 4
    assert len(detail_body["findings"]) == 5

    critical = client.get(
        "/api/v1/network-security/findings",
        params={"severity": "critical"},
        headers=auth_headers,
    ).json()
    assert critical["total"] == 3
    allow_all = client.get(
        "/api/v1/network-security/findings",
        params={"kind": "firewall_allow_all"},
        headers=auth_headers,
    ).json()
    assert allow_all["total"] == 1
    assert allow_all["items"][0]["machine_id"] == "net-host"
    paged = client.get(
        "/api/v1/network-security/findings",
        params={"machine_id": "net-host", "limit": 2, "offset": 0},
        headers=auth_headers,
    ).json()
    assert paged["total"] == 5
    assert len(paged["items"]) == 2
    assert paged["items"][0]["severity"] == "critical"
    assert client.get(
        "/api/v1/network-security/findings",
        params={"machine_id": "missing-machine"},
        headers=auth_headers,
    ).status_code == 404

    first_drift = client.get(
        "/api/v1/network-security/machines/net-host/drift",
        headers=auth_headers,
    )
    assert first_drift.status_code == 200, first_drift.text
    assert first_drift.json()["available"] is False
    assert first_drift.json()["drift"] is False

    second_report = _inventory_report(
        "net-host",
        ports=[
            {
                "port": 8081,
                "address": "0.0.0.0",
                "protocol": "tcp",
                "process": "alt-http",
            }
        ],
        services=[{"name": "alt-http", "version": "1"}],
        certificates=[{"name": "api", "expires_at": isoformat_z(now + timedelta(days=60))}],
        firewall_rules=[
            {
                "name": "allow-any-redis",
                "action": "allow",
                "source": "any",
                "port": 6379,
                "protocol": "tcp",
            }
        ],
        firewall_key="network_firewall_rules",
    )
    upload_second = client.post(
        "/api/v1/machines/net-host/inventory",
        json=second_report,
        headers=auth_headers,
    )
    assert upload_second.status_code == 200, upload_second.text
    assert upload_second.json()["inventory"]["network_firewall_rules"][0]["name"] == "allow-any-redis"

    drift = client.get(
        "/api/v1/network-security/machines/net-host/drift",
        headers=auth_headers,
    )
    assert drift.status_code == 200, drift.text
    drift_body = drift.json()
    assert drift_body["available"] is True
    assert drift_body["drift"] is True
    assert drift_body["network_drift"] is True
    sections = drift_body["sections"]
    assert set(sections) == {
        "listening_ports",
        "services",
        "certificates",
        "firewall_rules",
    }
    firewall_drift = sections["firewall_rules"]
    assert firewall_drift["drift"] is True
    assert firewall_drift["added"][0]["name"] == "allow-any-redis"
    assert "allow-all" in {
        item["name"] for item in firewall_drift["removed"]
    }
    assert sections["listening_ports"]["added"][0]["port"] == 8081
    catalog_drift = client.get(
        "/api/v1/catalog/machines/net-host/drift", headers=auth_headers
    ).json()
    assert "firewall_rules" in catalog_drift["sections"]
    assert catalog_drift["sections"]["firewall_rules"]["drift"] is True


def test_network_security_blocklist_validation_approval_expiry_and_audit(
    app, client: TestClient, auth_headers: dict[str, str]
):
    op_headers = _create_user(client, auth_headers, "block-op", "operator")
    viewer_headers = _create_user(client, auth_headers, "block-viewer", "viewer")
    expires_at = isoformat_z(utcnow() + timedelta(days=1))
    created = client.post(
        "/api/v1/network-security/blocklist",
        json={
            "indicator": "203.0.113.10",
            "reason": "repeated port scan",
            "expires_at": expires_at,
        },
        headers=op_headers,
    )
    assert created.status_code == 201, created.text
    rule = created.json()
    rule_id = rule["rule_id"]
    assert rule["indicator"] == "203.0.113.10"
    assert rule["indicator_type"] == "ip"
    assert rule["status"] == "proposed"
    assert rule["effective_status"] == "proposed"
    assert rule["created_by"] == "block-op"
    assert rule["approved_by"] is None
    assert rule["enforcement"] == "requires_registered_action_job"

    assert client.post(
        "/api/v1/network-security/blocklist",
        json={"indicator": "203.0.113.10", "reason": "duplicate"},
        headers=op_headers,
    ).status_code == 409
    assert client.post(
        "/api/v1/network-security/blocklist",
        json={"indicator": "203.0.113.11", "reason": "viewer forbidden"},
        headers=viewer_headers,
    ).status_code == 403
    assert client.post(
        f"/api/v1/network-security/blocklist/{rule_id}/approve",
        headers=op_headers,
    ).status_code == 403
    approved = client.post(
        f"/api/v1/network-security/blocklist/{rule_id}/approve",
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "active"
    assert approved.json()["effective_status"] == "active"
    assert approved.json()["approved_by"] == "service"
    assert approved.json()["approved_at"] is not None
    assert approved.json()["idempotent"] is False
    approved_again = client.post(
        f"/api/v1/network-security/blocklist/{rule_id}/approve",
        headers=auth_headers,
    )
    assert approved_again.status_code == 200
    assert approved_again.json()["idempotent"] is True
    revoked = client.post(
        f"/api/v1/network-security/blocklist/{rule_id}/revoke",
        headers=auth_headers,
    )
    assert revoked.status_code == 200
    assert revoked.json()["status"] == "revoked"
    assert revoked.json()["effective_status"] == "revoked"
    assert revoked.json()["revoked_by"] == "service"
    revoked_again = client.post(
        f"/api/v1/network-security/blocklist/{rule_id}/revoke",
        headers=auth_headers,
    )
    assert revoked_again.status_code == 200
    assert revoked_again.json()["idempotent"] is True
    approve_revoked = client.post(
        f"/api/v1/network-security/blocklist/{rule_id}/approve",
        headers=auth_headers,
    )
    assert approve_revoked.status_code == 409
    assert approve_revoked.json()["code"] == "INVALID_STATE_TRANSITION"

    audit = client.get(
        "/api/v1/audit/platform",
        params={
            "resource_type": "network_block_rule",
            "resource_id": rule_id,
            "limit": 20,
        },
        headers=auth_headers,
    ).json()
    assert {item["action"] for item in audit["items"]} == {
        "network_block_rule_created",
        "network_block_rule_approved",
        "network_block_rule_revoked",
    }
    assert {item["actor"] for item in audit["items"]} == {"block-op", "service"}

    invalid_payloads = [
        ({"indicator": "0.0.0.0/0", "reason": "too broad"}, 422),
        ({"indicator": "not-an-ip", "reason": "invalid"}, 422),
        (
            {
                "indicator": "198.51.100.10",
                "reason": "past expiry",
                "expires_at": isoformat_z(utcnow() - timedelta(minutes=1)),
            },
            422,
        ),
        ({"indicator": "198.51.100.11", "reason": "   "}, 422),
        (
            {
                "indicator": "198.51.100.12",
                "reason": "missing event",
                "source_event_id": "NSE-MISSING",
            },
            404,
        ),
    ]
    for payload_item, expected in invalid_payloads:
        response = client.post(
            "/api/v1/network-security/blocklist",
            json=payload_item,
            headers=op_headers,
        )
        assert response.status_code == expected, (payload_item, response.text)

    recreated = client.post(
        "/api/v1/network-security/blocklist",
        json={"indicator": "203.0.113.10", "reason": "new evidence"},
        headers=op_headers,
    )
    assert recreated.status_code == 201, recreated.text
    assert recreated.json()["rule_id"] != rule_id

    expiring = client.post(
        "/api/v1/network-security/blocklist",
        json={
            "indicator": "198.51.100.0/24",
            "reason": "expiry test",
            "expires_at": isoformat_z(utcnow() + timedelta(hours=1)),
        },
        headers=op_headers,
    )
    assert expiring.status_code == 201, expiring.text
    expiring_id = expiring.json()["rule_id"]
    assert client.post(
        f"/api/v1/network-security/blocklist/{expiring_id}/approve",
        headers=auth_headers,
    ).status_code == 200
    pending_expiring = client.post(
        "/api/v1/network-security/blocklist",
        json={
            "indicator": "192.0.2.0/24",
            "reason": "pending expiry",
            "expires_at": isoformat_z(utcnow() + timedelta(hours=1)),
        },
        headers=op_headers,
    )
    assert pending_expiring.status_code == 201
    pending_id = pending_expiring.json()["rule_id"]
    session = app.state.session_factory()
    try:
        for target_id in (expiring_id, pending_id):
            row = session.scalar(
                select(NetworkBlockRule).where(
                    NetworkBlockRule.rule_id == target_id
                )
            )
            assert row is not None
            row.expires_at = utcnow() - timedelta(seconds=5)
        session.commit()
    finally:
        session.close()
    expired_list = client.get(
        "/api/v1/network-security/blocklist",
        params={"status": "expired"},
        headers=auth_headers,
    ).json()
    expired_ids = {item["rule_id"] for item in expired_list["items"]}
    assert expiring_id in expired_ids
    assert pending_id in expired_ids
    assert all(item["effective_status"] == "expired" for item in expired_list["items"])
    active_list = client.get(
        "/api/v1/network-security/blocklist",
        params={"status": "active"},
        headers=auth_headers,
    ).json()
    assert expiring_id not in {item["rule_id"] for item in active_list["items"]}
    approve_expired = client.post(
        f"/api/v1/network-security/blocklist/{pending_id}/approve",
        headers=auth_headers,
    )
    assert approve_expired.status_code == 409
    assert approve_expired.json()["code"] == "INVALID_STATE_TRANSITION"
    assert client.get(
        "/api/v1/network-security/blocklist",
        params={"status": "invalid"},
        headers=auth_headers,
    ).status_code == 422
    assert client.get(
        f"/api/v1/network-security/blocklist/{expiring_id}",
        headers=auth_headers,
    ).json()["effective_status"] == "expired"
    paginated = client.get(
        "/api/v1/network-security/blocklist",
        params={"limit": 1, "offset": 1},
        headers=auth_headers,
    ).json()
    assert paginated["limit"] == 1 and paginated["offset"] == 1
    assert paginated["total"] >= 3
    assert len(paginated["items"]) == 1


def test_network_security_overview_and_machine_scope(
    client: TestClient, auth_headers: dict[str, str]
):
    empty_overview = client.get(
        "/api/v1/network-security/overview", headers=auth_headers
    )
    assert empty_overview.status_code == 200, empty_overview.text
    assert empty_overview.json()["status"] == "normal"
    assert empty_overview.json()["events"]["total"] == 0

    _register(client, "host-a")
    _register(client, "host-b")
    now = utcnow()
    report_a = _inventory_report(
        "host-a",
        ports=[{"port": 6379, "address": "0.0.0.0", "protocol": "tcp"}],
        certificates=[
            {"name": "expired", "expires_at": isoformat_z(now - timedelta(days=2))}
        ],
    )
    report_b = _inventory_report(
        "host-b",
        firewall_rules=[
            {"name": "allow-all", "action": "allow", "source": "any", "port": "any"}
        ],
    )
    for machine_id, report in (("host-a", report_a), ("host-b", report_b)):
        uploaded = client.post(
            f"/api/v1/machines/{machine_id}/inventory",
            json=report,
            headers=auth_headers,
        )
        assert uploaded.status_code == 200, uploaded.text
    event_a = client.post(
        "/api/v1/network-security/events",
        json=_manual_event(
            external_id="overview-a",
            severity="high",
            machine_id="host-a",
        ),
        headers=auth_headers,
    )
    assert event_a.status_code == 201, event_a.text
    event_b = client.post(
        "/api/v1/network-security/events",
        json=_manual_event(
            external_id="overview-b",
            severity="medium",
            machine_id="host-b",
        ),
        headers=auth_headers,
    )
    assert event_b.status_code == 201, event_b.text
    assert event_a.json()["incident_id"]
    block = client.post(
        "/api/v1/network-security/blocklist",
        json={"indicator": "203.0.113.77", "reason": "overview test"},
        headers=auth_headers,
    )
    assert block.status_code == 201, block.text
    scoped_headers = _create_user(
        client, auth_headers, "scope-viewer", "viewer", ["host-a"]
    )
    scoped_op = _create_user(
        client, auth_headers, "scope-op", "operator", ["host-a"]
    )

    admin_overview = client.get(
        "/api/v1/network-security/overview", headers=auth_headers
    )
    assert admin_overview.status_code == 200, admin_overview.text
    overview = admin_overview.json()
    assert overview["scope"] == {"restricted": False, "machine_ids": None}
    assert overview["status"] == "critical"
    assert overview["events"]["total"] == 2
    assert overview["events"]["active"] == 2
    assert overview["events"]["high_risk_active"] == 1
    assert overview["events"]["by_status"]["open"] == 2
    assert overview["events"]["by_severity"]["high"] == 1
    assert len(overview["events"]["trend"]) == 7
    assert sum(day["count"] for day in overview["events"]["trend"]) == 2
    assert overview["events"]["top_sources"][0] == {
        "label": "203.0.113.10",
        "count": 2,
    }
    assert overview["events"]["top_event_types"][0] == {
        "label": "port_scan",
        "count": 2,
    }
    assert overview["blocklist"]["total"] == 1
    assert overview["blocklist"]["proposed"] == 1
    assert overview["exposure"]["machines_total"] == 2
    assert overview["exposure"]["machines_with_inventory"] == 2
    assert overview["exposure"]["findings_total"] == 3
    assert overview["exposure"]["high_risk_findings"] == 3

    scoped_overview = client.get(
        "/api/v1/network-security/overview", headers=scoped_headers
    )
    assert scoped_overview.status_code == 200, scoped_overview.text
    scoped_body = scoped_overview.json()
    assert scoped_body["scope"] == {
        "restricted": True,
        "machine_ids": ["host-a"],
    }
    assert scoped_body["events"]["total"] == 1
    assert scoped_body["events"]["high_risk_active"] == 1
    assert scoped_body["blocklist"]["total"] == 1
    assert scoped_body["exposure"]["machines_total"] == 1
    assert scoped_body["exposure"]["machines_with_inventory"] == 1
    assert scoped_body["exposure"]["findings_total"] == 2

    scoped_events = client.get(
        "/api/v1/network-security/events",
        params={"limit": 1, "offset": 0},
        headers=scoped_headers,
    ).json()
    assert scoped_events["total"] == 1
    assert scoped_events["limit"] == 1 and scoped_events["offset"] == 0
    assert scoped_events["items"][0]["machine_id"] == "host-a"
    assert client.get(
        "/api/v1/network-security/events",
        params={"severity": "medium"},
        headers=scoped_headers,
    ).json()["total"] == 0
    assert client.get(
        f"/api/v1/network-security/events/{event_b.json()['event_id']}",
        headers=scoped_headers,
    ).status_code == 403
    assert client.post(
        f"/api/v1/network-security/events/{event_b.json()['event_id']}/status",
        json={"status": "acknowledged"},
        headers=scoped_op,
    ).status_code == 403
    assert client.get(
        "/api/v1/network-security/events",
        params={"machine_id": "host-b"},
        headers=scoped_headers,
    ).status_code == 403

    scoped_exposure = client.get(
        "/api/v1/network-security/exposure", headers=scoped_headers
    ).json()
    assert scoped_exposure["total"] == 1
    assert scoped_exposure["items"][0]["machine_id"] == "host-a"
    assert client.get(
        "/api/v1/network-security/exposure/host-a", headers=scoped_headers
    ).status_code == 200
    assert client.get(
        "/api/v1/network-security/exposure/host-b", headers=scoped_headers
    ).status_code == 403
    scoped_findings = client.get(
        "/api/v1/network-security/findings", headers=scoped_headers
    ).json()
    assert scoped_findings["total"] == 2
    assert all(
        item["machine_id"] == "host-a" for item in scoped_findings["items"]
    )
    assert client.get(
        "/api/v1/network-security/findings",
        params={"machine_id": "host-b"},
        headers=scoped_headers,
    ).status_code == 403
    assert client.get(
        "/api/v1/network-security/machines/host-b/drift",
        headers=scoped_headers,
    ).status_code == 403
    scoped_block_source = client.post(
        "/api/v1/network-security/blocklist",
        json={
            "indicator": "203.0.113.88",
            "reason": "outside event",
            "source_event_id": event_b.json()["event_id"],
        },
        headers=scoped_op,
    )
    assert scoped_block_source.status_code == 403
