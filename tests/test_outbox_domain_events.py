from __future__ import annotations

from sqlalchemy import select

from aiops.infrastructure.persistence.models import OutboxEvent
from conftest import create_incident, transition


def _register_machine(client, headers, machine_id: str) -> None:
    response = client.post(
        "/api/v1/machines",
        json={
            "machine_id": machine_id,
            "name": machine_id,
            "address": "127.0.0.1",
            "transport": "local",
        },
        headers=headers,
    )
    assert response.status_code in {200, 201}, response.text


def test_incident_and_approval_lifecycle_emit_domain_outbox_events(
    app, client, auth_headers
):
    machine_id = "node-outbox-domain"
    _register_machine(client, auth_headers, machine_id)
    incident = create_incident(
        client,
        auth_headers,
        service="payments",
        target=machine_id,
        fingerprint="fp-outbox-domain-1",
    )
    incident_id = incident["incident_id"]
    transition(client, auth_headers, incident_id, "REMEDIATING", request_id="outbox-t1")
    transition(client, auth_headers, incident_id, "AI_ANALYZING", request_id="outbox-t2")
    transition(
        client,
        auth_headers,
        incident_id,
        "AWAITING_HUMAN",
        approval_id="apr-outbox-domain",
        proposed_action="service.restart",
        approved_params={"service": "payments"},
        request_id="outbox-t3",
    )
    approved = client.post(
        f"/api/v1/incidents/{incident_id}/approve",
        json={
            "approval_id": "apr-outbox-domain",
            "approved_action": "service.restart",
            "approved_params": {"service": "payments"},
            "operator": "oncall-a",
        },
        headers=auth_headers,
    )
    assert approved.status_code == 200, approved.text

    session = app.state.session_factory()
    try:
        rows = session.scalars(select(OutboxEvent).order_by(OutboxEvent.id)).all()
    finally:
        session.close()
    by_type: dict[str, list[OutboxEvent]] = {}
    for row in rows:
        by_type.setdefault(row.event_type, []).append(row)
    assert [row.aggregate_id for row in by_type["ApprovalRequested"]] == [
        "apr-outbox-domain"
    ]
    assert by_type["ApprovalRequested"][0].payload["incident_id"] == incident_id
    assert by_type["ApprovalRequested"][0].payload["approved_action"] == "service.restart"
    assert [
        row.payload["decision"]
        for row in by_type["ApprovalDecided"]
    ] == ["approved"]
    transitions = by_type["IncidentTransitioned"]
    assert {row.aggregate_type for row in transitions} == {"Incident"}
    assert all(row.aggregate_id == incident_id for row in transitions)
    assert {row.payload["to_status"] for row in transitions} >= {
        "REMEDIATING",
        "AI_ANALYZING",
        "AWAITING_HUMAN",
    }
    assert "JobQueued" in by_type
