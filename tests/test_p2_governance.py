from __future__ import annotations

from datetime import timedelta

from fastapi.testclient import TestClient

from aiops.metrics import Metrics
from aiops.security import isoformat_z, utcnow

from conftest import TEST_API_TOKEN, create_incident


def _headers(token: str = TEST_API_TOKEN) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def test_metrics_histogram_buckets_and_labels():
    metrics = Metrics()
    metrics.observe(
        "aiops_test_seconds",
        0.3,
        buckets=(0.1, 0.5, 1.0),
    )
    metrics.observe(
        "aiops_test_seconds",
        2.0,
        buckets=(0.1, 0.5, 1.0),
    )
    rendered = metrics.render()
    assert "# TYPE aiops_test_seconds histogram" in rendered
    assert 'aiops_test_seconds_bucket{le="0.1"} 0' in rendered
    assert 'aiops_test_seconds_bucket{le="0.5"} 1' in rendered
    assert 'aiops_test_seconds_bucket{le="1"} 1' in rendered
    assert 'aiops_test_seconds_bucket{le="+Inf"} 2' in rendered
    assert "aiops_test_seconds_sum 2.3" in rendered
    assert "aiops_test_seconds_count 2" in rendered


def test_knowledge_entry_approval_and_postmortem_draft(
    client: TestClient, auth_headers: dict[str, str]
):
    created = client.post(
        "/api/v1/knowledge",
        json={
            "kind": "runbook",
            "title": "HighErrorRate restart runbook",
            "service": "payments",
            "alert_name": "HighErrorRate",
            "action": "service.restart",
            "summary": "Inspect upstream, restart service, verify health",
            "content": {"steps": ["check logs", "restart", "health check"]},
        },
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    entry = created.json()
    assert entry["status"] == "draft"
    entry_id = entry["entry_id"]
    approved = client.post(
        f"/api/v1/knowledge/{entry_id}/approve", headers=auth_headers
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["approved_by"] == "service"
    listing = client.get(
        "/api/v1/knowledge",
        params={
            "service": "payments",
            "alert_name": "HighErrorRate",
            "status": "approved",
        },
        headers=auth_headers,
    )
    assert listing.status_code == 200, listing.text
    assert listing.json()["total"] == 1
    assert listing.json()["items"][0]["entry_id"] == entry_id

    incident_id = create_incident(
        client, auth_headers, fingerprint="fp-postmortem-1"
    )["incident_id"]
    closed = client.post(
        f"/api/v1/incidents/{incident_id}/resolve",
        json={
            "request_id": "close-postmortem-1",
            "operator": "oncall-a",
            "manual_close": True,
            "resolution": "manual fix applied",
        },
        headers=auth_headers,
    )
    assert closed.status_code == 200, closed.text
    postmortem = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem", headers=auth_headers
    )
    assert postmortem.status_code == 201, postmortem.text
    draft = postmortem.json()
    assert draft["kind"] == "postmortem"
    assert draft["status"] == "draft"
    assert draft["source_incident_id"] == incident_id
    assert draft["content"]["incident_id"] == incident_id
    assert draft["content"]["resolution"]["manual_close"] is True
    assert draft["content"]["timeline"]
    repeat = client.post(
        f"/api/v1/incidents/{incident_id}/postmortem", headers=auth_headers
    )
    assert repeat.status_code == 200
    assert repeat.json()["idempotent"] is True
    assert repeat.json()["entry_id"] == draft["entry_id"]


def test_secret_references_and_break_glass_two_person_audit(
    client: TestClient, auth_headers: dict[str, str]
):
    secret = client.post(
        "/api/v1/secrets/references",
        json={
            "name": "AIOPS_DEPLOY_TOKEN",
            "backend": "vault",
            "owner": "platform",
            "description": "deploy token metadata only",
            "rotation_due_at": isoformat_z(utcnow() + timedelta(days=30)),
        },
        headers=auth_headers,
    )
    assert secret.status_code == 201, secret.text
    ref = secret.json()
    assert ref["value_stored"] is False
    duplicate = client.post(
        "/api/v1/secrets/references",
        json={"name": "AIOPS_DEPLOY_TOKEN", "backend": "env"},
        headers=auth_headers,
    )
    assert duplicate.status_code == 409
    listing = client.get("/api/v1/secrets/references", headers=auth_headers)
    assert listing.status_code == 200, listing.text
    assert listing.json()["total"] == 1
    deactivated = client.delete(
        f"/api/v1/secrets/references/{ref['ref_id']}", headers=auth_headers
    )
    assert deactivated.status_code == 200
    assert deactivated.json()["active"] is False

    # Create a second admin principal for two-person break-glass approval.
    user = client.post(
        "/api/v1/users",
        json={"username": "approver", "display_name": "Approver", "role": "admin"},
        headers=auth_headers,
    )
    assert user.status_code in {200, 201}, user.text
    user_id = user.json()["user_id"]
    token_response = client.post(
        f"/api/v1/users/{user_id}/tokens",
        json={"label": "approver"},
        headers=auth_headers,
    )
    assert token_response.status_code in {200, 201}, token_response.text
    approver_token = token_response.json()["token"]
    approver_headers = _headers(approver_token)

    expires = isoformat_z(utcnow() + timedelta(minutes=15))
    request = client.post(
        "/api/v1/break-glass",
        json={
            "action": "service.restart",
            "justification": "production outage mitigation",
            "expires_at": expires,
        },
        headers=auth_headers,
    )
    assert request.status_code == 201, request.text
    grant = request.json()
    assert grant["status"] == "pending"
    self_approval = client.post(
        f"/api/v1/break-glass/{grant['grant_id']}/approve", headers=auth_headers
    )
    assert self_approval.status_code == 403, self_approval.text
    approved = client.post(
        f"/api/v1/break-glass/{grant['grant_id']}/approve",
        headers=approver_headers,
    )
    assert approved.status_code == 200, approved.text
    assert approved.json()["status"] == "approved"
    assert approved.json()["approved_by"] == "approver"
    used = client.post(
        f"/api/v1/break-glass/{grant['grant_id']}/use", headers=auth_headers
    )
    assert used.status_code == 200, used.text
    assert used.json()["status"] == "used"
    grants = client.get(
        "/api/v1/break-glass",
        params={"status": "used"},
        headers=auth_headers,
    )
    assert grants.json()["total"] == 1

    audit = client.get(
        "/api/v1/audit/platform",
        params={"resource_type": "break_glass", "resource_id": grant["grant_id"]},
        headers=auth_headers,
    )
    assert audit.status_code == 200, audit.text
    actions = [item["action"] for item in audit.json()["items"]]
    assert "break_glass_requested" in actions
    assert "break_glass_approved" in actions
    assert "break_glass_used" in actions
