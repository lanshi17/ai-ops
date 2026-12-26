from __future__ import annotations

from datetime import datetime, timedelta, timezone

from sqlalchemy import select, update

from aiops.application.outbox import OutboxDispatcher, OutboxWorker
from aiops.infrastructure.persistence.models import OutboxEvent
from aiops.infrastructure.persistence.outbox import append_outbox


def test_outbox_dispatch_acknowledges_job_events_once(app, client, auth_headers):
    machine = client.post(
        "/api/v1/machines",
        json={
            "machine_id": "node-outbox-dispatch",
            "name": "node-outbox-dispatch",
            "address": "node-outbox-dispatch.example.invalid",
            "transport": "local",
        },
        headers=auth_headers,
    )
    assert machine.status_code == 200, machine.text
    created = client.post(
        "/api/v1/jobs",
        json={
            "action": "service.status",
            "target": "node-outbox-dispatch",
            "params": {"service": "payments"},
        },
        headers=auth_headers,
    )
    assert created.status_code == 201, created.text
    job_id = created.json()["job_id"]
    claimed = client.post(
        "/api/v1/machines/node-outbox-dispatch/jobs/claim",
        json={},
        headers=auth_headers,
    )
    assert claimed.status_code == 200, claimed.text
    lease_token = claimed.json()["job"]["lease_token"]
    completed = client.post(
        f"/api/v1/jobs/{job_id}/complete",
        json={"lease_token": lease_token, "result": {"healthy": True}, "exit_code": 0},
        headers=auth_headers,
    )
    assert completed.status_code == 200, completed.text

    session = app.state.session_factory()
    try:
        seen: list[str] = []
        dispatcher = OutboxDispatcher(session)
        first = dispatcher.dispatch(lambda event: seen.append(event.event_type))
        assert first["published"] == 3
        assert seen == ["JobQueued", "JobClaimed", "JobCompleted"]
        second = dispatcher.dispatch(lambda event: seen.append(event.event_type))
        assert second["pending"] == 0
        assert second["published"] == 0
        rows = session.scalars(
            select(OutboxEvent).where(OutboxEvent.aggregate_id == job_id)
        ).all()
        assert all(row.published_at is not None for row in rows)
    finally:
        session.close()


def test_outbox_dispatch_isolates_failures_and_retries_pending_rows(app):
    session = app.state.session_factory()
    try:
        append_outbox(
            session,
            event_type="TestFailed",
            aggregate_type="Test",
            aggregate_id="outbox-failure-1",
            payload={"attempt": 1},
        )
        append_outbox(
            session,
            event_type="TestOk",
            aggregate_type="Test",
            aggregate_id="outbox-failure-2",
            payload={"attempt": 1},
        )
        session.commit()
        fail = True
        seen: list[str] = []

        def handler(event: OutboxEvent) -> None:
            seen.append(event.event_type)
            if event.event_type == "TestFailed" and fail:
                raise RuntimeError("synthetic handler failure")

        first = OutboxDispatcher(session).dispatch(handler)
        assert first["pending"] == 2
        assert first["published"] == 1
        assert first["failed"] == 1
        assert first["failures"][0]["event_type"] == "TestFailed"
        assert "synthetic handler failure" in first["failures"][0]["error"]
        assert seen == ["TestFailed", "TestOk"]

        fail = False
        second = OutboxDispatcher(session).dispatch(handler)
        assert second["pending"] == 1
        assert second["published"] == 1
        assert second["failed"] == 0
        assert seen == ["TestFailed", "TestOk", "TestFailed"]
    finally:
        session.close()


def test_outbox_worker_dispatches_pending_and_prunes_old_published(app):
    session = app.state.session_factory()
    try:
        old = append_outbox(
            session,
            event_type="TestOld",
            aggregate_type="Test",
            aggregate_id="outbox-worker-old",
            payload={},
        )
        pending = append_outbox(
            session,
            event_type="TestPending",
            aggregate_type="Test",
            aggregate_id="outbox-worker-pending",
            payload={},
        )
        session.flush()
        session.execute(
            update(OutboxEvent)
            .where(OutboxEvent.event_id == old.event_id)
            .values(published_at=datetime.now(timezone.utc) - timedelta(days=90))
        )
        session.commit()
        old_id = old.event_id
        pending_id = pending.event_id
    finally:
        session.close()

    seen: list[str] = []
    worker = OutboxWorker(
        app.state.session_factory,
        lambda event: seen.append(event.event_type),
        limit=10,
        retention_days=30,
    )
    result = worker.run_once()
    assert result["pending"] == 1
    assert result["published"] == 1
    assert result["failed"] == 0
    assert result["pruned"] == 1
    assert seen == ["TestPending"]

    check = app.state.session_factory()
    try:
        rows = check.scalars(
            select(OutboxEvent).where(
                OutboxEvent.event_id.in_([old_id, pending_id])
            )
        ).all()
        assert [row.event_id for row in rows] == [pending_id]
        assert rows[0].published_at is not None
    finally:
        check.close()
