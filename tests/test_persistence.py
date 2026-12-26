from __future__ import annotations

import json
import os
import sqlite3
import subprocess
import sys
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from aiops.action_wrapper import ActionWrapper
from aiops.action_wrapper.idempotency import ActionIdempotencyStore
from aiops.api import create_app
from aiops.db import create_db_engine, ensure_sqlite_compatibility
from aiops.migrate import apply_migrations
from aiops.security import params_hash

from conftest import TEST_API_TOKEN, create_incident, make_settings, transition

REPO = Path(__file__).resolve().parents[1]


def test_incident_state_timeline_and_approval_survive_app_restart(tmp_path):
    settings = make_settings(tmp_path)
    headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
    app1 = create_app(settings)
    with TestClient(app1) as client:
        incident_id = create_incident(client, headers, fingerprint="fp-restart")["incident_id"]
        transition(client, headers, incident_id, "REMEDIATING")
        transition(client, headers, incident_id, "AI_ANALYZING")
        transition(
            client,
            headers,
            incident_id,
            "AWAITING_HUMAN",
            approval_id="apr-restart",
            proposed_action="service.restart",
            approved_params={"service": "payments"},
        )
        before_timeline = client.get(
            f"/api/v1/incidents/{incident_id}/timeline", headers=headers
        ).json()["events"]
    app1.state.engine.dispose()

    # Simulate a platform restart: a brand new application object on the same DB.
    app2 = create_app(settings)
    try:
        with TestClient(app2) as client:
            status = client.get(
                f"/api/v1/incidents/{incident_id}", headers=headers
            ).json()
            assert status["status"] == "AWAITING_HUMAN"
            assert status["ai_diagnosis"] is None
            after_timeline = client.get(
                f"/api/v1/incidents/{incident_id}/timeline", headers=headers
            ).json()["events"]
            assert [event["event_type"] for event in after_timeline] == [
                event["event_type"] for event in before_timeline
            ]
            approvals = client.get(
                f"/api/v1/incidents/{incident_id}/approvals", headers=headers
            ).json()["approvals"]
            assert approvals[0]["approval_id"] == "apr-restart"
            assert approvals[0]["decision"] == "pending"

            approved = client.post(
                f"/api/v1/incidents/{incident_id}/approve",
                json={
                    "approval_id": "apr-restart",
                    "approved_action": "service.restart",
                    "approved_params": {"service": "payments"},
                    "approved_params_hash": params_hash({"service": "payments"}),
                    "operator": "oncall-restart",
                },
                headers=headers,
            )
            assert approved.status_code == 200, approved.text
            assert approved.json()["status"] == "REMEDIATING"

            executed = client.post(
                f"/api/v1/incidents/{incident_id}/execution",
                json={
                    "request_id": "exec-restart",
                    "action": "service.restart",
                    "target": "node-1",
                    "success": True,
                    "exit_code": 0,
                    "result": {"restarted": True},
                },
                headers=headers,
            )
            assert executed.status_code == 200
            assert executed.json()["status"] == "VERIFYING"

            verified = client.post(
                f"/api/v1/incidents/{incident_id}/health-check",
                json={
                    "request_id": "health-restart",
                    "action": "service.status",
                    "success": True,
                    "result": {"healthy": True},
                },
                headers=headers,
            )
            assert verified.status_code == 200
            assert verified.json()["status"] == "CLOSED"
    finally:
        app2.state.engine.dispose()


def test_action_wrapper_idempotency_survives_restart_and_blocks_in_progress(tmp_path):
    repo = tmp_path / "repo"
    scripts = repo / "scripts"
    scripts.mkdir(parents=True)
    log = tmp_path / "notify.log"
    (scripts / "notify.sh").write_text(
        "#!/usr/bin/env bash\nprintf '%s\\n' \"$2\" >> \"$FAKE_LOG\"\necho ok\n",
        encoding="utf-8",
    )
    settings = make_settings(
        tmp_path,
        repository_root=str(repo),
        allowed_targets=("local",),
        action_state_db_path=str(tmp_path / "persistent_actions.db"),
    )
    old_env = os.environ.get("FAKE_LOG")
    os.environ["FAKE_LOG"] = str(log)
    payload = {
        "incident_id": "INC-2026-RESTART",
        "action": "notify.send",
        "target": "local",
        "params": {"level": "info", "title": "restart test", "content": "body"},
    }
    try:
        store1 = ActionIdempotencyStore(settings.action_state_db_path)
        wrapper1 = ActionWrapper(settings=settings, idempotency_store=store1)
        output, code = wrapper1.execute(payload)
        assert code == 0, output
        store1.close()

        store2 = ActionIdempotencyStore(settings.action_state_db_path)
        wrapper2 = ActionWrapper(settings=settings, idempotency_store=store2)
        duplicate, dup_code = wrapper2.execute(payload)
        assert dup_code == 0
        assert duplicate["result"]["duplicate"] is True
        assert len(log.read_text().splitlines()) == 1
        store2.close()

        # Simulate a crash leaving an in-progress lock: duplicate request must
        # be blocked rather than re-running a dangerous action.
        crash_payload = {
            **payload,
            "params": {"level": "info", "title": "crash test", "content": "body"},
        }
        store3 = ActionIdempotencyStore(settings.action_state_db_path)
        wrapper3 = ActionWrapper(settings=settings, idempotency_store=store3)
        request_hash = wrapper3._request_hash(
            crash_payload["incident_id"],
            crash_payload["action"],
            crash_payload["target"],
            crash_payload["params"],
        )
        key = wrapper3._idempotency_key(request_hash)
        decision = store3.begin(key, request_hash)
        assert decision.outcome == "new"
        store3.close()

        store4 = ActionIdempotencyStore(settings.action_state_db_path)
        wrapper4 = ActionWrapper(settings=settings, idempotency_store=store4)
        blocked, blocked_code = wrapper4.execute(crash_payload)
        assert blocked_code == 7
        assert blocked["error"]["code"] == "ACTION_IN_PROGRESS"
        assert len(log.read_text().splitlines()) == 1
        store4.close()
    finally:
        if old_env is None:
            os.environ.pop("FAKE_LOG", None)
        else:
            os.environ["FAKE_LOG"] = old_env


def test_postgres_migration_file_is_idempotent_and_complete():
    sql = (REPO / "migrations" / "postgres" / "0001_initial.sql").read_text(
        encoding="utf-8"
    )
    for table in (
        "incidents",
        "incident_events",
        "incident_approvals",
        "idempotency_records",
        "callback_deliveries",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql
    assert "CONSTRAINT uq_incidents_source_fingerprint UNIQUE (source, fingerprint)" in sql
    assert "CONSTRAINT uq_callback_action_decision UNIQUE (action_id, decision)" in sql
    assert sql.count("CREATE INDEX IF NOT EXISTS") >= 6


def test_postgres_multi_user_machine_migration_is_idempotent_and_complete():
    sql = (
        REPO / "migrations" / "postgres" / "0002_multi_user_machines.sql"
    ).read_text(encoding="utf-8")
    for table in (
        "users",
        "user_tokens",
        "machines",
        "machine_inventories",
        "platform_audit_events",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {table}" in sql
    assert "ALTER TABLE incidents ADD COLUMN IF NOT EXISTS machine_id" in sql
    assert "fk_incidents_machine_id" in sql
    assert sql.count("CREATE INDEX IF NOT EXISTS") >= 8


def test_postgres_machine_scope_migration_is_idempotent_and_complete():
    sql = (
        REPO / "migrations" / "postgres" / "0003_machine_scope.sql"
    ).read_text(encoding="utf-8")
    assert "ALTER TABLE users" in sql
    assert "ADD COLUMN IF NOT EXISTS machine_scope" in sql
    assert "JSONB NOT NULL DEFAULT '[]'::jsonb" in sql
    assert sql.count("BEGIN;") == 1 and sql.count("COMMIT;") == 1


def test_postgres_inventory_snapshot_migration_is_idempotent_and_complete():
    sql = (
        REPO / "migrations" / "postgres" / "0004_machine_inventory_snapshots.sql"
    ).read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS machine_inventory_snapshots" in sql
    assert "REFERENCES machines (machine_id) ON DELETE CASCADE" in sql
    assert "report_sha256 VARCHAR(64) NOT NULL" in sql
    assert "CREATE INDEX IF NOT EXISTS ix_machine_inventory_snapshots_machine_received" in sql
    assert sql.count("BEGIN;") == 1 and sql.count("COMMIT;") == 1


def test_postgres_admin_session_migration_is_idempotent_and_complete():
    sql = (
        REPO / "migrations" / "postgres" / "0005_admin_sessions.sql"
    ).read_text(encoding="utf-8")
    assert "ALTER TABLE users" in sql
    assert "ADD COLUMN IF NOT EXISTS password_hash VARCHAR(512)" in sql
    assert "CREATE TABLE IF NOT EXISTS user_sessions" in sql
    assert "REFERENCES users (user_id) ON DELETE CASCADE" in sql
    assert "session_hash VARCHAR(64) NOT NULL UNIQUE" in sql
    assert "CREATE INDEX IF NOT EXISTS ix_user_sessions_session_hash" in sql
    assert sql.count("BEGIN;") == 1 and sql.count("COMMIT;") == 1


def test_postgres_triage_guidance_migration_is_idempotent_and_complete():
    sql = (
        REPO / "migrations" / "postgres" / "0006_triage_guidance.sql"
    ).read_text(encoding="utf-8")
    assert "ALTER TABLE incidents" in sql
    assert "ADD COLUMN IF NOT EXISTS triage_guidance JSONB" in sql
    assert sql.count("BEGIN;") == 1 and sql.count("COMMIT;") == 1


def test_postgres_feishu_message_receipt_migration_is_idempotent_and_complete():
    sql = (
        REPO / "migrations" / "postgres" / "0007_feishu_message_receipts.sql"
    ).read_text(encoding="utf-8")
    assert "CREATE TABLE IF NOT EXISTS feishu_message_receipts" in sql
    assert "message_id VARCHAR(128) PRIMARY KEY" in sql
    assert "incident_id VARCHAR(64)" in sql
    assert sql.count("BEGIN;") == 1 and sql.count("COMMIT;") == 1


def test_sqlite_compatibility_upgrades_legacy_columns(tmp_path):
    db_path = tmp_path / "legacy.db"
    with sqlite3.connect(db_path) as connection:
        connection.execute("CREATE TABLE users (id INTEGER PRIMARY KEY, user_id TEXT)")
        connection.execute(
            "CREATE TABLE incidents (id INTEGER PRIMARY KEY, incident_id TEXT)"
        )
    engine = create_db_engine(f"sqlite:///{db_path}")
    try:
        ensure_sqlite_compatibility(engine)
        with sqlite3.connect(db_path) as connection:
            user_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(users)")
            }
            incident_columns = {
                row[1] for row in connection.execute("PRAGMA table_info(incidents)")
        }
        assert "machine_scope" in user_columns
        assert "password_hash" in user_columns
        assert "machine_id" in incident_columns
        assert "triage_guidance" in incident_columns
    finally:
        engine.dispose()


def test_migrate_fails_closed_when_no_sql_migrations_exist(tmp_path):
    with pytest.raises(SystemExit, match="No PostgreSQL migration files"):
        apply_migrations(
            "postgresql://postgres:test@127.0.0.1:1/unused",
            tmp_path / "missing-migrations",
        )


@pytest.mark.skipif(
    not os.environ.get("AIOPS_TEST_POSTGRES_URL"),
    reason="AIOPS_TEST_POSTGRES_URL is not set",
)
def test_postgres_migration_and_api_integration(tmp_path):
    postgres_url = os.environ["AIOPS_TEST_POSTGRES_URL"]
    expected = len(list((REPO / "migrations" / "postgres").glob("*.sql")))
    assert apply_migrations(postgres_url) == expected
    assert apply_migrations(postgres_url) == expected  # idempotent re-run
    settings = make_settings(
        tmp_path,
        database_url=postgres_url.replace("postgresql://", "postgresql+psycopg://", 1),
    )
    app = create_app(settings)
    headers = {"Authorization": f"Bearer {TEST_API_TOKEN}"}
    try:
        with TestClient(app) as client:
            incident = create_incident(
                client, headers, fingerprint=f"fp-pg-{os.getpid()}"
            )
            assert incident["status"] == "RECEIVED"
            timeline = client.get(
                f"/api/v1/incidents/{incident['incident_id']}/timeline", headers=headers
            )
            assert timeline.status_code == 200
            assert timeline.json()["total"] == 1
            machine = client.post(
                "/api/v1/machines",
                json={
                    "machine_id": "pg-host",
                    "address": "pg-host.example.invalid",
                    "transport": "ssh",
                },
                headers=headers,
            )
            assert machine.status_code == 200, machine.text
    finally:
        app.state.engine.dispose()
