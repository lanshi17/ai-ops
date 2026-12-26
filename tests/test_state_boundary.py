from __future__ import annotations

import sqlite3
from datetime import datetime, timedelta, timezone

from aiops.infrastructure.config import Settings
from aiops.infrastructure.execution.action_wrapper.idempotency import (
    ActionIdempotencyStore,
)
from aiops.infrastructure.execution.action_wrapper.wrapper import ActionWrapper
from aiops.workers.triage_worker import TriageStateStore


def _tables(db_path) -> set[str]:
    with sqlite3.connect(db_path) as connection:
        return {
            row[0]
            for row in connection.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table'"
            )
        }


def test_local_sqlite_stores_only_execution_state(tmp_path):
    triage_path = tmp_path / "triage_state.db"
    action_path = tmp_path / "action_state.db"
    triage = TriageStateStore(str(triage_path))
    action = ActionIdempotencyStore(str(action_path))
    try:
        assert _tables(triage_path) == {"triage_state"}
        assert _tables(action_path) == {"action_executions"}
        control_tables = {
            "incidents",
            "incident_approvals",
            "incident_events",
            "jobs",
            "outbox_events",
            "machines",
        }
        assert not (control_tables & _tables(triage_path))
        assert not (control_tables & _tables(action_path))
    finally:
        triage.close()
        action.close()


def test_triage_state_prunes_only_old_done_rows(tmp_path):
    store = TriageStateStore(str(tmp_path / "triage.db"))
    now = datetime(2026, 12, 25, tzinfo=timezone.utc)
    old = (now - timedelta(days=10)).isoformat().replace("+00:00", "Z")
    try:
        store.put({"incident_id": "INC-OLD-DONE", "stage": "done"})
        store.put({"incident_id": "INC-RECENT-DONE", "stage": "done"})
        store.put({"incident_id": "INC-OLD-PENDING", "stage": "diagnosing"})
        with sqlite3.connect(tmp_path / "triage.db") as connection:
            connection.execute(
                "UPDATE triage_state SET updated_at = ? WHERE incident_id = ?",
                (old, "INC-OLD-DONE"),
            )
            connection.execute(
                "UPDATE triage_state SET updated_at = ? WHERE incident_id = ?",
                (old, "INC-OLD-PENDING"),
            )
        assert store.prune_finished(7, now=now) == 1
        assert store.get("INC-OLD-DONE") is None
        assert store.get("INC-RECENT-DONE") is not None
        assert store.get("INC-OLD-PENDING") is not None
    finally:
        store.close()


def test_action_state_prunes_finished_but_keeps_stale_in_progress(tmp_path):
    path = tmp_path / "action.db"
    store = ActionIdempotencyStore(str(path))
    now = datetime(2026, 12, 25, tzinfo=timezone.utc)
    old = (now - timedelta(days=60)).isoformat().replace("+00:00", "Z")
    try:
        for key, status in (
            ("old-completed", "completed"),
            ("old-failed", "failed"),
            ("old-in-progress", "in_progress"),
            ("recent-completed", "completed"),
        ):
            store.begin(key, "sha256:test")
            if status != "in_progress":
                store.finish(
                    key,
                    status=status,
                    response={"ok": status == "completed"},
                    exit_code=0,
                )
        with sqlite3.connect(path) as connection:
            connection.execute(
                "UPDATE action_executions SET updated_at = ? "
                "WHERE idempotency_key IN (?, ?, ?)",
                (old, "old-completed", "old-failed", "old-in-progress"),
            )
        assert store.prune_finished(30, now=now) == 2
        with sqlite3.connect(path) as connection:
            remaining = {
                row[0]
                for row in connection.execute(
                    "SELECT idempotency_key FROM action_executions"
                )
            }
        assert remaining == {"old-in-progress", "recent-completed"}
    finally:
        store.close()


def test_state_retention_settings_from_env(monkeypatch):
    monkeypatch.setenv("AIOPS_ACTION_STATE_RETENTION_DAYS", "14")
    monkeypatch.setenv("AIOPS_TRIAGE_STATE_RETENTION_DAYS", "3")
    settings = Settings.from_env()
    assert settings.action_state_retention_days == 14
    assert settings.triage_state_retention_days == 3
    monkeypatch.setenv("AIOPS_TRIAGE_STATE_RETENTION_DAYS", "0")
    assert Settings.from_env().triage_state_retention_days == 1


def test_action_wrapper_prunes_finished_records_on_start(tmp_path):
    path = tmp_path / "action.db"
    store = ActionIdempotencyStore(str(path))
    store.begin("old-key", "sha256:test")
    store.finish("old-key", status="completed", response={"ok": True}, exit_code=0)
    old = "2025-01-01T00:00:00.000000Z"
    with sqlite3.connect(path) as connection:
        connection.execute(
            "UPDATE action_executions SET updated_at = ? WHERE idempotency_key = ?",
            (old, "old-key"),
        )
    store.close()
    settings = Settings(
        database_url="sqlite://",
        action_state_db_path=str(path),
        action_state_retention_days=1,
    )
    wrapper = ActionWrapper(settings=settings)
    try:
        with sqlite3.connect(path) as connection:
            remaining = connection.execute(
                "SELECT COUNT(*) FROM action_executions"
            ).fetchone()[0]
        assert remaining == 0
    finally:
        wrapper.idempotency_store.close()
