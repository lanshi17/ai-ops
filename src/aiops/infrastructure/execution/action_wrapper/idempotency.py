"""Durable SQLite idempotency lock/result store for Action Wrapper."""

from __future__ import annotations

import json
import os
import sqlite3
import threading
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any


def _utcnow_iso() -> str:
    return datetime.now(timezone.utc).isoformat().replace("+00:00", "Z")


@dataclass
class IdempotencyDecision:
    outcome: str  # new | completed | in_progress
    response: dict[str, Any] | None = None
    exit_code: int | None = None


class ActionIdempotencyStore:
    """Atomic lock/result table.

    A process crash leaves an ``in_progress`` row. It is never auto-replayed;
    stale locks are reported instead of risking duplicate side effects.
    """

    def __init__(self, db_path: str, *, stale_after_seconds: int = 600) -> None:
        self.db_path = str(db_path)
        self.stale_after_seconds = int(stale_after_seconds)
        if self.db_path != ":memory:":
            Path(self.db_path).parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._connection = sqlite3.connect(
            self.db_path, timeout=15, check_same_thread=False, isolation_level=None
        )
        self._connection.execute("PRAGMA journal_mode=WAL")
        self._connection.execute("PRAGMA busy_timeout=10000")
        self._connection.execute(
            """
            CREATE TABLE IF NOT EXISTS action_executions (
                idempotency_key TEXT PRIMARY KEY,
                request_hash TEXT NOT NULL,
                status TEXT NOT NULL,
                response_json TEXT,
                exit_code INTEGER,
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )

    def begin(self, key: str, request_hash: str) -> IdempotencyDecision:
        now = datetime.now(timezone.utc)
        now_iso = now.isoformat().replace("+00:00", "Z")
        with self._lock:
            conn = self._connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                row = conn.execute(
                    "SELECT status, response_json, exit_code, request_hash, updated_at "
                    "FROM action_executions WHERE idempotency_key = ?",
                    (key,),
                ).fetchone()
                if row is not None:
                    status, response_json, exit_code, stored_hash, updated_at = row
                    if status == "completed":
                        response = json.loads(response_json) if response_json else None
                        conn.execute("COMMIT")
                        return IdempotencyDecision(
                            "completed", response=response, exit_code=exit_code
                        )
                    if status == "in_progress":
                        conn.execute("COMMIT")
                        return IdempotencyDecision("in_progress")
                    conn.execute("COMMIT")
                    # failed/aborted rows are returned, never re-executed
                    response = json.loads(response_json) if response_json else None
                    return IdempotencyDecision(
                        "completed", response=response, exit_code=exit_code
                    )
                conn.execute(
                    "INSERT INTO action_executions "
                    "(idempotency_key, request_hash, status, created_at, updated_at) "
                    "VALUES (?, ?, 'in_progress', ?, ?)",
                    (key, request_hash, now_iso, now_iso),
                )
                conn.execute("COMMIT")
                return IdempotencyDecision("new")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def finish(
        self,
        key: str,
        *,
        status: str,
        response: dict[str, Any],
        exit_code: int,
    ) -> None:
        now_iso = _utcnow_iso()
        with self._lock:
            conn = self._connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                conn.execute(
                    "UPDATE action_executions SET status = ?, response_json = ?, "
                    "exit_code = ?, updated_at = ? WHERE idempotency_key = ?",
                    (status, json.dumps(response, ensure_ascii=False), int(exit_code), now_iso, key),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise

    def get(self, key: str) -> dict[str, Any] | None:
        with self._lock:
            row = self._connection.execute(
                "SELECT response_json FROM action_executions WHERE idempotency_key = ?",
                (key,),
            ).fetchone()
        if not row or not row[0]:
            return None
        return json.loads(row[0])

    def delete(self, key: str) -> bool:
        with self._lock:
            cursor = self._connection.execute(
                "DELETE FROM action_executions WHERE idempotency_key = ?", (key,)
            )
            return cursor.rowcount > 0

    def prune_finished(
        self, retention_days: int = 30, *, now: datetime | None = None
    ) -> int:
        """Delete finished idempotency records older than the retention window.

        Stale ``in_progress`` rows are intentionally retained: they represent
        interrupted side effects that must be inspected rather than replayed.
        """

        days = max(1, int(retention_days))
        current = now or datetime.now(timezone.utc)
        cutoff = (current - timedelta(days=days)).isoformat().replace("+00:00", "Z")
        with self._lock:
            conn = self._connection
            conn.execute("BEGIN IMMEDIATE")
            try:
                cursor = conn.execute(
                    "DELETE FROM action_executions WHERE status IN "
                    "('completed', 'failed', 'aborted') AND updated_at < ?",
                    (cutoff,),
                )
                conn.execute("COMMIT")
            except Exception:
                conn.execute("ROLLBACK")
                raise
        return int(cursor.rowcount or 0)

    def close(self) -> None:
        with self._lock:
            try:
                self._connection.close()
            except Exception:
                pass
