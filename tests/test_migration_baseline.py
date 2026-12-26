from __future__ import annotations

import re
from pathlib import Path

from aiops.infrastructure.persistence import models as _models  # noqa: F401
from aiops.infrastructure.persistence.db import Base

REPO = Path(__file__).resolve().parents[1]
POSTGRES_DIR = REPO / "migrations" / "postgres"


def _migration_files() -> list[Path]:
    return sorted(POSTGRES_DIR.glob("*.sql"))


def test_postgres_migrations_are_contiguous_and_transactional():
    files = _migration_files()
    numbers = [int(path.name[:4]) for path in files]
    assert numbers == list(range(1, len(files) + 1))
    assert len(files) == 12
    for path in files:
        sql = path.read_text(encoding="utf-8")
        assert sql.count("BEGIN;") == 1, path.name
        assert sql.count("COMMIT;") == 1, path.name
        assert "DROP TABLE" not in sql.upper(), path.name


def test_postgres_migrations_cover_orm_tables_and_outbox_schema():
    sql = "\n".join(path.read_text(encoding="utf-8") for path in _migration_files())
    migration_tables = set(
        re.findall(r"CREATE TABLE IF NOT EXISTS\s+([a-zA-Z0-9_]+)", sql, re.I)
    )
    assert migration_tables == set(Base.metadata.tables.keys())
    outbox = (POSTGRES_DIR / "0012_outbox_events.sql").read_text(encoding="utf-8")
    for column in (
        "event_id VARCHAR(64) NOT NULL UNIQUE",
        "event_type VARCHAR(64) NOT NULL",
        "aggregate_type VARCHAR(64) NOT NULL",
        "aggregate_id VARCHAR(80) NOT NULL",
        "payload JSONB NOT NULL",
        "created_at TIMESTAMPTZ NOT NULL",
        "published_at TIMESTAMPTZ",
    ):
        assert column in outbox
    assert "CREATE INDEX IF NOT EXISTS ix_outbox_events_event_id" in outbox
    assert "CREATE INDEX IF NOT EXISTS ix_outbox_events_type_created" in outbox
    assert _models is not None


def test_outbox_rollback_script_is_explicitly_destructive_and_transactional():
    down = POSTGRES_DIR / "down" / "0012_outbox_events.sql"
    sql = down.read_text(encoding="utf-8")
    assert sql.count("BEGIN;") == 1 and sql.count("COMMIT;") == 1
    assert "DROP TABLE IF EXISTS outbox_events" in sql
    assert "DROP INDEX IF EXISTS ix_outbox_events_type_created" in sql
    readme = (POSTGRES_DIR / "README.md").read_text(encoding="utf-8")
    assert "backup/restore" in readme
    assert "explicit owner approval" in readme
