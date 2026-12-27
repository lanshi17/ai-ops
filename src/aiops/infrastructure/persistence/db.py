"""Database engine and session helpers."""

from __future__ import annotations

from pathlib import Path

from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine, make_url
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from aiops.infrastructure.config import normalize_database_url


class Base(DeclarativeBase):
    pass


def create_db_engine(database_url: str) -> Engine:
    database_url = normalize_database_url(database_url)
    connect_args: dict[str, object] = {}
    if database_url.startswith("sqlite"):
        connect_args["check_same_thread"] = False
        parsed_url = make_url(database_url)
        db_path = parsed_url.database
        if db_path and db_path != ":memory:" and not db_path.startswith("file:"):
            Path(db_path).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(database_url, future=True, connect_args=connect_args)
    if database_url.startswith("sqlite"):

        @event.listens_for(engine, "connect")
        def _sqlite_pragmas(dbapi_connection, _connection_record):  # pragma: no cover - driver hook
            cursor = dbapi_connection.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.execute("PRAGMA busy_timeout=5000")
            cursor.close()

    return engine


def create_session_factory(engine: Engine) -> sessionmaker[Session]:
    return sessionmaker(bind=engine, autoflush=False, expire_on_commit=False, future=True)


def ensure_sqlite_compatibility(engine: Engine) -> None:
    """Add the optional incident machine column to pre-existing SQLite dev DBs."""

    if engine.dialect.name != "sqlite":
        return
    inspector = inspect(engine)
    tables = set(inspector.get_table_names())
    if "users" in tables:
        user_columns = {column["name"] for column in inspector.get_columns("users")}
        if "machine_scope" not in user_columns:
            with engine.begin() as connection:
                connection.execute(
                    text(
                        "ALTER TABLE users ADD COLUMN machine_scope JSON "
                        "NOT NULL DEFAULT '[]'"
                    )
                )
        if "password_hash" not in user_columns:
            with engine.begin() as connection:
                connection.execute(
                    text("ALTER TABLE users ADD COLUMN password_hash VARCHAR(512)")
                )
    if "incident_approvals" in tables:
        approval_columns = {
            column["name"] for column in inspector.get_columns("incident_approvals")
        }
        if "reminded_at" not in approval_columns:
            with engine.begin() as connection:
                connection.execute(
                    text("ALTER TABLE incident_approvals ADD COLUMN reminded_at DATETIME")
                )
    if "incidents" not in tables:
        return
    columns = {column["name"] for column in inspector.get_columns("incidents")}
    if "machine_id" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE incidents ADD COLUMN machine_id VARCHAR(64)")
            )
    if "triage_guidance" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text("ALTER TABLE incidents ADD COLUMN triage_guidance JSON")
            )
    if "dsh_pi_permission_mode" not in columns:
        with engine.begin() as connection:
            connection.execute(
                text(
                    "ALTER TABLE incidents ADD COLUMN dsh_pi_permission_mode VARCHAR(32)"
                )
            )
