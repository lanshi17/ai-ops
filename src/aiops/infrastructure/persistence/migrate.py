"""Apply PostgreSQL migrations (used by deployment entrypoint)."""

from __future__ import annotations

import argparse
import os
from pathlib import Path

from aiops.infrastructure.config import REPO_ROOT, normalize_database_url


def apply_migrations(database_url: str, migrations_dir: Path | None = None) -> int:
    repository_root = Path(os.environ.get("AIOPS_REPOSITORY_ROOT", str(REPO_ROOT)))
    directory = migrations_dir or (repository_root / "migrations" / "postgres")
    files = sorted(directory.glob("*.sql"))
    if not files:
        raise SystemExit(f"No PostgreSQL migration files found in {directory}")
    normalized_url = normalize_database_url(database_url)
    if not normalized_url.startswith("postgresql+psycopg://"):
        raise SystemExit("Migrations require a PostgreSQL database URL")
    plain_url = normalized_url.replace("postgresql+psycopg://", "postgresql://", 1)
    try:
        import psycopg
    except ImportError as exc:  # pragma: no cover - dependency declared
        raise SystemExit("psycopg is required to apply PostgreSQL migrations") from exc
    with psycopg.connect(plain_url, autocommit=True) as connection:
        for path in files:
            sql = path.read_text(encoding="utf-8")
            with connection.cursor() as cursor:
                cursor.execute(sql)
    return len(files)


def main() -> int:
    parser = argparse.ArgumentParser(description="Apply PostgreSQL migrations")
    parser.add_argument(
        "--database-url",
        required=True,
        help="PostgreSQL URL (AIOPS_DATABASE_URL)",
    )
    parser.add_argument("--migrations-dir", default=None)
    args = parser.parse_args()
    count = apply_migrations(
        args.database_url,
        Path(args.migrations_dir) if args.migrations_dir else None,
    )
    print(f"Applied {count} migration file(s)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
