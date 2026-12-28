# Database migrations

`postgres/0001_initial.sql` creates the Incident API tables and is idempotent
(`CREATE TABLE/INDEX IF NOT EXISTS`), so it can be applied to an empty database
or re-applied to an existing schema. `postgres/0002_multi_user_machines.sql`
adds users, hashed API tokens, the machine registry, inventory reports,
platform audit events, and the optional `incidents.machine_id` link; it is also
idempotent (`IF NOT EXISTS` plus a guarded foreign-key constraint).
`postgres/0003_machine_scope.sql` adds the per-user `machine_scope` JSONB list
for non-admin fleet isolation and is idempotent.
`postgres/0004_machine_inventory_snapshots.sql` adds bounded per-machine
inventory report snapshots for history/diff and is idempotent.
`postgres/0001_initial.sql` … `0015_monitoring.sql` is the current forward-only
baseline; `0015_monitoring.sql` adds machine hardware resource snapshots and
daily network attack/block statistics.

```bash
# Apply all migrations using the platform Python package
AIOPS_DATABASE_URL=postgresql://aiops:***@postgres:5432/aiops \
  python -m aiops.migrate --database-url "$AIOPS_DATABASE_URL"
```

The application also runs SQLAlchemy `create_all` on startup for local SQLite
development; production PostgreSQL deployments should apply the SQL migration
and can set `AIOPS_SKIP_CREATE_ALL=1` in the deployment wrapper.

Backup and restore drill commands are documented in `docs/operations.md`; they
are never executed automatically by the platform.
