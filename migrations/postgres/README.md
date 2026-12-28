# PostgreSQL migrations

Migrations are applied in filename order by `python -m aiops.migrate` (or the
container entrypoint). They are forward-only, transactional (`BEGIN;`/`COMMIT;`)
and idempotent so repeated deployment runs are safe.

## Baseline

- `0001_initial.sql` … `0015_monitoring.sql` are the current baseline.
- Table/column/index definitions must stay in sync with the SQLAlchemy models;
  `tests/test_migration_baseline.py` checks numbering, transaction wrappers,
  table coverage, and outbox schema/indexes.
- `0012_outbox_events.sql` adds the transactional outbox table used by Job
  lifecycle events (`JobQueued`, `JobClaimed`, `JobCompleted`, `JobFailed`).
- `0013_dsh_pi_permissions.sql` adds dsh-pi permission modes/requests.
- `0014_network_security.sql` adds network attack monitoring events and the
  controlled prevention block-list rules.
- `0015_monitoring.sql` adds machine hardware resource snapshots and daily
  network attack/block statistics.

## Rollback policy

Rollback of production schemas is backup/restore driven (`pg_dump`/`pg_restore`,
see `docs/operations.md`). Destructive down scripts are not auto-applied by
`aiops.migrate`. The optional rollback for the additive outbox table lives at
`migrations/postgres/down/0012_outbox_events.sql` and must only be run against a
verified backup with explicit owner approval because it drops outbox history.
