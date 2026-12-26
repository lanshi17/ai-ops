-- Optional destructive rollback for 0012_outbox_events.sql.
-- Requires a verified backup and explicit owner approval; not auto-applied.

BEGIN;

DROP INDEX IF EXISTS ix_outbox_events_type_created;
DROP INDEX IF EXISTS ix_outbox_events_event_id;
DROP TABLE IF EXISTS outbox_events;

COMMIT;
