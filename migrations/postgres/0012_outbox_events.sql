-- Unified AIOps Platform — transactional outbox foundation
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS outbox_events (
    id BIGSERIAL PRIMARY KEY,
    event_id VARCHAR(64) NOT NULL UNIQUE,
    event_type VARCHAR(64) NOT NULL,
    aggregate_type VARCHAR(64) NOT NULL,
    aggregate_id VARCHAR(80) NOT NULL,
    payload JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    published_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_outbox_events_event_id
    ON outbox_events (event_id);
CREATE INDEX IF NOT EXISTS ix_outbox_events_type_created
    ON outbox_events (event_type, created_at);

COMMIT;
