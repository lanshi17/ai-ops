-- Versioned inventory report snapshots for machine history/diff
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS machine_inventory_snapshots (
    id BIGSERIAL PRIMARY KEY,
    machine_id VARCHAR(64) NOT NULL REFERENCES machines (machine_id) ON DELETE CASCADE,
    generated_at VARCHAR(64),
    ok BOOLEAN NOT NULL DEFAULT FALSE,
    counts JSONB NOT NULL DEFAULT '{}'::jsonb,
    policy_categories JSONB NOT NULL DEFAULT '{}'::jsonb,
    uploaded_by VARCHAR(128) NOT NULL DEFAULT 'system',
    received_at TIMESTAMPTZ NOT NULL,
    report JSONB NOT NULL DEFAULT '{}'::jsonb,
    report_sha256 VARCHAR(64) NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_machine_inventory_snapshots_machine_received
    ON machine_inventory_snapshots (machine_id, received_at);

COMMIT;
