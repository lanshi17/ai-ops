-- Unified AIOps Platform — P1 operations: schedules, rollouts, change tracking
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS scheduled_ops (
    id BIGSERIAL PRIMARY KEY,
    schedule_id VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(256) NOT NULL,
    cron VARCHAR(128) NOT NULL,
    action VARCHAR(128) NOT NULL,
    target VARCHAR(256) NOT NULL,
    params JSONB NOT NULL DEFAULT '{}'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    next_run_at TIMESTAMPTZ NOT NULL,
    last_run_at TIMESTAMPTZ,
    last_job_id VARCHAR(80),
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_scheduled_ops_schedule_id
    ON scheduled_ops (schedule_id);
CREATE INDEX IF NOT EXISTS ix_scheduled_ops_due
    ON scheduled_ops (enabled, next_run_at);

CREATE TABLE IF NOT EXISTS batch_rollouts (
    id BIGSERIAL PRIMARY KEY,
    rollout_id VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(256) NOT NULL,
    action VARCHAR(128) NOT NULL,
    params JSONB NOT NULL DEFAULT '{}'::jsonb,
    targets JSONB NOT NULL DEFAULT '[]'::jsonb,
    batches JSONB NOT NULL DEFAULT '[]'::jsonb,
    batch_size INTEGER NOT NULL DEFAULT 1,
    status VARCHAR(32) NOT NULL DEFAULT 'PENDING',
    current_batch INTEGER NOT NULL DEFAULT 0,
    failure_reason TEXT,
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_batch_rollouts_rollout_id
    ON batch_rollouts (rollout_id);
CREATE INDEX IF NOT EXISTS ix_batch_rollouts_status
    ON batch_rollouts (status);

CREATE TABLE IF NOT EXISTS change_records (
    id BIGSERIAL PRIMARY KEY,
    change_id VARCHAR(64) NOT NULL UNIQUE,
    source VARCHAR(64) NOT NULL DEFAULT 'platform',
    machine_id VARCHAR(64),
    service VARCHAR(256),
    summary VARCHAR(500) NOT NULL,
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    external_id VARCHAR(128),
    changed_at TIMESTAMPTZ NOT NULL,
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_change_records_change_id
    ON change_records (change_id);
CREATE INDEX IF NOT EXISTS ix_change_records_machine_time
    ON change_records (machine_id, changed_at);
CREATE INDEX IF NOT EXISTS ix_change_records_service_time
    ON change_records (service, changed_at);

COMMIT;
