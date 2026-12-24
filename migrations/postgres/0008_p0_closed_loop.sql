-- Unified AIOps Platform — P0 closed-loop capabilities
-- Jobs/leases, active-alert dedup, maintenance windows, approval reminders.
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

ALTER TABLE incidents DROP CONSTRAINT IF EXISTS uq_incidents_source_fingerprint;

CREATE UNIQUE INDEX IF NOT EXISTS uq_incidents_active_source_fingerprint
    ON incidents (source, fingerprint)
    WHERE status NOT IN ('CLOSED', 'SUPPRESSED');

ALTER TABLE incident_approvals
    ADD COLUMN IF NOT EXISTS reminded_at TIMESTAMPTZ;

CREATE TABLE IF NOT EXISTS jobs (
    id BIGSERIAL PRIMARY KEY,
    job_id VARCHAR(80) NOT NULL UNIQUE,
    incident_id VARCHAR(64) REFERENCES incidents (incident_id) ON DELETE SET NULL,
    machine_id VARCHAR(64) REFERENCES machines (machine_id) ON DELETE SET NULL,
    source VARCHAR(32) NOT NULL DEFAULT 'manual',
    action VARCHAR(128) NOT NULL,
    target VARCHAR(256) NOT NULL,
    params JSONB NOT NULL DEFAULT '{}'::jsonb,
    params_hash VARCHAR(80) NOT NULL,
    risk_level VARCHAR(32) NOT NULL DEFAULT 'medium',
    status VARCHAR(32) NOT NULL DEFAULT 'QUEUED',
    idempotency_key VARCHAR(256) UNIQUE,
    lease_token_hash VARCHAR(64),
    lease_expires_at TIMESTAMPTZ,
    lease_seconds INTEGER NOT NULL DEFAULT 300,
    attempts INTEGER NOT NULL DEFAULT 0,
    max_attempts INTEGER NOT NULL DEFAULT 3,
    requested_by VARCHAR(128) NOT NULL DEFAULT 'system',
    result JSONB,
    error JSONB,
    exit_code INTEGER,
    log_summary TEXT,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    claimed_at TIMESTAMPTZ,
    started_at TIMESTAMPTZ,
    finished_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_jobs_job_id ON jobs (job_id);
CREATE INDEX IF NOT EXISTS ix_jobs_machine_status ON jobs (machine_id, status);
CREATE INDEX IF NOT EXISTS ix_jobs_incident_id ON jobs (incident_id);
CREATE INDEX IF NOT EXISTS ix_jobs_status_lease ON jobs (status, lease_expires_at);

CREATE TABLE IF NOT EXISTS maintenance_windows (
    id BIGSERIAL PRIMARY KEY,
    window_id VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(256) NOT NULL,
    machine_id VARCHAR(64),
    service VARCHAR(256),
    alert_name VARCHAR(128),
    starts_at TIMESTAMPTZ NOT NULL,
    ends_at TIMESTAMPTZ NOT NULL,
    reason TEXT,
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_maintenance_windows_window_id
    ON maintenance_windows (window_id);
CREATE INDEX IF NOT EXISTS ix_maintenance_windows_active
    ON maintenance_windows (active, starts_at, ends_at);

COMMIT;
