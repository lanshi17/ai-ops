-- Unified AIOps Platform — Job execution log stream
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS job_logs (
    id BIGSERIAL PRIMARY KEY,
    job_id VARCHAR(80) NOT NULL REFERENCES jobs (job_id) ON DELETE CASCADE,
    incident_id VARCHAR(64),
    level VARCHAR(16) NOT NULL DEFAULT 'info',
    message TEXT NOT NULL,
    data JSONB,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_job_logs_job_id ON job_logs (job_id);
CREATE INDEX IF NOT EXISTS ix_job_logs_job_created ON job_logs (job_id, created_at);
CREATE INDEX IF NOT EXISTS ix_job_logs_incident_created
    ON job_logs (incident_id, created_at);

COMMIT;
