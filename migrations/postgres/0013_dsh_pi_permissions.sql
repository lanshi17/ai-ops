-- dsh-pi permission mode and one-shot permission approval requests
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS dsh_pi_permission_mode VARCHAR(32);

CREATE TABLE IF NOT EXISTS dsh_pi_permission_requests (
    id SERIAL PRIMARY KEY,
    request_id VARCHAR(80) NOT NULL UNIQUE,
    incident_id VARCHAR(64) NOT NULL REFERENCES incidents (incident_id) ON DELETE CASCADE,
    session_id VARCHAR(128),
    tool_name VARCHAR(128) NOT NULL,
    call_id VARCHAR(128),
    reason TEXT,
    status VARCHAR(32) NOT NULL DEFAULT 'pending',
    operator VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_dsh_pi_permission_requests_request_id
    ON dsh_pi_permission_requests (request_id);
CREATE INDEX IF NOT EXISTS ix_dsh_pi_permission_requests_incident
    ON dsh_pi_permission_requests (incident_id);
CREATE INDEX IF NOT EXISTS ix_dsh_pi_permission_requests_status
    ON dsh_pi_permission_requests (status);

COMMIT;
