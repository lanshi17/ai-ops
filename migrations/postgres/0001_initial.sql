-- Unified AIOps Platform — Incident API initial PostgreSQL migration
-- Idempotent: safe to run repeatedly against an empty or initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS incidents (
    id BIGSERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL UNIQUE,
    source VARCHAR(64) NOT NULL,
    fingerprint VARCHAR(256) NOT NULL,
    service VARCHAR(256) NOT NULL,
    target VARCHAR(256) NOT NULL,
    severity VARCHAR(32) NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'RECEIVED',
    alert JSONB NOT NULL DEFAULT '{}'::jsonb,
    ai_diagnosis JSONB,
    resolution JSONB,
    occurred_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    closed_at TIMESTAMPTZ,
    dedup_count INTEGER NOT NULL DEFAULT 0,
    CONSTRAINT uq_incidents_source_fingerprint UNIQUE (source, fingerprint)
);

CREATE INDEX IF NOT EXISTS ix_incidents_status ON incidents (status);
CREATE INDEX IF NOT EXISTS ix_incidents_service ON incidents (service);
CREATE INDEX IF NOT EXISTS ix_incidents_created_at ON incidents (created_at);
CREATE INDEX IF NOT EXISTS ix_incidents_incident_id ON incidents (incident_id);

CREATE TABLE IF NOT EXISTS incident_events (
    id BIGSERIAL PRIMARY KEY,
    incident_id VARCHAR(64) NOT NULL REFERENCES incidents (incident_id) ON DELETE CASCADE,
    event_type VARCHAR(80) NOT NULL,
    stage VARCHAR(40) NOT NULL,
    input JSONB,
    output JSONB,
    operator VARCHAR(128) NOT NULL DEFAULT 'system',
    request_id VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_incident_events_incident_created
    ON incident_events (incident_id, created_at);

CREATE TABLE IF NOT EXISTS incident_approvals (
    id BIGSERIAL PRIMARY KEY,
    approval_id VARCHAR(80) NOT NULL UNIQUE,
    incident_id VARCHAR(64) NOT NULL REFERENCES incidents (incident_id) ON DELETE CASCADE,
    action_kind VARCHAR(32) NOT NULL DEFAULT 'approval',
    approved_action VARCHAR(128) NOT NULL,
    approved_params_hash VARCHAR(80) NOT NULL,
    approved_params JSONB,
    approved_by VARCHAR(128),
    decision VARCHAR(32) NOT NULL DEFAULT 'pending',
    expires_at TIMESTAMPTZ NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    reason TEXT,
    notification_action_id VARCHAR(128) UNIQUE
);

CREATE INDEX IF NOT EXISTS ix_incident_approvals_incident
    ON incident_approvals (incident_id);
CREATE INDEX IF NOT EXISTS ix_incident_approvals_decision
    ON incident_approvals (decision);
CREATE INDEX IF NOT EXISTS ix_incident_approvals_notification_action
    ON incident_approvals (notification_action_id);

CREATE TABLE IF NOT EXISTS idempotency_records (
    key VARCHAR(256) PRIMARY KEY,
    scope VARCHAR(64) NOT NULL,
    request_hash VARCHAR(80) NOT NULL,
    status_code INTEGER NOT NULL,
    response_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE IF NOT EXISTS callback_deliveries (
    id BIGSERIAL PRIMARY KEY,
    action_id VARCHAR(128) NOT NULL,
    decision VARCHAR(32) NOT NULL,
    incident_id VARCHAR(64) NOT NULL,
    request_hash VARCHAR(80) NOT NULL,
    result_json JSONB NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    processed_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_callback_action_decision UNIQUE (action_id, decision)
);

CREATE INDEX IF NOT EXISTS ix_callback_deliveries_action
    ON callback_deliveries (action_id);

COMMIT;

