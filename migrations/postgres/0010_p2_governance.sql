-- Unified AIOps Platform — P2 governance: knowledge base, secrets metadata, break-glass
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS knowledge_entries (
    id BIGSERIAL PRIMARY KEY,
    entry_id VARCHAR(64) NOT NULL UNIQUE,
    kind VARCHAR(32) NOT NULL DEFAULT 'runbook',
    title VARCHAR(256) NOT NULL,
    service VARCHAR(256),
    alert_name VARCHAR(128),
    action VARCHAR(128),
    summary TEXT NOT NULL DEFAULT '',
    content JSONB NOT NULL DEFAULT '{}'::jsonb,
    status VARCHAR(32) NOT NULL DEFAULT 'draft',
    source_incident_id VARCHAR(64),
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    approved_by VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_knowledge_entries_entry_id
    ON knowledge_entries (entry_id);
CREATE INDEX IF NOT EXISTS ix_knowledge_entries_lookup
    ON knowledge_entries (service, alert_name, status);

CREATE TABLE IF NOT EXISTS secret_references (
    id BIGSERIAL PRIMARY KEY,
    ref_id VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(256) NOT NULL UNIQUE,
    backend VARCHAR(64) NOT NULL DEFAULT 'env',
    owner VARCHAR(128),
    description TEXT,
    expires_at TIMESTAMPTZ,
    rotation_due_at TIMESTAMPTZ,
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_secret_references_ref_id
    ON secret_references (ref_id);
CREATE INDEX IF NOT EXISTS ix_secret_references_name
    ON secret_references (name);

CREATE TABLE IF NOT EXISTS break_glass_grants (
    id BIGSERIAL PRIMARY KEY,
    grant_id VARCHAR(64) NOT NULL UNIQUE,
    machine_id VARCHAR(64),
    action VARCHAR(128),
    justification TEXT NOT NULL,
    status VARCHAR(32) NOT NULL DEFAULT 'pending',
    requested_by VARCHAR(128) NOT NULL,
    approved_by VARCHAR(128),
    requested_at TIMESTAMPTZ NOT NULL,
    decided_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ NOT NULL,
    used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_break_glass_grants_grant_id
    ON break_glass_grants (grant_id);
CREATE INDEX IF NOT EXISTS ix_break_glass_grants_status
    ON break_glass_grants (status);

COMMIT;
