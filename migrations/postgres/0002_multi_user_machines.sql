-- Unified AIOps Platform — multi-user identity machine registry and audit
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS users (
    id BIGSERIAL PRIMARY KEY,
    user_id VARCHAR(64) NOT NULL UNIQUE,
    username VARCHAR(128) NOT NULL UNIQUE,
    display_name VARCHAR(256) NOT NULL,
    role VARCHAR(32) NOT NULL DEFAULT 'viewer',
    active BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_users_user_id ON users (user_id);
CREATE INDEX IF NOT EXISTS ix_users_username ON users (username);
CREATE INDEX IF NOT EXISTS ix_users_role ON users (role);

CREATE TABLE IF NOT EXISTS user_tokens (
    id BIGSERIAL PRIMARY KEY,
    token_id VARCHAR(64) NOT NULL UNIQUE,
    user_id VARCHAR(64) NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    label VARCHAR(128) NOT NULL,
    token_hash VARCHAR(64) NOT NULL UNIQUE,
    token_prefix VARCHAR(32) NOT NULL,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ,
    revoked_at TIMESTAMPTZ,
    last_used_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_user_tokens_token_id ON user_tokens (token_id);
CREATE INDEX IF NOT EXISTS ix_user_tokens_token_hash ON user_tokens (token_hash);
CREATE INDEX IF NOT EXISTS ix_user_tokens_user ON user_tokens (user_id);

CREATE TABLE IF NOT EXISTS machines (
    id BIGSERIAL PRIMARY KEY,
    machine_id VARCHAR(64) NOT NULL UNIQUE,
    name VARCHAR(256) NOT NULL,
    address VARCHAR(256) NOT NULL,
    transport VARCHAR(16) NOT NULL DEFAULT 'local',
    environment VARCHAR(64) NOT NULL DEFAULT 'production',
    tags JSONB NOT NULL DEFAULT '[]'::jsonb,
    aliases JSONB NOT NULL DEFAULT '[]'::jsonb,
    enabled BOOLEAN NOT NULL DEFAULT TRUE,
    description TEXT,
    ssh_user VARCHAR(128),
    ssh_port INTEGER,
    ssh_key_env VARCHAR(128),
    manifest_path TEXT,
    registered_via VARCHAR(32) NOT NULL DEFAULT 'api',
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_machines_machine_id ON machines (machine_id);
CREATE INDEX IF NOT EXISTS ix_machines_transport ON machines (transport);
CREATE INDEX IF NOT EXISTS ix_machines_environment ON machines (environment);

CREATE TABLE IF NOT EXISTS machine_inventories (
    id BIGSERIAL PRIMARY KEY,
    machine_id VARCHAR(64) NOT NULL UNIQUE REFERENCES machines (machine_id) ON DELETE CASCADE,
    schema_version INTEGER NOT NULL DEFAULT 1,
    generated_at VARCHAR(64),
    ok BOOLEAN NOT NULL DEFAULT FALSE,
    counts JSONB NOT NULL DEFAULT '{}'::jsonb,
    policy_categories JSONB NOT NULL DEFAULT '{}'::jsonb,
    policy TEXT,
    policy_rule_count INTEGER NOT NULL DEFAULT 0,
    report JSONB NOT NULL DEFAULT '{}'::jsonb,
    uploaded_by VARCHAR(128) NOT NULL DEFAULT 'system',
    uploaded_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_machine_inventories_machine_id
    ON machine_inventories (machine_id);

CREATE TABLE IF NOT EXISTS platform_audit_events (
    id BIGSERIAL PRIMARY KEY,
    actor VARCHAR(128) NOT NULL,
    actor_role VARCHAR(32) NOT NULL DEFAULT 'system',
    action VARCHAR(64) NOT NULL,
    resource_type VARCHAR(64) NOT NULL,
    resource_id VARCHAR(128) NOT NULL,
    details JSONB,
    request_id VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_platform_audit_created_at
    ON platform_audit_events (created_at);
CREATE INDEX IF NOT EXISTS ix_platform_audit_action
    ON platform_audit_events (action);
CREATE INDEX IF NOT EXISTS ix_platform_audit_actor
    ON platform_audit_events (actor);

ALTER TABLE incidents ADD COLUMN IF NOT EXISTS machine_id VARCHAR(64);
CREATE INDEX IF NOT EXISTS ix_incidents_machine_id ON incidents (machine_id);

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint WHERE conname = 'fk_incidents_machine_id'
    ) THEN
        ALTER TABLE incidents
            ADD CONSTRAINT fk_incidents_machine_id
            FOREIGN KEY (machine_id) REFERENCES machines (machine_id)
            ON DELETE SET NULL;
    END IF;
END $$;

COMMIT;
