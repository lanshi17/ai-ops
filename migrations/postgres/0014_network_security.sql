-- Network attack monitoring events and prevention block-list rules
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS network_security_events (
    id BIGSERIAL PRIMARY KEY,
    event_id VARCHAR(80) NOT NULL UNIQUE,
    external_id VARCHAR(128),
    fingerprint VARCHAR(64) NOT NULL UNIQUE,
    source VARCHAR(32) NOT NULL DEFAULT 'manual',
    sensor VARCHAR(64) NOT NULL,
    event_type VARCHAR(128) NOT NULL,
    severity VARCHAR(32) NOT NULL DEFAULT 'medium',
    status VARCHAR(32) NOT NULL DEFAULT 'open',
    action VARCHAR(32) NOT NULL DEFAULT 'detected',
    src_ip VARCHAR(64),
    dst_ip VARCHAR(64),
    dst_port INTEGER,
    protocol VARCHAR(16),
    rule_id VARCHAR(128),
    machine_id VARCHAR(64),
    target VARCHAR(256),
    details JSONB NOT NULL DEFAULT '{}'::jsonb,
    occurred_at TIMESTAMPTZ NOT NULL,
    first_seen_at TIMESTAMPTZ NOT NULL,
    last_seen_at TIMESTAMPTZ NOT NULL,
    occurrences INTEGER NOT NULL DEFAULT 1,
    incident_id VARCHAR(64),
    status_note TEXT,
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    acknowledged_by VARCHAR(128),
    acknowledged_at TIMESTAMPTZ,
    closed_at TIMESTAMPTZ,
    created_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_network_security_events_event_id
    ON network_security_events (event_id);
CREATE INDEX IF NOT EXISTS ix_network_security_events_fingerprint
    ON network_security_events (fingerprint);
CREATE INDEX IF NOT EXISTS ix_network_security_events_status_occurred
    ON network_security_events (status, occurred_at);
CREATE INDEX IF NOT EXISTS ix_network_security_events_machine
    ON network_security_events (machine_id);
CREATE INDEX IF NOT EXISTS ix_network_security_events_severity
    ON network_security_events (severity);

CREATE TABLE IF NOT EXISTS network_block_rules (
    id BIGSERIAL PRIMARY KEY,
    rule_id VARCHAR(80) NOT NULL UNIQUE,
    indicator VARCHAR(64) NOT NULL,
    indicator_type VARCHAR(16) NOT NULL DEFAULT 'ip',
    reason VARCHAR(500) NOT NULL,
    source_event_id VARCHAR(80),
    status VARCHAR(32) NOT NULL DEFAULT 'proposed',
    created_by VARCHAR(128) NOT NULL DEFAULT 'system',
    approved_by VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL,
    approved_at TIMESTAMPTZ,
    expires_at TIMESTAMPTZ,
    revoked_by VARCHAR(128),
    revoked_at TIMESTAMPTZ,
    updated_at TIMESTAMPTZ NOT NULL
);

CREATE INDEX IF NOT EXISTS ix_network_block_rules_rule_id
    ON network_block_rules (rule_id);
CREATE INDEX IF NOT EXISTS ix_network_block_rules_status
    ON network_block_rules (status);
CREATE INDEX IF NOT EXISTS ix_network_block_rules_indicator
    ON network_block_rules (indicator);

COMMIT;
