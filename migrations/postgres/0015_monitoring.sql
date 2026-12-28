-- Machine hardware resource snapshots and daily network attack statistics
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS machine_resource_snapshots (
    id BIGSERIAL PRIMARY KEY,
    machine_id VARCHAR(64) NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    collected_at TIMESTAMPTZ NOT NULL,
    received_at TIMESTAMPTZ NOT NULL,
    source VARCHAR(32) NOT NULL DEFAULT 'ssh',
    collected_by VARCHAR(128) NOT NULL DEFAULT 'system',
    hostname VARCHAR(256),
    os VARCHAR(256),
    kernel VARCHAR(256),
    cpu_usage_percent DOUBLE PRECISION,
    cpu_cores INTEGER,
    cpu_load_1 DOUBLE PRECISION,
    cpu_load_5 DOUBLE PRECISION,
    cpu_load_15 DOUBLE PRECISION,
    memory_total_bytes BIGINT,
    memory_used_bytes BIGINT,
    memory_usage_percent DOUBLE PRECISION,
    swap_total_bytes BIGINT,
    swap_used_bytes BIGINT,
    disk_total_bytes BIGINT,
    disk_used_bytes BIGINT,
    disk_usage_percent DOUBLE PRECISION,
    gpu_count INTEGER NOT NULL DEFAULT 0,
    gpu_avg_utilization_percent DOUBLE PRECISION,
    gpu_avg_memory_usage_percent DOUBLE PRECISION,
    network_rx_bytes BIGINT,
    network_tx_bytes BIGINT,
    uptime_seconds DOUBLE PRECISION,
    metrics JSONB NOT NULL DEFAULT '{}'::jsonb,
    created_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_machine_resource_snapshots_machine_collected
        UNIQUE (machine_id, collected_at)
);

CREATE INDEX IF NOT EXISTS ix_machine_resource_snapshots_machine_collected
    ON machine_resource_snapshots (machine_id, collected_at);

CREATE TABLE IF NOT EXISTS network_attack_daily_stats (
    id BIGSERIAL PRIMARY KEY,
    machine_id VARCHAR(64) NOT NULL REFERENCES machines(machine_id) ON DELETE CASCADE,
    day DATE NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0,
    blocked INTEGER NOT NULL DEFAULT 0,
    unique_sources INTEGER NOT NULL DEFAULT 0,
    unique_blocked_sources INTEGER NOT NULL DEFAULT 0,
    top_sources JSONB NOT NULL DEFAULT '[]'::jsonb,
    source_ips JSONB NOT NULL DEFAULT '[]'::jsonb,
    by_type JSONB NOT NULL DEFAULT '{}'::jsonb,
    by_sensor JSONB NOT NULL DEFAULT '{}'::jsonb,
    by_action JSONB NOT NULL DEFAULT '{}'::jsonb,
    source VARCHAR(32) NOT NULL DEFAULT 'ssh',
    collected_by VARCHAR(128) NOT NULL DEFAULT 'system',
    collected_at TIMESTAMPTZ NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL,
    CONSTRAINT uq_network_attack_daily_stats_machine_day
        UNIQUE (machine_id, day)
);

CREATE INDEX IF NOT EXISTS ix_network_attack_daily_stats_machine
    ON network_attack_daily_stats (machine_id);
CREATE INDEX IF NOT EXISTS ix_network_attack_daily_stats_day
    ON network_attack_daily_stats (day);

COMMIT;
