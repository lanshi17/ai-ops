-- Durable deduplication for inbound Feishu bot message events
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

CREATE TABLE IF NOT EXISTS feishu_message_receipts (
    message_id VARCHAR(128) PRIMARY KEY,
    event_id VARCHAR(128),
    chat_id VARCHAR(128),
    sender_open_id VARCHAR(128),
    incident_id VARCHAR(64),
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

COMMIT;
