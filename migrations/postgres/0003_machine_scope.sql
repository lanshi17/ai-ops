-- Per-user machine scope for non-admin fleet access
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS machine_scope JSONB NOT NULL DEFAULT '[]'::jsonb;

COMMIT;
