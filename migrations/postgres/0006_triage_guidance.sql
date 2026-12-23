-- Operator guidance for dsh-pi re-triage
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

ALTER TABLE incidents
    ADD COLUMN IF NOT EXISTS triage_guidance JSONB;

COMMIT;
