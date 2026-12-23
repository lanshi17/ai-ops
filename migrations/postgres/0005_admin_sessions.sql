-- Admin dashboard password login and server-side browser sessions
-- Idempotent: safe to run repeatedly against an initialized database.

BEGIN;

ALTER TABLE users
    ADD COLUMN IF NOT EXISTS password_hash VARCHAR(512);

CREATE TABLE IF NOT EXISTS user_sessions (
    id BIGSERIAL PRIMARY KEY,
    session_id VARCHAR(64) NOT NULL UNIQUE,
    user_id VARCHAR(64) NOT NULL REFERENCES users (user_id) ON DELETE CASCADE,
    session_hash VARCHAR(64) NOT NULL UNIQUE,
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ NOT NULL,
    revoked_at TIMESTAMPTZ
);

CREATE INDEX IF NOT EXISTS ix_user_sessions_session_id ON user_sessions (session_id);
CREATE INDEX IF NOT EXISTS ix_user_sessions_session_hash ON user_sessions (session_hash);
CREATE INDEX IF NOT EXISTS ix_user_sessions_user ON user_sessions (user_id);
CREATE INDEX IF NOT EXISTS ix_user_sessions_expires ON user_sessions (expires_at);

COMMIT;
