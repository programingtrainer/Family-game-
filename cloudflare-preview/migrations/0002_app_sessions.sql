CREATE TABLE IF NOT EXISTS app_session (
    id TEXT PRIMARY KEY,
    data TEXT NOT NULL,
    expires_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_app_session_expires_at ON app_session(expires_at);
