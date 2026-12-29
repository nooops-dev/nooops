-- Per-user encrypted GitHub OAuth connection for self-service org & repo sync
CREATE TABLE IF NOT EXISTS github_connections (
  admin_id TEXT PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
  github_login TEXT NOT NULL,
  token_enc TEXT NOT NULL,
  token_iv TEXT NOT NULL,
  kek_version INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL
);
