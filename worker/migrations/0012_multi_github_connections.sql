-- Allow each NoOops user to connect multiple GitHub identities.
-- aad_version=1 preserves the legacy admin-only AAD for existing encrypted tokens.
ALTER TABLE github_connections RENAME TO github_connections_single;

CREATE TABLE github_connections (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  github_login TEXT NOT NULL,
  token_enc TEXT NOT NULL,
  token_iv TEXT NOT NULL,
  kek_version INTEGER NOT NULL DEFAULT 1,
  aad_version INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL,
  UNIQUE (admin_id, github_login COLLATE NOCASE)
);

INSERT INTO github_connections (id, admin_id, github_login, token_enc, token_iv, kek_version, aad_version, updated_at)
SELECT lower(hex(randomblob(16))), admin_id, github_login, token_enc, token_iv, kek_version, 1, updated_at
FROM github_connections_single;

DROP TABLE github_connections_single;

CREATE INDEX idx_github_connections_admin ON github_connections(admin_id);
