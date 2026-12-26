CREATE TABLE github_sync_scope (
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  scope_key TEXT NOT NULL,
  included INTEGER NOT NULL CHECK (included IN (0, 1)),
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (owner_admin_id, scope_key)
);
