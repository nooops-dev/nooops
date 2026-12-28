-- Notes and files kept next to the keys. Only a signed-in person can read this table:
-- no proxy, CLI, MCP or device route uses it. Name and content are encrypted separately,
-- so the list never has to touch the content.
CREATE TABLE IF NOT EXISTS vault_items (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  -- No cascade: a repository that still holds a note or file cannot be deleted by accident.
  repo_id TEXT REFERENCES repos(id),
  env_id TEXT REFERENCES environments(id),
  kind TEXT NOT NULL CHECK (kind IN ('note', 'file')),
  name_enc TEXT NOT NULL,
  name_iv TEXT NOT NULL,
  size INTEGER NOT NULL,
  version INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  content_iv TEXT NOT NULL,
  content_enc TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_vault_items_org ON vault_items(org_id);
CREATE INDEX IF NOT EXISTS idx_vault_items_repo ON vault_items(repo_id);
CREATE INDEX IF NOT EXISTS idx_vault_items_env ON vault_items(env_id);
