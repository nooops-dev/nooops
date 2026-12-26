ALTER TABLE secrets ADD COLUMN nickname TEXT NOT NULL DEFAULT '';

-- Preserve the old read-only behavior when the unified provider definitions gain
-- a full-access method list. New keys receive an explicit preset on creation.
UPDATE secrets SET endpoints_json = '[{"methods":["GET"],"path_prefix":"/"}]'
  WHERE service = 'github' AND endpoints_json IS NULL;
UPDATE secrets SET endpoints_json = '[{"methods":["GET"],"path_prefix":"/client/v4/"}]'
  WHERE service = 'cloudflare' AND endpoints_json IS NULL;

CREATE TABLE custom_services (
  id TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  config_json TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (owner_admin_id, id)
);
CREATE INDEX idx_custom_services_owner ON custom_services(owner_admin_id, id);
