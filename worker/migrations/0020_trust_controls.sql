-- Trust controls: key health, per-device daily spend caps, decoy keys,
-- 15-minute approval pattern grants, and custom approval rules.

ALTER TABLE secrets ADD COLUMN last_used_at INTEGER;
ALTER TABLE secrets ADD COLUMN last_provider_401_at INTEGER;

ALTER TABLE devices ADD COLUMN daily_spend_limit_micro_usd INTEGER;
ALTER TABLE devices ADD COLUMN daily_spend_used_micro_usd INTEGER NOT NULL DEFAULT 0;
ALTER TABLE devices ADD COLUMN daily_spend_day TEXT;

CREATE TABLE IF NOT EXISTS decoy_keys (
  id TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  label TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  triggered_at INTEGER,
  triggered_ip TEXT,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_decoy_keys_owner ON decoy_keys(owner_admin_id);
CREATE INDEX IF NOT EXISTS idx_decoy_keys_device ON decoy_keys(device_id);

CREATE TABLE IF NOT EXISTS approval_pattern_grants (
  id TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  method TEXT NOT NULL,
  host TEXT NOT NULL,
  path_prefix TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  revoked_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_approval_pattern_grants_lookup
  ON approval_pattern_grants(owner_admin_id, device_id, service, method, host, revoked_at, expires_at);

CREATE TABLE IF NOT EXISTS custom_approval_rules (
  id TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  method TEXT NOT NULL,
  path_prefix TEXT NOT NULL,
  summary TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'high',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_custom_approval_rules_owner
  ON custom_approval_rules(owner_admin_id);
