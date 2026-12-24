-- NoOops SSH Knock: phone-approved, time-boxed, revocable SSH access
CREATE TABLE IF NOT EXISTS ssh_hosts (
  id TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  slug TEXT NOT NULL,
  hostname TEXT NOT NULL,
  port INTEGER NOT NULL DEFAULT 22,
  host_pubkey TEXT NOT NULL,
  allowed_users_json TEXT NOT NULL DEFAULT '[]',
  host_token_hash TEXT NOT NULL UNIQUE,
  last_synced_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE(owner_admin_id, slug)
);

CREATE INDEX IF NOT EXISTS idx_ssh_hosts_owner
  ON ssh_hosts(owner_admin_id, slug);

CREATE TABLE IF NOT EXISTS ssh_keys (
  id TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  host_id TEXT NOT NULL REFERENCES ssh_hosts(id) ON DELETE CASCADE,
  device_id TEXT REFERENCES devices(id) ON DELETE SET NULL,
  device_name TEXT NOT NULL,
  linux_user TEXT NOT NULL,
  public_key TEXT NOT NULL,
  fingerprint TEXT NOT NULL,
  expires_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_ssh_keys_host_active
  ON ssh_keys(host_id, linux_user, revoked_at, expires_at);

CREATE INDEX IF NOT EXISTS idx_ssh_keys_owner
  ON ssh_keys(owner_admin_id, created_at DESC);

-- Extend device_requests so /approve?code=XXXX-XXXX handles both API-key pairing and SSH knocks
ALTER TABLE device_requests ADD COLUMN kind TEXT NOT NULL DEFAULT 'device';
ALTER TABLE device_requests ADD COLUMN ssh_host_id TEXT REFERENCES ssh_hosts(id) ON DELETE CASCADE;
ALTER TABLE device_requests ADD COLUMN ssh_host_hint TEXT;
ALTER TABLE device_requests ADD COLUMN ssh_linux_user TEXT;
ALTER TABLE device_requests ADD COLUMN ssh_public_key TEXT;
ALTER TABLE device_requests ADD COLUMN ssh_fingerprint TEXT;
ALTER TABLE device_requests ADD COLUMN ssh_device_name TEXT;
