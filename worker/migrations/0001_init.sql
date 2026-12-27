-- NoOops D1 Schema (Single-Primary Strong Consistency - keep Read Replication OFF)

CREATE TABLE IF NOT EXISTS admins (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  password_hash TEXT NOT NULL,
  password_salt TEXT NOT NULL,
  totp_secret_enc TEXT NOT NULL,
  totp_iv TEXT NOT NULL,
  totp_kek_version INTEGER NOT NULL DEFAULT 1,
  totp_enabled INTEGER NOT NULL DEFAULT 0,
  last_totp_step INTEGER NOT NULL DEFAULT 0,
  failed_totp_attempts INTEGER NOT NULL DEFAULT 0,
  locked_until INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS recovery_codes (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at INTEGER
);

CREATE TABLE IF NOT EXISTS sessions (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  csrf_token TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS orgs (
  id TEXT PRIMARY KEY,
  slug TEXT NOT NULL UNIQUE,
  display_name TEXT NOT NULL,
  is_personal INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS repos (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (org_id, name)
);

CREATE TABLE IF NOT EXISTS environments (
  id TEXT PRIMARY KEY,
  repo_id TEXT NOT NULL REFERENCES repos(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  UNIQUE (repo_id, name)
);

-- Encrypted secrets bound via AES-256-GCM AAD = id|org_id|repo_id|env_id|service
CREATE TABLE IF NOT EXISTS secrets (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  repo_id TEXT REFERENCES repos(id) ON DELETE CASCADE,
  env_id TEXT REFERENCES environments(id) ON DELETE CASCADE,
  service TEXT NOT NULL,
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  kek_version INTEGER NOT NULL DEFAULT 1,
  key_length INTEGER NOT NULL,
  rate_per_minute INTEGER NOT NULL DEFAULT 60,
  endpoints_json TEXT,
  org_visibility TEXT NOT NULL DEFAULT 'selected', -- 'selected' | 'all'
  selected_repo_ids_json TEXT NOT NULL DEFAULT '[]',
  version INTEGER NOT NULL DEFAULT 1,
  updated_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_secrets_lookup
  ON secrets(org_id, repo_id, env_id, service);

-- Encrypted Google OAuth2 access token cache
CREATE TABLE IF NOT EXISTS gtoken_cache (
  secret_id TEXT PRIMARY KEY REFERENCES secrets(id) ON DELETE CASCADE,
  ciphertext_b64 TEXT NOT NULL,
  iv_b64 TEXT NOT NULL,
  kek_version INTEGER NOT NULL DEFAULT 1,
  expires_at INTEGER NOT NULL
);

-- RFC 8628-style phone-approved device pairing requests (5-min TTL)
CREATE TABLE IF NOT EXISTS device_requests (
  id TEXT PRIMARY KEY,
  user_code TEXT NOT NULL UNIQUE,
  device_code_hash TEXT NOT NULL UNIQUE,
  confirmation_phrase TEXT NOT NULL,
  ip TEXT NOT NULL,
  user_agent TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'pending', -- 'pending' | 'approved' | 'denied' | 'consumed'
  scopes_json TEXT NOT NULL DEFAULT '[]',
  ttl_seconds INTEGER,
  device_id TEXT,
  expires_at INTEGER NOT NULL,
  last_polled_at INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes_json TEXT NOT NULL,
  ip_created TEXT NOT NULL,
  last_ip TEXT NOT NULL,
  last_seen_at INTEGER NOT NULL,
  expires_at INTEGER, -- NULL means until revoked
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS rate_limits (
  bucket_key TEXT PRIMARY KEY,
  window_start INTEGER NOT NULL,
  count INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS audit_log (
  id TEXT PRIMARY KEY,
  ts INTEGER NOT NULL,
  actor_type TEXT NOT NULL, -- 'admin' | 'device' | 'system'
  actor_id TEXT NOT NULL,
  ip TEXT NOT NULL,
  scope TEXT NOT NULL,
  service TEXT NOT NULL,
  method TEXT NOT NULL,
  path TEXT NOT NULL,
  status INTEGER NOT NULL,
  duration_ms INTEGER NOT NULL,
  cost_cad REAL NOT NULL DEFAULT 0,
  outcome TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC);
