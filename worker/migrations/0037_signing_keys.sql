-- Ed25519 signing keys held in the vault. Private key material is encrypted per account DEK
-- with length-prefixed AAD and never leaves the server. Paired devices may request signatures
-- only through POST /api/sign/:id under device scope, policy, rate, and call-cap rules.
CREATE TABLE IF NOT EXISTS signing_keys (
  id TEXT PRIMARY KEY,
  org_id TEXT NOT NULL REFERENCES orgs(id) ON DELETE CASCADE,
  -- No cascade: a repository or folder that still holds a signing key cannot be deleted by accident.
  repo_id TEXT REFERENCES repos(id),
  env_id TEXT REFERENCES environments(id),
  name TEXT NOT NULL,
  preset TEXT NOT NULL CHECK (preset IN ('openface-witness', 'raw-prefixed')),
  algorithm TEXT NOT NULL DEFAULT 'ed25519' CHECK (algorithm = 'ed25519'),
  public_key_hex TEXT NOT NULL,
  config_json TEXT NOT NULL DEFAULT '{}',
  rate_per_minute INTEGER NOT NULL DEFAULT 60,
  enabled INTEGER NOT NULL DEFAULT 1 CHECK (enabled IN (0, 1)),
  version INTEGER NOT NULL DEFAULT 1,
  private_key_enc TEXT NOT NULL,
  private_key_iv TEXT NOT NULL,
  last_signed_at INTEGER,
  sign_count INTEGER NOT NULL DEFAULT 0,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_signing_keys_org ON signing_keys(org_id);
CREATE INDEX IF NOT EXISTS idx_signing_keys_repo ON signing_keys(repo_id);
CREATE INDEX IF NOT EXISTS idx_signing_keys_env ON signing_keys(env_id);
CREATE INDEX IF NOT EXISTS idx_signing_keys_pub ON signing_keys(public_key_hex);
