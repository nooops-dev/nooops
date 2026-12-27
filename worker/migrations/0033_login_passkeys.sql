-- Passkeys that sign in to the dashboard. Separate from the phone-approval passkey (approvers).
CREATE TABLE IF NOT EXISTS login_passkeys (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  credential_id TEXT NOT NULL UNIQUE,
  public_key TEXT NOT NULL,                    -- public JWK (P-256 or RSA)
  sign_count INTEGER NOT NULL DEFAULT 0,
  name TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX IF NOT EXISTS idx_login_passkeys_admin ON login_passkeys(admin_id);

-- One-time challenges. The key is a hash of the sign-in cookie, or the session that is adding a passkey.
CREATE TABLE IF NOT EXISTS login_passkey_challenges (
  key_hash TEXT PRIMARY KEY,
  admin_id TEXT REFERENCES admins(id) ON DELETE CASCADE,
  challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL
);

-- Random and never shown, so a passkey does not carry the email address or the account ID.
ALTER TABLE admins ADD COLUMN passkey_user_id TEXT;
