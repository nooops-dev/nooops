-- Codebase security & reliability audit remediations (0028):
-- M1: Per-account email verification failure tracking across code resends.
-- M4: Approver server-side expiry and non-destructive pending_approvers staging.
-- M7: Verified primary & recovery email change staging.
-- M8: Per-account envelope DEKs wrapped by versioned KEK keyring (enc_scheme = 2).

ALTER TABLE admins ADD COLUMN failed_verify_attempts INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admins ADD COLUMN verify_locked_until INTEGER NOT NULL DEFAULT 0;

ALTER TABLE approvers ADD COLUMN expires_at INTEGER;

CREATE TABLE IF NOT EXISTS pending_approvers (
  id TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL UNIQUE REFERENCES admins(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL UNIQUE,
  push_endpoint TEXT NOT NULL,
  push_p256dh TEXT NOT NULL,
  push_auth TEXT NOT NULL,
  passkey_credential_id TEXT NOT NULL,
  passkey_public_key TEXT NOT NULL,
  passkey_sign_count INTEGER NOT NULL DEFAULT 0,
  lock_screen_detail TEXT NOT NULL DEFAULT 'full',
  key_type TEXT NOT NULL DEFAULT 'webauthn',
  push_transport TEXT NOT NULL DEFAULT 'webpush',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS pending_email_changes (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  kind TEXT NOT NULL, -- 'primary' | 'recovery'
  new_email TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  failed_attempts INTEGER NOT NULL DEFAULT 0,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_pending_email_admin ON pending_email_changes(admin_id);

CREATE TABLE IF NOT EXISTS admin_deks (
  admin_id TEXT PRIMARY KEY REFERENCES admins(id) ON DELETE CASCADE,
  wrapped_dek_b64 TEXT NOT NULL,
  dek_iv_b64 TEXT NOT NULL,
  kek_version INTEGER NOT NULL,
  created_at INTEGER NOT NULL,
  rotated_at INTEGER NOT NULL
);

ALTER TABLE secrets ADD COLUMN enc_scheme INTEGER NOT NULL DEFAULT 1;
