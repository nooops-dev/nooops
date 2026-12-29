-- Phone approver (docs/PHONE_APPROVAL.md, M2): one phone per account that
-- receives push notifications and approves with a passkey.
CREATE TABLE IF NOT EXISTS approvers (
  id TEXT PRIMARY KEY,                         -- apv_<random>
  owner_admin_id TEXT NOT NULL UNIQUE REFERENCES admins(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT '',
  token_hash TEXT NOT NULL UNIQUE,             -- long-lived approver credential (view + deny only)
  push_endpoint TEXT NOT NULL,
  push_p256dh TEXT NOT NULL,
  push_auth TEXT NOT NULL,
  push_error TEXT,                             -- last delivery problem, cleared on success
  passkey_credential_id TEXT NOT NULL,
  passkey_public_key TEXT NOT NULL,            -- public JWK (P-256)
  passkey_sign_count INTEGER NOT NULL DEFAULT 0,
  lock_screen_detail TEXT NOT NULL DEFAULT 'full',   -- full | minimal
  verified_at INTEGER,                         -- set after the enrolment test succeeds
  created_at INTEGER NOT NULL,
  last_seen_at INTEGER
);

-- Short-lived WebAuthn challenges for enrolment and the enrolment test.
CREATE TABLE IF NOT EXISTS approver_challenges (
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  purpose TEXT NOT NULL,                       -- enroll | verify
  challenge TEXT NOT NULL,
  expires_at INTEGER NOT NULL,
  PRIMARY KEY (owner_admin_id, purpose)
);

-- Single-use nonce behind the passkey challenge for one approval.
ALTER TABLE approvals ADD COLUMN challenge_nonce TEXT;
ALTER TABLE approvals ADD COLUMN challenge_expires_at INTEGER;
