-- Native Android/iOS approver support (key_type, pluggable push_transport, and one-time pair codes).
ALTER TABLE approvers ADD COLUMN key_type TEXT NOT NULL DEFAULT 'webauthn';
ALTER TABLE approvers ADD COLUMN push_transport TEXT NOT NULL DEFAULT 'webpush';

-- Short-lived single-use codes issued from the signed-in dashboard to pair a native approver app.
CREATE TABLE IF NOT EXISTS approver_pair_codes (
  code_hash TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL UNIQUE REFERENCES admins(id) ON DELETE CASCADE,
  label TEXT NOT NULL DEFAULT '',
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
