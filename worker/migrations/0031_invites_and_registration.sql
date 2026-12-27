-- Invite links (REGISTRATION_MODE=invite). Only a hash of the code is stored.
CREATE TABLE invites (
  id TEXT PRIMARY KEY,
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL UNIQUE,
  note TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  -- The account signing up with it. The invite is used up once that account verifies its email.
  claimed_by TEXT REFERENCES admins(id) ON DELETE SET NULL,
  used_at INTEGER
);
CREATE INDEX idx_invites_owner ON invites(owner_admin_id);
CREATE INDEX idx_invites_claimed ON invites(claimed_by);
-- Settings of this server, not of one account. "registration" is "open" or "closed".
CREATE TABLE server_settings (
  key TEXT PRIMARY KEY,
  value TEXT NOT NULL
);
