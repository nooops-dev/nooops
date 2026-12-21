-- Human approval for risky agent requests (docs/PHONE_APPROVAL.md, M1).
CREATE TABLE IF NOT EXISTS approvals (
  id TEXT PRIMARY KEY,                       -- apr_<base62>
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  device_id TEXT NOT NULL REFERENCES devices(id) ON DELETE CASCADE,
  device_name TEXT NOT NULL,
  agent_label TEXT NOT NULL,
  request_hash TEXT NOT NULL,
  scope TEXT NOT NULL,
  service TEXT NOT NULL,
  method TEXT NOT NULL,
  host TEXT NOT NULL,
  path TEXT NOT NULL,
  query_summary TEXT NOT NULL DEFAULT '',
  body_summary TEXT NOT NULL DEFAULT '',     -- redacted, at most 2 KB
  rule_ids_json TEXT NOT NULL,
  summary TEXT NOT NULL,
  severity TEXT NOT NULL,                    -- low | high | critical
  state TEXT NOT NULL DEFAULT 'pending',     -- pending | approved | denied | expired | consumed
  deny_reason TEXT,
  created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL,
  decided_at INTEGER,
  decided_by TEXT,
  consumed_at INTEGER,
  consumed_status INTEGER,
  push_sent_at INTEGER,
  push_error TEXT
);

-- At most one undecided approval per exact request from a device.
CREATE UNIQUE INDEX IF NOT EXISTS idx_approvals_one_pending
  ON approvals(owner_admin_id, device_id, request_hash) WHERE state = 'pending';
CREATE INDEX IF NOT EXISTS idx_approvals_lookup
  ON approvals(owner_admin_id, device_id, request_hash, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_approvals_owner_state
  ON approvals(owner_admin_id, state, created_at DESC);

-- Per-account rule switches. A missing row means the rule is on.
CREATE TABLE IF NOT EXISTS approval_rules (
  owner_admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  enabled INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (owner_admin_id, rule_id)
);

ALTER TABLE devices ADD COLUMN quiet_deny_until INTEGER;
