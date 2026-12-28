-- User-configurable scope step-up grace window (-1 = off, 60..600 = 1-10 minutes, default 60s)
ALTER TABLE admins ADD COLUMN scope_step_up_grace_sec INTEGER NOT NULL DEFAULT 60;
ALTER TABLE sessions ADD COLUMN scope_step_up_until INTEGER NOT NULL DEFAULT 0;

-- Track GitHub repositories that disappeared on sync so keys are never lost
ALTER TABLE repos ADD COLUMN github_missing_at INTEGER;

-- In-app notifications feed (bell icon in dashboard header)
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  admin_id TEXT NOT NULL REFERENCES admins(id) ON DELETE CASCADE,
  kind TEXT NOT NULL,
  severity TEXT NOT NULL DEFAULT 'info',
  title TEXT NOT NULL,
  body TEXT NOT NULL,
  repo_id TEXT REFERENCES repos(id) ON DELETE CASCADE,
  read_at INTEGER,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_notifications_admin_created
  ON notifications(admin_id, created_at DESC);
