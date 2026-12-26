-- Folders people make themselves. GitHub sync never touches them.
-- orgs.is_folders: the one account per person that holds their own folders.
-- repos.is_manual: made by hand, not found on GitHub.
ALTER TABLE orgs ADD COLUMN is_folders INTEGER NOT NULL DEFAULT 0;
ALTER TABLE repos ADD COLUMN is_manual INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX IF NOT EXISTS idx_orgs_one_folders ON orgs(owner_admin_id) WHERE is_folders = 1;

-- People who never synced with GitHub made everything by hand. A later sync clears the mark on a match.
UPDATE repos SET is_manual = 1 WHERE org_id IN (
  SELECT o.id FROM orgs o
  WHERE NOT EXISTS (SELECT 1 FROM audit_log a WHERE a.owner_admin_id = o.owner_admin_id AND a.outcome = 'github_synced')
    AND NOT EXISTS (SELECT 1 FROM github_connections g WHERE g.admin_id = o.owner_admin_id)
);
