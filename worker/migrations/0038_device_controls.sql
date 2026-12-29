-- Carry the approved cap into the device transaction before its first call.
ALTER TABLE device_requests ADD COLUMN daily_spend_limit_micro_usd INTEGER
  CHECK (daily_spend_limit_micro_usd IS NULL OR daily_spend_limit_micro_usd >= 0);

-- Existing devices keep their current GitHub API access until explicitly restricted.
ALTER TABLE device_requests ADD COLUMN github_repo_only INTEGER NOT NULL DEFAULT 0 CHECK (github_repo_only IN (0, 1));
ALTER TABLE devices ADD COLUMN github_repo_only INTEGER NOT NULL DEFAULT 0 CHECK (github_repo_only IN (0, 1));
