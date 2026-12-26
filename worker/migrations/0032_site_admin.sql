-- Set by a site admin. A suspended account keeps its data, but nothing of it works.
ALTER TABLE admins ADD COLUMN suspended_at INTEGER;
-- NULL means the normal number of invites.
ALTER TABLE admins ADD COLUMN invite_limit INTEGER;
-- Until when this session may use the admin page, after a fresh authenticator code.
ALTER TABLE sessions ADD COLUMN site_admin_until INTEGER NOT NULL DEFAULT 0;
