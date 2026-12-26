-- "Keep me signed in on this device": these sessions get longer limits.
ALTER TABLE sessions ADD COLUMN remember INTEGER NOT NULL DEFAULT 0;
-- When the owner agreed at sign-up, and to which documents. NULL for older accounts.
ALTER TABLE admins ADD COLUMN terms_accepted_at INTEGER;
ALTER TABLE admins ADD COLUMN terms_version TEXT;
