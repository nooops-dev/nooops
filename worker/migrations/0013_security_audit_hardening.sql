-- Security audit hardening:
-- 1. Optional single-use TOTP mode per admin (default 0 preserves 30s reuse UX; 1 enforces strict single-use).
-- 2. Versioned password KDF parameters so existing 100k hashes upgrade on login to 600k chained rounds.
-- 3. Optional requested_scope on device_requests so pairing defaults to the requested repository.
ALTER TABLE admins ADD COLUMN totp_single_use INTEGER NOT NULL DEFAULT 0;
ALTER TABLE admins ADD COLUMN password_kdf TEXT NOT NULL DEFAULT 'pbkdf2-sha256-100k';
ALTER TABLE admins ADD COLUMN password_iterations INTEGER NOT NULL DEFAULT 100000;
ALTER TABLE device_requests ADD COLUMN requested_scope TEXT;
