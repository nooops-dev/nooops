-- 0026: SSH audit remediation (tenant-bound device_requests + approved_at timestamp)
ALTER TABLE device_requests ADD COLUMN target_admin_id TEXT REFERENCES admins(id) ON DELETE CASCADE;
ALTER TABLE device_requests ADD COLUMN approved_at INTEGER;
CREATE INDEX IF NOT EXISTS idx_device_requests_target_admin ON device_requests(target_admin_id);
