-- Multi-tenant user isolation: each admin user owns their own orgs, devices, and audit logs.

ALTER TABLE orgs ADD COLUMN owner_admin_id TEXT REFERENCES admins(id) ON DELETE CASCADE;
ALTER TABLE device_requests ADD COLUMN approved_by_admin_id TEXT REFERENCES admins(id) ON DELETE SET NULL;
ALTER TABLE devices ADD COLUMN owner_admin_id TEXT REFERENCES admins(id) ON DELETE CASCADE;
ALTER TABLE audit_log ADD COLUMN owner_admin_id TEXT REFERENCES admins(id) ON DELETE CASCADE;

CREATE INDEX IF NOT EXISTS idx_orgs_owner ON orgs(owner_admin_id);
CREATE INDEX IF NOT EXISTS idx_devices_owner ON devices(owner_admin_id);
CREATE INDEX IF NOT EXISTS idx_audit_owner_ts ON audit_log(owner_admin_id, ts DESC);
