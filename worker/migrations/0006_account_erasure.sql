-- Index legacy references without an account foreign key for scoped deletion.
CREATE INDEX IF NOT EXISTS idx_unowned_audit_actor
  ON audit_log(actor_type, actor_id) WHERE owner_admin_id IS NULL;
CREATE INDEX IF NOT EXISTS idx_pairing_approver ON device_requests(approved_by_admin_id);
CREATE INDEX IF NOT EXISTS idx_pairing_device ON device_requests(device_id);
CREATE INDEX IF NOT EXISTS idx_rate_device
  ON rate_limits(substr(bucket_key, 1, instr(bucket_key, ':') - 1));
