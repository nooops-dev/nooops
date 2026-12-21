// These statements run in one D1 batch, each bound to the authenticated admin ID.
// Resolve legacy records while the username and device/SSH ownership are still available.
export const accountErasure = [
  `DELETE FROM audit_log
    WHERE owner_admin_id IS NULL AND actor_type = 'admin' AND actor_id = ?`,
  `DELETE FROM audit_log
    WHERE owner_admin_id IS NULL AND actor_type = 'admin' AND outcome = 'login_failed'
      AND actor_id = (SELECT username FROM admins WHERE id = ?)`,
  `DELETE FROM audit_log
    WHERE owner_admin_id IS NULL AND actor_type IN ('device', 'system')
      AND actor_id IN (SELECT id FROM devices WHERE owner_admin_id = ?)`,
  `WITH target(id) AS (VALUES (?))
   DELETE FROM audit_log
    WHERE owner_admin_id IS NULL
      AND (
        actor_id IN (SELECT id FROM ssh_hosts WHERE owner_admin_id = (SELECT id FROM target))
        OR actor_id IN (SELECT slug FROM ssh_hosts WHERE owner_admin_id = (SELECT id FROM target))
        OR scope IN (SELECT 'ssh:' || id FROM ssh_hosts WHERE owner_admin_id = (SELECT id FROM target))
        OR scope IN (SELECT 'ssh:' || slug FROM ssh_hosts WHERE owner_admin_id = (SELECT id FROM target))
        OR scope IN (SELECT 'ssh:' || id FROM ssh_keys WHERE owner_admin_id = (SELECT id FROM target))
      )`,
  "DELETE FROM device_requests WHERE approved_by_admin_id = ?",
  "DELETE FROM device_requests WHERE target_admin_id = ?",
  `DELETE FROM device_requests WHERE approved_by_admin_id IS NULL
      AND device_id IN (SELECT id FROM devices WHERE owner_admin_id = ?)`,
  // The proxy keys these counters by "device UUID:secret UUID".
  `DELETE FROM rate_limits
    WHERE substr(bucket_key, 1, instr(bucket_key, ':') - 1)
      IN (SELECT id FROM devices WHERE owner_admin_id = ?)`,
  "DELETE FROM rate_limits WHERE bucket_key = 'approver_test:' || ?",
  "DELETE FROM rate_limits WHERE bucket_key = 'ssh_push:' || ?",
  "DELETE FROM rate_limits WHERE bucket_key = 'auth:ssh-push:' || ?",
  `DELETE FROM newsletter_subscriptions
    WHERE EXISTS (
      SELECT 1 FROM admins
      WHERE admins.id = ?
        AND (
          LOWER(newsletter_subscriptions.email) = LOWER(admins.username)
          OR (admins.recovery_email IS NOT NULL AND LOWER(newsletter_subscriptions.email) = LOWER(admins.recovery_email))
        )
    )`,
  "DELETE FROM pending_approvers WHERE owner_admin_id = ?",
  "DELETE FROM pending_email_changes WHERE admin_id = ?",
  "DELETE FROM admin_deks WHERE admin_id = ?",
  // Foreign keys cascade to owner-linked audit rows, devices, the vault tree,
  // token caches, sessions, recovery/verification data, GitHub connections,
  // approvals/approvers, decoy_keys, approval_pattern_grants, and custom_approval_rules.
  "DELETE FROM admins WHERE id = ?",
] as const;
