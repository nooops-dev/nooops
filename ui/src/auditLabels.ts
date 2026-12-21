// Plain-language names for approval events in the Activity Log.
// Events not listed here keep their original name.
const LABELS: Record<string, string> = {
  approval_created: "Held for approval",
  approval_approved: "Approved by you",
  approval_denied: "Denied",
  approval_expired: "Ran out of time",
  approval_consumed: "Sent after approval",
  approval_rules_changed: "Approval rules changed",
  approval_push_sent: "Phone notified",
  approval_push_failed: "Phone notification failed",
  approver_enrolled: "Phone set up",
  approver_removed: "Phone removed",
  device_quiet_deny_set: "Device paused",
  device_quiet_deny_cleared: "Device resumed",
  device_denied: "Device pairing denied",
  device_updated: "Device settings updated",
  decoy_triggered: "Leak trap triggered",
  spend_cap_reached: "Daily spend cap reached",
  approval_pattern_granted: "15-minute approval grant created",
  recovery_email_changed: "Recovery email updated",
  totp_policy_changed: "Authenticator reuse policy changed",
  ssh_host_registered: "SSH host registered",
  ssh_host_updated: "SSH host updated",
  ssh_host_deleted: "SSH host removed",
  ssh_host_token_rotated: "SSH host token rotated",
  ssh_host_locked: "SSH host locked (kill switch)",
  ssh_host_unlocked: "SSH host unlocked",
  ssh_key_approved: "SSH key approved",
  ssh_key_revoked: "SSH key revoked",
};

export function outcomeLabel(outcome: string): string {
  return LABELS[outcome] ?? outcome;
}
