export type ScopeLevel = "org" | "repo" | "env";

export interface ScopeRef {
  org: string;
  repo?: string;
  env?: string;
}

export type OrgVisibility = "selected" | "all";

export type DevicePolicyPreset = "read-only" | "developer" | "full";

export type AuditOutcome =
  | "forwarded"
  | "unknown_upstream"
  | "caller_not_permitted"
  | "scope_mismatch"
  | "policy_blocked"
  | "path_not_allowed"
  | "method_not_allowed"
  | "rate_limited"
  | "call_cap_reached"
  | "daily_cap_reached"
  | "upstream_error"
  | "credential_echo_blocked"
  | "login_success"
  | "login_failed"
  | "totp_locked"
  | "key_revealed"
  | "key_mutated"
  | "device_approved"
  | "device_denied"
  | "device_updated"
  | "device_revoked"
  | "backup_exported"
  | "backup_restored"
  | "recovery_failed"
  | "recovery_codes_regenerated"
  | "recovery_email_changed"
  | "totp_policy_changed"
  | "invite_created"
  | "invite_cancelled"
  | "registration_opened"
  | "registration_closed"
  | "registration_invite_only"
  | "site_admin_unlocked"
  | "account_suspended"
  | "account_restored"
  | "invite_limit_changed"
  | "invite_cancelled_by_admin"
  | "totp_reset_initiated"
  | "github_synced"
  | "approval_created"
  | "approval_approved"
  | "approval_denied"
  | "approval_expired"
  | "approval_consumed"
  | "approval_rules_changed"
  | "approval_push_sent"
  | "approval_push_failed"
  | "approver_enrolled"
  | "approver_removed"
  | "device_quiet_deny_set"
  | "device_quiet_deny_cleared"
  | "secrets_purged_all"
  | "account_deleted"
  | "password_reset"
  | "decoy_triggered"
  | "spend_cap_reached"
  | "approval_pattern_granted"
  | "ssh_host_registered"
  | "ssh_host_updated"
  | "ssh_host_deleted"
  | "ssh_host_token_rotated"
  | "ssh_host_locked"
  | "ssh_host_unlocked"
  | "ssh_key_approved"
  | "ssh_key_revoked";

export interface AuditLine {
  id: string;
  ts: string;
  actor_type: "admin" | "device" | "system";
  actor_id: string;
  ip: string;
  scope: string;
  service: string;
  method: string;
  path: string;
  status: number;
  duration_ms: number;
  cost_cad: number;
  outcome: AuditOutcome;
}

const ANSI_ESCAPE_RE = /\x1b(?:\[[0-9;?]*[A-Za-z]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[@-Z\\-_])/g;
const BIDI_AND_INVISIBLE_RE =
  /[\u00ad\u061c\u200b-\u200f\u202a-\u202e\u2060-\u2069\ufeff\ufe00-\ufe0f]/g;
const C0_C1_MULTILINE_RE = /[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g;
const C0_C1_SINGLELINE_RE = /[\x00-\x1f\x7f-\x9f]/g;

/**
 * Strips Unicode bidirectional override/isolate controls, zero-width spoofing
 * characters, ANSI terminal escapes, and non-printable C0/C1 control codes
 * while preserving newlines and tabs for multi-line request summaries.
 */
export function sanitizeDisplayText(input: string): string {
  if (typeof input !== "string" || !input) return "";
  return input
    .replace(ANSI_ESCAPE_RE, "")
    .replace(BIDI_AND_INVISIBLE_RE, "")
    .replace(C0_C1_MULTILINE_RE, "");
}

/**
 * Strips bidi/zero-width/ANSI/control characters AND collapses CR/LF/tabs for
 * single-line identifiers (paths, hosts, device names, scope labels, terminal codes).
 */
export function sanitizeSingleLineText(input: string): string {
  if (typeof input !== "string" || !input) return "";
  return input
    .replace(ANSI_ESCAPE_RE, "")
    .replace(BIDI_AND_INVISIBLE_RE, "")
    .replace(/[\r\n\t]+/g, " ")
    .replace(C0_C1_SINGLELINE_RE, "");
}
