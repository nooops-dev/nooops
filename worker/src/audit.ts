import type { AuditOutcome } from "@nooops/shared";
import { pathOnly } from "./inject.js";

export const AUDIT_RETENTION_DAYS = 90;
export const AUDIT_RETENTION_MS = AUDIT_RETENTION_DAYS * 24 * 60 * 60 * 1000;

export function anonymizeIp(ip: string): string {
  const trimmed = ip.trim();
  if (!trimmed || trimmed === "unknown") return "unknown";
  // IPv4: zero out the last octet
  const v4 = trimmed.match(/^(\d{1,3}\.\d{1,3}\.\d{1,3})\.\d{1,3}$/);
  if (v4) return `${v4[1]}.0`;
  // IPv6: keep /48 prefix
  if (trimmed.includes(":")) {
    const parts = trimmed.split(":").slice(0, 3).filter(Boolean);
    return parts.length > 0 ? `${parts.join(":")}::` : "::";
  }
  return trimmed;
}

export async function purgeExpiredAuditLogs(
  db: D1Database,
  nowMs = Date.now(),
): Promise<number> {
  const cutoff = nowMs - AUDIT_RETENTION_MS;
  const res = await db.prepare("DELETE FROM audit_log WHERE ts < ?").bind(cutoff).run();
  return res.meta?.changes ?? 0;
}

export interface RecordAuditParams {
  db: D1Database;
  ownerAdminId: string | null | undefined;
  actorType: "admin" | "device" | "system";
  actorId: string;
  ip: string;
  scope: string;
  service: string;
  method: string;
  path: string;
  status: number;
  durationMs: number;
  costCad?: number;
  outcome:
    | AuditOutcome
    | "passkey_added"
    | "passkey_removed"
    | "item_added"
    | "item_opened"
    | "item_changed"
    | "item_deleted"
    | "signing_key_added"
    | "signing_key_changed"
    | "signing_key_deleted"
    | "key_signed"
    | "approval_grant_used";
}

export async function recordAudit(p: RecordAuditParams): Promise<string | null> {
  // Never persist anonymous IPs or supplied paths without an owner. Checking
  // existence in the INSERT itself also closes the race with account erasure.
  if (!p.ownerAdminId) return null;
  const id = crypto.randomUUID();
  const ts = Date.now();
  const safePath = pathOnly(p.path);
  const safeIp = anonymizeIp(p.ip);
  await p.db
    .prepare(
      `INSERT INTO audit_log
        (id, ts, owner_admin_id, actor_type, actor_id, ip, scope, service, method, path, status, duration_ms, cost_cad, outcome)
       SELECT ?, ?, id, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ? FROM admins WHERE id = ?`,
    )
    .bind(
      id,
      ts,
      p.actorType,
      p.actorId,
      safeIp,
      p.scope,
      p.service,
      p.method.toUpperCase(),
      safePath,
      p.status,
      p.durationMs,
      p.costCad ?? 0,
      p.outcome,
      p.ownerAdminId,
    )
    .run();
  await p.db
    .prepare("DELETE FROM audit_log WHERE owner_admin_id = ? AND ts < ?")
    .bind(p.ownerAdminId, ts - AUDIT_RETENTION_MS)
    .run();
  return id;
}

export async function updateAuditOutcome(
  db: D1Database,
  id: string | null,
  outcome: AuditOutcome,
  status?: number,
): Promise<void> {
  if (!id) return;
  if (status !== undefined) {
    await db
      .prepare("UPDATE audit_log SET outcome = ?, status = ? WHERE id = ?")
      .bind(outcome, status, id)
      .run();
  } else {
    await db.prepare("UPDATE audit_log SET outcome = ? WHERE id = ?").bind(outcome, id).run();
  }
}
