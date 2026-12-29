// Decoy keys (canary / leak detection).
//
// Each decoy token (`nooops_dcy_...`) is bound to a device. If it is ever used
// against `/d/:token/*` or presented as a Bearer token on `/s/*`, NoOops
// immediately revokes the linked device, records `decoy_triggered` in audit_log,
// alerts the owner's enrolled phone, and returns a generic, non-revealing 401.
import { Hono } from "hono";
import type { Env } from "./env.js";
import { sha256Hex } from "./crypto.js";
import { anonymizeIp, recordAudit } from "./audit.js";
import { clientIp } from "./device.js";
import { notifyDecoyAlert } from "./approvers.js";
import { createNotification } from "./notifications.js";

export const DECOY_TOKEN_PREFIX = "nooops_dcy_";

export function decoyUnauthorizedResponse(): Response {
  return new Response(
    JSON.stringify({
      error: {
        type: "nooops_blocked",
        code: "invalid_credentials",
        message: "Authentication failed.",
      },
    }),
    {
      status: 401,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "private, no-store",
        "x-nooops-blocked": "invalid_credentials",
      },
    },
  );
}

interface DecoyMatchRow {
  id: string;
  owner_admin_id: string;
  device_id: string;
  label: string;
  device_name: string | null;
}

/**
 * Checks whether `rawToken` matches an active (non-revoked) decoy key.
 * If it matches, atomically revokes the linked device and records anonymized trigger
 * metadata so a transient failure never burns the canary without revoking the device.
 */
export async function handleDecoyTrigger(
  env: Env,
  rawToken: string,
  ip: string,
  method: string,
  path: string,
  waitUntil?: (p: Promise<unknown>) => void,
): Promise<boolean> {
  if (!rawToken || !rawToken.startsWith(DECOY_TOKEN_PREFIX)) return false;

  const tokenHash = await sha256Hex(rawToken);
  const row = await env.DB.prepare(
    `SELECT d.id, d.owner_admin_id, d.device_id, d.label, dev.name AS device_name
     FROM decoy_keys d
     JOIN admins a ON a.id = d.owner_admin_id AND a.suspended_at IS NULL
     LEFT JOIN devices dev ON dev.id = d.device_id
     WHERE d.token_hash = ? AND d.triggered_at IS NULL AND d.revoked_at IS NULL`,
  )
    .bind(tokenHash)
    .first<DecoyMatchRow>();
  if (!row) return false;

  const nowSec = Math.floor(Date.now() / 1000);
  const safeIp = anonymizeIp(ip);

  const revokeDeviceStmt = env.DB.prepare(
    "UPDATE devices SET revoked_at = ? WHERE id = ? AND owner_admin_id = ? AND revoked_at IS NULL",
  ).bind(nowSec, row.device_id, row.owner_admin_id);
  const denyApprovalsStmt = env.DB.prepare(
    "UPDATE approvals SET state = 'denied', deny_reason = 'device_revoked', decided_at = ? WHERE owner_admin_id = ? AND state IN ('pending', 'approved') AND device_id = ?",
  ).bind(nowSec, row.owner_admin_id, row.device_id);
  const revokeGrantsStmt = env.DB.prepare(
    "UPDATE approval_pattern_grants SET revoked_at = ? WHERE owner_admin_id = ? AND device_id = ? AND revoked_at IS NULL",
  ).bind(nowSec, row.owner_admin_id, row.device_id);
  const claimDecoyStmt = env.DB.prepare(
    "UPDATE decoy_keys SET triggered_at = ?, triggered_ip = ?, revoked_at = ? WHERE id = ? AND triggered_at IS NULL AND revoked_at IS NULL",
  ).bind(nowSec, safeIp, nowSec, row.id);
  const revokeSiblingDecoysStmt = env.DB.prepare(
    "UPDATE decoy_keys SET revoked_at = ? WHERE owner_admin_id = ? AND device_id = ? AND id != ? AND revoked_at IS NULL",
  ).bind(nowSec, row.owner_admin_id, row.device_id, row.id);

  let deviceWasRevoked = false;
  let decoyClaimed = false;

  if (typeof env.DB.batch === "function") {
    const batchRes = await env.DB.batch([
      revokeDeviceStmt,
      denyApprovalsStmt,
      revokeGrantsStmt,
      claimDecoyStmt,
      revokeSiblingDecoysStmt,
    ]);
    deviceWasRevoked = (batchRes[0]?.meta?.changes ?? 0) > 0;
    decoyClaimed = (batchRes[3]?.meta?.changes ?? 0) > 0;
  } else {
    // Fallback for lightweight mock D1 drivers without batch(): revoke the device BEFORE claiming the canary.
    const devRes = await revokeDeviceStmt.run();
    deviceWasRevoked = (devRes.meta?.changes ?? 0) > 0;
    await denyApprovalsStmt.run();
    await revokeGrantsStmt.run();
    const claimRes = await claimDecoyStmt.run();
    decoyClaimed = (claimRes.meta?.changes ?? 0) > 0;
    await revokeSiblingDecoysStmt.run();
  }

  if (!decoyClaimed) return false;

  if (deviceWasRevoked) {
    await recordAudit({
      db: env.DB,
      ownerAdminId: row.owner_admin_id,
      actorType: "system",
      actorId: "decoy_trap",
      ip: safeIp,
      scope: "-",
      service: "nooops",
      method: "DELETE",
      path: `/api/devices/${row.device_id}`,
      status: 200,
      durationMs: 0,
      outcome: "device_revoked",
    });
  }

  await recordAudit({
    db: env.DB,
    ownerAdminId: row.owner_admin_id,
    actorType: "device",
    actorId: row.device_id,
    ip: safeIp,
    scope: "-",
    service: "nooops",
    method: method.toUpperCase(),
    path,
    status: 401,
    durationMs: 0,
    outcome: "decoy_triggered",
  });

  await createNotification(env.DB, {
    adminId: row.owner_admin_id,
    kind: "decoy_triggered",
    severity: "critical",
    title: "Decoy canary key triggered",
    body: `Decoy "${row.label}" on device "${row.device_name ?? row.device_id}" was used from ${safeIp}. Device automatically revoked.`,
  });

  const notifyPromise = notifyDecoyAlert(env, row.owner_admin_id, row.device_name ?? "", row.label, safeIp);
  if (waitUntil) {
    waitUntil(notifyPromise);
  } else {
    await notifyPromise;
  }
  return true;
}

export const decoyRoutes = new Hono<{ Bindings: Env }>();

function extractTrapPath(rawUrl: string, token: string): string {
  const u = new URL(rawUrl);
  const prefix = `/d/${token}`;
  const idx = u.pathname.indexOf(prefix);
  const rest = idx >= 0 ? u.pathname.slice(idx + prefix.length) : u.pathname;
  if (!rest) return "/";
  return rest.startsWith("/") ? rest : `/${rest}`;
}

function safeWaitUntil(
  c: { readonly executionCtx: { waitUntil(promise: Promise<unknown>): void } },
): ((p: Promise<unknown>) => void) | undefined {
  try {
    const ctx = c.executionCtx;
    if (ctx && typeof ctx.waitUntil === "function") {
      return (p) => ctx.waitUntil(p);
    }
  } catch {
    /* non-Worker test environment */
  }
  return undefined;
}

decoyRoutes.all("/:token/*", async (c) => {
  const token = c.req.param("token");
  const ip = clientIp(c.req.raw);
  const path = extractTrapPath(c.req.url, token);
  await handleDecoyTrigger(c.env, token, ip, c.req.method, path, safeWaitUntil(c)).catch(() => false);
  return decoyUnauthorizedResponse();
});

decoyRoutes.all("/:token", async (c) => {
  const token = c.req.param("token");
  const ip = clientIp(c.req.raw);
  await handleDecoyTrigger(c.env, token, ip, c.req.method, "/", safeWaitUntil(c)).catch(() => false);
  return decoyUnauthorizedResponse();
});
