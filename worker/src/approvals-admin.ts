// Owner-facing approval endpoints (docs/PHONE_APPROVAL.md §11). Session required;
// device and loopback tokens are rejected outright, even alongside a valid session.
import type { Hono } from "hono";
import { sanitizeSingleLineText } from "@nooops/shared";
import type { Env } from "./env.js";
import { verifyAdminTotpStepUp, type AdminContext } from "./auth.js";
import { constantTimeEqual, importKekForVersion } from "./crypto.js";
import { recordAudit } from "./audit.js";
import { clientIp } from "./device.js";
import {
  MASTER_RULE_ID,
  PATTERN_GRANT_MINUTES,
  RISK_RULES,
  carriesDeviceToken,
  createPatternGrant,
  decideApproval,
  expireStaleApprovals,
  isKnownRuleId,
  loadDisabledRules,
  type ApprovalRow,
  type CustomApprovalRule,
  type CustomRuleSeverity,
} from "./approvals.js";

const te = new TextEncoder();
const MAX_CUSTOM_APPROVAL_RULES = 500;
const VALID_CUSTOM_METHODS = new Set(["*", "GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const VALID_CUSTOM_SEVERITIES = new Set<CustomRuleSeverity>(["medium", "high", "critical"]);

function parseCustomService(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const val = raw.trim();
  if (val === "*") return "*";
  if (!/^[a-z0-9._-]{1,64}$/i.test(val)) return null;
  return val.toLowerCase();
}

function parseCustomMethod(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const val = raw.trim().toUpperCase();
  return VALID_CUSTOM_METHODS.has(val) ? val : null;
}

function parseCustomPathPrefix(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const val = raw.trim();
  if (!val.startsWith("/") || val.length > 200 || /[\s?#\x00-\x1f\x7f]/.test(val)) return null;
  let decoded: string;
  try {
    decoded = decodeURIComponent(val);
  } catch {
    return null;
  }
  const segments = decoded.split("/");
  if (segments.includes("..") || segments.includes(".")) return null;
  const normalized = decoded.replace(/\/+/g, "/");
  return normalized.length > 200 ? null : normalized;
}

function isPrefixCoveredBy(existingRaw: string, nextRaw: string): boolean {
  const existing = (parseCustomPathPrefix(existingRaw) ?? existingRaw).toLowerCase();
  const next = (parseCustomPathPrefix(nextRaw) ?? nextRaw).toLowerCase();
  if (next === "/") return true;
  if (next.endsWith("/")) return existing.startsWith(next) || existing === next.slice(0, -1);
  return existing === next || existing.startsWith(`${next}/`);
}

function parseCustomSummary(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const val = sanitizeSingleLineText(raw).trim();
  if (!val || val.length > 160) return null;
  return val;
}

type AdminApp = Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>;

const PUBLIC_COLUMNS =
  "id, device_id, device_name, agent_label, scope, service, method, host, path, query_summary, body_summary, " +
  "rule_ids_json, summary, severity, state, deny_reason, created_at, expires_at, decided_at, consumed_at, consumed_status";

function present(row: ApprovalRow & { request_hash?: string }, includeHash = false) {
  const { rule_ids_json, request_hash, ...rest } = row;
  let ruleIds: string[] = [];
  try {
    ruleIds = JSON.parse(rule_ids_json) as string[];
  } catch {
    /* keep empty */
  }
  return includeHash && request_hash !== undefined
    ? { ...rest, request_hash, rule_ids: ruleIds }
    : { ...rest, rule_ids: ruleIds };
}

export function registerApprovalRoutes(app: AdminApp): void {
  for (const pattern of [
    "/approvals",
    "/approvals/*",
    "/approval-rules",
    "/approval-rules/*",
    "/approval-grants",
    "/approval-grants/*",
  ]) {
    app.use(pattern, async (c, next) => {
      const auth = c.req.header("authorization") ?? "";
      const bearer = auth.toLowerCase().startsWith("bearer ") ? auth.slice(7).trim() : "";
      const xApi = (c.req.header("x-api-key") ?? "").trim();
      const xiApi = (c.req.header("xi-api-key") ?? "").trim();
      const decoy = bearer.startsWith("nooops_dcy_")
        ? bearer
        : xApi.startsWith("nooops_dcy_")
          ? xApi
          : xiApi.startsWith("nooops_dcy_")
            ? xiApi
            : "";
      if (decoy) {
        const { handleDecoyTrigger } = await import("./decoy.js");
        await handleDecoyTrigger(c.env, decoy, clientIp(c.req.raw), c.req.method, new URL(c.req.url).pathname).catch(() => false);
        return c.json({ error: "Device credentials cannot be used for approvals" }, 403);
      }
      if (carriesDeviceToken(c.req.raw.headers)) {
        return c.json({ error: "Device credentials cannot be used for approvals" }, 403);
      }
      await next();
    });
  }

  app.get("/approvals", async (c) => {
    const admin = c.get("admin");
    const nowSec = Math.floor(Date.now() / 1000);
    await expireStaleApprovals(c.env.DB, admin.adminId, nowSec);
    const pendingOnly = c.req.query("state") === "pending";
    const includeHash = c.req.query("include_hash") === "1";
    const rows = await c.env.DB.prepare(
      `SELECT ${PUBLIC_COLUMNS}, request_hash FROM approvals WHERE owner_admin_id = ?` +
        (pendingOnly ? " AND state = 'pending'" : "") +
        " ORDER BY (state = 'pending') DESC, created_at DESC, rowid DESC LIMIT 50",
    )
      .bind(admin.adminId)
      .all<ApprovalRow & { request_hash: string }>();
    const paused = await c.env.DB.prepare(
      "SELECT id, name, quiet_deny_until FROM devices WHERE owner_admin_id = ? AND revoked_at IS NULL AND quiet_deny_until > ? ORDER BY quiet_deny_until",
    )
      .bind(admin.adminId, nowSec)
      .all<{ id: string; name: string; quiet_deny_until: number }>();
    const list = rows.results ?? [];
    const requestHashes: Record<string, string> = {};
    for (const r of list) {
      requestHashes[r.id] = r.request_hash;
    }
    return c.json({
      now: nowSec,
      approvals: list.map((r) => present(r, includeHash)),
      request_hashes: requestHashes,
      paused_devices: paused.results ?? [],
    });
  });

  app.post("/approvals/:id/approve", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as {
      totp_code?: string;
      allow_pattern_minutes?: unknown;
      request_hash?: unknown;
    } | null;
    if (!body?.totp_code) return c.json({ error: "Enter a fresh 6-digit code to approve" }, 400);
    if (
      body.allow_pattern_minutes !== undefined &&
      body.allow_pattern_minutes !== null &&
      body.allow_pattern_minutes !== PATTERN_GRANT_MINUTES
    ) {
      return c.json({ error: `allow_pattern_minutes must be ${PATTERN_GRANT_MINUTES}` }, 400);
    }
    if (body.request_hash !== undefined && (typeof body.request_hash !== "string" || !body.request_hash.trim())) {
      return c.json({ error: "request_hash must be a non-empty string" }, 400);
    }

    const id = c.req.param("id");
    const precheck = await c.env.DB.prepare(
      "SELECT request_hash, severity FROM approvals WHERE id = ? AND owner_admin_id = ?",
    )
      .bind(id, admin.adminId)
      .first<{ request_hash: string; severity: string }>();

    if (body.allow_pattern_minutes === PATTERN_GRANT_MINUTES && precheck?.severity === "critical") {
      return c.json({ error: "15-minute pattern grants are not allowed for critical actions" }, 400);
    }
    if (body.request_hash !== undefined) {
      if (!precheck) return c.json({ error: "Approval not found" }, 404);
      const expected = te.encode(precheck.request_hash);
      const provided = te.encode(body.request_hash.trim());
      if (!constantTimeEqual(provided, expected)) {
        return c.json({ error: "approval_hash_mismatch" }, 409);
      }
    }

    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
      forceSingleUse: true,
      env: c.env,
    });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    if (!precheck) return c.json({ error: "Approval not found" }, 404);

    // Confirm request_hash did not change prior to decision
    const currentHash = await c.env.DB.prepare(
      "SELECT request_hash FROM approvals WHERE id = ? AND owner_admin_id = ?",
    )
      .bind(id, admin.adminId)
      .first<{ request_hash: string }>();
    if (!currentHash || !constantTimeEqual(te.encode(currentHash.request_hash), te.encode(precheck.request_hash))) {
      return c.json({ error: "approval_hash_mismatch" }, 409);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    const ip = clientIp(c.req.raw);
    const result = await decideApproval(c.env.DB, admin.adminId, id, "approved", admin.adminId, ip, nowSec);
    if (!result.ok) return c.json({ error: result.error }, result.status);
    if (body.allow_pattern_minutes === PATTERN_GRANT_MINUTES) {
      const approval = await c.env.DB.prepare(
        "SELECT device_id, scope, service, method, host, path, severity FROM approvals WHERE id = ? AND owner_admin_id = ?",
      )
        .bind(id, admin.adminId)
        .first<Pick<ApprovalRow, "device_id" | "scope" | "service" | "method" | "host" | "path" | "severity">>();
      if (approval) {
        const grant = await createPatternGrant(
          c.env.DB,
          admin.adminId,
          approval,
          PATTERN_GRANT_MINUTES,
          nowSec,
          ip,
          admin.adminId,
        );
        return c.json({ ok: true, pattern_grant: grant });
      }
    }
    return c.json({ ok: true });
  });

  // Denying is always safe, so it needs no code.
  app.post("/approvals/:id/deny", async (c) => {
    const admin = c.get("admin");
    const result = await decideApproval(
      c.env.DB, admin.adminId, c.req.param("id"), "denied", admin.adminId, clientIp(c.req.raw), Math.floor(Date.now() / 1000),
    );
    if (!result.ok) return c.json({ error: result.error }, result.status);
    return c.json({ ok: true });
  });

  app.get("/approval-rules", async (c) => {
    const admin = c.get("admin");
    const disabled = await loadDisabledRules(c.env.DB, admin.adminId);
    return c.json({
      enabled: !disabled.has(MASTER_RULE_ID),
      rules: RISK_RULES.map((r) => ({
        id: r.id,
        provider: r.provider,
        summary: r.summary,
        severity: r.severity,
        enabled: !disabled.has(r.id),
      })),
    });
  });

  // ── Custom approval rules (must be registered before /approval-rules/:id) ──

  app.get("/approval-rules/custom", async (c) => {
    const admin = c.get("admin");
    const rows = await c.env.DB.prepare(
      `SELECT id, service, method, path_prefix, summary, severity, enabled, created_at, updated_at
       FROM custom_approval_rules
       WHERE owner_admin_id = ?
       ORDER BY created_at DESC`,
    )
      .bind(admin.adminId)
      .all<Omit<CustomApprovalRule, "owner_admin_id">>();
    return c.json({
      rules: (rows.results ?? []).map((r) => ({ ...r, enabled: r.enabled === 1 })),
    });
  });

  app.post("/approval-rules/custom", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as {
      service?: unknown;
      method?: unknown;
      path_prefix?: unknown;
      summary?: unknown;
      severity?: unknown;
    } | null;
    const service = parseCustomService(body?.service);
    if (!service) return c.json({ error: "service must be '*' or a valid service ID" }, 400);
    const method = parseCustomMethod(body?.method);
    if (!method) return c.json({ error: "method must be '*' or a valid HTTP method" }, 400);
    const pathPrefix = parseCustomPathPrefix(body?.path_prefix);
    if (!pathPrefix) return c.json({ error: "path_prefix must start with '/' and be at most 200 characters" }, 400);
    const summary = parseCustomSummary(body?.summary);
    if (!summary) return c.json({ error: "summary is required and must be at most 160 characters" }, 400);
    const severityRaw = body?.severity === undefined ? "high" : body.severity;
    if (typeof severityRaw !== "string" || !VALID_CUSTOM_SEVERITIES.has(severityRaw as CustomRuleSeverity)) {
      return c.json({ error: "severity must be 'medium', 'high', or 'critical'" }, 400);
    }

    const countRow = await c.env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM custom_approval_rules WHERE owner_admin_id = ?",
    )
      .bind(admin.adminId)
      .first<{ cnt: number }>();
    if (Number(countRow?.cnt ?? 0) >= MAX_CUSTOM_APPROVAL_RULES) {
      return c.json({ error: `Maximum of ${MAX_CUSTOM_APPROVAL_RULES} custom approval rules reached` }, 400);
    }

    const severity = severityRaw as CustomRuleSeverity;
    const id = "car_" + crypto.randomUUID().replace(/-/g, "");
    const nowSec = Math.floor(Date.now() / 1000);
    await c.env.DB.prepare(
      `INSERT INTO custom_approval_rules
         (id, owner_admin_id, service, method, path_prefix, summary, severity, enabled, created_at, updated_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
    )
      .bind(id, admin.adminId, service, method, pathPrefix, summary, severity, nowSec, nowSec)
      .run();
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip: clientIp(c.req.raw),
      scope: "*",
      service: "nooops",
      method: "POST",
      path: "/api/approval-rules/custom",
      status: 201,
      durationMs: 0,
      outcome: "approval_rules_changed",
    });
    return c.json(
      {
        rule: {
          id,
          service,
          method,
          path_prefix: pathPrefix,
          summary,
          severity,
          enabled: true,
          created_at: nowSec,
          updated_at: nowSec,
        },
      },
      201,
    );
  });

  app.patch("/approval-rules/custom/:id", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const existing = await c.env.DB.prepare(
      `SELECT id, service, method, path_prefix, summary, severity, enabled, created_at, updated_at
       FROM custom_approval_rules WHERE id = ? AND owner_admin_id = ?`,
    )
      .bind(id, admin.adminId)
      .first<Omit<CustomApprovalRule, "owner_admin_id">>();
    if (!existing) return c.json({ error: "Custom approval rule not found" }, 404);

    const body = (await c.req.json().catch(() => null)) as {
      service?: unknown;
      method?: unknown;
      path_prefix?: unknown;
      summary?: unknown;
      severity?: unknown;
      enabled?: unknown;
      totp_code?: string;
    } | null;

    let nextService = existing.service;
    if (body && "service" in body && body.service !== undefined) {
      const parsed = parseCustomService(body.service);
      if (!parsed) return c.json({ error: "service must be '*' or a valid service ID" }, 400);
      nextService = parsed;
    }
    let nextMethod = existing.method;
    if (body && "method" in body && body.method !== undefined) {
      const parsed = parseCustomMethod(body.method);
      if (!parsed) return c.json({ error: "method must be '*' or a valid HTTP method" }, 400);
      nextMethod = parsed;
    }
    let nextPathPrefix = existing.path_prefix;
    if (body && "path_prefix" in body && body.path_prefix !== undefined) {
      const parsed = parseCustomPathPrefix(body.path_prefix);
      if (!parsed) return c.json({ error: "path_prefix must start with '/' and be at most 200 characters" }, 400);
      nextPathPrefix = parsed;
    }
    let nextSummary = existing.summary;
    if (body && "summary" in body && body.summary !== undefined) {
      const parsed = parseCustomSummary(body.summary);
      if (!parsed) return c.json({ error: "summary is required and must be at most 160 characters" }, 400);
      nextSummary = parsed;
    }
    let nextSeverity = existing.severity;
    if (body && "severity" in body && body.severity !== undefined) {
      if (typeof body.severity !== "string" || !VALID_CUSTOM_SEVERITIES.has(body.severity as CustomRuleSeverity)) {
        return c.json({ error: "severity must be 'medium', 'high', or 'critical'" }, 400);
      }
      nextSeverity = body.severity as CustomRuleSeverity;
    }
    let nextEnabled = existing.enabled === 1;
    if (body && "enabled" in body && body.enabled !== undefined) {
      if (typeof body.enabled !== "boolean") return c.json({ error: "enabled boolean required" }, 400);
      nextEnabled = body.enabled;
    }

    const severityRank: Record<string, number> = { medium: 1, high: 2, critical: 3 };
    const severityWeakened = (severityRank[nextSeverity] ?? 0) < (severityRank[existing.severity] ?? 0);
    const serviceWeakened = nextService !== existing.service && nextService !== "*";
    const methodWeakened = nextMethod !== existing.method && nextMethod !== "*";
    const pathWeakened = nextPathPrefix !== existing.path_prefix && !isPrefixCoveredBy(existing.path_prefix, nextPathPrefix);
    const summaryChanged = nextSummary !== existing.summary;
    const needsStepUp =
      body?.enabled === false ||
      severityWeakened ||
      serviceWeakened ||
      methodWeakened ||
      pathWeakened ||
      summaryChanged;

    if (needsStepUp) {
      if (!body?.totp_code) {
        return c.json({ error: "Enter a fresh 6-digit code to edit, disable, or weaken this approval rule" }, 400);
      }
      const kek = await importKekForVersion(c.env);
      const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
        forceSingleUse: true,
        env: c.env,
      });
      if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    }

    const nowSec = Math.floor(Date.now() / 1000);
    await c.env.DB.prepare(
      `UPDATE custom_approval_rules
       SET service = ?, method = ?, path_prefix = ?, summary = ?, severity = ?, enabled = ?, updated_at = ?
       WHERE id = ? AND owner_admin_id = ?`,
    )
      .bind(nextService, nextMethod, nextPathPrefix, nextSummary, nextSeverity, nextEnabled ? 1 : 0, nowSec, id, admin.adminId)
      .run();
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip: clientIp(c.req.raw),
      scope: "*",
      service: "nooops",
      method: "PATCH",
      path: `/api/approval-rules/custom/${id}`,
      status: 200,
      durationMs: 0,
      outcome: "approval_rules_changed",
    });
    return c.json({
      ok: true,
      rule: {
        id,
        service: nextService,
        method: nextMethod,
        path_prefix: nextPathPrefix,
        summary: nextSummary,
        severity: nextSeverity,
        enabled: nextEnabled,
        created_at: existing.created_at,
        updated_at: nowSec,
      },
    });
  });

  app.delete("/approval-rules/custom/:id", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const existing = await c.env.DB.prepare(
      "SELECT id FROM custom_approval_rules WHERE id = ? AND owner_admin_id = ?",
    )
      .bind(id, admin.adminId)
      .first<{ id: string }>();
    if (!existing) return c.json({ error: "Custom approval rule not found" }, 404);
    const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
    if (!body?.totp_code) {
      return c.json({ error: "Enter a fresh 6-digit code to delete this approval rule" }, 400);
    }
    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
      forceSingleUse: true,
      env: c.env,
    });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    await c.env.DB.prepare("DELETE FROM custom_approval_rules WHERE id = ? AND owner_admin_id = ?")
      .bind(id, admin.adminId)
      .run();
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip: clientIp(c.req.raw),
      scope: "*",
      service: "nooops",
      method: "DELETE",
      path: `/api/approval-rules/custom/${id}`,
      status: 200,
      durationMs: 0,
      outcome: "approval_rules_changed",
    });
    return c.json({ ok: true, id });
  });

  // ── 15-minute approve-a-pattern grants ─────────────────────────────────────

  app.get("/approval-grants", async (c) => {
    const admin = c.get("admin");
    const nowSec = Math.floor(Date.now() / 1000);
    const rows = await c.env.DB.prepare(
      `SELECT g.id, g.device_id, d.name AS device_name, g.scope, g.service, g.method, g.host, g.path_prefix, g.created_at, g.expires_at
       FROM approval_pattern_grants g
       LEFT JOIN devices d ON d.id = g.device_id AND d.owner_admin_id = g.owner_admin_id
       WHERE g.owner_admin_id = ? AND g.revoked_at IS NULL AND g.expires_at > ?
       ORDER BY g.created_at DESC`,
    )
      .bind(admin.adminId, nowSec)
      .all();
    return c.json({ grants: rows.results ?? [] });
  });

  app.delete("/approval-grants/:id", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const nowSec = Math.floor(Date.now() / 1000);
    const res = await c.env.DB.prepare(
      "UPDATE approval_pattern_grants SET revoked_at = ? WHERE id = ? AND owner_admin_id = ? AND revoked_at IS NULL",
    )
      .bind(nowSec, id, admin.adminId)
      .run();
    if ((res.meta?.changes ?? 0) === 0) return c.json({ error: "Pattern grant not found" }, 404);
    return c.json({ ok: true, id });
  });

  // `all` switches approvals on or off for the whole account. Turning protection
  // off needs a fresh single-use code; turning it on does not.
  app.patch("/approval-rules/:id", async (c) => {
    const admin = c.get("admin");
    const param = c.req.param("id");
    const ruleId = param === "all" ? MASTER_RULE_ID : param;
    if (!isKnownRuleId(ruleId)) return c.json({ error: "Unknown rule" }, 404);
    const body = (await c.req.json().catch(() => null)) as { enabled?: boolean; totp_code?: string } | null;
    if (typeof body?.enabled !== "boolean") return c.json({ error: "enabled boolean required" }, 400);
    if (!body.enabled) {
      if (!body.totp_code) return c.json({ error: "Enter a fresh 6-digit code to turn this protection off" }, 400);
      const kek = await importKekForVersion(c.env);
      const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
        forceSingleUse: true,
        env: c.env,
      });
      if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    }
    const nowSec = Math.floor(Date.now() / 1000);
    await c.env.DB.prepare(
      `INSERT INTO approval_rules (owner_admin_id, rule_id, enabled, updated_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(owner_admin_id, rule_id) DO UPDATE SET enabled = excluded.enabled, updated_at = excluded.updated_at`,
    )
      .bind(admin.adminId, ruleId, body.enabled ? 1 : 0, nowSec)
      .run();
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip: clientIp(c.req.raw),
      scope: "*",
      service: "nooops",
      method: "PATCH",
      path: `/api/approval-rules/${param}`,
      status: 200,
      durationMs: 0,
      outcome: "approval_rules_changed",
    });
    return c.json({ ok: true, id: param, enabled: body.enabled });
  });
}
