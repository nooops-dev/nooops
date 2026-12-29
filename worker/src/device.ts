import { Hono } from "hono";
import { sanitizeSingleLineText } from "@nooops/shared";
import type { Env } from "./env.js";
import { generateToken, randomBytes, sha256Hex } from "./crypto.js";
import { recordAudit } from "./audit.js";
import { denyPendingForDevices } from "./approvals.js";
import { checkIpRateLimit } from "./auth.js";

const CROCKFORD = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const WORDS = [
  "amber", "anchor", "apple", "badge", "bamboo", "beacon", "cedar", "cloud",
  "cobalt", "copper", "coral", "crimson", "delta", "ember", "falcon", "fern",
  "fjord", "flint", "forest", "glacier", "granite", "harbor", "hazel", "horizon",
  "indigo", "iris", "jade", "jasper", "kestrel", "lantern", "larch", "laurel",
  "lunar", "maple", "meadow", "meteor", "moss", "nebula", "nectar", "oak",
  "obsidian", "olive", "onyx", "opal", "orchid", "osprey", "pebble", "phoenix",
  "pine", "plume", "quartz", "raven", "redwood", "river", "robin", "saffron",
  "sage", "sequoia", "silver", "slate", "sparrow", "spruce", "summit", "topaz",
];

export function generateUserCode(): string {
  const bytes = randomBytes(8);
  let out = "";
  for (let i = 0; i < 8; i++) {
    out += CROCKFORD[bytes[i]! % CROCKFORD.length];
    if (i === 3) out += "-";
  }
  return out;
}

export function generateConfirmationPhrase(): string {
  const b = randomBytes(3);
  return `${WORDS[b[0]! % WORDS.length]}-${WORDS[b[1]! % WORDS.length]}-${WORDS[b[2]! % WORDS.length]}`;
}

export function clientIp(req: Request): string {
  return req.headers.get("cf-connecting-ip") ?? req.headers.get("x-real-ip") ?? "unknown";
}

const SAFE_STORAGE_BACKEND_RE = /^[a-zA-Z0-9._-]{1,32}$/;
const SAFE_CLI_VERSION_RE = /^[a-zA-Z0-9._+-]{1,32}$/;

function sanitizeStorageBackend(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed && SAFE_STORAGE_BACKEND_RE.test(trimmed) ? trimmed : null;
}

function sanitizeCliVersion(value: unknown): string | null {
  if (typeof value !== "string") return null;
  const trimmed = value.trim();
  return trimmed && SAFE_CLI_VERSION_RE.test(trimmed) ? trimmed : null;
}

function normalizeDeviceOrigin(rawOrigin: string | undefined): string {
  if (typeof rawOrigin === "string" && rawOrigin.trim()) {
    try {
      const parsed = new URL(rawOrigin.trim());
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.origin;
      }
    } catch {
      // fall through
    }
  }
  return "https://nooops.dev";
}

export const deviceRoutes = new Hono<{ Bindings: Env }>();

deviceRoutes.use("*", async (c, next) => {
  await next();
  c.header("Cache-Control", "private, no-store");
});

/**
 * Laptop initiates pairing (unauthenticated, IP-rate-limited in D1 & edge WAF).
 * Returns user_code (XXXX-XXXX), 3-word confirmation phrase, and a 256-bit device_code.
 */
deviceRoutes.post("/start", async (c) => {
  const ip = clientIp(c.req.raw);
  const rl = await checkIpRateLimit(c.env.DB, "device-start", ip, 20, 900);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many pairing requests. Please try again later." }, 429);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  // Purge expired pending requests opportunistically
  await c.env.DB.prepare("DELETE FROM device_requests WHERE expires_at < ?").bind(nowSec).run();

  const body = (await c.req.json().catch(() => null)) as { scope?: string; os?: string; signing_key_id?: string } | null;
  const signingKeyId = body?.signing_key_id;
  if (signingKeyId !== undefined && (typeof signingKeyId !== "string" ||
      !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(signingKeyId))) {
    return c.json({ error: "Invalid signing key ID" }, 400);
  }
  // A pending request carries a suggestion only. Approval writes the actual grant.
  const requestedServices = signingKeyId ? JSON.stringify([signingKeyId]) : null;
  const rawScope = typeof body?.scope === "string" ? sanitizeSingleLineText(body.scope).trim().slice(0, 200) : "";
  const requestedScope = rawScope && rawScope.includes("/") ? rawScope : null;

  const id = crypto.randomUUID();
  const userCode = generateUserCode();
  const deviceCode = generateToken("ndc_", 32);
  const deviceCodeHash = await sha256Hex(deviceCode);
  const phrase = generateConfirmationPhrase();
  const ua = sanitizeSingleLineText(c.req.header("user-agent") ?? "unknown").trim().slice(0, 200) || "unknown";
  const deviceOs = typeof body?.os === "string" ? sanitizeSingleLineText(body.os).trim().slice(0, 64) : "";
  const expiresAt = nowSec + 300; // 5 minutes

  await c.env.DB.prepare(
    `INSERT INTO device_requests
      (id, user_code, device_code_hash, confirmation_phrase, ip, user_agent, os, status, requested_scope, allowed_services_json, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?)`,
  )
    .bind(id, userCode, deviceCodeHash, phrase, ip, ua, deviceOs, requestedScope, requestedServices, expiresAt, nowSec)
    .run();

  const origin = normalizeDeviceOrigin(c.env.APP_ORIGIN);
  return c.json({
    user_code: userCode,
    signing_key_id: signingKeyId,
    device_code: deviceCode,
    confirmation_phrase: phrase,
    verification_uri: `${origin}/approve`,
    verification_uri_complete: `${origin}/approve?code=${encodeURIComponent(userCode)}`,
    expires_in: 300,
    interval: 5,
  });
});

/**
 * Laptop polls for approval. Enforces 5-second minimum interval.
 */
deviceRoutes.post("/poll", async (c) => {
  const body = (await c.req.json().catch(() => null)) as {
    device_code?: string;
    device_name?: string;
    os?: string;
    storage_backend?: string;
    cli_version?: string;
  } | null;
  if (!body?.device_code) {
    return c.json({ error: "device_code required" }, 400);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const hash = await sha256Hex(body.device_code);
  const row = await c.env.DB.prepare(
    `SELECT id, status, scopes_json, ttl_seconds, max_calls, policy_preset, allowed_services_json,
            daily_call_limit, approved_by_admin_id, approved_at, expires_at, last_polled_at, os, user_agent
     FROM device_requests WHERE device_code_hash = ? AND kind = 'device'`,
  )
    .bind(hash)
    .first<{
      id: string;
      status: string;
      scopes_json: string;
      ttl_seconds: number | null;
      max_calls: number | null;
      policy_preset: string;
      allowed_services_json: string | null;
      daily_call_limit: number | null;
      approved_by_admin_id: string | null;
      approved_at: number | null;
      expires_at: number;
      last_polled_at: number;
      os: string;
      user_agent: string;
    }>();

  if (!row) {
    return c.json({ error: "invalid_grant" }, 400);
  }
  if (row.expires_at < nowSec) {
    return c.json({ status: "expired" }, 400);
  }
  if (nowSec - row.last_polled_at < 4) {
    return c.json({ status: "slow_down" }, 429);
  }

  await c.env.DB.prepare("UPDATE device_requests SET last_polled_at = ? WHERE id = ? AND kind = 'device'")
    .bind(nowSec, row.id)
    .run();

  if (row.status === "pending") {
    return c.json({ status: "pending" });
  }
  if (row.status === "denied") {
    return c.json({ status: "denied" }, 403);
  }
  if (row.status === "consumed") {
    return c.json({ error: "already_consumed" }, 400);
  }
  if (row.status !== "approved" || !row.approved_by_admin_id) {
    return c.json({ error: "invalid_grant" }, 400);
  }
  const ownerActive = await c.env.DB.prepare(
    "SELECT 1 AS ok FROM admins WHERE id = ? AND suspended_at IS NULL",
  )
    .bind(row.approved_by_admin_id)
    .first<{ ok: number }>();
  if (!ownerActive) {
    return c.json({ status: "denied", error: "account_suspended" }, 403);
  }

  // Validate all grant state and sanitize fields BEFORE transitioning status to 'consumed'
  // so malformed payloads or transient failures never burn an approved pairing request.
  let parsedScopes: string[];
  try {
    const parsed: unknown = JSON.parse(row.scopes_json);
    if (!Array.isArray(parsed)) {
      return c.json({ error: "invalid_grant" }, 400);
    }
    parsedScopes = parsed.filter((s): s is string => typeof s === "string");
  } catch {
    return c.json({ error: "invalid_grant" }, 400);
  }

  const expiresAt = row.ttl_seconds ? (row.approved_at ?? nowSec) + row.ttl_seconds : null;
  if (expiresAt !== null && expiresAt <= nowSec) {
    return c.json({ status: "expired" }, 400);
  }

  const deviceId = crypto.randomUUID();
  const rawToken = generateToken("nooops_dev_", 32);
  const tokenHash = await sha256Hex(rawToken);
  const ip = clientIp(c.req.raw);
  const deviceName = sanitizeSingleLineText(body.device_name ?? "Laptop").trim().slice(0, 80) || "Laptop";
  const rawOs =
    (typeof body.os === "string" ? body.os.trim() : "") ||
    row.os ||
    (c.req.header("user-agent") ?? row.user_agent ?? "");
  const deviceOs = sanitizeSingleLineText(rawOs).trim().slice(0, 120);
  const storageBackend = sanitizeStorageBackend(body.storage_backend);
  const cliVersion = sanitizeCliVersion(body.cli_version);
  const policyPreset = row.policy_preset || "full";
  const allowedServicesJson = row.allowed_services_json ?? null;
  const dailyCallLimit = row.daily_call_limit ?? null;
  const normalizedScopesJson = JSON.stringify(parsedScopes);

  // Atomically claim the approved request and insert the new device in a single batch transaction
  // so concurrent polls cannot mint multiple tokens AND a transient DB error rolls back cleanly.
  const batchRes = await c.env.DB.batch([
    c.env.DB.prepare(
      "UPDATE device_requests SET status = 'consumed', device_id = ? WHERE id = ? AND status = 'approved' AND kind = 'device' AND expires_at >= ?",
    ).bind(deviceId, row.id, nowSec),
    c.env.DB.prepare(
      `INSERT INTO devices (
         id, owner_admin_id, name, os, token_hash, scopes_json, ip_created, last_ip, last_seen_at,
         expires_at, max_calls, calls_used, policy_preset, allowed_services_json, daily_call_limit,
         daily_calls_used, daily_calls_day, daily_spend_limit_micro_usd, github_repo_only, storage_backend, cli_version, created_at
       )
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, ?, ?, 0, NULL, daily_spend_limit_micro_usd, github_repo_only, ?, ?, ?
       FROM device_requests
       WHERE id = ? AND status = 'consumed' AND device_id = ?`,
    ).bind(
      deviceId,
      row.approved_by_admin_id,
      deviceName,
      deviceOs,
      tokenHash,
      normalizedScopesJson,
      ip,
      ip,
      nowSec,
      expiresAt,
      row.max_calls ?? null,
      policyPreset,
      allowedServicesJson,
      dailyCallLimit,
      storageBackend,
      cliVersion,
      nowSec,
      row.id,
      deviceId,
    ),
  ]);

  if ((batchRes[0]?.meta?.changes ?? 0) !== 1 || (batchRes[1]?.meta?.changes ?? 0) !== 1) {
    return c.json({ error: "already_consumed" }, 409);
  }

  try {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: row.approved_by_admin_id,
      actorType: "system",
      actorId: deviceId,
      ip,
      scope: normalizedScopesJson,
      service: "nooops",
      method: "POST",
      path: "/api/device/poll",
      status: 200,
      durationMs: 0,
      outcome: "device_approved",
    });
  } catch (err) {
    console.error("[nooops] device poll audit write failed:", err);
  }

  return c.json({
    status: "approved",
    device_id: deviceId,
    device_token: rawToken,
    scopes: parsedScopes,
    expires_at: expiresAt,
  });
});

/**
 * Device revokes its own server-side grant on disconnect.
 */
deviceRoutes.post("/disconnect", async (c) => {
  const authHeader = c.req.header("authorization") ?? "";
  if (!authHeader.startsWith("Bearer ")) {
    return c.json({ error: "Missing device token" }, 401);
  }
  const rawToken = authHeader.slice("Bearer ".length).trim();
  if (rawToken.startsWith("nooops_dcy_")) {
    const { handleDecoyTrigger } = await import("./decoy.js");
    await handleDecoyTrigger(c.env, rawToken, clientIp(c.req.raw), "POST", "/api/device/disconnect").catch(() => false);
    return c.json({ ok: true, revoked: false });
  }
  const tokenHash = await sha256Hex(rawToken);
  const nowSec = Math.floor(Date.now() / 1000);
  const device = await c.env.DB.prepare(
    "SELECT id, owner_admin_id FROM devices WHERE token_hash = ? AND revoked_at IS NULL",
  )
    .bind(tokenHash)
    .first<{ id: string; owner_admin_id: string | null }>();

  if (!device) {
    return c.json({ ok: true, revoked: false });
  }

  await c.env.DB.prepare("UPDATE devices SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL")
    .bind(nowSec, device.id)
    .run();
  if (device.owner_admin_id) {
    await denyPendingForDevices(c.env.DB, device.owner_admin_id, device.id, nowSec, "device_revoked").catch(() => undefined);
    await c.env.DB.prepare(
      "UPDATE approval_pattern_grants SET revoked_at = ? WHERE owner_admin_id = ? AND device_id = ? AND revoked_at IS NULL",
    )
      .bind(nowSec, device.owner_admin_id, device.id)
      .run()
      .catch(() => undefined);
  }

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: device.owner_admin_id,
    actorType: "device",
    actorId: device.id,
    ip: clientIp(c.req.raw),
    scope: "device",
    service: "nooops",
    method: "POST",
    path: "/api/device/disconnect",
    status: 200,
    durationMs: 0,
    outcome: "device_revoked",
  });

  return c.json({ ok: true, revoked: true });
});
