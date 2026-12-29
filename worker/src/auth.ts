import { Hono, type Context, type Next } from "hono";
import { evaluatePassword } from "@nooops/shared";
import type { Env } from "./env.js";
import {
  PASSWORD_KDF_CHAINED_600K,
  PASSWORD_KDF_LEGACY,
  STRONG_PBKDF2_ITERATIONS,
  activeKekVersion,
  buildOtpAuthUri,
  constantTimeEqual,
  decryptWithAad,
  encryptWithAad,
  generateToken,
  generateTotpSecretBase32,
  hashPassword,
  hmacSha256Hex,
  importKekForVersion,
  randomBytes,
  sha256Hex,
  verifyPassword,
  verifyTotpCode,
  type KekEnvLike,
} from "./crypto.js";
import { recordAudit } from "./audit.js";
import { clientIp } from "./device.js";
import { INVITE_INVALID, claimInviteStmt, findInvite, hasLiveClaim, inviteUsable, useInvite } from "./invites.js";
import { accountLabel, hasAdminPage, isSiteAdmin } from "./site-admin.js";
import { codesGoToServerLog, registrationMode, registrationState } from "./registration.js";
import { renderEmail, sendNoOopsEmail } from "./email.js";
import { newCodeEmail, passwordAlert, resetPasswordEmail, signUpCodeEmail } from "./email-messages.js";
import { alertOwner, browserName } from "./security-alert.js";

const te = new TextEncoder();
const SESSION_COOKIE = "nooops_session";
const HOST_SESSION_COOKIE = "__Host-nooops_session";
const REG_ENROLL_COOKIE = "nooops_reg_enroll";
const SESSION_TTL_SECS = 12 * 3600; // 12 hours absolute session lifetime
const SESSION_IDLE_TTL_SECS = 4 * 3600; // 4 hours idle timeout
// "Keep me signed in on this device" (off by default). Sensitive actions still ask for a 2FA code.
const REMEMBER_TTL_SECS = 30 * 86_400;
const REMEMBER_IDLE_TTL_SECS = 7 * 86_400;
/** Dates of the documents the sign-up form links to. Update when nooops.dev publishes a new version. */
export const TERMS_VERSION = "terms 2026-12-15, eula 2026-12-15, privacy 2026-12-26";
const REG_ENROLL_TTL_SECS = 15 * 60;
const MAX_TOTP_FAILS = 5;
const LOCKOUT_SECS = 15 * 60;
const MAX_EMAIL_VERIFY_FAILS = 5;
const CROCKFORD_BASE32 = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
// Constant dummy values for timing equalization when username does not exist
const DUMMY_PASSWORD_HASH_B64 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=";
const DUMMY_PASSWORD_SALT_B64 = "AAAAAAAAAAAAAAAAAAAAAA==";

export const STRICT_EMAIL_RE = /^[^\s@<>"'/]+@[^\s@<>"'/]+\.[^\s@<>"'/]{2,}$/;

export interface AdminContext {
  adminId: string;
  username: string;
  sessionId: string;
  csrfToken: string;
}

type AppContext = Context<{ Bindings: Env; Variables: { admin: AdminContext } }>;

async function constantTimeEqualStrings(a: string, b: string): Promise<boolean> {
  const [da, db] = await Promise.all([
    crypto.subtle.digest("SHA-256", te.encode(a)),
    crypto.subtle.digest("SHA-256", te.encode(b)),
  ]);
  const digestMatch = constantTimeEqual(new Uint8Array(da), new Uint8Array(db));
  return a.length === b.length && digestMatch;
}

function safeAppOrigin(appOrigin: string | undefined): string | null {
  if (!appOrigin || !appOrigin.trim()) return null;
  try {
    const parsed = new URL(appOrigin.trim());
    if (parsed.protocol === "https:" || parsed.protocol === "http:") {
      return parsed.origin;
    }
    return null;
  } catch {
    return null;
  }
}

export function parseCookie(header: string | undefined, name: string): string | null {
  if (!header) return null;
  for (const part of header.split(";")) {
    const idx = part.indexOf("=");
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    if (k === name) {
      try {
        return decodeURIComponent(part.slice(idx + 1).trim());
      } catch {
        return null;
      }
    }
  }
  return null;
}

function readSessionToken(cookieHeader: string | undefined): string | null {
  return parseCookie(cookieHeader, HOST_SESSION_COOKIE) ?? parseCookie(cookieHeader, SESSION_COOKIE);
}

function setSessionCookie(c: Context, rawToken: string, maxAge = SESSION_TTL_SECS): void {
  const isHttps = c.req.url.startsWith("https://");
  const cookieName = isHttps ? HOST_SESSION_COOKIE : SESSION_COOKIE;
  const attrs = [
    `${cookieName}=${encodeURIComponent(rawToken)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Lax",
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) attrs.push("Secure");
  c.header("Set-Cookie", attrs.join("; "), { append: true });
}

export function clearSessionCookie(c: Context): void {
  const isHttps = c.req.url.startsWith("https://");
  const names = isHttps ? [HOST_SESSION_COOKIE, SESSION_COOKIE] : [SESSION_COOKIE];
  for (const name of names) {
    const attrs = [`${name}=`, "Path=/", "HttpOnly", "SameSite=Lax", "Max-Age=0"];
    if (isHttps) attrs.push("Secure");
    c.header("Set-Cookie", attrs.join("; "), { append: true });
  }
}

function setEnrollCookie(c: Context, rawToken: string, maxAge = REG_ENROLL_TTL_SECS): void {
  const isHttps = c.req.url.startsWith("https://");
  const attrs = [
    `${REG_ENROLL_COOKIE}=${encodeURIComponent(rawToken)}`,
    "Path=/",
    "HttpOnly",
    "SameSite=Strict",
    `Max-Age=${maxAge}`,
  ];
  if (isHttps) attrs.push("Secure");
  c.header("Set-Cookie", attrs.join("; "), { append: true });
}

function clearEnrollCookie(c: Context): void {
  const isHttps = c.req.url.startsWith("https://");
  const attrs = [`${REG_ENROLL_COOKIE}=`, "Path=/", "HttpOnly", "SameSite=Strict", "Max-Age=0"];
  if (isHttps) attrs.push("Secure");
  c.header("Set-Cookie", attrs.join("; "), { append: true });
}

async function computeEnrollToken(
  kekB64: string,
  adminId: string,
  email: string,
  passwordSalt: string,
): Promise<string> {
  return hmacSha256Hex(kekB64, "register-enroll", `${adminId}|${email}|${passwordSalt}`);
}

export function clearGitHubStateCookie(c: Context): void {
  const isHttps = c.req.url.startsWith("https://");
  const attrs = ["nooops_gh_state=", "Path=/api/github/oauth", "HttpOnly", "SameSite=Lax", "Max-Age=0"];
  if (isHttps) attrs.push("Secure");
  c.header("Set-Cookie", attrs.join("; "), { append: true });
}

function isSessionExpiredOrIdle(
  row: { expires_at: number; last_seen_at?: number | null; remember: number },
  nowSec: number,
): boolean {
  if (row.expires_at < nowSec) return true;
  const lastSeen = row.last_seen_at ?? 0;
  const idleLimit = row.remember === 1 ? REMEMBER_IDLE_TTL_SECS : SESSION_IDLE_TTL_SECS;
  if (lastSeen > 0 && nowSec - lastSeen > idleLimit) return true;
  return false;
}

/** Ends a WHERE clause: nothing that belongs to a suspended account is accepted. */
export function notSuspended(ownerColumn: string): string {
  return `AND NOT EXISTS (SELECT 1 FROM admins sus WHERE sus.id = ${ownerColumn} AND sus.suspended_at IS NOT NULL)`;
}

export async function resolveSessionAdminId(
  db: D1Database,
  cookieHeader: string | undefined,
): Promise<string | null> {
  const rawToken = readSessionToken(cookieHeader);
  if (!rawToken) return null;
  const nowSec = Math.floor(Date.now() / 1000);
  const tokenHash = await sha256Hex(rawToken);
  const row = await db
    .prepare(`SELECT admin_id, expires_at, last_seen_at, remember FROM sessions WHERE token_hash = ? ${notSuspended("admin_id")}`)
    .bind(tokenHash)
    .first<{ admin_id: string; expires_at: number; last_seen_at: number; remember: number }>();
  if (!row || isSessionExpiredOrIdle(row, nowSec)) return null;
  return row.admin_id;
}

export async function checkIpRateLimit(
  db: D1Database,
  routeKey: string,
  ip: string,
  limit: number,
  windowSecs: number,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  const ipHash = (await sha256Hex(`${routeKey}|${ip}`)).slice(0, 32);
  const bucketKey = `auth:${routeKey}:${ipHash}`;
  const windowStart = Math.floor(nowSec / windowSecs) * windowSecs;
  const admitted = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, window_start, count)
       VALUES (?, ?, 1)
       ON CONFLICT(bucket_key) DO UPDATE SET
         window_start = excluded.window_start,
         count = CASE
           WHEN rate_limits.window_start != excluded.window_start THEN 1
           ELSE rate_limits.count + 1
         END
       WHERE rate_limits.window_start != excluded.window_start OR rate_limits.count < ?
       RETURNING count`,
    )
    .bind(bucketKey, windowStart, limit)
    .first<{ count: number }>();

  if (!admitted) {
    return { allowed: false, retryAfterSec: Math.max(1, windowStart + windowSecs - nowSec) };
  }
  return { allowed: true, retryAfterSec: 0 };
}

async function checkSlidingCooldown(
  db: D1Database,
  routeKey: string,
  key: string,
  cooldownSecs: number,
  nowSec = Math.floor(Date.now() / 1000),
): Promise<{ allowed: boolean; retryAfterSec: number }> {
  const keyHash = (await sha256Hex(`${routeKey}|${key}`)).slice(0, 32);
  const bucketKey = `auth:${routeKey}:${keyHash}`;
  const existing = await db
    .prepare("SELECT window_start FROM rate_limits WHERE bucket_key = ?")
    .bind(bucketKey)
    .first<{ window_start: number }>();
  if (existing && nowSec - existing.window_start < cooldownSecs) {
    return {
      allowed: false,
      retryAfterSec: Math.max(1, cooldownSecs - (nowSec - existing.window_start)),
    };
  }
  const admitted = await db
    .prepare(
      `INSERT INTO rate_limits (bucket_key, window_start, count)
       VALUES (?, ?, 1)
       ON CONFLICT(bucket_key) DO UPDATE SET
         window_start = excluded.window_start,
         count = 1
       WHERE excluded.window_start - rate_limits.window_start >= ?
       RETURNING count`,
    )
    .bind(bucketKey, nowSec, cooldownSecs)
    .first<{ count: number }>();
  if (!admitted) {
    return { allowed: false, retryAfterSec: cooldownSecs };
  }
  return { allowed: true, retryAfterSec: 0 };
}

function encodeCrockford80Bits(bytes: Uint8Array): string {
  // 10 random bytes = 80 bits = 16 exact 5-bit Crockford Base32 symbols
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < 10; i++) {
    value = (value << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 5) {
      out += CROCKFORD_BASE32[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  return `${out.slice(0, 4)}-${out.slice(4, 8)}-${out.slice(8, 12)}-${out.slice(12, 16)}`;
}

async function recordFailedAdminSecondFactor(
  db: D1Database,
  adminId: string,
  nowSec: number,
): Promise<{ failedAttempts: number; lockedUntil: number; locked: boolean }> {
  const lockTarget = nowSec + LOCKOUT_SECS;
  const updated = await db
    .prepare(
      `UPDATE admins
       SET failed_totp_attempts = CASE
             WHEN locked_until > 0 AND locked_until <= ? THEN 1
             ELSE failed_totp_attempts + 1
           END,
           locked_until = CASE
             WHEN (CASE WHEN locked_until > 0 AND locked_until <= ? THEN 1 ELSE failed_totp_attempts + 1 END) >= ?
               THEN ?
             ELSE 0
           END
       WHERE id = ? AND locked_until <= ?
       RETURNING failed_totp_attempts, locked_until`,
    )
    .bind(nowSec, nowSec, MAX_TOTP_FAILS, lockTarget, adminId, nowSec)
    .first<{ failed_totp_attempts: number; locked_until: number }>();

  if (!updated) {
    return { failedAttempts: MAX_TOTP_FAILS, lockedUntil: lockTarget, locked: true };
  }
  return {
    failedAttempts: updated.failed_totp_attempts,
    lockedUntil: updated.locked_until,
    locked: updated.locked_until > nowSec,
  };
}

async function recordFailedEmailVerify(
  db: D1Database,
  adminId: string,
  nowSec: number,
): Promise<{ failedAttempts: number; lockedUntil: number; locked: boolean }> {
  const lockTarget = nowSec + LOCKOUT_SECS;
  const updated = await db
    .prepare(
      `UPDATE admins
       SET failed_verify_attempts = CASE
             WHEN verify_locked_until > 0 AND verify_locked_until <= ? THEN 1
             ELSE failed_verify_attempts + 1
           END,
           verify_locked_until = CASE
             WHEN (CASE WHEN verify_locked_until > 0 AND verify_locked_until <= ? THEN 1 ELSE failed_verify_attempts + 1 END) >= ?
               THEN ?
             ELSE 0
           END
       WHERE id = ? AND verify_locked_until <= ?
       RETURNING failed_verify_attempts, verify_locked_until`,
    )
    .bind(nowSec, nowSec, MAX_EMAIL_VERIFY_FAILS, lockTarget, adminId, nowSec)
    .first<{ failed_verify_attempts: number; verify_locked_until: number }>();

  if (!updated) {
    return { failedAttempts: MAX_EMAIL_VERIFY_FAILS, lockedUntil: lockTarget, locked: true };
  }
  return {
    failedAttempts: updated.failed_verify_attempts,
    lockedUntil: updated.verify_locked_until,
    locked: updated.verify_locked_until > nowSec,
  };
}

export async function generateRecoveryCodeBatch(
  db: D1Database,
  adminId: string,
): Promise<{ codes: string[]; stmts: D1PreparedStatement[] }> {
  const codes: string[] = [];
  const stmts: D1PreparedStatement[] = [];
  for (let i = 0; i < 8; i++) {
    const rawCode = encodeCrockford80Bits(randomBytes(10));
    codes.push(rawCode);
    const codeHash = await sha256Hex(rawCode);
    stmts.push(
      db
        .prepare("INSERT INTO recovery_codes (id, admin_id, code_hash) VALUES (?, ?, ?)")
        .bind(crypto.randomUUID(), adminId, codeHash),
    );
  }
  return { codes, stmts };
}

export async function verifyAndConsumeRecoveryCode(
  db: D1Database,
  adminId: string,
  rawCode: string,
  auditCtx?: { ip?: string; path?: string },
): Promise<boolean> {
  const nowSec = Math.floor(Date.now() / 1000);
  const ip = auditCtx?.ip ?? "unknown";
  const path = auditCtx?.path ?? "/api/auth/recovery";

  const admin = await db
    .prepare("SELECT id, locked_until FROM admins WHERE id = ?")
    .bind(adminId)
    .first<{ id: string; locked_until: number }>();
  if (!admin) return false;
  if (admin.locked_until > nowSec) {
    await recordAudit({
      db,
      ownerAdminId: adminId,
      actorType: "admin",
      actorId: adminId,
      ip,
      scope: "admin",
      service: "nooops",
      method: "POST",
      path,
      status: 423,
      durationMs: 0,
      outcome: "totp_locked",
    });
    return false;
  }

  const trimmed = rawCode.trim().toUpperCase();
  const stripped = trimmed.replace(/[\s-]+/g, "");
  const formatted =
    stripped.length === 16
      ? `${stripped.slice(0, 4)}-${stripped.slice(4, 8)}-${stripped.slice(8, 12)}-${stripped.slice(12, 16)}`
      : trimmed;

  let matched = false;
  if (stripped.length >= 6) {
    const hashFormatted = await sha256Hex(formatted);
    const hashTrimmed = formatted === trimmed ? hashFormatted : await sha256Hex(trimmed);
    const res = await db
      .prepare(
        "UPDATE recovery_codes SET used_at = ? WHERE admin_id = ? AND (code_hash = ? OR code_hash = ?) AND used_at IS NULL",
      )
      .bind(nowSec, adminId, hashFormatted, hashTrimmed)
      .run();
    matched = (res.meta?.changes ?? 0) === 1;
  }

  if (matched) {
    await db
      .prepare("UPDATE admins SET failed_totp_attempts = 0, locked_until = 0 WHERE id = ?")
      .bind(adminId)
      .run();
    return true;
  }

  const failState = await recordFailedAdminSecondFactor(db, adminId, nowSec);
  await recordAudit({
    db,
    ownerAdminId: adminId,
    actorType: "admin",
    actorId: adminId,
    ip,
    scope: "admin",
    service: "nooops",
    method: "POST",
    path,
    status: failState.locked ? 423 : 401,
    durationMs: 0,
    outcome: failState.locked ? "totp_locked" : "recovery_failed",
  });
  return false;
}

/**
 * TOTP verification with failed-attempt lockout and versioned KEK decryption.
 * When `totp_single_use` is enabled for the admin OR `opts.forceSingleUse` is set,
 * each timestep is consumed atomically so replay within the 30s window is rejected.
 */
export async function verifyAdminTotpStepUp(
  db: D1Database,
  kek: CryptoKey,
  adminId: string,
  code: string,
  opts?: { forceSingleUse?: boolean; env?: KekEnvLike },
): Promise<{ ok: true } | { ok: false; status: 401 | 423; error: string }> {
  const nowSec = Math.floor(Date.now() / 1000);
  const admin = await db
    .prepare(
      `SELECT id, totp_secret_enc, totp_iv, totp_kek_version, totp_enabled, totp_single_use, last_totp_step, failed_totp_attempts, locked_until
       FROM admins WHERE id = ?`,
    )
    .bind(adminId)
    .first<{
      id: string;
      totp_secret_enc: string;
      totp_iv: string;
      totp_kek_version: number | null;
      totp_enabled: number;
      totp_single_use: number;
      last_totp_step: number;
      failed_totp_attempts: number;
      locked_until: number;
    }>();

  if (!admin) {
    return { ok: false, status: 401, error: "Admin account not found" };
  }
  if (admin.locked_until > nowSec) {
    return {
      ok: false,
      status: 423,
      error: `Account locked due to failed TOTP attempts. Try again in ${Math.ceil((admin.locked_until - nowSec) / 60)}m.`,
    };
  }

  const effectiveKek = opts?.env
    ? await importKekForVersion(opts.env, admin.totp_kek_version ?? 1)
    : kek;

  const secretBase32 = await decryptWithAad(
    effectiveKek,
    admin.totp_secret_enc,
    admin.totp_iv,
    `totp|${admin.id}`,
  );
  const verdict = await verifyTotpCode(secretBase32, code);

  if (!verdict.valid) {
    const failState = await recordFailedAdminSecondFactor(db, admin.id, nowSec);
    return {
      ok: false,
      status: failState.locked ? 423 : 401,
      error: failState.locked ? "Too many failed TOTP codes; locked for 15 minutes" : "Invalid TOTP code",
    };
  }

  if (admin.totp_single_use === 1 || opts?.forceSingleUse === true) {
    const res = await db
      .prepare(
        `UPDATE admins
         SET last_totp_step = ?, failed_totp_attempts = 0, locked_until = 0
         WHERE id = ? AND last_totp_step < ? AND locked_until <= ?`,
      )
      .bind(verdict.step, admin.id, verdict.step, nowSec)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      return {
        ok: false,
        status: 401,
        error: "This 6-digit code was already used. Wait for the next code.",
      };
    }
  } else {
    // Still record last_totp_step monotonically so a code observed here cannot be replayed
    // into a forceSingleUse critical ceremony in the same 30s window.
    await db
      .prepare(
        `UPDATE admins
         SET last_totp_step = MAX(COALESCE(last_totp_step, 0), ?),
             failed_totp_attempts = 0,
             locked_until = 0
         WHERE id = ? AND locked_until <= ?`,
      )
      .bind(verdict.step, admin.id, nowSec)
      .run();
  }

  return { ok: true };
}

export async function requireAdmin(c: AppContext, next: Next): Promise<Response | void> {
  const rawToken = readSessionToken(c.req.header("cookie"));
  if (!rawToken) {
    return c.json({ error: "Authentication required" }, 401);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const tokenHash = await sha256Hex(rawToken);
  const row = await c.env.DB.prepare(
    `SELECT s.id AS session_id, s.admin_id, s.csrf_token, s.expires_at, s.last_seen_at, s.remember, a.username
     FROM sessions s
     JOIN admins a ON a.id = s.admin_id
     WHERE s.token_hash = ? AND a.suspended_at IS NULL`,
  )
    .bind(tokenHash)
    .first<{
      session_id: string;
      admin_id: string;
      csrf_token: string;
      expires_at: number;
      last_seen_at: number;
      remember: number;
      username: string;
    }>();

  if (!row || isSessionExpiredOrIdle(row, nowSec)) {
    if (row) {
      await c.env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(row.session_id).run();
    }
    clearSessionCookie(c);
    return c.json({ error: "Session expired" }, 401);
  }

  // Constant-time Synchronizer CSRF check on all state-changing admin requests
  const method = c.req.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const csrfHeader = c.req.header("x-csrf-token");
    if (!csrfHeader || !(await constantTimeEqualStrings(csrfHeader, row.csrf_token))) {
      return c.json({ error: "Invalid CSRF token" }, 403);
    }
  }

  await c.env.DB.prepare("UPDATE sessions SET last_seen_at = ? WHERE id = ?")
    .bind(nowSec, row.session_id)
    .run();

  c.set("admin", {
    adminId: row.admin_id,
    username: row.username,
    sessionId: row.session_id,
    csrfToken: row.csrf_token,
  });

  await next();
}

/** Signs the browser in: new session, cookie and audit entry. Returns the CSRF token. Every sign-in method ends here. */
export async function startSession(c: Context<{ Bindings: Env }>, adminId: string, remember: boolean, path: string): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const ttl = remember ? REMEMBER_TTL_SECS : SESSION_TTL_SECS;
  const rawSess = generateToken("ns_", 32);
  const csrf = generateToken("nc_", 24);
  await c.env.DB.prepare(
    "INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at, remember) VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(
      crypto.randomUUID(),
      adminId,
      await sha256Hex(rawSess),
      csrf,
      nowSec + ttl,
      nowSec,
      nowSec,
      remember ? 1 : 0,
    )
    .run();

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: adminId,
    actorType: "admin",
    actorId: adminId,
    ip: clientIp(c.req.raw),
    scope: "admin",
    service: "nooops",
    method: "POST",
    path,
    status: 200,
    durationMs: 0,
    outcome: "login_success",
  });

  setSessionCookie(c, rawSess, ttl);
  return csrf;
}

export function checkBrowserSameOrigin(c: Context<{ Bindings: Env }>): Response | null {
  const secFetchSite = (c.req.header("sec-fetch-site") ?? "").trim().toLowerCase();
  if (secFetchSite === "cross-site") {
    return c.json({ error: "Cross-site request blocked" }, 403);
  }
  const origin = (c.req.header("origin") ?? "").trim();
  if (origin) {
    let reqOrigin: string;
    try {
      reqOrigin = new URL(c.req.url).origin;
    } catch {
      return c.json({ error: "Invalid request origin" }, 403);
    }
    let appOrigin = "";
    try {
      appOrigin = c.env?.APP_ORIGIN ? new URL(c.env.APP_ORIGIN).origin : "";
    } catch {
      appOrigin = "";
    }
    if (origin !== reqOrigin && (!appOrigin || origin !== appOrigin)) {
      return c.json({ error: "Cross-origin request blocked" }, 403);
    }
  }
  return null;
}

export const authRoutes = new Hono<{ Bindings: Env }>();

// Block cross-site Login CSRF on all pre-session /api/auth/* mutations.
authRoutes.use("*", async (c, next) => {
  const method = c.req.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const blocked = checkBrowserSameOrigin(c);
    if (blocked) return blocked;
  }
  await next();
});

authRoutes.use("*", async (c, next) => {
  await next();
  c.header("Cache-Control", "private, no-store");
});

authRoutes.get("/status", async (c) => {
  const rawToken = readSessionToken(c.req.header("cookie"));
  if (!rawToken) {
    return c.json({ authenticated: false });
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const tokenHash = await sha256Hex(rawToken);
  const sess = await c.env.DB.prepare(
    `SELECT s.id, s.csrf_token, s.expires_at, s.last_seen_at, s.remember, s.admin_id, a.username
     FROM sessions s JOIN admins a ON a.id = s.admin_id
     WHERE s.token_hash = ? AND a.suspended_at IS NULL`,
  )
    .bind(tokenHash)
    .first<{ id: string; admin_id: string; csrf_token: string; expires_at: number; last_seen_at: number; remember: number; username: string }>();

  if (!sess || isSessionExpiredOrIdle(sess, nowSec)) {
    return c.json({ authenticated: false });
  }

  return c.json({
    authenticated: true,
    username: sess.username,
    csrfToken: sess.csrf_token,
    ...(hasAdminPage(c.env) ? { account_id: await accountLabel(sess.admin_id) } : {}),
    ...(isSiteAdmin(c.env, sess.username) ? { site_admin: true } : {}),
  });
});

/**
 * Multi-user registration: creates a new user account, personal org, and TOTP secret.
 */
const EMAIL_RE = STRICT_EMAIL_RE;

function slugifyEmailForOrg(email: string): string {
  const local = email.split("@")[0] ?? "vault";
  return (
    local
      .replace(/[^a-z0-9_-]/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 24) || "vault"
  );
}

export function generateSixDigitEmailCode(): string {
  const buf = new Uint32Array(1);
  crypto.getRandomValues(buf);
  return String(buf[0]! % 1_000_000).padStart(6, "0");
}

authRoutes.post("/register", async (c) => {
  const ip = clientIp(c.req.raw);
  const nowSec = Math.floor(Date.now() / 1000);
  const ipRl = await checkIpRateLimit(c.env.DB, "register-ip", ip, 10, 900, nowSec);
  if (!ipRl.allowed) {
    c.header("Retry-After", String(ipRl.retryAfterSec));
    return c.json({ error: "Too many registration attempts. Please try again later." }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as {
    email?: string;
    username?: string;
    password?: string;
    acceptedTerms?: boolean;
    invite?: string;
  } | null;

  if (body?.acceptedTerms !== true) {
    return c.json({ error: "You must agree to the Terms of Service, EULA, and Privacy Policy" }, 400);
  }
  const email = (body?.email ?? body?.username ?? "").trim().toLowerCase();
  const password = body?.password ?? "";
  if (!EMAIL_RE.test(email) || email.length > 120) {
    return c.json({ error: "Please enter a valid email address" }, 400);
  }

  const emailRl = await checkIpRateLimit(c.env.DB, "register-email", email, 5, 3600, nowSec);
  if (!emailRl.allowed) {
    c.header("Retry-After", String(emailRl.retryAfterSec));
    return c.json({ error: "Too many registration attempts for this email. Please try again later." }, 429);
  }

  // Checked before anything about the email, so nobody without an invite can probe for accounts.
  const inviteOnly = (await registrationState(c.env)) === "invite";
  const invite = inviteOnly ? await findInvite(c.env, body?.invite) : null;
  if (inviteOnly && !invite) {
    return c.json({ error: body?.invite ? INVITE_INVALID : "You need an invite to create an account" }, 403);
  }

  const pwEval = evaluatePassword(password, email.split("@")[0] ?? "");
  if (!pwEval.valid) {
    return c.json({ error: pwEval.feedback[0] ?? "Password is too weak" }, 400);
  }

  // Always execute PBKDF2 work to equalize timing regardless of account state
  const { hashB64, saltB64, kdf, iterations } = await hashPassword(password);

  const existing = await c.env.DB.prepare(
    "SELECT id, email_verified, totp_enabled FROM admins WHERE username = ?",
  )
    .bind(email)
    .first<{ id: string; email_verified: number; totp_enabled: number }>();

  if (invite && !inviteUsable(invite) && !(existing && invite.claimed_by === existing.id)) {
    return c.json({ error: INVITE_INVALID }, 403);
  }
  if (existing) {
    if (existing.email_verified === 1 && existing.totp_enabled === 1) {
      return c.json({ error: "An account with this email already exists" }, 409);
    }
    // Without a working invite an unverified account can never be finished, so it may start over.
    const deadEnd = inviteOnly && existing.email_verified !== 1 && !(await hasLiveClaim(c.env, existing.id));
    if (!deadEnd) {
      // M1: Never overwrite an unverified account's password_hash or TOTP secret!
      return c.json(
        { error: "Account pending email verification; use resend code or verify your email", pending: true },
        409,
      );
    }
    await c.env.DB.prepare("DELETE FROM admins WHERE id = ? AND email_verified = 0").bind(existing.id).run();
  }

  const kekVer = activeKekVersion(c.env);
  const kek = await importKekForVersion(c.env, kekVer);
  const adminId = crypto.randomUUID();
  const placeholderTotp = generateTotpSecretBase32();
  const encTotp = await encryptWithAad(kek, placeholderTotp, `totp|${adminId}`);
  let orgSlug = slugifyEmailForOrg(email);
  const slugTaken = await c.env.DB.prepare("SELECT id FROM orgs WHERE slug = ?")
    .bind(orgSlug)
    .first();
  if (slugTaken) {
    orgSlug = `${orgSlug.slice(0, 19)}-${crypto.randomUUID().slice(0, 4)}`;
  }

  const emailCode = generateSixDigitEmailCode();
  const codeHash = await hmacSha256Hex(c.env.KEK_B64, "email-verify", emailCode);

  const created = await c.env.DB.batch([
    c.env.DB.prepare(
      `INSERT INTO admins
        (id, username, recovery_email, password_hash, password_salt, password_kdf, password_iterations,
         totp_secret_enc, totp_iv, totp_kek_version, totp_enabled, totp_single_use, email_verified, created_at,
         terms_accepted_at, terms_version)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 1, 0, ?, ?, ?)`,
    ).bind(
      adminId,
      email,
      email,
      hashB64,
      saltB64,
      kdf,
      iterations,
      encTotp.ciphertextB64,
      encTotp.ivB64,
      kekVer,
      nowSec,
      nowSec,
      TERMS_VERSION,
    ),
    c.env.DB.prepare(
      "INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at) VALUES (?, ?, ?, ?, 1, ?)",
    ).bind(crypto.randomUUID(), adminId, orgSlug, orgSlug, nowSec),
    c.env.DB.prepare(
      "INSERT INTO email_verification_codes (id, admin_id, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
    ).bind(crypto.randomUUID(), adminId, codeHash, nowSec + 15 * 60, nowSec),
    ...(invite ? [claimInviteStmt(c.env, invite.id, adminId)] : []),
  ]);
  if (invite) {
    // Someone else may have used the invite while the password was being hashed.
    if ((created.at(-1)?.meta?.changes ?? 0) !== 1) {
      await c.env.DB.prepare("DELETE FROM admins WHERE id = ? AND email_verified = 0").bind(adminId).run();
      return c.json({ error: INVITE_INVALID }, 403);
    }
    // The same person corrected a mistyped email: drop the account that can no longer be finished.
    if (invite.claimed_by) {
      await c.env.DB.prepare("DELETE FROM admins WHERE id = ? AND email_verified = 0").bind(invite.claimed_by).run();
    }
  }

  const enrollToken = await computeEnrollToken(c.env.KEK_B64, adminId, email, saltB64);
  setEnrollCookie(c, enrollToken);

  if (codesGoToServerLog(c.env)) {
    console.log(`[nooops] Verification code for ${email}: ${emailCode} (expires in 15m)`);
    return c.json({ ok: true, email, needs_email_verification: true, delivery: "server_logs" });
  }

  const mailRes = await sendNoOopsEmail(c.env, { to: email, ...renderEmail(c.env.APP_ORIGIN, signUpCodeEmail(emailCode)) });
  if (!mailRes.sent) {
    return c.json(
      { error: `Could not send verification email: ${mailRes.error ?? "email service unavailable"}` },
      502,
    );
  }

  return c.json({ ok: true, email, needs_email_verification: true });
});

async function handleRegisterResend(c: Context<{ Bindings: Env }>): Promise<Response> {
  const ip = clientIp(c.req.raw);
  const nowSec = Math.floor(Date.now() / 1000);
  const ipRl = await checkIpRateLimit(c.env.DB, "register-resend-ip", ip, 10, 900, nowSec);
  if (!ipRl.allowed) {
    c.header("Retry-After", String(ipRl.retryAfterSec));
    return c.json({ error: "Too many resend requests. Please try again later." }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as {
    email?: string;
    username?: string;
  } | null;
  const email = (body?.email ?? body?.username ?? "").trim().toLowerCase();
  if (!EMAIL_RE.test(email) || email.length > 120) {
    return c.json({ error: "Please enter a valid email address" }, 400);
  }

  const cooldown = await checkSlidingCooldown(c.env.DB, "register-resend-cd", email, 60, nowSec);
  if (!cooldown.allowed) {
    c.header("Retry-After", String(cooldown.retryAfterSec));
    return c.json({ error: "Please wait at least 60 seconds before requesting another code." }, 429);
  }

  const emailRl = await checkIpRateLimit(c.env.DB, "register-resend-email", email, 3, 900, nowSec);
  if (!emailRl.allowed) {
    c.header("Retry-After", String(emailRl.retryAfterSec));
    return c.json({ error: "Too many verification codes requested. Please try again in 15 minutes." }, 429);
  }

  const admin = await c.env.DB.prepare(
    "SELECT id, email_verified, totp_enabled, verify_locked_until, suspended_at FROM admins WHERE username = ?",
  )
    .bind(email)
    .first<{ id: string; email_verified: number; totp_enabled: number; verify_locked_until: number; suspended_at: number | null }>();

  // Return uniform response for unknown, suspended, or already-verified emails to prevent enumeration.
  if (!admin || admin.suspended_at !== null || (admin.email_verified === 1 && admin.totp_enabled === 1)) {
    return c.json({ ok: true });
  }
  if (admin.verify_locked_until > nowSec) {
    c.header("Retry-After", String(Math.max(1, admin.verify_locked_until - nowSec)));
    return c.json({ error: "Too many failed verification attempts. Try again later." }, 429);
  }

  const emailCode = generateSixDigitEmailCode();
  const codeHash = await hmacSha256Hex(c.env.KEK_B64, "email-verify", emailCode);
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM email_verification_codes WHERE admin_id = ?").bind(admin.id),
    c.env.DB.prepare(
      "INSERT INTO email_verification_codes (id, admin_id, code_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
    ).bind(crypto.randomUUID(), admin.id, codeHash, nowSec + 15 * 60, nowSec),
  ]);

  if (codesGoToServerLog(c.env)) {
    console.log(`[nooops] Verification code for ${email}: ${emailCode} (expires in 15m)`);
    return c.json({ ok: true, delivery: "server_logs" });
  }

  const mailRes = await sendNoOopsEmail(c.env, { to: email, ...renderEmail(c.env.APP_ORIGIN, newCodeEmail(emailCode)) });
  if (!mailRes.sent) {
    return c.json(
      { error: `Could not send verification email: ${mailRes.error ?? "email service unavailable"}` },
      502,
    );
  }
  return c.json({ ok: true });
}

/** For the sign-in and sign-up screens: can anyone, only invited people, or nobody create an account? */
authRoutes.get("/registration", async (c) => c.json({ state: await registrationState(c.env) }));

authRoutes.post("/register/invite", async (c) => {
  const rl = await checkIpRateLimit(c.env.DB, "register-invite-ip", clientIp(c.req.raw), 30, 900);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many attempts. Please try again later." }, 429);
  }
  const body = (await c.req.json().catch(() => null)) as { code?: string } | null;
  const invite = registrationMode(c.env) === "invite" ? await findInvite(c.env, body?.code) : null;
  return c.json({ valid: inviteUsable(invite) });
});

authRoutes.post("/register/resend-email", handleRegisterResend);
authRoutes.post("/register/resend", handleRegisterResend);

authRoutes.post("/register/verify-email", async (c) => {
  const ip = clientIp(c.req.raw);
  const nowSec = Math.floor(Date.now() / 1000);
  const ipRl = await checkIpRateLimit(c.env.DB, "register-verify-ip", ip, 15, 900, nowSec);
  if (!ipRl.allowed) {
    c.header("Retry-After", String(ipRl.retryAfterSec));
    return c.json({ error: "Too many verification attempts. Please try again later." }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as {
    email?: string;
    username?: string;
    password?: string;
    enrollment_token?: string;
    code?: string;
  } | null;
  const email = (body?.email ?? body?.username ?? "").trim().toLowerCase();
  const code = (body?.code ?? "").replace(/\s+/g, "");

  if (email) {
    const emailRl = await checkIpRateLimit(c.env.DB, "register-verify-email", email, 12, 900, nowSec);
    if (!emailRl.allowed) {
      c.header("Retry-After", String(emailRl.retryAfterSec));
      return c.json({ error: "Too many verification attempts. Please try again later." }, 429);
    }
  }

  const admin = await c.env.DB.prepare(
    `SELECT id, email_verified, totp_enabled, password_hash, password_salt, password_kdf, password_iterations,
            failed_verify_attempts, verify_locked_until, suspended_at
     FROM admins WHERE username = ?`,
  )
    .bind(email)
    .first<{
      id: string;
      email_verified: number;
      totp_enabled: number;
      password_hash: string;
      password_salt: string;
      password_kdf: string;
      password_iterations: number;
      failed_verify_attempts: number;
      verify_locked_until: number;
      suspended_at: number | null;
    }>();

  if (!admin || admin.suspended_at !== null || (admin.email_verified === 1 && admin.totp_enabled === 1)) {
    return c.json({ error: "Invalid or expired email verification code" }, 401);
  }

  if (admin.verify_locked_until > nowSec) {
    c.header("Retry-After", String(Math.max(1, admin.verify_locked_until - nowSec)));
    return c.json({ error: "Too many failed verification attempts. Try again later." }, 429);
  }

  // M2: Bind /register/verify-email to either the registrant's password OR the HttpOnly enrollment token issued by /register
  const providedPassword = typeof body?.password === "string" ? body.password : "";
  const enrollToken =
    parseCookie(c.req.header("cookie"), REG_ENROLL_COOKIE) ??
    (typeof body?.enrollment_token === "string" ? body.enrollment_token.trim() : "");

  if (providedPassword.length > 0) {
    const pwOk = await verifyPassword(
      providedPassword,
      admin.password_hash,
      admin.password_salt,
      admin.password_iterations,
      admin.password_kdf,
    );
    if (!pwOk) {
      await recordFailedEmailVerify(c.env.DB, admin.id, nowSec);
      return c.json({ error: "Invalid credentials or email verification code" }, 401);
    }
  } else if (enrollToken) {
    const expectedEnroll = await computeEnrollToken(c.env.KEK_B64, admin.id, email, admin.password_salt);
    if (!(await constantTimeEqualStrings(enrollToken, expectedEnroll))) {
      await recordFailedEmailVerify(c.env.DB, admin.id, nowSec);
      return c.json({ error: "Invalid or expired registration session" }, 401);
    }
  } else {
    return c.json({ error: "Password or active registration session required to verify email" }, 401);
  }

  const verif = await c.env.DB.prepare(
    `SELECT id, code_hash, failed_attempts
     FROM email_verification_codes
     WHERE admin_id = ? AND used_at IS NULL AND expires_at > ?
     ORDER BY created_at DESC LIMIT 1`,
  )
    .bind(admin.id, nowSec)
    .first<{ id: string; code_hash: string; failed_attempts: number }>();

  if (!verif) {
    await recordFailedEmailVerify(c.env.DB, admin.id, nowSec);
    return c.json({ error: "Invalid or expired email verification code" }, 401);
  }
  if (verif.failed_attempts >= MAX_EMAIL_VERIFY_FAILS) {
    return c.json({ error: "Too many failed verification attempts. Request a new code." }, 429);
  }

  const hmacCodeHash = await hmacSha256Hex(c.env.KEK_B64, "email-verify", code);
  const legacyCodeHash = await sha256Hex(code);
  const hmacMatch = constantTimeEqual(te.encode(hmacCodeHash), te.encode(verif.code_hash));
  const legacyMatch = constantTimeEqual(te.encode(legacyCodeHash), te.encode(verif.code_hash));

  if (!hmacMatch && !legacyMatch) {
    await Promise.all([
      c.env.DB.prepare(
        "UPDATE email_verification_codes SET failed_attempts = failed_attempts + 1 WHERE id = ? AND used_at IS NULL",
      )
        .bind(verif.id)
        .run(),
      recordFailedEmailVerify(c.env.DB, admin.id, nowSec),
    ]);
    return c.json({ error: "Invalid or expired email verification code" }, 401);
  }

  const claimed = await c.env.DB.prepare(
    "UPDATE email_verification_codes SET used_at = ? WHERE id = ? AND used_at IS NULL AND failed_attempts < ? AND expires_at > ?",
  )
    .bind(nowSec, verif.id, MAX_EMAIL_VERIFY_FAILS, nowSec)
    .run();
  if ((claimed.meta?.changes ?? 0) !== 1) {
    return c.json({ error: "Invalid or expired email verification code" }, 401);
  }

  if (registrationMode(c.env) === "invite" && admin.email_verified !== 1) {
    const used = await useInvite(c.env, admin.id);
    if (!used && (await registrationState(c.env)) === "invite") return c.json({ error: INVITE_INVALID }, 403);
  }

  const kekVer = activeKekVersion(c.env);
  const kek = await importKekForVersion(c.env, kekVer);
  const totpSecret = generateTotpSecretBase32();
  const encTotp = await encryptWithAad(kek, totpSecret, `totp|${admin.id}`);
  const { codes: recoveryCodes, stmts: recoveryStmts } = await generateRecoveryCodeBatch(
    c.env.DB,
    admin.id,
  );

  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE admins
       SET email_verified = 1, failed_verify_attempts = 0, verify_locked_until = 0,
           totp_secret_enc = ?, totp_iv = ?, totp_kek_version = ?
       WHERE id = ?`,
    ).bind(
      encTotp.ciphertextB64,
      encTotp.ivB64,
      kekVer,
      admin.id,
    ),
    c.env.DB.prepare("DELETE FROM recovery_codes WHERE admin_id = ?").bind(admin.id),
    ...recoveryStmts,
  ]);

  return c.json({
    ok: true,
    username: email,
    totp_secret: totpSecret,
    otpauth_uri: buildOtpAuthUri(email, totpSecret),
    recovery_codes: recoveryCodes,
  });
});

/**
 * Confirms initial TOTP enrollment for a newly registered user and logs them in.
 */
authRoutes.post("/register/confirm", async (c) => {
  const ip = clientIp(c.req.raw);
  const nowSec = Math.floor(Date.now() / 1000);
  const ipRl = await checkIpRateLimit(c.env.DB, "register-confirm-ip", ip, 15, 900, nowSec);
  if (!ipRl.allowed) {
    c.header("Retry-After", String(ipRl.retryAfterSec));
    return c.json({ error: "Too many confirmation attempts. Please try again later." }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as {
    email?: string;
    username?: string;
    password?: string;
    code?: string;
  } | null;
  const email = (body?.email ?? body?.username ?? "").trim().toLowerCase();
  const password = body?.password ?? "";
  if (!password) {
    return c.json({ error: "Password and 6-digit code are required" }, 400);
  }

  if (email) {
    const emailRl = await checkIpRateLimit(c.env.DB, "register-confirm-email", email, 10, 900, nowSec);
    if (!emailRl.allowed) {
      c.header("Retry-After", String(emailRl.retryAfterSec));
      return c.json({ error: "Too many confirmation attempts. Please try again later." }, 429);
    }
  }

  const admin = await c.env.DB.prepare(
    `SELECT id, username, password_hash, password_salt, password_kdf, password_iterations,
            totp_kek_version, totp_enabled, email_verified, locked_until, suspended_at
     FROM admins WHERE username = ?`,
  )
    .bind(email)
    .first<{
      id: string;
      username: string;
      password_hash: string;
      password_salt: string;
      password_kdf: string;
      password_iterations: number;
      totp_kek_version: number | null;
      totp_enabled: number;
      email_verified: number;
      locked_until: number;
      suspended_at: number | null;
    }>();

  if (!admin || admin.suspended_at !== null) {
    await verifyPassword(
      password,
      DUMMY_PASSWORD_HASH_B64,
      DUMMY_PASSWORD_SALT_B64,
      STRONG_PBKDF2_ITERATIONS,
      PASSWORD_KDF_CHAINED_600K,
    );
    return c.json({ error: "Invalid credentials" }, 401);
  }

  if (admin.locked_until > nowSec) {
    return c.json(
      {
        error: `Account locked due to too many failed attempts. Try again in ${Math.ceil((admin.locked_until - nowSec) / 60)}m.`,
      },
      423,
    );
  }

  const pwOk = await verifyPassword(
    password,
    admin.password_hash,
    admin.password_salt,
    admin.password_iterations,
    admin.password_kdf,
  );
  if (!pwOk) {
    const failState = await recordFailedAdminSecondFactor(c.env.DB, admin.id, nowSec);
    return c.json(
      {
        error: failState.locked
          ? "Too many failed attempts; account locked for 15 minutes"
          : "Invalid credentials",
      },
      failState.locked ? 423 : 401,
    );
  }

  if (admin.email_verified !== 1) return c.json({ error: "Email must be verified first" }, 403);
  if (admin.totp_enabled === 1) return c.json({ error: "TOTP already confirmed" }, 409);

  const kek = await importKekForVersion(c.env, admin.totp_kek_version ?? 1);
  const verdict = await verifyAdminTotpStepUp(c.env.DB, kek, admin.id, body?.code ?? "", {
    forceSingleUse: true,
    env: c.env,
  });
  if (!verdict.ok) {
    return c.json({ error: verdict.error }, verdict.status);
  }

  const activated = await c.env.DB.prepare(
    `UPDATE admins SET totp_enabled = 1
     WHERE id = ? AND suspended_at IS NULL
       AND (
         ? != 'single'
         OR EXISTS (SELECT 1 FROM server_settings WHERE key = 'registration' AND value = 'open')
         OR NOT EXISTS (SELECT 1 FROM admins WHERE totp_enabled = 1 AND email_verified = 1 AND id != ?)
       )`,
  )
    .bind(admin.id, registrationMode(c.env), admin.id)
    .run();
  if ((activated.meta?.changes ?? 0) !== 1) {
    return c.json({ error: "Registrations are closed (single-owner instance)." }, 403);
  }

  const rawSess = generateToken("ns_", 32);
  const csrf = generateToken("nc_", 24);
  await c.env.DB.prepare(
    "INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
  )
    .bind(
      crypto.randomUUID(),
      admin.id,
      await sha256Hex(rawSess),
      csrf,
      nowSec + SESSION_TTL_SECS,
      nowSec,
      nowSec,
    )
    .run();

  clearEnrollCookie(c);
  setSessionCookie(c, rawSess);
  return c.json({ ok: true, username: admin.username, csrfToken: csrf });
});

authRoutes.post("/login", async (c) => {
  const ip = clientIp(c.req.raw);
  const nowSec = Math.floor(Date.now() / 1000);
  const rl = await checkIpRateLimit(c.env.DB, "login", ip, 20, 900, nowSec);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many login attempts. Please try again later." }, 429);
  }
  const body = (await c.req.json().catch(() => null)) as {
    email?: string;
    username?: string;
    password?: string;
    code?: string;
    use_recovery?: boolean;
    remember?: boolean;
  } | null;

  const username = (body?.email ?? body?.username ?? "").trim().toLowerCase();
  const password = body?.password ?? "";
  const code = body?.code ?? "";
  const useRecovery = Boolean(body?.use_recovery);
  const remember = body?.remember === true;

  if (username) {
    const acctRl = await checkIpRateLimit(c.env.DB, "login-acct", username, 15, 900, nowSec);
    if (!acctRl.allowed) {
      c.header("Retry-After", String(acctRl.retryAfterSec));
      return c.json({ error: "Too many login attempts. Please try again later." }, 429);
    }
  }

  const admin = await c.env.DB.prepare(
    `SELECT id, username, password_hash, password_salt, password_kdf, password_iterations,
            totp_kek_version, totp_enabled, email_verified, suspended_at
     FROM admins WHERE username = ?`,
  )
    .bind(username)
    .first<{
      id: string;
      username: string;
      password_hash: string;
      password_salt: string;
      password_kdf: string;
      password_iterations: number;
      totp_kek_version: number | null;
      totp_enabled: number;
      email_verified: number;
      suspended_at: number | null;
    }>();

  let passwordOk = false;
  if (!admin) {
    // Constant-work dummy KDF to avoid leaking whether an email is registered via timing
    await verifyPassword(
      password,
      DUMMY_PASSWORD_HASH_B64,
      DUMMY_PASSWORD_SALT_B64,
      STRONG_PBKDF2_ITERATIONS,
      PASSWORD_KDF_CHAINED_600K,
    );
  } else {
    passwordOk = await verifyPassword(
      password,
      admin.password_hash,
      admin.password_salt,
      admin.password_iterations,
      admin.password_kdf,
    );
  }

  if (!admin || !passwordOk) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin?.id,
      actorType: "admin",
      actorId: admin?.id ?? "unknown",
      ip,
      scope: "admin",
      service: "nooops",
      method: "POST",
      path: "/api/auth/login",
      status: 401,
      durationMs: 0,
      outcome: "login_failed",
    });
    return c.json({ error: "Invalid credentials" }, 401);
  }
  if (admin.suspended_at !== null) {
    return c.json({ error: "This account is suspended. Contact the people who run this server." }, 403);
  }
  if (admin.email_verified !== 1 || admin.totp_enabled !== 1) {
    return c.json({ error: "Please complete email & authenticator verification first" }, 403);
  }

  if (useRecovery) {
    const ok = await verifyAndConsumeRecoveryCode(c.env.DB, admin.id, code, {
      ip,
      path: "/api/auth/login",
    });
    if (!ok) {
      return c.json({ error: "Invalid or already used recovery code" }, 401);
    }
  } else {
    const kek = await importKekForVersion(c.env, admin.totp_kek_version ?? 1);
    const verdict = await verifyAdminTotpStepUp(c.env.DB, kek, admin.id, code, {
      forceSingleUse: true,
      env: c.env,
    });
    if (!verdict.ok) {
      await recordAudit({
        db: c.env.DB,
        ownerAdminId: admin.id,
        actorType: "admin",
        actorId: admin.id,
        ip,
        scope: "admin",
        service: "nooops",
        method: "POST",
        path: "/api/auth/login",
        status: verdict.status,
        durationMs: 0,
        outcome: verdict.status === 423 ? "totp_locked" : "login_failed",
      });
      return c.json({ error: verdict.error }, verdict.status);
    }
  }

  if (admin.password_kdf === PASSWORD_KDF_LEGACY || admin.password_iterations < STRONG_PBKDF2_ITERATIONS) {
    const upgraded = await hashPassword(password);
    await c.env.DB.prepare(
      "UPDATE admins SET password_hash = ?, password_salt = ?, password_kdf = ?, password_iterations = ? WHERE id = ?",
    )
      .bind(upgraded.hashB64, upgraded.saltB64, upgraded.kdf, upgraded.iterations, admin.id)
      .run();
  }
  const csrf = await startSession(c, admin.id, remember, "/api/auth/login");
  return c.json({ ok: true, username: admin.username, csrfToken: csrf });
});

authRoutes.post("/logout", async (c) => {
  const rawToken = readSessionToken(c.req.header("cookie"));
  const csrfHeader = c.req.header("x-csrf-token");
  const originHeader = c.req.header("origin");
  const expectedOrigin = safeAppOrigin(c.env.APP_ORIGIN);

  if (originHeader && expectedOrigin && originHeader !== expectedOrigin) {
    return c.json({ error: "Invalid CSRF token" }, 403);
  }

  if (rawToken) {
    const tokenHash = await sha256Hex(rawToken);
    const sess = await c.env.DB.prepare("SELECT id, csrf_token FROM sessions WHERE token_hash = ?")
      .bind(tokenHash)
      .first<{ id: string; csrf_token: string }>();

    if (sess) {
      const csrfOk = csrfHeader ? await constantTimeEqualStrings(csrfHeader, sess.csrf_token) : false;
      const originOk = Boolean(originHeader && expectedOrigin && originHeader === expectedOrigin && !csrfHeader);
      if (!csrfOk && !originOk) {
        return c.json({ error: "Invalid CSRF token" }, 403);
      }
      await c.env.DB.prepare("DELETE FROM sessions WHERE id = ?").bind(sess.id).run();
    }
  }
  clearEnrollCookie(c);
  clearGitHubStateCookie(c);
  clearSessionCookie(c);
  return c.json({ ok: true });
});

async function handleForgotPassword(c: Context<{ Bindings: Env }>): Promise<Response> {
  const ip = clientIp(c.req.raw);
  const nowSec = Math.floor(Date.now() / 1000);
  const rl = await checkIpRateLimit(c.env.DB, "forgot-email", ip, 5, 900, nowSec);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many requests. Please try again later." }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as {
    email?: string;
    username?: string;
  } | null;
  const email = (body?.email ?? body?.username ?? "").trim().toLowerCase();
  const genericMsg =
    "If an account with that email exists, a password reset link has been sent.";

  if (!email) {
    return c.json({ error: "Email is required" }, 400);
  }

  const emailRl = await checkIpRateLimit(c.env.DB, "forgot-email-acct", email, 3, 900, nowSec);
  if (!emailRl.allowed) {
    // Return uniform response so email existence is never leaked via rate limiting
    return c.json({ ok: true, message: genericMsg });
  }

  const admin = await c.env.DB.prepare(
    `SELECT id, username, recovery_email
     FROM admins
     WHERE username = ? OR recovery_email = ?
     ORDER BY (username = ?) DESC
     LIMIT 1`,
  )
    .bind(email, email, email)
    .first<{ id: string; username: string; recovery_email: string | null }>();

  if (admin?.recovery_email && c.env.RESEND_API_KEY) {
    const rawToken = generateToken("nr_", 24);
    const tokenHash = await sha256Hex(rawToken);
    await c.env.DB.batch([
      c.env.DB.prepare(
        "UPDATE password_reset_tokens SET used_at = ? WHERE admin_id = ? AND used_at IS NULL",
      ).bind(nowSec, admin.id),
      c.env.DB.prepare(
        "INSERT INTO password_reset_tokens (id, admin_id, token_hash, expires_at, created_at) VALUES (?, ?, ?, ?, ?)",
      ).bind(crypto.randomUUID(), admin.id, tokenHash, nowSec + 15 * 60, nowSec),
    ]);

    const origin = safeAppOrigin(c.env.APP_ORIGIN) ?? "https://nooops.dev";
    const resetUrl = `${origin}/reset-password#token=${encodeURIComponent(rawToken)}`;
    await sendNoOopsEmail(c.env, { to: admin.recovery_email, ...renderEmail(origin, resetPasswordEmail(admin.username, resetUrl)) });
  }

  return c.json({ ok: true, message: genericMsg });
}

authRoutes.post("/password/forgot-email", handleForgotPassword);
authRoutes.post("/password/forgot", handleForgotPassword);

authRoutes.post("/password/reset", async (c) => {
  const ip = clientIp(c.req.raw);
  const nowSec = Math.floor(Date.now() / 1000);
  const rl = await checkIpRateLimit(c.env.DB, "password-reset", ip, 10, 900, nowSec);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many requests. Please try again later." }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as {
    username?: string;
    new_password?: string;
    reset_token?: string;
  } | null;

  const newPassword = body?.new_password ?? "";
  const emailInput = (body?.username ?? "").trim().toLowerCase();
  const pwEval = evaluatePassword(newPassword, emailInput.split("@")[0] ?? "");
  if (!pwEval.valid) {
    return c.json({ error: pwEval.feedback[0] ?? "New password is too weak" }, 400);
  }

  const uniformErr = "Invalid or expired reset link or verification code";
  const resetToken = typeof body?.reset_token === "string" ? body.reset_token.trim() : "";
  if (!resetToken) {
    return c.json({ error: uniformErr }, 401);
  }

  const tokenHash = await sha256Hex(resetToken);
  const row = await c.env.DB.prepare(
    "SELECT t.id, t.admin_id, a.username FROM password_reset_tokens t JOIN admins a ON a.id = t.admin_id WHERE t.token_hash = ? AND t.used_at IS NULL AND t.expires_at > ? AND a.suspended_at IS NULL",
  )
    .bind(tokenHash, nowSec)
    .first<{ id: string; admin_id: string; username: string }>();
  if (!row) {
    return c.json({ error: uniformErr }, 401);
  }
  const used = await c.env.DB.prepare(
    "UPDATE password_reset_tokens SET used_at = ? WHERE id = ? AND used_at IS NULL",
  )
    .bind(nowSec, row.id)
    .run();
  if ((used.meta?.changes ?? 0) !== 1) {
    return c.json({ error: uniformErr }, 401);
  }
  const adminId = row.admin_id;

  const { hashB64, saltB64, kdf, iterations } = await hashPassword(newPassword);
  await c.env.DB.batch([
    c.env.DB.prepare(
      `UPDATE admins
       SET password_hash = ?, password_salt = ?, password_kdf = ?, password_iterations = ?
       WHERE id = ?`,
    ).bind(
      hashB64,
      saltB64,
      kdf,
      iterations,
      adminId,
    ),
    c.env.DB.prepare(
      "UPDATE password_reset_tokens SET used_at = ? WHERE admin_id = ? AND used_at IS NULL",
    ).bind(nowSec, adminId),
    c.env.DB.prepare("DELETE FROM sessions WHERE admin_id = ?").bind(adminId),
  ]);

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: adminId,
    actorType: "admin",
    actorId: adminId,
    ip,
    scope: "admin",
    service: "nooops",
    method: "POST",
    path: "/api/auth/password/reset",
    status: 200,
    durationMs: 0,
    outcome: "password_reset",
  });
  await alertOwner(c.env, { id: adminId, email: row.username }, passwordAlert("reset", { origin: c.env.APP_ORIGIN, from: browserName(c.req.header("user-agent")) }));

  clearSessionCookie(c);
  return c.json({ ok: true });
});
