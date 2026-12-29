// Passkeys for signing in to the dashboard.
//
//  - loginPasskeyRoutes (/api/auth/passkey): public. Sign in with a passkey instead of password and code.
//  - registerLoginPasskeyRoutes (/api/account/passkeys): list, add, remove, inside a session.
//
// Kept apart from the phone-approval passkey on purpose: own table, own user ID, so one never works as the other.
import { Hono, type Context } from "hono";
import { sanitizeSingleLineText } from "@nooops/shared";
import type { Env } from "./env.js";
import { checkBrowserSameOrigin, checkIpRateLimit, parseCookie, startSession, verifyAdminTotpStepUp, type AdminContext } from "./auth.js";
import { generateToken, importKekForVersion, sha256Hex } from "./crypto.js";
import { recordAudit } from "./audit.js";
import { clientIp } from "./device.js";
import type { EmailContent } from "./email.js";
import { passkeyAlert } from "./email-messages.js";
import { alertOwner, browserName } from "./security-alert.js";
import { b64urlDecode, b64urlEncode, verifyAssertion, verifyRegistration } from "./webauthn.js";

const CHALLENGE_COOKIE = "nooops_passkey";
const CHALLENGE_TTL_SEC = 300;
export const MAX_LOGIN_PASSKEYS = 10;
const NOT_ACCEPTED = "This passkey does not sign in to NoOops. Choose another one, or use your password.";

const nowSeconds = () => Math.floor(Date.now() / 1000);

function relyingParty(env: Env): { origin: string; rpId: string } {
  const url = new URL(env.APP_ORIGIN);
  return { origin: url.origin, rpId: url.hostname };
}

function randomId(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))));
}

function decodeField(value: unknown, maxBytes: number): Uint8Array | null {
  if (typeof value !== "string" || value.length === 0 || value.length > maxBytes * 2) return null;
  try {
    const bytes = b64urlDecode(value);
    return bytes.length <= maxBytes ? bytes : null;
  } catch {
    return null;
  }
}

async function storeChallenge(db: D1Database, key: string, adminId: string | null): Promise<string> {
  const challenge = randomId();
  const nowSec = nowSeconds();
  await db.batch([
    db.prepare("DELETE FROM login_passkey_challenges WHERE expires_at < ?").bind(nowSec),
    db.prepare(
      `INSERT INTO login_passkey_challenges (key_hash, admin_id, challenge, expires_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(key_hash) DO UPDATE SET admin_id = excluded.admin_id, challenge = excluded.challenge, expires_at = excluded.expires_at`,
    ).bind(await sha256Hex(key), adminId, challenge, nowSec + CHALLENGE_TTL_SEC),
  ]);
  return challenge;
}

/** Reads and deletes in one statement, so a challenge works once even when two requests race. */
async function takeChallenge(db: D1Database, key: string, adminId: string | null): Promise<string | null> {
  const row = await db
    .prepare("DELETE FROM login_passkey_challenges WHERE key_hash = ? RETURNING challenge, admin_id, expires_at")
    .bind(await sha256Hex(key))
    .first<{ challenge: string; admin_id: string | null; expires_at: number }>();
  return row && row.admin_id === adminId && row.expires_at >= nowSeconds() ? row.challenge : null;
}

function setChallengeCookie(c: Context, value: string, maxAge: number): void {
  const attrs = [`${CHALLENGE_COOKIE}=${value}`, "Path=/api/auth/passkey", "HttpOnly", "SameSite=Strict", `Max-Age=${maxAge}`];
  if (c.req.url.startsWith("https://")) attrs.push("Secure");
  c.header("Set-Cookie", attrs.join("; "), { append: true });
}

export const loginPasskeyRoutes = new Hono<{ Bindings: Env }>();

loginPasskeyRoutes.use("*", async (c, next) => {
  const method = c.req.method.toUpperCase();
  if (method !== "GET" && method !== "HEAD" && method !== "OPTIONS") {
    const blocked = checkBrowserSameOrigin(c);
    if (blocked) return blocked;
  }
  await next();
  c.header("Cache-Control", "private, no-store");
});

loginPasskeyRoutes.post("/options", async (c) => {
  const rl = await checkIpRateLimit(c.env.DB, "passkey-options", clientIp(c.req.raw), 30, 900);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many login attempts. Please try again later." }, 429);
  }
  // The cookie ties the challenge to this browser: an answer made elsewhere cannot sign anyone in here.
  const key = generateToken("npk_", 32);
  const challenge = await storeChallenge(c.env.DB, "login|" + key, null);
  setChallengeCookie(c, key, CHALLENGE_TTL_SEC);
  return c.json({ challenge, rp_id: relyingParty(c.env).rpId });
});

loginPasskeyRoutes.post("/login", async (c) => {
  const ip = clientIp(c.req.raw);
  const rl = await checkIpRateLimit(c.env.DB, "passkey-login", ip, 20, 900);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many login attempts. Please try again later." }, 429);
  }
  const body = (await c.req.json().catch(() => null)) as {
    credential_id?: string;
    user_handle?: string;
    client_data_json?: string;
    authenticator_data?: string;
    signature?: string;
    remember?: boolean;
  } | null;

  const key = parseCookie(c.req.header("cookie"), CHALLENGE_COOKIE);
  const challenge = key ? await takeChallenge(c.env.DB, "login|" + key, null) : null;
  setChallengeCookie(c, "", 0);
  if (!challenge) return c.json({ error: "That took too long. Try again." }, 400);

  const clientData = decodeField(body?.client_data_json, 2048);
  const authData = decodeField(body?.authenticator_data, 2048);
  const signature = decodeField(body?.signature, 1024);
  const credentialId = typeof body?.credential_id === "string" ? body.credential_id.slice(0, 1400) : "";
  if (!clientData || !authData || !signature || !credentialId) return c.json({ error: "Passkey data missing" }, 400);

  const row = await c.env.DB.prepare(
    `SELECT p.id, p.public_key, p.sign_count, p.admin_id, a.username, a.passkey_user_id, a.totp_enabled, a.email_verified, a.suspended_at
     FROM login_passkeys p JOIN admins a ON a.id = p.admin_id WHERE p.credential_id = ?`,
  )
    .bind(credentialId)
    .first<{
      id: string;
      public_key: string;
      sign_count: number;
      admin_id: string;
      username: string;
      passkey_user_id: string | null;
      totp_enabled: number;
      email_verified: number;
      suspended_at: number | null;
    }>();
  if (!row) return c.json({ error: NOT_ACCEPTED }, 401);

  const refuse = async () => {
    await recordAudit({
      db: c.env.DB, ownerAdminId: row.admin_id, actorType: "admin", actorId: row.admin_id, ip, scope: "admin", service: "nooops",
      method: "POST", path: "/api/auth/passkey/login", status: 401, durationMs: 0, outcome: "login_failed",
    });
    return c.json({ error: NOT_ACCEPTED }, 401);
  };
  if (!row.passkey_user_id || body?.user_handle !== row.passkey_user_id) return refuse();
  let verified;
  try {
    verified = await verifyAssertion({
      clientDataJSON: clientData,
      authenticatorData: authData,
      signature,
      publicKeyJwk: JSON.parse(row.public_key) as JsonWebKey,
      storedSignCount: row.sign_count,
      expect: { challenge, ...relyingParty(c.env) },
    });
  } catch {
    return refuse();
  }
  if (row.suspended_at !== null) {
    return c.json({ error: "This account is suspended. Contact the people who run this server." }, 403);
  }
  if (row.email_verified !== 1 || row.totp_enabled !== 1) {
    return c.json({ error: "Please complete email & authenticator verification first" }, 403);
  }
  // Removed or used in the meantime: no session.
  const used = await c.env.DB.prepare("UPDATE login_passkeys SET sign_count = ?, last_used_at = ? WHERE id = ? AND sign_count = ?")
    .bind(verified.signCount, nowSeconds(), row.id, row.sign_count)
    .run();
  if ((used.meta?.changes ?? 0) !== 1) return refuse();

  const csrf = await startSession(c, row.admin_id, body?.remember === true, "/api/auth/passkey/login");
  return c.json({ ok: true, username: row.username, csrfToken: csrf });
});

export function registerLoginPasskeyRoutes(app: Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>): void {
  const audit = (c: Context<{ Bindings: Env; Variables: { admin: AdminContext } }>, method: string, outcome: "passkey_added" | "passkey_removed") =>
    recordAudit({
      db: c.env.DB, ownerAdminId: c.get("admin").adminId, actorType: "admin", actorId: c.get("admin").adminId, ip: clientIp(c.req.raw),
      scope: "admin", service: "nooops", method, path: "/api/account/passkeys", status: 200, durationMs: 0, outcome,
    });
  const alertContext = (c: Context<{ Bindings: Env; Variables: { admin: AdminContext } }>) => ({ origin: c.env.APP_ORIGIN, from: browserName(c.req.header("user-agent")) });
  const tell = (c: Context<{ Bindings: Env; Variables: { admin: AdminContext } }>, mail: EmailContent) =>
    alertOwner(c.env, { id: c.get("admin").adminId, email: c.get("admin").username }, mail);
  const freshCode = async (env: Env, adminId: string, code: unknown) =>
    typeof code === "string" && code
      ? verifyAdminTotpStepUp(env.DB, await importKekForVersion(env), adminId, code, { forceSingleUse: true, env })
      : ({ ok: false, status: 400, error: "Enter a fresh 6-digit code" } as const);

  app.get("/account/passkeys", async (c) => {
    const rows = await c.env.DB.prepare(
      "SELECT id, name, created_at, last_used_at FROM login_passkeys WHERE admin_id = ? ORDER BY created_at, id",
    ).bind(c.get("admin").adminId).all();
    return c.json({ passkeys: rows.results ?? [] });
  });

  // The code is checked here, so a cancelled browser prompt can be tried again without a new one.
  app.post("/account/passkeys/options", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
    const stepUp = await freshCode(c.env, admin.adminId, body?.totp_code);
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    const existing = (await c.env.DB.prepare("SELECT credential_id FROM login_passkeys WHERE admin_id = ?")
      .bind(admin.adminId).all<{ credential_id: string }>()).results ?? [];
    if (existing.length >= MAX_LOGIN_PASSKEYS) {
      return c.json({ error: `You can have ${MAX_LOGIN_PASSKEYS} passkeys. Remove one first.` }, 409);
    }
    const user = await c.env.DB.prepare("UPDATE admins SET passkey_user_id = COALESCE(passkey_user_id, ?) WHERE id = ? RETURNING passkey_user_id")
      .bind(randomId(), admin.adminId).first<{ passkey_user_id: string }>();
    return c.json({
      challenge: await storeChallenge(c.env.DB, "add|" + admin.sessionId, admin.adminId),
      rp: { id: relyingParty(c.env).rpId, name: "NoOops" },
      user: { id: user!.passkey_user_id, name: admin.username, display_name: admin.username },
      exclude: existing.map((row) => row.credential_id),
    });
  });

  app.post("/account/passkeys", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { name?: string; client_data_json?: string; authenticator_data?: string } | null;
    const clientData = decodeField(body?.client_data_json, 2048);
    const authData = decodeField(body?.authenticator_data, 2048);
    if (!clientData || !authData) return c.json({ error: "Passkey data missing" }, 400);
    const challenge = await takeChallenge(c.env.DB, "add|" + admin.sessionId, admin.adminId);
    if (!challenge) return c.json({ error: "That took too long. Start again with a new code." }, 400);
    let made;
    try {
      made = await verifyRegistration({
        clientDataJSON: clientData, authenticatorData: authData, allowRsa: true, expect: { challenge, ...relyingParty(c.env) },
      });
    } catch {
      return c.json({ error: "This passkey could not be checked. Use one that asks for your fingerprint, face or PIN." }, 400);
    }
    const name = sanitizeSingleLineText(String(body?.name ?? "")).trim().slice(0, 60) || "Passkey";
    const saved = await c.env.DB.prepare(
      `INSERT INTO login_passkeys (id, admin_id, credential_id, public_key, sign_count, name, created_at)
       SELECT ?, ?, ?, ?, ?, ?, ? WHERE (SELECT COUNT(*) FROM login_passkeys WHERE admin_id = ?) < ?
       ON CONFLICT(credential_id) DO NOTHING`,
    )
      .bind(crypto.randomUUID(), admin.adminId, made.credentialId, JSON.stringify(made.publicKeyJwk), made.signCount, name, nowSeconds(), admin.adminId, MAX_LOGIN_PASSKEYS)
      .run();
    if ((saved.meta?.changes ?? 0) !== 1) return c.json({ error: "This passkey is already added" }, 409);
    await audit(c, "POST", "passkey_added");
    await tell(c, passkeyAlert("added", name, alertContext(c)));
    return c.json({ ok: true });
  });

  app.post("/account/passkeys/:id/remove", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
    const stepUp = await freshCode(c.env, admin.adminId, body?.totp_code);
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    const gone = await c.env.DB.prepare("DELETE FROM login_passkeys WHERE id = ? AND admin_id = ? RETURNING name")
      .bind(c.req.param("id"), admin.adminId).first<{ name: string }>();
    if (!gone) return c.json({ error: "Passkey not found" }, 404);
    await audit(c, "POST", "passkey_removed");
    await tell(c, passkeyAlert("removed", gone.name, alertContext(c)));
    return c.json({ ok: true });
  });
}
