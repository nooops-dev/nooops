import type { Hono } from "hono";
import { sanitizeSingleLineText } from "@nooops/shared";
import type { Env } from "./env.js";
import { STRICT_EMAIL_RE, checkIpRateLimit, type AdminContext } from "./auth.js";
import { recordAudit } from "./audit.js";
import { hmacSha256Hex, sha256Hex } from "./crypto.js";
import { clientIp } from "./device.js";
import { renderEmail, sendNoOopsEmail } from "./email.js";
import { inviteEmail } from "./email-messages.js";
import { registrationMode, registrationState } from "./registration.js";
import { isSiteAdmin } from "./site-admin.js";

/** Invites per account, unless a site admin gave it another number. An invite that is cancelled or runs out unused is given back. */
export const INVITE_LIMIT = 5;
const INVITE_TTL_SECS = 14 * 86_400;
/** Someone who started signing up gets at least this long to finish. */
const CLAIM_GRACE_SECS = 86_400;
/** Expired and cancelled invites stay in the list this long, then their row is deleted. */
const ENDED_KEPT_SECS = 30 * 86_400;
/** No I, L, O or U, so nothing is mistaken for 1 or 0. */
export const ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
export const INVITE_INVALID = "This invite does not work. It may have expired, been cancelled or already been used. Ask for a new one.";

/** 80 bits, derived from the server key, so a waiting link can be shown again without storing it. */
async function inviteCode(env: Env, id: string): Promise<string> {
  const hex = await hmacSha256Hex(env.KEK_B64, "invite-code", id);
  let bits = BigInt("0x" + hex.slice(0, 20));
  let code = "";
  for (let i = 0; i < 16; i++) {
    code = ALPHABET[Number(bits & 31n)]! + code;
    bits >>= 5n;
  }
  return code;
}

export function normalizeInviteCode(raw: unknown): string {
  if (typeof raw !== "string") return "";
  return raw.slice(0, 64).toUpperCase().replace(/[^A-Z0-9]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
}

const nowSecs = () => Math.floor(Date.now() / 1000);

/** Null means no limit. */
async function inviteLimit(env: Env, admin: AdminContext): Promise<number | null> {
  if (isSiteAdmin(env, admin.username)) return null;
  const row = await env.DB.prepare("SELECT invite_limit FROM admins WHERE id = ?").bind(admin.adminId).first<{ invite_limit: number | null }>();
  return row?.invite_limit ?? INVITE_LIMIT;
}

export async function listInvites(env: Env, admin: AdminContext) {
  const now = nowSecs();
  await env.DB.prepare("DELETE FROM invites WHERE owner_admin_id = ? AND used_at IS NULL AND expires_at < ?").bind(admin.adminId, now - ENDED_KEPT_SECS).run();
  const [rows, spent] = await Promise.all([
    env.DB.prepare(
      `SELECT id, code_hash, note, sent_to, sent_at, created_at, expires_at, claimed_by, used_at, cancelled_at FROM invites
       WHERE owner_admin_id = ? ORDER BY (used_at IS NULL AND expires_at > ?) DESC, created_at DESC, rowid DESC LIMIT 200`,
    ).bind(admin.adminId, now).all<{ id: string; code_hash: string; note: string; sent_to: string | null; sent_at: number | null; created_at: number; expires_at: number; claimed_by: string | null; used_at: number | null; cancelled_at: number | null }>(),
    env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM invites WHERE owner_admin_id = ? AND (used_at IS NOT NULL OR expires_at > ?)",
    ).bind(admin.adminId, now).first<{ cnt: number }>(),
  ]);
  const limit = await inviteLimit(env, admin);
  const items = await Promise.all((rows.results ?? []).map(async (r) => {
    const status = r.used_at !== null ? "joined" : r.cancelled_at !== null ? "cancelled" : r.expires_at <= now ? "expired" : r.claimed_by ? "signing_up" : "waiting";
    const code = status === "waiting" ? await inviteCode(env, r.id) : null;
    // After a change of the server key the code cannot be shown again, but the link still works.
    const known = code !== null && (await sha256Hex(code)) === r.code_hash;
    return {
      id: r.id, note: r.note, sent_to: r.sent_to, sent_at: r.sent_at, status, created_at: r.created_at, expires_at: r.expires_at, used_at: r.used_at,
      link: known ? inviteLink(env, code) : null,
    };
  }));
  return { limit, left: limit === null ? null : Math.max(0, limit - (spent?.cnt ?? 0)), items };
}

/** The code sits after the #, so it never reaches server logs. */
function inviteLink(env: Env, code: string): string {
  return `${env.APP_ORIGIN.replace(/\/+$/, "")}/register#invite=${code.match(/.{4}/g)!.join("-")}`;
}

const DAY = 86_400;
/** Emails one account may send in a day. A site admin has no invite limit, so gets more. */
const MAILS_PER_DAY = 10;
const ADMIN_MAILS_PER_DAY = 100;
/** Emails one address may get in 30 days, whoever sends them. Keeps this from being used to pester someone. */
const MAILS_PER_ADDRESS = 3;

function parseAddress(raw: unknown): string | null {
  const email = typeof raw === "string" ? raw.trim().toLowerCase() : "";
  return email.length <= 254 && STRICT_EMAIL_RE.test(email) ? email : null;
}

/** Why this email may not be sent, or null. Counts it when it may. */
async function mailRefusal(env: Env, admin: AdminContext, to: string): Promise<string | null> {
  if (!env.RESEND_API_KEY) return "This server cannot send email. Make a link instead.";
  const mine = await checkIpRateLimit(env.DB, "invite-mail", admin.adminId, isSiteAdmin(env, admin.username) ? ADMIN_MAILS_PER_DAY : MAILS_PER_DAY, DAY);
  if (!mine.allowed) return "You have sent many invites today. Try again tomorrow, or share a link yourself.";
  const theirs = await checkIpRateLimit(env.DB, "invite-mail-to", to, MAILS_PER_ADDRESS, 30 * DAY);
  return theirs.allowed ? null : "This address already got a few invite emails. Share a link yourself instead.";
}

/** The inviter's own words are never in the email, so it cannot be used to send someone a message. */
async function mailInvite(env: Env, admin: AdminContext, id: string, to: string, expiresAt: number): Promise<boolean> {
  const from = STRICT_EMAIL_RE.test(admin.username) ? admin.username : null;
  const mail = renderEmail(env.APP_ORIGIN, inviteEmail(from ?? "Someone you know", inviteLink(env, await inviteCode(env, id)), expiresAt));
  const { sent } = await sendNoOopsEmail(env, { to, ...mail, ...(from ? { replyTo: from } : {}) }).catch(() => ({ sent: false }));
  if (sent) await env.DB.prepare("UPDATE invites SET sent_to = ?, sent_at = ?, expires_at = ? WHERE id = ? AND cancelled_at IS NULL").bind(to, nowSecs(), expiresAt, id).run();
  return sent;
}

export interface InviteRow { id: string; claimed_by: string | null; used_at: number | null; expires_at: number }

export async function findInvite(env: Env, rawCode: unknown): Promise<InviteRow | null> {
  const code = normalizeInviteCode(rawCode);
  if (code.length !== 16) return null;
  return env.DB.prepare(
    `SELECT i.id, i.claimed_by, i.used_at, i.expires_at FROM invites i JOIN admins o ON o.id = i.owner_admin_id
     WHERE i.code_hash = ? AND o.suspended_at IS NULL`,
  )
    .bind(await sha256Hex(code)).first<InviteRow>();
}

export function inviteUsable(invite: InviteRow | null): boolean {
  return invite !== null && invite.used_at === null && invite.expires_at > nowSecs();
}

/** Ties an invite to a new account. Runs in the same batch as the account; must change one row. */
export function claimInviteStmt(env: Env, inviteId: string, adminId: string) {
  const now = nowSecs();
  return env.DB.prepare(
    "UPDATE invites SET claimed_by = ?, expires_at = MAX(expires_at, ?) WHERE id = ? AND used_at IS NULL AND expires_at > ?",
  ).bind(adminId, now + CLAIM_GRACE_SECS, inviteId, now);
}

export async function hasLiveClaim(env: Env, adminId: string): Promise<boolean> {
  return (await env.DB.prepare("SELECT 1 AS x FROM invites WHERE claimed_by = ? AND (used_at IS NOT NULL OR expires_at > ?)")
    .bind(adminId, nowSecs()).first()) !== null;
}

/** Uses up the invite of this account. False when it was cancelled, ran out or moved to another email. */
export async function useInvite(env: Env, adminId: string): Promise<boolean> {
  const now = nowSecs();
  const res = await env.DB.prepare(
    "UPDATE invites SET used_at = COALESCE(used_at, ?) WHERE claimed_by = ? AND (used_at IS NOT NULL OR expires_at > ?)",
  ).bind(now, adminId, now).run();
  return (res.meta?.changes ?? 0) > 0;
}

export function registerInviteRoutes(app: Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>): void {
  app.use("/invites/*", async (c, next) => {
    if (registrationMode(c.env) !== "invite") return c.json({ error: "Not found" }, 404);
    await next();
  });

  app.post("/invites", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { note?: string; email?: string; replaces?: string } | null;
    const note = sanitizeSingleLineText(typeof body?.note === "string" ? body.note : "").trim().slice(0, 60);
    const now = nowSecs();
    const id = crypto.randomUUID();
    if ((await registrationState(c.env)) !== "invite") return c.json({ error: "Invites are switched off right now" }, 409);
    const to = body?.email === undefined ? null : parseAddress(body.email);
    if (body?.email !== undefined && !to) return c.json({ error: "Enter a full email address, like dana@example.com" }, 400);
    const limit = await inviteLimit(c.env, admin);
    // The limit is checked inside the INSERT, so parallel requests cannot go over it.
    const made = await c.env.DB.prepare(
        `INSERT INTO invites (id, owner_admin_id, code_hash, note, created_at, expires_at)
         SELECT ?, ?, ?, ?, ?, ?
         WHERE (SELECT COUNT(*) FROM invites WHERE owner_admin_id = ? AND (used_at IS NOT NULL OR expires_at > ?)) < ?`,
      ).bind(id, admin.adminId, await sha256Hex(await inviteCode(c.env, id)), note, now, now + INVITE_TTL_SECS, admin.adminId, now, limit ?? Number.MAX_SAFE_INTEGER).run();
    if ((made.meta?.changes ?? 0) !== 1) return c.json({ error: limit === 0 ? "This account cannot send invites" : `You have used all ${limit} of your invites` }, 409);
    await auditInvite(c.env, admin, clientIp(c.req.raw), "POST", id, "invite_created");
    // "Invite again" on an ended invite: the new one takes its place in the list.
    if (typeof body?.replaces === "string") await removeEnded(c.env, admin, body.replaces);
    // The invite exists either way: when the email does not go out, its link can still be shared.
    let mailError: string | null = null;
    if (to) {
      mailError = await mailRefusal(c.env, admin, to);
      if (!mailError && !(await mailInvite(c.env, admin, id, to, now + INVITE_TTL_SECS))) mailError = "The email could not be sent. Copy the link and send it yourself.";
      if (mailError && !note) await c.env.DB.prepare("UPDATE invites SET note = ? WHERE id = ?").bind(to.slice(0, 60), id).run();
    }
    return c.json({ id, link: inviteLink(c.env, await inviteCode(c.env, id)), mail_error: mailError, invites: await listInvites(c.env, admin) }, 201);
  });

  /** Sends the same link again and starts its 14 days over. */
  app.post("/invites/:id/send", async (c) => {
    const admin = c.get("admin");
    if ((await registrationState(c.env)) !== "invite") return c.json({ error: "Invites are switched off right now" }, 409);
    const row = await c.env.DB.prepare(
      "SELECT id, code_hash, sent_to FROM invites WHERE id = ? AND owner_admin_id = ? AND used_at IS NULL AND claimed_by IS NULL AND expires_at > ?",
    ).bind(c.req.param("id"), admin.adminId, nowSecs()).first<{ id: string; code_hash: string; sent_to: string | null }>();
    // After a change of the server key the code in a new email would not match.
    if (!row?.sent_to || (await sha256Hex(await inviteCode(c.env, row.id))) !== row.code_hash) return c.json({ error: "This invite can no longer be sent" }, 404);
    const refusal = await mailRefusal(c.env, admin, row.sent_to);
    if (refusal) return c.json({ error: refusal }, 429);
    if (!(await mailInvite(c.env, admin, row.id, row.sent_to, nowSecs() + INVITE_TTL_SECS))) return c.json({ error: "The email could not be sent. Copy the link and send it yourself." }, 502);
    return c.json({ ok: true, invites: await listInvites(c.env, admin) });
  });

  app.post("/invites/:id/cancel", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    if (!(await cancelInvite(c.env, id, admin.adminId))) return c.json({ error: "This invite was already used or has ended" }, 404);
    await auditInvite(c.env, admin, clientIp(c.req.raw), "POST", id, "invite_cancelled");
    return c.json({ ok: true, invites: await listInvites(c.env, admin) });
  });

  /** Takes an ended invite off the list. A working one has to be cancelled first. */
  app.delete("/invites/:id", async (c) => {
    const admin = c.get("admin");
    if (!(await removeEnded(c.env, admin, c.req.param("id")))) return c.json({ error: "Only expired or cancelled invites can be removed" }, 404);
    return c.json({ ok: true, invites: await listInvites(c.env, admin) });
  });
}

async function removeEnded(env: Env, admin: AdminContext, id: string): Promise<boolean> {
  const res = await env.DB.prepare("DELETE FROM invites WHERE id = ? AND owner_admin_id = ? AND used_at IS NULL AND expires_at <= ?")
    .bind(id, admin.adminId, nowSecs()).run();
  return (res.meta?.changes ?? 0) === 1;
}

/** Ends an invite now. Without an owner it is a site admin doing it. */
export async function cancelInvite(env: Env, id: string, ownerId: string | null): Promise<boolean> {
  const now = nowSecs();
  const res = await env.DB.prepare(
    "UPDATE invites SET cancelled_at = ?, expires_at = ? WHERE id = ? AND (? IS NULL OR owner_admin_id = ?) AND used_at IS NULL AND expires_at > ?",
  ).bind(now, now, id, ownerId, ownerId, now).run();
  return (res.meta?.changes ?? 0) === 1;
}

function auditInvite(env: Env, admin: AdminContext, ip: string, method: string, id: string, outcome: "invite_created" | "invite_cancelled") {
  return recordAudit({
    db: env.DB, ownerAdminId: admin.adminId, actorType: "admin", actorId: admin.adminId, ip, scope: "admin", service: "nooops",
    method, path: `/api/invites/${id}`, status: 200, durationMs: 0, outcome,
  });
}
