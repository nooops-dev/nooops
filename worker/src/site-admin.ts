import type { Hono } from "hono";
import type { AuditOutcome } from "@nooops/shared";
import type { Env } from "./env.js";
import { verifyAdminTotpStepUp, type AdminContext } from "./auth.js";
import { recordAudit } from "./audit.js";
import { importKekForVersion, sha256Hex } from "./crypto.js";
import { clientIp } from "./device.js";
import { ALPHABET, INVITE_LIMIT, cancelInvite } from "./invites.js";
import { registrationMode, registrationState } from "./registration.js";

const UNLOCK_SECS = 15 * 60;
const MAX_INVITE_LIMIT = 1000;
const OUTCOMES: AuditOutcome[] = [
  "site_admin_unlocked", "account_suspended", "account_restored", "invite_limit_changed", "invite_cancelled_by_admin",
  "registration_opened", "registration_closed", "registration_invite_only",
];

/** Only the server's private settings decide this. Signing up first, or being invited, never does. */
export function isSiteAdmin(env: Env, username: string): boolean {
  const emails = (env.ADMIN_EMAILS ?? "").split(",").map((e) => e.trim().toLowerCase()).filter(Boolean);
  return emails.includes(username.trim().toLowerCase());
}

/** What people quote when they ask for help, like "K7QM-4TXP". It names an account; it proves nothing. */
export async function accountLabel(adminId: string): Promise<string> {
  const hash = await sha256Hex("account-label|" + adminId);
  const text = hash.slice(0, 16).match(/../g)!.map((h) => ALPHABET[parseInt(h, 16) % 32]).join("");
  return `${text.slice(0, 4)}-${text.slice(4)}`;
}

/** Account IDs only exist where someone could look them up. */
export const hasAdminPage = (env: Env): boolean => Boolean(env.ADMIN_EMAILS?.trim());

type AdminApp = Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>;
const nowSecs = () => Math.floor(Date.now() / 1000);

export function registerSiteAdminRoutes(app: AdminApp): void {
  app.use("/site-admin/*", async (c, next) => {
    const admin = c.get("admin");
    if (!isSiteAdmin(c.env, admin.username)) return c.json({ error: "Not found" }, 404);
    if (c.req.path.endsWith("/site-admin/unlock")) return next();
    const row = await c.env.DB.prepare("SELECT site_admin_until AS until FROM sessions WHERE id = ?").bind(admin.sessionId).first<{ until: number }>();
    if ((row?.until ?? 0) <= nowSecs()) return c.json({ error: "Enter a fresh authenticator code", locked: true }, 403);
    await next();
  });

  const audit = (env: Env, admin: AdminContext, ip: string, method: string, path: string, outcome: AuditOutcome) => recordAudit({
    db: env.DB, ownerAdminId: admin.adminId, actorType: "admin", actorId: admin.adminId, ip, scope: "admin", service: "nooops",
    method, path: `/api/site-admin/${path}`, status: 200, durationMs: 0, outcome,
  });

  app.post("/site-admin/unlock", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body?.totp_code ?? "", { forceSingleUse: true, env: c.env });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    await c.env.DB.prepare("UPDATE sessions SET site_admin_until = ? WHERE id = ?").bind(nowSecs() + UNLOCK_SECS, admin.sessionId).run();
    await audit(c.env, admin, clientIp(c.req.raw), "POST", "unlock", "site_admin_unlocked");
    return c.json({ ok: true });
  });

  // Never returns vault contents, project or service names, IP addresses, or the inviter's private note.
  app.get("/site-admin/overview", async (c) => {
    const now = nowSecs();
    const [state, accounts, invites, log] = await Promise.all([
      registrationState(c.env),
      c.env.DB.prepare(
        `SELECT a.id, a.username AS email, a.created_at, a.suspended_at, a.invite_limit,
                (a.email_verified = 1 AND a.totp_enabled = 1) AS finished,
                (SELECT o.username FROM invites i JOIN admins o ON o.id = i.owner_admin_id WHERE i.claimed_by = a.id LIMIT 1) AS invited_by,
                (SELECT COUNT(*) FROM invites i WHERE i.owner_admin_id = a.id AND i.used_at IS NOT NULL) AS joined,
                (SELECT COUNT(*) FROM invites i WHERE i.owner_admin_id = a.id AND i.used_at IS NULL AND i.expires_at > ?) AS waiting
         FROM admins a ORDER BY a.created_at DESC, a.rowid DESC LIMIT 1000`,
      ).bind(now).all<{ id: string; email: string; created_at: number; suspended_at: number | null; invite_limit: number | null; finished: number; invited_by: string | null; joined: number; waiting: number }>(),
      c.env.DB.prepare(
        `SELECT i.id, o.username AS invited_by, i.created_at, i.expires_at, (i.claimed_by IS NOT NULL) AS signing_up
         FROM invites i JOIN admins o ON o.id = i.owner_admin_id
         WHERE i.used_at IS NULL AND i.expires_at > ? ORDER BY i.created_at DESC, i.rowid DESC LIMIT 500`,
      ).bind(now).all<{ id: string; invited_by: string; created_at: number; expires_at: number; signing_up: number }>(),
      c.env.DB.prepare(
        `SELECT l.id, l.ts, l.outcome, a.username AS actor, t.username AS target
         FROM audit_log l JOIN admins a ON a.id = l.owner_admin_id
         LEFT JOIN admins t ON l.path = '/api/site-admin/accounts/' || t.id
         WHERE l.path LIKE '/api/site-admin/%' AND l.outcome IN (${OUTCOMES.map(() => "?").join(",")})
         ORDER BY l.ts DESC LIMIT 50`,
      ).bind(...OUTCOMES).all<{ id: string; ts: number; outcome: string; actor: string; target: string | null }>(),
    ]);
    return c.json({
      registration: { state, locked: registrationMode(c.env) === "closed", default_invites: INVITE_LIMIT },
      accounts: await Promise.all((accounts.results ?? []).map(async (a) => ({
        ...a, label: await accountLabel(a.id), finished: a.finished === 1, site_admin: isSiteAdmin(c.env, a.email),
      }))),
      invites: (invites.results ?? []).map((i) => ({ ...i, signing_up: i.signing_up === 1 })),
      log: log.results ?? [],
    });
  });

  app.put("/site-admin/registration", async (c) => {
    const body = (await c.req.json().catch(() => null)) as { state?: string } | null;
    const state = body?.state;
    const mode = registrationMode(c.env);
    if (mode === "closed") return c.json({ error: "This server's settings keep sign-up closed" }, 409);
    if (state !== "open" && state !== "closed" && !(state === "invite" && mode === "invite")) {
      return c.json({ error: "Choose open, invite or closed" }, 400);
    }
    await c.env.DB.prepare(
      "INSERT INTO server_settings (key, value) VALUES ('registration', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    ).bind(state).run();
    await audit(c.env, c.get("admin"), clientIp(c.req.raw), "PUT", "registration",
      state === "open" ? "registration_opened" : state === "closed" ? "registration_closed" : "registration_invite_only");
    return c.json({ ok: true, state });
  });

  app.patch("/site-admin/accounts/:id", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => null)) as { suspended?: unknown; invite_limit?: unknown } | null;
    const target = await c.env.DB.prepare("SELECT id, username FROM admins WHERE id = ?").bind(id).first<{ id: string; username: string }>();
    if (!target) return c.json({ error: "Account not found" }, 404);
    if (isSiteAdmin(c.env, target.username)) return c.json({ error: "Admin accounts cannot be changed here" }, 409);
    const ip = clientIp(c.req.raw);

    if (typeof body?.suspended === "boolean") {
      const suspend = body.suspended;
      const now = nowSecs();
      await c.env.DB.batch([
        c.env.DB.prepare("UPDATE admins SET suspended_at = ? WHERE id = ?").bind(suspend ? now : null, id),
        ...(suspend
          ? [
              c.env.DB.prepare("DELETE FROM sessions WHERE admin_id = ?").bind(id),
              c.env.DB.prepare(
                "UPDATE approvals SET state = 'denied', deny_reason = 'account_suspended', decided_at = ? WHERE owner_admin_id = ? AND state IN ('pending', 'approved')",
              ).bind(now, id),
              c.env.DB.prepare(
                "UPDATE device_requests SET status = 'denied' WHERE approved_by_admin_id = ? AND status IN ('pending', 'approved')",
              ).bind(id),
              c.env.DB.prepare(
                "UPDATE approval_pattern_grants SET revoked_at = ? WHERE owner_admin_id = ? AND revoked_at IS NULL",
              ).bind(now, id),
            ]
          : []),
      ]);
      await audit(c.env, admin, ip, "PATCH", `accounts/${id}`, suspend ? "account_suspended" : "account_restored");
      return c.json({ ok: true });
    }
    const limit = body?.invite_limit;
    if (limit === null || (Number.isInteger(limit) && (limit as number) >= 0 && (limit as number) <= MAX_INVITE_LIMIT)) {
      await c.env.DB.prepare("UPDATE admins SET invite_limit = ? WHERE id = ?").bind(limit as number | null, id).run();
      await audit(c.env, admin, ip, "PATCH", `accounts/${id}`, "invite_limit_changed");
      return c.json({ ok: true });
    }
    return c.json({ error: `Invites must be a whole number from 0 to ${MAX_INVITE_LIMIT}` }, 400);
  });

  app.delete("/site-admin/invites/:id", async (c) => {
    const id = c.req.param("id");
    if (!(await cancelInvite(c.env, id, null))) return c.json({ error: "This invite was already used or no longer exists" }, 404);
    await audit(c.env, c.get("admin"), clientIp(c.req.raw), "DELETE", `invites/${id}`, "invite_cancelled_by_admin");
    return c.json({ ok: true });
  });
}
