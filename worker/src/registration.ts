import type { Context, Hono, Next } from "hono";
import type { Env } from "./env.js";
import { verifyAdminTotpStepUp, type AdminContext } from "./auth.js";
import { recordAudit } from "./audit.js";
import { importKekForVersion } from "./crypto.js";
import { clientIp } from "./device.js";
import { listInvites } from "./invites.js";

export type RegistrationState = "open" | "closed" | "invite";

export function registrationMode(env: Env | undefined): string {
  return (env?.REGISTRATION_MODE ?? "closed").trim().toLowerCase();
}

/** Without an email provider, a self-hosted server prints sign-up codes to its log. */
export function codesGoToServerLog(env: Env): boolean {
  return !env.RESEND_API_KEY && ["single", "open"].includes(registrationMode(env));
}

/** The first account that finished sign-up runs the server. */
async function serverOwnerId(env: Env): Promise<string | null> {
  const row = await env.DB.prepare(
    "SELECT id FROM admins WHERE email_verified = 1 AND totp_enabled = 1 ORDER BY created_at, rowid LIMIT 1",
  ).first<{ id: string }>();
  return row?.id ?? null;
}

/**
 * Who may sign up now. "single" and "open" are only the starting point: the server owner can
 * switch registration on or off in Settings. "closed" is final, and "invite" needs an invite
 * unless a site admin changed it on the admin page.
 */
export async function registrationState(env: Env): Promise<RegistrationState> {
  const mode = registrationMode(env);
  if (mode !== "single" && mode !== "open" && mode !== "invite") return "closed";
  const saved = await env.DB.prepare("SELECT value FROM server_settings WHERE key = 'registration'").first<{ value: string }>();
  // A site admin can open or close an invite-only server for a while.
  if (mode === "invite") return saved?.value === "open" || saved?.value === "closed" ? saved.value : "invite";
  // Someone has to be able to create the first account, and to finish every step of it.
  if (!(await serverOwnerId(env))) return "open";
  if (saved) return saved.value === "open" ? "open" : "closed";
  return mode === "open" ? "open" : "closed";
}

export async function registrationGate(c: Context<{ Bindings: Env }>, next: Next): Promise<Response | void> {
  if ((await registrationState(c.env)) !== "closed") return next();
  const single = registrationMode(c.env) === "single";
  return c.json({ error: single ? "Registrations are closed (single-owner instance)." : "Registrations are currently closed." }, 403);
}

type AdminApp = Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>;

export function registerRegistrationRoutes(app: AdminApp): void {
  app.get("/registration", async (c) => {
    const state = await registrationState(c.env);
    const inviteServer = registrationMode(c.env) === "invite";
    const isOwner = !inviteServer && (await serverOwnerId(c.env)) === c.get("admin").adminId;
    return c.json({
      state,
      // The switch in Settings: null for everyone but the owner of a self-hosted server.
      server: isOwner ? { locked: registrationMode(c.env) !== "single" && registrationMode(c.env) !== "open", codes_in_log: codesGoToServerLog(c.env) } : null,
      invites: inviteServer ? await listInvites(c.env, c.get("admin")) : null,
    });
  });

  app.put("/registration", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { open?: boolean; totp_code?: string } | null;
    if (typeof body?.open !== "boolean") return c.json({ error: "open must be true or false" }, 400);
    if (!["single", "open"].includes(registrationMode(c.env))) {
      return c.json({ error: "This server's settings decide who can sign up" }, 409);
    }
    if ((await serverOwnerId(c.env)) !== admin.adminId) {
      return c.json({ error: "Only the owner of this server can change this" }, 403);
    }
    // Closing is always safe. Opening lets strangers in, so it needs a fresh code.
    if (body.open) {
      const kek = await importKekForVersion(c.env);
      const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code ?? "", { env: c.env });
      if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    }
    await c.env.DB.prepare(
      "INSERT INTO server_settings (key, value) VALUES ('registration', ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value",
    ).bind(body.open ? "open" : "closed").run();
    await recordAudit({
      db: c.env.DB, ownerAdminId: admin.adminId, actorType: "admin", actorId: admin.adminId, ip: clientIp(c.req.raw),
      scope: "admin", service: "nooops", method: "PUT", path: "/api/registration", status: 200, durationMs: 0,
      outcome: body.open ? "registration_opened" : "registration_closed",
    });
    return c.json({ ok: true, state: body.open ? "open" : "closed" });
  });
}
