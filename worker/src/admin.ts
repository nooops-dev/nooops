import { validPolicy, type Policy } from "./budget.js";
import { installedRepositories } from "./github-app.js";
import { presetRules } from "./inject.js";
import { Hono } from "hono";
import {
  evaluatePassword,
  isReadOnly,
  validateServiceDef,
  validateBackupPassphrase,
  sanitizeSingleLineText,
  isValidLinuxUser,
  isValidSshHostname,
  isValidSshHostSlug,
  isValidSshPort,
  parseOpenSshPublicKey,
  type DevicePolicyPreset,
  type OrgVisibility,
  type ServiceDef,
} from "@nooops/shared";
import { CATALOGUE } from "./catalogue.js";
import type { Env } from "./env.js";
import {
  STRICT_EMAIL_RE,
  clearGitHubStateCookie,
  clearSessionCookie,
  generateRecoveryCodeBatch,
  generateSixDigitEmailCode,
  parseCookie,
  requireAdmin,
  resolveSessionAdminId,
  verifyAdminTotpStepUp,
  verifyAndConsumeRecoveryCode,
  type AdminContext,
} from "./auth.js";
import {
  activeKekVersion,
  buildOtpAuthUri,
  constantTimeEqual,
  decryptBackup,
  decryptTenantSecret,
  decryptWithAad,
  encryptBackup,
  encryptTenantSecret,
  encryptWithAad,
  generateToken,
  generateTotpSecretBase32,
  hashPassword,
  hmacSha256Hex,
  importKekForVersion,
  sha256Hex,
  verifyPassword,
  type BackupBundle,
} from "./crypto.js";
import { renderEmail, sendNoOopsEmail } from "./email.js";
import { addressChangeAlert, authenticatorAlert, confirmAddressEmail, passwordAlert, recoveryCodesAlert } from "./email-messages.js";
import { alertOwner, browserName } from "./security-alert.js";
import { accountErasure } from "./erasure.js";
import { recordAudit } from "./audit.js";
import { clientIp } from "./device.js";
import { forgetGoogleAccessToken } from "./gtoken.js";
import {
  createNotification,
  pruneEmptyMissingRepos,
  repoContents,
} from "./notifications.js";
import { denyPendingForDevices, isNoOopsHost, revokeDevice, setDeviceQuietDeny } from "./approvals.js";
import { exportItems, purgeItems, registerItemRoutes, restoreItems, type BackupItem } from "./items.js";
import {
  exportSigningKeys,
  purgeSigningKeys,
  registerSigningKeyRoutes,
  restoreSigningKeys,
  type BackupSigningKey,
} from "./signing-keys.js";
import { registerInviteRoutes } from "./invites.js";
import { registerRegistrationRoutes } from "./registration.js";
import { registerSiteAdminRoutes } from "./site-admin.js";
import { registerApprovalRoutes } from "./approvals-admin.js";
import { registerApproverAdminRoutes } from "./approvers.js";
import { registerLoginPasskeyRoutes } from "./login-passkeys.js";
import { DECOY_TOKEN_PREFIX } from "./decoy.js";

export const adminRoutes = new Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>();

const te = new TextEncoder();
const MAX_LIST_ENTRIES = 500;
const EMAIL_CHANGE_TTL_SEC = 15 * 60;
const MAX_EMAIL_CHANGE_FAILS = 5;

adminRoutes.use("*", async (c, next) => {
  await next();
  c.header("Cache-Control", "private, no-store");
});
adminRoutes.use("*", requireAdmin);
registerItemRoutes(adminRoutes);
registerSigningKeyRoutes(adminRoutes);
registerInviteRoutes(adminRoutes);
registerRegistrationRoutes(adminRoutes);
registerSiteAdminRoutes(adminRoutes);
registerApprovalRoutes(adminRoutes);
registerApproverAdminRoutes(adminRoutes);
registerLoginPasskeyRoutes(adminRoutes);

// ── Catalogue & Tree (Orgs -> Repos -> Environments) ─────────────────────────

adminRoutes.get("/catalogue", async (c) => {
  const admin = c.get("admin");
  const custom = await c.env.DB.prepare("SELECT config_json FROM custom_services WHERE owner_admin_id = ? ORDER BY created_at, id")
    .bind(admin.adminId).all<{ config_json: string }>();
  const services: ServiceDef[] = [];
  for (const row of custom.results ?? []) {
    try {
      const parsed = JSON.parse(row.config_json) as ServiceDef;
      if (parsed && typeof parsed === "object" && typeof parsed.id === "string" && typeof parsed.base_url === "string") {
        services.push(parsed);
      }
    } catch {
      // Skip malformed custom service JSON safely rather than failing the Vault UI
    }
  }
  return c.json({ services: [...CATALOGUE, ...services] });
});

interface CustomServicePayload {
  confirm_base_url?: string;
  name?: string;
  base_url?: string;
  auth_header?: string;
  auth_prefix?: string;
  icon_data_url?: string;
  brand_id?: string;
}

function isDisallowedCustomHostname(base: URL, rawBaseUrl: string): boolean {
  const host = base.hostname.toLowerCase().replace(/\.$/, "");
  if (!host) return true;
  // IPv6 literal
  if (host.startsWith("[") || host.includes(":")) return true;
  // Single-label hosts (including localhost, decimal/hex single-token IPs)
  if (!host.includes(".")) return true;
  if (
    host === "localhost" ||
    host.endsWith(".localhost") ||
    host.endsWith(".local") ||
    host.endsWith(".internal")
  ) {
    return true;
  }
  // IPv4 dotted-quad or numeric/octal/hex labels on parsed hostname
  const parts = host.split(".");
  if (parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) return true;
  // Also inspect raw authority host before WHATWG URL normalization (catches hex/octal/decimal forms)
  const authorityMatch = rawBaseUrl.match(/^https:\/\/([^/?#]+)/i);
  if (authorityMatch?.[1]) {
    const rawHostPort = authorityMatch[1].split("@").pop() ?? "";
    if (rawHostPort.startsWith("[")) return true;
    const rawHost = rawHostPort.split(":")[0]!.toLowerCase().replace(/\.$/, "");
    if (!rawHost || !rawHost.includes(".")) return true;
    const rawParts = rawHost.split(".");
    if (rawParts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p))) return true;
  }
  return false;
}

function parseCustomServiceBody(
  serviceId: string,
  body: CustomServicePayload | null,
): { ok: true; service: ServiceDef } | { ok: false; error: string } {
  const name = sanitizeSingleLineText(body?.name ?? "").trim();
  const baseUrl = body?.base_url?.trim() ?? "";
  const authHeader = body?.auth_header?.trim() || "Authorization";
  const authPrefix = body?.auth_prefix ?? "Bearer ";
  if (name.length < 1 || name.length > 48) return { ok: false, error: "Service name must be 1-48 characters" };
  if (authHeader.length > 64 || !/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/.test(authHeader)) {
    return { ok: false, error: "Enter a valid HTTP authentication header name" };
  }
  if (authPrefix.length > 32 || /[\r\n]/.test(authPrefix)) {
    return { ok: false, error: "Authentication prefix is too long or invalid" };
  }
  let base: URL;
  try {
    base = new URL(baseUrl);
  } catch {
    return { ok: false, error: "Enter a valid HTTPS API base URL" };
  }
  if (base.protocol !== "https:" || base.username || base.password || base.search || base.hash) {
    return { ok: false, error: "The API base URL must be HTTPS and cannot contain credentials, query or hash" };
  }
  if (base.port && base.port !== "443") {
    return { ok: false, error: "Custom service URLs must use the standard HTTPS port (443)" };
  }
  if (isDisallowedCustomHostname(base, baseUrl)) {
    return { ok: false, error: "Custom service URLs must target a public domain name (IP literals and local/internal hosts are not allowed)" };
  }
  const icon = body?.icon_data_url ?? "";
  if (icon && (icon.length > 90_000 || !/^data:image\/(png|jpeg|webp);base64,[A-Za-z0-9+/]+=*$/.test(icon))) {
    return { ok: false, error: "Icon must be a PNG, JPEG or WebP image under 64 KB" };
  }
  const brandId = body?.brand_id ?? "";
  if (brandId && !/^brand-\d{4}$/.test(brandId)) {
    return { ok: false, error: "Choose a service from the brand list" };
  }
  const service: ServiceDef = {
    id: serviceId,
    name,
    base_url: base.origin + base.pathname.replace(/\/$/, ""),
    auth_in: "header",
    auth_header: authHeader,
    auth_prefix: authPrefix,
    non_inheritable: true,
    ...(icon ? { icon_data_url: icon } : {}),
    ...(brandId ? { brand_id: brandId } : {}),
    custom: true,
  };
  const errors = validateServiceDef(service);
  if (errors.length) return { ok: false, error: errors[0] ?? "Invalid custom service" };
  return { ok: true, service };
}

async function countCustomServiceUsage(db: D1Database, adminId: string, serviceId: string): Promise<number> {
  const inUse = await db.prepare(
    `SELECT COUNT(*) AS count
     FROM secrets s
     JOIN orgs o ON o.id = s.org_id
     WHERE o.owner_admin_id = ? AND s.service = ?`,
  )
    .bind(adminId, serviceId)
    .first<{ count: number }>();
  return Number(inUse?.count ?? 0);
}

function serviceAuthChanged(previous: ServiceDef, next: ServiceDef): boolean {
  return previous.auth_in !== next.auth_in ||
    previous.auth_header !== next.auth_header ||
    (previous.auth_prefix ?? "") !== (next.auth_prefix ?? "");
}

adminRoutes.post("/services", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as CustomServicePayload | null;
  const parsed = parseCustomServiceBody(`custom-${crypto.randomUUID()}`, body);
  if (!parsed.ok) return c.json({ error: parsed.error }, 400);
  if (isNoOopsHost(new URL(parsed.service.base_url).hostname, c.env.APP_ORIGIN, new URL(c.req.url).host)) {
    return c.json({ error: "NoOops itself cannot be added as a service" }, 400);
  }
  if (body?.confirm_base_url !== parsed.service.base_url) {
    return c.json({ error: "Confirm the exact HTTPS destination including its path before saving" }, 400);
  }
  await c.env.DB.prepare("INSERT INTO custom_services (id, owner_admin_id, config_json, created_at) VALUES (?, ?, ?, ?)")
    .bind(parsed.service.id, admin.adminId, JSON.stringify(parsed.service), Math.floor(Date.now() / 1000)).run();
  return c.json({ service: parsed.service }, 201);
});

adminRoutes.patch("/services/:id", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const serviceId = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as (CustomServicePayload & {
    totp_code?: string;
  }) | null;

  const existing = await c.env.DB.prepare(
    "SELECT id, config_json FROM custom_services WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(serviceId, admin.adminId)
    .first<{ id: string; config_json: string }>();
  if (!existing) {
    return c.json({ error: "Custom service not found" }, 404);
  }

  const parsed = parseCustomServiceBody(serviceId, body);
  if (!parsed.ok) return c.json({ error: parsed.error }, 400);
  if (isNoOopsHost(new URL(parsed.service.base_url).hostname, c.env.APP_ORIGIN, new URL(c.req.url).host)) {
    return c.json({ error: "NoOops itself cannot be added as a service" }, 400);
  }

  const oldService = JSON.parse(existing.config_json) as ServiceDef;
  const baseUrlChanged = oldService.base_url !== parsed.service.base_url;
  if (baseUrlChanged && body?.confirm_base_url !== parsed.service.base_url) {
    return c.json({ error: "Confirm the exact HTTPS destination including its path before saving" }, 400);
  }

  if (baseUrlChanged || serviceAuthChanged(oldService, parsed.service)) {
    if (!body?.totp_code) {
      return c.json(
        { error: "Fresh 6-digit authenticator code required to change destination URL or authentication settings" },
        400,
      );
    }
    const stepUpKek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, stepUpKek, admin.adminId, body.totp_code, { env: c.env });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
  }

  const saved = await c.env.DB.prepare(
    "UPDATE custom_services SET config_json = ? WHERE id = ? AND owner_admin_id = ? AND config_json = ?",
  ).bind(JSON.stringify(parsed.service), serviceId, admin.adminId, existing.config_json).run();
  if (saved.meta.changes !== 1) {
    return c.json({ error: "Service changed during approval. Reload and review the destination again." }, 409);
  }

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "-",
    service: serviceId,
    method: "PATCH",
    path: `/api/services/${serviceId}`,
    status: 200,
    durationMs: 0,
    outcome: "key_mutated",
  });

  return c.json({ service: parsed.service });
});

adminRoutes.delete("/services/:id", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const serviceId = c.req.param("id");

  const existing = await c.env.DB.prepare(
    "SELECT id FROM custom_services WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(serviceId, admin.adminId)
    .first<{ id: string }>();
  if (!existing) {
    return c.json({ error: "Custom service not found" }, 404);
  }

  const inUseCount = await countCustomServiceUsage(c.env.DB, admin.adminId, serviceId);
  if (inUseCount > 0) {
    return c.json(
      {
        error: `Cannot delete while ${inUseCount} ${inUseCount === 1 ? "key uses" : "keys use"} this service. Edit or delete ${inUseCount === 1 ? "it" : "them"} in Vault first.`,
        in_use_count: inUseCount,
      },
      409,
    );
  }

  await c.env.DB.prepare("DELETE FROM custom_services WHERE id = ? AND owner_admin_id = ?")
    .bind(serviceId, admin.adminId)
    .run();

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "-",
    service: serviceId,
    method: "DELETE",
    path: `/api/services/${serviceId}`,
    status: 200,
    durationMs: 0,
    outcome: "key_mutated",
  });

  return c.json({ ok: true, id: serviceId });
});

adminRoutes.get("/tree", async (c) => {
  const admin = c.get("admin");
  const [orgs, repos, envs] = await Promise.all([
    c.env.DB.prepare(
      "SELECT id, slug, display_name, is_personal, is_folders, created_at FROM orgs WHERE owner_admin_id = ? ORDER BY is_folders ASC, is_personal DESC, slug ASC",
    )
      .bind(admin.adminId)
      .all(),
    c.env.DB.prepare(
      `SELECT r.id, r.org_id, r.name, r.github_missing_at, r.is_manual, r.created_at
       FROM repos r JOIN orgs o ON o.id = r.org_id
       WHERE o.owner_admin_id = ? ORDER BY r.name ASC`,
    )
      .bind(admin.adminId)
      .all(),
    c.env.DB.prepare(
      `SELECT e.id, e.repo_id, e.name, e.created_at
       FROM environments e
       JOIN repos r ON r.id = e.repo_id
       JOIN orgs o ON o.id = r.org_id
       WHERE o.owner_admin_id = ? ORDER BY e.name ASC`,
    )
      .bind(admin.adminId)
      .all(),
  ]);
  return c.json({
    orgs: orgs.results ?? [],
    repos: repos.results ?? [],
    environments: envs.results ?? [],
  });
});

adminRoutes.post("/orgs", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { slug?: string; display_name?: string } | null;
  const slug = body?.slug?.trim() ?? "";
  if (!/^[A-Za-z0-9_-]{2,40}$/.test(slug)) {
    return c.json({ error: "Org slug must be 2-40 alphanumeric, '-' or '_' characters" }, 400);
  }
  const id = crypto.randomUUID();
  const displayName = sanitizeSingleLineText(body?.display_name ?? slug).trim() || slug;
  try {
    await c.env.DB.prepare(
      "INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at) VALUES (?, ?, ?, ?, 0, ?)",
    )
      .bind(id, admin.adminId, slug, displayName.slice(0, 100), Math.floor(Date.now() / 1000))
      .run();
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (msg.includes("UNIQUE") || msg.includes("constraint")) {
      return c.json({ error: "An account with this slug already exists" }, 409);
    }
    throw err;
  }
  return c.json({ id, slug }, 201);
});

adminRoutes.post("/repos", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { org_id?: string; name?: string } | null;
  const name = body?.name?.trim() ?? "";
  if (!body?.org_id || !/^[A-Za-z0-9_.-]{1,64}$/.test(name)) {
    return c.json({ error: "Valid org_id and repo name required" }, 400);
  }
  const owned = await c.env.DB.prepare("SELECT id FROM orgs WHERE id = ? AND owner_admin_id = ?")
    .bind(body.org_id, admin.adminId)
    .first();
  if (!owned) return c.json({ error: "Org not found" }, 404);
  const id = await addManualRepo(c.env.DB, body.org_id, name);
  if (!id) return c.json({ error: `"${name}" is already there` }, 409);
  return c.json({ id, org_id: body.org_id, name }, 201);
});

/** Adds a repository or folder made by hand. Null when the name is taken. GitHub names ignore case, so this does too. */
async function addManualRepo(db: D1Database, orgId: string, name: string): Promise<string | null> {
  const id = crypto.randomUUID();
  const added = await db.prepare(
    "INSERT INTO repos (id, org_id, name, created_at, is_manual) SELECT ?, ?, ?, ?, 1 WHERE NOT EXISTS (SELECT 1 FROM repos WHERE org_id = ? AND name = ? COLLATE NOCASE)",
  ).bind(id, orgId, name, Math.floor(Date.now() / 1000), orgId, name).run();
  return (added.meta?.changes ?? 0) === 1 ? id : null;
}

/** The account that holds a person's own folders. Tools name a folder "<slug>/<folder>", like any repository. */
async function foldersOrgId(db: D1Database, adminId: string): Promise<string> {
  const find = () => db.prepare("SELECT id FROM orgs WHERE owner_admin_id = ? AND is_folders = 1").bind(adminId).first<{ id: string }>();
  const existing = await find();
  if (existing) return existing.id;
  const home = await db.prepare("SELECT slug FROM orgs WHERE owner_admin_id = ? ORDER BY is_personal DESC, created_at LIMIT 1").bind(adminId).first<{ slug: string }>();
  const base = `${(home?.slug ?? "my").slice(0, 27)}-folders`;
  // Slugs are unique across the server, so a taken one gets a random ending.
  for (const slug of [base, `${base}-${crypto.randomUUID().slice(0, 4)}`]) {
    await db.prepare(
      "INSERT OR IGNORE INTO orgs (id, owner_admin_id, slug, display_name, is_personal, is_folders, created_at) VALUES (?, ?, ?, 'My folders', 0, 1, ?)",
    ).bind(crypto.randomUUID(), adminId, slug, Math.floor(Date.now() / 1000)).run();
    const made = await find();
    if (made) return made.id;
  }
  throw new Error("Could not create the folders account");
}

adminRoutes.post("/folders", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { name?: string } | null;
  const name = typeof body?.name === "string" ? body.name.trim() : "";
  if (!/^[A-Za-z0-9_.-]{1,64}$/.test(name) || /^\.+$/.test(name)) {
    return c.json({ error: "Use letters, numbers, dots, dashes or underscores, up to 64" }, 400);
  }
  const orgId = await foldersOrgId(c.env.DB, admin.adminId);
  const id = await addManualRepo(c.env.DB, orgId, name);
  if (!id) return c.json({ error: `You already have a folder named "${name}"` }, 409);
  return c.json({ id, org_id: orgId, name }, 201);
});

/** "Keep it": a repository GitHub no longer lists becomes the person's own folder. */
adminRoutes.post("/repos/:id/keep", async (c) => {
  const admin = c.get("admin");
  const repoId = c.req.param("id");
  const kept = await c.env.DB.prepare(
    "UPDATE repos SET is_manual = 1, github_missing_at = NULL WHERE id = ? AND github_missing_at IS NOT NULL AND org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)",
  ).bind(repoId, admin.adminId).run();
  if ((kept.meta?.changes ?? 0) !== 1) return c.json({ error: "Repo not found" }, 404);
  await c.env.DB.prepare("DELETE FROM notifications WHERE admin_id = ? AND repo_id = ? AND kind = 'repo_missing'").bind(admin.adminId, repoId).run();
  return c.json({ ok: true });
});

adminRoutes.delete("/repos/:id", async (c) => {
  const admin = c.get("admin");
  const repoId = c.req.param("id");
  const repo = await c.env.DB.prepare(
    `SELECT r.id, r.name, r.org_id, o.slug AS org_slug
     FROM repos r JOIN orgs o ON o.id = r.org_id
     WHERE r.id = ? AND o.owner_admin_id = ?`,
  )
    .bind(repoId, admin.adminId)
    .first<{ id: string; name: string; org_id: string; org_slug: string }>();
  if (!repo) return c.json({ error: "Repo not found" }, 404);
  const contents = await repoContents(c.env.DB, admin.adminId, repo.id);
  if (contents) {
    return c.json(
      { error: `Move or delete the ${contents} in ${repo.org_slug}/${repo.name} first.` },
      409,
    );
  }
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM environments WHERE repo_id = ?").bind(repo.id),
    c.env.DB.prepare("DELETE FROM notifications WHERE admin_id = ? AND repo_id = ?").bind(admin.adminId, repo.id),
    c.env.DB.prepare("DELETE FROM repos WHERE id = ?").bind(repo.id),
  ]);
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip: clientIp(c.req.raw),
    scope: `${repo.org_slug}/${repo.name}`,
    service: "vault",
    method: "DELETE",
    path: `/api/repos/${repo.id}`,
    status: 200,
    durationMs: 0,
    outcome: "key_mutated",
  });
  return c.json({ ok: true, id: repo.id });
});

adminRoutes.post("/envs", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { repo_id?: string; name?: string } | null;
  const name = body?.name?.trim() ?? "";
  if (!body?.repo_id || !/^[A-Za-z0-9_-]{1,32}$/.test(name)) {
    return c.json({ error: "Valid repo_id and environment name required" }, 400);
  }
  const owned = await c.env.DB.prepare(
    "SELECT r.id FROM repos r JOIN orgs o ON o.id = r.org_id WHERE r.id = ? AND o.owner_admin_id = ?",
  )
    .bind(body.repo_id, admin.adminId)
    .first();
  if (!owned) return c.json({ error: "Repo not found" }, 404);
  const id = crypto.randomUUID();
  await c.env.DB.prepare("INSERT INTO environments (id, repo_id, name, created_at) VALUES (?, ?, ?, ?)")
    .bind(id, body.repo_id, name, Math.floor(Date.now() / 1000))
    .run();
  return c.json({ id, repo_id: body.repo_id, name }, 201);
});

// ── Secrets (Write + Metadata; Reveal is strictly TOTP-gated) ───────────────

adminRoutes.get("/secrets", async (c) => {
  const admin = c.get("admin");
  const res = await c.env.DB.prepare(
    `SELECT s.id, s.org_id, s.repo_id, s.env_id, s.service, s.nickname, s.high_risk, s.key_length, s.rate_per_minute,
            s.endpoints_json, s.org_visibility, s.selected_repo_ids_json, s.selected_org_ids_json, s.version, s.updated_at,
            s.last_used_at, s.last_provider_401_at,
            o.slug AS org_slug, r.name AS repo_name, e.name AS env_name
     FROM secrets s
     JOIN orgs o ON o.id = s.org_id
     LEFT JOIN repos r ON r.id = s.repo_id
     LEFT JOIN environments e ON e.id = s.env_id
     WHERE o.owner_admin_id = ?
     ORDER BY o.slug, r.name, e.name, s.service`,
  )
    .bind(admin.adminId)
    .all();
  return c.json({ secrets: res.results ?? [] });
});

adminRoutes.get("/secrets/:id/budget", async (c) => {
  const row = await c.env.DB.prepare(`SELECT b.* FROM inference_budgets b
    JOIN secrets s ON s.id = b.secret_id JOIN orgs o ON o.id = s.org_id
    WHERE s.id = ? AND o.owner_admin_id = ?`)
    .bind(c.req.param("id"), c.get("admin").adminId).first<{ policy: string }>();
  return c.json(row ? { ...row, policy: JSON.parse(row.policy) } : null);
});

adminRoutes.put("/secrets/:id/budget", async (c) => {
  const admin = c.get("admin");
  const body = await c.req.json<{ policy: Policy; enabled?: boolean; totp_code: string }>().catch(() => null);
  if (!body?.totp_code || !validPolicy(body.policy)) return c.json({ error: "Invalid policy or missing TOTP" }, 400);
  const step = await verifyAdminTotpStepUp(
    c.env.DB,
    await importKekForVersion(c.env),
    admin.adminId,
    body.totp_code,
    { env: c.env },
  );
  if (!step.ok) return c.json({ error: step.error }, step.status);
  const result = await c.env.DB.prepare(`INSERT INTO inference_budgets(secret_id, policy, enabled)
    SELECT s.id, ?, ? FROM secrets s JOIN orgs o ON o.id = s.org_id WHERE s.id = ? AND o.owner_admin_id = ?
    ON CONFLICT(secret_id) DO UPDATE SET policy = excluded.policy, enabled = excluded.enabled`)
    .bind(JSON.stringify(body.policy), body.enabled === false ? 0 : 1, c.req.param("id"), admin.adminId).run();
  if (!result.meta.changes) return c.json({ error: "Secret not found" }, 404);
  return c.json({ ok: true });
});

adminRoutes.patch("/secrets/:id", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const secretId = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as {
    expected_version?: number;
    service?: string;
    access_preset?: "read" | "full";
    nickname?: string;
    rate_per_minute?: number;
    high_risk?: boolean;
    value?: string;
    plaintext?: string;
    org_id?: string;
    repo_id?: string | null;
    env_id?: string | null;
    selected_repo_ids?: string[];
    selected_org_ids?: string[];
    org_visibility?: OrgVisibility;
    totp_code?: string;
    confirm_origin?: string;
  } | null;
  if (!body || typeof body.nickname !== "string" || typeof body.high_risk !== "boolean" || body.rate_per_minute == null) {
    return c.json({ error: "Nickname, rate limit, and risk preference are required" }, 400);
  }
  const nickname = sanitizeSingleLineText(body.nickname).trim();
  if (nickname.length > 48) return c.json({ error: "Nickname must be 48 characters or fewer" }, 400);
  if (!Number.isSafeInteger(body.rate_per_minute) || body.rate_per_minute < 0) {
    return c.json({ error: "Rate limit must be a non-negative whole number" }, 400);
  }
  if (body.org_visibility !== undefined && body.org_visibility !== "all" && body.org_visibility !== "selected") {
    return c.json({ error: "Invalid repository visibility" }, 400);
  }
  const replacementValue = body.value !== undefined ? body.value : body.plaintext;
  if (replacementValue !== undefined && (typeof replacementValue !== "string" || !replacementValue.trim())) {
    return c.json({ error: "Replacement key must not be empty" }, 400);
  }
  if (replacementValue !== undefined && new TextEncoder().encode(replacementValue).byteLength > 32 * 1024) {
    return c.json({ error: "Secret value exceeds 32 KB limit" }, 400);
  }

  const row = await c.env.DB.prepare(
    `SELECT s.id, s.org_id, s.repo_id, s.env_id, s.service, s.endpoints_json, s.org_visibility,
            s.selected_repo_ids_json, s.selected_org_ids_json, s.rate_per_minute, s.high_risk,
            s.ciphertext_b64, s.iv_b64, s.kek_version, s.enc_scheme, s.key_length, s.version
     FROM secrets s JOIN orgs o ON o.id = s.org_id
     WHERE s.id = ? AND o.owner_admin_id = ?`,
  ).bind(secretId, admin.adminId).first<{ id: string; org_id: string; repo_id: string | null; env_id: string | null; service: string; endpoints_json: string | null; org_visibility: OrgVisibility; selected_repo_ids_json: string; selected_org_ids_json: string; rate_per_minute: number; high_risk: number; version: number; ciphertext_b64: string; iv_b64: string; kek_version: number | null; enc_scheme: number | null; key_length: number }>();
  if (!row) return c.json({ error: "Secret not found" }, 404);

  if (body.expected_version !== undefined && body.expected_version !== row.version) {
    return c.json({ error: "Key changed since you opened it. Refresh and try again." }, 409);
  }
  const targetOrgId = body.org_id ?? row.org_id;
  const targetRepoId = body.repo_id === undefined ? row.repo_id : body.repo_id;
  const targetEnvId = body.env_id === undefined ? row.env_id : body.env_id;
  const targetOrg = await c.env.DB.prepare("SELECT id FROM orgs WHERE id = ? AND owner_admin_id = ?")
    .bind(targetOrgId, admin.adminId).first();
  if (!targetOrg) return c.json({ error: "Destination account not found" }, 404);
  if (targetRepoId) {
    const targetRepo = await c.env.DB.prepare(
      "SELECT id FROM repos WHERE id = ? AND org_id = ?",
    ).bind(targetRepoId, targetOrgId).first();
    if (!targetRepo) return c.json({ error: "Choose a repository in the selected account" }, 400);
  }
  if (targetEnvId) {
    if (!targetRepoId) return c.json({ error: "An environment must belong to a repository" }, 400);
    const targetEnv = await c.env.DB.prepare(
      "SELECT id FROM environments WHERE id = ? AND repo_id = ?",
    ).bind(targetEnvId, targetRepoId).first();
    if (!targetEnv) return c.json({ error: "Choose an environment in the selected repository" }, 400);
  }

  const targetService = body.service === undefined ? row.service : body.service;
  if (typeof targetService !== "string" || !targetService) return c.json({ error: "Invalid service" }, 400);
  const serviceChanged = targetService !== row.service;
  const builtin = CATALOGUE.find((service) => service.id === targetService);
  const customRow = builtin ? null : await c.env.DB.prepare("SELECT config_json FROM custom_services WHERE id = ? AND owner_admin_id = ?")
    .bind(targetService, admin.adminId).first<{ config_json: string }>();
  const service = builtin ?? (customRow ? JSON.parse(customRow.config_json) as ServiceDef : undefined);
  if (!service) return c.json({ error: "Unknown service" }, 400);
  if (body.access_preset !== undefined && !["read", "full"].includes(body.access_preset)) {
    return c.json({ error: "Invalid access preset" }, 400);
  }
  const endpointsJson = serviceChanged || body.access_preset !== undefined
    ? presetRules(body.access_preset) : row.endpoints_json;
  const requiresRepo = Boolean(service.non_inheritable || ((targetService === "github" || targetService === "cloudflare") && !isReadOnly(endpointsJson)));
  let currentRepoIds: string[] = [];
  try {
    const parsed = JSON.parse(row.selected_repo_ids_json) as unknown;
    if (Array.isArray(parsed) && parsed.every((id) => typeof id === "string")) currentRepoIds = parsed;
  } catch { currentRepoIds = []; }
  const requestedRepoIds = body.selected_repo_ids;
  if (requestedRepoIds !== undefined && (!Array.isArray(requestedRepoIds) || requestedRepoIds.length > MAX_LIST_ENTRIES || requestedRepoIds.some((id) => typeof id !== "string"))) return c.json({ error: `Repository assignments must be a list of up to ${MAX_LIST_ENTRIES} repository IDs` }, 400);
  const selectedRepoIds = [...new Set(requestedRepoIds ?? (targetRepoId || targetOrgId !== row.org_id ? [] : currentRepoIds))];
  if (selectedRepoIds.length > MAX_LIST_ENTRIES) return c.json({ error: `Too many repository assignments (maximum ${MAX_LIST_ENTRIES})` }, 400);
  if (targetRepoId && selectedRepoIds.length) return c.json({ error: "Choose either one repository or a shared repository list" }, 400);
  if (!targetRepoId && selectedRepoIds.length) {
    const ownedRepos = await c.env.DB.prepare(`SELECT r.id FROM repos r JOIN orgs o ON o.id = r.org_id WHERE o.owner_admin_id = ? AND r.id IN (${selectedRepoIds.map(() => "?").join(",")})`).bind(admin.adminId, ...selectedRepoIds).all<{ id: string }>();
    if ((ownedRepos.results ?? []).length !== selectedRepoIds.length) return c.json({ error: "Every shared repository must belong to your account" }, 400);
  }
  let currentOrgIds: string[] = [];
  try {
    const parsed = JSON.parse(row.selected_org_ids_json) as unknown;
    if (Array.isArray(parsed) && parsed.every((id) => typeof id === "string")) currentOrgIds = parsed;
  } catch { currentOrgIds = []; }
  const requestedOrgIds = body.selected_org_ids;
  if (requestedOrgIds !== undefined && (!Array.isArray(requestedOrgIds) || requestedOrgIds.length > MAX_LIST_ENTRIES || requestedOrgIds.some((id) => typeof id !== "string"))) return c.json({ error: `Account assignments must be a list of up to ${MAX_LIST_ENTRIES} account IDs` }, 400);
  const selectedOrgIds = [...new Set(requestedOrgIds ?? (targetRepoId ? [] : currentOrgIds))];
  if (selectedOrgIds.length > MAX_LIST_ENTRIES) return c.json({ error: `Too many account assignments (maximum ${MAX_LIST_ENTRIES})` }, 400);
  if (targetRepoId && selectedOrgIds.length) return c.json({ error: "Account assignments require account scope" }, 400);
  if (selectedOrgIds.length) {
    const ownedOrgs = await c.env.DB.prepare(`SELECT id FROM orgs WHERE owner_admin_id = ? AND id IN (${selectedOrgIds.map(() => "?").join(",")})`).bind(admin.adminId, ...selectedOrgIds).all<{ id: string }>();
    if ((ownedOrgs.results ?? []).length !== selectedOrgIds.length) return c.json({ error: "Every shared account must belong to your account" }, 400);
  }
  if (!targetRepoId && requiresRepo && !selectedRepoIds.length && !selectedOrgIds.length) return c.json({ error: "Choose a repository or explicitly assign this key to selected accounts" }, 400);

  let ciphertext: string | null = null;
  let iv: string | null = null;
  let keyLength: number | null = null;
  let kekVersion: number | null = null;
  let encScheme: number | null = null;
  const scopeChanged = targetOrgId !== row.org_id || targetRepoId !== row.repo_id || targetEnvId !== row.env_id;
  const valueReplaced = replacementValue !== undefined;
  if (valueReplaced || scopeChanged || serviceChanged) {
    const value = replacementValue ?? await decryptTenantSecret(c.env.DB, c.env, admin.adminId, row);
    const encrypted = await encryptTenantSecret(
      c.env.DB,
      c.env,
      admin.adminId,
      {
        secretId: row.id,
        orgId: targetOrgId,
        repoId: targetRepoId,
        envId: targetEnvId,
        service: targetService,
      },
      value,
    );
    ciphertext = encrypted.ciphertextB64;
    iv = encrypted.ivB64;
    keyLength = value.length;
    kekVersion = encrypted.kekVersion;
    encScheme = encrypted.encScheme;
  }
  const assignmentsChanged = body.selected_repo_ids !== undefined || body.selected_org_ids !== undefined || body.org_visibility !== undefined || scopeChanged;
  const targetOrgVisibility = assignmentsChanged
    ? (targetRepoId ? "selected" : body.org_visibility ?? (selectedRepoIds.length || selectedOrgIds.length ? "selected" : "all"))
    : null;
  if (!targetRepoId && requiresRepo && targetOrgVisibility === "all") return c.json({ error: "This key must be assigned to selected repositories" }, 400);
  const targetSelectedRepos = assignmentsChanged ? JSON.stringify(selectedRepoIds) : null;
  const targetSelectedOrgs = assignmentsChanged ? JSON.stringify(selectedOrgIds) : null;

  let oldServiceDef: ServiceDef | undefined = CATALOGUE.find((s) => s.id === row.service);
  if (!oldServiceDef) {
    const oldCustom = await c.env.DB.prepare("SELECT config_json FROM custom_services WHERE id = ? AND owner_admin_id = ?")
      .bind(row.service, admin.adminId).first<{ config_json: string }>();
    if (oldCustom) oldServiceDef = JSON.parse(oldCustom.config_json) as ServiceDef;
  }
  const oldOrigin = oldServiceDef ? new URL(oldServiceDef.base_url).origin : null;
  const newOrigin = new URL(service.base_url).origin;
  const originChanged = oldOrigin !== null && oldOrigin !== newOrigin;
  const accessExpanded = isReadOnly(row.endpoints_json) && !isReadOnly(endpointsJson);
  const effectiveOrgVis = targetOrgVisibility ?? row.org_visibility;
  const newAccountGrant =
    (Boolean(row.repo_id) || row.org_visibility !== "all") && !targetRepoId && effectiveOrgVis === "all" ||
    selectedOrgIds.some((id) => !currentOrgIds.includes(id));
  const addedRepos = selectedRepoIds.some((id) => !currentRepoIds.includes(id));
  const rateWeakened =
    row.rate_per_minute > 0 &&
    (body.rate_per_minute === 0 || body.rate_per_minute > row.rate_per_minute);
  const highRiskDisabled = row.high_risk === 1 && body.high_risk === false;
  const needsStepUp =
    valueReplaced ||
    originChanged ||
    serviceChanged ||
    accessExpanded ||
    newAccountGrant ||
    addedRepos ||
    scopeChanged ||
    rateWeakened ||
    highRiskDisabled;

  if (originChanged || accessExpanded || newAccountGrant) {
    if (body.expected_version !== row.version) {
      return c.json({ error: "Confirm against the current key version before changing destination or widening access" }, 409);
    }
    if (originChanged && body.confirm_origin !== newOrigin) {
      return c.json({ error: "Confirm the new destination host before saving" }, 400);
    }
  }
  const isPureScopeMove =
    needsStepUp &&
    !originChanged &&
    !serviceChanged &&
    !accessExpanded &&
    !newAccountGrant &&
    !rateWeakened &&
    !highRiskDisabled &&
    !valueReplaced;

  if (needsStepUp) {
    const nowSec = Math.floor(Date.now() / 1000);
    let skipTotp = false;
    let graceSec = 60;

    if (isPureScopeMove) {
      const adminPolicy = await c.env.DB.prepare(
        "SELECT scope_step_up_grace_sec FROM admins WHERE id = ?",
      )
        .bind(admin.adminId)
        .first<{ scope_step_up_grace_sec: number }>();
      graceSec = Number(adminPolicy?.scope_step_up_grace_sec ?? 60);
      if (graceSec === -1) {
        skipTotp = true;
      } else if (graceSec > 0 && admin.sessionId) {
        const sessRow = await c.env.DB.prepare(
          "SELECT scope_step_up_until FROM sessions WHERE id = ?",
        )
          .bind(admin.sessionId)
          .first<{ scope_step_up_until: number }>();
        if (Number(sessRow?.scope_step_up_until ?? 0) > nowSec) {
          skipTotp = true;
        }
      }
    }

    if (!skipTotp) {
      if (!body.totp_code) {
        return c.json({ error: "Fresh 6-digit authenticator code required to replace key value, change destination, scope, or widen access" }, 400);
      }
      const stepUpKek = await importKekForVersion(c.env);
      const stepUp = await verifyAdminTotpStepUp(c.env.DB, stepUpKek, admin.adminId, body.totp_code, { env: c.env });
      if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
      if (isPureScopeMove && graceSec > 0 && admin.sessionId) {
        await c.env.DB.prepare("UPDATE sessions SET scope_step_up_until = ? WHERE id = ?")
          .bind(nowSec + graceSec, admin.sessionId)
          .run();
      }
    }
  }

  const updated = await c.env.DB.prepare(
    `UPDATE secrets SET service = ?, endpoints_json = ?, org_id = ?, repo_id = ?, env_id = ?, org_visibility = COALESCE(?, org_visibility),
       selected_repo_ids_json = COALESCE(?, selected_repo_ids_json), selected_org_ids_json = COALESCE(?, selected_org_ids_json), nickname = ?, rate_per_minute = ?, high_risk = ?,
       ciphertext_b64 = COALESCE(?, ciphertext_b64), iv_b64 = COALESCE(?, iv_b64),
       kek_version = COALESCE(?, kek_version), enc_scheme = COALESCE(?, enc_scheme), key_length = COALESCE(?, key_length),
       version = version + CASE WHEN ? IS NULL AND endpoints_json IS ? THEN 0 ELSE 1 END,
       updated_at = ? WHERE id = ? AND version = ?`,
  ).bind(targetService, endpointsJson, targetOrgId, targetRepoId, targetEnvId, targetOrgVisibility, targetSelectedRepos, targetSelectedOrgs, nickname, body.rate_per_minute, body.high_risk ? 1 : 0, ciphertext, iv, kekVersion, encScheme, keyLength, ciphertext, endpointsJson, Math.floor(Date.now() / 1000), secretId, row.version).run();
  if (!updated.meta.changes) return c.json({ error: "Key changed during save. Refresh and try again." }, 409);

  if (valueReplaced) {
    await forgetGoogleAccessToken(c.env.DB, secretId);
  }

  const prunedRepos = await pruneEmptyMissingRepos(c.env.DB, admin.adminId);

  await recordAudit({
    db: c.env.DB, ownerAdminId: admin.adminId, actorType: "admin", actorId: admin.adminId, ip,
    scope: targetRepoId ?? targetOrgId, service: targetService, method: "PATCH", path: `/api/secrets/${secretId}`,
    status: 200, durationMs: 0, outcome: "key_mutated",
  });
  return c.json({ ok: true, pruned_repos: prunedRepos });
});

adminRoutes.post("/secrets", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    org_id?: string;
    repo_id?: string | null;
    env_id?: string | null;
    service?: string;
    nickname?: string;
    high_risk?: boolean;
    access_preset?: "read" | "full";
    value?: string;
    rate_per_minute?: number;
    org_visibility?: OrgVisibility;
    selected_repo_ids?: string[];
    selected_org_ids?: string[];
  } | null;

  if (!body?.org_id || !body.service || !body.value) {
    return c.json({ error: "org_id, service, and value are required" }, 400);
  }
  if (new TextEncoder().encode(body.value).byteLength > 32 * 1024) {
    return c.json({ error: "Secret value exceeds 32 KB limit" }, 400);
  }
  if (body.rate_per_minute != null && (!Number.isSafeInteger(body.rate_per_minute) || body.rate_per_minute < 0)) {
    return c.json({ error: "Rate limit must be a non-negative whole number" }, 400);
  }
  if (body.org_visibility !== undefined && body.org_visibility !== "all" && body.org_visibility !== "selected") {
    return c.json({ error: "Invalid repository visibility" }, 400);
  }
  if (body.selected_repo_ids !== undefined && (!Array.isArray(body.selected_repo_ids) || body.selected_repo_ids.length > MAX_LIST_ENTRIES || body.selected_repo_ids.some((id) => typeof id !== "string"))) {
    return c.json({ error: `Repository assignments must be a list of up to ${MAX_LIST_ENTRIES} repository IDs` }, 400);
  }
  if (body.selected_org_ids !== undefined && (!Array.isArray(body.selected_org_ids) || body.selected_org_ids.length > MAX_LIST_ENTRIES || body.selected_org_ids.some((id) => typeof id !== "string"))) {
    return c.json({ error: `Account assignments must be a list of up to ${MAX_LIST_ENTRIES} account IDs` }, 400);
  }
  const selectedRepoIds = [...new Set(body.selected_repo_ids ?? [])];
  const selectedOrgIds = [...new Set(body.selected_org_ids ?? [])];
  if ((selectedRepoIds.length || selectedOrgIds.length) && (body.repo_id || body.env_id)) return c.json({ error: "Shared assignments require account scope" }, 400);

  const builtin = CATALOGUE.find((s) => s.id === body.service);
  const customRow = builtin ? null : await c.env.DB.prepare("SELECT config_json FROM custom_services WHERE id = ? AND owner_admin_id = ?")
    .bind(body.service, admin.adminId).first<{ config_json: string }>();
  const svc = builtin ?? (customRow ? JSON.parse(customRow.config_json) as ServiceDef : undefined);
  if (!svc) return c.json({ error: "Unknown service" }, 400);
  const nickname = sanitizeSingleLineText(body.nickname ?? "").trim();
  if (nickname.length > 48) return c.json({ error: "Nickname must be 48 characters or fewer" }, 400);
  if (body.access_preset !== undefined && !["read", "full"].includes(body.access_preset)) {
    return c.json({ error: "Invalid access preset" }, 400);
  }
  const endpoints = presetRules(body.access_preset);

  const ownedOrg = await c.env.DB.prepare("SELECT id FROM orgs WHERE id = ? AND owner_admin_id = ?")
    .bind(body.org_id, admin.adminId)
    .first();
  if (!ownedOrg) return c.json({ error: "Org not found" }, 404);
  if (body.env_id && !body.repo_id) return c.json({ error: "Choose a repository for this environment" }, 400);
  if (body.repo_id) {
    const selectedRepo = await c.env.DB.prepare("SELECT id FROM repos WHERE id = ? AND org_id = ?")
      .bind(body.repo_id, body.org_id).first();
    if (!selectedRepo) return c.json({ error: "Choose a repository in the selected account" }, 400);
  }
  if (body.env_id) {
    const selectedEnv = await c.env.DB.prepare("SELECT id FROM environments WHERE id = ? AND repo_id = ?")
      .bind(body.env_id, body.repo_id).first();
    if (!selectedEnv) return c.json({ error: "Choose an environment in the selected repository" }, 400);
  }
  if (selectedRepoIds.length) {
    const selectedRepos = await c.env.DB.prepare(`SELECT r.id FROM repos r JOIN orgs o ON o.id = r.org_id WHERE o.owner_admin_id = ? AND r.id IN (${selectedRepoIds.map(() => "?").join(",")})`).bind(admin.adminId, ...selectedRepoIds).all<{ id: string }>();
    if ((selectedRepos.results ?? []).length !== selectedRepoIds.length) return c.json({ error: "Every shared repository must belong to your account" }, 400);
  }
  if (selectedOrgIds.length) {
    const selectedOrgs = await c.env.DB.prepare(`SELECT id FROM orgs WHERE owner_admin_id = ? AND id IN (${selectedOrgIds.map(() => "?").join(",")})`).bind(admin.adminId, ...selectedOrgIds).all<{ id: string }>();
    if ((selectedOrgs.results ?? []).length !== selectedOrgIds.length) return c.json({ error: "Every shared account must belong to your account" }, 400);
  }
  const requiresRepo = Boolean(svc.non_inheritable || ((svc.id === "github" || svc.id === "cloudflare") && body.access_preset !== "read"));
  if (!body.repo_id && requiresRepo && !selectedRepoIds.length && !selectedOrgIds.length) return c.json({ error: `${svc.name} must be assigned to repositories or selected accounts` }, 400);

  const secretId = crypto.randomUUID();
  const enc = await encryptTenantSecret(
    c.env.DB,
    c.env,
    admin.adminId,
    {
      secretId,
      orgId: body.org_id,
      repoId: body.repo_id ?? null,
      envId: body.env_id ?? null,
      service: svc.id,
    },
    body.value,
  );
  const nowSec = Math.floor(Date.now() / 1000);

  await c.env.DB.prepare(
    `INSERT INTO secrets
      (id, org_id, repo_id, env_id, service, nickname, high_risk, ciphertext_b64, iv_b64, kek_version, key_length,
       rate_per_minute, endpoints_json, org_visibility, selected_repo_ids_json, selected_org_ids_json, version, updated_at, enc_scheme)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
  )
    .bind(
      secretId,
      body.org_id,
      body.repo_id ?? null,
      body.env_id ?? null,
      svc.id,
      nickname,
      body.high_risk ? 1 : 0,
      enc.ciphertextB64,
      enc.ivB64,
      enc.kekVersion,
      body.value.length,
      body.rate_per_minute ?? 0,
      endpoints,
      selectedRepoIds.length || selectedOrgIds.length || body.repo_id ? "selected" : "all",
      JSON.stringify(selectedRepoIds),
      JSON.stringify(selectedOrgIds),
      nowSec,
      enc.encScheme,
    )
    .run();

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: body.repo_id ?? body.org_id,
    service: svc.id,
    method: "POST",
    path: "/api/secrets",
    status: 201,
    durationMs: 0,
    outcome: "key_mutated",
  });

  return c.json({ id: secretId, service: svc.id, key_length: body.value.length }, 201);
});

adminRoutes.post("/secrets/:id/reveal", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const secretId = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;

  if (!body?.totp_code) {
    return c.json({ error: "Fresh 6-digit TOTP code required to reveal key" }, 400);
  }

  const row = await c.env.DB.prepare(
    `SELECT s.id, s.org_id, s.repo_id, s.env_id, s.service, s.ciphertext_b64, s.iv_b64, s.kek_version, s.enc_scheme
     FROM secrets s JOIN orgs o ON o.id = s.org_id
     WHERE s.id = ? AND o.owner_admin_id = ?`,
  )
    .bind(secretId, admin.adminId)
    .first<{
      id: string;
      org_id: string;
      repo_id: string | null;
      env_id: string | null;
      service: string;
      ciphertext_b64: string;
      iv_b64: string;
      kek_version: number | null;
      enc_scheme: number | null;
    }>();
  if (!row) return c.json({ error: "Secret not found" }, 404);

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, { env: c.env });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const plaintext = await decryptTenantSecret(c.env.DB, c.env, admin.adminId, row);

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: row.repo_id ?? row.org_id,
    service: row.service,
    method: "POST",
    path: `/api/secrets/${secretId}/reveal`,
    status: 200,
    durationMs: 0,
    outcome: "key_revealed",
  });

  c.header("Cache-Control", "no-store");
  return c.json({ id: row.id, service: row.service, value: plaintext });
});

// Hides the "Provider returned 401" warning until the provider rejects the key again.
// No TOTP: this changes neither the key nor who can use it.
adminRoutes.post("/secrets/:id/clear-warning", async (c) => {
  const admin = c.get("admin");
  const secretId = c.req.param("id");
  const row = await c.env.DB.prepare(
    `UPDATE secrets SET last_provider_401_at = NULL
     WHERE id = ? AND org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)
     RETURNING service, org_id, repo_id`,
  ).bind(secretId, admin.adminId).first<{ service: string; org_id: string; repo_id: string | null }>();
  if (!row) return c.json({ error: "Secret not found" }, 404);
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip: clientIp(c.req.raw),
    scope: row.repo_id ?? row.org_id,
    service: row.service,
    method: "POST",
    path: `/api/secrets/${secretId}/clear-warning`,
    status: 200,
    durationMs: 0,
    outcome: "key_mutated",
  });
  return c.json({ ok: true });
});

adminRoutes.delete("/secrets/:id", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const secretId = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body?.totp_code ?? "", { env: c.env });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  await c.env.DB.prepare(
    "DELETE FROM secrets WHERE id = ? AND org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)",
  )
    .bind(secretId, admin.adminId)
    .run();
  const prunedRepos = await pruneEmptyMissingRepos(c.env.DB, admin.adminId);
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "-",
    service: "-",
    method: "DELETE",
    path: `/api/secrets/${secretId}`,
    status: 200,
    durationMs: 0,
    outcome: "key_mutated",
  });
  return c.json({ ok: true, pruned_repos: prunedRepos });
});

// ── Phone Device Approval & Management ───────────────────────────────────────

async function witnessForPairing(db: D1Database, keyId: string, adminId: string) {
  const key = await db.prepare(
    `SELECT sk.name, sk.config_json, o.slug, r.name AS repo
     FROM signing_keys sk JOIN orgs o ON o.id = sk.org_id
     LEFT JOIN repos r ON r.id = sk.repo_id
     WHERE sk.id = ? AND o.owner_admin_id = ? AND sk.preset = 'openface-witness' AND sk.enabled = 1`,
  ).bind(keyId, adminId).first<{ name: string; slug: string; repo: string | null; config_json: string }>();
  if (!key) return { error: "Choose an enabled OpenFace witness key from your Vault." } as const;
  const config = JSON.parse(key.config_json);
  if (!config?.witness_id || (config.allow_legacy_v1 !== undefined && config.allow_legacy_v1 !== true)) {
    return { error: "OpenFace requires v1 and v2 signatures. Create a dedicated key with OpenFace compatibility enabled, then pair again." } as const;
  }
  return { key } as const;
}

adminRoutes.get("/device/pending", async (c) => {
  const admin = c.get("admin");
  const code = (c.req.query("code") ?? "").trim().toUpperCase();
  if (!code) return c.json({ error: "code query parameter required" }, 400);

  const nowSec = Math.floor(Date.now() / 1000);
  const row = await c.env.DB.prepare(
    `SELECT id, user_code, confirmation_phrase, ip, user_agent, os, status, requested_scope, allowed_services_json,
            kind, ssh_host_hint, ssh_hostname, ssh_port, ssh_allowed_users_json,
            ssh_linux_user, ssh_fingerprint, ssh_device_name,
            expires_at, created_at
     FROM device_requests
     WHERE user_code = ? AND status = 'pending' AND expires_at >= ?
       AND (target_admin_id IS NULL OR target_admin_id = ?)`,
  )
    .bind(code, nowSec, admin.adminId)
    .first<{
      id: string;
      user_code: string;
      confirmation_phrase: string;
      ip: string;
      user_agent: string;
      os: string;
      status: string;
      requested_scope: string | null;
      allowed_services_json: string | null;
      kind: string;
      ssh_host_hint: string | null;
      ssh_hostname: string | null;
      ssh_port: number | null;
      ssh_allowed_users_json: string | null;
      ssh_linux_user: string | null;
      ssh_fingerprint: string | null;
      ssh_device_name: string | null;
      expires_at: number;
      created_at: number;
    }>();

  if (!row) {
    return c.json({ error: "Pairing code not found or expired" }, 404);
  }
  if (row.kind === "device" && row.allowed_services_json) {
    const [keyId] = JSON.parse(row.allowed_services_json);
    const { key, error } = await witnessForPairing(c.env.DB, keyId, admin.adminId);
    if (!key) return c.json({ error }, 400);
    row.requested_scope = key.repo ? `${key.slug}/${key.repo}` : key.slug;
    return c.json({ request: { ...row, signing_key_id: keyId, signing_key_name: key.name } });
  }
  return c.json({ request: row });
});

const VALID_DEVICE_POLICY_PRESETS = new Set<DevicePolicyPreset>(["full", "developer", "read-only"]);

function parseDevicePolicyPreset(
  raw: unknown,
): { ok: true; value: DevicePolicyPreset } | { ok: false; error: string } {
  if (typeof raw !== "string" || !VALID_DEVICE_POLICY_PRESETS.has(raw as DevicePolicyPreset)) {
    return { ok: false, error: "policy_preset must be 'full', 'developer', or 'read-only'" };
  }
  return { ok: true, value: raw as DevicePolicyPreset };
}

function parseDeviceAllowedServices(
  raw: unknown,
): { ok: true; json: string | null } | { ok: false; error: string } {
  if (raw === null) return { ok: true, json: null };
  if (!Array.isArray(raw) || raw.length > MAX_LIST_ENTRIES) {
    return { ok: false, error: `allowed_services must be an array of up to ${MAX_LIST_ENTRIES} service IDs or null` };
  }
  const cleaned: string[] = [];
  for (const item of raw) {
    if (typeof item !== "string") {
      return { ok: false, error: "allowed_services entries must be strings" };
    }
    const svc = item.trim().toLowerCase();
    if (!svc) continue;
    if (!/^[a-z0-9._-]{1,64}$/.test(svc)) {
      return { ok: false, error: `Invalid service ID "${svc}"` };
    }
    if (!cleaned.includes(svc)) cleaned.push(svc);
  }
  if (cleaned.length === 0) {
    return { ok: false, error: "allowed_services cannot be empty; pass null to allow all services" };
  }
  return { ok: true, json: JSON.stringify(cleaned) };
}

function parsePositiveIntOrNull(
  raw: unknown,
  fieldName: string,
  max?: number,
): { ok: true; value: number | null } | { ok: false; error: string } {
  if (raw === null) return { ok: true, value: null };
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw <= 0 || (max !== undefined && raw > max)) {
    return {
      ok: false,
      error:
        max !== undefined
          ? `${fieldName} must be a positive integer up to ${max} or null`
          : `${fieldName} must be a positive integer or null`,
    };
  }
  return { ok: true, value: raw };
}

adminRoutes.post("/device/approve", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    user_code?: string;
    scopes?: string[];
    ttl_seconds?: number | null;
    max_calls?: number | null;
    policy_preset?: DevicePolicyPreset;
    allowed_services?: string[] | null;
    daily_call_limit?: number | null;
    daily_spend_limit_micro_usd?: number | null;
    github_repo_only?: boolean;
    ssh_host_id?: string;
    ssh_linux_user?: string;
    ssh_slug?: string;
    ssh_hostname?: string;
    ssh_port?: number;
    ssh_allowed_users?: string[];
    totp_code?: string;
  } | null;

  if (!body?.user_code || !body.totp_code) {
    return c.json({ error: "user_code and totp_code are required" }, 400);
  }

  let ttlSec: number | null = null;
  if (body.ttl_seconds !== undefined) {
    const parsedTtl = parsePositiveIntOrNull(body.ttl_seconds, "ttl_seconds", 315_360_000);
    if (!parsedTtl.ok) return c.json({ error: parsedTtl.error }, 400);
    ttlSec = parsedTtl.value;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const normalizedCode = body.user_code.trim().toUpperCase();
  const reqKindRow = await c.env.DB.prepare(
    `SELECT kind, ssh_port, allowed_services_json
     FROM device_requests
     WHERE user_code = ?
       AND (target_admin_id IS NULL OR target_admin_id = ?)`,
  )
    .bind(normalizedCode, admin.adminId)
    .first<{ kind: string; ssh_port: number | null; allowed_services_json: string | null }>();

  if (!reqKindRow) {
    return c.json({ error: "Pairing code not found, already used, or expired" }, 404);
  }

  if (reqKindRow.kind === "ssh") {
    const sshHostId = (body.ssh_host_id ?? "").trim();
    const sshLinuxUser = (body.ssh_linux_user ?? "").trim();
    if (!sshHostId || !isValidLinuxUser(sshLinuxUser)) {
      return c.json({ error: "Valid ssh_host_id and non-root ssh_linux_user are required" }, 400);
    }
    const host = await c.env.DB.prepare(
      "SELECT id, slug, allowed_users_json, locked_at FROM ssh_hosts WHERE id = ? AND owner_admin_id = ?",
    )
      .bind(sshHostId, admin.adminId)
      .first<{ id: string; slug: string; allowed_users_json: string; locked_at: number | null }>();
    if (!host) {
      return c.json({ error: "SSH host not found" }, 404);
    }
    if (host.locked_at !== null) {
      return c.json({ error: "Target SSH host is currently locked. Unlock the host before approving SSH access." }, 409);
    }
    let allowedUsers: string[] = [];
    try {
      const parsed = JSON.parse(host.allowed_users_json) as unknown;
      if (Array.isArray(parsed)) allowedUsers = parsed.filter((u): u is string => typeof u === "string");
    } catch {
      allowedUsers = [];
    }
    if (!allowedUsers.includes(sshLinuxUser)) {
      return c.json({ error: `User "${sshLinuxUser}" is not in this host's allowed users list` }, 403);
    }

    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, { env: c.env });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

    const sshRes = await c.env.DB.prepare(
      `UPDATE device_requests
       SET status = 'approved', ssh_host_id = ?, ssh_linux_user = ?, ttl_seconds = ?,
           approved_by_admin_id = ?, approved_at = ?
       WHERE user_code = ? AND status = 'pending' AND kind = 'ssh' AND expires_at >= ?
         AND (target_admin_id IS NULL OR target_admin_id = ?)`,
    )
      .bind(host.id, sshLinuxUser, ttlSec, admin.adminId, nowSec, normalizedCode, nowSec, admin.adminId)
      .run();

    if ((sshRes.meta.changes ?? 0) === 0) {
      return c.json({ error: "SSH knock code not found, already handled, or expired" }, 404);
    }

    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip,
      scope: `ssh:${host.slug}:${sshLinuxUser}`,
      service: "ssh",
      method: "POST",
      path: "/api/device/approve",
      status: 200,
      durationMs: 0,
      outcome: "ssh_key_approved",
    });
    return c.json({ ok: true, kind: "ssh" });
  }

  if (reqKindRow.kind === "ssh_host") {
    const slug = (body.ssh_slug ?? "").trim().toLowerCase();
    const hostname = (body.ssh_hostname ?? "").trim();
    if (body.ssh_port !== undefined && !isValidSshPort(body.ssh_port)) {
      return c.json({ error: "Port must be an integer between 1 and 65535" }, 400);
    }
    const port = body.ssh_port === undefined ? (reqKindRow.ssh_port ?? 22) : body.ssh_port;
    if (!isValidSshHostSlug(slug)) {
      return c.json({ error: "Host alias must be 1-40 lowercase letters, digits, hyphens, or underscores" }, 400);
    }
    if (!isValidSshHostname(hostname)) {
      return c.json({ error: "Valid hostname or IP address is required" }, 400);
    }
    const parsedUsers = parseAllowedSshUsersInput(body.ssh_allowed_users);
    if (!parsedUsers.ok) {
      return c.json({ error: parsedUsers.error }, 400);
    }
    const existingSlug = await c.env.DB.prepare(
      "SELECT id FROM ssh_hosts WHERE owner_admin_id = ? AND slug = ?",
    )
      .bind(admin.adminId, slug)
      .first<{ id: string }>();
    if (existingSlug) {
      return c.json({ error: `Host alias "${slug}" already exists. Choose a different alias.` }, 409);
    }

    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, { env: c.env });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

    const hostRes = await c.env.DB.prepare(
      `UPDATE device_requests
       SET status = 'approved', ssh_host_hint = ?, ssh_hostname = ?, ssh_port = ?,
           ssh_allowed_users_json = ?, approved_by_admin_id = ?, approved_at = ?
       WHERE user_code = ? AND status = 'pending' AND kind = 'ssh_host' AND expires_at >= ?
         AND (target_admin_id IS NULL OR target_admin_id = ?)`,
    )
      .bind(slug, hostname, port, JSON.stringify(parsedUsers.users), admin.adminId, nowSec, normalizedCode, nowSec, admin.adminId)
      .run();

    if ((hostRes.meta.changes ?? 0) === 0) {
      return c.json({ error: "Host enrollment code not found, already handled, or expired" }, 404);
    }

    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip,
      scope: `ssh:${slug}`,
      service: "ssh",
      method: "POST",
      path: "/api/device/approve",
      status: 200,
      durationMs: 0,
      outcome: "ssh_host_registered",
    });
    return c.json({ ok: true, kind: "ssh_host" });
  }

  if (!Array.isArray(body.scopes) || body.scopes.length === 0 || body.scopes.length > MAX_LIST_ENTRIES) {
    return c.json({ error: `user_code, 1-${MAX_LIST_ENTRIES} scopes, and totp_code are required` }, 400);
  }
  const cleanedApproveScopes: string[] = [];
  for (const s of body.scopes) {
    if (typeof s !== "string") {
      return c.json({ error: "Each scope must be a string" }, 400);
    }
    const clean = sanitizeSingleLineText(s).trim();
    if (!clean || clean.length > 160) {
      return c.json({ error: "Each scope must be 1-160 characters" }, 400);
    }
    if (!cleanedApproveScopes.includes(clean)) cleanedApproveScopes.push(clean);
  }

  let maxCalls: number | null = null;
  if (body.max_calls !== undefined) {
    const parsed = parsePositiveIntOrNull(body.max_calls, "max_calls");
    if (!parsed.ok) return c.json({ error: parsed.error }, 400);
    maxCalls = parsed.value;
  }

  let policyPreset: DevicePolicyPreset = "full";
  if (body.policy_preset !== undefined) {
    const parsed = parseDevicePolicyPreset(body.policy_preset);
    if (!parsed.ok) return c.json({ error: parsed.error }, 400);
    policyPreset = parsed.value;
  }

  let allowedServicesJson: string | null = null;
  if (body.allowed_services !== undefined) {
    const parsed = parseDeviceAllowedServices(body.allowed_services);
    if (!parsed.ok) return c.json({ error: parsed.error }, 400);
    allowedServicesJson = parsed.json;
  }

  if (reqKindRow.allowed_services_json && reqKindRow.allowed_services_json !== allowedServicesJson) {
    return c.json({ error: "This pairing requires the requested signing key as its only allowed service." }, 400);
  }

  if (reqKindRow.allowed_services_json) {
    const [keyId] = JSON.parse(reqKindRow.allowed_services_json);
    const { error } = await witnessForPairing(c.env.DB, keyId, admin.adminId);
    if (error) return c.json({ error }, 400);
  }

  let dailyCallLimit: number | null = null;
  if (body.daily_call_limit !== undefined) {
    const parsed = parsePositiveIntOrNull(body.daily_call_limit, "daily_call_limit");
    if (!parsed.ok) return c.json({ error: parsed.error }, 400);
    dailyCallLimit = parsed.value;
  }

  if (body.github_repo_only !== undefined && typeof body.github_repo_only !== "boolean") {
    return c.json({ error: "github_repo_only must be a boolean" }, 400);
  }
  const spendCap = parseNonNegativeIntOrNull(body.daily_spend_limit_micro_usd ?? null, "daily_spend_limit_micro_usd");
  if (!spendCap.ok) return c.json({ error: spendCap.error }, 400);

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, { env: c.env });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const res = await c.env.DB.prepare(
    `UPDATE device_requests
     SET status = 'approved', scopes_json = ?, ttl_seconds = ?, max_calls = ?,
         policy_preset = ?, allowed_services_json = ?, daily_call_limit = ?,
         daily_spend_limit_micro_usd = ?, github_repo_only = ?, approved_by_admin_id = ?, approved_at = ?
     WHERE user_code = ? AND status = 'pending' AND kind = 'device' AND expires_at >= ?
       AND (target_admin_id IS NULL OR target_admin_id = ?)`,
  )
    .bind(
      JSON.stringify(cleanedApproveScopes),
      ttlSec,
      maxCalls,
      policyPreset,
      allowedServicesJson,
      dailyCallLimit,
      spendCap.value,
      body.github_repo_only ? 1 : 0,
      admin.adminId,
      nowSec,
      normalizedCode,
      nowSec,
      admin.adminId,
    )
    .run();

  if ((res.meta.changes ?? 0) === 0) {
    const existing = await c.env.DB.prepare(
      `SELECT status, approved_by_admin_id, expires_at
       FROM device_requests
       WHERE user_code = ? AND kind = 'device'
         AND (target_admin_id IS NULL OR target_admin_id = ?)`,
    )
      .bind(normalizedCode, admin.adminId)
      .first<{ status: string; approved_by_admin_id: string | null; expires_at: number }>();

    if (
      existing &&
      (existing.status === "approved" || existing.status === "consumed") &&
      existing.approved_by_admin_id === admin.adminId &&
      existing.expires_at >= nowSec
    ) {
      return c.json({ ok: true, already_approved: true });
    }
    return c.json({ error: "Pairing code not found, already used, or expired" }, 404);
  }
  return c.json({ ok: true });
});

adminRoutes.post("/device/deny", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { user_code?: string } | null;
  if (!body?.user_code) return c.json({ error: "user_code required" }, 400);
  const normalizedCode = body.user_code.trim().toUpperCase();
  const nowSec = Math.floor(Date.now() / 1000);
  const res = await c.env.DB.prepare(
    `UPDATE device_requests
     SET status = 'denied'
     WHERE user_code = ? AND status = 'pending' AND expires_at >= ?
       AND (target_admin_id IS NULL OR target_admin_id = ?)`,
  )
    .bind(normalizedCode, nowSec, admin.adminId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) {
    return c.json({ error: "Pairing code not found, already used, or expired" }, 404);
  }
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip: clientIp(c.req.raw),
    scope: normalizedCode,
    service: "nooops",
    method: "POST",
    path: "/api/device/deny",
    status: 200,
    durationMs: 0,
    outcome: "device_denied",
  });
  return c.json({ ok: true });
});

function parseNonNegativeIntOrNull(
  raw: unknown,
  fieldName: string,
): { ok: true; value: number | null } | { ok: false; error: string } {
  if (raw === null) return { ok: true, value: null };
  if (typeof raw !== "number" || !Number.isSafeInteger(raw) || raw < 0) {
    return { ok: false, error: `${fieldName} must be a non-negative integer or null` };
  }
  return { ok: true, value: raw };
}

adminRoutes.get("/devices", async (c) => {
  const admin = c.get("admin");
  const res = await c.env.DB.prepare(
    `SELECT id, name, os, scopes_json, ip_created, last_ip, last_seen_at, expires_at,
            max_calls, calls_used, policy_preset, allowed_services_json,
            daily_call_limit, daily_calls_used, daily_calls_day,
            github_repo_only, daily_spend_limit_micro_usd, daily_spend_used_micro_usd, daily_spend_day,
            storage_backend, cli_version,
            revoked_at, created_at, quiet_deny_until
     FROM devices WHERE owner_admin_id = ? ORDER BY created_at DESC`,
  )
    .bind(admin.adminId)
    .all();
  const pairing = c.req.query("pairing");
  if (!pairing) return c.json({ devices: res.results ?? [] });
  const request = await c.env.DB.prepare(
    `SELECT device_id FROM device_requests
     WHERE id = ? AND approved_by_admin_id = ? AND kind = 'device' AND status = 'consumed'`,
  ).bind(pairing, admin.adminId).first<{ device_id: string }>();
  return c.json({ devices: res.results ?? [], paired_device_id: request?.device_id ?? null });
});

adminRoutes.patch("/devices/:id", async (c) => {
  const admin = c.get("admin");
  const id = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as {
    name?: string;
    scopes?: string[];
    ttl_seconds?: number | null;
    max_calls?: number | null;
    policy_preset?: DevicePolicyPreset;
    allowed_services?: string[] | null;
    daily_call_limit?: number | null;
    daily_spend_limit_micro_usd?: number | null;
    github_repo_only?: boolean;
    reset_calls?: boolean;
    totp_code?: string;
  } | null;

  const existing = await c.env.DB.prepare(
    `SELECT id, name, scopes_json, expires_at, max_calls, calls_used,
            policy_preset, allowed_services_json, daily_call_limit, daily_calls_used, daily_calls_day,
            github_repo_only, daily_spend_limit_micro_usd, daily_spend_used_micro_usd, daily_spend_day,
            revoked_at
     FROM devices WHERE id = ? AND owner_admin_id = ?`,
  )
    .bind(id, admin.adminId)
    .first<{
      id: string;
      name: string;
      scopes_json: string;
      expires_at: number | null;
      max_calls: number | null;
      calls_used: number;
      policy_preset: DevicePolicyPreset;
      allowed_services_json: string | null;
      daily_call_limit: number | null;
      daily_calls_used: number;
      daily_calls_day: string | null;
      github_repo_only: number;
      daily_spend_limit_micro_usd: number | null;
      daily_spend_used_micro_usd: number;
      daily_spend_day: string | null;
      revoked_at: number | null;
    }>();

  if (!existing) return c.json({ error: "Device not found" }, 404);
  if (existing.revoked_at) return c.json({ error: "Cannot edit a revoked device" }, 400);

  const sanitizedInputName =
    typeof body?.name === "string" ? sanitizeSingleLineText(body.name).trim().slice(0, 80) : "";
  const nextName = sanitizedInputName.length > 0 ? sanitizedInputName : existing.name;

  let nextScopesJson = existing.scopes_json;
  if (Array.isArray(body?.scopes)) {
    if (body.scopes.length > MAX_LIST_ENTRIES) {
      return c.json({ error: `Too many scopes (maximum ${MAX_LIST_ENTRIES})` }, 400);
    }
    const cleaned = [...new Set(body.scopes.map((s) => sanitizeSingleLineText(String(s)).trim()).filter(Boolean))];
    if (cleaned.length === 0 || cleaned.some((s) => s.length > 160)) {
      return c.json({ error: "At least one valid scope must be selected" }, 400);
    }
    nextScopesJson = JSON.stringify(cleaned);
  }

  let nextExpiresAt = existing.expires_at;
  if (body && "ttl_seconds" in body) {
    if (body.ttl_seconds === null) {
      nextExpiresAt = null;
    } else if (typeof body.ttl_seconds === "number" && Number.isFinite(body.ttl_seconds) && body.ttl_seconds > 0) {
      nextExpiresAt = Math.floor(Date.now() / 1000) + Math.floor(body.ttl_seconds);
    } else {
      return c.json({ error: "Invalid duration" }, 400);
    }
  }

  let nextMaxCalls = existing.max_calls;
  if (body && "max_calls" in body) {
    const parsed = parsePositiveIntOrNull(body.max_calls, "max_calls");
    if (!parsed.ok) return c.json({ error: "Invalid call cap" }, 400);
    nextMaxCalls = parsed.value;
  }

  let nextPolicyPreset: DevicePolicyPreset = existing.policy_preset || "full";
  if (body && "policy_preset" in body && body.policy_preset !== undefined) {
    const parsed = parseDevicePolicyPreset(body.policy_preset);
    if (!parsed.ok) return c.json({ error: parsed.error }, 400);
    nextPolicyPreset = parsed.value;
  }

  let nextAllowedServicesJson = existing.allowed_services_json;
  if (body && "allowed_services" in body && body.allowed_services !== undefined) {
    const parsed = parseDeviceAllowedServices(body.allowed_services);
    if (!parsed.ok) return c.json({ error: parsed.error }, 400);
    nextAllowedServicesJson = parsed.json;
  }

  let nextDailyCallLimit = existing.daily_call_limit;
  if (body && "daily_call_limit" in body && body.daily_call_limit !== undefined) {
    const parsed = parsePositiveIntOrNull(body.daily_call_limit, "daily_call_limit");
    if (!parsed.ok) return c.json({ error: parsed.error }, 400);
    nextDailyCallLimit = parsed.value;
  }

  let nextDailySpendLimit = existing.daily_spend_limit_micro_usd;
  if (body && "daily_spend_limit_micro_usd" in body && body.daily_spend_limit_micro_usd !== undefined) {
    const parsed = parseNonNegativeIntOrNull(body.daily_spend_limit_micro_usd, "daily_spend_limit_micro_usd");
    if (!parsed.ok) return c.json({ error: parsed.error }, 400);
    nextDailySpendLimit = parsed.value;
  }

  // Require TOTP step-up whenever ANY security control on the device is weakened
  const POLICY_RANK: Record<DevicePolicyPreset, number> = {
    "read-only": 0,
    developer: 1,
    full: 2,
  };
  const existingScopes: string[] = (() => {
    try {
      const parsed = JSON.parse(existing.scopes_json);
      return Array.isArray(parsed) ? parsed.map(String) : [];
    } catch {
      return [];
    }
  })();
  const nextScopes: string[] = JSON.parse(nextScopesJson);
  const existingHasWildcard = existingScopes.includes("*");
  const scopesWidened =
    (!existingHasWildcard && nextScopes.includes("*")) ||
    nextScopes.some((s) => !existingScopes.includes(s));

  const existingPolicy: DevicePolicyPreset = VALID_DEVICE_POLICY_PRESETS.has(existing.policy_preset)
    ? existing.policy_preset
    : "full";
  const policyWeakened = POLICY_RANK[nextPolicyPreset] > POLICY_RANK[existingPolicy];

  const existingAllowed: string[] | null = existing.allowed_services_json
    ? (() => {
        try {
          const parsed = JSON.parse(existing.allowed_services_json);
          return Array.isArray(parsed) ? parsed.map(String) : null;
        } catch {
          return null;
        }
      })()
    : null;
  const nextAllowed: string[] | null = nextAllowedServicesJson
    ? (JSON.parse(nextAllowedServicesJson) as string[])
    : null;
  const allowedServicesWidened =
    existingAllowed !== null &&
    (nextAllowed === null || nextAllowed.some((s) => !existingAllowed.includes(s)));

  const capWeakened = (prev: number | null, next: number | null): boolean =>
    prev !== null && (next === null || next > prev);
  const maxCallsWeakened = capWeakened(existing.max_calls, nextMaxCalls);
  const dailyCallLimitWeakened = capWeakened(existing.daily_call_limit, nextDailyCallLimit);
  const dailySpendLimitWeakened = capWeakened(existing.daily_spend_limit_micro_usd, nextDailySpendLimit);
  if (body?.github_repo_only !== undefined && typeof body.github_repo_only !== "boolean") {
    return c.json({ error: "github_repo_only must be a boolean" }, 400);
  }
  const githubRepoOnly = body?.github_repo_only === undefined ? existing.github_repo_only : Number(body.github_repo_only);
  if (body?.reset_calls !== undefined && typeof body.reset_calls !== "boolean") {
    return c.json({ error: "reset_calls must be a boolean" }, 400);
  }
  const resetCallsRequested = body?.reset_calls === true;
  const expiryWeakened =
    existing.expires_at !== null &&
    (nextExpiresAt === null || nextExpiresAt > existing.expires_at);

  const securityWeakened =
    scopesWidened ||
    policyWeakened ||
    allowedServicesWidened ||
    maxCallsWeakened ||
    dailyCallLimitWeakened ||
    dailySpendLimitWeakened ||
    (existing.github_repo_only === 1 && githubRepoOnly === 0) ||
    resetCallsRequested ||
    expiryWeakened;

  if (securityWeakened) {
    if (!body?.totp_code) {
      return c.json({ error: "Enter a fresh 6-digit code to widen device access or raise limits" }, 400);
    }
    const stepUpKek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, stepUpKek, admin.adminId, body.totp_code, { env: c.env });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
  }

  // Leave live counters alone unless an authenticated reset was requested.
  // Compare the policy we authorized so a concurrent tightening cannot be undone.
  const updated = await c.env.DB.prepare(
    `UPDATE devices
     SET name = ?, scopes_json = ?, expires_at = ?, max_calls = ?,
         policy_preset = ?, allowed_services_json = ?, daily_call_limit = ?,
         daily_spend_limit_micro_usd = ?, github_repo_only = ?
         ${resetCallsRequested ? ", calls_used = 0, daily_calls_used = 0, daily_calls_day = NULL" : ""}
     WHERE id = ? AND owner_admin_id = ? AND revoked_at IS NULL
       AND scopes_json = ? AND expires_at IS ? AND max_calls IS ?
       AND policy_preset IS ? AND allowed_services_json IS ? AND daily_call_limit IS ?
       AND daily_spend_limit_micro_usd IS ? AND github_repo_only = ?
     RETURNING calls_used, daily_calls_used, daily_calls_day, daily_spend_used_micro_usd, daily_spend_day`,
  ).bind(
    nextName, nextScopesJson, nextExpiresAt, nextMaxCalls, nextPolicyPreset, nextAllowedServicesJson,
    nextDailyCallLimit, nextDailySpendLimit, githubRepoOnly, id, admin.adminId,
    existing.scopes_json, existing.expires_at, existing.max_calls, existing.policy_preset,
    existing.allowed_services_json, existing.daily_call_limit, existing.daily_spend_limit_micro_usd,
    existing.github_repo_only,
  ).first();
  if (!updated) return c.json({ error: "Device policy changed. Reload before editing access." }, 409);

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip: clientIp(c.req.raw),
    scope: id,
    service: "nooops",
    method: "PATCH",
    path: `/api/devices/${id}`,
    status: 200,
    durationMs: 0,
    outcome: "device_updated",
  });

  return c.json({
    ok: true,
    id,
    name: nextName,
    scopes: JSON.parse(nextScopesJson) as string[],
    expires_at: nextExpiresAt,
    max_calls: nextMaxCalls,
    ...updated,
    github_repo_only: githubRepoOnly,
    policy_preset: nextPolicyPreset,
    allowed_services: nextAllowedServicesJson ? (JSON.parse(nextAllowedServicesJson) as string[]) : null,
    daily_call_limit: nextDailyCallLimit,
    daily_spend_limit_micro_usd: nextDailySpendLimit,
  });
});

// ── Decoy keys (canary / leak detection) ─────────────────────────────────────

adminRoutes.get("/devices/:id/decoys", async (c) => {
  const admin = c.get("admin");
  const deviceId = c.req.param("id");
  const owned = await c.env.DB.prepare("SELECT id FROM devices WHERE id = ? AND owner_admin_id = ?")
    .bind(deviceId, admin.adminId)
    .first<{ id: string }>();
  if (!owned) return c.json({ error: "Device not found" }, 404);
  const rows = await c.env.DB.prepare(
    `SELECT id, device_id, label, created_at, triggered_at, triggered_ip, revoked_at
     FROM decoy_keys
     WHERE device_id = ? AND owner_admin_id = ?
     ORDER BY created_at DESC`,
  )
    .bind(deviceId, admin.adminId)
    .all();
  return c.json({ decoys: rows.results ?? [] });
});

adminRoutes.post("/devices/:id/decoys", async (c) => {
  const admin = c.get("admin");
  const deviceId = c.req.param("id");
  const device = await c.env.DB.prepare(
    "SELECT id, revoked_at FROM devices WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(deviceId, admin.adminId)
    .first<{ id: string; revoked_at: number | null }>();
  if (!device) return c.json({ error: "Device not found" }, 404);
  if (device.revoked_at !== null) return c.json({ error: "Cannot create a decoy key for a revoked device" }, 400);

  const body = (await c.req.json().catch(() => null)) as { label?: unknown } | null;
  const label = typeof body?.label === "string" ? sanitizeSingleLineText(body.label).trim().slice(0, 80) : "";

  const token = generateToken(DECOY_TOKEN_PREFIX);
  const tokenHash = await sha256Hex(token);
  const id = "dcy_" + crypto.randomUUID().replace(/-/g, "");
  const nowSec = Math.floor(Date.now() / 1000);

  await c.env.DB.prepare(
    `INSERT INTO decoy_keys (id, owner_admin_id, device_id, token_hash, label, created_at)
     VALUES (?, ?, ?, ?, ?, ?)`,
  )
    .bind(id, admin.adminId, deviceId, tokenHash, label, nowSec)
    .run();

  const origin = (() => {
    try {
      return new URL(c.env.APP_ORIGIN).origin;
    } catch {
      return c.env.APP_ORIGIN.replace(/\/+$/, "");
    }
  })();

  c.header("Cache-Control", "no-store");
  return c.json(
    {
      decoy: {
        id,
        device_id: deviceId,
        label,
        created_at: nowSec,
        triggered_at: null,
        triggered_ip: null,
        revoked_at: null,
      },
      token,
      trap_url: `${origin}/d/${token}`,
    },
    201,
  );
});

adminRoutes.delete("/devices/:id/decoys/:decoyId", async (c) => {
  const admin = c.get("admin");
  const deviceId = c.req.param("id");
  const decoyId = c.req.param("decoyId");
  const nowSec = Math.floor(Date.now() / 1000);
  const res = await c.env.DB.prepare(
    `UPDATE decoy_keys SET revoked_at = ?
     WHERE id = ? AND device_id = ? AND owner_admin_id = ? AND revoked_at IS NULL`,
  )
    .bind(nowSec, decoyId, deviceId, admin.adminId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) return c.json({ error: "Decoy key not found" }, 404);
  return c.json({ ok: true, id: decoyId });
});

adminRoutes.delete("/devices/:id", async (c) => {
  const admin = c.get("admin");
  await revokeDevice(c.env.DB, admin.adminId, c.req.param("id"), clientIp(c.req.raw), Math.floor(Date.now() / 1000));
  return c.json({ ok: true });
});

// Pause: refuse every risky request from one device without asking (spec §10). minutes 0 resumes (TOTP-gated).
adminRoutes.post("/devices/:id/quiet-deny", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { minutes?: unknown; totp_code?: string } | null;
  const minutes = body?.minutes ?? 60;
  if (minutes === 0) {
    if (!body?.totp_code) {
      return c.json({ error: "Enter a fresh 6-digit code to lift a device pause" }, 400);
    }
    const stepUpKek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, stepUpKek, admin.adminId, body.totp_code, { env: c.env });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
  }
  const result = await setDeviceQuietDeny(
    c.env.DB, admin.adminId, c.req.param("id"), minutes, clientIp(c.req.raw), Math.floor(Date.now() / 1000),
  );
  if (!result.ok) return c.json({ error: result.error }, result.status);
  return c.json({ ok: true, quiet_deny_until: result.until });
});

adminRoutes.post("/devices/revoke-all", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
  const totpCode = (body?.totp_code ?? c.req.header("x-totp-code") ?? "").trim();
  if (!totpCode) {
    return c.json({ error: "Enter a fresh 6-digit authenticator code to revoke all devices" }, 400);
  }
  const stepUpKek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, stepUpKek, admin.adminId, totpCode, { env: c.env });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const nowSec = Math.floor(Date.now() / 1000);
  await c.env.DB.prepare(
    "UPDATE devices SET revoked_at = ? WHERE owner_admin_id = ? AND revoked_at IS NULL",
  )
    .bind(nowSec, admin.adminId)
    .run();
  await denyPendingForDevices(c.env.DB, admin.adminId, null, nowSec);
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "*",
    service: "nooops",
    method: "POST",
    path: "/api/devices/revoke-all",
    status: 200,
    durationMs: 0,
    outcome: "device_revoked",
  });
  return c.json({ ok: true });
});

// ── Audit Log & Encrypted Backup ─────────────────────────────────────────────

adminRoutes.get("/audit", async (c) => {
  const admin = c.get("admin");
  const rawLimit = Number(c.req.query("limit") ?? "50");
  const limit = Number.isFinite(rawLimit) ? Math.min(200, Math.max(1, Math.floor(rawLimit))) : 50;
  const res = await c.env.DB.prepare(
    `SELECT id, ts, actor_type, actor_id, ip, scope, service, method, path, status, duration_ms, cost_cad, outcome
     FROM audit_log WHERE owner_admin_id = ? OR actor_id = ? ORDER BY ts DESC LIMIT ?`,
  )
    .bind(admin.adminId, admin.adminId, limit)
    .all();
  return c.json({ entries: res.results ?? [] });
});

const VALID_ENDPOINT_METHODS = new Set(["GET", "HEAD", "OPTIONS", "POST", "PUT", "PATCH", "DELETE"]);

function validateRestoredEndpointsJson(raw: unknown): boolean {
  if (raw === null || raw === undefined) return true;
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 16_384) return false;
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return false;
  }
  if (!Array.isArray(parsed) || parsed.length === 0 || parsed.length > 100) return false;
  for (const item of parsed) {
    if (!item || typeof item !== "object" || Array.isArray(item)) return false;
    const rec = item as Record<string, unknown>;
    if (!Array.isArray(rec.methods) || rec.methods.length === 0 || rec.methods.length > 10) return false;
    for (const m of rec.methods) {
      if (typeof m !== "string" || !VALID_ENDPOINT_METHODS.has(m.toUpperCase())) return false;
    }
    if (
      typeof rec.path_prefix !== "string" ||
      !rec.path_prefix.startsWith("/") ||
      rec.path_prefix.length > 256 ||
      /[\s?#\x00-\x1f\x7f]/.test(rec.path_prefix)
    ) {
      return false;
    }
  }
  return true;
}

adminRoutes.post("/backup/export", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    passphrase?: string;
    totp_code?: string;
  } | null;

  if (!body?.passphrase || !body.totp_code) {
    return c.json({ error: "Backup passphrase and totp_code required" }, 400);
  }
  const passphraseEval = validateBackupPassphrase(body.passphrase);
  if (!passphraseEval.valid) {
    return c.json({ error: passphraseEval.reason ?? "Backup passphrase is too weak" }, 400);
  }

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, { env: c.env });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const [orgs, repos, envs, secrets, customServices] = await Promise.all([
    c.env.DB.prepare("SELECT * FROM orgs WHERE owner_admin_id = ?").bind(admin.adminId).all(),
    c.env.DB.prepare(
      "SELECT r.* FROM repos r JOIN orgs o ON o.id = r.org_id WHERE o.owner_admin_id = ?",
    )
      .bind(admin.adminId)
      .all(),
    c.env.DB.prepare(
      "SELECT e.* FROM environments e JOIN repos r ON r.id = e.repo_id JOIN orgs o ON o.id = r.org_id WHERE o.owner_admin_id = ?",
    )
      .bind(admin.adminId)
      .all(),
    c.env.DB.prepare(
      "SELECT s.* FROM secrets s JOIN orgs o ON o.id = s.org_id WHERE o.owner_admin_id = ?",
    )
      .bind(admin.adminId)
      .all<{
      id: string;
      org_id: string;
      repo_id: string | null;
      env_id: string | null;
      service: string;
      ciphertext_b64: string;
      iv_b64: string;
      kek_version: number | null;
      enc_scheme: number | null;
      rate_per_minute: number;
      endpoints_json: string | null;
      nickname: string;
      high_risk: number;
      org_visibility: string;
      selected_repo_ids_json: string;
      selected_org_ids_json: string;
    }>(),
    c.env.DB.prepare(
      "SELECT id, config_json, created_at FROM custom_services WHERE owner_admin_id = ?",
    )
      .bind(admin.adminId)
      .all<{ id: string; config_json: string; created_at: number }>(),
  ]);

  const decryptedSecrets = [];
  for (const s of secrets.results ?? []) {
    const value = await decryptTenantSecret(c.env.DB, c.env, admin.adminId, s);
    decryptedSecrets.push({
      id: s.id,
      org_id: s.org_id,
      repo_id: s.repo_id,
      env_id: s.env_id,
      service: s.service,
      value,
      rate_per_minute: s.rate_per_minute,
      endpoints_json: s.endpoints_json ?? null,
      nickname: s.nickname,
      high_risk: s.high_risk,
      org_visibility: s.org_visibility,
      selected_repo_ids_json: s.selected_repo_ids_json,
      selected_org_ids_json: s.selected_org_ids_json,
    });
  }

  const bundle = await encryptBackup(
    body.passphrase,
    JSON.stringify({
      exported_at: new Date().toISOString(),
      orgs: orgs.results ?? [],
      repos: repos.results ?? [],
      environments: envs.results ?? [],
      custom_services: customServices.results ?? [],
      secrets: decryptedSecrets,
      items: await exportItems(c.env, admin.adminId),
      signing_keys: await exportSigningKeys(c.env, admin.adminId),
    }),
  );

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "*",
    service: "nooops",
    method: "POST",
    path: "/api/backup/export",
    status: 200,
    durationMs: 0,
    outcome: "backup_exported",
  });

  c.header("Cache-Control", "no-store");
  return c.json(bundle);
});

adminRoutes.post("/backup/restore", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    passphrase?: string;
    totp_code?: string;
    bundle?: BackupBundle;
    confirm_legacy_openface?: boolean;
    confirm_service_urls?: string[];
  } | null;
  if (!body?.passphrase || !body.bundle || !body.totp_code) {
    return c.json({ error: "Backup file, passphrase, and 6-digit authenticator code are required" }, 400);
  }

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, { env: c.env });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  let parsed: {
    orgs: Array<{ id: string; slug: string; display_name: string; is_personal: number; is_folders?: number; created_at: number }>;
    repos: Array<{ id: string; org_id: string; name: string; is_manual?: number; created_at: number }>;
    environments: Array<{ id: string; repo_id: string; name: string; created_at: number }>;
    custom_services?: Array<{ id: string; config_json: string; created_at: number }>;
    secrets: Array<{
      id: string;
      org_id: string;
      repo_id: string | null;
      env_id: string | null;
      service: string;
      value: string;
      rate_per_minute: number;
      endpoints_json?: string | null;
      nickname?: string;
      high_risk?: number;
      org_visibility: string;
      selected_repo_ids_json: string;
      selected_org_ids_json?: string;
    }>;
    items?: unknown;
    signing_keys?: unknown;
  };
  try {
    const json = await decryptBackup(body.passphrase, body.bundle);
    parsed = JSON.parse(json);
    if (
      !Array.isArray(parsed.orgs) ||
      !Array.isArray(parsed.repos) ||
      !Array.isArray(parsed.environments) ||
      !Array.isArray(parsed.secrets)
    ) {
      throw new Error("Invalid backup structure");
    }
  } catch {
    return c.json({ error: "Failed to decrypt backup - wrong passphrase or corrupted file" }, 400);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const SAFE_BACKUP_ID_RE = /^[A-Za-z0-9._-]{1,128}$/;
  const SAFE_BACKUP_SLUG_RE = /^[A-Za-z0-9_-]{1,64}$/;
  const SAFE_BACKUP_REPO_RE = /^[A-Za-z0-9_.-]{1,64}$/;
  const SAFE_BACKUP_ENV_RE = /^[A-Za-z0-9_-]{1,32}$/;
  const SAFE_BACKUP_SERVICE_RE = /^[a-z0-9-]{1,64}$/;
  const SAFE_BACKUP_CUSTOM_SERVICE_RE = /^custom-[a-z0-9-]{1,64}$/;

  if (parsed.custom_services !== undefined && !Array.isArray(parsed.custom_services)) {
    return c.json({ error: "Invalid custom_services structure in backup" }, 400);
  }
  const restoredCustomServices = parsed.custom_services ?? [];
  if (
    parsed.orgs.length > MAX_LIST_ENTRIES ||
    parsed.repos.length > MAX_LIST_ENTRIES ||
    parsed.environments.length > MAX_LIST_ENTRIES ||
    restoredCustomServices.length > MAX_LIST_ENTRIES ||
    parsed.secrets.length > MAX_LIST_ENTRIES
  ) {
    return c.json({ error: `Backup exceeds maximum entry limit (${MAX_LIST_ENTRIES} per category)` }, 400);
  }

  // Validate all restored entries before touching the database (fail closed)
  for (const o of parsed.orgs) {
    if (
      !o ||
      typeof o.id !== "string" ||
      !SAFE_BACKUP_ID_RE.test(o.id) ||
      typeof o.slug !== "string" ||
      !SAFE_BACKUP_SLUG_RE.test(o.slug) ||
      typeof o.display_name !== "string" ||
      o.display_name.trim().length === 0 ||
      o.display_name.length > 100
    ) {
      return c.json({ error: "Backup contains an invalid organization entry" }, 400);
    }
  }
  for (const r of parsed.repos) {
    if (
      !r ||
      typeof r.id !== "string" ||
      !SAFE_BACKUP_ID_RE.test(r.id) ||
      typeof r.org_id !== "string" ||
      !SAFE_BACKUP_ID_RE.test(r.org_id) ||
      typeof r.name !== "string" ||
      !SAFE_BACKUP_REPO_RE.test(r.name)
    ) {
      return c.json({ error: "Backup contains an invalid repository entry" }, 400);
    }
  }
  for (const e of parsed.environments) {
    if (
      !e ||
      typeof e.id !== "string" ||
      !SAFE_BACKUP_ID_RE.test(e.id) ||
      typeof e.repo_id !== "string" ||
      !SAFE_BACKUP_ID_RE.test(e.repo_id) ||
      typeof e.name !== "string" ||
      !SAFE_BACKUP_ENV_RE.test(e.name)
    ) {
      return c.json({ error: "Backup contains an invalid environment entry" }, 400);
    }
  }

  // Scope existing-row lookups strictly to this tenant (no cross-tenant full-table scans)
  const [myOrgsRes, myReposRes, myEnvsRes, mySecretsRes, myCustomServicesRes] = await Promise.all([
    c.env.DB.prepare("SELECT id, slug, is_folders FROM orgs WHERE owner_admin_id = ?")
      .bind(admin.adminId)
      .all<{ id: string; slug: string; is_folders: number }>(),
    c.env.DB.prepare(
      "SELECT r.id, r.org_id, r.name FROM repos r JOIN orgs o ON o.id = r.org_id WHERE o.owner_admin_id = ?",
    )
      .bind(admin.adminId)
      .all<{ id: string; org_id: string; name: string }>(),
    c.env.DB.prepare(
      "SELECT e.id, e.repo_id, e.name FROM environments e JOIN repos r ON r.id = e.repo_id JOIN orgs o ON o.id = r.org_id WHERE o.owner_admin_id = ?",
    )
      .bind(admin.adminId)
      .all<{ id: string; repo_id: string; name: string }>(),
    c.env.DB.prepare(
      "SELECT s.id FROM secrets s JOIN orgs o ON o.id = s.org_id WHERE o.owner_admin_id = ?",
    )
      .bind(admin.adminId)
      .all<{ id: string }>(),
    c.env.DB.prepare("SELECT id, config_json FROM custom_services WHERE owner_admin_id = ?")
      .bind(admin.adminId)
      .all<{ id: string; config_json: string }>(),
  ]);

  const myOrgBySlug = new Map<string, string>();
  const myOrgIds = new Set<string>();
  const claimedOrgIds = new Set<string>();
  const claimedOrgSlugs = new Set<string>();
  // One account holds a person's own folders, so folders in a backup join the ones already here.
  let myFoldersId = (myOrgsRes.results ?? []).find((row) => row.is_folders)?.id;
  for (const row of myOrgsRes.results ?? []) {
    myOrgBySlug.set(row.slug, row.id);
    myOrgIds.add(row.id);
    claimedOrgIds.add(row.id);
    claimedOrgSlugs.add(row.slug);
  }

  const orgIdMap = new Map<string, string>();
  const stmts: D1PreparedStatement[] = [];

  for (const o of parsed.orgs) {
    const existingId = o.is_folders && myFoldersId ? myFoldersId : myOrgBySlug.get(o.slug);
    if (existingId) {
      orgIdMap.set(o.id, existingId);
      continue;
    }
    let targetId = o.id;
    if (claimedOrgIds.has(targetId)) {
      targetId = crypto.randomUUID();
    } else {
      const idTaken = await c.env.DB.prepare("SELECT id FROM orgs WHERE id = ?").bind(targetId).first();
      if (idTaken) targetId = crypto.randomUUID();
    }
    let targetSlug = o.slug;
    const isSlugTaken = async (slug: string): Promise<boolean> => {
      if (claimedOrgSlugs.has(slug)) return true;
      const hit = await c.env.DB.prepare("SELECT id FROM orgs WHERE slug = ?").bind(slug).first();
      return Boolean(hit);
    };
    if (await isSlugTaken(targetSlug)) {
      let suffix = 1;
      let candidate = `${o.slug}-restored`;
      while (suffix <= 20 && (await isSlugTaken(candidate))) {
        suffix++;
        candidate = `${o.slug}-restored-${suffix}`;
      }
      targetSlug = (await isSlugTaken(candidate))
        ? `${o.slug.slice(0, 31)}-${crypto.randomUUID().slice(0, 8)}`
        : candidate;
    }
    claimedOrgIds.add(targetId);
    claimedOrgSlugs.add(targetSlug);
    myOrgBySlug.set(targetSlug, targetId);
    orgIdMap.set(o.id, targetId);
    if (o.is_folders) myFoldersId = targetId;
    const safeDisplayName = sanitizeSingleLineText(o.display_name).trim().slice(0, 100) || targetSlug;
    stmts.push(
      c.env.DB.prepare(
        "INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, is_folders, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)",
      ).bind(targetId, admin.adminId, targetSlug, safeDisplayName, o.is_personal ? 1 : 0, o.is_folders ? 1 : 0, o.created_at ?? nowSec),
    );
  }

  const myRepoByKey = new Map<string, string>();
  const targetRepoToOrg = new Map<string, string>();
  const claimedRepoIds = new Set<string>();
  for (const r of myReposRes.results ?? []) {
    myRepoByKey.set(`${r.org_id}\0${r.name}`, r.id);
    targetRepoToOrg.set(r.id, r.org_id);
    claimedRepoIds.add(r.id);
  }
  const repoIdMap = new Map<string, string>();

  for (const r of parsed.repos) {
    const targetOrgId = orgIdMap.get(r.org_id);
    if (!targetOrgId) {
      return c.json({ error: `Backup repository "${r.name}" references an unmapped organization` }, 400);
    }
    const key = `${targetOrgId}\0${r.name}`;
    const existingId = myRepoByKey.get(key);
    if (existingId) {
      repoIdMap.set(r.id, existingId);
      targetRepoToOrg.set(existingId, targetOrgId);
      continue;
    }
    let targetId = r.id;
    if (claimedRepoIds.has(targetId)) {
      targetId = crypto.randomUUID();
    } else {
      const idTaken = await c.env.DB.prepare("SELECT id FROM repos WHERE id = ?").bind(targetId).first();
      if (idTaken) targetId = crypto.randomUUID();
    }
    claimedRepoIds.add(targetId);
    myRepoByKey.set(key, targetId);
    targetRepoToOrg.set(targetId, targetOrgId);
    repoIdMap.set(r.id, targetId);
    stmts.push(
      c.env.DB.prepare(
        "INSERT INTO repos (id, org_id, name, created_at, is_manual) VALUES (?, ?, ?, ?, ?)",
      ).bind(targetId, targetOrgId, r.name, r.created_at ?? nowSec, r.is_manual ? 1 : 0),
    );
  }

  const myEnvByKey = new Map<string, string>();
  const targetEnvToRepo = new Map<string, string>();
  const claimedEnvIds = new Set<string>();
  for (const e of myEnvsRes.results ?? []) {
    myEnvByKey.set(`${e.repo_id}\0${e.name}`, e.id);
    targetEnvToRepo.set(e.id, e.repo_id);
    claimedEnvIds.add(e.id);
  }
  const envIdMap = new Map<string, string>();

  for (const e of parsed.environments) {
    const targetRepoId = repoIdMap.get(e.repo_id);
    if (!targetRepoId) {
      return c.json({ error: `Backup environment "${e.name}" references an unmapped repository` }, 400);
    }
    const key = `${targetRepoId}\0${e.name}`;
    const existingId = myEnvByKey.get(key);
    if (existingId) {
      envIdMap.set(e.id, existingId);
      targetEnvToRepo.set(existingId, targetRepoId);
      continue;
    }
    let targetId = e.id;
    if (claimedEnvIds.has(targetId)) {
      targetId = crypto.randomUUID();
    } else {
      const idTaken = await c.env.DB.prepare("SELECT id FROM environments WHERE id = ?").bind(targetId).first();
      if (idTaken) targetId = crypto.randomUUID();
    }
    claimedEnvIds.add(targetId);
    myEnvByKey.set(key, targetId);
    targetEnvToRepo.set(targetId, targetRepoId);
    envIdMap.set(e.id, targetId);
    stmts.push(
      c.env.DB.prepare(
        "INSERT INTO environments (id, repo_id, name, created_at) VALUES (?, ?, ?, ?)",
      ).bind(targetId, targetRepoId, e.name, e.created_at ?? nowSec),
    );
  }

  const myCustomServicesById = new Map<string, ServiceDef>();
  for (const cs of myCustomServicesRes.results ?? []) {
    try {
      const parsedCs = JSON.parse(cs.config_json) as ServiceDef;
      if (parsedCs && typeof parsedCs === "object") {
        myCustomServicesById.set(cs.id, parsedCs);
      }
    } catch {
      // A conflicting restore must fail closed for an unreadable existing service.
    }
  }
  const myCustomServiceIds = new Set<string>((myCustomServicesRes.results ?? []).map((cs) => cs.id));
  const serviceDefById = new Map<string, ServiceDef>(CATALOGUE.map((s) => [s.id, s]));
  for (const [id, def] of myCustomServicesById) {
    serviceDefById.set(id, def);
  }
  const customServiceIdMap = new Map<string, string>();
  const newDestinations = new Set<string>();
  const reqHost = new URL(c.req.url).host;

  for (const cs of restoredCustomServices) {
    if (!cs || typeof cs.id !== "string" || !SAFE_BACKUP_CUSTOM_SERVICE_RE.test(cs.id) || typeof cs.config_json !== "string") {
      return c.json({ error: "Backup contains an invalid custom service entry" }, 400);
    }
    let rawCfg: CustomServicePayload | null = null;
    try {
      rawCfg = JSON.parse(cs.config_json) as CustomServicePayload;
    } catch {
      return c.json({ error: "Backup contains malformed custom service JSON" }, 400);
    }

    let targetCustomId = cs.id;
    if (!myCustomServiceIds.has(targetCustomId)) {
      const existingCs = await c.env.DB.prepare("SELECT owner_admin_id FROM custom_services WHERE id = ?")
        .bind(targetCustomId)
        .first<{ owner_admin_id: string }>();
      if (existingCs && existingCs.owner_admin_id !== admin.adminId) {
        targetCustomId = `custom-${crypto.randomUUID()}`;
      }
    }

    const validated = parseCustomServiceBody(targetCustomId, rawCfg);
    if (!validated.ok) {
      return c.json({ error: `Invalid custom service in backup: ${validated.error}` }, 400);
    }
    if (isNoOopsHost(new URL(validated.service.base_url).hostname, c.env.APP_ORIGIN, reqHost)) {
      return c.json({ error: "Custom service in backup cannot target NoOops itself" }, 400);
    }

    // Restore cannot authorize routing changes. Keep the live definition, including
    // concurrent edits, and require the normal service editor for any change.
    if (customServiceIdMap.has(cs.id)) {
      return c.json({ error: "Duplicate custom service in backup" }, 400);
    }
    customServiceIdMap.set(cs.id, targetCustomId);
    if (myCustomServiceIds.has(targetCustomId)) {
      const live = myCustomServicesById.get(targetCustomId);
      if (!live || live.base_url !== validated.service.base_url || serviceAuthChanged(live, validated.service)) {
        return c.json({
          error: "Backup destination or authentication differs from the saved service. Review it in Your services before restoring.",
          code: "service_routing_conflict",
          service_id: targetCustomId,
        }, 409);
      }
      continue;
    }
    newDestinations.add(validated.service.base_url);
    myCustomServiceIds.add(targetCustomId);
    serviceDefById.set(targetCustomId, validated.service);
    stmts.push(
      c.env.DB.prepare(
        "INSERT INTO custom_services (id, owner_admin_id, config_json, created_at) VALUES (?, ?, ?, ?)",
      ).bind(targetCustomId, admin.adminId, JSON.stringify(validated.service), cs.created_at ?? nowSec),
    );
  }

  const urls = [...newDestinations].sort();
  const confirmed = body.confirm_service_urls;
  if (urls.length && (!Array.isArray(confirmed) || confirmed.length !== urls.length ||
      urls.some((url, i) => confirmed[i] !== url))) {
    return c.json({
      error: "Review the new service destinations and enter a fresh authenticator code to restore.",
      code: "review_service_urls",
      service_urls: urls,
    }, 409);
  }

  const builtinServiceIds = new Set<string>(CATALOGUE.map((s) => s.id));
  const mySecretIds = new Set<string>((mySecretsRes.results ?? []).map((s) => s.id));
  const claimedSecretIds = new Set<string>(mySecretIds);

  const parseAndRemapIdList = (raw: string | undefined, map: Map<string, string>): { ok: true; ids: string[] } | { ok: false } => {
    if (raw === undefined) return { ok: true, ids: [] };
    if (typeof raw !== "string") return { ok: false };
    try {
      const list = JSON.parse(raw);
      if (!Array.isArray(list) || list.length > MAX_LIST_ENTRIES) return { ok: false };
      const mapped: string[] = [];
      for (const id of list) {
        if (typeof id !== "string") return { ok: false };
        const target = map.get(id);
        if (target && !mapped.includes(target)) {
          mapped.push(target);
        }
      }
      return { ok: true, ids: mapped };
    } catch {
      return { ok: false };
    }
  };

  let restoredSecretsCount = 0;
  for (const s of parsed.secrets) {
    if (
      !s ||
      typeof s.id !== "string" ||
      !SAFE_BACKUP_ID_RE.test(s.id) ||
      typeof s.org_id !== "string" ||
      !SAFE_BACKUP_ID_RE.test(s.org_id) ||
      (s.repo_id !== null && s.repo_id !== undefined && (typeof s.repo_id !== "string" || !SAFE_BACKUP_ID_RE.test(s.repo_id))) ||
      (s.env_id !== null && s.env_id !== undefined && (typeof s.env_id !== "string" || !SAFE_BACKUP_ID_RE.test(s.env_id))) ||
      typeof s.service !== "string" ||
      !SAFE_BACKUP_SERVICE_RE.test(s.service) ||
      typeof s.value !== "string" ||
      !s.value.trim() ||
      new TextEncoder().encode(s.value).byteLength > 32 * 1024 ||
      typeof s.rate_per_minute !== "number" ||
      !Number.isSafeInteger(s.rate_per_minute) ||
      s.rate_per_minute < 0 ||
      (s.org_visibility !== "all" && s.org_visibility !== "selected") ||
      !validateRestoredEndpointsJson(s.endpoints_json)
    ) {
      return c.json({ error: "Backup contains an invalid secret entry" }, 400);
    }

    const targetService = customServiceIdMap.get(s.service) ?? s.service;
    if (!builtinServiceIds.has(targetService) && !myCustomServiceIds.has(targetService)) {
      return c.json({ error: `Backup references unknown service "${s.service}"` }, 400);
    }

    // M14: Fail closed if org_id, repo_id, or env_id cannot be mapped instead of widening to null!
    const targetOrgId = orgIdMap.get(s.org_id);
    if (!targetOrgId) {
      return c.json({ error: `Backup secret "${s.id}" references an unmapped organization` }, 400);
    }
    let targetRepoId: string | null = null;
    if (s.repo_id !== null && s.repo_id !== undefined) {
      const mappedRepo = repoIdMap.get(s.repo_id);
      if (!mappedRepo || targetRepoToOrg.get(mappedRepo) !== targetOrgId) {
        return c.json({ error: `Backup secret "${s.id}" references an unmapped repository` }, 400);
      }
      targetRepoId = mappedRepo;
    }
    let targetEnvId: string | null = null;
    if (s.env_id !== null && s.env_id !== undefined) {
      if (!targetRepoId) {
        return c.json({ error: `Backup secret "${s.id}" specifies env_id without repo_id` }, 400);
      }
      const mappedEnv = envIdMap.get(s.env_id);
      if (!mappedEnv || targetEnvToRepo.get(mappedEnv) !== targetRepoId) {
        return c.json({ error: `Backup secret "${s.id}" references an unmapped environment` }, 400);
      }
      targetEnvId = mappedEnv;
    }

    const remappedRepos = parseAndRemapIdList(s.selected_repo_ids_json, repoIdMap);
    const remappedOrgs = parseAndRemapIdList(s.selected_org_ids_json, orgIdMap);
    if (!remappedRepos.ok || !remappedOrgs.ok) {
      return c.json({ error: "Backup secret contains invalid repository or account assignment JSON" }, 400);
    }

    const svcDef = serviceDefById.get(targetService);
    const endpointsJson = s.endpoints_json ?? null;
    const requiresRepo = Boolean(
      svcDef?.non_inheritable ||
        ((targetService === "github" || targetService === "cloudflare") && !isReadOnly(endpointsJson)),
    );
    if (requiresRepo && !targetRepoId) {
      if (s.org_visibility === "all") {
        return c.json({ error: `Service "${targetService}" cannot be restored with org_visibility "all" without a repository` }, 400);
      }
      if (remappedRepos.ids.length === 0 && remappedOrgs.ids.length === 0) {
        return c.json({ error: `Service "${targetService}" requires a repository or explicit scope assignment` }, 400);
      }
    }

    let targetSecretId = s.id;
    if (!mySecretIds.has(targetSecretId)) {
      if (claimedSecretIds.has(targetSecretId)) {
        targetSecretId = crypto.randomUUID();
      } else {
        const existingSecret = await c.env.DB.prepare("SELECT id FROM secrets WHERE id = ?")
          .bind(targetSecretId)
          .first();
        if (existingSecret) targetSecretId = crypto.randomUUID();
      }
    }
    claimedSecretIds.add(targetSecretId);

    const enc = await encryptTenantSecret(
      c.env.DB,
      c.env,
      admin.adminId,
      {
        secretId: targetSecretId,
        orgId: targetOrgId,
        repoId: targetRepoId,
        envId: targetEnvId,
        service: targetService,
      },
      s.value,
    );
    const safeNickname = typeof s.nickname === "string" ? sanitizeSingleLineText(s.nickname).trim().slice(0, 48) : "";
    restoredSecretsCount++;
    stmts.push(
      c.env.DB.prepare(
        `INSERT INTO secrets
          (id, org_id, repo_id, env_id, service, nickname, high_risk, ciphertext_b64, iv_b64, kek_version, key_length,
           rate_per_minute, endpoints_json, org_visibility, selected_repo_ids_json, selected_org_ids_json, version, updated_at, enc_scheme)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)
         ON CONFLICT(id) DO UPDATE SET
           org_id = excluded.org_id,
           repo_id = excluded.repo_id,
           env_id = excluded.env_id,
           service = excluded.service,
           nickname = excluded.nickname,
           high_risk = excluded.high_risk,
           ciphertext_b64 = excluded.ciphertext_b64,
           iv_b64 = excluded.iv_b64,
           kek_version = excluded.kek_version,
           enc_scheme = excluded.enc_scheme,
           key_length = excluded.key_length,
           rate_per_minute = excluded.rate_per_minute,
           endpoints_json = excluded.endpoints_json,
           org_visibility = excluded.org_visibility,
           selected_repo_ids_json = excluded.selected_repo_ids_json,
           selected_org_ids_json = excluded.selected_org_ids_json,
           version = secrets.version + 1,
           updated_at = excluded.updated_at
         WHERE secrets.org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)`,
      ).bind(
        targetSecretId,
        targetOrgId,
        targetRepoId,
        targetEnvId,
        targetService,
        safeNickname,
        s.high_risk ? 1 : 0,
        enc.ciphertextB64,
        enc.ivB64,
        enc.kekVersion,
        s.value.length,
        s.rate_per_minute,
        endpointsJson,
        s.org_visibility,
        JSON.stringify(remappedRepos.ids),
        JSON.stringify(remappedOrgs.ids),
        nowSec,
        enc.encScheme,
        admin.adminId,
      ),
    );
  }

  const itemStmts = await restoreItems(c.env, admin.adminId, parsed.items, (item: BackupItem) => {
    // Fail closed, like keys: never put something in a wider place than it came from.
    const orgId = orgIdMap.get(item.org_id);
    const repoId = item.repo_id == null ? null : repoIdMap.get(item.repo_id);
    const envId = item.env_id == null ? null : envIdMap.get(item.env_id);
    if (!orgId || repoId === undefined || envId === undefined) return null;
    if (repoId ? targetRepoToOrg.get(repoId) !== orgId : envId) return null;
    if (envId && targetEnvToRepo.get(envId) !== repoId) return null;
    return { orgId, repoId, envId };
  });
  if (typeof itemStmts === "string") return c.json({ error: itemStmts }, 400);
  stmts.push(...itemStmts);

  const signingKeyStmts = await restoreSigningKeys(c.env, admin.adminId, parsed.signing_keys, (item: BackupSigningKey) => {
    const orgId = orgIdMap.get(item.org_id);
    const repoId = item.repo_id == null ? null : repoIdMap.get(item.repo_id);
    const envId = item.env_id == null ? null : envIdMap.get(item.env_id);
    if (!orgId || repoId === undefined || envId === undefined) return null;
    if (repoId ? targetRepoToOrg.get(repoId) !== orgId : envId) return null;
    if (envId && targetEnvToRepo.get(envId) !== repoId) return null;
    return { orgId, repoId, envId };
  }, body.confirm_legacy_openface === true);
  if (typeof signingKeyStmts === "string") return c.json({ error: signingKeyStmts }, 400);
  stmts.push(...signingKeyStmts);

  if (stmts.length > 0) {
    await c.env.DB.batch(stmts);
  }
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "*",
    service: "nooops",
    method: "POST",
    path: "/api/backup/restore",
    status: 200,
    durationMs: 0,
    outcome: "backup_restored",
  });
  return c.json({
    ok: true,
    restoredOrgs: orgIdMap.size,
    restoredRepos: repoIdMap.size,
    restoredCustomServices: restoredCustomServices.length,
    restoredSecrets: restoredSecretsCount,
    restoredItems: itemStmts.length,
    restoredSigningKeys: signingKeyStmts.length,
  });
});

// ── Account Recovery, Privacy & Erasure ──────────────────────────────────────

adminRoutes.get("/account/security", async (c) => {
  const admin = c.get("admin");
  const [row, rem] = await Promise.all([
    c.env.DB.prepare(
      "SELECT username, totp_enabled, totp_single_use, scope_step_up_grace_sec, recovery_email, created_at FROM admins WHERE id = ?",
    )
      .bind(admin.adminId)
      .first<{
        username: string;
        totp_enabled: number;
        totp_single_use: number;
        scope_step_up_grace_sec: number;
        recovery_email: string | null;
        created_at: number;
      }>(),
    c.env.DB.prepare(
      "SELECT COUNT(*) as cnt FROM recovery_codes WHERE admin_id = ? AND used_at IS NULL",
    )
      .bind(admin.adminId)
      .first<{ cnt: number }>(),
  ]);
  return c.json({
    username: row?.username ?? admin.username,
    totp_enabled: row?.totp_enabled === 1,
    totp_single_use: row?.totp_single_use === 1,
    scope_step_up_grace_sec: Number(row?.scope_step_up_grace_sec ?? 60),
    recovery_email: row?.recovery_email ?? null,
    recovery_codes_remaining: Number(rem?.cnt ?? 0),
    created_at: row?.created_at ?? 0,
  });
});

adminRoutes.patch("/account/totp-policy", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    totp_single_use?: boolean;
    scope_step_up_grace_sec?: number;
    totp_code?: string;
  } | null;

  const hasSingleUse = typeof body?.totp_single_use === "boolean";
  const hasGrace = typeof body?.scope_step_up_grace_sec === "number";
  if (!hasSingleUse && !hasGrace) {
    return c.json({ error: "totp_single_use or scope_step_up_grace_sec required" }, 400);
  }
  if (hasGrace) {
    const g = body!.scope_step_up_grace_sec!;
    const validGrace = g === -1 || g === 0 || (Number.isInteger(g) && g >= 60 && g <= 600);
    if (!validGrace) {
      return c.json({ error: "scope_step_up_grace_sec must be -1 (never ask), 0 (every move), or 60-600 seconds (1-10 min)" }, 400);
    }
  }

  const current = await c.env.DB.prepare(
    "SELECT totp_single_use, scope_step_up_grace_sec FROM admins WHERE id = ?",
  )
    .bind(admin.adminId)
    .first<{ totp_single_use: number; scope_step_up_grace_sec: number }>();
  const curSingleUse = current?.totp_single_use === 1;
  const curGrace = Number(current?.scope_step_up_grace_sec ?? 60);
  const nextSingleUse = hasSingleUse ? body!.totp_single_use! : curSingleUse;
  const nextGrace = hasGrace ? body!.scope_step_up_grace_sec! : curGrace;

  const relaxingSingleUse = hasSingleUse && body!.totp_single_use === false;
  const relaxingGrace =
    hasGrace &&
    (nextGrace === -1 ? curGrace !== -1 : curGrace !== -1 && nextGrace > curGrace);
  const tighteningSingleUse = hasSingleUse && !curSingleUse && nextSingleUse;
  const tighteningGrace =
    hasGrace &&
    (curGrace === -1 ? nextGrace !== -1 : nextGrace !== -1 && nextGrace < curGrace);

  if (relaxingSingleUse || relaxingGrace) {
    if (!body?.totp_code) {
      return c.json({ error: "Fresh 6-digit authenticator code required to relax TOTP policy" }, 400);
    }
    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
      forceSingleUse: true,
      env: c.env,
    });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
  }

  await c.env.DB.prepare(
    "UPDATE admins SET totp_single_use = ?, scope_step_up_grace_sec = ? WHERE id = ?",
  )
    .bind(nextSingleUse ? 1 : 0, nextGrace, admin.adminId)
    .run();

  if (tighteningSingleUse || tighteningGrace || (hasGrace && nextGrace !== -1)) {
    // Reset active grace window across ALL sessions of this admin so tightened settings take effect immediately
    await c.env.DB.prepare("UPDATE sessions SET scope_step_up_until = 0 WHERE admin_id = ?")
      .bind(admin.adminId)
      .run();
  }

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "admin",
    service: "nooops",
    method: "PATCH",
    path: "/api/account/totp-policy",
    status: 200,
    durationMs: 0,
    outcome: "totp_policy_changed",
  });
  return c.json({ ok: true, totp_single_use: nextSingleUse, scope_step_up_grace_sec: nextGrace });
});

// ── In-App Notifications Bell ────────────────────────────────────────────────

adminRoutes.get("/notifications", async (c) => {
  const admin = c.get("admin");
  const rows = await c.env.DB.prepare(
    `SELECT id, kind, severity, title, body, repo_id, read_at, created_at
     FROM notifications
     WHERE admin_id = ?
     ORDER BY created_at DESC
     LIMIT 50`,
  )
    .bind(admin.adminId)
    .all<{
      id: string;
      kind: string;
      severity: string;
      title: string;
      body: string;
      repo_id: string | null;
      read_at: number | null;
      created_at: number;
    }>();
  const notifications = rows.results ?? [];
  const unreadCount = notifications.filter((n) => n.read_at === null).length;
  return c.json({ notifications, unread_count: unreadCount });
});

adminRoutes.post("/notifications/read", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => ({}))) as { id?: string; all?: boolean };
  const nowSec = Math.floor(Date.now() / 1000);
  if (body.id) {
    await c.env.DB.prepare(
      "UPDATE notifications SET read_at = COALESCE(read_at, ?) WHERE id = ? AND admin_id = ?",
    )
      .bind(nowSec, body.id, admin.adminId)
      .run();
  } else {
    await c.env.DB.prepare(
      "UPDATE notifications SET read_at = COALESCE(read_at, ?) WHERE admin_id = ? AND read_at IS NULL",
    )
      .bind(nowSec, admin.adminId)
      .run();
  }
  return c.json({ ok: true });
});

adminRoutes.delete("/notifications/:id", async (c) => {
  const admin = c.get("admin");
  const id = c.req.param("id");
  await c.env.DB.prepare("DELETE FROM notifications WHERE id = ? AND admin_id = ?")
    .bind(id, admin.adminId)
    .run();
  return c.json({ ok: true });
});

adminRoutes.post("/account/password", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    current_password?: string;
    new_password?: string;
    totp_code?: string;
  } | null;

  if (!body?.current_password || !body?.new_password || !body?.totp_code) {
    return c.json({ error: "Current password, new password, and 6-digit code are required" }, 400);
  }
  const pwCheck = evaluatePassword(body.new_password, admin.username.split("@")[0] ?? "");
  if (!pwCheck.valid) {
    return c.json({ error: pwCheck.feedback[0] ?? "New password is too weak" }, 400);
  }

  const row = await c.env.DB.prepare(
    "SELECT password_hash, password_salt, password_kdf, password_iterations FROM admins WHERE id = ?",
  )
    .bind(admin.adminId)
    .first<{ password_hash: string; password_salt: string; password_kdf: string; password_iterations: number }>();

  if (!row || !(await verifyPassword(body.current_password, row.password_hash, row.password_salt, row.password_iterations, row.password_kdf))) {
    return c.json({ error: "Current password is incorrect" }, 401);
  }

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const { hashB64, saltB64, kdf, iterations } = await hashPassword(body.new_password);
  await c.env.DB.batch([
    c.env.DB.prepare(
      "UPDATE admins SET password_hash = ?, password_salt = ?, password_kdf = ?, password_iterations = ? WHERE id = ?",
    ).bind(hashB64, saltB64, kdf, iterations, admin.adminId),
    c.env.DB.prepare("DELETE FROM sessions WHERE admin_id = ? AND id != ?").bind(
      admin.adminId,
      admin.sessionId,
    ),
  ]);

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "admin",
    service: "nooops",
    method: "POST",
    path: "/api/account/password",
    status: 200,
    durationMs: 0,
    outcome: "password_reset",
  });
  await alertOwner(c.env, { id: admin.adminId, email: admin.username }, passwordAlert("changed", { origin: c.env.APP_ORIGIN, from: browserName(c.req.header("user-agent")) }));

  return c.json({ ok: true });
});

adminRoutes.post("/account/sessions/revoke-all", async (c) => {
  const admin = c.get("admin");
  await c.env.DB.prepare("DELETE FROM sessions WHERE admin_id = ?").bind(admin.adminId).run();
  clearGitHubStateCookie(c);
  clearSessionCookie(c);
  return c.json({ ok: true });
});

function normalizeEpochSec(ts: number): number {
  return ts > 1e11 ? Math.floor(ts / 1000) : ts;
}

async function stagePendingEmailChange(opts: {
  env: Env;
  adminId: string;
  currentUsername: string;
  kind: "primary" | "recovery";
  newEmail: string;
  from: string;
}): Promise<{ expiresIn: number }> {
  const { env, adminId, currentUsername, kind, newEmail } = opts;
  const nowSec = Math.floor(Date.now() / 1000);
  const expiresAt = nowSec + EMAIL_CHANGE_TTL_SEC;

  await env.DB.prepare(
    "DELETE FROM pending_email_changes WHERE (admin_id = ? AND kind = ?) OR expires_at < ?",
  )
    .bind(adminId, kind, nowSec)
    .run();

  let code = "";
  let tokenHash = "";
  for (let attempt = 0; attempt < 5; attempt++) {
    code = generateSixDigitEmailCode();
    tokenHash = await hmacSha256Hex(env.KEK_B64, "email-change", code);
    const collision = await env.DB.prepare(
      "SELECT id FROM pending_email_changes WHERE token_hash = ?",
    )
      .bind(tokenHash)
      .first();
    if (!collision) break;
  }

  await env.DB.prepare(
    `INSERT INTO pending_email_changes
      (id, admin_id, kind, new_email, token_hash, failed_attempts, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, 0, ?, ?)`,
  )
    .bind(crypto.randomUUID(), adminId, kind, newEmail, tokenHash, expiresAt, nowSec)
    .run();

  const kindLabel = kind === "primary" ? "sign-in email" : "recovery email";
  if (env.RESEND_API_KEY) {
    await sendNoOopsEmail(env, { to: newEmail, ...renderEmail(env.APP_ORIGIN, confirmAddressEmail(kindLabel, newEmail, code)) }).catch(() => {});

    if (currentUsername && STRICT_EMAIL_RE.test(currentUsername) && currentUsername !== newEmail) {
      await sendNoOopsEmail(env, {
        to: currentUsername, ...renderEmail(env.APP_ORIGIN, addressChangeAlert(kindLabel, newEmail, { origin: env.APP_ORIGIN, from: opts.from })),
      }).catch(() => {});
    }
  } else if ((env.REGISTRATION_MODE ?? "single").trim().toLowerCase() === "single") {
    console.info(`[nooops] dev ${kind} email change verification code for ${newEmail}: ${code}`);
  }

  return { expiresIn: EMAIL_CHANGE_TTL_SEC };
}

async function confirmPendingEmailChange(
  c: {
    env: Env;
    req: { raw: Request; json: () => Promise<unknown>; path: string };
    get: (key: "admin") => AdminContext;
    json: (data: unknown, status?: 200 | 400 | 401 | 404 | 409 | 429) => Response;
  },
  preferredKind: "primary" | "recovery",
  allowFallbackKind: boolean,
): Promise<Response> {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    code?: string;
    kind?: "primary" | "recovery";
  } | null;
  const code = typeof body?.code === "string" ? body.code.trim() : "";
  if (!/^\d{6}$/.test(code)) {
    return c.json({ error: "Enter a valid 6-digit verification code" }, 400);
  }

  const requestedKind =
    body?.kind === "primary" || body?.kind === "recovery" ? body.kind : preferredKind;

  let pending = await c.env.DB.prepare(
    `SELECT id, kind, new_email, token_hash, failed_attempts, expires_at
     FROM pending_email_changes
     WHERE admin_id = ? AND kind = ?
     ORDER BY created_at DESC
     LIMIT 1`,
  )
    .bind(admin.adminId, requestedKind)
    .first<{
      id: string;
      kind: "primary" | "recovery";
      new_email: string;
      token_hash: string;
      failed_attempts: number;
      expires_at: number;
    }>();

  if (!pending && allowFallbackKind && !body?.kind) {
    const altKind = requestedKind === "primary" ? "recovery" : "primary";
    pending = await c.env.DB.prepare(
      `SELECT id, kind, new_email, token_hash, failed_attempts, expires_at
       FROM pending_email_changes
       WHERE admin_id = ? AND kind = ?
       ORDER BY created_at DESC
       LIMIT 1`,
    )
      .bind(admin.adminId, altKind)
      .first<{
        id: string;
        kind: "primary" | "recovery";
        new_email: string;
        token_hash: string;
        failed_attempts: number;
        expires_at: number;
      }>();
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (!pending || normalizeEpochSec(pending.expires_at) <= nowSec) {
    if (pending) {
      await c.env.DB.prepare("DELETE FROM pending_email_changes WHERE id = ?")
        .bind(pending.id)
        .run();
    }
    return c.json({ error: "No active pending email change or verification code expired" }, 404);
  }

  if (pending.failed_attempts >= MAX_EMAIL_CHANGE_FAILS) {
    await c.env.DB.prepare("DELETE FROM pending_email_changes WHERE id = ?")
      .bind(pending.id)
      .run();
    return c.json({ error: "Too many failed verification attempts. Start the email change again." }, 429);
  }

  const expectedHmac = await hmacSha256Hex(c.env.KEK_B64, "email-change", code);
  const legacySha = await sha256Hex(code);
  const matched =
    constantTimeEqual(te.encode(expectedHmac), te.encode(pending.token_hash)) ||
    constantTimeEqual(te.encode(legacySha), te.encode(pending.token_hash));

  if (!matched) {
    const nextAttempts = pending.failed_attempts + 1;
    if (nextAttempts >= MAX_EMAIL_CHANGE_FAILS) {
      await c.env.DB.prepare("DELETE FROM pending_email_changes WHERE id = ?")
        .bind(pending.id)
        .run();
      return c.json({ error: "Too many failed verification attempts. Start the email change again." }, 429);
    }
    await c.env.DB.prepare(
      "UPDATE pending_email_changes SET failed_attempts = failed_attempts + 1 WHERE id = ?",
    )
      .bind(pending.id)
      .run();
    return c.json({ error: "Invalid verification code" }, 401);
  }

  if (pending.kind === "primary") {
    const taken = await c.env.DB.prepare("SELECT id FROM admins WHERE username = ? AND id != ?")
      .bind(pending.new_email, admin.adminId)
      .first();
    if (taken) {
      await c.env.DB.prepare("DELETE FROM pending_email_changes WHERE id = ?")
        .bind(pending.id)
        .run();
      return c.json({ error: "That email address is already in use" }, 409);
    }

    await c.env.DB.batch([
      c.env.DB.prepare(
        `UPDATE admins
         SET username = ?,
             recovery_email = CASE
               WHEN recovery_email IS NULL OR recovery_email = username THEN ?
               ELSE recovery_email
             END
         WHERE id = ?`,
      ).bind(pending.new_email, pending.new_email, admin.adminId),
      c.env.DB.prepare("DELETE FROM pending_email_changes WHERE id = ?").bind(pending.id),
      c.env.DB.prepare("DELETE FROM sessions WHERE admin_id = ? AND id != ?").bind(
        admin.adminId,
        admin.sessionId,
      ),
    ]);

    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip,
      scope: "admin",
      service: "nooops",
      method: "POST",
      path: "/api/account/email/confirm",
      status: 200,
      durationMs: 0,
      outcome: "key_mutated",
    });

    return c.json({ ok: true, kind: "primary", username: pending.new_email });
  }

  await c.env.DB.batch([
    c.env.DB.prepare("UPDATE admins SET recovery_email = ? WHERE id = ?").bind(
      pending.new_email,
      admin.adminId,
    ),
    c.env.DB.prepare("DELETE FROM pending_email_changes WHERE id = ?").bind(pending.id),
  ]);

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "admin",
    service: "nooops",
    method: "POST",
    path: "/api/account/recovery-email/confirm",
    status: 200,
    durationMs: 0,
    outcome: "recovery_email_changed",
  });

  return c.json({ ok: true, kind: "recovery", recovery_email: pending.new_email });
}

adminRoutes.post("/account/change-email", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as {
    new_email?: string;
    password?: string;
    totp_code?: string;
  } | null;

  const newEmail = body?.new_email?.trim().toLowerCase() ?? "";
  if (!newEmail || newEmail.length > 120 || !STRICT_EMAIL_RE.test(newEmail)) {
    return c.json({ error: "Enter a valid email address" }, 400);
  }
  if (!body?.password || !body?.totp_code) {
    return c.json({ error: "Current password and 6-digit code are required" }, 400);
  }

  const row = await c.env.DB.prepare(
    "SELECT username, password_hash, password_salt, password_kdf, password_iterations FROM admins WHERE id = ?",
  )
    .bind(admin.adminId)
    .first<{
      username: string;
      password_hash: string;
      password_salt: string;
      password_kdf: string;
      password_iterations: number;
    }>();

  if (!row || !(await verifyPassword(body.password, row.password_hash, row.password_salt, row.password_iterations, row.password_kdf))) {
    return c.json({ error: "Current password is incorrect" }, 401);
  }
  if (row.username === newEmail) {
    return c.json({ error: "That is already your current sign-in email" }, 400);
  }

  const taken = await c.env.DB.prepare("SELECT id FROM admins WHERE username = ? AND id != ?")
    .bind(newEmail, admin.adminId)
    .first();
  if (taken) {
    return c.json({ error: "That email address is already in use" }, 409);
  }

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const { expiresIn } = await stagePendingEmailChange({
    env: c.env,
    adminId: admin.adminId,
    currentUsername: row.username,
    kind: "primary",
    newEmail,
      from: browserName(c.req.header("user-agent")),
  });

  return c.json({
    ok: true,
    pending_verification: true,
    kind: "primary",
    expires_in: expiresIn,
  });
});

async function handleRecoveryOrEmailChange(c: {
  env: Env;
  req: { raw: Request; json: () => Promise<unknown> };
  get: (key: "admin") => AdminContext;
  json: (data: unknown, status?: 200 | 400 | 401 | 409 | 423) => Response;
  forceRecoveryOnly: boolean;
}): Promise<Response> {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    password?: string;
    email?: string | null;
    recovery_email?: string | null;
    new_email?: string;
    totp_code?: string;
  } | null;

  const isPrimaryViaNewEmail =
    !c.forceRecoveryOnly &&
    typeof body?.new_email === "string" &&
    body.email === undefined &&
    body.recovery_email === undefined;

  const rawEmail = isPrimaryViaNewEmail
    ? body?.new_email
    : (body?.email !== undefined ? body.email : body?.recovery_email);
  const email = typeof rawEmail === "string" ? rawEmail.trim().toLowerCase() : "";

  if (isPrimaryViaNewEmail && (!email || email.length > 120 || !STRICT_EMAIL_RE.test(email))) {
    return c.json({ error: "Enter a valid email address" }, 400);
  }
  if (!isPrimaryViaNewEmail && email && (email.length > 120 || !STRICT_EMAIL_RE.test(email))) {
    return c.json({ error: "Enter a valid email address" }, 400);
  }
  if (!body?.password || !body?.totp_code) {
    return c.json({ error: "Current password and 6-digit authenticator code are required" }, 400);
  }

  const row = await c.env.DB.prepare(
    "SELECT username, password_hash, password_salt, password_kdf, password_iterations FROM admins WHERE id = ?",
  )
    .bind(admin.adminId)
    .first<{
      username: string;
      password_hash: string;
      password_salt: string;
      password_kdf: string;
      password_iterations: number;
    }>();
  if (!row || !(await verifyPassword(body.password, row.password_hash, row.password_salt, row.password_iterations, row.password_kdf))) {
    return c.json({ error: "Invalid password" }, 401);
  }

  if (isPrimaryViaNewEmail) {
    if (row.username === email) {
      return c.json({ error: "That is already your current sign-in email" }, 400);
    }
    const taken = await c.env.DB.prepare("SELECT id FROM admins WHERE username = ? AND id != ?")
      .bind(email, admin.adminId)
      .first();
    if (taken) {
      return c.json({ error: "That email address is already in use" }, 409);
    }
  }

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  if (isPrimaryViaNewEmail) {
    const { expiresIn } = await stagePendingEmailChange({
      env: c.env,
      adminId: admin.adminId,
      currentUsername: row.username,
      kind: "primary",
      newEmail: email,
      from: browserName(c.req.raw.headers.get("user-agent")),
    });
    return c.json({
      ok: true,
      pending_verification: true,
      kind: "primary",
      expires_in: expiresIn,
    });
  }

  if (!email) {
    await c.env.DB.batch([
      c.env.DB.prepare("UPDATE admins SET recovery_email = NULL WHERE id = ?").bind(admin.adminId),
      c.env.DB.prepare("DELETE FROM pending_email_changes WHERE admin_id = ? AND kind = 'recovery'").bind(
        admin.adminId,
      ),
    ]);
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip,
      scope: "admin",
      service: "nooops",
      method: "POST",
      path: "/api/account/email",
      status: 200,
      durationMs: 0,
      outcome: "recovery_email_changed",
    });
    return c.json({ ok: true, recovery_email: null });
  }

  const { expiresIn } = await stagePendingEmailChange({
    env: c.env,
    adminId: admin.adminId,
    currentUsername: row.username,
    kind: "recovery",
    newEmail: email,
      from: browserName(c.req.raw.headers.get("user-agent")),
  });
  return c.json({
    ok: true,
    pending_verification: true,
    kind: "recovery",
    expires_in: expiresIn,
  });
}

adminRoutes.post("/account/email", (c) =>
  handleRecoveryOrEmailChange({
    env: c.env,
    req: c.req,
    get: c.get.bind(c),
    json: c.json.bind(c) as (data: unknown, status?: 200 | 400 | 401 | 409 | 423) => Response,
    forceRecoveryOnly: false,
  }),
);

adminRoutes.post("/account/recovery-email", (c) =>
  handleRecoveryOrEmailChange({
    env: c.env,
    req: c.req,
    get: c.get.bind(c),
    json: c.json.bind(c) as (data: unknown, status?: 200 | 400 | 401 | 409 | 423) => Response,
    forceRecoveryOnly: true,
  }),
);

adminRoutes.post("/account/email/confirm", (c) =>
  confirmPendingEmailChange(
    {
      env: c.env,
      req: c.req,
      get: c.get.bind(c),
      json: c.json.bind(c) as (data: unknown, status?: 200 | 400 | 401 | 404 | 409 | 429) => Response,
    },
    "primary",
    true,
  ),
);

adminRoutes.post("/account/change-email/confirm", (c) =>
  confirmPendingEmailChange(
    {
      env: c.env,
      req: c.req,
      get: c.get.bind(c),
      json: c.json.bind(c) as (data: unknown, status?: 200 | 400 | 401 | 404 | 409 | 429) => Response,
    },
    "primary",
    false,
  ),
);

adminRoutes.post("/account/recovery-email/confirm", (c) =>
  confirmPendingEmailChange(
    {
      env: c.env,
      req: c.req,
      get: c.get.bind(c),
      json: c.json.bind(c) as (data: unknown, status?: 200 | 400 | 401 | 404 | 409 | 429) => Response,
    },
    "recovery",
    false,
  ),
);

adminRoutes.post("/account/recovery-codes/regenerate", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    password?: string;
    totp_code?: string;
  } | null;
  if (!body?.password || !body?.totp_code) {
    return c.json({ error: "Current password and 6-digit authenticator code are required" }, 400);
  }

  const row = await c.env.DB.prepare(
    "SELECT password_hash, password_salt, password_kdf, password_iterations FROM admins WHERE id = ?",
  )
    .bind(admin.adminId)
    .first<{ password_hash: string; password_salt: string; password_kdf: string; password_iterations: number }>();
  if (!row || !(await verifyPassword(body.password, row.password_hash, row.password_salt, row.password_iterations, row.password_kdf))) {
    return c.json({ error: "Invalid password" }, 401);
  }

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const { codes, stmts } = await generateRecoveryCodeBatch(c.env.DB, admin.adminId);
  await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM recovery_codes WHERE admin_id = ?").bind(admin.adminId),
    ...stmts,
  ]);
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "admin",
    service: "nooops",
    method: "POST",
    path: "/api/account/recovery-codes/regenerate",
    status: 200,
    durationMs: 0,
    outcome: "recovery_codes_regenerated",
  });
  await alertOwner(c.env, { id: admin.adminId, email: admin.username }, recoveryCodesAlert({ origin: c.env.APP_ORIGIN, from: browserName(c.req.header("user-agent")) }));
  return c.json({ ok: true, recovery_codes: codes });
});

adminRoutes.post("/account/totp/reset", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    password?: string;
    totp_code?: string;
    recovery_code?: string;
  } | null;
  const password = body?.password ?? "";
  const totpCode = typeof body?.totp_code === "string" ? body.totp_code.trim() : "";
  const recoveryCode = typeof body?.recovery_code === "string" ? body.recovery_code.trim() : "";

  if (!password || (!totpCode && !recoveryCode)) {
    return c.json(
      { error: "Current password and either a 6-digit authenticator code or a recovery code are required" },
      400,
    );
  }

  const row = await c.env.DB.prepare(
    "SELECT username, password_hash, password_salt, password_kdf, password_iterations FROM admins WHERE id = ?",
  )
    .bind(admin.adminId)
    .first<{ username: string; password_hash: string; password_salt: string; password_kdf: string; password_iterations: number }>();
  if (!row || !(await verifyPassword(password, row.password_hash, row.password_salt, row.password_iterations, row.password_kdf))) {
    return c.json({ error: "Invalid password" }, 401);
  }

  const kekVer = activeKekVersion(c.env);
  const kek = await importKekForVersion(c.env, kekVer);
  if (totpCode) {
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, totpCode, {
      env: c.env,
    });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
  } else {
    const ok = await verifyAndConsumeRecoveryCode(c.env.DB, admin.adminId, recoveryCode, {
      ip,
      path: "/api/account/totp/reset",
    });
    if (!ok) {
      return c.json({ error: "Invalid or already used recovery code" }, 401);
    }
  }

  const totpSecret = generateTotpSecretBase32();
  const encTotp = await encryptWithAad(kek, totpSecret, `totp|${admin.adminId}`);

  await c.env.DB.batch([
    c.env.DB.prepare(
      "UPDATE admins SET totp_secret_enc = ?, totp_iv = ?, totp_kek_version = ?, last_totp_step = 0, failed_totp_attempts = 0, locked_until = 0 WHERE id = ?",
    ).bind(
      encTotp.ciphertextB64,
      encTotp.ivB64,
      kekVer,
      admin.adminId,
    ),
    c.env.DB.prepare("DELETE FROM sessions WHERE admin_id = ? AND id != ?").bind(
      admin.adminId,
      admin.sessionId,
    ),
  ]);

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "admin",
    service: "nooops",
    method: "POST",
    path: "/api/account/totp/reset",
    status: 200,
    durationMs: 0,
    outcome: "totp_reset_initiated",
  });
  await alertOwner(c.env, { id: admin.adminId, email: admin.username }, authenticatorAlert({ origin: c.env.APP_ORIGIN, from: browserName(c.req.header("user-agent")) }));

  return c.json({
    ok: true,
    totp_secret: totpSecret,
    otpauth_uri: buildOtpAuthUri(row.username, totpSecret),
  });
});

adminRoutes.post("/account/totp/confirm", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { code?: string } | null;
  const kek = await importKekForVersion(c.env);
  const verdict = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body?.code ?? "", {
    env: c.env,
  });
  if (!verdict.ok) {
    return c.json({ error: verdict.error }, verdict.status);
  }
  await c.env.DB.prepare("UPDATE admins SET totp_enabled = 1 WHERE id = ?")
    .bind(admin.adminId)
    .run();
  return c.json({ ok: true });
});

adminRoutes.delete("/secrets", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const totpCode = c.req.header("X-TOTP-Code") ?? "";
  const kek = await importKekForVersion(c.env);
  const verdict = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, totpCode, {
    env: c.env,
  });
  if (!verdict.ok) {
    return c.json({ error: verdict.error }, verdict.status);
  }

  const [keys, items, signingKeys] = await c.env.DB.batch([
    c.env.DB.prepare("DELETE FROM secrets WHERE org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)").bind(admin.adminId),
    purgeItems(c.env.DB, admin.adminId),
    purgeSigningKeys(c.env.DB, admin.adminId),
  ]);

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: "*",
    service: "nooops",
    method: "DELETE",
    path: "/api/secrets",
    status: 200,
    durationMs: 0,
    outcome: "secrets_purged_all",
  });

  return c.json({
    ok: true,
    deleted: keys?.meta?.changes ?? 0,
    deleted_items: items?.meta?.changes ?? 0,
    deleted_signing_keys: signingKeys?.meta?.changes ?? 0,
  });
});

adminRoutes.delete("/account", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as {
    password?: string;
    code?: string;
    use_recovery?: boolean;
    confirm?: string;
  } | null;

  if (body?.confirm !== "DELETE") {
    return c.json({ error: "Type DELETE to confirm permanent account deletion" }, 400);
  }

  const row = await c.env.DB.prepare(
    "SELECT password_hash, password_salt, password_kdf, password_iterations FROM admins WHERE id = ?",
  )
    .bind(admin.adminId)
    .first<{ password_hash: string; password_salt: string; password_kdf: string; password_iterations: number }>();
  if (!row || !(await verifyPassword(body?.password ?? "", row.password_hash, row.password_salt, row.password_iterations, row.password_kdf))) {
    return c.json({ error: "Invalid password" }, 401);
  }

  if (body?.use_recovery) {
    const ok = await verifyAndConsumeRecoveryCode(c.env.DB, admin.adminId, body.code ?? "", {
      ip: clientIp(c.req.raw),
      path: "/api/account",
    });
    if (!ok) {
      return c.json({ error: "Invalid or already used recovery code" }, 401);
    }
  } else {
    const kek = await importKekForVersion(c.env);
    const verdict = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body?.code ?? "", {
      env: c.env,
    });
    if (!verdict.ok) {
      return c.json({ error: verdict.error }, verdict.status);
    }
  }

  // D1 executes the batch atomically. Do not recreate identifying audit data afterward.
  await c.env.DB.batch(accountErasure.map(sql => c.env.DB.prepare(sql).bind(admin.adminId)));

  clearGitHubStateCookie(c);
  clearSessionCookie(c);
  return c.json({ ok: true });
});

function sanitizeOrgSlug(raw: string): string {
  const cleaned = raw.replace(/[^A-Za-z0-9_-]/g, "-").replace(/-+/g, "-").replace(/^-|-$/g, "");
  return cleaned.length >= 2 ? cleaned.slice(0, 40) : `gh-${cleaned || "org"}`;
}

function readCookie(header: string | undefined, name: string): string | null {
  return parseCookie(header, name);
}

type GitHubSyncResult =
  | {
      ok: true;
      github_user: string;
      orgs_added: number;
      repos_added: number;
      total_repos: number;
    }
  | { ok: false; status: 401 | 502; error: string };

async function syncGitHubWithToken(
  db: D1Database,
  admin: AdminContext,
  ip: string,
  token: string,
  app = false,
): Promise<GitHubSyncResult> {
  const ghHeaders = {
    Authorization: `Bearer ${token}`,
    Accept: "application/vnd.github+json",
    "User-Agent": "NoOops-Vault/1.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };

  const userRes = await fetch("https://api.github.com/user", { headers: ghHeaders });
  if (!userRes.ok) {
    const errText = await userRes.text().catch(() => "");
    return {
      ok: false,
      status: userRes.status === 401 ? 401 : 502,
      error: `GitHub rejected token (${userRes.status})${errText ? `: ${errText.slice(0, 120)}` : ""}`,
    };
  }
  const ghUser = (await userRes.json()) as { login: string };

  const orgLogins = new Set<string>();
  let ghRepos: Awaited<ReturnType<typeof installedRepositories>> = [];
  let truncated = false;
  // GitHub Apps issue `ghu_` user-to-server tokens (which use /user/installations).
  // GitHub OAuth Apps issue `gho_` tokens (which use /user/repos and /user/orgs).
  const isGitHubAppToken = app && token.startsWith("ghu_");
  if (isGitHubAppToken) {
    try {
      ghRepos = await installedRepositories(ghHeaders);
    } catch {
      return { ok: false, status: 502, error: "Cannot list GitHub App installations. Reconnect GitHub." };
    }
    if (!ghRepos.length) return { ok: false, status: 401, error: "Install the GitHub App on selected repositories first." };
  } else {
    // OAuth App token (`gho_`) or fine-grained personal access token (capped at 20 pages / 2000 repos).
    for (let page = 1; page <= 20; page++) {
      const response = await fetch(`https://api.github.com/user/repos?per_page=100&page=${page}`, { headers: ghHeaders });
      if (!response.ok) return { ok: false, status: 502, error: "Cannot list repositories." };
      const batch = await response.json() as typeof ghRepos;
      ghRepos.push(...batch);
      if (batch.length < 100) break;
      if (page === 20) truncated = true;
    }
    const orgsRes = await fetch("https://api.github.com/user/orgs?per_page=100", { headers: ghHeaders });
    if (orgsRes.ok) {
      const orgsBatch = (await orgsRes.json().catch(() => [])) as Array<{ login?: string }>;
      for (const o of orgsBatch) {
        if (o?.login) orgLogins.add(o.login);
      }
    }
  }
  for (const repo of ghRepos) {
    if (repo.owner.type === "Organization") orgLogins.add(repo.owner.login);
  }

  const existingOrgs = await db
    .prepare("SELECT id, slug, display_name, is_personal FROM orgs WHERE owner_admin_id = ? AND is_folders = 0")
    .bind(admin.adminId)
    .all<{ id: string; slug: string; display_name: string; is_personal: number }>();

  const savedScopeRes = await db.prepare(
    "SELECT scope_key, included FROM github_sync_scope WHERE owner_admin_id = ?",
  ).bind(admin.adminId).all<{ scope_key: string; included: number }>();
  const savedScopes = new Map((savedScopeRes.results ?? []).map((row) => [row.scope_key, row.included === 1]));
  const includeAllScopes = savedScopes.get("global:all") ?? true;
  const scopeIncluded = (owner: string, repo?: string) => {
    const ownerKey = `org:${owner.toLowerCase()}`;
    if (repo) {
      const repoKey = `repo:${owner.toLowerCase()}/${repo.toLowerCase()}`;
      if (savedScopes.has(repoKey)) return savedScopes.get(repoKey)!;
    }
    return savedScopes.get(ownerKey) ?? includeAllScopes;
  };
  for (const login of [...orgLogins]) {
    const hasIncludedRepo = ghRepos.some((repo) => repo.owner.login.toLowerCase() === login.toLowerCase() && scopeIncluded(login, repo.name));
    if (!scopeIncluded(login) && !hasIncludedRepo) orgLogins.delete(login);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const ownerToOrgId = new Map<string, string>();
  let orgsAdded = 0;

  const myOrgs = existingOrgs.results ?? [];
  const hasIncludedPersonalRepo = ghRepos.some(
    (repo) => repo.owner.login.toLowerCase() === ghUser.login.toLowerCase() && scopeIncluded(ghUser.login, repo.name),
  );
  const includePersonalOrg = scopeIncluded(ghUser.login) || hasIncludedPersonalRepo;
  const personalOrg = myOrgs.find((o) => o.is_personal === 1 && o.display_name.toLowerCase() === ghUser.login.toLowerCase());
  if (personalOrg) {
    if (includePersonalOrg) {
      ownerToOrgId.set(ghUser.login.toLowerCase(), personalOrg.id);
    }
  } else if (includePersonalOrg) {
    let pSlug = sanitizeOrgSlug(ghUser.login);
    const taken = await db.prepare("SELECT id FROM orgs WHERE slug = ?").bind(pSlug).first();
    if (taken) pSlug = `${pSlug.slice(0, 35)}-${crypto.randomUUID().slice(0, 4)}`;
    const newId = crypto.randomUUID();
    await db
      .prepare(
        "INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at) VALUES (?, ?, ?, ?, 1, ?)",
      )
      .bind(newId, admin.adminId, pSlug, ghUser.login, nowSec)
      .run();
    ownerToOrgId.set(ghUser.login.toLowerCase(), newId);
    orgsAdded++;
  }

  for (const login of orgLogins) {
    const key = login.toLowerCase();
    if (ownerToOrgId.has(key)) continue;
    const match = myOrgs.find(
      (o) => o.display_name.toLowerCase() === key || o.slug.toLowerCase() === key,
    );
    if (match) {
      ownerToOrgId.set(key, match.id);
      continue;
    }
    let slug = sanitizeOrgSlug(login);
    const taken = await db.prepare("SELECT id FROM orgs WHERE slug = ?").bind(slug).first();
    if (taken) slug = `${slug.slice(0, 35)}-${crypto.randomUUID().slice(0, 4)}`;
    const newId = crypto.randomUUID();
    await db
      .prepare(
        "INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at) VALUES (?, ?, ?, ?, 0, ?)",
      )
      .bind(newId, admin.adminId, slug, login, nowSec)
      .run();
    ownerToOrgId.set(key, newId);
    orgsAdded++;
  }

  let reposAdded = 0;
  const seenReposByOrg = new Map<string, Set<string>>();
  for (const orgId of ownerToOrgId.values()) {
    seenReposByOrg.set(orgId, new Set());
  }

  for (const r of ghRepos) {
    if (!scopeIncluded(r.owner.login, r.name)) continue;
    const ownerKey = r.owner.login.toLowerCase();
    let orgId = ownerToOrgId.get(ownerKey);
    if (!orgId) {
      let slug = sanitizeOrgSlug(r.owner.login);
      const existingMatch = myOrgs.find(
        (o) => o.display_name.toLowerCase() === ownerKey || o.slug.toLowerCase() === ownerKey,
      );
      if (existingMatch) {
        orgId = existingMatch.id;
      } else {
        const taken = await db.prepare("SELECT id FROM orgs WHERE slug = ?").bind(slug).first();
        if (taken) slug = `${slug.slice(0, 35)}-${crypto.randomUUID().slice(0, 4)}`;
        orgId = crypto.randomUUID();
        await db
          .prepare(
            "INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at) VALUES (?, ?, ?, ?, 0, ?)",
          )
          .bind(orgId, admin.adminId, slug, r.owner.login, nowSec)
          .run();
        orgsAdded++;
      }
      ownerToOrgId.set(ownerKey, orgId);
      if (!seenReposByOrg.has(orgId)) seenReposByOrg.set(orgId, new Set());
    }

    const safeRepoName = r.name.slice(0, 64);
    if (!/^[A-Za-z0-9_.-]{1,64}$/.test(safeRepoName)) continue;
    seenReposByOrg.get(orgId)?.add(safeRepoName.toLowerCase());
    const insertRes = await db
      .prepare("INSERT OR IGNORE INTO repos (id, org_id, name, created_at) VALUES (?, ?, ?, ?)")
      .bind(crypto.randomUUID(), orgId, safeRepoName, nowSec)
      .run();
    if ((insertRes.meta?.changes ?? 0) > 0) {
      reposAdded++;
    } else {
      // If this repo previously disappeared and is back on GitHub, restore it
      const existingRepo = await db
        .prepare("SELECT id, github_missing_at, is_manual FROM repos WHERE org_id = ? AND name = ? COLLATE NOCASE")
        .bind(orgId, safeRepoName)
        .first<{ id: string; github_missing_at: number | null; is_manual: number }>();
      if (existingRepo?.is_manual) await db.prepare("UPDATE repos SET is_manual = 0 WHERE id = ?").bind(existingRepo.id).run();
      if (existingRepo && existingRepo.github_missing_at !== null) {
        await db.prepare("UPDATE repos SET github_missing_at = NULL WHERE id = ?").bind(existingRepo.id).run();
        await db
          .prepare("DELETE FROM notifications WHERE admin_id = ? AND repo_id = ? AND kind = 'repo_missing'")
          .bind(admin.adminId, existingRepo.id)
          .run();
      }
    }
  }

  // Reconcile repositories that disappeared from GitHub in synced orgs:
  // - Repos made by hand were never on GitHub, so they are left alone.
  // - Empty repos (no keys, notes or files) are pruned immediately.
  // - Repos that still hold something are flagged `github_missing_at` (never deleting it)
  //   and trigger a warning notification until the user moves or removes it.
  // Also include previously synced non-personal orgs omitted entirely by a GitHub App
  // installation token (e.g. when the app was removed from an org or its last repo).
  const orgIdToName = new Map<string, string>();
  for (const [ownerLogin, oid] of ownerToOrgId.entries()) {
    orgIdToName.set(oid, ownerLogin);
  }
  if (!truncated) {
    if (isGitHubAppToken && ownerToOrgId.size > 0) {
      for (const o of myOrgs) {
        if (o.is_personal === 1) continue;
        if (seenReposByOrg.has(o.id)) continue;
        const key = (o.display_name || o.slug).toLowerCase();
        if (!scopeIncluded(key)) continue;
        seenReposByOrg.set(o.id, new Set());
        orgIdToName.set(o.id, o.display_name || o.slug);
      }
    }
    for (const [oid, seenNames] of seenReposByOrg.entries()) {
      const ownerLogin = orgIdToName.get(oid) ?? "";
      const existingRepos = await db
        .prepare("SELECT id, name, github_missing_at FROM repos WHERE org_id = ? AND is_manual = 0")
        .bind(oid)
        .all<{ id: string; name: string; github_missing_at: number | null }>();
      for (const repo of existingRepos.results ?? []) {
        if (seenNames.has(repo.name.toLowerCase())) continue;
        if (ownerLogin && !scopeIncluded(ownerLogin, repo.name)) continue;
        const contents = await repoContents(db, admin.adminId, repo.id);
        if (!contents) {
          await db.prepare("DELETE FROM repos WHERE id = ?").bind(repo.id).run();
        } else if (repo.github_missing_at === null) {
          await db
            .prepare("UPDATE repos SET github_missing_at = ? WHERE id = ?")
            .bind(nowSec, repo.id)
            .run();
          const ownerName = ownerLogin || "GitHub";
          await createNotification(db, {
            adminId: admin.adminId,
            kind: "repo_missing",
            severity: "warn",
            title: `Repository removed from GitHub`,
            body: `${ownerName}/${repo.name} is no longer on GitHub but still holds ${contents}. Move them out to remove it automatically.`,
            repoId: repo.id,
          });
        }
      }
    }
  }

  await recordAudit({
    db,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: `github:${ghUser.login}`,
    service: "github",
    method: "POST",
    path: "/api/github/sync",
    status: 200,
    durationMs: 0,
    outcome: "github_synced",
  });

  return {
    ok: true,
    github_user: ghUser.login,
    orgs_added: orgsAdded,
    repos_added: reposAdded,
    total_repos: ghRepos.length,
  };
}

adminRoutes.get("/github/status", async (c) => {
  const admin = c.get("admin");
  const oauthConfigured = Boolean(c.env.GITHUB_APP_CLIENT_ID && c.env.GITHUB_APP_CLIENT_SECRET);
  const rows = await c.env.DB.prepare(
    "SELECT id, github_login, updated_at, aad_version FROM github_connections WHERE admin_id = ? ORDER BY github_login COLLATE NOCASE",
  ).bind(admin.adminId).all<{ id: string; github_login: string; updated_at: number; aad_version: number }>();
  const connections = (rows.results ?? []).map(({ aad_version, ...row }) => ({
    ...row, legacy: aad_version !== 3,
  }));
  const active = connections.find(row => !row.legacy);

  return c.json({
    oauth_configured: oauthConfigured,
    install_url: c.env.GITHUB_APP_SLUG ? `https://github.com/apps/${encodeURIComponent(c.env.GITHUB_APP_SLUG)}/installations/new` : undefined,
    connected: Boolean(active),
    github_login: active?.github_login ?? null,
    updated_at: active?.updated_at ?? null,
    connections,
  });
});

adminRoutes.get("/github/scopes", async (c) => {
  const admin = c.get("admin");
  const [tree, saved] = await Promise.all([
    c.env.DB.prepare(
      `SELECT o.id AS org_id, o.display_name, o.slug, r.id AS repo_id, r.name AS repo_name
       FROM orgs o LEFT JOIN repos r ON r.org_id = o.id AND r.is_manual = 0
       WHERE o.owner_admin_id = ? AND o.is_folders = 0 ORDER BY o.display_name, r.name`,
    ).bind(admin.adminId).all<{ org_id: string; display_name: string; slug: string; repo_id: string | null; repo_name: string | null }>(),
    c.env.DB.prepare("SELECT scope_key, included FROM github_sync_scope WHERE owner_admin_id = ?")
      .bind(admin.adminId).all<{ scope_key: string; included: number }>(),
  ]);
  const preferences = new Map((saved.results ?? []).map((row) => [row.scope_key, row.included === 1]));
  const includeAll = preferences.get("global:all") ?? true;
  const entries = new Map<string, { key: string; type: "account" | "repository"; org_id: string; repo_id: string | null; label: string; included: boolean; overridden: boolean }>();
  for (const row of tree.results ?? []) {
    const owner = (row.display_name || row.slug).toLowerCase();
    const orgKey = `org:${owner}`;
    const orgPreference = preferences.get(orgKey);
    const orgIncluded = orgPreference ?? includeAll;
    if (!entries.has(orgKey)) entries.set(orgKey, { key: orgKey, type: "account", org_id: row.org_id, repo_id: null, label: row.display_name || row.slug, included: orgIncluded, overridden: orgPreference !== undefined && orgPreference !== includeAll });
    if (row.repo_id && row.repo_name) {
      const repoKey = `repo:${owner}/${row.repo_name.toLowerCase()}`;
      const repoPreference = preferences.get(repoKey);
      entries.set(repoKey, { key: repoKey, type: "repository", org_id: row.org_id, repo_id: row.repo_id, label: row.repo_name, included: repoPreference ?? orgIncluded, overridden: repoPreference !== undefined && repoPreference !== orgIncluded });
    }
  }
  return c.json({ include_all: includeAll, scopes: [...entries.values()] });
});

adminRoutes.put("/github/scopes", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { include_all?: boolean; scopes?: Array<{ key?: string; included?: boolean }> } | null;
  if (!Array.isArray(body?.scopes) || body.scopes.length > 1000) return c.json({ error: "A valid scope selection is required" }, 400);
  const validScopeKey = (key: string) => /^org:[a-z0-9_.-]{1,100}$/.test(key) || /^repo:[a-z0-9_.-]{1,100}\/[a-z0-9_.-]{1,100}$/.test(key);
  if (body.include_all !== undefined && typeof body.include_all !== "boolean") return c.json({ error: "A valid default scope setting is required" }, 400);
  if (body.scopes.some((scope) => typeof scope.key !== "string" || !validScopeKey(scope.key) || typeof scope.included !== "boolean")) {
    return c.json({ error: "One or more account or repository scopes are invalid" }, 400);
  }
  const deduped = new Map(body.scopes.map((scope) => [scope.key!, scope.included! ? 1 : 0]));
  const currentDefault = await c.env.DB.prepare(
    "SELECT included FROM github_sync_scope WHERE owner_admin_id = ? AND scope_key = 'global:all'",
  ).bind(admin.adminId).first<{ included: number }>();
  const includeAll = body.include_all ?? (currentDefault?.included !== 0);
  const now = Math.floor(Date.now() / 1000);
  const statements = [c.env.DB.prepare("DELETE FROM github_sync_scope WHERE owner_admin_id = ?").bind(admin.adminId)];
  statements.push(c.env.DB.prepare("INSERT INTO github_sync_scope (owner_admin_id, scope_key, included, updated_at) VALUES (?, 'global:all', ?, ?)").bind(admin.adminId, includeAll ? 1 : 0, now));
  for (const [key, included] of deduped) {
    statements.push(c.env.DB.prepare("INSERT INTO github_sync_scope (owner_admin_id, scope_key, included, updated_at) VALUES (?, ?, ?, ?)").bind(admin.adminId, key, included, now));
  }
  await c.env.DB.batch(statements);
  return c.json({ ok: true, saved: deduped.size });
});

function resolveGitHubOAuthOrigin(env: Env, reqUrl: string): string {
  if (env.APP_ORIGIN && env.APP_ORIGIN.trim()) {
    try {
      return new URL(env.APP_ORIGIN.trim()).origin;
    } catch {
      // fall through to request origin if APP_ORIGIN is not a valid URL
    }
  }
  return new URL(reqUrl).origin;
}

adminRoutes.get("/github/oauth/start", async (c) => {
  const secFetchSite = (c.req.header("sec-fetch-site") ?? "").trim().toLowerCase();
  if (secFetchSite === "cross-site") {
    return c.text("Cross-site GitHub OAuth start blocked.", 403);
  }
  const admin = c.get("admin");
  const clientId = c.env.GITHUB_APP_CLIENT_ID;
  if (!clientId || !c.env.GITHUB_APP_CLIENT_SECRET) {
    return c.redirect("/?github_error=GitHub+OAuth+is+not+configured+on+the+server");
  }
  const state = crypto.randomUUID();
  const kekVer = activeKekVersion(c.env);
  const kek = await importKekForVersion(c.env, kekVer);
  const exp = Math.floor(Date.now() / 1000) + 600;
  const encState = await encryptWithAad(
    kek,
    JSON.stringify({ adminId: admin.adminId, username: admin.username, nonce: state, exp }),
    "gh_oauth_state",
  );
  const cookieVal = `v${kekVer}.${encState.ivB64}.${encState.ciphertextB64}`;
  const origin = resolveGitHubOAuthOrigin(c.env, c.req.url);
  const isHttps = origin.startsWith("https://") || c.req.url.startsWith("https://");
  const cookie = [
    `nooops_gh_state=${encodeURIComponent(cookieVal)}`,
    "Path=/api/github/oauth",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=600",
    ...(isHttps ? ["Secure"] : []),
  ].join("; ");
  c.header("Set-Cookie", cookie);

  const redirectUri = `${origin}/api/github/oauth/callback`;
  const authUrl = new URL("https://github.com/login/oauth/authorize");
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("state", state);
  if (!c.env.GITHUB_APP_SLUG) {
    authUrl.searchParams.set("scope", "read:org repo");
  }
  return c.redirect(authUrl.toString());
});

adminRoutes.post("/github/oauth/start", async (c) => {
  const admin = c.get("admin");
  const clientId = c.env.GITHUB_APP_CLIENT_ID;
  if (!clientId || !c.env.GITHUB_APP_CLIENT_SECRET) {
    return c.json({ error: "GitHub OAuth is not configured on the server" }, 400);
  }
  const state = crypto.randomUUID();
  const kekVer = activeKekVersion(c.env);
  const kek = await importKekForVersion(c.env, kekVer);
  const exp = Math.floor(Date.now() / 1000) + 600;
  const encState = await encryptWithAad(
    kek,
    JSON.stringify({ adminId: admin.adminId, username: admin.username, nonce: state, exp }),
    "gh_oauth_state",
  );
  const cookieVal = `v${kekVer}.${encState.ivB64}.${encState.ciphertextB64}`;
  const origin = resolveGitHubOAuthOrigin(c.env, c.req.url);
  const isHttps = origin.startsWith("https://") || c.req.url.startsWith("https://");
  const cookie = [
    `nooops_gh_state=${encodeURIComponent(cookieVal)}`,
    "Path=/api/github/oauth",
    "HttpOnly",
    "SameSite=Lax",
    "Max-Age=600",
    ...(isHttps ? ["Secure"] : []),
  ].join("; ");
  c.header("Set-Cookie", cookie);

  const redirectUri = `${origin}/api/github/oauth/callback`;
  const authUrl = new URL("https://github.com/login/oauth/authorize");
  authUrl.searchParams.set("client_id", clientId);
  authUrl.searchParams.set("redirect_uri", redirectUri);
  authUrl.searchParams.set("state", state);
  if (!c.env.GITHUB_APP_SLUG) {
    authUrl.searchParams.set("scope", "read:org repo");
  }
  return c.json({ url: authUrl.toString() });
});

export async function handleGitHubOAuthCallback(c: {
  env: Env;
  req: { url: string; raw: Request; header: (name: string) => string | undefined };
  header: (name: string, value: string) => void;
  redirect: (location: string) => Response;
}): Promise<Response> {
  const ip = clientIp(c.req.raw);
  const url = new URL(c.req.url);
  const code = url.searchParams.get("code") ?? "";
  const state = url.searchParams.get("state") ?? "";
  const ghErr = url.searchParams.get("error_description") ?? url.searchParams.get("error") ?? "";

  const oauthOrigin = resolveGitHubOAuthOrigin(c.env, c.req.url);
  const isHttps = oauthOrigin.startsWith("https://") || c.req.url.startsWith("https://");
  c.header(
    "Set-Cookie",
    `nooops_gh_state=; Path=/api/github/oauth; HttpOnly; SameSite=Lax; Max-Age=0${isHttps ? "; Secure" : ""}`,
  );

  if (ghErr) {
    return c.redirect(`/?github_error=${encodeURIComponent(ghErr)}`);
  }

  const rawCookie = readCookie(c.req.header("cookie"), "nooops_gh_state");
  if (!code || !state || !rawCookie || !rawCookie.includes(".")) {
    return c.redirect("/?github_error=Invalid+or+expired+GitHub+OAuth+state");
  }

  const parts = rawCookie.split(".");
  let stateKekVer: number | undefined;
  let ivB64: string | undefined;
  let ciphertextB64: string | undefined;
  if (parts.length === 3 && /^v\d+$/.test(parts[0]!)) {
    stateKekVer = Number(parts[0]!.slice(1));
    ivB64 = parts[1];
    ciphertextB64 = parts[2];
  } else if (parts.length === 2) {
    stateKekVer = 1;
    ivB64 = parts[0];
    ciphertextB64 = parts[1];
  }
  if (!ivB64 || !ciphertextB64) {
    return c.redirect("/?github_error=Invalid+or+expired+GitHub+OAuth+state");
  }

  let admin: AdminContext;
  try {
    const kek = await importKekForVersion(c.env, stateKekVer);
    const plain = await decryptWithAad(kek, ciphertextB64, ivB64, "gh_oauth_state");
    const parsed = JSON.parse(plain) as { adminId: string; username: string; nonce: string; exp: number };
    if (parsed.nonce !== state || parsed.exp < Math.floor(Date.now() / 1000)) {
      return c.redirect("/?github_error=Invalid+or+expired+GitHub+OAuth+state");
    }
    const activeAdminId = await resolveSessionAdminId(c.env.DB, c.req.header("cookie"));
    if (!activeAdminId || activeAdminId !== parsed.adminId) {
      return c.redirect("/?github_error=Invalid+or+expired+GitHub+OAuth+state");
    }
    admin = { adminId: parsed.adminId, username: parsed.username, sessionId: "", csrfToken: "" };
  } catch {
    return c.redirect("/?github_error=Invalid+or+expired+GitHub+OAuth+state");
  }

  const clientId = c.env.GITHUB_APP_CLIENT_ID;
  const clientSecret = c.env.GITHUB_APP_CLIENT_SECRET;
  if (!clientId || !clientSecret) {
    return c.redirect("/?github_error=GitHub+OAuth+is+not+configured");
  }

  const tokenRes = await fetch("https://github.com/login/oauth/access_token", {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      "User-Agent": "NoOops-Vault/1.0",
    },
    body: JSON.stringify({
      client_id: clientId,
      client_secret: clientSecret,
      code,
      redirect_uri: `${oauthOrigin}/api/github/oauth/callback`,
    }),
  });

  if (!tokenRes.ok) {
    return c.redirect("/?github_error=Failed+to+exchange+GitHub+OAuth+code");
  }
  const tokenJson = (await tokenRes.json().catch(() => ({}))) as {
    access_token?: string;
    error_description?: string;
    error?: string;
  };
  if (!tokenJson.access_token) {
    return c.redirect(
      `/?github_error=${encodeURIComponent(tokenJson.error_description ?? tokenJson.error ?? "No access token returned")}`,
    );
  }

  const syncRes = await syncGitHubWithToken(c.env.DB, admin, ip, tokenJson.access_token, true);
  if (!syncRes.ok) {
    return c.redirect(`/?github_error=${encodeURIComponent(syncRes.error)}`);
  }

  const kekVer = activeKekVersion(c.env);
  const kek = await importKekForVersion(c.env, kekVer);
  const existing = await c.env.DB.prepare(
    "SELECT id FROM github_connections WHERE admin_id = ? AND github_login = ? COLLATE NOCASE",
  ).bind(admin.adminId, syncRes.github_user).first<{ id: string }>();
  const connectionId = existing?.id ?? crypto.randomUUID();
  const enc = await encryptWithAad(kek, tokenJson.access_token, `github_app|${admin.adminId}|${connectionId}`);
  const nowSec = Math.floor(Date.now() / 1000);
  await c.env.DB.prepare(
    `INSERT INTO github_connections (id, admin_id, github_login, token_enc, token_iv, kek_version, aad_version, updated_at)
     VALUES (?, ?, ?, ?, ?, ?, 3, ?)
     ON CONFLICT(admin_id, github_login COLLATE NOCASE) DO UPDATE SET
       token_enc = excluded.token_enc,
       token_iv = excluded.token_iv,
       kek_version = excluded.kek_version,
       aad_version = 3,
       updated_at = excluded.updated_at`,
  )
    .bind(
      connectionId,
      admin.adminId,
      syncRes.github_user,
      enc.ciphertextB64,
      enc.ivB64,
      kekVer,
      nowSec,
    )
    .run();

  return c.redirect(
    `/?github=connected&orgs_added=${syncRes.orgs_added}&repos_added=${syncRes.repos_added}`,
  );
}

adminRoutes.delete("/github/oauth", async (c) => {
  const admin = c.get("admin");
  const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
  const totpCode = (
    body?.totp_code ??
    c.req.header("X-TOTP-Code") ??
    c.req.query("totp_code") ??
    ""
  ).trim();
  if (!totpCode) {
    return c.json({ error: "Fresh 6-digit authenticator code required to disconnect GitHub" }, 400);
  }
  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, totpCode, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const connectionId = c.req.query("connection_id");
  if (connectionId) {
    await c.env.DB.prepare("DELETE FROM github_connections WHERE admin_id = ? AND id = ?").bind(admin.adminId, connectionId).run();
  } else {
    await c.env.DB.prepare("DELETE FROM github_connections WHERE admin_id = ?").bind(admin.adminId).run();
  }
  return c.json({ ok: true });
});

adminRoutes.post("/github/sync", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    token?: string;
    connection_id?: string;
    sync_all?: boolean;
    totp_code?: string;
  } | null;
  const token = body?.token?.trim() ?? "";

  if (!token) {
    const query = body?.connection_id
      ? c.env.DB.prepare("SELECT id, github_login, token_enc, token_iv, kek_version, aad_version FROM github_connections WHERE admin_id = ? AND id = ?").bind(admin.adminId, body.connection_id)
      : c.env.DB.prepare("SELECT id, github_login, token_enc, token_iv, kek_version, aad_version FROM github_connections WHERE admin_id = ? AND aad_version = 3 ORDER BY github_login COLLATE NOCASE").bind(admin.adminId);
    const rows = body?.connection_id
      ? [await query.first<{ id: string; github_login: string; token_enc: string; token_iv: string; kek_version: number | null; aad_version: number }>()].filter((row): row is NonNullable<typeof row> => Boolean(row))
      : (await query.all<{ id: string; github_login: string; token_enc: string; token_iv: string; kek_version: number | null; aad_version: number }>()).results ?? [];
    if (rows.length === 0) {
      return c.json(
        { error: "No GitHub account connected. Connect GitHub via OAuth or paste a Personal Access Token." },
        400,
      );
    }
    const results: Array<GitHubSyncResult> = [];
    for (const conn of rows) {
      if (conn.aad_version !== 3) {
        results.push({ ok: false, status: 401, error: "Reconnect via GitHub App and revoke the old OAuth grant." });
        continue;
      }
      const connKek = await importKekForVersion(c.env, conn.kek_version ?? 1);
      const aad = `github_app|${admin.adminId}|${conn.id}`;
      const accountToken = await decryptWithAad(connKek, conn.token_enc, conn.token_iv, aad);
      results.push(await syncGitHubWithToken(c.env.DB, admin, ip, accountToken, true));
    }
    const failed = results.filter((result) => !result.ok);
    if (body?.connection_id && failed.length) {
      const result = failed[0] as Extract<GitHubSyncResult, { ok: false }>;
      return c.json({ error: result.error }, result.status);
    }
    const synced = results.filter((result): result is Extract<GitHubSyncResult, { ok: true }> => result.ok);
    return c.json({
      ok: failed.length === 0,
      results: results.map((result, index) => ({
        github_user: result.ok ? result.github_user : rows[index]?.github_login ?? "Unknown account",
        ok: result.ok,
        ...(result.ok ? { orgs_added: result.orgs_added, repos_added: result.repos_added, total_repos: result.total_repos } : { error: result.error }),
      })),
      github_user: synced.map((result) => result.github_user).join(", "),
      orgs_added: synced.reduce((sum, result) => sum + result.orgs_added, 0),
      repos_added: synced.reduce((sum, result) => sum + result.repos_added, 0),
      total_repos: synced.reduce((sum, result) => sum + result.total_repos, 0),
    });
  } else if (token.length < 10) {
    return c.json({ error: "Please paste a valid GitHub Personal Access Token" }, 400);
  }

  const totpCode = (body?.totp_code ?? c.req.header("X-TOTP-Code") ?? "").trim();
  if (!totpCode) {
    return c.json({ error: "Fresh 6-digit authenticator code required to sync with a Personal Access Token" }, 400);
  }
  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, totpCode, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const syncRes = await syncGitHubWithToken(c.env.DB, admin, ip, token);
  if (!syncRes.ok) {
    return c.json({ error: syncRes.error }, syncRes.status);
  }
  return c.json(syncRes);
});

// ── SSH Knock: Hosts & Keys Management ───────────────────────────────────────

function parseAllowedSshUsersInput(raw: unknown): { ok: true; users: string[] } | { ok: false; error: string } {
  if (!Array.isArray(raw) || raw.length === 0) {
    return { ok: false, error: "Provide at least one allowed Linux username" };
  }
  if (raw.length > MAX_LIST_ENTRIES) {
    return { ok: false, error: `At most ${MAX_LIST_ENTRIES} allowed Linux usernames are permitted` };
  }
  const users: string[] = [];
  const seenLower = new Set<string>();
  for (const item of raw) {
    if (typeof item !== "string") return { ok: false, error: "Allowed users must be strings" };
    const u = item.trim();
    if (!u) continue;
    if (!isValidLinuxUser(u)) {
      return { ok: false, error: `Invalid Linux username "${u}" (root is never allowed)` };
    }
    const lower = u.toLowerCase();
    if (!seenLower.has(lower)) {
      seenLower.add(lower);
      users.push(u);
    }
  }
  if (users.length === 0) {
    return { ok: false, error: "Provide at least one allowed Linux username" };
  }
  return { ok: true, users };
}

adminRoutes.get("/ssh-hosts", async (c) => {
  const admin = c.get("admin");
  const rows = await c.env.DB.prepare(
    `SELECT id, slug, hostname, port, host_pubkey, allowed_users_json, last_synced_at, locked_at, created_at
     FROM ssh_hosts WHERE owner_admin_id = ? ORDER BY slug ASC`,
  )
    .bind(admin.adminId)
    .all<{
      id: string;
      slug: string;
      hostname: string;
      port: number;
      host_pubkey: string;
      allowed_users_json: string;
      last_synced_at: number | null;
      locked_at: number | null;
      created_at: number;
    }>();

  const hosts = (rows.results ?? []).map((r) => {
    let allowedUsers: string[] = [];
    try {
      const p = JSON.parse(r.allowed_users_json) as unknown;
      if (Array.isArray(p)) allowedUsers = p.filter((u): u is string => typeof u === "string");
    } catch {
      allowedUsers = [];
    }
    return {
      id: r.id,
      slug: r.slug,
      hostname: r.hostname,
      port: r.port,
      host_pubkey: r.host_pubkey,
      allowed_users: allowedUsers,
      last_synced_at: r.last_synced_at,
      locked_at: r.locked_at,
      created_at: r.created_at,
    };
  });
  return c.json({ hosts });
});

adminRoutes.post("/ssh-hosts", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const body = (await c.req.json().catch(() => null)) as {
    slug?: string;
    hostname?: string;
    port?: number;
    host_pubkey?: string;
    allowed_users?: string[];
    totp_code?: string;
  } | null;

  const slug = (body?.slug ?? "").trim().toLowerCase();
  const hostname = (body?.hostname ?? "").trim();
  if (body?.port !== undefined && !isValidSshPort(body.port)) {
    return c.json({ error: "Port must be an integer between 1 and 65535" }, 400);
  }
  const port = body?.port ?? 22;
  if (!isValidSshHostSlug(slug)) {
    return c.json({ error: "Host slug must be 1-40 lowercase letters, digits, '-' or '_'" }, 400);
  }
  if (!isValidSshHostname(hostname)) {
    return c.json({ error: "Invalid hostname" }, 400);
  }
  const parsedPubkey = parseOpenSshPublicKey(body?.host_pubkey ?? "");
  if (!parsedPubkey) {
    return c.json({ error: "Valid OpenSSH host public key required (e.g. from /etc/ssh/ssh_host_ed25519_key.pub)" }, 400);
  }
  const parsedUsers = parseAllowedSshUsersInput(body?.allowed_users);
  if (!parsedUsers.ok) return c.json({ error: parsedUsers.error }, 400);

  if (!body?.totp_code) {
    return c.json({ error: "Fresh 6-digit authenticator code required to register an SSH host" }, 400);
  }
  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const existing = await c.env.DB.prepare(
    "SELECT id FROM ssh_hosts WHERE owner_admin_id = ? AND slug = ?",
  )
    .bind(admin.adminId, slug)
    .first();
  if (existing) {
    return c.json({ error: `SSH host "${slug}" already exists` }, 409);
  }

  const id = crypto.randomUUID();
  const hostToken = generateToken("nooops_host_", 32);
  const hostTokenHash = await sha256Hex(hostToken);
  const nowSec = Math.floor(Date.now() / 1000);

  await c.env.DB.prepare(
    `INSERT INTO ssh_hosts
      (id, owner_admin_id, slug, hostname, port, host_pubkey, allowed_users_json, host_token_hash, last_synced_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
  )
    .bind(
      id,
      admin.adminId,
      slug,
      hostname,
      port,
      parsedPubkey.normalized,
      JSON.stringify(parsedUsers.users),
      hostTokenHash,
      nowSec,
    )
    .run();

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: `ssh:${slug}`,
    service: "ssh",
    method: "POST",
    path: "/api/ssh-hosts",
    status: 201,
    durationMs: 0,
    outcome: "ssh_host_registered",
  });

  return c.json(
    {
      host: {
        id,
        slug,
        hostname,
        port,
        host_pubkey: parsedPubkey.normalized,
        allowed_users: parsedUsers.users,
        last_synced_at: null,
        locked_at: null,
        created_at: nowSec,
      },
      host_token: hostToken,
    },
    201,
  );
});

adminRoutes.post("/ssh-hosts/:id/rotate-token", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const hostId = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;

  if (!body?.totp_code) {
    return c.json({ error: "Fresh 6-digit authenticator code required to rotate a host token" }, 400);
  }
  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const hostToken = generateToken("nooops_host_", 32);
  const hostTokenHash = await sha256Hex(hostToken);
  const res = await c.env.DB.prepare(
    "UPDATE ssh_hosts SET host_token_hash = ? WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(hostTokenHash, hostId, admin.adminId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) {
    return c.json({ error: "SSH host not found" }, 404);
  }

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: `ssh:${hostId}`,
    service: "ssh",
    method: "POST",
    path: `/api/ssh-hosts/${hostId}/rotate-token`,
    status: 200,
    durationMs: 0,
    outcome: "ssh_host_token_rotated",
  });
  return c.json({ ok: true, host_token: hostToken });
});

adminRoutes.patch("/ssh-hosts/:id", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const hostId = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as {
    slug?: string;
    hostname?: string;
    port?: number;
    allowed_users?: string[];
    totp_code?: string;
  } | null;

  if (!body?.totp_code) {
    return c.json({ error: "Fresh 6-digit authenticator code required to update an SSH host" }, 400);
  }
  const slug = (body.slug ?? "").trim().toLowerCase();
  const hostname = (body.hostname ?? "").trim();
  if (body.port !== undefined && !isValidSshPort(body.port)) {
    return c.json({ error: "Port must be an integer between 1 and 65535" }, 400);
  }
  if (!isValidSshHostSlug(slug)) {
    return c.json({ error: "Host alias must be 1-40 lowercase letters, digits, hyphens, or underscores" }, 400);
  }
  if (!isValidSshHostname(hostname)) {
    return c.json({ error: "Valid hostname or IP address is required" }, 400);
  }
  const parsedUsers = parseAllowedSshUsersInput(body.allowed_users);
  if (!parsedUsers.ok) {
    return c.json({ error: parsedUsers.error }, 400);
  }

  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const existingHost = await c.env.DB.prepare(
    "SELECT id, port FROM ssh_hosts WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(hostId, admin.adminId)
    .first<{ id: string; port: number }>();
  if (!existingHost) {
    return c.json({ error: "SSH host not found" }, 404);
  }
  const port = body.port === undefined ? existingHost.port : body.port;

  try {
    const res = await c.env.DB.prepare(
      `UPDATE ssh_hosts
       SET slug = ?, hostname = ?, port = ?, allowed_users_json = ?
       WHERE id = ? AND owner_admin_id = ?`,
    )
      .bind(slug, hostname, port, JSON.stringify(parsedUsers.users), hostId, admin.adminId)
      .run();
    if ((res.meta?.changes ?? 0) === 0) {
      return c.json({ error: "SSH host not found" }, 404);
    }
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    if (/UNIQUE/i.test(msg)) {
      return c.json({ error: `Host alias "${slug}" already exists` }, 409);
    }
    throw err;
  }

  const nowSec = Math.floor(Date.now() / 1000);
  const userPlaceholders = parsedUsers.users.map(() => "?").join(", ");
  await c.env.DB.prepare(
    `UPDATE ssh_keys
     SET revoked_at = ?
     WHERE host_id = ?
       AND owner_admin_id = ?
       AND revoked_at IS NULL
       AND linux_user NOT IN (${userPlaceholders})`,
  )
    .bind(nowSec, hostId, admin.adminId, ...parsedUsers.users)
    .run();

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: `ssh:${slug}`,
    service: "ssh",
    method: "PATCH",
    path: `/api/ssh-hosts/${hostId}`,
    status: 200,
    durationMs: 0,
    outcome: "ssh_host_updated",
  });
  return c.json({ ok: true });
});

adminRoutes.post("/ssh-hosts/:id/lock", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const hostId = c.req.param("id");
  const nowSec = Math.floor(Date.now() / 1000);
  const res = await c.env.DB.prepare(
    "UPDATE ssh_hosts SET locked_at = ? WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(nowSec, hostId, admin.adminId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) {
    return c.json({ error: "SSH host not found" }, 404);
  }
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: `ssh:${hostId}`,
    service: "ssh",
    method: "POST",
    path: `/api/ssh-hosts/${hostId}/lock`,
    status: 200,
    durationMs: 0,
    outcome: "ssh_host_locked",
  });
  return c.json({ ok: true, locked_at: nowSec });
});

adminRoutes.post("/ssh-hosts/:id/unlock", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const hostId = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
  if (!body?.totp_code) {
    return c.json({ error: "Fresh 6-digit authenticator code required to unlock an SSH host" }, 400);
  }
  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const res = await c.env.DB.prepare(
    "UPDATE ssh_hosts SET locked_at = NULL WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(hostId, admin.adminId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) {
    return c.json({ error: "SSH host not found" }, 404);
  }
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: `ssh:${hostId}`,
    service: "ssh",
    method: "POST",
    path: `/api/ssh-hosts/${hostId}/unlock`,
    status: 200,
    durationMs: 0,
    outcome: "ssh_host_unlocked",
  });
  return c.json({ ok: true, locked_at: null });
});

adminRoutes.delete("/ssh-hosts/:id", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const hostId = c.req.param("id");
  const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;

  if (!body?.totp_code) {
    return c.json({ error: "Fresh 6-digit authenticator code required to delete an SSH host" }, 400);
  }
  const kek = await importKekForVersion(c.env);
  const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
    env: c.env,
  });
  if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

  const res = await c.env.DB.prepare("DELETE FROM ssh_hosts WHERE id = ? AND owner_admin_id = ?")
    .bind(hostId, admin.adminId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) {
    return c.json({ error: "SSH host not found" }, 404);
  }
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: `ssh:${hostId}`,
    service: "ssh",
    method: "DELETE",
    path: `/api/ssh-hosts/${hostId}`,
    status: 200,
    durationMs: 0,
    outcome: "ssh_host_deleted",
  });
  return c.json({ ok: true });
});

adminRoutes.get("/ssh-keys", async (c) => {
  const admin = c.get("admin");
  const rows = await c.env.DB.prepare(
    `SELECT k.id, k.host_id, h.slug AS host_slug, h.hostname, k.device_id, k.device_name,
            k.linux_user, k.public_key, k.fingerprint, k.expires_at, k.revoked_at, k.created_at
     FROM ssh_keys k
     JOIN ssh_hosts h ON h.id = k.host_id
     WHERE k.owner_admin_id = ?
     ORDER BY k.created_at DESC
     LIMIT 200`,
  )
    .bind(admin.adminId)
    .all();
  return c.json({ keys: rows.results ?? [] });
});

adminRoutes.delete("/ssh-keys/:id", async (c) => {
  const admin = c.get("admin");
  const ip = clientIp(c.req.raw);
  const keyId = c.req.param("id");
  const nowSec = Math.floor(Date.now() / 1000);
  const res = await c.env.DB.prepare(
    "UPDATE ssh_keys SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(nowSec, keyId, admin.adminId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) {
    return c.json({ error: "SSH key not found" }, 404);
  }
  await recordAudit({
    db: c.env.DB,
    ownerAdminId: admin.adminId,
    actorType: "admin",
    actorId: admin.adminId,
    ip,
    scope: `ssh:${keyId}`,
    service: "ssh",
    method: "DELETE",
    path: `/api/ssh-keys/${keyId}`,
    status: 200,
    durationMs: 0,
    outcome: "ssh_key_revoked",
  });
  return c.json({ ok: true });
});
