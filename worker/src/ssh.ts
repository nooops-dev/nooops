import { Hono } from "hono";
import {
  isValidLinuxUser,
  isValidSshHostname,
  isValidSshHostSlug,
  isValidSshPort,
  parseOpenSshPublicKey,
  sanitizeSingleLineText,
  sshPublicKeyFingerprint,
} from "@nooops/shared";
import type { Env } from "./env.js";
import { generateToken, sha256Hex } from "./crypto.js";
import { checkIpRateLimit, notSuspended } from "./auth.js";
import { clientIp, generateConfirmationPhrase, generateUserCode } from "./device.js";
import { notifyApproverSsh } from "./approvers.js";

export const sshRoutes = new Hono<{ Bindings: Env }>();

sshRoutes.use("*", async (c, next) => {
  await next();
  c.header("Cache-Control", "private, no-store");
});

function normalizeAppOrigin(origin: string | undefined): string {
  if (typeof origin === "string" && origin.trim()) {
    try {
      const parsed = new URL(origin.trim());
      if (parsed.protocol === "https:" || parsed.protocol === "http:") {
        return parsed.origin;
      }
    } catch {
      // fall through to default
    }
  }
  return "https://app.nooops.dev";
}

function safeKeyComment(raw: string): string {
  return sanitizeSingleLineText(raw).replace(/[^A-Za-z0-9._@-]/g, "_").slice(0, 64) || "device";
}

function parseAllowedUsers(json: string): string[] {
  try {
    const parsed = JSON.parse(json) as unknown;
    if (!Array.isArray(parsed)) return [];
    const out: string[] = [];
    const seen = new Set<string>();
    for (const u of parsed) {
      if (typeof u !== "string" || !isValidLinuxUser(u)) continue;
      const lower = u.toLowerCase();
      if (!seen.has(lower)) {
        seen.add(lower);
        out.push(u);
      }
    }
    return out;
  } catch {
    return [];
  }
}

function runInBackground(c: unknown, promise: Promise<unknown>): void {
  const safe = promise.catch(() => {});
  try {
    const ctx = (c as { executionCtx?: { waitUntil?: (p: Promise<unknown>) => void } }).executionCtx;
    if (ctx && typeof ctx.waitUntil === "function") {
      ctx.waitUntil(safe);
      return;
    }
  } catch {
    // Hono throws when executionCtx is accessed outside Cloudflare Workers (Node self-host / tests)
  }
  void safe;
}

async function resolveTargetAdminId(
  env: Env,
  authHeader: string | undefined,
  nowSec: number,
): Promise<string | null> {
  const auth = (authHeader ?? "").trim();
  const devMatch = /^Bearer\s+(nooops_dev_[A-Za-z0-9_-]{16,128})$/i.exec(auth);
  if (devMatch) {
    const tokenHash = await sha256Hex(devMatch[1]!);
    const dev = await env.DB.prepare(
      `SELECT owner_admin_id
       FROM devices
       WHERE token_hash = ?
         AND revoked_at IS NULL
         AND (expires_at IS NULL OR expires_at > ?) ${notSuspended("owner_admin_id")}`,
    )
      .bind(tokenHash, nowSec)
      .first<{ owner_admin_id: string | null }>();
    if (dev?.owner_admin_id) {
      return dev.owner_admin_id;
    }
  }

  if (env?.REGISTRATION_MODE === "single") {
    const admins = await env.DB.prepare("SELECT id FROM admins WHERE suspended_at IS NULL LIMIT 2").all<{ id: string }>();
    if ((admins.results?.length ?? 0) === 1) {
      return admins.results![0]!.id;
    }
  }

  return null;
}

/**
 * Unauthenticated client initiates an SSH knock (IP-rate-limited).
 * Only the OpenSSH public key is sent; private keys never leave the client device.
 */
sshRoutes.post("/knock/start", async (c) => {
  const ip = clientIp(c.req.raw);
  const rl = await checkIpRateLimit(c.env.DB, "ssh-knock-start", ip, 20, 900);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many SSH knock requests. Please try again later." }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as {
    public_key?: string;
    device_name?: string;
    host_hint?: string;
    linux_user?: string;
    os?: string;
  } | null;

  const parsedKey = parseOpenSshPublicKey(body?.public_key ?? "");
  if (!parsedKey) {
    return c.json({ error: "Valid OpenSSH public key required (ssh-ed25519, ecdsa-sha2-*, or ssh-rsa)" }, 400);
  }

  const rawUser = typeof body?.linux_user === "string" ? body.linux_user.trim() : "";
  if (rawUser && !isValidLinuxUser(rawUser)) {
    return c.json({ error: "Invalid Linux username (root is not allowed)" }, 400);
  }

  const deviceName =
    sanitizeSingleLineText(typeof body?.device_name === "string" ? body.device_name : "")
      .trim()
      .slice(0, 80) || "new-device";
  const hostHint =
    sanitizeSingleLineText(typeof body?.host_hint === "string" ? body.host_hint : "")
      .trim()
      .toLowerCase()
      .slice(0, 80) || null;
  const deviceOs = sanitizeSingleLineText(typeof body?.os === "string" ? body.os : "")
    .trim()
    .slice(0, 64);

  const fingerprint = await sshPublicKeyFingerprint(parsedKey.keyBase64);
  const nowSec = Math.floor(Date.now() / 1000);
  await c.env.DB.prepare("DELETE FROM device_requests WHERE expires_at < ?").bind(nowSec).run();

  const targetAdminId = await resolveTargetAdminId(c.env, c.req.header("authorization"), nowSec);

  const id = crypto.randomUUID();
  const userCode = generateUserCode();
  const deviceCode = generateToken("nsk_", 32);
  const deviceCodeHash = await sha256Hex(deviceCode);
  const phrase = generateConfirmationPhrase();
  const ua = sanitizeSingleLineText(c.req.header("user-agent") ?? "unknown").trim().slice(0, 200) || "unknown";
  const expiresAt = nowSec + 300;

  await c.env.DB.prepare(
    `INSERT INTO device_requests
      (id, user_code, device_code_hash, confirmation_phrase, ip, user_agent, os, status,
       kind, target_admin_id, ssh_host_hint, ssh_linux_user, ssh_public_key, ssh_fingerprint, ssh_device_name,
       expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 'ssh', ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      id,
      userCode,
      deviceCodeHash,
      phrase,
      ip,
      ua,
      deviceOs,
      targetAdminId,
      hostHint,
      rawUser || null,
      parsedKey.normalized,
      fingerprint,
      deviceName,
      expiresAt,
      nowSec,
    )
    .run();

  const origin = normalizeAppOrigin(c.env.APP_ORIGIN);

  if (targetAdminId) {
    runInBackground(
      c,
      notifyApproverSsh(c.env, targetAdminId, {
        title: hostHint ? `SSH Knock: ${deviceName} -> ${hostHint}` : `SSH Knock: ${deviceName}`,
        body: `Code ${userCode} · Phrase: ${phrase} · Tap to approve`,
        url: `/approve?code=${userCode}`,
        tag: "nooops-ssh-knock",
      }),
    );
  }

  return c.json({
    user_code: userCode,
    device_code: deviceCode,
    confirmation_phrase: phrase,
    verification_uri: `${origin}/approve`,
    verification_uri_complete: `${origin}/approve?code=${encodeURIComponent(userCode)}`,
    fingerprint,
    expires_in: 300,
    interval: 5,
  });
});

/**
 * Client polls until the owner approves or denies the SSH knock on /approve.
 */
sshRoutes.post("/knock/poll", async (c) => {
  const ip = clientIp(c.req.raw);
  const rl = await checkIpRateLimit(c.env.DB, "ssh-knock-poll", ip, 120, 900);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ status: "slow_down", error: "Too many poll requests" }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as { device_code?: string } | null;
  const deviceCode = typeof body?.device_code === "string" ? body.device_code.trim() : "";
  if (!deviceCode) {
    return c.json({ error: "device_code required" }, 400);
  }

  const hash = await sha256Hex(deviceCode);
  const row = await c.env.DB.prepare(
    `SELECT id, status, expires_at, last_polled_at, ttl_seconds, approved_by_admin_id, approved_at,
            ssh_host_id, ssh_linux_user, ssh_public_key, ssh_fingerprint, ssh_device_name
     FROM device_requests
     WHERE device_code_hash = ? AND kind = 'ssh'`,
  )
    .bind(hash)
    .first<{
      id: string;
      status: string;
      expires_at: number;
      last_polled_at: number;
      ttl_seconds: number | null;
      approved_by_admin_id: string | null;
      approved_at: number | null;
      ssh_host_id: string | null;
      ssh_linux_user: string | null;
      ssh_public_key: string | null;
      ssh_fingerprint: string | null;
      ssh_device_name: string | null;
    }>();

  const nowSec = Math.floor(Date.now() / 1000);
  if (!row) {
    return c.json({ status: "expired", error: "Unknown or expired knock request" }, 404);
  }
  if (row.expires_at < nowSec) {
    return c.json({ status: "expired" }, 410);
  }
  if (row.status === "denied") {
    return c.json({ status: "denied" }, 403);
  }
  if (row.status === "consumed") {
    return c.json({ status: "expired", error: "Request already consumed" }, 410);
  }
  if (row.status === "pending") {
    if (nowSec - row.last_polled_at < 4) {
      return c.json({ status: "slow_down" }, 429);
    }
    await c.env.DB.prepare("UPDATE device_requests SET last_polled_at = ? WHERE id = ?")
      .bind(nowSec, row.id)
      .run();
    return c.json({ status: "pending" }, 202);
  }

  if (row.status === "approved") {
    if (!row.approved_by_admin_id || !row.ssh_host_id || !row.ssh_linux_user || !row.ssh_public_key || !row.ssh_fingerprint) {
      return c.json({ status: "expired", error: "Incomplete approval state" }, 500);
    }

    // Reject approved requests whose owning admin has since been suspended.
    const ownerActive = await c.env.DB.prepare(
      "SELECT 1 AS ok FROM admins WHERE id = ? AND suspended_at IS NULL",
    )
      .bind(row.approved_by_admin_id)
      .first<{ ok: number }>();
    if (!ownerActive) {
      return c.json({ status: "denied", error: "account_suspended" }, 403);
    }

    // Validate target host, lock state, allowed user, and TTL BEFORE consuming the approved request.
    const host = await c.env.DB.prepare(
      "SELECT id, slug, hostname, port, host_pubkey, allowed_users_json, locked_at FROM ssh_hosts WHERE id = ? AND owner_admin_id = ?",
    )
      .bind(row.ssh_host_id, row.approved_by_admin_id)
      .first<{
        id: string;
        slug: string;
        hostname: string;
        port: number;
        host_pubkey: string;
        allowed_users_json: string;
        locked_at: number | null;
      }>();
    if (!host) {
      return c.json({ status: "expired", error: "Target SSH host no longer exists" }, 404);
    }
    if (host.locked_at !== null) {
      return c.json({ status: "denied", error: "Target SSH host is currently locked" }, 403);
    }
    const allowedUsers = parseAllowedUsers(host.allowed_users_json);
    if (!isValidLinuxUser(row.ssh_linux_user) || !allowedUsers.includes(row.ssh_linux_user)) {
      return c.json({ status: "denied", error: "Approved Linux user is not permitted on this host" }, 403);
    }

    const expiresAt = row.ttl_seconds ? (row.approved_at ?? nowSec) + row.ttl_seconds : null;
    if (expiresAt !== null && expiresAt <= nowSec) {
      return c.json({ status: "expired" }, 410);
    }

    const keyId = crypto.randomUUID();
    const cleanDeviceName = sanitizeSingleLineText(row.ssh_device_name || "device").trim().slice(0, 80) || "device";

    const batchRes = await c.env.DB.batch([
      c.env.DB.prepare(
        "UPDATE device_requests SET status = 'consumed', device_id = ? WHERE id = ? AND status = 'approved' AND kind = 'ssh' AND expires_at >= ?",
      ).bind(keyId, row.id, nowSec),
      c.env.DB.prepare(
        `INSERT INTO ssh_keys
          (id, owner_admin_id, host_id, device_id, device_name, linux_user, public_key, fingerprint, expires_at, revoked_at, created_at)
         SELECT ?, ?, ?, NULL, ?, ?, ?, ?, ?, NULL, ?
         FROM device_requests
         WHERE id = ? AND status = 'consumed' AND device_id = ?`,
      ).bind(
        keyId,
        row.approved_by_admin_id,
        host.id,
        cleanDeviceName,
        row.ssh_linux_user,
        row.ssh_public_key,
        row.ssh_fingerprint,
        expiresAt,
        nowSec,
        row.id,
        keyId,
      ),
    ]);

    if ((batchRes[0]?.meta?.changes ?? 0) !== 1 || (batchRes[1]?.meta?.changes ?? 0) !== 1) {
      return c.json({ status: "expired", error: "Request already consumed or expired" }, 410);
    }

    return c.json({
      status: "approved",
      host: {
        slug: host.slug,
        hostname: host.hostname,
        port: host.port,
        host_pubkey: host.host_pubkey,
      },
      linux_user: row.ssh_linux_user,
      expires_at: expiresAt,
    });
  }

  return c.json({ status: "expired" }, 410);
});

/**
 * Host-side authorized_keys sync endpoint.
 * Authenticated strictly via dedicated `Bearer nooops_host_...` token (zero vault secret access).
 */
sshRoutes.get("/host/authorized-keys", async (c) => {
  const auth = c.req.header("authorization") ?? "";
  const match = /^Bearer\s+(nooops_host_[A-Za-z0-9_-]{16,128})$/i.exec(auth.trim());
  if (!match) {
    return c.json({ error: "Valid host bearer token required" }, 401);
  }
  const tokenHash = await sha256Hex(match[1]!);
  const host = await c.env.DB.prepare(
    // A suspended owner's servers get an empty list, like a locked server, so old keys are taken away.
    `SELECT id, owner_admin_id, slug, allowed_users_json, last_synced_at,
            COALESCE(locked_at, (SELECT suspended_at FROM admins WHERE id = owner_admin_id)) AS locked_at
     FROM ssh_hosts WHERE host_token_hash = ?`,
  )
    .bind(tokenHash)
    .first<{
      id: string;
      owner_admin_id: string;
      slug: string;
      allowed_users_json: string;
      locked_at: number | null;
      last_synced_at: number | null;
    }>();

  if (!host) {
    return c.json({ error: "Invalid host token" }, 401);
  }

  const nowSec = Math.floor(Date.now() / 1000);
  if (host.last_synced_at === null || nowSec - host.last_synced_at >= 15) {
    await c.env.DB.prepare("UPDATE ssh_hosts SET last_synced_at = ? WHERE id = ?")
      .bind(nowSec, host.id)
      .run();
  }

  const allowedUsers = parseAllowedUsers(host.allowed_users_json);
  const requestedUser = (c.req.query("user") ?? "").trim();
  const isLocked = host.locked_at !== null;

  const formatSshExpiry = (exp: number | null): string => {
    if (exp === null || !Number.isFinite(exp)) return "";
    const d = new Date(exp * 1000);
    const pad = (n: number) => String(n).padStart(2, "0");
    return `${d.getUTCFullYear()}${pad(d.getUTCMonth() + 1)}${pad(d.getUTCDate())}${pad(d.getUTCHours())}${pad(d.getUTCMinutes())}${pad(d.getUTCSeconds())}Z`;
  };
  const formatAuthorizedKeyLine = (r: { public_key: string; device_name: string; expires_at: number | null }) => {
    const expOpt = r.expires_at !== null ? `expiry-time="${formatSshExpiry(r.expires_at)}" ` : "";
    return `${expOpt}${r.public_key} nooops:${safeKeyComment(r.device_name)}`;
  };

  if (requestedUser) {
    if (!isValidLinuxUser(requestedUser) || !allowedUsers.includes(requestedUser)) {
      return c.text("", 403);
    }
    if (isLocked) {
      return c.text("");
    }
    const rows = await c.env.DB.prepare(
      `SELECT public_key, device_name, expires_at
       FROM ssh_keys
       WHERE host_id = ? AND linux_user = ?
         AND revoked_at IS NULL
         AND (expires_at IS NULL OR expires_at > ?)
       ORDER BY created_at ASC`,
    )
      .bind(host.id, requestedUser, nowSec)
      .all<{ public_key: string; device_name: string; expires_at: number | null }>();

    const lines = (rows.results ?? []).map(formatAuthorizedKeyLine);
    return c.text(lines.length > 0 ? `${lines.join("\n")}\n` : "");
  }

  const users: Record<string, string[]> = {};
  for (const u of allowedUsers) users[u] = [];

  if (!isLocked) {
    const rows = await c.env.DB.prepare(
      `SELECT linux_user, public_key, device_name, expires_at
       FROM ssh_keys
       WHERE host_id = ?
         AND revoked_at IS NULL
         AND (expires_at IS NULL OR expires_at > ?)
       ORDER BY created_at ASC`,
    )
      .bind(host.id, nowSec)
      .all<{ linux_user: string; public_key: string; device_name: string; expires_at: number | null }>();

    for (const r of rows.results ?? []) {
      if (!isValidLinuxUser(r.linux_user) || !allowedUsers.includes(r.linux_user)) continue;
      users[r.linux_user]!.push(formatAuthorizedKeyLine(r));
    }
  }

  return c.json({
    host: host.slug,
    locked: isLocked,
    users,
    synced_at: nowSec,
  });
});

/**
 * 1-command server auto-enrollment: server sends its own host pubkey & metadata,
 * owner reviews/edits/approves on /approve with 2FA, and server receives its host token.
 */
sshRoutes.post("/host/enroll/start", async (c) => {
  const ip = clientIp(c.req.raw);
  const rl = await checkIpRateLimit(c.env.DB, "ssh-host-enroll-start", ip, 15, 900);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ error: "Too many host enrollment requests. Please try again later." }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as {
    slug?: string;
    hostname?: string;
    port?: number;
    host_pubkey?: string;
    allowed_users?: string[];
    os?: string;
  } | null;

  const parsedPubkey = parseOpenSshPublicKey(body?.host_pubkey ?? "");
  if (!parsedPubkey) {
    return c.json({ error: "Valid server OpenSSH host public key required" }, 400);
  }

  const rawSlug =
    sanitizeSingleLineText(typeof body?.slug === "string" ? body.slug : "")
      .trim()
      .toLowerCase()
      .replace(/[^a-z0-9_-]/g, "-")
      .replace(/^-+|-+$/g, "")
      .slice(0, 40) || "server";
  const slug = isValidSshHostSlug(rawSlug) ? rawSlug : "server";

  const rawHostname = sanitizeSingleLineText(typeof body?.hostname === "string" ? body.hostname : "").trim();
  const hostname = isValidSshHostname(rawHostname)
    ? rawHostname
    : isValidSshHostname(ip)
      ? ip
      : "localhost";
  const port = isValidSshPort(body?.port) ? body.port : 22;

  const rawUsers = Array.isArray(body?.allowed_users) ? body!.allowed_users : [];
  const allowedUsers: string[] = [];
  const seenLower = new Set<string>();
  for (const u of rawUsers) {
    if (typeof u === "string") {
      const clean = u.trim();
      if (isValidLinuxUser(clean)) {
        const lower = clean.toLowerCase();
        if (!seenLower.has(lower)) {
          seenLower.add(lower);
          allowedUsers.push(clean);
        }
      }
    }
  }
  const deviceOs = sanitizeSingleLineText(typeof body?.os === "string" ? body.os : "")
    .trim()
    .slice(0, 64);

  const fingerprint = await sshPublicKeyFingerprint(parsedPubkey.keyBase64);
  const nowSec = Math.floor(Date.now() / 1000);
  await c.env.DB.prepare("DELETE FROM device_requests WHERE expires_at < ?").bind(nowSec).run();

  const targetAdminId = await resolveTargetAdminId(c.env, c.req.header("authorization"), nowSec);

  const id = crypto.randomUUID();
  const userCode = generateUserCode();
  const deviceCode = generateToken("nsh_", 32);
  const deviceCodeHash = await sha256Hex(deviceCode);
  const phrase = generateConfirmationPhrase();
  const ua =
    sanitizeSingleLineText(c.req.header("user-agent") ?? "ssh-host-installer")
      .trim()
      .slice(0, 200) || "ssh-host-installer";
  const expiresAt = nowSec + 600;

  await c.env.DB.prepare(
    `INSERT INTO device_requests
      (id, user_code, device_code_hash, confirmation_phrase, ip, user_agent, os, status,
       kind, target_admin_id, ssh_host_hint, ssh_hostname, ssh_port, ssh_allowed_users_json,
       ssh_public_key, ssh_fingerprint, ssh_device_name, expires_at, created_at)
     VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 'ssh_host', ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
  )
    .bind(
      id,
      userCode,
      deviceCodeHash,
      phrase,
      ip,
      ua,
      deviceOs,
      targetAdminId,
      slug,
      hostname,
      port,
      JSON.stringify(allowedUsers),
      parsedPubkey.normalized,
      fingerprint,
      slug,
      expiresAt,
      nowSec,
    )
    .run();

  const origin = normalizeAppOrigin(c.env.APP_ORIGIN);

  if (targetAdminId) {
    runInBackground(
      c,
      notifyApproverSsh(c.env, targetAdminId, {
        title: `New SSH Host: ${slug}`,
        body: `Code ${userCode} · Phrase: ${phrase} · Tap to review & approve`,
        url: `/approve?code=${userCode}`,
        tag: "nooops-ssh-host",
      }),
    );
  }

  return c.json({
    user_code: userCode,
    device_code: deviceCode,
    confirmation_phrase: phrase,
    verification_uri: `${origin}/approve`,
    verification_uri_complete: `${origin}/approve?code=${encodeURIComponent(userCode)}`,
    fingerprint,
    expires_in: 600,
    interval: 5,
  });
});

sshRoutes.post("/host/enroll/poll", async (c) => {
  const ip = clientIp(c.req.raw);
  const rl = await checkIpRateLimit(c.env.DB, "ssh-host-enroll-poll", ip, 120, 900);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    return c.json({ status: "slow_down", error: "Too many poll requests" }, 429);
  }

  const body = (await c.req.json().catch(() => null)) as { device_code?: string } | null;
  const deviceCode = typeof body?.device_code === "string" ? body.device_code.trim() : "";
  if (!deviceCode) return c.json({ error: "device_code required" }, 400);

  const hash = await sha256Hex(deviceCode);
  const row = await c.env.DB.prepare(
    `SELECT id, status, expires_at, last_polled_at, approved_by_admin_id,
            ssh_host_hint, ssh_hostname, ssh_port, ssh_allowed_users_json, ssh_public_key
     FROM device_requests
     WHERE device_code_hash = ? AND kind = 'ssh_host'`,
  )
    .bind(hash)
    .first<{
      id: string;
      status: string;
      expires_at: number;
      last_polled_at: number;
      approved_by_admin_id: string | null;
      ssh_host_hint: string | null;
      ssh_hostname: string | null;
      ssh_port: number | null;
      ssh_allowed_users_json: string | null;
      ssh_public_key: string | null;
    }>();

  const nowSec = Math.floor(Date.now() / 1000);
  if (!row) return c.json({ status: "expired", error: "Unknown or expired enrollment request" }, 404);
  if (row.expires_at < nowSec) return c.json({ status: "expired" }, 410);
  if (row.status === "denied") return c.json({ status: "denied" }, 403);
  if (row.status === "consumed") return c.json({ status: "expired", error: "Already consumed" }, 410);
  if (row.status === "pending") {
    if (nowSec - row.last_polled_at < 4) return c.json({ status: "slow_down" }, 429);
    await c.env.DB.prepare("UPDATE device_requests SET last_polled_at = ? WHERE id = ?")
      .bind(nowSec, row.id)
      .run();
    return c.json({ status: "pending" }, 202);
  }

  if (row.status === "approved") {
    if (!row.approved_by_admin_id || !row.ssh_host_hint || !row.ssh_hostname || !row.ssh_public_key) {
      return c.json({ status: "expired", error: "Incomplete approval state" }, 500);
    }

    // Reject approved enrollment requests whose owning admin has since been suspended.
    const ownerActive = await c.env.DB.prepare(
      "SELECT 1 AS ok FROM admins WHERE id = ? AND suspended_at IS NULL",
    )
      .bind(row.approved_by_admin_id)
      .first<{ ok: number }>();
    if (!ownerActive) {
      return c.json({ status: "denied", error: "account_suspended" }, 403);
    }

    // Validate payload and uniqueness BEFORE consuming the approved enrollment request.
    const allowedUsers = parseAllowedUsers(row.ssh_allowed_users_json ?? "[]");
    if (allowedUsers.length === 0) {
      return c.json({ status: "denied", error: "No valid allowed users configured" }, 400);
    }

    const existingHost = await c.env.DB.prepare(
      "SELECT id FROM ssh_hosts WHERE owner_admin_id = ? AND slug = ?",
    )
      .bind(row.approved_by_admin_id, row.ssh_host_hint)
      .first<{ id: string }>();
    if (existingHost) {
      return c.json({ status: "denied", error: `Host alias "${row.ssh_host_hint}" already exists` }, 409);
    }

    const hostId = crypto.randomUUID();
    const hostToken = generateToken("nooops_host_", 32);
    const hostTokenHash = await sha256Hex(hostToken);
    const port = isValidSshPort(row.ssh_port) ? row.ssh_port : 22;

    try {
      const batchRes = await c.env.DB.batch([
        c.env.DB.prepare(
          "UPDATE device_requests SET status = 'consumed', device_id = ? WHERE id = ? AND status = 'approved' AND kind = 'ssh_host' AND expires_at >= ?",
        ).bind(hostId, row.id, nowSec),
        c.env.DB.prepare(
          `INSERT INTO ssh_hosts
            (id, owner_admin_id, slug, hostname, port, host_pubkey, allowed_users_json, host_token_hash, last_synced_at, locked_at, created_at)
           SELECT ?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?
           FROM device_requests
           WHERE id = ? AND status = 'consumed' AND device_id = ?`,
        ).bind(
          hostId,
          row.approved_by_admin_id,
          row.ssh_host_hint,
          row.ssh_hostname,
          port,
          row.ssh_public_key,
          JSON.stringify(allowedUsers),
          hostTokenHash,
          nowSec,
          row.id,
          hostId,
        ),
      ]);
      if ((batchRes[0]?.meta?.changes ?? 0) !== 1 || (batchRes[1]?.meta?.changes ?? 0) !== 1) {
        return c.json({ status: "expired", error: "Already consumed or expired" }, 410);
      }
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      if (/UNIQUE/i.test(msg)) {
        return c.json({ status: "denied", error: `Host alias "${row.ssh_host_hint}" already exists` }, 409);
      }
      throw err;
    }

    return c.json({
      status: "approved",
      host_token: hostToken,
      slug: row.ssh_host_hint,
      hostname: row.ssh_hostname,
      port,
      allowed_users: allowedUsers,
    });
  }

  return c.json({ status: "expired" }, 410);
});

export { sshHostInstallScript, sshHostWindowsInstallScript } from "@nooops/shared";
