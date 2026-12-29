// Phone approver (docs/PHONE_APPROVAL.md §9, §11, §3A "Phone session").
//
// Two surfaces:
//  - registerApproverAdminRoutes: enrolment and management, inside the signed-in dashboard.
//  - approverRoutes (/api/approver): what the phone itself may do with its time-bounded
//    approver credential - list, open and deny pending approvals once verified. Approving
//    always needs a passkey/ECDSA assertion with user verification, bound to that one approval.
import { Hono, type Context } from "hono";
import { sanitizeSingleLineText } from "@nooops/shared";
import type { Env } from "./env.js";
import { notSuspended, verifyAdminTotpStepUp, type AdminContext } from "./auth.js";
import { generateToken, hmacSha256Hex, importKekForVersion, sha256Hex } from "./crypto.js";
import { recordAudit } from "./audit.js";
import { clientIp } from "./device.js";
import {
  APPROVAL_TTL_SEC, PATTERN_GRANT_MINUTES, QUIET_DENY_DEFAULT_MINUTES, carriesDeviceToken, createPatternGrant,
  decideApproval, expireStaleApprovals, revokeDevice, setDeviceQuietDeny,
  type ApprovalRow,
} from "./approvals.js";
import { approvalChallenge, b64urlDecode, b64urlEncode, derToRawSignature, verifyAssertion, verifyRegistration } from "./webauthn.js";
import { isValidSubscription, sendPush, type PushSubscription, type VapidKeys } from "./webpush.js";

export const APPROVER_COOKIE = "nooops_approver";
const APPROVER_TOKEN_PREFIX = "nooops_apv_";
export const APPROVER_TTL_SEC = 90 * 24 * 60 * 60; // 90-day server-side approver TTL (slides on verified approvals)
const APPROVER_COOKIE_MAX_AGE = APPROVER_TTL_SEC;
export const PENDING_APPROVER_TTL_SEC = 15 * 60; // 15-minute window to verify a replacement phone
const CHALLENGE_TTL_SEC = 300;
const APPROVE_CHALLENGE_TTL_SEC = 120;
export const PUSH_RATE_LIMIT = 10;
export const PUSH_RATE_WINDOW_SEC = 600;
export const TEST_PUSH_RATE_LIMIT = 5;
export const TEST_PUSH_WINDOW_SEC = 600;
export const SSH_PUSH_RATE_LIMIT = 6;
export const SSH_PUSH_WINDOW_SEC = 600;
/** A burst of held requests makes at most two notifications: the first one, then one "more are waiting". */
export const PUSH_BURST_WINDOW_SEC = 60;
const PAIR_CODE_TTL_SEC = 600;
const PAIR_RATE_LIMIT = 10;
const PAIR_RATE_WINDOW_SEC = 600;
const PAIR_ALPHABET = "ABCDEFGHJKMNPQRSTUVWXYZ23456789";

export type ApproverKeyType = "webauthn" | "ecdsa_p256";
export type ApproverPushTransport = "webpush" | "unifiedpush" | "fcm" | "none";

interface ApproverRow {
  id: string;
  owner_admin_id: string;
  label: string;
  token_hash: string;
  push_endpoint: string;
  push_p256dh: string;
  push_auth: string;
  push_error: string | null;
  push_transport: ApproverPushTransport;
  key_type: ApproverKeyType;
  passkey_credential_id: string;
  passkey_public_key: string;
  passkey_sign_count: number;
  lock_screen_detail: string;
  verified_at: number | null;
  created_at: number;
  last_seen_at: number | null;
  expires_at?: number | null;
  _pending?: boolean;
}

interface PendingApproverRow {
  id: string;
  owner_admin_id: string;
  label: string;
  token_hash: string;
  push_endpoint: string;
  push_p256dh: string;
  push_auth: string;
  passkey_credential_id: string;
  passkey_public_key: string;
  passkey_sign_count: number;
  lock_screen_detail: string;
  key_type: ApproverKeyType;
  push_transport: ApproverPushTransport;
  created_at: number;
  expires_at: number;
}

const nowSeconds = () => Math.floor(Date.now() / 1000);

function toSeconds(ts: number): number {
  return ts > 1e11 ? Math.floor(ts / 1000) : ts;
}

function isApproverUnexpired(
  row: { created_at: number; expires_at?: number | null },
  nowSec: number,
): boolean {
  if (row.expires_at != null) {
    return toSeconds(row.expires_at) > nowSec;
  }
  if (row.created_at > 0) {
    return toSeconds(row.created_at) + APPROVER_TTL_SEC > nowSec;
  }
  // Legacy / synthetic fixture with created_at = 0 and expires_at = NULL
  return true;
}

export function vapidKeys(env: Env): VapidKeys | null {
  return env.VAPID_PUBLIC_KEY && env.VAPID_PRIVATE_KEY ? { publicKey: env.VAPID_PUBLIC_KEY, privateKey: env.VAPID_PRIVATE_KEY } : null;
}

function relyingParty(env: Env): { origin: string; rpId: string } {
  const url = new URL(env.APP_ORIGIN);
  return { origin: url.origin, rpId: url.hostname };
}

/** Both kinds take the same encrypted Web Push message; a UnifiedPush endpoint just belongs to the Android app. */
function receivesPush(row: ApproverRow): boolean {
  const transport = row.push_transport ?? "webpush";
  return transport === "webpush" || transport === "unifiedpush";
}

function subscriptionOf(row: ApproverRow): PushSubscription {
  return { endpoint: row.push_endpoint, p256dh: row.push_p256dh, auth: row.push_auth };
}

function randomChallenge(): string {
  return b64urlEncode(crypto.getRandomValues(new Uint8Array(new ArrayBuffer(32))));
}

async function storeChallenge(db: D1Database, ownerAdminId: string, purpose: "enroll" | "verify", nowSec: number): Promise<string> {
  const challenge = randomChallenge();
  await db
    .prepare(
      `INSERT INTO approver_challenges (owner_admin_id, purpose, challenge, expires_at) VALUES (?, ?, ?, ?)
       ON CONFLICT(owner_admin_id, purpose) DO UPDATE SET challenge = excluded.challenge, expires_at = excluded.expires_at`,
    )
    .bind(ownerAdminId, purpose, challenge, nowSec + CHALLENGE_TTL_SEC)
    .run();
  return challenge;
}

/** Returns the stored challenge and deletes it, so each challenge works once. */
async function takeChallenge(db: D1Database, ownerAdminId: string, purpose: "enroll" | "verify", nowSec: number): Promise<string | null> {
  const row = await db
    .prepare("SELECT challenge, expires_at FROM approver_challenges WHERE owner_admin_id = ? AND purpose = ?")
    .bind(ownerAdminId, purpose)
    .first<{ challenge: string; expires_at: number }>();
  if (!row) return null;
  const del = await db
    .prepare("DELETE FROM approver_challenges WHERE owner_admin_id = ? AND purpose = ? AND challenge = ?")
    .bind(ownerAdminId, purpose, row.challenge)
    .run();
  if ((del.meta?.changes ?? 0) === 0 || row.expires_at < nowSec) return null;
  return row.challenge;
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

async function auditApprover(env: Env, ownerAdminId: string, ip: string, outcome: "approver_enrolled" | "approver_removed", method: string): Promise<void> {
  await recordAudit({
    db: env.DB, ownerAdminId, actorType: "admin", actorId: ownerAdminId, ip, scope: "*", service: "nooops",
    method, path: "/api/approvers", status: 200, durationMs: 0, outcome,
  });
}

// ---------------------------------------------------------------------------
// Push notifications for new approvals
// ---------------------------------------------------------------------------

export interface PushableApproval {
  id: string;
  method: string;
  host: string;
  device_name: string;
  severity: string;
  scope: string;
  service: string;
  path: string;
}

/** Lock-screen text. Never includes the path, query or body (spec §9.3). */
export function pushPayload(approval: PushableApproval, detail: string): { approval_id: string; title: string; body: string; severity: string } {
  const body = detail === "minimal"
    ? "Open NoOops to review."
    : `${approval.method} on ${approval.host} from ${approval.device_name || "a device"}`.slice(0, 160);
  return { approval_id: approval.id, title: "Approval needed", body, severity: approval.severity };
}

/** Sent once when more requests arrive right after a notification. Opens the list, names nothing. */
export function burstPayload(): { approval_id: string; title: string; body: string; severity: string } {
  return { approval_id: "more", title: "More requests are waiting", body: "Open NoOops to review them.", severity: "high" };
}

/**
 * Tells the account's phone about a new approval. Never throws: a failed push
 * leaves the approval waiting in the dashboard (spec §15).
 */
export async function notifyApprover(env: Env, ownerAdminId: string, approval: PushableApproval, ip: string): Promise<void> {
  try {
    const keys = vapidKeys(env);
    if (!keys) return;
    const nowSec = nowSeconds();
    const approver = await env.DB.prepare(
      `SELECT * FROM approvers WHERE owner_admin_id = ? AND verified_at IS NOT NULL ${notSuspended("owner_admin_id")}`,
    )
      .bind(ownerAdminId)
      .first<ApproverRow>();
    if (!approver || !isApproverUnexpired(approver, nowSec) || !receivesPush(approver)) return;
    const audit = (outcome: "approval_push_sent" | "approval_push_failed", status: number) =>
      recordAudit({
        db: env.DB, ownerAdminId, actorType: "system", actorId: "push", ip, scope: approval.scope, service: approval.service,
        method: approval.method, path: approval.path, status, durationMs: 0, outcome,
      });
    const recent = await env.DB.prepare("SELECT COUNT(*) AS n FROM approvals WHERE owner_admin_id = ? AND push_sent_at > ?")
      .bind(ownerAdminId, nowSec - PUSH_RATE_WINDOW_SEC)
      .first<{ n: number }>();
    if ((recent?.n ?? 0) >= PUSH_RATE_LIMIT) {
      await env.DB.prepare("UPDATE approvals SET push_error = 'rate_limited' WHERE id = ?").bind(approval.id).run();
      return;
    }
    // Claim a notification slot in one statement, so requests arriving together cannot all notify.
    const claim = await env.DB.prepare(
      `UPDATE approvals SET push_sent_at = ?, push_error = NULL WHERE id = ?
         AND (SELECT COUNT(*) FROM approvals WHERE owner_admin_id = ? AND push_sent_at > ? AND id != ?) < 2`,
    )
      .bind(nowSec, approval.id, ownerAdminId, nowSec - PUSH_BURST_WINDOW_SEC, approval.id)
      .run();
    if ((claim.meta?.changes ?? 0) === 0) {
      // Still held and shown in the app; the phone has already been told twice in the last minute.
      await env.DB.prepare("UPDATE approvals SET push_error = 'collapsed' WHERE id = ?").bind(approval.id).run();
      return;
    }
    const earlier = await env.DB.prepare(
      `SELECT COUNT(*) AS n FROM approvals WHERE owner_admin_id = ? AND push_sent_at > ? AND id != ?
         AND rowid < (SELECT rowid FROM approvals WHERE id = ?)`,
    )
      .bind(ownerAdminId, nowSec - PUSH_BURST_WINDOW_SEC, approval.id, approval.id)
      .first<{ n: number }>();
    const payload = (earlier?.n ?? 0) > 0 ? burstPayload() : pushPayload(approval, approver.lock_screen_detail);
    const result = await sendPush(subscriptionOf(approver), payload, {
      vapid: keys, subject: new URL(env.APP_ORIGIN).origin, ttlSec: APPROVAL_TTL_SEC, nowSec,
    });
    if (result.ok) {
      if (approver.push_error) await env.DB.prepare("UPDATE approvers SET push_error = NULL WHERE id = ?").bind(approver.id).run();
      await audit("approval_push_sent", result.status);
    } else {
      await env.DB.prepare("UPDATE approvals SET push_sent_at = NULL, push_error = ? WHERE id = ?").bind(result.error, approval.id).run();
      await env.DB.prepare("UPDATE approvers SET push_error = ? WHERE id = ?").bind(result.gone ? "subscription_gone" : result.error, approver.id).run();
      await audit("approval_push_failed", result.status || 502);
    }
  } catch {
    /* the approval stays pending and visible in the dashboard */
  }
}

/**
 * Best-effort Web Push notification to an owner's verified phone for SSH knocks
 * and SSH host enrollments. Never throws and never leaks whether an approver exists.
 */
export async function notifyApproverSsh(
  env: Env,
  ownerAdminId: string,
  payload: { title: string; body: string; url: string; tag: string },
): Promise<void> {
  try {
    const keys = vapidKeys(env);
    if (!keys) return;
    const nowSec = nowSeconds();
    const approver = await env.DB.prepare(
      `SELECT * FROM approvers WHERE owner_admin_id = ? AND verified_at IS NOT NULL ${notSuspended("owner_admin_id")}`,
    )
      .bind(ownerAdminId)
      .first<ApproverRow>();
    if (!approver || !isApproverUnexpired(approver, nowSec) || !receivesPush(approver)) return;

    const windowStart = Math.floor(nowSec / SSH_PUSH_WINDOW_SEC) * SSH_PUSH_WINDOW_SEC;
    const rl = await env.DB.prepare(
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
      .bind(`ssh_push:${ownerAdminId}`, windowStart, SSH_PUSH_RATE_LIMIT)
      .first<{ count: number }>();
    if (!rl) return;

    const pushBody =
      approver.lock_screen_detail === "minimal"
        ? {
            title: "NoOops approval needed",
            body: "Open NoOops to review SSH request.",
            url: payload.url,
            tag: payload.tag,
          }
        : payload;

    const result = await sendPush(subscriptionOf(approver), pushBody, {
      vapid: keys,
      subject: new URL(env.APP_ORIGIN).origin,
      ttlSec: 300,
      nowSec,
    });
    if (!result.ok) {
      await env.DB.prepare("UPDATE approvers SET push_error = ? WHERE id = ?")
        .bind(result.gone ? "subscription_gone" : result.error, approver.id)
        .run();
    } else if (approver.push_error) {
      await env.DB.prepare("UPDATE approvers SET push_error = NULL WHERE id = ?")
        .bind(approver.id)
        .run();
    }
  } catch {
    /* never fail an SSH knock or host enrollment if push delivery fails */
  }
}

/**
 * Sends a high-severity alert when a decoy key is triggered and its device is revoked.
 * Never throws.
 */
export async function notifyDecoyAlert(
  env: Env,
  ownerAdminId: string,
  deviceName: string,
  _label: string,
  ip: string,
): Promise<void> {
  try {
    const keys = vapidKeys(env);
    if (!keys) return;
    const nowSec = nowSeconds();
    const approver = await env.DB.prepare(
      `SELECT * FROM approvers WHERE owner_admin_id = ? AND verified_at IS NOT NULL ${notSuspended("owner_admin_id")}`,
    )
      .bind(ownerAdminId)
      .first<ApproverRow>();
    if (!approver || !isApproverUnexpired(approver, nowSec) || !receivesPush(approver)) return;
    const alertBody =
      approver.lock_screen_detail === "minimal"
        ? "Open NoOops to review security activity."
        : `Device ${deviceName || "a device"} was revoked after decoy key use.`.slice(0, 160);
    const result = await sendPush(
      subscriptionOf(approver),
      {
        approval_id: "decoy",
        title: "Decoy key triggered",
        body: alertBody,
        severity: "critical",
      },
      { vapid: keys, subject: new URL(env.APP_ORIGIN).origin, ttlSec: 86400, nowSec },
    );
    await recordAudit({
      db: env.DB,
      ownerAdminId,
      actorType: "system",
      actorId: "push",
      ip,
      scope: "-",
      service: "nooops",
      method: "POST",
      path: "/decoy-alert",
      status: result.ok ? result.status : (result.status || 502),
      durationMs: 0,
      outcome: result.ok ? "approval_push_sent" : "approval_push_failed",
    });
    if (!result.ok) {
      await env.DB.prepare("UPDATE approvers SET push_error = ? WHERE id = ?")
        .bind(result.gone ? "subscription_gone" : result.error, approver.id)
        .run();
    } else if (approver.push_error) {
      await env.DB.prepare("UPDATE approvers SET push_error = NULL WHERE id = ?").bind(approver.id).run();
    }
  } catch {
    /* never throw from decoy notification */
  }
}

// ---------------------------------------------------------------------------
// Dashboard: enrol, test, change, remove
// ---------------------------------------------------------------------------

type AdminApp = Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>;

function setApproverCookie(c: Context, token: string, maxAge: number): void {
  const attrs = [`${APPROVER_COOKIE}=${token}`, "Path=/api/approver", "HttpOnly", "SameSite=Strict", `Max-Age=${maxAge}`];
  if (c.req.url.startsWith("https://")) attrs.push("Secure");
  c.header("Set-Cookie", attrs.join("; "), { append: true });
}

export function registerApproverAdminRoutes(app: AdminApp): void {
  for (const pattern of ["/approvers", "/approvers/*"]) {
    app.use(pattern, async (c, next) => {
      if (carriesDeviceToken(c.req.raw.headers)) return c.json({ error: "Device credentials cannot be used for approvals" }, 403);
      await next();
    });
  }

  app.get("/approvers", async (c) => {
    const admin = c.get("admin");
    const nowSec = nowSeconds();
    const [row, pending] = await Promise.all([
      c.env.DB.prepare("SELECT * FROM approvers WHERE owner_admin_id = ?").bind(admin.adminId).first<ApproverRow>(),
      c.env.DB.prepare("SELECT * FROM pending_approvers WHERE owner_admin_id = ? AND expires_at > ?")
        .bind(admin.adminId, nowSec)
        .first<PendingApproverRow>(),
    ]);
    const activeRow = row && isApproverUnexpired(row, nowSec) ? row : null;
    return c.json({
      available: vapidKeys(c.env) !== null,
      vapid_public_key: c.env.VAPID_PUBLIC_KEY ?? null,
      approver: activeRow
        ? {
            label: activeRow.label,
            created_at: activeRow.created_at,
            expires_at: activeRow.expires_at ?? (activeRow.created_at > 0 ? activeRow.created_at + APPROVER_TTL_SEC : null),
            verified: activeRow.verified_at !== null,
            lock_screen_detail: activeRow.lock_screen_detail,
            push_problem: activeRow.push_error !== null,
            last_seen_at: activeRow.last_seen_at,
            key_type: activeRow.key_type ?? "webauthn",
            push_transport: activeRow.push_transport ?? "webpush",
          }
        : null,
      pending_approver: pending
        ? {
            label: pending.label,
            created_at: pending.created_at,
            expires_at: pending.expires_at,
            key_type: pending.key_type ?? "webauthn",
            push_transport: pending.push_transport ?? "webpush",
          }
        : null,
    });
  });

  // Issue a short-lived one-time code for pairing a native Android/iOS approver app.
  app.post("/approvers/pair-code", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { label?: string; totp_code?: string } | null;
    if (!body?.totp_code) return c.json({ error: "Enter a fresh 6-digit code to pair a phone" }, 400);
    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
      forceSingleUse: true,
      env: c.env,
    });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    const label = typeof body.label === "string" ? sanitizeSingleLineText(body.label).trim().slice(0, 60) : "";
    const code = generatePairCode();
    const codeHash = await hmacSha256Hex(c.env.KEK_B64, "approver-pair", normalizePairCode(code));
    const nowSec = nowSeconds();
    const expiresAt = nowSec + PAIR_CODE_TTL_SEC;
    await c.env.DB.prepare(
      `INSERT INTO approver_pair_codes (code_hash, owner_admin_id, label, expires_at, created_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(owner_admin_id) DO UPDATE SET
         code_hash = excluded.code_hash,
         label = excluded.label,
         expires_at = excluded.expires_at,
         created_at = excluded.created_at`,
    )
      .bind(codeHash, admin.adminId, label, expiresAt, nowSec)
      .run();
    return c.json({
      code,
      expires_at: expiresAt,
      server_url: new URL(c.env.APP_ORIGIN).origin,
    });
  });

  app.post("/approvers/enroll/options", async (c) => {
    const admin = c.get("admin");
    if (!vapidKeys(c.env)) return c.json({ error: "Phone approval is not available on this server yet" }, 503);
    const { rpId } = relyingParty(c.env);
    const challenge = await storeChallenge(c.env.DB, admin.adminId, "enroll", nowSeconds());
    return c.json({
      challenge,
      rp: { id: rpId, name: "NoOops" },
      user: { id: b64urlEncode(new TextEncoder().encode(admin.adminId)), name: admin.username, display_name: admin.username },
      vapid_public_key: c.env.VAPID_PUBLIC_KEY,
    });
  });

  // Saves this phone as the account's approver. If a verified phone already exists,
  // stages into pending_approvers until cryptographic /verify succeeds (preventing DoS).
  app.post("/approvers/enroll", async (c) => {
    const admin = c.get("admin");
    if (!vapidKeys(c.env)) return c.json({ error: "Phone approval is not available on this server yet" }, 503);
    const body = (await c.req.json().catch(() => null)) as {
      totp_code?: string;
      label?: string;
      subscription?: { endpoint?: string; keys?: { p256dh?: string; auth?: string } };
      passkey?: { client_data_json?: string; authenticator_data?: string };
    } | null;
    if (!body?.totp_code) return c.json({ error: "Enter a fresh 6-digit code to set up this phone" }, 400);
    const subscription: PushSubscription = {
      endpoint: String(body.subscription?.endpoint ?? ""),
      p256dh: String(body.subscription?.keys?.p256dh ?? ""),
      auth: String(body.subscription?.keys?.auth ?? ""),
    };
    if (!isValidSubscription(subscription)) return c.json({ error: "This browser's notification service is not supported" }, 400);
    const clientData = decodeField(body.passkey?.client_data_json, 2048);
    const authData = decodeField(body.passkey?.authenticator_data, 2048);
    if (!clientData || !authData) return c.json({ error: "Passkey data missing" }, 400);

    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, {
      forceSingleUse: true,
      env: c.env,
    });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);

    const nowSec = nowSeconds();
    const challenge = await takeChallenge(c.env.DB, admin.adminId, "enroll", nowSec);
    if (!challenge) return c.json({ error: "Setup timed out. Start again." }, 400);
    let registration;
    try {
      registration = await verifyRegistration({ clientDataJSON: clientData, authenticatorData: authData, expect: { challenge, ...relyingParty(c.env) } });
    } catch {
      return c.json({ error: "The passkey could not be verified. Use Face ID, fingerprint or your screen lock." }, 400);
    }

    const dup = await c.env.DB.prepare(
      `SELECT 1 FROM approvers WHERE passkey_credential_id = ? AND owner_admin_id != ?
       UNION ALL
       SELECT 1 FROM pending_approvers WHERE passkey_credential_id = ? AND owner_admin_id != ?
       LIMIT 1`,
    )
      .bind(registration.credentialId, admin.adminId, registration.credentialId, admin.adminId)
      .first();
    if (dup) {
      return c.json({ error: "This passkey credential is already registered" }, 409);
    }

    const token = generateToken(APPROVER_TOKEN_PREFIX);
    const tokenHash = await sha256Hex(token);
    const label = sanitizeSingleLineText(String(body.label ?? "")).replace(/[^\w .,()'-]/g, "").trim().slice(0, 60);
    const newId = "apv_" + crypto.randomUUID().replace(/-/g, "");

    const incumbent = await c.env.DB.prepare("SELECT * FROM approvers WHERE owner_admin_id = ?")
      .bind(admin.adminId)
      .first<ApproverRow>();
    const hasVerifiedIncumbent = Boolean(incumbent && incumbent.verified_at !== null && isApproverUnexpired(incumbent, nowSec));

    if (hasVerifiedIncumbent) {
      await c.env.DB.prepare(
        `INSERT INTO pending_approvers
           (id, owner_admin_id, label, token_hash, push_endpoint, push_p256dh, push_auth,
            passkey_credential_id, passkey_public_key, passkey_sign_count, lock_screen_detail,
            key_type, push_transport, created_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'webauthn', 'webpush', ?, ?)
         ON CONFLICT(owner_admin_id) DO UPDATE SET
           id = excluded.id,
           label = excluded.label,
           token_hash = excluded.token_hash,
           push_endpoint = excluded.push_endpoint,
           push_p256dh = excluded.push_p256dh,
           push_auth = excluded.push_auth,
           passkey_credential_id = excluded.passkey_credential_id,
           passkey_public_key = excluded.passkey_public_key,
           passkey_sign_count = excluded.passkey_sign_count,
           lock_screen_detail = excluded.lock_screen_detail,
           key_type = 'webauthn',
           push_transport = 'webpush',
           created_at = excluded.created_at,
           expires_at = excluded.expires_at`,
      )
        .bind(
          newId,
          admin.adminId,
          label,
          tokenHash,
          subscription.endpoint,
          subscription.p256dh,
          subscription.auth,
          registration.credentialId,
          JSON.stringify(registration.publicKeyJwk),
          registration.signCount,
          incumbent?.lock_screen_detail ?? "full",
          nowSec,
          nowSec + PENDING_APPROVER_TTL_SEC,
        )
        .run();
    } else {
      await c.env.DB.batch([
        c.env.DB.prepare("DELETE FROM pending_approvers WHERE owner_admin_id = ?").bind(admin.adminId),
        c.env.DB.prepare("DELETE FROM approvers WHERE owner_admin_id = ?").bind(admin.adminId),
        c.env.DB.prepare(
          `INSERT INTO approvers (id, owner_admin_id, label, token_hash, push_endpoint, push_p256dh, push_auth,
             passkey_credential_id, passkey_public_key, passkey_sign_count, created_at, expires_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        ).bind(
          newId,
          admin.adminId,
          label,
          tokenHash,
          subscription.endpoint,
          subscription.p256dh,
          subscription.auth,
          registration.credentialId,
          JSON.stringify(registration.publicKeyJwk),
          registration.signCount,
          nowSec,
          nowSec + APPROVER_TTL_SEC,
        ),
      ]);
    }

    setApproverCookie(c, token, APPROVER_COOKIE_MAX_AGE);
    await auditApprover(c.env, admin.adminId, clientIp(c.req.raw), "approver_enrolled", "POST");
    return c.json({
      ok: true,
      credential_id: registration.credentialId,
      synced_passkey: registration.backupEligible,
      staged: hasVerifiedIncumbent,
      pending_verification: hasVerifiedIncumbent,
      expires_at: hasVerifiedIncumbent ? nowSec + PENDING_APPROVER_TTL_SEC : nowSec + APPROVER_TTL_SEC,
    });
  });

  app.post("/approvers/test", async (c) => {
    const admin = c.get("admin");
    const keys = vapidKeys(c.env);
    const nowSec = nowSeconds();
    const row = await c.env.DB.prepare("SELECT * FROM approvers WHERE owner_admin_id = ?").bind(admin.adminId).first<ApproverRow>();
    if (!keys || !row || !isApproverUnexpired(row, nowSec)) return c.json({ error: "No phone is set up" }, 404);
    if (!receivesPush(row)) return c.json({ error: "Notifications are off on this phone. Turn them on in the Android app." }, 409);
    const windowStart = Math.floor(nowSec / TEST_PUSH_WINDOW_SEC) * TEST_PUSH_WINDOW_SEC;
    const rl = await c.env.DB.prepare(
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
      .bind(`approver_test:${admin.adminId}`, windowStart, TEST_PUSH_RATE_LIMIT)
      .first<{ count: number }>();
    if (!rl) {
      const retryAfter = Math.max(1, windowStart + TEST_PUSH_WINDOW_SEC - nowSec);
      c.header("Retry-After", String(retryAfter));
      return c.json({ error: "Too many test notifications. Try again in a few minutes." }, 429);
    }
    const result = await sendPush(
      subscriptionOf(row),
      { approval_id: "test", title: "NoOops test", body: "Notifications work on this phone.", severity: "low" },
      { vapid: keys, subject: new URL(c.env.APP_ORIGIN).origin, ttlSec: 60, nowSec },
    );
    await c.env.DB.prepare("UPDATE approvers SET push_error = ? WHERE id = ?")
      .bind(result.ok ? null : result.gone ? "subscription_gone" : result.error, row.id)
      .run();
    if (!result.ok) return c.json({ error: "The notification service refused the test. Set up this phone again." }, 502);
    return c.json({ ok: true });
  });

  app.patch("/approvers", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { lock_screen_detail?: string } | null;
    if (body?.lock_screen_detail !== "full" && body?.lock_screen_detail !== "minimal") return c.json({ error: "lock_screen_detail must be full or minimal" }, 400);
    await c.env.DB.prepare("UPDATE approvers SET lock_screen_detail = ? WHERE owner_admin_id = ?").bind(body.lock_screen_detail, admin.adminId).run();
    return c.json({ ok: true });
  });

  // Turns away a phone that is waiting to be confirmed. The phone in use keeps working, and the
  // waiting one can do nothing yet, so this needs no 6-digit code.
  app.delete("/approvers/pending", async (c) => {
    const admin = c.get("admin");
    const removed = await c.env.DB.prepare("DELETE FROM pending_approvers WHERE owner_admin_id = ?").bind(admin.adminId).run();
    if ((removed.meta?.changes ?? 0) === 0) return c.json({ error: "No phone is waiting to be confirmed" }, 404);
    await auditApprover(c.env, admin.adminId, clientIp(c.req.raw), "approver_removed", "DELETE");
    return c.json({ ok: true });
  });

  app.delete("/approvers", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
    if (!body?.totp_code) return c.json({ error: "Enter a fresh 6-digit code to remove this phone" }, 400);
    const kek = await importKekForVersion(c.env);
    const stepUp = await verifyAdminTotpStepUp(c.env.DB, kek, admin.adminId, body.totp_code, { env: c.env });
    if (!stepUp.ok) return c.json({ error: stepUp.error }, stepUp.status);
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM pending_approvers WHERE owner_admin_id = ?").bind(admin.adminId),
      c.env.DB.prepare("DELETE FROM approvers WHERE owner_admin_id = ?").bind(admin.adminId),
    ]);
    await auditApprover(c.env, admin.adminId, clientIp(c.req.raw), "approver_removed", "DELETE");
    return c.json({ ok: true });
  });
}

// ---------------------------------------------------------------------------
// Phone: /api/approver/* - authenticated by the approver credential only
// ---------------------------------------------------------------------------

type ApproverApp = { Bindings: Env; Variables: { approver: ApproverRow } };
export const approverRoutes = new Hono<ApproverApp>();

const PHONE_COLUMNS =
  "id, device_name, agent_label, scope, service, method, host, path, query_summary, body_summary, summary, severity, state, deny_reason, created_at, expires_at";

function generatePairCode(): string {
  const bytes = crypto.getRandomValues(new Uint8Array(8));
  let chars = "";
  for (let i = 0; i < 8; i++) chars += PAIR_ALPHABET[bytes[i]! % PAIR_ALPHABET.length];
  return `${chars.slice(0, 4)}-${chars.slice(4)}`;
}

function normalizePairCode(raw: string): string {
  return raw.toUpperCase().replace(/[^A-Z0-9]/g, "");
}

function validateNativePublicJwk(value: unknown): JsonWebKey | null {
  if (!value || typeof value !== "object") return null;
  const jwk = value as Record<string, unknown>;
  if (jwk.kty !== "EC" || jwk.crv !== "P-256") return null;
  if (typeof jwk.x !== "string" || typeof jwk.y !== "string") return null;
  if ("d" in jwk && jwk.d !== undefined) return null; // never accept a private key
  try {
    if (b64urlDecode(jwk.x).length !== 32 || b64urlDecode(jwk.y).length !== 32) return null;
  } catch {
    return null;
  }
  return { kty: "EC", crv: "P-256", x: jwk.x, y: jwk.y };
}

type NativePushConfig = { transport: "none" | "unifiedpush"; endpoint: string; p256dh: string; auth: string };

/** The Android app sends either "none" or a UnifiedPush endpoint with its Web Push keys. */
function validateNativePushConfig(
  body: { push_transport?: unknown; push_endpoint?: unknown; push_p256dh?: unknown; push_auth?: unknown } | null,
): ({ ok: true } & NativePushConfig) | { ok: false; error: string } {
  const transport = typeof body?.push_transport === "string" ? body.push_transport : "none";
  if (transport === "none") return { ok: true, transport: "none", endpoint: "", p256dh: "", auth: "" };
  if (transport !== "unifiedpush") return { ok: false, error: "Unsupported push transport" };
  const text = (v: unknown) => (typeof v === "string" ? v.trim() : "");
  const sub: PushSubscription = { endpoint: text(body?.push_endpoint), p256dh: text(body?.push_p256dh), auth: text(body?.push_auth) };
  if (!isValidSubscription(sub)) return { ok: false, error: "This phone's notification service is not supported" };
  return { ok: true, transport, ...sub };
}

async function verifyRawEcdsaP256(publicKeyJwk: JsonWebKey, challenge: string, signatureBytes: Uint8Array): Promise<boolean> {
  const rawSig = signatureBytes.length === 64 ? signatureBytes : derToRawSignature(signatureBytes);
  const key = await crypto.subtle.importKey(
    "jwk",
    publicKeyJwk,
    { name: "ECDSA", namedCurve: "P-256" },
    false,
    ["verify"],
  );
  const data = new TextEncoder().encode(challenge);
  return crypto.subtle.verify(
    { name: "ECDSA", hash: "SHA-256" },
    key,
    rawSig as Uint8Array<ArrayBuffer>,
    data as Uint8Array<ArrayBuffer>,
  );
}

function readBearerToken(header: string | undefined): string | null {
  if (!header) return null;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  return match ? match[1]!.trim() : null;
}

function readCookie(header: string | undefined, name: string): string | null {
  for (const part of (header ?? "").split(";")) {
    const [k, ...rest] = part.trim().split("=");
    if (k === name) return rest.join("=");
  }
  return null;
}

approverRoutes.use("*", async (c, next) => {
  c.header("Cache-Control", "no-store");
  if (carriesDeviceToken(c.req.raw.headers)) return c.json({ error: "Device credentials cannot be used for approvals" }, 403);
  if (c.req.method === "POST" && (c.req.path === "/api/approver/pair" || c.req.path === "/pair")) {
    await next();
    return;
  }
  const bearer = readBearerToken(c.req.header("authorization"));
  const cookieToken = readCookie(c.req.header("cookie"), APPROVER_COOKIE);
  if (!bearer && c.req.method !== "GET") {
    // Cookie sessions (SameSite=Strict) keep these two extra barriers against cross-site requests.
    if (c.req.header("x-nooops-approver") !== "1" || c.req.header("origin") !== relyingParty(c.env).origin) {
      return c.json({ error: "Request not allowed" }, 403);
    }
  }
  const token = bearer ?? cookieToken;
  if (!token || !token.startsWith(APPROVER_TOKEN_PREFIX) || token.length > 200) {
    return c.json({ error: "This phone is not set up for approvals" }, 401);
  }
  const nowSec = nowSeconds();
  const tokenHash = await sha256Hex(token);
  let row = await c.env.DB.prepare(`SELECT * FROM approvers WHERE token_hash = ? ${notSuspended("owner_admin_id")}`)
    .bind(tokenHash)
    .first<ApproverRow>();

  if (row) {
    if (!isApproverUnexpired(row, nowSec)) {
      return c.json({ error: "Approver session expired. Set up this phone again." }, 401);
    }
  } else {
    const pending = await c.env.DB.prepare(`SELECT * FROM pending_approvers WHERE token_hash = ? ${notSuspended("owner_admin_id")}`)
      .bind(tokenHash)
      .first<PendingApproverRow>();
    if (!pending) {
      return c.json({ error: "This phone is not set up for approvals" }, 401);
    }
    if (toSeconds(pending.expires_at) <= nowSec) {
      await c.env.DB.prepare("DELETE FROM pending_approvers WHERE id = ?").bind(pending.id).run();
      return c.json({ error: "Phone setup expired. Start setup again." }, 401);
    }
    row = {
      ...pending,
      push_error: null,
      verified_at: null,
      last_seen_at: null,
      _pending: true,
    };
  }

  // M4: Unverified / staged approver tokens have ZERO read/deny/revoke/push/approve powers!
  if (row.verified_at === null) {
    const subPath = c.req.path.replace(/^\/api\/approver/, "") || "/";
    const allowedUnverified =
      (c.req.method === "GET" && (subPath === "/me" || subPath === "/status")) ||
      (c.req.method === "POST" && (subPath === "/verify/challenge" || subPath === "/verify"));
    if (!allowedUnverified) {
      const isChallengeOrApprove = /\/approvals\/[^/]+\/(?:challenge|approve)$/.test(subPath);
      return c.json({ error: "Finish setting up this phone first" }, isChallengeOrApprove ? 409 : 403);
    }
  }

  c.set("approver", row);
  if (!row._pending && (row.last_seen_at ?? 0) < nowSec - 3600) {
    await c.env.DB.prepare("UPDATE approvers SET last_seen_at = ? WHERE id = ?").bind(nowSec, row.id).run();
  }
  await next();
});

// Public one-time code exchange for pairing a native Android/iOS approver app.
approverRoutes.post("/pair", async (c) => {
  const ip = clientIp(c.req.raw);
  const nowSec = nowSeconds();
  const windowStart = Math.floor(nowSec / PAIR_RATE_WINDOW_SEC) * PAIR_RATE_WINDOW_SEC;
  const rl = await c.env.DB.prepare(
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
    .bind(`approver_pair:${ip}`, windowStart, PAIR_RATE_LIMIT)
    .first<{ count: number }>();
  if (!rl) return c.json({ error: "Too many pairing attempts. Try again later." }, 429);

  const body = (await c.req.json().catch(() => null)) as {
    code?: unknown;
    label?: unknown;
    public_key_jwk?: unknown;
    push_transport?: unknown;
    push_endpoint?: unknown;
    push_p256dh?: unknown;
    push_auth?: unknown;
  } | null;
  const rawCode = typeof body?.code === "string" ? normalizePairCode(body.code) : "";
  if (rawCode.length !== 8) return c.json({ error: "Invalid or expired pairing code" }, 400);

  const publicKeyJwk = validateNativePublicJwk(body?.public_key_jwk);
  if (!publicKeyJwk) return c.json({ error: "Invalid P-256 public key" }, 400);
  const pushCfg = validateNativePushConfig(body);
  if (!pushCfg.ok) return c.json({ error: pushCfg.error }, 400);

  const hmacCodeHash = await hmacSha256Hex(c.env.KEK_B64, "approver-pair", rawCode);
  const legacyCodeHash = await sha256Hex(rawCode);
  const claimed = await c.env.DB.prepare(
    `DELETE FROM approver_pair_codes
     WHERE (code_hash = ? OR code_hash = ?) AND expires_at >= ? ${notSuspended("owner_admin_id")}
     RETURNING owner_admin_id, label`,
  )
    .bind(hmacCodeHash, legacyCodeHash, nowSec)
    .first<{ owner_admin_id: string; label: string }>();
  if (!claimed) return c.json({ error: "Invalid or expired pairing code" }, 401);

  const approverId = `apv_${generateToken("")}`;
  const approverToken = generateToken(APPROVER_TOKEN_PREFIX);
  const tokenHash = await sha256Hex(approverToken);
  const rawLabel = typeof body?.label === "string" ? sanitizeSingleLineText(body.label).trim() : "";
  const label = (rawLabel || claimed.label || "Android approver").slice(0, 60);

  const incumbent = await c.env.DB.prepare("SELECT * FROM approvers WHERE owner_admin_id = ?")
    .bind(claimed.owner_admin_id)
    .first<ApproverRow>();
  const hasVerifiedIncumbent = Boolean(incumbent && incumbent.verified_at !== null && isApproverUnexpired(incumbent, nowSec));

  if (hasVerifiedIncumbent) {
    await c.env.DB.prepare(
      `INSERT INTO pending_approvers
         (id, owner_admin_id, label, token_hash, push_endpoint, push_p256dh, push_auth,
          passkey_credential_id, passkey_public_key, passkey_sign_count, lock_screen_detail,
          key_type, push_transport, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, 0, 'minimal', 'ecdsa_p256', ?, ?, ?)
       ON CONFLICT(owner_admin_id) DO UPDATE SET
         id = excluded.id,
         label = excluded.label,
         token_hash = excluded.token_hash,
         push_endpoint = excluded.push_endpoint,
         push_p256dh = excluded.push_p256dh,
         push_auth = excluded.push_auth,
         passkey_credential_id = excluded.passkey_credential_id,
         passkey_public_key = excluded.passkey_public_key,
         passkey_sign_count = 0,
         lock_screen_detail = 'minimal',
         key_type = 'ecdsa_p256',
         push_transport = excluded.push_transport,
         created_at = excluded.created_at,
         expires_at = excluded.expires_at`,
    )
      .bind(
        approverId,
        claimed.owner_admin_id,
        label,
        tokenHash,
        pushCfg.endpoint,
        pushCfg.p256dh,
        pushCfg.auth,
        approverId,
        JSON.stringify(publicKeyJwk),
        pushCfg.transport,
        nowSec,
        nowSec + PENDING_APPROVER_TTL_SEC,
      )
      .run();
  } else {
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM pending_approvers WHERE owner_admin_id = ?").bind(claimed.owner_admin_id),
      c.env.DB.prepare(
        `INSERT INTO approvers
           (id, owner_admin_id, label, token_hash, push_endpoint, push_p256dh, push_auth, push_error,
            push_transport, key_type, passkey_credential_id, passkey_public_key, passkey_sign_count,
            lock_screen_detail, verified_at, created_at, last_seen_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, 'ecdsa_p256', ?, ?, 0, 'minimal', NULL, ?, ?, ?)
         ON CONFLICT(owner_admin_id) DO UPDATE SET
           id = excluded.id,
           label = excluded.label,
           token_hash = excluded.token_hash,
           push_endpoint = excluded.push_endpoint,
           push_p256dh = excluded.push_p256dh,
           push_auth = excluded.push_auth,
           push_error = NULL,
           push_transport = excluded.push_transport,
           key_type = 'ecdsa_p256',
           passkey_credential_id = excluded.passkey_credential_id,
           passkey_public_key = excluded.passkey_public_key,
           passkey_sign_count = 0,
           verified_at = NULL,
           created_at = excluded.created_at,
           last_seen_at = excluded.last_seen_at,
           expires_at = excluded.expires_at`,
      ).bind(
        approverId,
        claimed.owner_admin_id,
        label,
        tokenHash,
        pushCfg.endpoint,
        pushCfg.p256dh,
        pushCfg.auth,
        pushCfg.transport,
        approverId,
        JSON.stringify(publicKeyJwk),
        nowSec,
        nowSec,
        nowSec + APPROVER_TTL_SEC,
      ),
    ]);
  }

  await auditApprover(c.env, claimed.owner_admin_id, ip, "approver_enrolled", "POST");
  return c.json({
    approver_id: approverId,
    token: approverToken,
    label,
    key_type: "ecdsa_p256",
    push_transport: pushCfg.transport,
    vapid_public_key: vapidKeys(c.env)?.publicKey ?? null,
    verified: false,
    staged: hasVerifiedIncumbent,
    pending_verification: hasVerifiedIncumbent,
    expires_at: hasVerifiedIncumbent ? nowSec + PENDING_APPROVER_TTL_SEC : nowSec + APPROVER_TTL_SEC,
  });
});

approverRoutes.get("/status", (c) => {
  const a = c.get("approver");
  return c.json({
    enrolled: true,
    verified: a.verified_at !== null,
  });
});

approverRoutes.get("/me", (c) => {
  const a = c.get("approver");
  return c.json({
    now: nowSeconds(),
    enrolled: true,
    label: a.label,
    verified: a.verified_at !== null,
    credential_id: a.passkey_credential_id,
    rp_id: relyingParty(c.env).rpId,
    key_type: a.key_type ?? "webauthn",
    push_transport: a.push_transport ?? "webpush",
    vapid_public_key: vapidKeys(c.env)?.publicKey ?? null,
  });
});

approverRoutes.post("/push", async (c) => {
  const a = c.get("approver");
  if (a.verified_at === null) return c.json({ error: "Finish setting up this phone first" }, 403);
  if (a.key_type !== "ecdsa_p256") return c.json({ error: "Set up notifications again from the web app" }, 409);
  const body = (await c.req.json().catch(() => null)) as Parameters<typeof validateNativePushConfig>[0];
  const pushCfg = validateNativePushConfig(body);
  if (!pushCfg.ok) return c.json({ error: pushCfg.error }, 400);
  await c.env.DB.prepare(
    "UPDATE approvers SET push_transport = ?, push_endpoint = ?, push_p256dh = ?, push_auth = ?, push_error = NULL WHERE id = ?",
  )
    .bind(pushCfg.transport, pushCfg.endpoint, pushCfg.p256dh, pushCfg.auth, a.id)
    .run();
  return c.json({ ok: true, push_transport: pushCfg.transport });
});

async function handleListApprovals(c: Context<ApproverApp>): Promise<Response> {
  const a = c.get("approver");
  if (a.verified_at === null) return c.json({ error: "Finish setting up this phone first" }, 403);
  const nowSec = nowSeconds();
  await expireStaleApprovals(c.env.DB, a.owner_admin_id, nowSec);
  const rows = await c.env.DB.prepare(
    `SELECT ${PHONE_COLUMNS} FROM approvals WHERE owner_admin_id = ? AND state = 'pending' ORDER BY created_at DESC, rowid DESC LIMIT 20`,
  )
    .bind(a.owner_admin_id)
    .all<ApprovalRow>();
  return c.json({ now: nowSec, approvals: rows.results ?? [] });
}

approverRoutes.get("/approvals", handleListApprovals);
approverRoutes.get("/pending", handleListApprovals);

approverRoutes.get("/approvals/:id", async (c) => {
  const a = c.get("approver");
  if (a.verified_at === null) return c.json({ error: "Finish setting up this phone first" }, 403);
  const nowSec = nowSeconds();
  await expireStaleApprovals(c.env.DB, a.owner_admin_id, nowSec);
  const row = await c.env.DB.prepare(`SELECT ${PHONE_COLUMNS} FROM approvals WHERE id = ? AND owner_admin_id = ?`)
    .bind(c.req.param("id"), a.owner_admin_id)
    .first<ApprovalRow>();
  if (!row) return c.json({ error: "Approval not found" }, 404);
  return c.json({ now: nowSec, approval: row });
});

approverRoutes.post("/approvals/:id/deny", async (c) => {
  const a = c.get("approver");
  if (a.verified_at === null) return c.json({ error: "Finish setting up this phone first" }, 403);
  const result = await decideApproval(c.env.DB, a.owner_admin_id, c.req.param("id"), "denied", a.owner_admin_id, clientIp(c.req.raw), nowSeconds());
  if (!result.ok) return c.json({ error: result.error }, result.status);
  return c.json({ ok: true });
});

// Stopping a noisy or suspicious device requires a verified phone approver.
async function approvalDevice(c: Context<ApproverApp>): Promise<string | null> {
  const row = await c.env.DB.prepare("SELECT device_id FROM approvals WHERE id = ? AND owner_admin_id = ?")
    .bind(c.req.param("id"), c.get("approver").owner_admin_id)
    .first<{ device_id: string }>();
  return row?.device_id ?? null;
}

approverRoutes.post("/approvals/:id/quiet-deny", async (c) => {
  const a = c.get("approver");
  if (a.verified_at === null) return c.json({ error: "Finish setting up this phone first" }, 403);
  const deviceId = await approvalDevice(c);
  if (!deviceId) return c.json({ error: "Approval not found" }, 404);
  // Fixed length from the phone: it can pause for an hour, never lift a pause.
  const result = await setDeviceQuietDeny(c.env.DB, a.owner_admin_id, deviceId, QUIET_DENY_DEFAULT_MINUTES, clientIp(c.req.raw), nowSeconds());
  if (!result.ok) return c.json({ error: result.error }, result.status);
  return c.json({ ok: true, quiet_deny_until: result.until });
});

approverRoutes.post("/approvals/:id/revoke-device", async (c) => {
  const a = c.get("approver");
  if (a.verified_at === null) return c.json({ error: "Finish setting up this phone first" }, 403);
  const deviceId = await approvalDevice(c);
  if (!deviceId) return c.json({ error: "Approval not found" }, 404);
  await revokeDevice(c.env.DB, a.owner_admin_id, deviceId, clientIp(c.req.raw), nowSeconds());
  return c.json({ ok: true });
});

approverRoutes.post("/approvals/:id/challenge", async (c) => {
  const a = c.get("approver");
  if (a.verified_at === null) return c.json({ error: "Finish setting up this phone first" }, 409);
  const body = (await c.req.json().catch(() => null)) as { allow_pattern_minutes?: unknown } | null;
  if (
    body?.allow_pattern_minutes !== undefined &&
    body.allow_pattern_minutes !== null &&
    body.allow_pattern_minutes !== PATTERN_GRANT_MINUTES
  ) {
    return c.json({ error: `allow_pattern_minutes must be ${PATTERN_GRANT_MINUTES}` }, 400);
  }
  const allowPatternMinutes = body?.allow_pattern_minutes === PATTERN_GRANT_MINUTES ? PATTERN_GRANT_MINUTES : undefined;
  const id = c.req.param("id");
  if (allowPatternMinutes === PATTERN_GRANT_MINUTES) {
    const precheck = await c.env.DB.prepare(
      "SELECT severity FROM approvals WHERE id = ? AND owner_admin_id = ?",
    )
      .bind(id, a.owner_admin_id)
      .first<{ severity: string }>();
    if (precheck?.severity === "critical") {
      return c.json({ error: "15-minute pattern grants are not allowed for critical actions" }, 400);
    }
  }
  const nowSec = nowSeconds();
  const nonce = randomChallenge();
  const res = await c.env.DB.prepare(
    `UPDATE approvals SET challenge_nonce = ?, challenge_expires_at = ?
     WHERE id = ? AND owner_admin_id = ? AND state = 'pending' AND expires_at >= ?`,
  )
    .bind(nonce, nowSec + APPROVE_CHALLENGE_TTL_SEC, id, a.owner_admin_id, nowSec)
    .run();
  if ((res.meta?.changes ?? 0) === 0) return c.json({ error: "This request is no longer waiting" }, 409);
  const row = await c.env.DB.prepare("SELECT request_hash FROM approvals WHERE id = ?").bind(id).first<{ request_hash: string }>();
  if (!row) return c.json({ error: "Approval not found" }, 404);
  return c.json({
    challenge: await approvalChallenge(id, row.request_hash, nonce, allowPatternMinutes),
    credential_id: a.passkey_credential_id,
    rp_id: relyingParty(c.env).rpId,
  });
});

interface AssertionBody {
  client_data_json?: string;
  authenticator_data?: string;
  signature?: string;
  allow_pattern_minutes?: unknown;
}

async function checkAssertion(c: Context<ApproverApp>, body: AssertionBody | null, challenge: string): Promise<boolean> {
  const a = c.get("approver");
  const signature = decodeField(body?.signature, 128);
  if (!signature) return false;
  if (a.key_type === "ecdsa_p256") {
    try {
      return await verifyRawEcdsaP256(JSON.parse(a.passkey_public_key) as JsonWebKey, challenge, signature);
    } catch {
      return false;
    }
  }
  const clientData = decodeField(body?.client_data_json, 2048);
  const authData = decodeField(body?.authenticator_data, 1024);
  if (!clientData || !authData) return false;
  try {
    const { signCount } = await verifyAssertion({
      clientDataJSON: clientData,
      authenticatorData: authData,
      signature,
      publicKeyJwk: JSON.parse(a.passkey_public_key) as JsonWebKey,
      storedSignCount: a.passkey_sign_count,
      expect: { challenge, ...relyingParty(c.env) },
    });
    if (signCount > a.passkey_sign_count) {
      const table = a._pending ? "pending_approvers" : "approvers";
      const upd = await c.env.DB.prepare(
        `UPDATE ${table} SET passkey_sign_count = ? WHERE id = ? AND passkey_sign_count = ?`,
      )
        .bind(signCount, a.id, a.passkey_sign_count)
        .run();
      if ((upd.meta?.changes ?? 0) === 0) return false;
      a.passkey_sign_count = signCount;
    }
    return true;
  } catch {
    return false;
  }
}

approverRoutes.post("/approvals/:id/approve", async (c) => {
  const a = c.get("approver");
  if (a.verified_at === null) return c.json({ error: "Finish setting up this phone first" }, 409);
  const id = c.req.param("id");
  const nowSec = nowSeconds();
  const body = (await c.req.json().catch(() => null)) as AssertionBody | null;
  if (
    body?.allow_pattern_minutes !== undefined &&
    body.allow_pattern_minutes !== null &&
    body.allow_pattern_minutes !== PATTERN_GRANT_MINUTES
  ) {
    return c.json({ error: `allow_pattern_minutes must be ${PATTERN_GRANT_MINUTES}` }, 400);
  }
  const row = await c.env.DB.prepare(
    "SELECT request_hash, severity, challenge_nonce, challenge_expires_at FROM approvals WHERE id = ? AND owner_admin_id = ?",
  )
    .bind(id, a.owner_admin_id)
    .first<{ request_hash: string; severity: string; challenge_nonce: string | null; challenge_expires_at: number | null }>();
  if (!row) return c.json({ error: "Approval not found" }, 404);
  if (body?.allow_pattern_minutes === PATTERN_GRANT_MINUTES && row.severity === "critical") {
    return c.json({ error: "15-minute pattern grants are not allowed for critical actions" }, 400);
  }
  if (!row.challenge_nonce) return c.json({ error: "Tap Approve again" }, 400);
  // Burn the nonce first: each passkey prompt can be used for one attempt only.
  const burned = await c.env.DB.prepare("UPDATE approvals SET challenge_nonce = NULL, challenge_expires_at = NULL WHERE id = ? AND challenge_nonce = ?")
    .bind(id, row.challenge_nonce)
    .run();
  if ((burned.meta?.changes ?? 0) === 0 || (row.challenge_expires_at ?? 0) < nowSec) return c.json({ error: "Tap Approve again" }, 400);
  const allowPatternMinutes = body?.allow_pattern_minutes === PATTERN_GRANT_MINUTES ? PATTERN_GRANT_MINUTES : undefined;
  const challenge = await approvalChallenge(id, row.request_hash, row.challenge_nonce, allowPatternMinutes);
  if (!(await checkAssertion(c, body, challenge))) return c.json({ error: "Face ID or fingerprint check failed. Nothing was approved." }, 403);

  // Slide server-side 90-day TTL on verified cryptographic approval
  await c.env.DB.prepare("UPDATE approvers SET expires_at = ?, last_seen_at = ? WHERE id = ?")
    .bind(nowSec + APPROVER_TTL_SEC, nowSec, a.id)
    .run();

  const ip = clientIp(c.req.raw);
  const result = await decideApproval(c.env.DB, a.owner_admin_id, id, "approved", a.owner_admin_id, ip, nowSec);
  if (!result.ok) return c.json({ error: result.error }, result.status);
  if (body?.allow_pattern_minutes === PATTERN_GRANT_MINUTES) {
    const approval = await c.env.DB.prepare(
      "SELECT device_id, scope, service, method, host, path, severity FROM approvals WHERE id = ? AND owner_admin_id = ?",
    )
      .bind(id, a.owner_admin_id)
      .first<Pick<ApprovalRow, "device_id" | "scope" | "service" | "method" | "host" | "path" | "severity">>();
    if (approval) {
      const grant = await createPatternGrant(
        c.env.DB,
        a.owner_admin_id,
        approval,
        PATTERN_GRANT_MINUTES,
        nowSec,
        ip,
        a.owner_admin_id,
      );
      return c.json({ ok: true, pattern_grant: grant });
    }
  }
  return c.json({ ok: true });
});

// Enrolment test: proves the passkey/ECDSA key works on this phone before it can approve or replace an incumbent phone.
approverRoutes.post("/verify/challenge", async (c) => {
  const a = c.get("approver");
  const challenge = await storeChallenge(c.env.DB, a.owner_admin_id, "verify", nowSeconds());
  return c.json({ challenge, credential_id: a.passkey_credential_id, rp_id: relyingParty(c.env).rpId });
});

approverRoutes.post("/verify", async (c) => {
  const a = c.get("approver");
  const nowSec = nowSeconds();
  const body = (await c.req.json().catch(() => null)) as AssertionBody | null;
  const challenge = await takeChallenge(c.env.DB, a.owner_admin_id, "verify", nowSec);
  if (!challenge) return c.json({ error: "Test timed out. Try again." }, 400);
  if (!(await checkAssertion(c, body, challenge))) return c.json({ error: "Face ID or fingerprint check failed." }, 403);

  if (a._pending) {
    const delPending = await c.env.DB.prepare(
      "DELETE FROM pending_approvers WHERE id = ? AND owner_admin_id = ? AND expires_at > ?",
    )
      .bind(a.id, a.owner_admin_id, nowSec)
      .run();
    if ((delPending.meta?.changes ?? 0) === 0) {
      return c.json({ error: "Phone setup expired. Start setup again." }, 401);
    }
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM approvers WHERE owner_admin_id = ?").bind(a.owner_admin_id),
      c.env.DB.prepare(
        `INSERT INTO approvers
           (id, owner_admin_id, label, token_hash, push_endpoint, push_p256dh, push_auth, push_error,
            push_transport, key_type, passkey_credential_id, passkey_public_key, passkey_sign_count,
            lock_screen_detail, verified_at, created_at, last_seen_at, expires_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
      ).bind(
        a.id,
        a.owner_admin_id,
        a.label,
        a.token_hash,
        a.push_endpoint,
        a.push_p256dh,
        a.push_auth,
        a.push_transport ?? "webpush",
        a.key_type ?? "webauthn",
        a.passkey_credential_id,
        a.passkey_public_key,
        a.passkey_sign_count,
        a.lock_screen_detail ?? "full",
        nowSec,
        a.created_at,
        nowSec,
        nowSec + APPROVER_TTL_SEC,
      ),
    ]);
  } else {
    await c.env.DB.batch([
      c.env.DB.prepare("DELETE FROM pending_approvers WHERE owner_admin_id = ?").bind(a.owner_admin_id),
      c.env.DB.prepare("UPDATE approvers SET verified_at = ?, expires_at = ?, last_seen_at = ? WHERE id = ?").bind(
        nowSec,
        nowSec + APPROVER_TTL_SEC,
        nowSec,
        a.id,
      ),
    ]);
  }

  return c.json({ ok: true });
});
