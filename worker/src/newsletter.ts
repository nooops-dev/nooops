import { Hono, type Context } from "hono";
import type { Env } from "./env.js";
import { constantTimeEqual, hmacSha256Hex, sha256Hex } from "./crypto.js";
import { clientIp } from "./device.js";
import { sendNoOopsEmail, renderNoOopsEmailHtml } from "./email.js";

const te = new TextEncoder();
const EMAIL_RE = /^[^\s@<>"'/]+@[^\s@<>"'/]+\.[^\s@<>"'/]{2,}$/;
const SUBSCRIBE_COOLDOWN_SEC = 900; // 15 minutes between resends for an unexpired pending token
const EMAIL_DAILY_LIMIT = 3; // 1 initial signup + max 2 resends per 24h
const RATE_RETENTION_SEC = 2 * 86_400;

function safeOrigin(appOrigin: string | undefined): string {
  try {
    return new URL(appOrigin || "https://nooops.dev").origin;
  } catch {
    return "https://nooops.dev";
  }
}

export const newsletterRoutes = new Hono<{ Bindings: Env }>();

newsletterRoutes.use("*", async (c, next) => {
  await next();
  c.header("Cache-Control", "private, no-store");
});

newsletterRoutes.post("/subscribe", async (c) => {
  const body = (await c.req.json().catch(() => null)) as {
    email?: unknown;
    acceptedPolicy?: unknown;
  } | null;
  if (body?.acceptedPolicy !== true) {
    return c.json({ error: "Please agree to the Privacy Policy and Terms of Service." }, 400);
  }
  const email = typeof body?.email === "string" ? body.email.trim().toLowerCase() : "";
  if (email.length > 120 || !EMAIL_RE.test(email)) {
    return c.json({ error: "Enter a valid email address." }, 400);
  }

  const now = Math.floor(Date.now() / 1000);
  const ip = clientIp(c.req.raw);
  const ipBucket = await sha256Hex(`newsletter|${ip}`);
  const hourWindow = Math.floor(now / 3600) * 3600;

  await c.env.DB.prepare("DELETE FROM newsletter_rate_limits WHERE window_start < ?")
    .bind(now - RATE_RETENTION_SEC)
    .run();

  const ipRate = await c.env.DB.prepare(
    `INSERT INTO newsletter_rate_limits (bucket, window_start, count) VALUES (?, ?, 1)
     ON CONFLICT(bucket) DO UPDATE SET
       count = CASE WHEN window_start = excluded.window_start THEN count + 1 ELSE 1 END,
       window_start = excluded.window_start
     WHERE window_start != excluded.window_start OR count < 10`,
  )
    .bind(ipBucket, hourWindow)
    .run();
  if (!ipRate.meta.changes) {
    c.header("Retry-After", String(Math.max(1, hourWindow + 3600 - now)));
    return c.json({ error: "Too many requests. Please try again later." }, 429);
  }

  await c.env.DB.prepare(
    "DELETE FROM newsletter_subscriptions WHERE confirmed_at IS NULL AND token_expires < ?",
  )
    .bind(now)
    .run();

  const current = await c.env.DB.prepare(
    "SELECT requested_at, confirmed_at, token_expires FROM newsletter_subscriptions WHERE email = ?",
  )
    .bind(email)
    .first<{ requested_at: number; confirmed_at: number | null; token_expires: number | null }>();

  if (
    current?.confirmed_at ||
    (current && (current.token_expires ?? 0) >= now && current.requested_at > now - SUBSCRIBE_COOLDOWN_SEC)
  ) {
    return c.json({ ok: true });
  }

  const emailBucket = await sha256Hex(`newsletter_email|${email}`);
  const dayWindow = Math.floor(now / 86_400) * 86_400;
  const emailRate = await c.env.DB.prepare(
    `INSERT INTO newsletter_rate_limits (bucket, window_start, count) VALUES (?, ?, 1)
     ON CONFLICT(bucket) DO UPDATE SET
       count = CASE WHEN window_start = excluded.window_start THEN count + 1 ELSE 1 END,
       window_start = excluded.window_start
     WHERE window_start != excluded.window_start OR count < ?`,
  )
    .bind(emailBucket, dayWindow, EMAIL_DAILY_LIMIT)
    .run();
  if (!emailRate.meta.changes) {
    c.header("Retry-After", String(Math.max(1, dayWindow + 86_400 - now)));
    return c.json({ error: "Too many requests for this email address. Please try again later." }, 429);
  }

  const token = Array.from(crypto.getRandomValues(new Uint8Array(32)), (b) =>
    b.toString(16).padStart(2, "0"),
  ).join("");
  const hash = await sha256Hex(token);
  await c.env.DB.prepare(
    `INSERT INTO newsletter_subscriptions (email, token_hash, token_expires, requested_at) VALUES (?, ?, ?, ?)
     ON CONFLICT(email) DO UPDATE SET
       token_hash = excluded.token_hash,
       token_expires = excluded.token_expires,
       requested_at = excluded.requested_at
     WHERE newsletter_subscriptions.confirmed_at IS NULL`,
  )
    .bind(email, hash, now + 86_400, now)
    .run();

  const origin = safeOrigin(c.env.APP_ORIGIN);
  const url = `${origin}/newsletter/confirm#${token}`;
  let unsubUrl: string | null = null;
  let mailHeaders: Record<string, string> | undefined;
  if (c.env.KEK_B64) {
    const unsubToken = await hmacSha256Hex(c.env.KEK_B64, "newsletter-unsub", email);
    unsubUrl = `${origin}/api/newsletter/unsubscribe?email=${encodeURIComponent(email)}&token=${unsubToken}`;
    mailHeaders = {
      "List-Unsubscribe": `<${unsubUrl}>`,
      "List-Unsubscribe-Post": "List-Unsubscribe=One-Click",
    };
  }

  const unsubFooter = unsubUrl
    ? `\n\nUnsubscribe or stop future newsletter emails: ${unsubUrl}`
    : "";
  const sent = await sendNoOopsEmail(c.env, {
    to: email,
    subject: "Confirm your NoOops newsletter signup",
    text: `Confirm your newsletter signup: ${url}\n\nThis link expires in 24 hours. If you did not request this, ignore this email.${unsubFooter}`,
    html: renderNoOopsEmailHtml({
      eyebrow: "Newsletter",
      title: "Confirm your email",
      bodyHtml: "Confirm that you would like to receive NoOops updates.",
      ctaLabel: "Confirm signup",
      ctaUrl: url,
      footerNote: "This link expires in 24 hours. If you did not request this, ignore this email.",
    }),
    headers: mailHeaders,
  });
  if (!sent.sent) {
    await c.env.DB.prepare(
      "DELETE FROM newsletter_subscriptions WHERE email = ? AND token_hash = ? AND confirmed_at IS NULL",
    )
      .bind(email, hash)
      .run();
    return c.json({ error: "We could not send the confirmation email. Please try again later." }, 503);
  }
  return c.json({ ok: true });
});

newsletterRoutes.post("/confirm", async (c) => {
  const now = Math.floor(Date.now() / 1000);
  const ip = clientIp(c.req.raw);
  const bucket = await sha256Hex(`newsletter_confirm|${ip}`);
  const windowStart = Math.floor(now / 3600) * 3600;
  await c.env.DB.prepare("DELETE FROM newsletter_rate_limits WHERE window_start < ?")
    .bind(now - RATE_RETENTION_SEC)
    .run();
  const rate = await c.env.DB.prepare(
    `INSERT INTO newsletter_rate_limits (bucket, window_start, count) VALUES (?, ?, 1)
     ON CONFLICT(bucket) DO UPDATE SET
       count = CASE WHEN window_start = excluded.window_start THEN count + 1 ELSE 1 END,
       window_start = excluded.window_start
     WHERE window_start != excluded.window_start OR count < 20`,
  )
    .bind(bucket, windowStart)
    .run();
  if (!rate.meta.changes) {
    c.header("Retry-After", String(Math.max(1, windowStart + 3600 - now)));
    return c.json({ error: "Too many requests. Please try again later." }, 429);
  }
  const body = (await c.req.json().catch(() => null)) as { token?: unknown } | null;
  if (typeof body?.token !== "string" || !/^[a-f0-9]{64}$/.test(body.token)) {
    return c.json({ error: "This confirmation link is invalid or expired." }, 400);
  }
  const hash = await sha256Hex(body.token);
  const result = await c.env.DB.prepare(
    "UPDATE newsletter_subscriptions SET confirmed_at = ?, token_hash = NULL, token_expires = NULL WHERE token_hash = ? AND token_expires >= ? AND confirmed_at IS NULL",
  )
    .bind(now, hash, now)
    .run();
  if (!result.meta.changes) {
    return c.json({ error: "This confirmation link is invalid or expired." }, 400);
  }
  return c.json({ ok: true });
});

async function handleUnsubscribe(c: Context<{ Bindings: Env }>): Promise<Response> {
  const now = Math.floor(Date.now() / 1000);
  const ip = clientIp(c.req.raw);
  const bucket = await sha256Hex(`newsletter_unsub|${ip}`);
  const windowStart = Math.floor(now / 3600) * 3600;
  const rate = await c.env.DB.prepare(
    `INSERT INTO newsletter_rate_limits (bucket, window_start, count) VALUES (?, ?, 1)
     ON CONFLICT(bucket) DO UPDATE SET
       count = CASE WHEN window_start = excluded.window_start THEN count + 1 ELSE 1 END,
       window_start = excluded.window_start
     WHERE window_start != excluded.window_start OR count < 20`,
  )
    .bind(bucket, windowStart)
    .run();
  if (!rate.meta.changes) {
    c.header("Retry-After", String(Math.max(1, windowStart + 3600 - now)));
    return c.json({ error: "Too many requests. Please try again later." }, 429);
  }

  let email = (c.req.query("email") ?? "").trim().toLowerCase();
  let token = (c.req.query("token") ?? "").trim().toLowerCase();
  if ((!email || !token) && c.req.method === "POST") {
    const body = (await c.req.json().catch(() => null)) as {
      email?: unknown;
      token?: unknown;
    } | null;
    if (!email && typeof body?.email === "string") email = body.email.trim().toLowerCase();
    if (!token && typeof body?.token === "string") token = body.token.trim().toLowerCase();
  }

  if (!c.env.KEK_B64 || !email || email.length > 120 || !EMAIL_RE.test(email) || !/^[a-f0-9]{64}$/.test(token)) {
    return c.json({ error: "Invalid unsubscribe link." }, 400);
  }

  const expected = await hmacSha256Hex(c.env.KEK_B64, "newsletter-unsub", email);
  if (!constantTimeEqual(te.encode(token), te.encode(expected))) {
    return c.json({ error: "Invalid unsubscribe link." }, 400);
  }

  await c.env.DB.prepare("DELETE FROM newsletter_subscriptions WHERE email = ?")
    .bind(email)
    .run();

  if (c.req.method === "GET" && (c.req.header("accept") ?? "").includes("text/html")) {
    return c.html(
      `<!doctype html><html lang="en"><meta charset="utf-8"><title>Unsubscribed | NoOops</title><body style="background:#0B141C;color:#DAE3EE;font-family:sans-serif;padding:40px;text-align:center;"><h1>Unsubscribed</h1><p>You have been unsubscribed from NoOops newsletter updates.</p></body></html>`,
    );
  }
  return c.json({ ok: true });
}

newsletterRoutes.get("/unsubscribe", handleUnsubscribe);
newsletterRoutes.post("/unsubscribe", handleUnsubscribe);
