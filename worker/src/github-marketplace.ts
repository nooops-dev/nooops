import type { Context } from "hono";
import type { Env } from "./env.js";
import { constantTimeEqual } from "./crypto.js";

const MAX_WEBHOOK_BYTES = 262_144;
const SIGNATURE_RE = /^sha256=([0-9a-f]{64})$/i;
const KNOWN_PURCHASE_ACTIONS = new Set([
  "purchased",
  "changed",
  "cancelled",
  "pending_change",
  "pending_change_cancelled",
]);

function hexToBytes(hex: string): Uint8Array {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

async function verifyGitHubSignature(
  secret: string,
  rawBody: Uint8Array<ArrayBuffer>,
  headerValue: string | undefined,
): Promise<boolean> {
  if (!headerValue) return false;
  const match = SIGNATURE_RE.exec(headerValue.trim());
  if (!match) return false;

  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const expected = new Uint8Array(await crypto.subtle.sign("HMAC", key, rawBody));
  const provided = hexToBytes(match[1]!);
  return constantTimeEqual(expected, provided);
}

/**
 * GitHub Marketplace webhook receiver (POST /api/github/marketplace/webhook).
 * Dormant (404) when GITHUB_MARKETPLACE_WEBHOOK_SECRET is unset (e.g. self-hosted installs).
 */
export async function handleGitHubMarketplaceWebhook(
  c: Context<{ Bindings: Env }>,
): Promise<Response> {
  c.header("Cache-Control", "no-store");

  const secret = c.env.GITHUB_MARKETPLACE_WEBHOOK_SECRET?.trim();
  if (!secret) {
    return c.json({ error: "Not configured" }, 404);
  }

  const contentLength = Number(c.req.header("content-length") ?? "0");
  if (Number.isFinite(contentLength) && contentLength > MAX_WEBHOOK_BYTES) {
    return c.json({ error: "Payload too large" }, 413);
  }

  const rawBody = new Uint8Array(await c.req.arrayBuffer());
  if (rawBody.byteLength > MAX_WEBHOOK_BYTES) {
    return c.json({ error: "Payload too large" }, 413);
  }

  const signature = c.req.header("x-hub-signature-256");
  const valid = await verifyGitHubSignature(secret, rawBody, signature);
  if (!valid) {
    return c.json({ error: "Invalid signature" }, 401);
  }

  let payload: Record<string, unknown>;
  try {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(rawBody));
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      return c.json({ error: "Invalid JSON payload" }, 400);
    }
    payload = parsed as Record<string, unknown>;
  } catch {
    return c.json({ error: "Invalid JSON payload" }, 400);
  }

  const event = (c.req.header("x-github-event") ?? "").trim().toLowerCase();
  if (event === "ping") {
    return c.json({ ok: true, event: "ping" }, 200);
  }

  if (event === "marketplace_purchase") {
    const action = typeof payload.action === "string" ? payload.action : "";
    if (!KNOWN_PURCHASE_ACTIONS.has(action)) {
      return c.json({ ok: true, event, ignored: true }, 200);
    }
    return c.json({ ok: true, event, action }, 200);
  }

  return c.json({ ok: true, event: event || "unknown", ignored: true }, 200);
}
