import { describe, expect, it } from "vitest";
import app from "./index.js";
import type { Env } from "./env.js";

async function signPayload(secret: string, body: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    new TextEncoder().encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = await crypto.subtle.sign("HMAC", key, new TextEncoder().encode(body));
  const hex = Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
  return `sha256=${hex}`;
}

function makeEnv(secret?: string): Env {
  return {
    DB: {} as D1Database,
    KEK_B64: "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=",
    KEK_VERSION: "v1",
    APP_ORIGIN: "https://app.nooops.dev",
    ...(secret ? { GITHUB_MARKETPLACE_WEBHOOK_SECRET: secret } : {}),
  };
}

describe("POST /api/github/marketplace/webhook", () => {
  const SECRET = "test-marketplace-webhook-secret-0123456789";

  it("returns 404 when webhook secret is not configured (self-hosted default)", async () => {
    const res = await app.request(
      "https://app.nooops.dev/api/github/marketplace/webhook",
      {
        method: "POST",
        headers: { "content-type": "application/json", "x-github-event": "ping" },
        body: JSON.stringify({ zen: "Keep it logically awesome." }),
      },
      makeEnv(),
    );
    expect(res.status).toBe(404);
  });

  it("returns 401 when signature header is missing or invalid", async () => {
    const body = JSON.stringify({ action: "purchased" });

    const missing = await app.request(
      "https://app.nooops.dev/api/github/marketplace/webhook",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-github-event": "marketplace_purchase",
        },
        body,
      },
      makeEnv(SECRET),
    );
    expect(missing.status).toBe(401);

    const wrong = await app.request(
      "https://app.nooops.dev/api/github/marketplace/webhook",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-github-event": "marketplace_purchase",
          "x-hub-signature-256": await signPayload("wrong-secret", body),
        },
        body,
      },
      makeEnv(SECRET),
    );
    expect(wrong.status).toBe(401);
  });

  it("accepts a validly signed ping event", async () => {
    const body = JSON.stringify({ zen: "Responsive is better than fast." });
    const sig = await signPayload(SECRET, body);

    const res = await app.request(
      "https://app.nooops.dev/api/github/marketplace/webhook",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-github-event": "ping",
          "x-hub-signature-256": sig,
        },
        body,
      },
      makeEnv(SECRET),
    );
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toBe("no-store");
    expect(await res.json()).toEqual({ ok: true, event: "ping" });
  });

  it("accepts validly signed marketplace_purchase lifecycle events", async () => {
    for (const action of ["purchased", "changed", "cancelled"]) {
      const body = JSON.stringify({
        action,
        marketplace_purchase: {
          account: { id: 12345, login: "octocat", type: "User" },
          plan: { id: 1, name: "Free", monthly_price_in_cents: 0 },
        },
      });
      const sig = await signPayload(SECRET, body);

      const res = await app.request(
        "https://app.nooops.dev/api/github/marketplace/webhook",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            "x-github-event": "marketplace_purchase",
            "x-hub-signature-256": sig,
          },
          body,
        },
        makeEnv(SECRET),
      );
      expect(res.status).toBe(200);
      expect(await res.json()).toEqual({
        ok: true,
        event: "marketplace_purchase",
        action,
      });
    }
  });

  it("returns 400 on validly signed invalid JSON", async () => {
    const body = "{not-json";
    const sig = await signPayload(SECRET, body);

    const res = await app.request(
      "https://app.nooops.dev/api/github/marketplace/webhook",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-github-event": "marketplace_purchase",
          "x-hub-signature-256": sig,
        },
        body,
      },
      makeEnv(SECRET),
    );
    expect(res.status).toBe(400);
  });
});
