import { expect, it, vi } from "vitest";
import { createRequire } from "node:module";
import { readFileSync } from "node:fs";
import { newsletterRoutes } from "./newsletter.js";
const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");

it("requires a single-use email confirmation before subscribing", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(new URL("../migrations/0007_newsletter.sql", import.meta.url), "utf8"));
  const d1 = { prepare: (sql: string) => ({ bind: (...args: (string | number)[]) => ({
    run: async () => ({ meta: db.prepare(sql).run(...args) }),
    first: async () => db.prepare(sql).get(...args) ?? null,
  }) }) };
  let link = "";
  const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
    const body = JSON.parse(String(init?.body));
    link = body.text.match(/https:\/\/nooops\.dev\/newsletter\/confirm#[a-f0-9]+/)[0];
    return new Response(JSON.stringify({ id: "test" }), { status: 200 });
  });
  const env = { DB: d1, RESEND_API_KEY: "test", APP_ORIGIN: "https://nooops.dev" };
  const request = (path: string, body: object) => newsletterRoutes.request(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) }, env as never);
  try {
    expect((await request("/subscribe", { email: "Person@example.com" })).status).toBe(400);
    expect((await request("/subscribe", { email: "Person@example.com", acceptedPolicy: true })).status).toBe(200);
    expect(db.prepare("SELECT confirmed_at FROM newsletter_subscriptions").get()?.confirmed_at).toBeNull();
    const token = link.split("#")[1];
    expect((await request("/confirm", { token: "bad" })).status).toBe(400);
    expect((await request("/confirm", { token })).status).toBe(200);
    expect(db.prepare("SELECT confirmed_at FROM newsletter_subscriptions").get()?.confirmed_at).toBeTruthy();
    expect((await request("/confirm", { token })).status).toBe(400);
  } finally { fetchMock.mockRestore(); db.close(); }
});

it("enforces M18 15-minute token cooldown, 3/day per-email cap across IPs, List-Unsubscribe headers, and HMAC unsubscribe", async () => {
  const db = new DatabaseSync(":memory:");
  db.exec(readFileSync(new URL("../migrations/0007_newsletter.sql", import.meta.url), "utf8"));
  const d1 = {
    prepare: (sql: string) => ({
      bind: (...args: (string | number)[]) => ({
        run: async () => ({ meta: db.prepare(sql).run(...args) }),
        first: async () => db.prepare(sql).get(...args) ?? null,
      }),
    }),
  };
  const sentPayloads: Array<{ text: string; headers?: Record<string, string> }> = [];
  const fetchMock = vi.spyOn(globalThis, "fetch").mockImplementation(async (_input, init) => {
    sentPayloads.push(JSON.parse(String(init?.body)));
    return new Response(JSON.stringify({ id: "mail-id" }), { status: 200 });
  });
  let nowMs = 1_800_000_000_000;
  const dateSpy = vi.spyOn(Date, "now").mockImplementation(() => nowMs);
  const env = {
    DB: d1,
    RESEND_API_KEY: "test",
    APP_ORIGIN: "https://nooops.dev",
    KEK_B64: btoa("n".repeat(32)),
  };
  const sub = (email: string, ip: string) =>
    newsletterRoutes.request(
      "/subscribe",
      {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": ip },
        body: JSON.stringify({ email, acceptedPolicy: true }),
      },
      env as never,
    );

  try {
    // 1st request sends confirmation email with List-Unsubscribe + One-Click header
    expect((await sub("Reader@Example.com", "198.51.100.10")).status).toBe(200);
    expect(sentPayloads).toHaveLength(1);
    const firstToken = sentPayloads[0]!.text.match(/#([a-f0-9]{64})/)![1]!;
    const unsubHeader = sentPayloads[0]!.headers?.["List-Unsubscribe"] ?? "";
    expect(unsubHeader).toMatch(/^<https:\/\/nooops\.dev\/api\/newsletter\/unsubscribe\?email=reader%40example\.com&token=[a-f0-9]{64}>$/);
    expect(sentPayloads[0]!.headers?.["List-Unsubscribe-Post"]).toBe("List-Unsubscribe=One-Click");

    // Within 15-min cooldown (e.g. +5 min from a different IP), existing pending token is NOT overwritten
    nowMs += 5 * 60_000;
    expect((await sub("reader@example.com", "198.51.100.11")).status).toBe(200);
    expect(sentPayloads).toHaveLength(1);

    // After 16 min (+16m), 2nd daily email is allowed; after another 2h (+136m), 3rd daily email is allowed
    nowMs += 15 * 60_000;
    expect((await sub("reader@example.com", "198.51.100.12")).status).toBe(200);
    expect(sentPayloads).toHaveLength(2);

    nowMs += 2 * 3600_000; // Crosses hourly cleanup boundary; 24h email bucket must survive!
    expect((await sub("reader@example.com", "198.51.100.13")).status).toBe(200);
    expect(sentPayloads).toHaveLength(3);

    // 4th attempt within the same 24h window hits the per-email daily cap (429)
    nowMs += 20 * 60_000;
    const fourth = await sub("reader@example.com", "198.51.100.14");
    expect(fourth.status).toBe(429);
    expect(Number(fourth.headers.get("Retry-After"))).toBeGreaterThan(0);
    expect(firstToken).toHaveLength(64);

    // Unsubscribe rejects bad HMAC token and removes subscription on valid GET or POST
    const unsubUrl = new URL(unsubHeader.slice(1, -1));
    const unsubToken = unsubUrl.searchParams.get("token")!;

    const badUnsub = await newsletterRoutes.request(
      `/unsubscribe?email=reader@example.com&token=${"0".repeat(64)}`,
      { method: "GET" },
      env as never,
    );
    expect(badUnsub.status).toBe(400);
    expect(db.prepare("SELECT email FROM newsletter_subscriptions").all()).toHaveLength(1);

    const goodUnsub = await newsletterRoutes.request(
      `/unsubscribe?email=reader@example.com&token=${unsubToken}`,
      { method: "POST" },
      env as never,
    );
    expect(goodUnsub.status).toBe(200);
    expect(db.prepare("SELECT email FROM newsletter_subscriptions").all()).toHaveLength(0);
  } finally {
    dateSpy.mockRestore();
    fetchMock.mockRestore();
    db.close();
  }
});
