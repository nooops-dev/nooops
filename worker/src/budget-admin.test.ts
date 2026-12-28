import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import { expect, it, vi } from "vitest";
import { adminRoutes } from "./admin.js";

vi.mock("./auth.js", async (load) => ({
  ...await load<typeof import("./auth.js")>(),
  requireAdmin: async (c: any, next: () => Promise<void>) => {
    c.set("admin", { adminId: "owner" });
    await next();
  },
  verifyAdminTotpStepUp: async (_db: unknown, _key: unknown, _id: string, code: string) =>
    code === "123456" ? { ok: true } : { ok: false, status: 403, error: "Invalid code" },
}));

it("restricts budget changes to the owner with step-up and retains counters on disable", async () => {
  const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
  const db = new DatabaseSync(":memory:");
  db.exec(`CREATE TABLE orgs (id TEXT PRIMARY KEY, owner_admin_id TEXT);
    CREATE TABLE secrets (id TEXT PRIMARY KEY, org_id TEXT);
    INSERT INTO orgs VALUES ('a','owner'),('b','other');
    INSERT INTO secrets VALUES ('key','a'),('other','b');`);
  db.exec(readFileSync(new URL("../migrations/0017_inference_budgets.sql", import.meta.url), "utf8"));
  const DB = { prepare: (sql: string) => ({ bind: (...args: (string | number)[]) => ({
    run: () => ({ meta: db.prepare(sql).run(...args) }),
    first: () => db.prepare(sql).get(...args),
  }) }) };
  const env = { DB, KEK_B64: btoa("x".repeat(32)) } as never;
  const policy = { models: ["demo"], maxInput: 100, maxOutput: 20, inputPrice: 1, outputPrice: 2, daily: 200, monthly: 400 };
  const put = (id: string, enabled = true, totp_code = "123456") =>
    adminRoutes.request("/secrets/" + id + "/budget", {
      method: "PUT", body: JSON.stringify({ policy, enabled, totp_code }),
      headers: { "content-type": "application/json" },
    }, env);
  try {
    expect((await put("other")).status).toBe(404);
    expect((await put("key", true, "000000")).status).toBe(403);
    expect((await put("key")).status).toBe(200);
    db.exec("UPDATE inference_budgets SET daily_reserved=50");
    expect((await put("key", false)).status).toBe(200);
    const result = await adminRoutes.request("/secrets/key/budget", {}, env);
    expect(await result.json()).toMatchObject({ policy, enabled: 0, daily_reserved: 50 });
  } finally {
    db.close();
  }
});
