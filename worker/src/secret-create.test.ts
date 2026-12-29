import { expect, it, vi } from "vitest";
vi.mock("./auth.js", async (load) => {
  const actual = await load<typeof import("./auth.js")>();
  return { ...actual, requireAdmin: async (c: any, next: () => Promise<void>) => { c.set("admin", { adminId: "owner" }); await next(); } };
});
import { adminRoutes } from "./admin.js";

it("creates a secret with enc_scheme=2 envelope DEK without TOTP, sanitizes nickname, and validates rate limits and list caps", async () => {
  const inserts: unknown[][] = [];
  let dekRow: { wrapped_dek_b64: string; dek_iv_b64: string; kek_version: number } | null = null;
  const db = { prepare: (sql: string) => ({ bind: (...args: unknown[]) => ({
    first: async () =>
      sql.includes("FROM admin_deks")
        ? dekRow
        : sql.includes("FROM repos")
          ? { id: "repo" }
          : sql.includes("FROM orgs")
            ? { id: "org" }
            : null,
    run: async () => {
      if (sql.includes("INSERT OR IGNORE INTO admin_deks") && !dekRow) {
        dekRow = {
          wrapped_dek_b64: String(args[1]),
          dek_iv_b64: String(args[2]),
          kek_version: Number(args[3]),
        };
      }
      if (sql.includes("INSERT INTO secrets")) inserts.push(args);
      return { meta: { changes: 1 } };
    },
  }) }) };
  const env = { DB: db, KEK_B64: btoa("x".repeat(32)), KEK_VERSION: "1" };
  const create = (rate?: unknown, options = {}) => adminRoutes.request("/secrets", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ org_id: "org", service: "openai", value: "test-key", ...options, ...(rate === undefined ? {} : { rate_per_minute: rate }) }) }, env as never);
  expect((await create(undefined, { nickname: "Prod\u202E\u0007 Key" })).status).toBe(201);
  expect(inserts[0]![5]).toBe("Prod Key");
  expect(inserts[0]![11]).toBe(0);
  expect(inserts[0]![17]).toBe(2);
  expect((await create(30)).status).toBe(201);
  expect(inserts[1]![11]).toBe(30);
  const github = { service: "github", repo_id: "repo" };
  expect((await create(undefined, github)).status).toBe(201);
  expect(inserts[2]![12]).toBeNull();
  expect((await create(undefined, { ...github, access_preset: "read" })).status).toBe(201);
  expect(JSON.parse(inserts[3]![12] as string)).toEqual([{ methods: ["GET", "HEAD"], path_prefix: "/" }]);
  expect((await create(-1)).status).toBe(400);
  expect((await create(2.5)).status).toBe(400);
  expect((await create(undefined, { selected_repo_ids: Array.from({ length: 501 }, (_, i) => `r-${i}`) })).status).toBe(400);
});
