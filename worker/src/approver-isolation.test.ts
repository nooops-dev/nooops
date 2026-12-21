// The phone's approver credential must open nothing in the dashboard (PHONE_APPROVAL §3A).
// Uses the real requireAdmin, unlike the other approval tests.
import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { Hono } from "hono";
import { afterEach, beforeEach, expect, it } from "vitest";
import { adminRoutes } from "./admin.js";
import { approverRoutes } from "./approvers.js";
import { sha256Hex } from "./crypto.js";
import type { Env } from "./env.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const app = new Hono<{ Bindings: Env }>().route("/api/approver", approverRoutes).route("/api", adminRoutes);
const token = "nooops_apv_synthetic";
let db: InstanceType<typeof DatabaseSync>;

const env = () =>
  ({
    DB: {
      prepare: (sql: string) => {
        const bound = (args: (string | number | null)[]) => ({
          first: () => db.prepare(sql).get(...args) ?? null,
          all: () => ({ results: db.prepare(sql).all(...args) }),
          run: () => ({ meta: db.prepare(sql).run(...args) }),
        });
        return { ...bound([]), bind: (...args: (string | number | null)[]) => bound(args) };
      },
    },
    KEK_B64: btoa("x".repeat(32)), KEK_VERSION: "1", APP_ORIGIN: "https://nooops.dev",
  }) as unknown as Env;

beforeEach(async () => {
  db = new DatabaseSync(":memory:");
  const dir = new URL("../migrations/", import.meta.url);
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) db.exec(readFileSync(new URL(file, dir), "utf8"));
  db.exec("INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, created_at) VALUES ('a', 'a@example.org', '', '', '', '', 0)");
  db.prepare(`INSERT INTO approvers(id, owner_admin_id, token_hash, push_endpoint, push_p256dh, push_auth, passkey_credential_id, passkey_public_key, verified_at, created_at)
    VALUES ('apv', 'a', ?, '', '', '', '', '{}', 1, 0)`).run(await sha256Hex(token));
});
afterEach(() => db.close());

it("works on the phone endpoints and nowhere else", async () => {
  const asCookie = (name: string) => ({ cookie: `${name}=${token}`, origin: "https://nooops.dev", "x-nooops-approver": "1", "x-csrf-token": token });
  expect((await app.request("/api/approver/approvals", { headers: asCookie("nooops_approver") }, env())).status).toBe(200);

  const dashboard: [string, string][] = [
    ["GET", "/api/approvals"], ["POST", "/api/approvals/apr_x/approve"], ["POST", "/api/approvals/apr_x/deny"],
    ["GET", "/api/approval-rules"], ["PATCH", "/api/approval-rules/all"], ["GET", "/api/approvers"], ["DELETE", "/api/approvers"],
    ["POST", "/api/approvers/enroll/options"], ["GET", "/api/secrets"], ["GET", "/api/devices"], ["DELETE", "/api/devices/d"],
    ["GET", "/api/audit"], ["GET", "/api/tree"], ["POST", "/api/services"],
  ];
  for (const [method, path] of dashboard) {
    const attempts: Record<string, string>[] = [asCookie("nooops_approver"), asCookie("nooops_session"), { authorization: "Bearer " + token }, { "x-api-key": token }];
    for (const headers of attempts) {
      const res = await app.request(path, { method, headers: { "content-type": "application/json", ...headers }, body: method === "GET" ? undefined : "{}" }, env());
      expect([401, 403], `${method} ${path}`).toContain(res.status);
    }
  }
});
