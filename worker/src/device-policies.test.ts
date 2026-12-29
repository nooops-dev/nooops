import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { Hono } from "hono";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./auth.js", async (load) => {
  const actual = await load<typeof import("./auth.js")>();
  return {
    ...actual,
    requireAdmin: async (c: { set: (k: string, v: unknown) => void }, next: () => Promise<void>) => {
      c.set("admin", { adminId: "a", username: "test@example.org", sessionId: "s", csrfToken: "csrf" });
      await next();
    },
  };
});

import { adminRoutes } from "./admin.js";
import { buildSecretAad, encryptWithAad, fromBase32, generateTotpAtStep, importKek, sha256Hex } from "./crypto.js";
import { deviceRoutes } from "./device.js";
import type { Env } from "./env.js";
import { proxyRoutes } from "./proxy.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const app = new Hono<{ Bindings: Env }>()
  .route("/api/device", deviceRoutes)
  .route("/api", adminRoutes)
  .route("/s", proxyRoutes);

const keyB64 = btoa("x".repeat(32));
const totpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const resendCred = "synthetic-resend-key";
const rawToken = "nooops_dev_policy_test_token";
let db: InstanceType<typeof DatabaseSync>;

const upstream = vi.fn(async () => Response.json({ ok: true }, { status: 200 }));

function makeD1(sqlite: InstanceType<typeof DatabaseSync>): D1Database {
  return {
    prepare(sql: string) {
      let args: unknown[] = [];
      const stmt = sqlite.prepare(sql);
      const bound = {
        bind(...values: unknown[]) {
          args = values;
          return bound;
        },
        async first<T>() {
          return (stmt.get(...(args as never[])) as T | undefined) ?? null;
        },
        async all<T>() {
          return { results: stmt.all(...(args as never[])) as T[] };
        },
        async run() {
          const r = stmt.run(...(args as never[]));
          return { meta: { changes: Number(r.changes) } };
        },
      };
      return bound;
    },
    async batch(statements: Array<{ run: () => Promise<unknown> }>) {
      const results = [];
      for (const s of statements) {
        results.push(await s.run());
      }
      return results;
    },
  } as unknown as D1Database;
}

function makeEnv(): Env {
  return {
    DB: makeD1(db),
    KEK_B64: keyB64,
    KEK_VERSION: "1",
    APP_ORIGIN: "https://nooops.dev",
  } as Env;
}

async function proxyCall(method: string, service = "resend", path = "/emails") {
  return app.request(
    `/s/team/project/${service}${path}`,
    {
      method,
      headers: { authorization: `Bearer ${rawToken}` },
    },
    makeEnv(),
  );
}

beforeEach(async () => {
  vi.stubGlobal("fetch", upstream);
  vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000); // 2027-01-15T08:00:00.000Z
  db = new DatabaseSync(":memory:");
  const dir = new URL("../migrations/", import.meta.url);
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
    db.exec(readFileSync(new URL(file, dir), "utf8"));
  }
  const kek = await importKek(keyB64);
  const encTotp = await encryptWithAad(kek, totpSecret, "totp|a");
  db.prepare(
    `INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, totp_enabled, created_at)
     VALUES ('a', 'test@example.org', '', '', ?, ?, 1, 0)`,
  ).run(encTotp.ciphertextB64, encTotp.ivB64);
  db.exec(`
    INSERT INTO orgs(id, slug, display_name, owner_admin_id, created_at) VALUES ('o', 'team', 'Team', 'a', 0);
    INSERT INTO repos(id, org_id, name, created_at) VALUES ('r', 'o', 'project', 0);
  `);
  db.prepare(
    `INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id)
     VALUES ('d1', 'laptop', ?, '["team/project"]', '', '', 0, 0, 'a')`,
  ).run(await sha256Hex(rawToken));
  const aad = buildSecretAad({ secretId: "k1", orgId: "o", repoId: "r", service: "resend" });
  const encSecret = await encryptWithAad(kek, resendCred, aad);
  db.prepare(
    `INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
     VALUES ('k1', 'o', 'r', 'resend', ?, ?, ?, 0, 100)`,
  ).run(encSecret.ciphertextB64, encSecret.ivB64, resendCred.length);
});

afterEach(() => {
  db.close();
  upstream.mockClear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("device policies and daily limits", () => {
  it("preserves concurrent usage and refuses stale policy edits", async () => {
    const patchDuring = (change: string) => {
      const env = makeEnv();
      const prepare = env.DB.prepare.bind(env.DB);
      env.DB.prepare = (sql: string) => {
        if (sql.includes("RETURNING calls_used")) db.exec(change);
        return prepare(sql);
      };
      return app.request("/api/devices/d1", {
        method: "PATCH", headers: { "content-type": "application/json" },
        body: JSON.stringify({ name: "updated" }),
      }, env);
    };
    const usage = await patchDuring("UPDATE devices SET calls_used = 7, daily_calls_used = 3");
    expect(usage.status).toBe(200);
    expect(await usage.json()).toMatchObject({ calls_used: 7, daily_calls_used: 3 });
    const conflict = await patchDuring("UPDATE devices SET daily_spend_limit_micro_usd = 0, github_repo_only = 1");
    expect(conflict.status).toBe(409);
    expect(db.prepare("SELECT daily_spend_limit_micro_usd, github_repo_only FROM devices").get())
      .toMatchObject({ daily_spend_limit_micro_usd: 0, github_repo_only: 1 });
  });

  it.each(["github", "github-rw"])("limits %s REST paths to the selected repository", async (service) => {
    const secretId = "repo-test";
    const enc = await encryptWithAad(await importKek(keyB64), "synthetic-key",
      buildSecretAad({ secretId, orgId: "o", repoId: "r", service }));
    db.prepare(
      `INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
       VALUES (?, 'o', 'r', ?, ?, ?, 13, 0, 100)`,
    ).run(secretId, service, enc.ciphertextB64, enc.ivB64);
    const patch = (body: unknown) => app.request("/api/devices/d1", {
      method: "PATCH", headers: { "content-type": "application/json" }, body: JSON.stringify(body),
    }, makeEnv());
    expect((await patch({ github_repo_only: "false" })).status).toBe(400);
    expect((await patch({ github_repo_only: true })).status).toBe(200);
    expect((await patch({ github_repo_only: false })).status).toBe(400);
    expect((await patch({ name: "review" })).status).toBe(200);
    for (const path of ["/repos/team/project-two", "/repos/other/project", "/user", "/graphql", "/repos/team"]) {
      const result = await proxyCall("GET", service, path);
      expect(result.status).toBe(403);
      expect(result.headers.get("x-nooops-blocked")).toBe("policy_blocked");
    }
    expect(upstream).not.toHaveBeenCalled();
    expect(db.prepare("SELECT calls_used FROM devices WHERE id = 'd1'").get()).toMatchObject({ calls_used: 0 });
    expect((await proxyCall("GET", service, "/repos/Team/Project/issues?page=1")).status).toBe(200);
    expect((await proxyCall("GET", "resend")).status).toBe(200);
    expect((await patch({ reset_calls: "true" })).status).toBe(400);
    expect(db.prepare("SELECT calls_used FROM devices WHERE id = 'd1'").get()).toMatchObject({ calls_used: 2 });
    const totp_code = await generateTotpAtStep(fromBase32(totpSecret), Math.floor(Date.now() / 30000));
    expect((await patch({ github_repo_only: false, totp_code })).status).toBe(200);
    expect((await proxyCall("GET", service, "/user")).status).toBe(200);
  });

  it("enforces read-only policy preset (allows GET/HEAD/OPTIONS, blocks mutations with 403)", async () => {
    db.exec("UPDATE devices SET policy_preset = 'read-only' WHERE id = 'd1'");

    for (const method of ["POST", "PUT", "PATCH", "DELETE"]) {
      const res = await proxyCall(method);
      expect(res.status).toBe(403);
      expect(res.headers.get("x-nooops-blocked")).toBe("policy_blocked");
      expect(await res.json()).toMatchObject({
        error: {
          type: "nooops_blocked",
          code: "policy_blocked",
          message: expect.stringContaining("read-only"),
        },
      });
    }
    expect(upstream).not.toHaveBeenCalled();

    const rowAfterBlocked = db.prepare("SELECT calls_used, daily_calls_used FROM devices WHERE id = 'd1'").get() as {
      calls_used: number;
      daily_calls_used: number;
    };
    expect(rowAfterBlocked).toEqual({ calls_used: 0, daily_calls_used: 0 });

    const audit = db
      .prepare("SELECT outcome, status FROM audit_log WHERE actor_id = 'd1' ORDER BY rowid DESC LIMIT 1")
      .get() as { outcome: string; status: number };
    expect(audit).toEqual({ outcome: "policy_blocked", status: 403 });

    for (const method of ["GET", "HEAD", "OPTIONS"]) {
      const res = await proxyCall(method);
      expect(res.status).toBe(200);
    }
    expect(upstream).toHaveBeenCalledTimes(3);
  });

  it("enforces developer policy preset (blocks DELETE, allows GET and POST)", async () => {
    db.exec("UPDATE devices SET policy_preset = 'developer' WHERE id = 'd1'");

    const delRes = await proxyCall("DELETE");
    expect(delRes.status).toBe(403);
    expect(delRes.headers.get("x-nooops-blocked")).toBe("policy_blocked");
    expect(await delRes.json()).toMatchObject({
      error: {
        type: "nooops_blocked",
        code: "policy_blocked",
        message: expect.stringContaining("developer policy"),
      },
    });
    expect(upstream).not.toHaveBeenCalled();

    const audit = db
      .prepare("SELECT outcome, status FROM audit_log WHERE actor_id = 'd1' ORDER BY rowid DESC LIMIT 1")
      .get() as { outcome: string; status: number };
    expect(audit).toEqual({ outcome: "policy_blocked", status: 403 });

    expect((await proxyCall("GET")).status).toBe(200);
    expect((await proxyCall("POST")).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(2);
  });

  it("enforces allowed_services_json allowlist before calling upstream", async () => {
    db.exec(`UPDATE devices SET allowed_services_json = '["openai","github"]' WHERE id = 'd1'`);

    const blocked = await proxyCall("GET", "resend", "/emails");
    expect(blocked.status).toBe(403);
    expect(blocked.headers.get("x-nooops-blocked")).toBe("policy_blocked");
    expect(await blocked.json()).toMatchObject({
      error: {
        type: "nooops_blocked",
        code: "policy_blocked",
        message: expect.stringContaining("not allowed"),
      },
    });
    expect(upstream).not.toHaveBeenCalled();

    const audit = db
      .prepare("SELECT outcome, service, status FROM audit_log WHERE actor_id = 'd1' ORDER BY rowid DESC LIMIT 1")
      .get() as { outcome: string; service: string; status: number };
    expect(audit).toEqual({ outcome: "policy_blocked", service: "resend", status: 403 });

    db.exec(`UPDATE devices SET allowed_services_json = '["resend","github"]' WHERE id = 'd1'`);
    expect((await proxyCall("GET", "resend", "/emails")).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);
  });

  it("enforces daily_call_limit and resets automatically on a new UTC day", async () => {
    db.exec("UPDATE devices SET daily_call_limit = 2 WHERE id = 'd1'");
    const day1 = new Date(1_800_000_000_000).toISOString().slice(0, 10);

    expect((await proxyCall("GET")).status).toBe(200);
    expect((await proxyCall("GET")).status).toBe(200);

    const limited = await proxyCall("GET");
    expect(limited.status).toBe(429);
    expect(limited.headers.get("x-nooops-blocked")).toBe("daily_cap_reached");
    expect(await limited.json()).toMatchObject({
      error: {
        type: "nooops_blocked",
        code: "daily_cap_reached",
        message: expect.stringContaining("daily call limit (2)"),
      },
    });
    expect(upstream).toHaveBeenCalledTimes(2);

    const rowDay1 = db
      .prepare("SELECT calls_used, daily_calls_used, daily_calls_day FROM devices WHERE id = 'd1'")
      .get() as { calls_used: number; daily_calls_used: number; daily_calls_day: string | null };
    expect(rowDay1).toEqual({ calls_used: 2, daily_calls_used: 2, daily_calls_day: day1 });

    const audit = db
      .prepare("SELECT outcome, status FROM audit_log WHERE actor_id = 'd1' ORDER BY rowid DESC LIMIT 1")
      .get() as { outcome: string; status: number };
    expect(audit).toEqual({ outcome: "daily_cap_reached", status: 429 });

    // Advance clock to next UTC day (+24h) -> daily counter resets atomically
    const day2Ms = 1_800_000_000_000 + 86_400_000;
    const day2 = new Date(day2Ms).toISOString().slice(0, 10);
    vi.spyOn(Date, "now").mockReturnValue(day2Ms);

    expect((await proxyCall("GET")).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(3);

    const rowDay2 = db
      .prepare("SELECT calls_used, daily_calls_used, daily_calls_day FROM devices WHERE id = 'd1'")
      .get() as { calls_used: number; daily_calls_used: number; daily_calls_day: string | null };
    expect(rowDay2).toEqual({ calls_used: 3, daily_calls_used: 1, daily_calls_day: day2 });
  });

  it("distinguishes total max_calls cap from daily_call_limit when both are configured", async () => {
    db.exec("UPDATE devices SET max_calls = 1, daily_call_limit = 10 WHERE id = 'd1'");

    expect((await proxyCall("GET")).status).toBe(200);
    const capped = await proxyCall("GET");
    expect(capped.status).toBe(429);
    expect(capped.headers.get("x-nooops-blocked")).toBe("call_cap_reached");
    expect(await capped.json()).toMatchObject({
      error: {
        type: "nooops_blocked",
        code: "call_cap_reached",
        message: expect.stringContaining("total call cap (1)"),
      },
    });

    const audit = db
      .prepare("SELECT outcome FROM audit_log WHERE actor_id = 'd1' ORDER BY rowid DESC LIMIT 1")
      .get() as { outcome: string };
    expect(audit.outcome).toBe("call_cap_reached");
  });

  it("persists policy fields through admin approve, /poll metadata, GET /devices, and PATCH /devices/:id", async () => {
    const env = makeEnv();
    const step = Math.floor(Date.now() / 1000 / 30);
    const totpCode = await generateTotpAtStep(fromBase32(totpSecret), step);

    // 1. Start device pairing
    const startRes = await app.request(
      "/api/device/start",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scope: "team/project", os: "linux" }),
      },
      env,
    );
    expect(startRes.status).toBe(200);
    const started = (await startRes.json()) as { user_code: string; device_code: string };

    // 2. Reject invalid policy inputs on approve
    const badPolicy = await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: started.user_code,
          scopes: ["team/project"],
          policy_preset: "superuser",
          totp_code: totpCode,
        }),
      },
      env,
    );
    expect(badPolicy.status).toBe(400);

    const badDaily = await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: started.user_code,
          scopes: ["team/project"],
          daily_call_limit: -5,
          totp_code: totpCode,
        }),
      },
      env,
    );
    expect(badDaily.status).toBe(400);

    for (const invalid of [-1, 0.5, "0", Number.MAX_SAFE_INTEGER + 1]) {
      const response = await app.request("/api/device/approve", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: started.user_code, scopes: ["team/project"], totp_code: totpCode,
          daily_spend_limit_micro_usd: invalid,
        }),
      }, env);
      expect(response.status).toBe(400);
      expect(await response.text()).toContain("daily_spend_limit_micro_usd");
    }

    // 3. A zero spend cap must apply before the device can make its first call.
    const approveRes = await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: started.user_code,
          scopes: ["team/project"],
          max_calls: 500,
          policy_preset: "developer",
          allowed_services: ["OpenAI", "github"],
          daily_call_limit: 25,
          daily_spend_limit_micro_usd: 0,
          github_repo_only: true,
          totp_code: totpCode,
        }),
      },
      env,
    );
    expect(approveRes.status).toBe(200);

    // 4. Poll with storage_backend & cli_version
    const pollRes = await app.request(
      "/api/device/poll",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          device_code: started.device_code,
          device_name: "workstation",
          storage_backend: "keychain",
          cli_version: "0.5.0",
        }),
      },
      env,
    );
    expect(pollRes.status).toBe(200);
    const polled = (await pollRes.json()) as { status: string; device_id: string; device_token: string };
    expect(polled.status).toBe("approved");

    const first = await app.request("/s/team/project/openai/v1/models", {
      headers: { authorization: "Bearer " + polled.device_token },
    }, env);
    expect(first.status).toBe(429);
    expect(first.headers.get("x-nooops-blocked")).toBe("spend_cap_reached");
    expect(upstream).not.toHaveBeenCalled();

    // 5. GET /api/devices returns all policy and metadata columns
    const listRes = await app.request("/api/devices", { method: "GET" }, env);
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as { devices: Array<Record<string, unknown>> };
    const dev = listJson.devices.find((d) => d.id === polled.device_id);
    expect(dev).toBeDefined();
    expect(dev).toMatchObject({
      name: "workstation",
      policy_preset: "developer",
      allowed_services_json: '["openai","github"]',
      daily_call_limit: 25,
      daily_spend_limit_micro_usd: 0,
      github_repo_only: 1,
      daily_calls_used: 0,
      daily_calls_day: null,
      storage_backend: "keychain",
      cli_version: "0.5.0",
    });

    // 6. Simulate usage then PATCH /api/devices/:id to update policy and reset counters
    db.prepare(
      "UPDATE devices SET calls_used = 12, daily_calls_used = 7, daily_calls_day = '2027-01-15' WHERE id = ?",
    ).run(polled.device_id);

    // Weakening (clearing allowed_services, raising daily_call_limit, reset_calls) requires TOTP step-up
    const patchNoTotp = await app.request(
      `/api/devices/${polled.device_id}`,
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          policy_preset: "read-only",
          allowed_services: null,
          daily_call_limit: 100,
          reset_calls: true,
        }),
      },
      env,
    );
    expect(patchNoTotp.status).toBe(400);

    const patchRes = await app.request(
      `/api/devices/${polled.device_id}`,
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          policy_preset: "read-only",
          allowed_services: null,
          daily_call_limit: 100,
          reset_calls: true,
          totp_code: totpCode,
        }),
      },
      env,
    );
    expect(patchRes.status).toBe(200);
    expect(await patchRes.json()).toMatchObject({
      ok: true,
      policy_preset: "read-only",
      allowed_services: null,
      daily_call_limit: 100,
      calls_used: 0,
      daily_calls_used: 0,
      daily_calls_day: null,
    });

    const deviceUpdateAudit = db
      .prepare("SELECT outcome FROM audit_log WHERE outcome = 'device_updated' AND scope = ?")
      .get(polled.device_id) as { outcome: string } | undefined;
    expect(deviceUpdateAudit?.outcome).toBe("device_updated");

    // 7. Re-pair same device name with unsafe storage_backend/cli_version -> creates a brand-new device row (H11)
    const start2 = (await (
      await app.request(
        "/api/device/start",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ scope: "team/project" }),
        },
        env,
      )
    ).json()) as { user_code: string; device_code: string };

    await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: start2.user_code,
          scopes: ["team/project"],
          policy_preset: "full",
          daily_call_limit: null,
          totp_code: totpCode,
        }),
      },
      env,
    );

    const poll2 = await app.request(
      "/api/device/poll",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          device_code: start2.device_code,
          device_name: "workstation",
          storage_backend: "<script>alert(1)</script>",
          cli_version: "a".repeat(33),
        }),
      },
      env,
    );
    expect(poll2.status).toBe(200);
    const polled2 = (await poll2.json()) as { status: string; device_id: string };
    expect(polled2.device_id).not.toBe(polled.device_id);

    const newDeviceRow = db
      .prepare(
        "SELECT policy_preset, allowed_services_json, daily_call_limit, daily_calls_used, daily_calls_day, storage_backend, cli_version FROM devices WHERE id = ?",
      )
      .get(polled2.device_id) as Record<string, unknown>;
    expect(newDeviceRow).toEqual({
      policy_preset: "full",
      allowed_services_json: null,
      daily_call_limit: null,
      daily_calls_used: 0,
      daily_calls_day: null,
      storage_backend: null,
      cli_version: null,
    });

    // Original device row remains untouched (not overwritten by same-name pairing)
    const oldDeviceRow = db
      .prepare("SELECT policy_preset, daily_call_limit FROM devices WHERE id = ?")
      .get(polled.device_id) as { policy_preset: string; daily_call_limit: number | null };
    expect(oldDeviceRow).toEqual({ policy_preset: "read-only", daily_call_limit: 100 });
  });

  it("treats duplicate POST /api/device/approve by the same admin as idempotent while returning 404 for unknown codes", async () => {
    const env = makeEnv();
    const step = Math.floor(Date.now() / 1000 / 30);
    const totpCode = await generateTotpAtStep(fromBase32(totpSecret), step);

    const startRes = await app.request(
      "/api/device/start",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scope: "team/project", os: "linux" }),
      },
      env,
    );
    expect(startRes.status).toBe(200);
    const started = (await startRes.json()) as { user_code: string };

    const firstApprove = await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: started.user_code,
          scopes: ["team/project"],
          totp_code: totpCode,
        }),
      },
      env,
    );
    expect(firstApprove.status).toBe(200);
    expect(await firstApprove.json()).toEqual({ ok: true });

    const duplicateApprove = await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: started.user_code,
          scopes: ["team/project"],
          totp_code: totpCode,
        }),
      },
      env,
    );
    expect(duplicateApprove.status).toBe(200);
    expect(await duplicateApprove.json()).toEqual({ ok: true, already_approved: true });

    const missingApprove = await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: "ZZZZ-ZZZZ",
          scopes: ["team/project"],
          totp_code: totpCode,
        }),
      },
      env,
    );
    expect(missingApprove.status).toBe(404);
    expect(await missingApprove.json()).toEqual({
      error: "Pairing code not found, already used, or expired",
    });
  });

  it("prevents /api/device/poll multi-token race and never un-revokes existing devices by name (H11)", async () => {
    const env = makeEnv();
    const step = Math.floor(Date.now() / 1000 / 30);
    const totpCode = await generateTotpAtStep(fromBase32(totpSecret), step);

    // Revoke existing device named "laptop"
    db.exec("UPDATE devices SET revoked_at = 1799999000 WHERE id = 'd1'");

    const startRes = await app.request(
      "/api/device/start",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ scope: "team/project" }),
      },
      env,
    );
    const started = (await startRes.json()) as { user_code: string; device_code: string };

    await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: started.user_code,
          scopes: ["team/project"],
          totp_code: totpCode,
        }),
      },
      env,
    );

    // Simulate concurrent polls: bypass slow_down by advancing clock between or calling concurrently at same timestamp
    const [p1, p2] = await Promise.all([
      app.request(
        "/api/device/poll",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ device_code: started.device_code, device_name: "laptop" }),
        },
        env,
      ),
      app.request(
        "/api/device/poll",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ device_code: started.device_code, device_name: "laptop" }),
        },
        env,
      ),
    ]);
    const statuses = [p1.status, p2.status].sort();
    expect(statuses[0]).toBe(200);
    expect([400, 409, 429]).toContain(statuses[1]);

    // Only one new device row was minted, and the revoked 'd1' device stays revoked
    const revokedOld = db.prepare("SELECT revoked_at FROM devices WHERE id = 'd1'").get() as { revoked_at: number | null };
    expect(revokedOld.revoked_at).toBe(1799999000);
    const activeLaptops = db
      .prepare("SELECT id FROM devices WHERE name = 'laptop' AND revoked_at IS NULL")
      .all() as Array<{ id: string }>;
    expect(activeLaptops).toHaveLength(1);
    expect(activeLaptops[0]!.id).not.toBe("d1");
  });

  it("enforces TOTP step-up on all PATCH /api/devices/:id weakenings, rejects empty allowed_services, and gates quiet-deny resume (H12, M8)", async () => {
    const env = makeEnv();
    const step = Math.floor(Date.now() / 1000 / 30);
    const totpCode = await generateTotpAtStep(fromBase32(totpSecret), step);
    const nowSec = Math.floor(Date.now() / 1000);

    // Restrict d1 first (tightening needs no TOTP)
    const tighten = await app.request(
      "/api/devices/d1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          policy_preset: "read-only",
          allowed_services: ["openai"],
          max_calls: 50,
          daily_call_limit: 10,
          ttl_seconds: 3600,
        }),
      },
      env,
    );
    expect(tighten.status).toBe(200);

    // Reject empty allowed_services array (fail closed, not open to all services)
    const emptyAllowed = await app.request(
      "/api/devices/d1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ allowed_services: [] }),
      },
      env,
    );
    expect(emptyAllowed.status).toBe(400);

    // Every weakening axis MUST fail with 400 when totp_code is omitted
    const weakeningPayloads = [
      { scopes: ["*"] },
      { scopes: ["team/project", "team/other"] },
      { policy_preset: "developer" },
      { policy_preset: "full" },
      { allowed_services: ["openai", "stripe"] },
      { allowed_services: null },
      { max_calls: 100 },
      { max_calls: null },
      { daily_call_limit: 20 },
      { daily_call_limit: null },
      { reset_calls: true },
      { ttl_seconds: 7200 },
      { ttl_seconds: null },
    ];
    for (const payload of weakeningPayloads) {
      const r = await app.request(
        "/api/devices/d1",
        {
          method: "PATCH",
          headers: { "content-type": "application/json" },
          body: JSON.stringify(payload),
        },
        env,
      );
      expect(r.status, JSON.stringify(payload)).toBe(400);
    }

    // With valid TOTP, widening succeeds
    const widenOk = await app.request(
      "/api/devices/d1",
      {
        method: "PATCH",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          policy_preset: "developer",
          max_calls: 100,
          ttl_seconds: 7200,
          totp_code: totpCode,
        }),
      },
      env,
    );
    expect(widenOk.status).toBe(200);

    // Quiet-deny: pausing needs no TOTP, lifting (minutes: 0) REQUIRES TOTP
    const pauseRes = await app.request(
      "/api/devices/d1/quiet-deny",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ minutes: 30 }),
      },
      env,
    );
    expect(pauseRes.status).toBe(200);

    const resumeNoTotp = await app.request(
      "/api/devices/d1/quiet-deny",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ minutes: 0 }),
      },
      env,
    );
    expect(resumeNoTotp.status).toBe(400);

    const resumeWithTotp = await app.request(
      "/api/devices/d1/quiet-deny",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ minutes: 0, totp_code: totpCode }),
      },
      env,
    );
    expect(resumeWithTotp.status).toBe(200);

    // M8: /device/pending & /device/deny only act on pending unexpired requests and audit denials
    const start3 = (await (
      await app.request(
        "/api/device/start",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ scope: "team/project" }),
        },
        env,
      )
    ).json()) as { user_code: string };

    expect((await app.request(`/api/device/pending?code=${start3.user_code}`, { method: "GET" }, env)).status).toBe(200);
    const denyRes = await app.request(
      "/api/device/deny",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ user_code: start3.user_code }),
      },
      env,
    );
    expect(denyRes.status).toBe(200);
    const denyAudit = db
      .prepare("SELECT outcome FROM audit_log WHERE outcome = 'device_denied' AND scope = ?")
      .get(start3.user_code) as { outcome: string } | undefined;
    expect(denyAudit?.outcome).toBe("device_denied");

    // Subsequent pending/deny on non-pending request must return 404
    expect((await app.request(`/api/device/pending?code=${start3.user_code}`, { method: "GET" }, env)).status).toBe(404);
    expect(
      (
        await app.request(
          "/api/device/deny",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ user_code: start3.user_code }),
          },
          env,
        )
      ).status,
    ).toBe(404);

    // Expired pending request must also return 404 on /pending and /deny
    db.prepare(
      `INSERT INTO device_requests (id, user_code, device_code_hash, confirmation_phrase, ip, user_agent, status, expires_at, created_at)
       VALUES ('exp1', 'EXPD-CODE', 'exp-hash', 'amber-oak-pine', '1.2.3.4', 'cli', 'pending', ?, ?)`,
    ).run(nowSec - 10, nowSec - 310);
    expect((await app.request("/api/device/pending?code=EXPD-CODE", { method: "GET" }, env)).status).toBe(404);
    expect(
      (
        await app.request(
          "/api/device/deny",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ user_code: "EXPD-CODE" }),
          },
          env,
        )
      ).status,
    ).toBe(404);
  });

  it("sanitizes bidi/ANSI spoofing in device pairing fields and preserves approved status when poll validation fails (M26)", async () => {
    const env = makeEnv();
    const step = Math.floor(Date.now() / 1000 / 30);
    const totpCode = await generateTotpAtStep(fromBase32(totpSecret), step);

    const startRes = await app.request(
      "/api/device/start",
      {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "user-agent": "cli\u00ad\x1b[31m/1.0",
        },
        body: JSON.stringify({ scope: "team/project\u200b", os: "linux\u202e\x1b[2J" }),
      },
      env,
    );
    expect(startRes.status).toBe(200);
    const started = (await startRes.json()) as { user_code: string; device_code: string };

    const reqRow = db
      .prepare("SELECT user_agent, os, requested_scope FROM device_requests WHERE user_code = ?")
      .get(started.user_code) as { user_agent: string; os: string; requested_scope: string };
    expect(reqRow.user_agent).toBe("cli/1.0");
    expect(reqRow.os).toBe("linux");
    expect(reqRow.requested_scope).toBe("team/project");

    await app.request(
      "/api/device/approve",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          user_code: started.user_code,
          scopes: ["team/project"],
          totp_code: totpCode,
        }),
      },
      env,
    );

    // Corrupt scopes_json to non-array before polling -> must reject 400 WITHOUT burning status to 'consumed'
    db.prepare(`UPDATE device_requests SET scopes_json = '"*"' WHERE user_code = ?`).run(started.user_code);
    const badPoll = await app.request(
      "/api/device/poll",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ device_code: started.device_code, device_name: "work\u202e\x1b[33mbox" }),
      },
      env,
    );
    expect(badPoll.status).toBe(400);
    const stillApproved = db
      .prepare("SELECT status FROM device_requests WHERE user_code = ?")
      .get(started.user_code) as { status: string };
    expect(stillApproved.status).toBe("approved");

    // Restore valid array scopes_json and advance past slow_down window -> poll now succeeds cleanly and sanitizes device_name
    db.prepare(`UPDATE device_requests SET scopes_json = '["team/project"]', last_polled_at = 0 WHERE user_code = ?`).run(
      started.user_code,
    );
    const okPoll = await app.request(
      "/api/device/poll",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ device_code: started.device_code, device_name: "work\u202e\x1b[33mbox" }),
      },
      env,
    );
    expect(okPoll.status).toBe(200);
    const okJson = (await okPoll.json()) as { device_id: string };
    const minted = db.prepare("SELECT name FROM devices WHERE id = ?").get(okJson.device_id) as { name: string };
    expect(minted.name).toBe("workbox");
  });
});
