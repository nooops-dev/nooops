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
import {
  PATTERN_GRANT_MINUTES,
  derivePathPrefix,
  evaluateRiskRules,
  matchRiskRules,
} from "./approvals.js";
import { estimateMicroUsd, extractLlmUsage } from "./budget.js";
import {
  buildSecretAad,
  encryptWithAad,
  fromBase32,
  generateTotpAtStep,
  importKek,
  sha256Hex,
} from "./crypto.js";
import { DECOY_TOKEN_PREFIX, decoyRoutes } from "./decoy.js";
import type { Env } from "./env.js";
import { proxyRoutes } from "./proxy.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const app = new Hono<{ Bindings: Env }>()
  .route("/api", adminRoutes)
  .route("/s", proxyRoutes)
  .route("/d", decoyRoutes);

const keyB64 = btoa("x".repeat(32));
const totpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
const deviceToken = "nooops_dev_trust_controls_test";
const BASE_MS = 1_800_000_000_000; // 2027-01-15T08:00:00.000Z
const bytes = (s: string) => new TextEncoder().encode(s);

let db: InstanceType<typeof DatabaseSync>;
const upstream = vi.fn(async (_url: string, _init?: RequestInit) => Response.json({ ok: true }));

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
      for (const s of statements) results.push(await s.run());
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
    APPROVAL_HOLD_MS: "0",
  } as Env;
}

async function freshTotp(offsetSteps = 0): Promise<string> {
  const step = Math.floor(Date.now() / 1000 / 30) + offsetSteps;
  return generateTotpAtStep(fromBase32(totpSecret), step);
}

async function seedSecret(id: string, service: string, value: string, ratePerMinute = 100) {
  const kek = await importKek(keyB64);
  const aad = buildSecretAad({ secretId: id, orgId: "o", repoId: "r", service });
  const enc = await encryptWithAad(kek, value, aad);
  db.prepare(
    `INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
     VALUES (?, 'o', 'r', ?, ?, ?, ?, 0, ?)`,
  ).run(id, service, enc.ciphertextB64, enc.ivB64, value.length, ratePerMinute);
}

function proxyReq(
  method: string,
  route: string,
  body?: string,
  headers: Record<string, string> = {},
) {
  return app.request(
    route,
    {
      method,
      body,
      headers: {
        authorization: `Bearer ${deviceToken}`,
        ...(body ? { "content-type": "application/json" } : {}),
        ...headers,
      },
    },
    makeEnv(),
  );
}

function adminReq(method: string, path: string, body?: unknown) {
  return app.request(
    `/api${path}`,
    {
      method,
      body: body === undefined ? undefined : JSON.stringify(body),
      headers: body === undefined ? {} : { "content-type": "application/json" },
    },
    makeEnv(),
  );
}

beforeEach(async () => {
  vi.stubGlobal("fetch", upstream);
  vi.spyOn(Date, "now").mockReturnValue(BASE_MS);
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
  ).run(await sha256Hex(deviceToken));
  await seedSecret("k-resend", "resend", "synthetic-resend-key", 100);
  await seedSecret("k-github", "github", "synthetic-github-key", 100);
  await seedSecret("k-openai", "openai", "synthetic-openai-key", 100);
  db.prepare(
    `INSERT INTO custom_services(id, owner_admin_id, config_json, created_at)
     VALUES ('anthropic', 'a', ?, 0)`,
  ).run(
    JSON.stringify({
      id: "anthropic",
      name: "Anthropic",
      base_url: "https://api.anthropic.com",
      auth_in: "header",
      auth_header: "x-api-key",
      auth_prefix: "",
      custom: true,
    }),
  );
  await seedSecret("k-anthropic", "anthropic", "synthetic-anthropic-key", 100);
  await seedSecret("k-stripe", "stripe", "synthetic-stripe-key", 100);
});

afterEach(() => {
  db.close();
  upstream.mockReset();
  upstream.mockImplementation(async () => Response.json({ ok: true }));
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("unified proxy block format", () => {
  it("returns nooops_blocked JSON with header for read-only, scope, rate-limit, budget, and spend-cap blocks", async () => {
    // 1. Read-only policy
    db.exec("UPDATE devices SET policy_preset = 'read-only' WHERE id = 'd1'");
    const ro = await proxyReq("POST", "/s/team/project/resend/emails", "{}");
    expect(ro.status).toBe(403);
    expect(ro.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(ro.headers.get("cache-control")).toBe("private, no-store");
    expect(ro.headers.get("x-nooops-blocked")).toBe("policy_blocked");
    expect(await ro.json()).toMatchObject({
      error: { type: "nooops_blocked", code: "policy_blocked", message: expect.any(String) },
    });

    // 2. Scope mismatch
    db.exec("UPDATE devices SET policy_preset = 'full' WHERE id = 'd1'");
    const sc = await proxyReq("GET", "/s/team/other/resend/emails");
    expect(sc.status).toBe(403);
    expect(sc.headers.get("x-nooops-blocked")).toBe("scope_mismatch");
    expect(await sc.json()).toMatchObject({
      error: { type: "nooops_blocked", code: "scope_mismatch" },
    });

    // 3. Rate limit
    db.exec("UPDATE secrets SET rate_per_minute = 1 WHERE id = 'k-resend'");
    expect((await proxyReq("GET", "/s/team/project/resend/emails")).status).toBe(200);
    const rl = await proxyReq("GET", "/s/team/project/resend/emails");
    expect(rl.status).toBe(429);
    expect(rl.headers.get("content-type")).toBe("application/json; charset=utf-8");
    expect(rl.headers.get("x-nooops-blocked")).toBe("rate_limited");
    expect(Number(rl.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
    expect(await rl.json()).toMatchObject({
      error: { type: "nooops_blocked", code: "rate_limited" },
    });

    // 4. Budget block
    const policy = {
      models: ["gpt-4o-mini"],
      maxInput: 500,
      maxOutput: 100,
      inputPrice: 1,
      outputPrice: 10,
      daily: 2000,
      monthly: 5000,
    };
    db.prepare("INSERT INTO inference_budgets(secret_id, policy) VALUES ('k-openai', ?)").run(
      JSON.stringify(policy),
    );
    const badBudget = await proxyReq(
      "POST",
      "/s/team/project/openai/v1/chat/completions",
      JSON.stringify({ model: "other-model", messages: [{ role: "user", content: "hi" }], max_tokens: 10 }),
    );
    expect(badBudget.status).toBe(403);
    expect(badBudget.headers.get("x-nooops-blocked")).toBe("budget_policy_blocked");
    expect(await badBudget.json()).toMatchObject({
      error: { type: "nooops_blocked", code: "budget_policy_blocked" },
    });

    // 5. Daily spend cap
    db.prepare(
      "UPDATE devices SET daily_spend_limit_micro_usd = 100, daily_spend_used_micro_usd = 100, daily_spend_day = ? WHERE id = 'd1'",
    ).run(new Date(BASE_MS).toISOString().slice(0, 10));
    const capRes = await proxyReq("POST", "/s/team/project/openai/v1/chat/completions", "{}");
    expect(capRes.status).toBe(429);
    expect(capRes.headers.get("x-nooops-blocked")).toBe("spend_cap_reached");
    expect(await capRes.json()).toMatchObject({
      error: { type: "nooops_blocked", code: "spend_cap_reached" },
    });
  });
});

describe("audited risk rules", () => {
  const none = new Set<string>();
  const match = (method: string, url: string, body?: string) =>
    matchRiskRules(method, new URL(url), body === undefined ? null : bytes(body), none)?.ruleIds ?? [];

  it("matches github.ruleset_change for POST/PUT/PATCH/DELETE", () => {
    for (const m of ["POST", "PUT", "PATCH", "DELETE"]) {
      const ids = match(m, "https://api.github.com/repos/acme/app/rulesets");
      expect(ids).toContain("github.ruleset_change");
      const ids2 = match(m, "https://api.github.com/repos/acme/app/rulesets/42");
      expect(ids2).toContain("github.ruleset_change");
    }
    expect(match("GET", "https://api.github.com/repos/acme/app/rulesets")).toEqual([]);
  });

  it("matches Stripe payment intent confirmation both on /confirm and when confirm=true in body", () => {
    expect(match("POST", "https://api.stripe.com/v1/payment_intents/pi_123/confirm")).toEqual([
      "stripe.charge",
    ]);
    expect(
      match("POST", "https://api.stripe.com/v1/payment_intents", "amount=1000&currency=usd&confirm=true"),
    ).toEqual(["stripe.charge"]);
    expect(
      match("POST", "https://api.stripe.com/v1/payment_intents", '{"amount":1000,"confirm":true}'),
    ).toEqual(["stripe.charge"]);
    expect(
      match("POST", "https://api.stripe.com/v1/payment_intents", "amount=1000&currency=usd&confirm=false"),
    ).toEqual([]);
    expect(
      match("POST", "https://api.stripe.com/v1/payment_intents", '{"amount":1000}'),
    ).toEqual([]);
  });

  it("matches Anthropic admin API keys and OpenAI organization endpoints", () => {
    expect(match("POST", "https://api.anthropic.com/v1/organizations/api_keys")).toEqual([
      "anthropic.admin_key_update",
    ]);
    expect(match("PATCH", "https://api.anthropic.com/v1/organizations/api_keys/key_123")).toEqual([
      "anthropic.admin_key_update",
    ]);
    expect(match("DELETE", "https://api.anthropic.com/v1/organizations/api_keys/key_123")).toEqual([
      "anthropic.admin_key_update",
      "generic.delete",
    ]);
    expect(match("POST", "https://api.openai.com/v1/organization/admin_api_keys")).toEqual([
      "openai.admin_keys",
    ]);
    expect(match("PATCH", "https://api.openai.com/v1/organization/projects/proj_1")).toEqual([
      "openai.admin_keys",
    ]);
    expect(match("POST", "https://api.openai.com/v1/organization")).toEqual(["openai.admin_keys"]);
  });
});

describe("15-minute approve-a-pattern grants (M4)", () => {
  it("derives safe path prefixes without stripping repo names or snake_case segments", () => {
    expect(derivePathPrefix("/repos/a/b/issues/1234")).toBe("/repos/a/b/issues/");
    expect(derivePathPrefix("/repos/acme/my_project")).toBe("/repos/acme/my_project");
    expect(derivePathPrefix("/repos/acme/12345")).toBe("/repos/acme/12345");
    expect(derivePathPrefix("/projects/tmp_sandbox")).toBe("/projects/tmp_sandbox");
    expect(derivePathPrefix("/v1/items/123")).toBe("/v1/items/123");
    expect(derivePathPrefix("/v1/charges/ch_12345678")).toBe("/v1/charges/");
    expect(derivePathPrefix("/v1/refunds")).toBe("/v1/refunds");
    expect(derivePathPrefix("/v1/orders/550e8400-e29b-41d4-a716-446655440000")).toBe("/v1/orders/");
    expect(derivePathPrefix("v1/refunds?x=1")).toBe("/v1/refunds");
    expect(derivePathPrefix("/")).toBe("/");
  });

  it("holds, approves with 15-min grant, enforces scope/quiet-deny/critical bans, and honors revoke/expiry", async () => {
    // Seed a second repo so we can verify scope isolation (H2)
    db.exec(`INSERT INTO repos(id, org_id, name, created_at) VALUES ('r2', 'o', 'other-project', 0);`);
    db.exec(`UPDATE devices SET scopes_json = '["team/project","team/other-project"]' WHERE id = 'd1'`);
    const kek = await importKek(keyB64);
    const enc2 = await encryptWithAad(
      kek,
      "synthetic-resend-key-2",
      buildSecretAad({ secretId: "k-resend-2", orgId: "o", repoId: "r2", service: "resend" }),
    );
    db.prepare(
      `INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
       VALUES ('k-resend-2', 'o', 'r2', 'resend', ?, ?, 22, 0, 100)`,
    ).run(enc2.ciphertextB64, enc2.ivB64);

    // Reject 15-minute pattern grants for critical approvals (H4)
    const critHeld = await proxyReq("DELETE", "/s/team/project/github/repos/team/project");
    expect(critHeld.status).toBe(403);
    const critId = ((await critHeld.json()) as { error: { approval_id: string } }).error.approval_id;
    const critPattern = await adminReq("POST", `/approvals/${critId}/approve`, {
      totp_code: await freshTotp(),
      allow_pattern_minutes: PATTERN_GRANT_MINUTES,
    });
    expect(critPattern.status).toBe(400);
    expect(await critPattern.json()).toMatchObject({
      error: "15-minute pattern grants are not allowed for critical actions",
    });

    // Hold a risky DELETE on Resend v1/emails/1234 (high severity: generic.delete, >=2 parent segments)
    const held = await proxyReq("DELETE", "/s/team/project/resend/v1/emails/1234");
    expect(held.status).toBe(403);
    const heldJson = (await held.json()) as { error: { type: string; approval_id: string } };
    expect(heldJson.error.type).toBe("nooops_approval");
    const approvalId = heldJson.error.approval_id;

    // Reject invalid allow_pattern_minutes (60)
    const bad = await adminReq("POST", `/approvals/${approvalId}/approve`, {
      totp_code: await freshTotp(),
      allow_pattern_minutes: 60,
    });
    expect(bad.status).toBe(400);

    // Approve with allow_pattern_minutes: 15
    const approved = await adminReq("POST", `/approvals/${approvalId}/approve`, {
      totp_code: await freshTotp(),
      allow_pattern_minutes: PATTERN_GRANT_MINUTES,
    });
    expect(approved.status).toBe(200);
    const approvedJson = (await approved.json()) as {
      ok: boolean;
      pattern_grant: { id: string; path_prefix: string; expires_at: number };
    };
    expect(approvedJson.pattern_grant.path_prefix).toBe("/v1/emails/");

    const auditGranted = db
      .prepare("SELECT outcome FROM audit_log WHERE outcome = 'approval_pattern_granted'")
      .get() as { outcome: string } | undefined;
    expect(auditGranted?.outcome).toBe("approval_pattern_granted");

    // Matching call (same device/scope/service/method/host/prefix) passes without holding
    const pass = await proxyReq("DELETE", "/s/team/project/resend/v1/emails/4567");
    expect(pass.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);

    // Different scope on same device/service/prefix is STILL held (H2)
    const diffScope = await proxyReq("DELETE", "/s/team/other-project/resend/v1/emails/4567");
    expect(diffScope.status).toBe(403);
    expect((await diffScope.json() as { error: { type: string } }).error.type).toBe("nooops_approval");

    // quiet_deny_until overrides active pattern grant AND revokes pattern grants (H3)
    const pauseRes = await adminReq("POST", "/devices/d1/quiet-deny", { minutes: 30 });
    expect(pauseRes.status).toBe(200);
    const whilePaused = await proxyReq("DELETE", "/s/team/project/resend/v1/emails/4568");
    expect(whilePaused.status).toBe(403);
    expect((await whilePaused.json() as { error: { status: string } }).error.status).toBe("approval_denied");
    const revokedGrant = db
      .prepare("SELECT revoked_at FROM approval_pattern_grants WHERE id = ?")
      .get(approvedJson.pattern_grant.id) as { revoked_at: number | null };
    expect(revokedGrant.revoked_at).not.toBeNull();
    // Clear quiet deny (TOTP-gated) and re-issue a pattern grant to test remaining checks
    vi.spyOn(Date, "now").mockReturnValue(BASE_MS + 30_000);
    expect((await adminReq("POST", "/devices/d1/quiet-deny", { minutes: 0, totp_code: await freshTotp() })).status).toBe(200);
    const heldAgain = await proxyReq("DELETE", "/s/team/project/resend/v1/emails/1235");
    const idAgain = ((await heldAgain.json()) as { error: { approval_id: string } }).error.approval_id;
    vi.spyOn(Date, "now").mockReturnValue(BASE_MS + 60_000);
    const appAgain = await adminReq("POST", `/approvals/${idAgain}/approve`, {
      totp_code: await freshTotp(),
      allow_pattern_minutes: PATTERN_GRANT_MINUTES,
    });
    expect(appAgain.status).toBe(200);
    const grant2Id = ((await appAgain.json()) as { pattern_grant: { id: string } }).pattern_grant.id;

    // Different path prefix on same service is STILL held
    const diffPath = await proxyReq("DELETE", "/s/team/project/resend/domains/4567");
    expect(diffPath.status).toBe(403);
    expect((await diffPath.json() as { error: { type: string } }).error.type).toBe("nooops_approval");

    // Different host/service with same method is STILL held
    const diffHost = await proxyReq("DELETE", "/s/team/project/github/repos/team/other");
    expect(diffHost.status).toBe(403);
    expect((await diffHost.json() as { error: { type: string } }).error.type).toBe("nooops_approval");

    // Verify GET /approval-grants lists active grant with scope
    const grantsRes = await adminReq("GET", "/approval-grants");
    expect(grantsRes.status).toBe(200);
    const grants = ((await grantsRes.json()) as { grants: Array<{ id: string; scope: string }> }).grants;
    expect(grants).toHaveLength(1);
    expect(grants[0]!.id).toBe(grant2Id);
    expect(grants[0]!.scope).toBe("team/project");

    // Revoking needs no TOTP and immediately blocks again
    const rev = await adminReq("DELETE", `/approval-grants/${grant2Id}`);
    expect(rev.status).toBe(200);
    const afterRevoke = await proxyReq("DELETE", "/s/team/project/resend/emails/7890");
    expect(afterRevoke.status).toBe(403);
    expect((await afterRevoke.json() as { error: { type: string } }).error.type).toBe("nooops_approval");

    // Create another grant and verify expiry after 15 minutes
    const held2 = await proxyReq("DELETE", "/s/team/project/resend/v1/emails/9999");
    const id2 = ((await held2.json()) as { error: { approval_id: string } }).error.approval_id;
    vi.spyOn(Date, "now").mockReturnValue(BASE_MS + 90_000);
    const app2 = await adminReq("POST", `/approvals/${id2}/approve`, {
      totp_code: await freshTotp(),
      allow_pattern_minutes: 15,
    });
    expect(app2.status).toBe(200);
    expect((await proxyReq("DELETE", "/s/team/project/resend/v1/emails/1000")).status).toBe(200);

    vi.spyOn(Date, "now").mockReturnValue(BASE_MS + 90_000 + 15 * 60 * 1000 + 1000);
    const afterExpiry = await proxyReq("DELETE", "/s/team/project/resend/v1/emails/1001");
    expect(afterExpiry.status).toBe(403);
    expect((await afterExpiry.json() as { error: { type: string } }).error.type).toBe("nooops_approval");
  });
});

describe("custom approval rules (M4)", () => {
  it("creates without TOTP, holds matching requests, and requires TOTP to disable, weaken, or delete", async () => {
    // Reject invalid path_prefix
    const badPath = await adminReq("POST", "/approval-rules/custom", {
      service: "resend",
      method: "POST",
      path_prefix: "emails",
      summary: "Bad path",
      severity: "high",
    });
    expect(badPath.status).toBe(400);

    // Create without TOTP
    const created = await adminReq("POST", "/approval-rules/custom", {
      service: "Resend",
      method: "post",
      path_prefix: "/emails",
      summary: "Hold outbound email sends",
      severity: "high",
    });
    expect(created.status).toBe(201);
    const rule = ((await created.json()) as { rule: { id: string; service: string; method: string; enabled: boolean } }).rule;
    expect(rule).toMatchObject({ service: "resend", method: "POST", enabled: true });

    // Confirm evaluateRiskRules matches
    const directMatch = evaluateRiskRules(
      "POST",
      new URL("https://api.resend.com/emails"),
      null,
      new Set(),
      {
        service: "resend",
        customRules: [
          {
            id: rule.id,
            owner_admin_id: "a",
            service: "resend",
            method: "POST",
            path_prefix: "/emails",
            summary: "Hold outbound email sends",
            severity: "high",
            enabled: 1,
            created_at: 0,
            updated_at: 0,
          },
        ],
      },
    );
    expect(directMatch?.ruleIds).toContain(`custom:${rule.id}`);

    // Proxy holds matching POST /emails
    const held = await proxyReq("POST", "/s/team/project/resend/emails", '{"to":"test@example.org"}');
    expect(held.status).toBe(403);
    expect((await held.json() as { error: { type: string } }).error.type).toBe("nooops_approval");

    // Non-matching method still passes
    expect((await proxyReq("GET", "/s/team/project/resend/emails")).status).toBe(200);

    // Disabling without TOTP fails
    expect((await adminReq("PATCH", `/approval-rules/custom/${rule.id}`, { enabled: false })).status).toBe(400);
    // Weakening path_prefix without TOTP fails
    expect(
      (await adminReq("PATCH", `/approval-rules/custom/${rule.id}`, { path_prefix: "/emails/bulk" })).status,
    ).toBe(400);

    // Disabling with TOTP succeeds and stops holding
    const disabled = await adminReq("PATCH", `/approval-rules/custom/${rule.id}`, {
      enabled: false,
      totp_code: await freshTotp(),
    });
    expect(disabled.status).toBe(200);
    expect((await proxyReq("POST", "/s/team/project/resend/emails", '{"to":"test@example.org"}')).status).toBe(200);

    // Deleting without TOTP fails
    expect((await adminReq("DELETE", `/approval-rules/custom/${rule.id}`, {})).status).toBe(400);
    // Deleting with TOTP requires a fresh single-use code (replaying previous step fails)
    expect(
      (await adminReq("DELETE", `/approval-rules/custom/${rule.id}`, { totp_code: await freshTotp() })).status,
    ).toBe(401);
    expect(
      (await adminReq("DELETE", `/approval-rules/custom/${rule.id}`, { totp_code: await freshTotp(1) })).status,
    ).toBe(200);
    const list = (await (await adminReq("GET", "/approval-rules/custom")).json()) as { rules: unknown[] };
    expect(list.rules).toHaveLength(0);
  });
});

describe("key health tracking", () => {
  it("records last_used_at, sets last_provider_401_at on 401, and clears it on 200", async () => {
    upstream.mockResolvedValueOnce(Response.json({ error: "unauthorized" }, { status: 401 }));
    const res401 = await proxyReq("GET", "/s/team/project/resend/emails");
    expect(res401.status).toBe(401);

    const t1 = Math.floor(BASE_MS / 1000);
    let secretsRes = (await (await adminReq("GET", "/secrets")).json()) as {
      secrets: Array<{ id: string; last_used_at: number | null; last_provider_401_at: number | null }>;
    };
    let resend = secretsRes.secrets.find((s) => s.id === "k-resend")!;
    expect(resend.last_used_at).toBe(t1);
    expect(resend.last_provider_401_at).toBe(t1);

    // Advance time and return 200 -> last_provider_401_at clears
    vi.spyOn(Date, "now").mockReturnValue(BASE_MS + 60_000);
    upstream.mockResolvedValueOnce(Response.json({ ok: true }, { status: 200 }));
    const res200 = await proxyReq("GET", "/s/team/project/resend/emails");
    expect(res200.status).toBe(200);

    secretsRes = (await (await adminReq("GET", "/secrets")).json()) as {
      secrets: Array<{ id: string; last_used_at: number | null; last_provider_401_at: number | null }>;
    };
    resend = secretsRes.secrets.find((s) => s.id === "k-resend")!;
    expect(resend.last_used_at).toBe(t1 + 60);
    expect(resend.last_provider_401_at).toBeNull();
  });
});

describe("clearing the 401 warning", () => {
  it("hides the warning without touching the key, and a new 401 brings it back", async () => {
    const warning = async () => ((await (await adminReq("GET", "/secrets")).json()) as {
      secrets: Array<{ id: string; last_provider_401_at: number | null }>;
    }).secrets.find((s) => s.id === "k-resend")!.last_provider_401_at;
    const reject = async () => {
      upstream.mockResolvedValueOnce(Response.json({}, { status: 401 }));
      expect((await proxyReq("GET", "/s/team/project/resend/emails")).status).toBe(401);
    };
    const key = () => db.prepare("SELECT ciphertext_b64, iv_b64, version, updated_at FROM secrets WHERE id = 'k-resend'").get();
    await reject();
    expect(await warning()).not.toBeNull();
    const before = key();
    expect((await adminReq("POST", "/secrets/k-resend/clear-warning", {})).status).toBe(200);
    expect(await warning()).toBeNull();
    expect(key()).toEqual(before);
    await reject();
    expect(await warning()).not.toBeNull();
    expect((await adminReq("POST", "/secrets/missing/clear-warning", {})).status).toBe(404);

    // A key in someone else's account answers like a missing one and keeps its warning.
    db.exec(`INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, created_at)
        VALUES ('other', 'other@example.org', '', '', '', '', 0);
      INSERT INTO orgs(id, slug, display_name, owner_admin_id, created_at) VALUES ('oo', 'other', '', 'other', 0);
      INSERT INTO secrets(id, org_id, service, ciphertext_b64, iv_b64, key_length, updated_at, last_provider_401_at)
        VALUES ('k-other', 'oo', 'resend', '', '', 0, 0, 5);`);
    expect((await adminReq("POST", "/secrets/k-other/clear-warning", {})).status).toBe(404);
    expect(db.prepare("SELECT last_provider_401_at AS t FROM secrets WHERE id = 'k-other'").get()?.t).toBe(5);
  });
});

describe("decoy keys (leak detection)", () => {
  it("returns raw token once, revokes device on /d/:token trigger, and returns non-revealing 401", async () => {
    const createRes = await adminReq("POST", "/devices/d1/decoys", { label: "env-canary" });
    expect(createRes.status).toBe(201);
    const created = (await createRes.json()) as {
      decoy: { id: string; label: string; triggered_at: number | null };
      token: string;
      trap_url: string;
    };
    expect(created.token.startsWith(DECOY_TOKEN_PREFIX)).toBe(true);
    expect(created.trap_url).toBe(`https://nooops.dev/d/${created.token}`);

    // List omits token_hash
    const listRes = (await (await adminReq("GET", "/devices/d1/decoys")).json()) as {
      decoys: Array<Record<string, unknown>>;
    };
    expect(listRes.decoys).toHaveLength(1);
    expect(listRes.decoys[0]).not.toHaveProperty("token_hash");

    // Trigger via /d/:token/v1/chat
    const hit = await app.request(
      `/d/${created.token}/v1/chat`,
      { method: "POST", headers: { "cf-connecting-ip": "203.0.113.10" } },
      makeEnv(),
    );
    expect(hit.status).toBe(401);
    const hitBody = (await hit.json()) as { error: { type: string; code: string; message: string } };
    expect(hitBody).toEqual({
      error: { type: "nooops_blocked", code: "invalid_credentials", message: "Authentication failed." },
    });
    expect(hitBody.error.message.toLowerCase()).not.toContain("decoy");

    // Linked device is revoked
    const dev = db.prepare("SELECT revoked_at FROM devices WHERE id = 'd1'").get() as { revoked_at: number | null };
    expect(dev.revoked_at).not.toBeNull();

    // Audit recorded decoy_triggered (recordAudit anonymizes IPv4 to /24)
    const audit = db
      .prepare("SELECT outcome, ip FROM audit_log WHERE outcome = 'decoy_triggered'")
      .get() as { outcome: string; ip: string } | undefined;
    expect(audit).toEqual({ outcome: "decoy_triggered", ip: "203.0.113.0" });

    // Trigger metadata populated on decoy record, and replay does not overwrite or duplicate audit
    const listAfter = (await (await adminReq("GET", "/devices/d1/decoys")).json()) as {
      decoys: Array<{ triggered_at: number | null; triggered_ip: string | null; revoked_at: number | null }>;
    };
    expect(listAfter.decoys[0]!.triggered_at).not.toBeNull();
    expect(listAfter.decoys[0]!.triggered_ip).toBe("203.0.113.0");
    expect(listAfter.decoys[0]!.revoked_at).not.toBeNull();

    vi.spyOn(Date, "now").mockReturnValue(BASE_MS + 60_000);
    const replay = await app.request(
      `/d/${created.token}/v1/chat`,
      { method: "POST", headers: { "cf-connecting-ip": "198.51.100.99" } },
      makeEnv(),
    );
    expect(replay.status).toBe(401);
    const listAfterReplay = (await (await adminReq("GET", "/devices/d1/decoys")).json()) as {
      decoys: Array<{ triggered_ip: string | null }>;
    };
    expect(listAfterReplay.decoys[0]!.triggered_ip).toBe("203.0.113.0");
    const triggerAudits = db
      .prepare("SELECT COUNT(*) AS n FROM audit_log WHERE outcome = 'decoy_triggered'")
      .get() as { n: number };
    expect(triggerAudits.n).toBe(1);
    const revokeAudits = db
      .prepare("SELECT COUNT(*) AS n FROM audit_log WHERE outcome = 'device_revoked'")
      .get() as { n: number };
    expect(revokeAudits.n).toBe(1);

    // Original real device token now rejected
    const afterRevoke = await proxyReq("GET", "/s/team/project/resend/emails");
    expect(afterRevoke.status).toBe(401);
  });

  it("revokes device when decoy token is presented as lowercase bearer on /s/*", async () => {
    const createRes = await adminReq("POST", "/devices/d1/decoys", { label: "proxy-canary" });
    const created = (await createRes.json()) as { token: string };

    const hit = await app.request(
      "/s/team/project/openai/v1/models",
      {
        method: "GET",
        headers: {
          authorization: `bearer ${created.token}`,
          "cf-connecting-ip": "198.51.100.7",
        },
      },
      makeEnv(),
    );
    expect(hit.status).toBe(401);
    expect(await hit.json()).toEqual({
      error: { type: "nooops_blocked", code: "invalid_credentials", message: "Authentication failed." },
    });
    expect(upstream).not.toHaveBeenCalled();

    const dev = db.prepare("SELECT revoked_at FROM devices WHERE id = 'd1'").get() as { revoked_at: number | null };
    expect(dev.revoked_at).not.toBeNull();

    const audit = db
      .prepare("SELECT outcome, ip FROM audit_log WHERE outcome = 'decoy_triggered'")
      .get() as { outcome: string; ip: string } | undefined;
    expect(audit).toEqual({ outcome: "decoy_triggered", ip: "198.51.100.0" });
  });

  it("anonymizes IPv6 triggered_ip to /48 and revokes device before burning decoy canary", async () => {
    const createRes = await adminReq("POST", "/devices/d1/decoys", { label: "ipv6-canary" });
    const created = (await createRes.json()) as { token: string };

    const hit = await app.request(
      `/d/${created.token}`,
      { method: "GET", headers: { "cf-connecting-ip": "2001:db8:85a3:1234:5678:8a2e:370:7334" } },
      makeEnv(),
    );
    expect(hit.status).toBe(401);

    const listAfter = (await (await adminReq("GET", "/devices/d1/decoys")).json()) as {
      decoys: Array<{ triggered_ip: string | null; revoked_at: number | null }>;
    };
    expect(listAfter.decoys[0]!.triggered_ip).toBe("2001:db8:85a3::");
    expect(listAfter.decoys[0]!.revoked_at).not.toBeNull();

    const dev = db.prepare("SELECT revoked_at FROM devices WHERE id = 'd1'").get() as { revoked_at: number | null };
    expect(dev.revoked_at).not.toBeNull();
  });
});

describe("LLM usage parsing and per-device daily spend caps", () => {
  it("extracts OpenAI and Anthropic token usage and estimates conservative micro-USD", () => {
    const openaiUsage = extractLlmUsage(
      JSON.stringify({
        model: "gpt-4o",
        usage: { prompt_tokens: 1000, completion_tokens: 500 },
      }),
    );
    expect(openaiUsage).toEqual({ model: "gpt-4o", inputTokens: 1000, outputTokens: 500 });
    expect(estimateMicroUsd("openai", openaiUsage?.model, openaiUsage!.inputTokens, openaiUsage!.outputTokens)).toBe(
      Math.ceil(1000 * 2.5 + 500 * 10),
    );

    const anthropicUsage = extractLlmUsage(
      JSON.stringify({
        model: "claude-3-5-sonnet-20241022",
        usage: { input_tokens: 2000, output_tokens: 300 },
      }),
    );
    expect(anthropicUsage).toEqual({
      model: "claude-3-5-sonnet-20241022",
      inputTokens: 2000,
      outputTokens: 300,
    });
    expect(
      estimateMicroUsd("anthropic", anthropicUsage?.model, anthropicUsage!.inputTokens, anthropicUsage!.outputTokens),
    ).toBe(Math.ceil(2000 * 3 + 300 * 15));

    expect(extractLlmUsage("not json")).toBeNull();
    expect(estimateMicroUsd("openai", "gpt-4o-mini", 1, 0)).toBeGreaterThanOrEqual(1);

    // Gemini usageMetadata extraction (H5)
    const geminiUsage = extractLlmUsage(
      JSON.stringify({
        modelVersion: "gemini-2.5-pro",
        usageMetadata: { promptTokenCount: 400, candidatesTokenCount: 200 },
      }),
    );
    expect(geminiUsage).toEqual({ model: "gemini-2.5-pro", inputTokens: 400, outputTokens: 200 });
  });

  it("enforces spend cap by pinned host, pre-reserves atomically, bills SSE/oversized, and reconciles budget with policy prices", async () => {
    // Custom service pointing at api.openai.com should still be metered by pinned host
    db.prepare(
      `INSERT INTO custom_services(id, owner_admin_id, config_json, created_at)
       VALUES ('my-llm', 'a', ?, 0)`,
    ).run(
      JSON.stringify({
        id: "my-llm",
        name: "My LLM",
        base_url: "https://api.openai.com",
        auth_in: "header",
        auth_header: "Authorization",
        auth_prefix: "Bearer ",
        custom: true,
      }),
    );
    await seedSecret("k-my-llm", "my-llm", "synthetic-custom-llm-key", 100);

    // Set spend limit to 1000 micro-USD
    expect((await adminReq("PATCH", "/devices/d1", { daily_spend_limit_micro_usd: 1_000 })).status).toBe(200);

    // Streaming SSE response with trailing usage reconciles spend and never bills $0
    const sseBody =
      'data: {"choices":[{"delta":{"content":"hi"}}]}\n\n' +
      'data: {"model":"gpt-4o-mini","usage":{"prompt_tokens":1000,"completion_tokens":500}}\n\n' +
      "data: [DONE]\n\n";
    upstream.mockResolvedValueOnce(
      new Response(sseBody, { status: 200, headers: { "content-type": "text/event-stream" } }),
    );
    const sseRes = await proxyReq(
      "POST",
      "/s/team/project/my-llm/v1/chat/completions",
      JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "hi" }], stream: true }),
    );
    expect(sseRes.status).toBe(200);
    const afterSse = db
      .prepare("SELECT daily_spend_used_micro_usd FROM devices WHERE id = 'd1'")
      .get() as { daily_spend_used_micro_usd: number };
    expect(afterSse.daily_spend_used_micro_usd).toBe(Math.ceil(1000 * 0.15 + 500 * 0.6)); // 450

    // Streaming SSE without usage still keeps the pre-reserved conservative floor (> 0)
    upstream.mockResolvedValueOnce(
      new Response('data: {"choices":[]}\n\ndata: [DONE]\n\n', {
        status: 200,
        headers: { "content-type": "text/event-stream" },
      }),
    );
    expect(
      (
        await proxyReq(
          "POST",
          "/s/team/project/my-llm/v1/chat/completions",
          JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "hi" }], stream: true }),
        )
      ).status,
    ).toBe(200);
    const afterNoUsageSse = db
      .prepare("SELECT daily_spend_used_micro_usd FROM devices WHERE id = 'd1'")
      .get() as { daily_spend_used_micro_usd: number };
    expect(afterNoUsageSse.daily_spend_used_micro_usd).toBeGreaterThan(450);

    // Oversized JSON response (> 256KB) applies conservative fallback so it never bills $0
    upstream.mockResolvedValueOnce(
      new Response(JSON.stringify({ data: "x".repeat(300_000) }), {
        status: 200,
        headers: { "content-type": "application/json" },
      }),
    );
    expect(
      (
        await proxyReq(
          "POST",
          "/s/team/project/my-llm/v1/chat/completions",
          JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "big" }] }),
        )
      ).status,
    ).toBe(200);
    // Now well over 1000 micro-USD limit -> next call blocked
    const capBlocked = await proxyReq(
      "POST",
      "/s/team/project/my-llm/v1/chat/completions",
      JSON.stringify({ model: "gpt-4o-mini", messages: [{ role: "user", content: "blocked" }] }),
    );
    expect(capBlocked.status).toBe(429);
    expect(capBlocked.headers.get("x-nooops-blocked")).toBe("spend_cap_reached");

    // Inference budget reconciliation uses the secret's own policy pricing (M11), not MODEL_PRICING
    db.exec("UPDATE devices SET daily_spend_limit_micro_usd = NULL WHERE id = 'd1'");
    const policy = {
      models: ["gpt-4o"],
      maxInput: 500,
      maxOutput: 100,
      inputPrice: 10, // custom policy price: 10 per 1M (different from MODEL_PRICING 2.5)
      outputPrice: 50, // custom policy price: 50 per 1M (different from MODEL_PRICING 10)
      daily: 50_000,
      monthly: 100_000,
    };
    db.prepare("INSERT INTO inference_budgets(secret_id, policy) VALUES ('k-openai', ?)").run(
      JSON.stringify(policy),
    );
    upstream.mockResolvedValueOnce(
      Response.json({
        model: "gpt-4o",
        usage: { prompt_tokens: 10, completion_tokens: 20 },
      }),
    );
    const budgetRes = await proxyReq(
      "POST",
      "/s/team/project/openai/v1/chat/completions",
      JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }], max_tokens: 100 }),
    );
    expect(budgetRes.status).toBe(200);
    const budgetRow = db
      .prepare("SELECT daily_reserved FROM inference_budgets WHERE secret_id = 'k-openai'")
      .get() as { daily_reserved: number };
    expect(budgetRow.daily_reserved).toBe(10 * 10 + 20 * 50); // 1100 using policy prices (NOT 225 from MODEL_PRICING)
  });

  it("tracks actual spend, blocks at daily cap with 429 spend_cap_reached, resets next UTC day, and enforces TOTP on raise/clear", async () => {
    // Setting initial cap where none existed needs no TOTP
    const setCap = await adminReq("PATCH", "/devices/d1", { daily_spend_limit_micro_usd: 10_000 });
    expect(setCap.status).toBe(200);
    expect(await setCap.json()).toMatchObject({ daily_spend_limit_micro_usd: 10_000 });

    // Lowering cap needs no TOTP
    const lowerCap = await adminReq("PATCH", "/devices/d1", { daily_spend_limit_micro_usd: 5_000 });
    expect(lowerCap.status).toBe(200);

    // Raising or clearing existing cap REQUIRES TOTP
    expect((await adminReq("PATCH", "/devices/d1", { daily_spend_limit_micro_usd: 20_000 })).status).toBe(400);
    expect((await adminReq("PATCH", "/devices/d1", { daily_spend_limit_micro_usd: null })).status).toBe(400);

    // First OpenAI call returns usage costing 7500 micro-USD (1000*2.5 + 500*10)
    upstream.mockResolvedValueOnce(
      Response.json({
        model: "gpt-4o",
        usage: { prompt_tokens: 1000, completion_tokens: 500 },
        choices: [],
      }),
    );
    const first = await proxyReq(
      "POST",
      "/s/team/project/openai/v1/chat/completions",
      JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: "hi" }] }),
    );
    expect(first.status).toBe(200);
    expect((await first.json()) as { usage: { prompt_tokens: number } }).toMatchObject({
      usage: { prompt_tokens: 1000 },
    });

    // Verify GET /devices exposes spend fields
    const devList = (await (await adminReq("GET", "/devices")).json()) as {
      devices: Array<{ id: string; daily_spend_limit_micro_usd: number; daily_spend_used_micro_usd: number; daily_spend_day: string }>;
    };
    const dev = devList.devices.find((d) => d.id === "d1")!;
    expect(dev.daily_spend_limit_micro_usd).toBe(5_000);
    expect(dev.daily_spend_used_micro_usd).toBe(7_500);
    expect(dev.daily_spend_day).toBe(new Date(BASE_MS).toISOString().slice(0, 10));

    // Next call is blocked with 429 + spend_cap_reached
    const blocked = await proxyReq(
      "POST",
      "/s/team/project/openai/v1/chat/completions",
      JSON.stringify({ model: "gpt-4o", messages: [{ role: "user", content: "hi again" }] }),
    );
    expect(blocked.status).toBe(429);
    expect(blocked.headers.get("x-nooops-blocked")).toBe("spend_cap_reached");
    expect(await blocked.json()).toMatchObject({
      error: { type: "nooops_blocked", code: "spend_cap_reached" },
    });
    expect(upstream).toHaveBeenCalledTimes(1);

    const audit = db
      .prepare("SELECT outcome FROM audit_log WHERE outcome = 'spend_cap_reached'")
      .get() as { outcome: string } | undefined;
    expect(audit?.outcome).toBe("spend_cap_reached");

    // Advance to next UTC day -> resets spend usage automatically
    vi.spyOn(Date, "now").mockReturnValue(BASE_MS + 86_400_000);
    upstream.mockResolvedValueOnce(
      Response.json({
        model: "claude-3-5-sonnet-20241022",
        usage: { input_tokens: 100, output_tokens: 100 },
      }),
    );
    const nextDay = await proxyReq(
      "POST",
      "/s/team/project/anthropic/v1/messages",
      JSON.stringify({ model: "claude-3-5-sonnet-20241022", messages: [{ role: "user", content: "hi" }] }),
    );
    expect(nextDay.status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(2);

    const devAfterReset = db
      .prepare("SELECT daily_spend_used_micro_usd, daily_spend_day FROM devices WHERE id = 'd1'")
      .get() as { daily_spend_used_micro_usd: number; daily_spend_day: string };
    expect(devAfterReset.daily_spend_used_micro_usd).toBe(1_800); // 100*3 + 100*15
    expect(devAfterReset.daily_spend_day).toBe(new Date(BASE_MS + 86_400_000).toISOString().slice(0, 10));

    // Raising cap with valid TOTP succeeds
    const raised = await adminReq("PATCH", "/devices/d1", {
      daily_spend_limit_micro_usd: 50_000,
      totp_code: await freshTotp(),
    });
    expect(raised.status).toBe(200);
    expect(await raised.json()).toMatchObject({ daily_spend_limit_micro_usd: 50_000 });

    // Clearing cap with valid TOTP succeeds
    const cleared = await adminReq("PATCH", "/devices/d1", {
      daily_spend_limit_micro_usd: null,
      totp_code: await freshTotp(),
    });
    expect(cleared.status).toBe(200);
    expect(await cleared.json()).toMatchObject({ daily_spend_limit_micro_usd: null });
  });
});
