import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { Hono } from "hono";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import {
  buildSecretAad,
  encryptTenantSecret,
  encryptWithAad,
  importKek,
  sha256Hex,
  toBase64,
} from "./crypto.js";
import { proxyRoutes } from "./proxy.js";
import { presetRules } from "./inject.js";
import type { Env } from "./env.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const app = new Hono<{ Bindings: Env }>().route("/s", proxyRoutes);
const token = "nooops_dev_synthetic";
const credential = "synthetic-resend-key";
const key = btoa("x".repeat(32));
let db: InstanceType<typeof DatabaseSync>;

const upstream = vi.fn(async (_url: string, _init: RequestInit) =>
  Response.json({ object: "list", data: [], has_more: false }));

beforeEach(async () => {
  vi.stubGlobal("fetch", upstream);
  vi.spyOn(Date, "now").mockReturnValue(1800000000000);
  db = new DatabaseSync(":memory:");
  const dir = new URL("../migrations/", import.meta.url);
  for (const file of readdirSync(dir).filter(f => f.endsWith(".sql")).sort()) {
    db.exec(readFileSync(new URL(file, dir), "utf8"));
  }
  db.exec(`
    INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, created_at)
      VALUES ('a', 'test@example.org', '', '', '', '', 0);
    INSERT INTO orgs(id, slug, display_name, owner_admin_id, created_at) VALUES ('o', 'team', 'Team', 'a', 0);
    INSERT INTO repos(id, org_id, name, created_at) VALUES ('r', 'o', 'project', 0);
  `);
  db.prepare(`INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id)
    VALUES ('d', 'fixture', ?, '["team/project"]', '', '', 0, 0, 'a')`).run(await sha256Hex(token));
  const aad = buildSecretAad({secretId: "k", orgId: "o", repoId: "r", service: "resend"});
  const encrypted = await encryptWithAad(await importKek(key), credential, aad);
  db.prepare(`INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
    VALUES ('k','o','r','resend',?,?,?,0,1)`).run(encrypted.ciphertextB64, encrypted.ivB64, credential.length);
});

afterEach(() => {
  db.close();
  upstream.mockClear();
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

function makeD1(failOnSql?: string): D1Database {
  return {
    prepare: (sql: string) => ({
      bind: (...args: (string | number | null)[]) => {
        const guard = () => {
          if (failOnSql && sql.includes(failOnSql)) {
            throw new Error("simulated D1 audit failure");
          }
        };
        return {
          first: () => (guard(), db.prepare(sql).get(...args) ?? null),
          all: () => (guard(), { results: db.prepare(sql).all(...args) }),
          run: () => (guard(), { meta: db.prepare(sql).run(...args) }),
        };
      },
    }),
  } as unknown as D1Database;
}

function request(
  method = "GET",
  route = "/s/team/project/resend/emails?limit=5",
  body?: string,
  extraEnv: Partial<Env> = {},
) {
  const DB = makeD1();
  return app.request(route, {
    method, body, headers: { authorization: "Bearer " + token, ...(body ? {"content-type":"application/json"} : {}) },
  }, {DB, KEK_B64: key, KEK_VERSION: "1", APP_ORIGIN: "https://example.org", ...extraEnv});
}

it("forwards the Resend list call with the stored key and audits only the path", async () => {
  const response = await request();
  expect(response.status).toBe(200);
  expect(await response.json()).toEqual({object: "list", data: [], has_more: false});
  expect(upstream).toHaveBeenCalledOnce();
  const [url, init] = upstream.mock.calls[0]!;
  expect(url).toBe("https://api.resend.com/emails?limit=5");
  expect(init.method).toBe("GET");
  expect(init.redirect).toBe("manual");
  expect(new Headers(init.headers).get("authorization")).toBe("Bearer " + credential);
  expect(db.prepare("SELECT path, status, outcome FROM audit_log").get())
    .toEqual({path: "/emails", status: 200, outcome: "forwarded"});
  const limited = await request();
  expect(limited.status).toBe(429);
  expect(limited.headers.get("content-type")).toBe("application/json; charset=utf-8");
  expect(limited.headers.get("x-nooops-blocked")).toBe("rate_limited");
  expect(await limited.json()).toMatchObject({
    error: { type: "nooops_blocked", code: "rate_limited" },
  });
  expect(upstream).toHaveBeenCalledOnce();
});

it.each([
  ["expired", "expires_at = 1", 401],
  ["revoked", "revoked_at = 1", 401],
  ["out of scope", "scopes_json = '[]'", 403],
  ["non-array string wildcard scopes_json", `scopes_json = '"*"'`, 403],
] as const)("rejects %s devices before forwarding", async (_, assignment, status) => {
  db.exec("UPDATE devices SET " + assignment);
  expect((await request()).status).toBe(status);
  if (status === 401) {
    expect(db.prepare("SELECT status, outcome FROM audit_log").get())
      .toEqual({status: 401, outcome: "caller_not_permitted"});
  }
  expect(upstream).not.toHaveBeenCalled();
});

it("enforces opt-in read-only before forwarding", async () => {
  db.prepare("UPDATE secrets SET endpoints_json = ?").run(presetRules("read"));
  const denied = await request("POST");
  expect(denied.status).toBe(405);
  expect(denied.headers.get("x-nooops-blocked")).toBe("method_not_allowed");
  expect(await denied.json()).toMatchObject({
    error: { type: "nooops_blocked", code: "method_not_allowed" },
  });
  expect(upstream).not.toHaveBeenCalled();
  expect((await request()).status).toBe(200);
});

it("distinguishes a provider refusal from an expired device in the audit trail", async () => {
  upstream.mockResolvedValueOnce(Response.json({name: "restricted_api_key"}, {status: 401}));
  const response = await request();
  expect(response.status).toBe(401);
  expect(await response.json()).toEqual({name: "restricted_api_key"});
  expect(db.prepare("SELECT status, outcome FROM audit_log").get())
    .toEqual({status: 401, outcome: "forwarded"});
});

it("reserves budget before forwarding and refuses overage, unsupported shapes and model changes", async () => {
  const policy = { models: ["small"], maxInput: 500, maxOutput: 100, inputPrice: 1, outputPrice: 10, daily: 1300, monthly: 2000 };
  const aad = buildSecretAad({secretId: "k", orgId: "o", repoId: "r", service: "openai"});
  const encrypted = await encryptWithAad(await importKek(key), credential, aad);
  db.prepare("UPDATE secrets SET service='openai', ciphertext_b64=?, iv_b64=?, rate_per_minute=100")
    .run(encrypted.ciphertextB64, encrypted.ivB64);
  db.prepare("INSERT INTO inference_budgets(secret_id,policy) VALUES ('k',?)").run(JSON.stringify(policy));
  const post = (extra = {}) => request("POST", "/s/team/project/openai/v1/chat/completions",
    JSON.stringify({ model: "small", messages: [{ role: "user", content: "hello" }], max_tokens: 100, ...extra }));
  for (const change of [{model:"big"}, {max_tokens:101}, {n:2}, {messages:[{role:"user",content:"x".repeat(501)}]}]) {
    const blocked = await post(change);
    expect(blocked.status).toBe(403);
    expect(blocked.headers.get("x-nooops-blocked")).toBe("budget_policy_blocked");
    expect(await blocked.json()).toMatchObject({
      error: { type: "nooops_blocked", code: "budget_policy_blocked" },
    });
  }
  expect((await post()).status).toBe(200);
  const exhausted = await post();
  expect(exhausted.status).toBe(429);
  expect(exhausted.headers.get("x-nooops-blocked")).toBe("budget_exhausted");
  expect(await exhausted.json()).toMatchObject({
    error: { type: "nooops_blocked", code: "budget_exhausted" },
  });
  db.exec("UPDATE inference_budgets SET day='2000-01-01'");
  expect((await post()).status).toBe(429);
  db.exec("UPDATE inference_budgets SET month='2000-01'");
  expect((await post()).status).toBe(200);
  expect(upstream).toHaveBeenCalledTimes(2);
  expect(db.prepare("SELECT requests,reserved_output FROM inference_budgets").get()).toMatchObject({requests:2,reserved_output:200});
});

it("refunds inference budget on upstream 4xx/5xx and network errors, and accepts Anthropic system & OpenAI stream_options (M17)", async () => {
  const policy = {
    models: ["claude-3-5-haiku", "gpt-4o-mini"],
    maxInput: 600,
    maxOutput: 100,
    inputPrice: 1,
    outputPrice: 10,
    daily: 1500,
    monthly: 3000,
  };
  const aad = buildSecretAad({ secretId: "k", orgId: "o", repoId: "r", service: "openai" });
  const encrypted = await encryptWithAad(await importKek(key), credential, aad);
  db.prepare("UPDATE secrets SET service='openai', ciphertext_b64=?, iv_b64=?, rate_per_minute=100").run(
    encrypted.ciphertextB64,
    encrypted.ivB64,
  );
  db.prepare("INSERT INTO inference_budgets(secret_id, policy) VALUES ('k', ?)").run(JSON.stringify(policy));

  // 1. Upstream 429 refunds inference budget reservation completely
  upstream.mockResolvedValueOnce(Response.json({ error: "rate_limit" }, { status: 429 }));
  const r429 = await request(
    "POST",
    "/s/team/project/openai/v1/chat/completions",
    JSON.stringify({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: "hi" }],
      max_tokens: 50,
      stream: true,
      stream_options: { include_usage: true },
    }),
  );
  expect(r429.status).toBe(429);
  expect(
    db.prepare("SELECT daily_reserved, monthly_reserved, requests, reserved_output FROM inference_budgets WHERE secret_id='k'").get(),
  ).toEqual({ daily_reserved: 0, monthly_reserved: 0, requests: 0, reserved_output: 0 });

  // 2. Upstream network error (502) also refunds inference budget reservation completely
  upstream.mockRejectedValueOnce(new Error("ECONNRESET"));
  const r502 = await request(
    "POST",
    "/s/team/project/openai/v1/chat/completions",
    JSON.stringify({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: "hi" }],
      max_tokens: 50,
    }),
  );
  expect(r502.status).toBe(502);
  expect(
    db.prepare("SELECT daily_reserved, monthly_reserved, requests, reserved_output FROM inference_budgets WHERE secret_id='k'").get(),
  ).toEqual({ daily_reserved: 0, monthly_reserved: 0, requests: 0, reserved_output: 0 });

  // 3. Rejects stream_options with include_usage: false or extra keys
  const badStreamOpts = await request(
    "POST",
    "/s/team/project/openai/v1/chat/completions",
    JSON.stringify({
      model: "gpt-4o-mini",
      messages: [{ role: "user", content: "hi" }],
      max_tokens: 50,
      stream: true,
      stream_options: { include_usage: false },
    }),
  );
  expect(badStreamOpts.status).toBe(403);
  expect(badStreamOpts.headers.get("x-nooops-blocked")).toBe("budget_policy_blocked");

  // 4. Accepts Anthropic top-level system (string and content-block array) and counts its bytes toward maxInput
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
  const anthEnc = await encryptWithAad(
    await importKek(key),
    "sk-ant-key-123456",
    buildSecretAad({ secretId: "k-ant", orgId: "o", repoId: "r", service: "anthropic" }),
  );
  db.prepare(
    `INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
     VALUES ('k-ant', 'o', 'r', 'anthropic', ?, ?, 17, 0, 100)`,
  ).run(anthEnc.ciphertextB64, anthEnc.ivB64);
  db.prepare("INSERT INTO inference_budgets(secret_id, policy) VALUES ('k-ant', ?)").run(JSON.stringify(policy));

  const anthStringSys = await request(
    "POST",
    "/s/team/project/anthropic/v1/messages",
    JSON.stringify({
      model: "claude-3-5-haiku",
      system: "You are a concise assistant.",
      messages: [{ role: "user", content: "hi" }],
      max_tokens: 40,
    }),
  );
  expect(anthStringSys.status).toBe(200);

  const anthBlockSys = await request(
    "POST",
    "/s/team/project/anthropic/v1/messages",
    JSON.stringify({
      model: "claude-3-5-haiku",
      system: [{ type: "text", text: "Block system prompt.", cache_control: { type: "ephemeral" } }],
      messages: [{ role: "user", content: "hi" }],
      max_tokens: 40,
    }),
  );
  expect(anthBlockSys.status).toBe(200);

  // Oversized system prompt is counted against maxInput and blocked
  const anthOversizedSys = await request(
    "POST",
    "/s/team/project/anthropic/v1/messages",
    JSON.stringify({
      model: "claude-3-5-haiku",
      system: [{ type: "text", text: "S".repeat(650) }],
      messages: [{ role: "user", content: "hi" }],
      max_tokens: 40,
    }),
  );
  expect(anthOversizedSys.status).toBe(403);
  expect(anthOversizedSys.headers.get("x-nooops-blocked")).toBe("budget_policy_blocked");

  // Non-text block inside system is rejected
  const anthMediaSys = await request(
    "POST",
    "/s/team/project/anthropic/v1/messages",
    JSON.stringify({
      model: "claude-3-5-haiku",
      system: [{ type: "image", text: "nope" }],
      messages: [{ role: "user", content: "hi" }],
      max_tokens: 40,
    }),
  );
  expect(anthMediaSys.status).toBe(403);
});

it("decrypts enc_scheme=2 per-account DEK secrets across KEK_KEYRING_JSON rotation and tolerates transient post-fetch audit failure", async () => {
  const kekV1 = key;
  const kekV2 = toBase64(new Uint8Array(32).fill(0x5a));
  const d1 = makeD1();

  const encV2 = await encryptTenantSecret(
    d1,
    { KEK_B64: kekV1, KEK_VERSION: "1" },
    "a",
    { secretId: "k-dek", orgId: "o", repoId: "r", service: "resend" },
    "re_dek_v2_secret_9999",
  );
  db.prepare("DELETE FROM secrets WHERE id = 'k'").run();
  db.prepare(
    `INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, kek_version, enc_scheme, key_length, updated_at, rate_per_minute)
     VALUES ('k-dek', 'o', 'r', 'resend', ?, ?, ?, ?, 21, 100, 50)`,
  ).run(encV2.ciphertextB64, encV2.ivB64, encV2.kekVersion, encV2.encScheme);

  // Forward while active KEK is rotated to version 2 and version 1 lives in KEK_KEYRING_JSON
  const res = await request("GET", "/s/team/project/resend/emails", undefined, {
    KEK_B64: kekV2,
    KEK_VERSION: "2",
    KEK_KEYRING_JSON: JSON.stringify({ "1": kekV1, "2": kekV2 }),
  });
  expect(res.status).toBe(200);
  expect(new Headers(upstream.mock.calls[0]![1].headers).get("authorization")).toBe("Bearer re_dek_v2_secret_9999");

  // Simulate transient D1 failure on post-fetch INSERT INTO audit_log: must still return upstream 200 (never 500!)
  const errSpy = vi.spyOn(console, "error").mockImplementation(() => {});
  const resAuditFail = await app.request(
    "/s/team/project/resend/emails",
    {
      method: "GET",
      headers: { authorization: `Bearer ${token}` },
    },
    {
      DB: makeD1("INSERT INTO audit_log"),
      KEK_B64: kekV2,
      KEK_VERSION: "2",
      KEK_KEYRING_JSON: JSON.stringify({ "1": kekV1, "2": kekV2 }),
      APP_ORIGIN: "https://example.org",
    },
  );
  expect(resAuditFail.status).toBe(200);
  expect(await resAuditFail.json()).toEqual({ object: "list", data: [], has_more: false });
  expect(errSpy).toHaveBeenCalled();
});

it("handles lowercase bearer, strips inbound x-api-key carrying device token, and preserves percent-encoded repo path (H1, L20)", async () => {
  db.exec(`INSERT INTO repos(id, org_id, name, created_at) VALUES ('r-space', 'o', 'project one', 0)`);
  db.exec(`UPDATE devices SET scopes_json = '["team/project","team/project one"]' WHERE id = 'd'`);
  const aad = buildSecretAad({ secretId: "k2", orgId: "o", repoId: "r-space", service: "resend" });
  const encrypted = await encryptWithAad(await importKek(key), credential, aad);
  db.prepare(
    `INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
     VALUES ('k2','o','r-space','resend',?,?,?,0,10)`,
  ).run(encrypted.ciphertextB64, encrypted.ivB64, credential.length);

  const DB = makeD1();
  const res = await app.request(
    "/s/team/project%20one/resend/emails?limit=2",
    {
      method: "GET",
      headers: {
        authorization: `bearer ${token}`,
        "x-api-key": token,
      },
    },
    { DB, KEK_B64: key, KEK_VERSION: "1", APP_ORIGIN: "https://example.org" },
  );
  expect(res.status).toBe(200);
  expect(upstream).toHaveBeenCalledOnce();
  const [url, init] = upstream.mock.calls[0]!;
  expect(url).toBe("https://api.resend.com/emails?limit=2");
  const outHeaders = new Headers(init.headers);
  expect(outHeaders.get("x-api-key")).toBeNull();
  expect(outHeaders.get("authorization")).toBe(`Bearer ${credential}`);
});
