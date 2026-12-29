import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { Hono } from "hono";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./auth.js", async (load) => {
  const actual = await load<typeof import("./auth.js")>();
  return {
    ...actual,
    requireAdmin: async (c: any, next: () => Promise<void>) => {
      c.set("admin", { adminId: c.req.header("x-test-admin") ?? "a" });
      await next();
    },
    verifyAdminTotpStepUp: async (_db: unknown, _kek: unknown, _adminId: string, code: string) =>
      code === "123456"
        ? { ok: true as const }
        : { ok: false as const, error: "Invalid authenticator code", status: 401 as const },
  };
});

import { adminRoutes } from "./admin.js";
import {
  APPROVAL_TTL_SEC,
  RISK_RULES,
  bodyHasDuplicateJsonKeys,
  canonicalRequestHash,
  evaluateRiskRules,
  hasDuplicateJsonKeys,
  isNoOopsHost,
  matchRiskRules,
  normalizePath,
  redactValue,
  serializeApproval,
  sortedQuery,
  summarizeBody,
  summarizeQuery,
  type ApprovalRow,
} from "./approvals.js";
import { buildSecretAad, encryptWithAad, importKek, sha256Hex } from "./crypto.js";
import type { Env } from "./env.js";
import { proxyRoutes } from "./proxy.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const app = new Hono<{ Bindings: Env }>().route("/api", adminRoutes).route("/s", proxyRoutes);
const token = "nooops_dev_synthetic";
const credential = "synthetic-provider-key";
const key = btoa("x".repeat(32));
const none = new Set<string>();
const bytes = (s: string) => new TextEncoder().encode(s);

describe("request fingerprint", () => {
  const hash = (url: string, body = "", method = "DELETE", scope = "team/project", service = "github-rw") =>
    canonicalRequestHash({ method, url: new URL(url), scope, service, body: bytes(body) });

  it("ignores query order and percent-encoding case, and is stable for an empty body", async () => {
    const base = await hash("https://api.github.com/repos/a/b?x=1&y=2");
    expect(await hash("https://api.github.com/repos/a/b?y=2&x=1")).toBe(base);
    expect(await hash("https://API.github.com/repos/a/b?x=1&y=2")).toBe(base);
    expect(await hash("https://api.github.com/repos/a%2fb")).toBe(await hash("https://api.github.com/repos/a%2Fb"));
    expect(await hash("https://api.github.com/repos/%61/b?x=1&y=2")).toBe(base);
    expect(normalizePath("/a%2fb/%7Euser")).toBe("/a%2Fb/~user");
  });

  it("changes when method, path, query, body, scope or service changes", async () => {
    const base = await hash("https://api.github.com/repos/a/b", '{"force":true}', "PATCH");
    const variants = await Promise.all([
      hash("https://api.github.com/repos/a/b", '{"force":true}', "PUT"),
      hash("https://api.github.com/repos/a/c", '{"force":true}', "PATCH"),
      hash("https://api.github.com/repos/a/b?x=1", '{"force":true}', "PATCH"),
      hash("https://api.github.com/repos/a/b", '{"force":false}', "PATCH"),
      hash("https://api.github.com/repos/a/b", '{"force":true}', "PATCH", "team/other"),
      hash("https://api.github.com/repos/a/b", '{"force":true}', "PATCH", "team/project", "github"),
      hash("https://api.github.com/repos/a/b/", '{"force":true}', "PATCH"),
    ]);
    expect(new Set([base, ...variants]).size).toBe(8);
  });

  it("includes security-sensitive headers and preserves duplicate query key ordering (M10)", async () => {
    expect(sortedQuery("?b=1&a=2&a=1")).toBe("a=2&a=1&b=1");
    expect(sortedQuery("?b=1&a=1&a=2")).toBe("a=1&a=2&b=1");
    expect(await hash("https://api.stripe.com/v1/charges?a=2&a=1")).not.toBe(
      await hash("https://api.stripe.com/v1/charges?a=1&a=2"),
    );

    const base = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/charges"),
      scope: "team/project",
      service: "stripe",
      body: bytes("{}"),
      headers: { "Content-Type": "application/json", "Stripe-Account": "acct_1" },
    });
    const diffAccount = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/charges"),
      scope: "team/project",
      service: "stripe",
      body: bytes("{}"),
      headers: { "Content-Type": "application/json", "Stripe-Account": "acct_2" },
    });
    const diffEncoding = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/charges"),
      scope: "team/project",
      service: "stripe",
      body: bytes("{}"),
      headers: { "Content-Type": "application/json", "Content-Encoding": "gzip", "Stripe-Account": "acct_1" },
    });
    const diffOrg = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/charges"),
      scope: "team/project",
      service: "stripe",
      body: bytes("{}"),
      headers: { "Content-Type": "application/json", "Stripe-Account": "acct_1", "OpenAI-Organization": "org_x" },
    });
    expect(new Set([base, diffAccount, diffEncoding, diffOrg]).size).toBe(4);
  });
});

describe("risk rules", () => {
  const match = (method: string, url: string, body?: string, disabled = none) =>
    matchRiskRules(method, new URL(url), body === undefined ? null : bytes(body), disabled)?.ruleIds ?? [];

  it("matches every default rule on its documented path", () => {
    expect(match("DELETE", "https://api.github.com/repos/o/r")).toEqual(["github.delete_repo", "generic.delete"]);
    expect(match("PATCH", "https://api.github.com/repos/o/r/git/refs/heads/main", '{"sha":"x","force":true}'))
      .toEqual(["github.force_ref"]);
    expect(match("DELETE", "https://api.github.com/repos/o/r/branches/main/protection"))
      .toEqual(["github.branch_protection_off", "generic.delete"]);
    expect(match("POST", "https://api.stripe.com/v1/refunds")).toEqual(["stripe.refund"]);
    expect(match("POST", "https://api.stripe.com/v1/charges")).toEqual(["stripe.charge"]);
    expect(match("POST", "https://api.stripe.com/v1/payment_intents/pi_1/confirm")).toEqual(["stripe.charge"]);
    expect(match("POST", "https://api.stripe.com/v1/transfers")).toEqual(["stripe.transfer_payout"]);
    expect(match("POST", "https://api.stripe.com/v1/payouts")).toEqual(["stripe.transfer_payout"]);
    expect(match("POST", "https://api.anthropic.com/v1/organizations/api_keys/k1")).toEqual(["anthropic.admin_key_update"]);
    expect(match("POST", "https://api.openai.com/v1/organization/admin_api_keys")).toEqual(["openai.admin_keys"]);
    expect(match("PUT", "https://api.cloudflare.com/client/v4/zones/z/dns_records/r")).toEqual(["cloudflare.dns_write"]);
    expect(match("DELETE", "https://api.resend.com/emails/1")).toEqual(["generic.delete"]);
  });

  it("leaves ordinary requests alone", () => {
    expect(match("GET", "https://api.github.com/repos/o/r")).toEqual([]);
    expect(match("PATCH", "https://api.github.com/repos/o/r/git/refs/heads/main", '{"sha":"x","force":false}')).toEqual([]);
    expect(match("POST", "https://api.stripe.com/v1/customers")).toEqual([]);
    expect(match("POST", "https://api.openai.com/v1/chat/completions")).toEqual([]);
    expect(match("GET", "https://api.openai.com/v1/organization/users")).toEqual([]);
    expect(match("POST", "https://evil.example/v1/refunds")).toEqual([]);
  });

  it("blocks risk-rule evasion via slashes, content-encoding, bad JSON, query confirm, and expanded rules (C1)", () => {
    // Trailing and repeated slashes still match built-in and custom rules
    expect(match("POST", "https://api.stripe.com/v1/refunds/")).toEqual(["stripe.refund"]);
    expect(match("POST", "https://api.stripe.com/v1//refunds")).toEqual(["stripe.refund"]);
    expect(match("POST", "https://api.cloudflare.com/client/v4//zones/z1/dns_records")).toEqual([
      "cloudflare.dns_write",
    ]);
    const customMatch = evaluateRiskRules("POST", new URL("https://api.resend.com/v1//emails/"), null, none, {
      service: "resend",
      customRules: [
        {
          id: "c1",
          owner_admin_id: "a",
          service: "resend",
          method: "POST",
          path_prefix: "/v1/emails",
          summary: "Hold emails",
          severity: "high",
          enabled: 1,
          created_at: 0,
          updated_at: 0,
        },
      ],
    });
    expect(customMatch?.ruleIds).toEqual(["custom:c1"]);

    // Fail closed on unparseable JSON, invalid UTF-8, or content-encoding on body-inspected rules
    expect(match("PATCH", "https://api.github.com/repos/o/r/git/refs/heads/main", "not json")).toEqual([
      "github.force_ref",
    ]);
    expect(
      evaluateRiskRules(
        "PATCH",
        new URL("https://api.github.com/repos/o/r/git/refs/heads/main"),
        bytes('{"sha":"x","force":false}'),
        none,
        { headers: { "content-encoding": "gzip" } },
      )?.ruleIds,
    ).toEqual(["github.force_ref"]);
    expect(
      evaluateRiskRules(
        "POST",
        new URL("https://api.stripe.com/v1/payment_intents"),
        new Uint8Array([0xff, 0xfe]),
        none,
      )?.ruleIds,
    ).toEqual(["stripe.charge"]);
    expect(
      evaluateRiskRules(
        "POST",
        new URL("https://api.stripe.com/v1/payment_intents"),
        bytes("amount=1000"),
        none,
        { contentEncoding: "gzip" },
      )?.ruleIds,
    ).toEqual(["stripe.charge"]);

    // Stripe payment_intents confirm in query string, repeated form params, and case-insensitive
    expect(match("POST", "https://api.stripe.com/v1/payment_intents?confirm=TRUE", "amount=1000")).toEqual([
      "stripe.charge",
    ]);
    expect(
      match("POST", "https://api.stripe.com/v1/payment_intents", "confirm=false&confirm=True"),
    ).toEqual(["stripe.charge"]);
    expect(
      match("POST", "https://api.stripe.com/v1/payment_intents/", '{"amount":1000,"confirm":"TRUE"}'),
    ).toEqual(["stripe.charge"]);

    // Expanded built-in rules
    expect(match("PUT", "https://api.github.com/repos/o/r/branches/main/protection")).toEqual([
      "github.branch_protection_put",
    ]);
    expect(match("POST", "https://api.github.com/repos/o/r/transfer")).toEqual(["github.repo_transfer"]);
    expect(match("POST", "https://api.stripe.com/v1/charges/ch_123/capture")).toEqual(["stripe.capture"]);
    expect(match("POST", "https://api.stripe.com/v1/payment_intents/pi_123/capture")).toEqual(["stripe.capture"]);

    // IPv6 requestHost parsing in isNoOopsHost (M12)
    expect(isNoOopsHost("[::1]", "https://nooops.dev", "[::1]:8787")).toBe(true);
    expect(isNoOopsHost("api.github.com", "https://nooops.dev", "[::1]:8787")).toBe(false);
  });

  it("uses the highest severity and respects switched-off rules", () => {
    const m = matchRiskRules("DELETE", new URL("https://api.github.com/repos/o/r"), null, none)!;
    expect(m.severity).toBe("critical");
    expect(m.summary).toBe("Delete a GitHub repository");
    expect(match("DELETE", "https://api.github.com/repos/o/r", undefined, new Set(["github.delete_repo"])))
      .toEqual(["generic.delete"]);
    expect(new Set(RISK_RULES.map((r) => r.id)).size).toBe(RISK_RULES.length);
  });
});

describe("redaction", () => {
  it("masks secret-looking names and values and never echoes non-JSON bodies", () => {
    const body = JSON.stringify({
      name: "prod", api_key: "abc", nested: { Authorization: "x", note: "sk-live-looking-value", ok: "fine" },
      list: ["ghp_abcdefghijklmnopqrstuvwxyz0123", "plain"],
    });
    const out = summarizeBody(bytes(body), "application/json");
    expect(out).toContain('"name": "prod"');
    expect(out).toContain('"ok": "fine"');
    for (const leaked of ["abc\"", "sk-live", "ghp_"]) expect(out).not.toContain(leaked);
    expect(summarizeBody(bytes("token=abc&amount=5"), "application/x-www-form-urlencoded")).toBe("token = ••••\namount = 5");
    expect(summarizeBody(bytes("free text with sk-secretvalue"), "text/plain")).toBe("(29 bytes, not shown)");
    expect(summarizeBody(bytes("x".repeat(9000)), "application/json").length).toBeLessThan(80);
    expect(summarizeBody(bytes(JSON.stringify({ a: "y".repeat(9000) })), "application/json").length).toBeLessThan(2100);
    expect(summarizeQuery("?b=2&access_token=zzz&a=1")).toBe("a=1&access_token=••••&b=2");
    expect(redactValue("password", { deep: 1 })).toBe("••••");
  });
});

describe("holding risky requests", () => {
  let db: InstanceType<typeof DatabaseSync>;
  let nowMs: number;
  let failSql: string | null;
  const upstream = vi.fn(async (_url: string, _init: RequestInit) => Response.json({ ok: true }));

  const D1 = () =>
    ({
      prepare: (sql: string) => ({
        bind: (...args: (string | number | null)[]) => {
          const guard = () => {
            if (failSql && sql.includes(failSql)) throw new Error("database unavailable");
          };
          return {
            first: () => (guard(), db.prepare(sql).get(...args) ?? null),
            all: () => (guard(), { results: db.prepare(sql).all(...args) }),
            run: () => (guard(), { meta: db.prepare(sql).run(...args) }),
          };
        },
      }),
    }) as unknown as D1Database;

  const env = (extra: Partial<Env> = {}) =>
    ({ DB: D1(), KEK_B64: key, KEK_VERSION: "1", APP_ORIGIN: "https://nooops.dev", APPROVAL_HOLD_MS: "0", ...extra }) as Env;

  const call = (method: string, route: string, body?: string, extraEnv: Partial<Env> = {}) =>
    app.request(route, {
      method, body,
      headers: { authorization: "Bearer " + token, "user-agent": "agent/1.0", ...(body ? { "content-type": "application/json" } : {}) },
    }, env(extraEnv));

  const admin = (method: string, route: string, body?: unknown, headers: Record<string, string> = {}) =>
    app.request("/api" + route, {
      method,
      body: body === undefined ? undefined : JSON.stringify(body),
      headers: { "content-type": "application/json", ...headers },
    }, env());

  const deleteRepo = (extraEnv: Partial<Env> = {}) => call("DELETE", "/s/team/project/github-rw/repos/team/project", undefined, extraEnv);
  const approvals = () => db.prepare("SELECT id, state FROM approvals ORDER BY rowid").all() as { id: string; state: string }[];
  const outcomes = () => (db.prepare("SELECT outcome FROM audit_log ORDER BY rowid").all() as { outcome: string }[]).map((r) => r.outcome);
  const blocked = async (res: Response, status: string) => {
    expect(res.status).toBe(403);
    expect(res.headers.get("x-nooops-approval")).toBe(status);
    const json = (await res.json()) as { error: { type: string; status: string; message: string; approval_id?: string } };
    expect(json.error.type).toBe("nooops_approval");
    expect(json.error.status).toBe(status);
    expect(json.error.message).toMatch(/do not try another route/i);
    expect(JSON.stringify(json)).not.toContain(credential);
    return json.error;
  };

  beforeEach(async () => {
    vi.stubGlobal("fetch", upstream);
    nowMs = 1800000000000;
    failSql = null;
    vi.spyOn(Date, "now").mockImplementation(() => nowMs);
    db = new DatabaseSync(":memory:");
    db.exec("PRAGMA foreign_keys = ON");
    const dir = new URL("../migrations/", import.meta.url);
    for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
      db.exec(readFileSync(new URL(file, dir), "utf8"));
    }
    db.exec(`
      INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, created_at)
        VALUES ('a', 'a@example.org', '', '', '', '', 0), ('b', 'b@example.org', '', '', '', '', 0);
      INSERT INTO orgs(id, slug, display_name, owner_admin_id, created_at) VALUES ('o', 'team', 'Team', 'a', 0);
      INSERT INTO repos(id, org_id, name, created_at) VALUES ('r', 'o', 'project', 0);
      INSERT INTO custom_services(id, owner_admin_id, config_json, created_at) VALUES ('custom-self', 'a',
        '{"id":"custom-self","name":"Self","base_url":"https://app.nooops.dev","auth_in":"header","auth_header":"Authorization","auth_prefix":"Bearer "}', 0);
    `);
    db.prepare(`INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id, max_calls)
      VALUES ('d', 'laptop', ?, '["team/project"]', '', '', 0, 0, 'a', 100)`).run(await sha256Hex(token));
    const kek = await importKek(key);
    for (const service of ["github-rw", "resend", "custom-self", "openai"]) {
      const id = "k-" + service;
      const enc = await encryptWithAad(kek, credential, buildSecretAad({ secretId: id, orgId: "o", repoId: "r", service }));
      db.prepare(`INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
        VALUES (?, 'o', 'r', ?, ?, ?, ?, 0, 1000)`).run(id, service, enc.ciphertextB64, enc.ivB64, credential.length);
    }
  });

  afterEach(() => {
    db.close();
    upstream.mockClear();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("does not touch ordinary requests", async () => {
    expect((await call("GET", "/s/team/project/github-rw/repos/team/project")).status).toBe(200);
    expect(upstream).toHaveBeenCalledOnce();
    expect(approvals()).toEqual([]);
  });

  it("holds a risky request, forwards it once after approval, and needs a new approval after that (S1, S2)", async () => {
    const pending = await blocked(await deleteRepo(), "approval_pending");
    expect(upstream).not.toHaveBeenCalled();
    expect(approvals()).toEqual([{ id: pending.approval_id, state: "pending" }]);
    // A held attempt does not use up the device's call allowance.
    expect(db.prepare("SELECT calls_used FROM devices").get()).toEqual({ calls_used: 0 });

    // The same request again attaches to the same approval instead of creating another.
    expect((await blocked(await deleteRepo(), "approval_pending")).approval_id).toBe(pending.approval_id);
    expect(approvals()).toHaveLength(1);

    expect((await admin("POST", `/approvals/${pending.approval_id}/approve`, { totp_code: "123456" })).status).toBe(200);
    const forwarded = await deleteRepo();
    expect(forwarded.status).toBe(200);
    expect(upstream).toHaveBeenCalledOnce();
    const [url, init] = upstream.mock.calls[0]!;
    expect(url).toBe("https://api.github.com/repos/team/project");
    expect(new Headers(init.headers).get("authorization")).toBe("Bearer " + credential);
    expect(approvals()).toEqual([{ id: pending.approval_id, state: "consumed" }]);

    const again = await blocked(await deleteRepo(), "approval_pending");
    expect(again.approval_id).not.toBe(pending.approval_id);
    expect(upstream).toHaveBeenCalledOnce();
    expect(outcomes()).toEqual([
      "approval_created", "approval_approved", "approval_consumed", "forwarded", "approval_created",
    ]);
  });

  it("forwards within the same connection when approval arrives during the hold", async () => {
    const waiting = deleteRepo({ APPROVAL_HOLD_MS: "2000", APPROVAL_POLL_MS: "10" });
    await vi.waitFor(() => expect(approvals()).toHaveLength(1));
    expect(upstream).not.toHaveBeenCalled();
    await admin("POST", `/approvals/${approvals()[0]!.id}/approve`, { totp_code: "123456" });
    expect((await waiting).status).toBe(200);
    expect(upstream).toHaveBeenCalledOnce();
  });

  it("approves only the exact request: one changed byte needs its own approval (S1)", async () => {
    const route = "/s/team/project/github-rw/repos/team/project/git/refs/heads/main";
    const first = await blocked(await call("PATCH", route, '{"sha":"aaa","force":true}'), "approval_pending");
    await admin("POST", `/approvals/${first.approval_id}/approve`, { totp_code: "123456" });
    const other = await blocked(await call("PATCH", route, '{"sha":"aab","force":true}'), "approval_pending");
    expect(other.approval_id).not.toBe(first.approval_id);
    expect(upstream).not.toHaveBeenCalled();
    expect((await call("PATCH", route, '{"sha":"aaa","force":true}')).status).toBe(200);
    expect(upstream.mock.calls[0]![1].body).toEqual(new TextEncoder().encode('{"sha":"aaa","force":true}'));
    // The stored summary is redacted and never holds the provider key.
    const summary = db.prepare("SELECT body_summary FROM approvals WHERE id = ?").get(first.approval_id!) as { body_summary: string };
    expect(summary.body_summary).toContain('"force": true');
    expect(JSON.stringify(db.prepare("SELECT * FROM approvals").all())).not.toContain(credential);
  });

  it("lets exactly one of two identical racing requests use an approval (S2, S8)", async () => {
    const first = await blocked(await deleteRepo(), "approval_pending");
    await admin("POST", `/approvals/${first.approval_id}/approve`, { totp_code: "123456" });
    const results = await Promise.all([deleteRepo(), deleteRepo(), deleteRepo()]);
    expect(results.map((r) => r.status).sort()).toEqual([200, 403, 403]);
    expect(upstream).toHaveBeenCalledOnce();
  });

  it("never forwards after expiry, approved or not (S3)", async () => {
    const first = await blocked(await deleteRepo(), "approval_pending");
    await admin("POST", `/approvals/${first.approval_id}/approve`, { totp_code: "123456" });
    nowMs += (APPROVAL_TTL_SEC + 1) * 1000;
    const second = await blocked(await deleteRepo(), "approval_pending");
    expect(second.approval_id).not.toBe(first.approval_id);
    expect(upstream).not.toHaveBeenCalled();
    expect(approvals().map((a) => a.state)).toEqual(["expired", "pending"]);
    expect(outcomes()).toContain("approval_expired");
    // Deciding an expired approval changes nothing.
    nowMs += (APPROVAL_TTL_SEC + 1) * 1000;
    expect((await admin("POST", `/approvals/${second.approval_id}/approve`, { totp_code: "123456" })).status).toBe(409);
  });

  it("blocks after a denial and allows no second decision (S8)", async () => {
    const first = await blocked(await deleteRepo(), "approval_pending");
    expect((await admin("POST", `/approvals/${first.approval_id}/deny`)).status).toBe(200);
    expect((await admin("POST", `/approvals/${first.approval_id}/approve`, { totp_code: "123456" })).status).toBe(409);
    expect((await admin("POST", `/approvals/${first.approval_id}/deny`)).status).toBe(409);
    await blocked(await deleteRepo(), "approval_denied");
    expect(approvals()).toHaveLength(1);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("requires a valid code to approve, and scopes decisions to the owner", async () => {
    const first = await blocked(await deleteRepo(), "approval_pending");
    expect((await admin("POST", `/approvals/${first.approval_id}/approve`, {})).status).toBe(400);
    expect((await admin("POST", `/approvals/${first.approval_id}/approve`, { totp_code: "000000" })).status).toBe(401);
    expect((await admin("POST", `/approvals/${first.approval_id}/approve`, { totp_code: "123456" }, { "x-test-admin": "b" })).status).toBe(404);
    expect((await admin("POST", `/approvals/${first.approval_id}/deny`, undefined, { "x-test-admin": "b" })).status).toBe(404);
    expect(approvals()[0]!.state).toBe("pending");
    const other = (await (await admin("GET", "/approvals", undefined, { "x-test-admin": "b" })).json()) as { approvals: unknown[] };
    expect(other.approvals).toEqual([]);
    const mine = (await (await admin("GET", "/approvals?state=pending")).json()) as { approvals: Record<string, unknown>[] };
    expect(mine.approvals).toHaveLength(1);
    expect(mine.approvals[0]).toMatchObject({
      id: first.approval_id, device_name: "laptop", agent_label: "agent/1.0", method: "DELETE",
      host: "api.github.com", path: "/repos/team/project", severity: "critical", summary: "Delete a GitHub repository",
      rule_ids: ["github.delete_repo", "generic.delete"],
    });
    expect(mine.approvals[0]).not.toHaveProperty("request_hash");
  });

  it("rejects device credentials on every approval endpoint (S5)", async () => {
    const first = await blocked(await deleteRepo(), "approval_pending");
    const id = first.approval_id;
    const attempts: [string, string, unknown?][] = [
      ["GET", "/approvals"], ["POST", `/approvals/${id}/approve`, { totp_code: "123456" }], ["POST", `/approvals/${id}/deny`],
      ["GET", "/approval-rules"], ["PATCH", "/approval-rules/all", { enabled: false, totp_code: "123456" }],
      ["PATCH", "/approval-rules/generic.delete", { enabled: false, totp_code: "123456" }],
    ];
    const tokenHeaders: Record<string, string>[] = [{ authorization: "Bearer " + token }, { "x-api-key": token }, { authorization: "Bearer nooops_local_abc" }];
    for (const header of tokenHeaders) {
      for (const [method, route, body] of attempts) {
        expect((await admin(method, route, body, header)).status, `${method} ${route}`).toBe(403);
      }
    }
    expect(approvals()[0]!.state).toBe("pending");
    expect(db.prepare("SELECT COUNT(*) AS n FROM approval_rules").get()).toEqual({ n: 0 });
  });

  it("refuses to use NoOops itself as a destination (S5)", async () => {
    expect((await call("GET", "/s/team/project/custom-self/api/approvals")).status).toBe(403);
    expect((await call("POST", "/s/team/project/custom-self/api/approvals/x/approve", "{}")).status).toBe(403);
    expect(upstream).not.toHaveBeenCalled();
    for (const base_url of ["https://nooops.dev", "https://app.nooops.dev/api", "https://NOOOPS.dev."]) {
      const res = await admin("POST", "/services", { name: "Loop", base_url });
      expect(res.status, base_url).toBe(400);
    }
    expect((await admin("POST", "/services", { name: "Fine", confirm_base_url: "https://api.example.com", base_url: "https://api.example.com" })).status).toBe(201);
  });

  it("blocks when anything in the approval path fails (S4)", async () => {
    for (const sql of ["FROM approval_rules", "FROM approvals", "INSERT OR IGNORE INTO approvals", "quiet_deny_until"]) {
      failSql = sql;
      await blocked(await deleteRepo(), "approval_unavailable");
    }
    failSql = null;
    expect(upstream).not.toHaveBeenCalled();
    expect(db.prepare("SELECT calls_used FROM devices").get()).toEqual({ calls_used: 0 });
  });

  it("denies waiting requests when the device is revoked, and stops the device", async () => {
    await blocked(await deleteRepo(), "approval_pending");
    expect((await admin("DELETE", "/devices/d")).status).toBe(200);
    expect(approvals()[0]!.state).toBe("denied");
    expect((await deleteRepo()).status).toBe(401);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("limits how many requests one device can have waiting", async () => {
    for (let i = 0; i < 5; i++) {
      await blocked(await call("DELETE", `/s/team/project/resend/emails/${i}`), "approval_pending");
    }
    const sixth = await blocked(await call("DELETE", "/s/team/project/resend/emails/6"), "approval_denied");
    expect(sixth.approval_id).toBeUndefined();
    expect(approvals()).toHaveLength(5);
  });

  it("pauses risky requests from a device in quiet-deny without creating approvals", async () => {
    db.prepare("UPDATE devices SET quiet_deny_until = ?").run(Math.floor(nowMs / 1000) + 3600);
    await blocked(await deleteRepo(), "approval_denied");
    expect(approvals()).toEqual([]);
    expect((await call("GET", "/s/team/project/github-rw/repos/team/project")).status).toBe(200);
  });

  it("blocks oversized bodies on risky and non-risky routes with 413 Payload Too Large (M12)", async () => {
    const res = await app.request("/s/team/project/resend/emails/1", {
      method: "DELETE", body: "{}",
      headers: { authorization: "Bearer " + token, "content-type": "application/json", "content-length": String(11 * 1024 * 1024) },
    }, env());
    expect(res.status).toBe(413);
    expect(res.headers.get("x-nooops-blocked")).toBe("payload_too_large");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("lets the owner switch rules off only with a fresh code, and on without one", async () => {
    const rules = (await (await admin("GET", "/approval-rules")).json()) as { enabled: boolean; rules: { id: string; enabled: boolean }[] };
    expect(rules.enabled).toBe(true);
    expect(rules.rules.every((r) => r.enabled)).toBe(true);
    expect(rules.rules.map((r) => r.id)).toEqual(RISK_RULES.map((r) => r.id));

    expect((await admin("PATCH", "/approval-rules/generic.delete", { enabled: false })).status).toBe(400);
    expect((await admin("PATCH", "/approval-rules/generic.delete", { enabled: false, totp_code: "000000" })).status).toBe(401);
    expect((await admin("PATCH", "/approval-rules/nope", { enabled: false, totp_code: "123456" })).status).toBe(404);
    await blocked(await call("DELETE", "/s/team/project/resend/emails/1"), "approval_pending");

    expect((await admin("PATCH", "/approval-rules/generic.delete", { enabled: false, totp_code: "123456" })).status).toBe(200);
    expect((await call("DELETE", "/s/team/project/resend/emails/2")).status).toBe(200);
    // The repository rule is still on.
    await blocked(await deleteRepo(), "approval_pending");

    expect((await admin("PATCH", "/approval-rules/all", { enabled: false, totp_code: "123456" })).status).toBe(200);
    expect((await call("DELETE", "/s/team/project/github-rw/repos/team/other")).status).toBe(200);

    expect(await admin("PATCH", "/approval-rules/all", { enabled: true })).toHaveProperty("status", 200);
    expect((await admin("PATCH", "/approval-rules/generic.delete", { enabled: true })).status).toBe(200);
    await blocked(await call("DELETE", "/s/team/project/resend/emails/3"), "approval_pending");
    expect(outcomes().filter((o) => o === "approval_rules_changed")).toHaveLength(4);
  });

  it("binds all forwarded headers & secret identity in canonicalRequestHash while ignoring volatile transport headers (M9)", async () => {
    const base = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/refunds"),
      scope: "team/project",
      service: "stripe",
      body: bytes('{"charge":"ch_1","amount":500}'),
      headers: {
        "Content-Type": "application/json",
        "Stripe-Version": "2024-06-20",
        "Idempotency-Key": "idem-1",
        "User-Agent": "agent-a/1.0",
        "Accept-Encoding": "gzip",
        Authorization: "Bearer nooops_dev_abc",
        "CF-Connecting-IP": "1.2.3.4",
      },
      secretId: "sec_1",
      secretVersion: 1,
    });

    // Volatile transport & stripped proxy/auth headers do NOT alter the hash
    const sameSemantic = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/refunds"),
      scope: "team/project",
      service: "stripe",
      body: bytes('{ "amount" : 500 , "charge" : "ch_1" }\n'),
      headers: {
        "content-type": "application/json",
        "stripe-version": "2024-06-20",
        "idempotency-key": "idem-1",
        "User-Agent": "different-agent/9.9",
        "Accept-Language": "fr-CA",
        "X-Forwarded-For": "198.51.100.1",
        "X-NoOops-Trace": "xyz",
      },
      secretId: "sec_1",
      secretVersion: 1,
    });
    expect(sameSemantic).toBe(base);

    // Changing any forwarded header (Stripe-Version, Idempotency-Key, anthropic-beta, custom header) or secretId/version invalidates hash
    const diffVersionHeader = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/refunds"),
      scope: "team/project",
      service: "stripe",
      body: bytes('{"charge":"ch_1","amount":500}'),
      headers: { "Content-Type": "application/json", "Stripe-Version": "2020-08-27", "Idempotency-Key": "idem-1" },
      secretId: "sec_1",
      secretVersion: 1,
    });
    const diffSecretVer = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/refunds"),
      scope: "team/project",
      service: "stripe",
      body: bytes('{"charge":"ch_1","amount":500}'),
      headers: { "Content-Type": "application/json", "Stripe-Version": "2024-06-20", "Idempotency-Key": "idem-1" },
      secretId: "sec_1",
      secretVersion: 2,
    });
    const diffCustomHeader = await canonicalRequestHash({
      method: "POST",
      url: new URL("https://api.stripe.com/v1/refunds"),
      scope: "team/project",
      service: "stripe",
      body: bytes('{"charge":"ch_1","amount":500}'),
      headers: {
        "Content-Type": "application/json",
        "Stripe-Version": "2024-06-20",
        "Idempotency-Key": "idem-1",
        "X-Custom-Tenant": "t2",
      },
      secretId: "sec_1",
      secretVersion: 1,
    });
    expect(new Set([base, diffVersionHeader, diffSecretVer, diffCustomHeader]).size).toBe(4);
  });

  it("canonicalizes JSON bodies to defeat denied-hash evasion, rejects duplicate JSON keys, enforces denial cooldown, atomic pending cap, expanded risk rules, and derived_path_prefix (M11)", async () => {
    // 1. Duplicate JSON keys (including Unicode-escaped duplicates) detected and failed-closed
    expect(hasDuplicateJsonKeys('{"force":true,"force":false}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"\\u0066orce":true,"force":false}')).toBe(true);
    expect(hasDuplicateJsonKeys('{"nested":{"a":1,"a":2}}')).toBe(true);
    expect(hasDuplicateJsonKeys('[{"a":1},{"a":2}]')).toBe(false);
    expect(bodyHasDuplicateJsonKeys(bytes('{"a":1,"a":2}'), "application/json")).toBe(true);

    expect(
      evaluateRiskRules(
        "PATCH",
        new URL("https://api.github.com/repos/o/r/git/refs/heads/main"),
        bytes('{"sha":"x","\\u0066orce":true,"force":false}'),
        none,
      )?.ruleIds,
    ).toEqual(["github.force_ref"]);

    const dupProxyRes = await call(
      "PATCH",
      "/s/team/project/github-rw/repos/team/project/git/refs/heads/main",
      '{"sha":"x","force":true,"force":false}',
    );
    expect(dupProxyRes.status).toBe(400);
    expect(dupProxyRes.headers.get("x-nooops-blocked")).toBe("duplicate_json_keys");
    expect(upstream).not.toHaveBeenCalled();

    // 2. Expanded risk rules (GitHub keys, Cloudflare tokens, Stripe billing)
    const m = (method: string, url: string) => matchRiskRules(method, new URL(url), null, none)?.ruleIds ?? [];
    expect(m("POST", "https://api.github.com/user/keys")).toContain("github.key_create");
    expect(m("POST", "https://api.github.com/user/gpg_keys")).toContain("github.key_create");
    expect(m("POST", "https://api.github.com/user/ssh_signing_keys")).toContain("github.key_create");
    expect(m("POST", "https://api.github.com/repos/team/project/keys")).toContain("github.key_create");
    expect(m("POST", "https://api.cloudflare.com/client/v4/user/tokens")).toContain("cloudflare.token_create");
    expect(m("POST", "https://api.cloudflare.com/client/v4/accounts/acc_123/tokens")).toContain(
      "cloudflare.token_create",
    );
    expect(m("POST", "https://api.stripe.com/v1/subscriptions")).toContain("stripe.billing_create");
    expect(m("POST", "https://api.stripe.com/v1/payment_links")).toContain("stripe.billing_create");
    expect(m("POST", "https://api.stripe.com/v1/payouts")).toContain("stripe.transfer_payout");
    expect(m("POST", "https://api.stripe.com/v1/transfers")).toContain("stripe.transfer_payout");

    // 3. Canonical JSON body prevents key-order / whitespace shuffling from evading a denied approval
    const forceRoute = "/s/team/project/github-rw/repos/team/project/git/refs/heads/main";
    const held1 = await blocked(await call("PATCH", forceRoute, '{"sha":"111","force":true}'), "approval_pending");
    expect((await admin("POST", `/approvals/${held1.approval_id}/deny`)).status).toBe(200);
    // Shuffling key order and whitespace still hits the exact same denied approval hash!
    const shuffled = await blocked(
      await call("PATCH", forceRoute, '{ "force" : true , "sha" : "111" }\n'),
      "approval_denied",
    );
    expect(shuffled.approval_id).toBe(held1.approval_id);
    expect(approvals()).toHaveLength(1);

    // 4. serializeApproval attaches derived_path_prefix
    const rawRow = db.prepare("SELECT * FROM approvals WHERE id = ?").get(held1.approval_id!) as unknown as ApprovalRow;
    const serialized = serializeApproval({ ...rawRow, path: "/v1/charges/ch_123456789" });
    expect(serialized.derived_path_prefix).toBe("/v1/charges/");

    // 5. Denial cooldown after >= 3 explicit denials in 5 minutes
    const held2 = await blocked(await call("DELETE", "/s/team/project/resend/emails/cd2"), "approval_pending");
    expect((await admin("POST", `/approvals/${held2.approval_id}/deny`)).status).toBe(200);
    const held3 = await blocked(await call("DELETE", "/s/team/project/resend/emails/cd3"), "approval_pending");
    expect((await admin("POST", `/approvals/${held3.approval_id}/deny`)).status).toBe(200);

    // 4th new risky request within 5 minutes is blocked by approval_cooldown without creating a pending row
    const countBefore = approvals().length;
    await blocked(await call("DELETE", "/s/team/project/resend/emails/cd4"), "approval_cooldown");
    expect(approvals()).toHaveLength(countBefore);

    // Advancing past 5 minutes lifts the denial cooldown
    nowMs += 301_000;
    await blocked(await call("DELETE", "/s/team/project/resend/emails/cd4"), "approval_pending");

    // 6. Atomic MAX_PENDING_APPROVALS = 5 under concurrent requests
    db.exec("DELETE FROM approvals");
    await Promise.all(
      Array.from({ length: 9 }, (_, idx) => call("DELETE", `/s/team/project/resend/emails/race_${idx}`)),
    );
    const pendingRows = db.prepare("SELECT id FROM approvals WHERE state = 'pending'").all();
    expect(pendingRows).toHaveLength(5);
  });

  it.each([
    "UPDATE devices SET max_calls = 5",
    "UPDATE devices SET daily_call_limit = 5",
    "UPDATE devices SET daily_spend_limit_micro_usd = 0",
    "INSERT INTO inference_budgets(secret_id, policy, enabled) VALUES ('k-openai', '{}', 1)",
  ])("cancels held requests and refunds reservations when limits change: %s", async (change) => {
    db.exec("UPDATE devices SET daily_spend_limit_micro_usd = 10000");
    const held = call("POST", "/s/team/project/openai/v1/organization/admin_api_keys", "{}",
      { APPROVAL_HOLD_MS: "3000", APPROVAL_POLL_MS: "10" });
    await vi.waitFor(() => expect(approvals()).toHaveLength(1));
    const counters = () => db.prepare(
      "SELECT calls_used, daily_calls_used, daily_spend_used_micro_usd FROM devices WHERE id = 'd'",
    ).get();
    expect(counters()).toMatchObject({ calls_used: 1, daily_calls_used: 1, daily_spend_used_micro_usd: 100 });
    db.exec(change);
    expect((await admin("POST", `/approvals/${approvals()[0]!.id}/approve`, { totp_code: "123456" })).status).toBe(200);
    await blocked(await held, "approval_denied");
    expect(upstream).not.toHaveBeenCalled();
    expect(counters()).toMatchObject({ calls_used: 0, daily_calls_used: 0, daily_spend_used_micro_usd: 0 });
  });

  it("never burns a single-use approved request on a rate-limit block, and re-verifies device & secret state after an approval hold (M10)", async () => {
    // 1. Rate-limit block preserves approved single-use approval
    db.exec("UPDATE secrets SET rate_per_minute = 1 WHERE id = 'k-github-rw'");
    const held = await blocked(await deleteRepo(), "approval_pending");
    expect((await admin("POST", `/approvals/${held.approval_id}/approve`, { totp_code: "123456" })).status).toBe(200);

    // Exhaust the 1/min rate limit with a non-risky GET first
    expect((await call("GET", "/s/team/project/github-rw/repos/team/project")).status).toBe(200);

    // Now the approved DELETE hits rate limit (429) BEFORE consuming the single-use approval!
    const rlBlocked = await deleteRepo();
    expect(rlBlocked.status).toBe(429);
    expect(rlBlocked.headers.get("x-nooops-blocked")).toBe("rate_limited");
    expect(approvals()).toEqual([{ id: held.approval_id, state: "approved" }]);

    // Next minute window: the preserved approval succeeds!
    nowMs += 61_000;
    expect((await deleteRepo()).status).toBe(200);
    expect(approvals()).toEqual([{ id: held.approval_id, state: "consumed" }]);

    // 2. Post-hold TOCTOU: rotating secret version during an active hold blocks forwarding even if approved!
    db.exec("UPDATE secrets SET rate_per_minute = 1000 WHERE id = 'k-github-rw'");
    const heldDuringRotation = deleteRepo({ APPROVAL_HOLD_MS: "2000", APPROVAL_POLL_MS: "10" });
    await vi.waitFor(() => expect(approvals().filter((a) => a.state === "pending")).toHaveLength(1));
    const pendingId = approvals().find((a) => a.state === "pending")!.id;

    // Simulate key rotation while request is waiting on hold
    db.exec("UPDATE secrets SET version = version + 1 WHERE id = 'k-github-rw'");
    await admin("POST", `/approvals/${pendingId}/approve`, { totp_code: "123456" });

    const postHoldRes = await heldDuringRotation;
    await blocked(postHoldRes, "approval_denied");
    // Only the earlier GET + 1 valid DELETE called upstream; the rotated-key request never reached upstream!
    expect(upstream).toHaveBeenCalledTimes(2);
  });

  it("aborts chunked streaming bodies > 10 MiB without Content-Length and sanitizes bidi/ANSI spoofing characters (M12, M26)", async () => {
    // 1. Streaming chunked request without Content-Length > 10 MiB -> immediate 413
    let chunksPulled = 0;
    const hugeStream = new ReadableStream<Uint8Array>({
      pull(controller) {
        chunksPulled++;
        if (chunksPulled > 20) {
          controller.close();
          return;
        }
        controller.enqueue(new Uint8Array(1024 * 1024)); // 1 MiB per chunk
      },
    });
    const streamReq = new Request("https://nooops.dev/s/team/project/resend/emails", {
      method: "POST",
      headers: {
        authorization: `Bearer ${token}`,
        "content-type": "application/octet-stream",
      },
      body: hugeStream,
      // @ts-expect-error Node fetch duplex option for streaming Request body
      duplex: "half",
    });
    const streamRes = await app.fetch(streamReq, env());
    expect(streamRes.status).toBe(413);
    expect(streamRes.headers.get("x-nooops-blocked")).toBe("payload_too_large");
    // Reader cancelled immediately on overflow (> 10 MiB), not after pulling all 20 chunks!
    expect(chunksPulled).toBeLessThanOrEqual(12);
    expect(upstream).not.toHaveBeenCalled();

    // 2. Bidi / zero-width / ANSI control spoofing stripped from stored approval metadata
    db.prepare("UPDATE devices SET name = ? WHERE id = 'd'").run("lap\u202etop\x1b[31m\r\n");
    const spoofRes = await app.request(
      "/s/team/project/resend/emails/99?note=hi%E2%80%AEevil",
      {
        method: "DELETE",
        headers: {
          authorization: `Bearer ${token}`,
          "user-agent": "agent\u00ad\x1b[2J/1.0",
          "content-type": "application/json",
        },
        body: JSON.stringify({ comment: "safe\u202e\u200b\x1b[32mtext" }),
      },
      env(),
    );
    const spoofErr = await blocked(spoofRes, "approval_pending");
    const stored = db
      .prepare("SELECT device_name, agent_label, query_summary, body_summary FROM approvals WHERE id = ?")
      .get(spoofErr.approval_id!) as {
      device_name: string;
      agent_label: string;
      query_summary: string;
      body_summary: string;
    };
    expect(stored.device_name).toBe("laptop");
    expect(stored.agent_label).toBe("agent/1.0");
    expect(stored.query_summary).not.toMatch(/[\u202a-\u202e\u200b\x1b]/);
    expect(stored.body_summary).not.toMatch(/[\u202a-\u202e\u200b\x1b]/);
    expect(stored.body_summary).toContain("safetext");
  });
});
