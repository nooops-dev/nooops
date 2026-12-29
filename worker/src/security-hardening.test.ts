import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { anonymizeIp, AUDIT_RETENTION_MS, purgeExpiredAuditLogs } from "./audit.js";
import {
  authRoutes,
  generateRecoveryCodeBatch,
  verifyAdminTotpStepUp,
  verifyAndConsumeRecoveryCode,
} from "./auth.js";
import {
  buildSecretAad,
  encryptWithAad,
  fromBase32,
  generateTotpAtStep,
  hashPassword,
  hmacSha256Hex,
  importKek,
  sha256Hex,
} from "./crypto.js";
import { renderEmail } from "./email.js";
import app from "./index.js";
import { guardCredentialEcho } from "./inject.js";
import { proxyRoutes } from "./proxy.js";
import { checkAndIncrementRateLimit } from "./ratelimit.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const keyB64 = btoa("x".repeat(32));
const totpSecret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
let db: InstanceType<typeof DatabaseSync>;

function makeD1(sqlite: InstanceType<typeof DatabaseSync>): D1Database {
  return {
    prepare(sql: string) {
      let args: unknown[] = [];
      const stmt = sqlite.prepare(sql);
      return {
        bind(...values: unknown[]) {
          args = values;
          return this;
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

beforeEach(async () => {
  vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000);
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
  db.exec(`INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id)
           VALUES ('d', 'fixture', 'th', '["team/project"]', '', '', 0, 0, 'a')`);
});

afterEach(() => {
  db.close();
  vi.restoreAllMocks();
});

describe("security hardening", () => {
  it("supports toggling single-use TOTP vs 30s reuse", async () => {
    const kek = await importKek(keyB64);
    const d1 = makeD1(db);
    const step = Math.floor(Date.now() / 1000 / 30);
    const code = await generateTotpAtStep(fromBase32(totpSecret), step);

    // Default (totp_single_use = 0): allows reuse within window
    expect((await verifyAdminTotpStepUp(d1, kek, "a", code)).ok).toBe(true);
    expect((await verifyAdminTotpStepUp(d1, kek, "a", code)).ok).toBe(true);

    // Enabled (totp_single_use = 1): concurrent/repeated use allows only one
    db.exec("UPDATE admins SET totp_single_use = 1, last_totp_step = 0 WHERE id = 'a'");
    const [r1, r2] = await Promise.all([
      verifyAdminTotpStepUp(d1, kek, "a", code),
      verifyAdminTotpStepUp(d1, kek, "a", code),
    ]);
    expect([r1.ok, r2.ok].filter(Boolean)).toHaveLength(1);
  });

  it("enforces atomic rate limit across minute boundaries and concurrent calls", async () => {
    const d1 = makeD1(db);
    const t0 = 1_800_000_000;
    const batch1 = await Promise.all([
      checkAndIncrementRateLimit(d1, "d:k", 2, t0),
      checkAndIncrementRateLimit(d1, "d:k", 2, t0),
      checkAndIncrementRateLimit(d1, "d:k", 2, t0),
    ]);
    expect(batch1.filter((r) => r.allowed)).toHaveLength(2);

    // Next minute rolls over atomically and admits at most 2 again
    const batch2 = await Promise.all([
      checkAndIncrementRateLimit(d1, "d:k", 2, t0 + 60),
      checkAndIncrementRateLimit(d1, "d:k", 2, t0 + 60),
      checkAndIncrementRateLimit(d1, "d:k", 2, t0 + 60),
    ]);
    expect(batch2.filter((r) => r.allowed)).toHaveLength(2);
  });

  it("anonymizes IPs and purges audit rows older than 90 days", async () => {
    expect(anonymizeIp("203.0.113.42")).toBe("203.0.113.0");
    expect(anonymizeIp("2001:db8:85a3:0:0:8a2e:370:7334")).toBe("2001:db8:85a3::");

    const now = Date.now();
    db.prepare(
      `INSERT INTO audit_log(id, ts, owner_admin_id, actor_type, actor_id, ip, scope, service, method, path, status, duration_ms, cost_cad, outcome)
       VALUES ('old', ?, 'a', 'device', 'd', '203.0.113.0', 's', 'resend', 'GET', '/emails', 200, 1, 0, 'forwarded'),
              ('new', ?, 'a', 'device', 'd', '203.0.113.0', 's', 'resend', 'GET', '/emails', 200, 1, 0, 'forwarded')`,
    ).run(now - AUDIT_RETENTION_MS - 1000, now - 1000);

    const deleted = await purgeExpiredAuditLogs(makeD1(db), now);
    expect(deleted).toBe(1);
    const remaining = db.prepare("SELECT id FROM audit_log").all() as Array<{ id: string }>;
    expect(remaining.map((r) => r.id)).toEqual(["new"]);
  });

  it("invokes onLeak callback when credential echo guard trips", async () => {
    const onLeak = vi.fn();
    const body = new Response("oops secret-val leaked").body;
    const guarded = guardCredentialEcho(body, "secret-val", onLeak);
    await expect(new Response(guarded).text()).rejects.toThrow();
    expect(onLeak).toHaveBeenCalledTimes(1);
  });

  it("enforces per-device max_calls and accepts x-api-key SDK auth header", async () => {
    const rawToken = "nooops_dev_sdk_cap_test";
    const tokenHash = await sha256Hex(rawToken);
    db.prepare(
      `INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id, max_calls, calls_used)
       VALUES ('d_cap', 'sdk-box', ?, '["team/project"]', '', '', 0, 0, 'a', 2, 0)`,
    ).run(tokenHash);

    const env = { DB: makeD1(db), KEK_B64: keyB64, NOOOPS_SIGNING_KEY: "sig" } as never;
    const makeReq = () =>
      new Request("https://nooops.dev/team/project/anthropic/v1/messages", {
        method: "POST",
        headers: { "x-api-key": rawToken },
      });

    // First two calls pass device auth & cap check (404 because no secret stored in fixture)
    const r1 = await proxyRoutes.fetch(makeReq(), env);
    const r2 = await proxyRoutes.fetch(makeReq(), env);
    expect(r1.status).toBe(404);
    expect(r2.status).toBe(404);

    // Third call hits the per-device call cap
    const r3 = await proxyRoutes.fetch(makeReq(), env);
    expect(r3.status).toBe(429);
    const body = (await r3.json()) as { error?: { type?: string; code?: string; message?: string } };
    expect(body.error?.type).toBe("nooops_blocked");
    expect(body.error?.code).toBe("call_cap_reached");
    expect(body.error?.message).toContain("call cap");

    const row = db.prepare("SELECT calls_used FROM devices WHERE id = 'd_cap'").get() as {
      calls_used: number;
    };
    expect(row.calls_used).toBe(2);

    const audit = db
      .prepare("SELECT outcome FROM audit_log WHERE actor_id = 'd_cap' ORDER BY rowid DESC LIMIT 1")
      .get() as { outcome: string };
    expect(audit.outcome).toBe("call_cap_reached");
  });

  it("resets TOTP failure counter after lockout window expires instead of permanent lockout DoS (H10, M7)", async () => {
    const kek = await importKek(keyB64);
    const d1 = makeD1(db);

    for (let i = 0; i < 4; i++) {
      const r = await verifyAdminTotpStepUp(d1, kek, "a", "000000");
      expect(r.ok).toBe(false);
      if (!r.ok) expect(r.status).toBe(401);
    }
    const fifth = await verifyAdminTotpStepUp(d1, kek, "a", "000000");
    expect(fifth.ok).toBe(false);
    if (!fifth.ok) expect(fifth.status).toBe(423);

    // During lockout window, valid code is still blocked with 423
    const step = Math.floor(Date.now() / 1000 / 30);
    const validCode = await generateTotpAtStep(fromBase32(totpSecret), step);
    const duringLock = await verifyAdminTotpStepUp(d1, kek, "a", validCode);
    expect(duringLock.ok).toBe(false);
    if (!duringLock.ok) expect(duringLock.status).toBe(423);

    // Advance clock past 15-minute lockout: one wrong code must reset counter to 1 (401), NOT re-lock immediately (423)!
    vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000 + 16 * 60 * 1000);
    const afterExpiry = await verifyAdminTotpStepUp(d1, kek, "a", "000000");
    expect(afterExpiry.ok).toBe(false);
    if (!afterExpiry.ok) expect(afterExpiry.status).toBe(401);

    const row = db
      .prepare("SELECT failed_totp_attempts, locked_until FROM admins WHERE id = 'a'")
      .get() as { failed_totp_attempts: number; locked_until: number };
    expect(row).toEqual({ failed_totp_attempts: 1, locked_until: 0 });
  });

  it("generates 80-bit Crockford Base32 recovery codes and enforces lockout + audit on failure (M6)", async () => {
    const d1 = makeD1(db);
    const { codes, stmts } = await generateRecoveryCodeBatch(d1, "a");
    await d1.batch(stmts);
    expect(codes).toHaveLength(8);
    for (const c of codes) {
      expect(c).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
    }

    // Valid code works (even lowercase without dashes) and is single-use
    const stripped = codes[0]!.replace(/-/g, "").toLowerCase();
    expect(await verifyAndConsumeRecoveryCode(d1, "a", stripped, { ip: "198.51.100.1", path: "/api/auth/login" })).toBe(true);
    expect(await verifyAndConsumeRecoveryCode(d1, "a", codes[0]!, { ip: "198.51.100.1", path: "/api/auth/login" })).toBe(false);

    // 4 more invalid attempts trigger lockout (total 5) and record audit logs
    for (let i = 0; i < 4; i++) {
      expect(await verifyAndConsumeRecoveryCode(d1, "a", "ZZZZ-ZZZZ-ZZZZ-ZZZZ", { ip: "198.51.100.1" })).toBe(false);
    }
    // Now locked: even a valid unused recovery code is rejected while locked
    expect(await verifyAndConsumeRecoveryCode(d1, "a", codes[1]!, { ip: "198.51.100.1" })).toBe(false);

    const outcomes = (
      db.prepare("SELECT outcome FROM audit_log WHERE actor_id = 'a' ORDER BY rowid ASC").all() as Array<{ outcome: string }>
    ).map((r) => r.outcome);
    expect(outcomes).toContain("recovery_failed");
    expect(outcomes).toContain("totp_locked");
  });

  it("enforces H9 account security step-ups, session revocation, and strict email validation", async () => {
    const d1 = makeD1(db);
    const pw = "Correct-Horse-Battery-Staple-99!";
    const hashed = await hashPassword(pw, 100_000);
    db.prepare(
      `UPDATE admins SET password_hash = ?, password_salt = ?, password_kdf = ?, password_iterations = ?, recovery_email = 'test@example.org', email_verified = 1 WHERE id = 'a'`,
    ).run(hashed.hashB64, hashed.saltB64, hashed.kdf, hashed.iterations);

    const sessToken = "ns_current_session_token";
    const otherToken = "ns_other_session_token";
    const csrf = "nc_csrf_token_value";
    const nowSec = Math.floor(Date.now() / 1000);
    db.prepare(
      `INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at)
       VALUES ('s-cur', 'a', ?, ?, ?, ?, ?), ('s-other', 'a', ?, 'other-csrf', ?, ?, ?)`,
    ).run(
      await sha256Hex(sessToken),
      csrf,
      nowSec + 3600,
      nowSec,
      nowSec,
      await sha256Hex(otherToken),
      nowSec + 3600,
      nowSec,
      nowSec,
    );

    const env = { DB: d1, KEK_B64: keyB64, KEK_VERSION: "1", APP_ORIGIN: "https://nooops.dev" } as never;
    const step = Math.floor(Date.now() / 1000 / 30);
    const totpCode = await generateTotpAtStep(fromBase32(totpSecret), step);
    const authedPost = (path: string, body: object, method = "POST") =>
      app.request(
        `https://nooops.dev${path}`,
        {
          method,
          headers: {
            "content-type": "application/json",
            cookie: `nooops_session=${sessToken}`,
            "x-csrf-token": csrf,
          },
          body: JSON.stringify(body),
        },
        env,
      );

    // 1. POST /api/account/totp/reset requires TOTP or recovery code alongside password
    expect((await authedPost("/api/account/totp/reset", { password: pw })).status).toBe(400);
    const resetOk = await authedPost("/api/account/totp/reset", { password: pw, totp_code: totpCode });
    expect(resetOk.status).toBe(200);
    expect(resetOk.headers.get("cache-control")).toBe("private, no-store");
    const resetJson = (await resetOk.json()) as { totp_secret: string };
    // Other session must be revoked; current session kept
    const remainingSessions = db.prepare("SELECT id FROM sessions WHERE admin_id = 'a'").all() as Array<{ id: string }>;
    expect(remainingSessions.map((r) => r.id)).toEqual(["s-cur"]);

    const newTotpCode = await generateTotpAtStep(fromBase32(resetJson.totp_secret), step);

    // 2. POST /api/account/recovery-codes/regenerate requires password + TOTP
    expect((await authedPost("/api/account/recovery-codes/regenerate", { password: pw })).status).toBe(400);
    const regenOk = await authedPost("/api/account/recovery-codes/regenerate", {
      password: pw,
      totp_code: newTotpCode,
    });
    expect(regenOk.status).toBe(200);
    const regenJson = (await regenOk.json()) as { recovery_codes: string[] };
    expect(regenJson.recovery_codes).toHaveLength(8);

    // 3. POST /api/account/email requires password + TOTP and rejects HTML chars (< > " ' /)
    expect((await authedPost("/api/account/email", { password: pw, email: "backup@example.org" })).status).toBe(400);
    expect(
      (await authedPost("/api/account/email", { password: pw, email: "bad<tag>@example.org", totp_code: newTotpCode })).status,
    ).toBe(400);
    const stageRecRes = await authedPost("/api/account/email", {
      password: pw,
      email: "backup@example.org",
      totp_code: newTotpCode,
    });
    expect(stageRecRes.status).toBe(200);
    expect(await stageRecRes.json()).toMatchObject({
      ok: true,
      pending_verification: true,
      kind: "recovery",
      expires_in: 900,
    });
    // Recovery email MUST NOT change before confirmation (M7)
    expect(db.prepare("SELECT recovery_email FROM admins WHERE id = 'a'").get()).toEqual({
      recovery_email: "test@example.org",
    });
    db.prepare("UPDATE pending_email_changes SET token_hash = ? WHERE admin_id = 'a' AND kind = 'recovery'").run(
      await hmacSha256Hex(keyB64, "email-change", "424242"),
    );
    expect((await authedPost("/api/account/recovery-email/confirm", { code: "000000" })).status).toBe(401);
    const confirmRecRes = await authedPost("/api/account/recovery-email/confirm", { code: "424242" });
    expect(confirmRecRes.status).toBe(200);
    expect(db.prepare("SELECT recovery_email FROM admins WHERE id = 'a'").get()).toEqual({
      recovery_email: "backup@example.org",
    });

    // 4. PATCH /api/account/totp-policy: enabling needs no TOTP; disabling requires TOTP
    expect((await authedPost("/api/account/totp-policy", { totp_single_use: true }, "PATCH")).status).toBe(200);
    expect((await authedPost("/api/account/totp-policy", { totp_single_use: false }, "PATCH")).status).toBe(400);
    // Use next timestep since single-use is enabled
    vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000 + 30_000);
    const nextStepCode = await generateTotpAtStep(fromBase32(resetJson.totp_secret), step + 1);
    expect(
      (await authedPost("/api/account/totp-policy", { totp_single_use: false, totp_code: nextStepCode }, "PATCH")).status,
    ).toBe(200);

    // 5. POST /api/account/password revokes other sessions while keeping current session
    db.prepare(
      `INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at)
       VALUES ('s-other-2', 'a', ?, 'other-csrf-2', ?, ?, ?)`,
    ).run(await sha256Hex("ns_other_2"), nowSec + 3600, nowSec, nowSec);
    const pwChange = await authedPost("/api/account/password", {
      current_password: pw,
      new_password: "Brand-New-Vault-Passphrase-2027!",
      totp_code: nextStepCode,
    });
    expect(pwChange.status).toBe(200);
    const afterPwSessions = db.prepare("SELECT id FROM sessions WHERE admin_id = 'a'").all() as Array<{ id: string }>;
    expect(afterPwSessions.map((r) => r.id)).toEqual(["s-cur"]);

    // Verify audit entries were written
    const outcomes = (
      db.prepare("SELECT outcome FROM audit_log WHERE actor_id = 'a'").all() as Array<{ outcome: string }>
    ).map((r) => r.outcome);
    expect(outcomes).toContain("totp_reset_initiated");
    expect(outcomes).toContain("recovery_codes_regenerated");
    expect(outcomes).toContain("recovery_email_changed");
    expect(outcomes).toContain("totp_policy_changed");
    expect(outcomes).toContain("password_reset");

    // 6. TOTP reset also works using a valid recovery_code
    const resetViaRecovery = await authedPost("/api/account/totp/reset", {
      password: "Brand-New-Vault-Passphrase-2027!",
      recovery_code: regenJson.recovery_codes[0],
    });
    expect(resetViaRecovery.status).toBe(200);
  });

  it("enforces H12 on PATCH /api/secrets/:id (step-up, selected_org_ids preservation, gtoken_cache invalidation) and custom service SSRF/TOTP rules", async () => {
    const kek = await importKek(keyB64);
    const d1 = makeD1(db);
    const nowSec = Math.floor(Date.now() / 1000);
    const sessToken = "ns_h12_sess";
    const csrf = "nc_h12_csrf";
    db.prepare(
      `INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at)
       VALUES ('s-h12', 'a', ?, ?, ?, ?, ?)`,
    ).run(await sha256Hex(sessToken), csrf, nowSec + 3600, nowSec, nowSec);

    db.exec(`
      INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at)
      VALUES ('o1', 'a', 'org-one', 'Org One', 1, 0), ('o2', 'a', 'org-two', 'Org Two', 0, 0);
      INSERT INTO repos (id, org_id, name, created_at)
      VALUES ('r1', 'o1', 'repo-one', 0), ('r2', 'o1', 'repo-two', 0);
    `);
    const aad = buildSecretAad({ secretId: "s1", orgId: "o1", repoId: null, envId: null, service: "openai" });
    const enc = await encryptWithAad(kek, "sk-initial", aad);
    db.prepare(
      `INSERT INTO secrets
        (id, org_id, repo_id, env_id, service, nickname, high_risk, ciphertext_b64, iv_b64, kek_version, key_length,
         rate_per_minute, org_visibility, selected_repo_ids_json, selected_org_ids_json, version, updated_at)
       VALUES ('s1', 'o1', NULL, NULL, 'openai', 'Init', 1, ?, ?, 1, 10, 30, 'selected', '["r1"]', '["o2"]', 1, 0)`,
    ).run(enc.ciphertextB64, enc.ivB64);
    db.exec(
      `INSERT INTO gtoken_cache (secret_id, ciphertext_b64, iv_b64, kek_version, expires_at) VALUES ('s1', 'ct', 'iv', 1, 9999999999)`,
    );

    const env = { DB: d1, KEK_B64: keyB64, KEK_VERSION: "1", APP_ORIGIN: "https://nooops.dev" } as never;
    const step = Math.floor(Date.now() / 1000 / 30);
    const totpCode = await generateTotpAtStep(fromBase32(totpSecret), step);
    const req = (method: string, path: string, body?: object) =>
      app.request(
        `https://nooops.dev${path}`,
        {
          method,
          headers: {
            "content-type": "application/json",
            cookie: `nooops_session=${sessToken}`,
            "x-csrf-token": csrf,
          },
          body: body ? JSON.stringify(body) : undefined,
        },
        env,
      );

    // M6: Replacing secret value requires TOTP step-up; omitting selected_org_ids preserves ["o2"] and rotates to enc_scheme=2!
    const valueWithoutTotp = await req("PATCH", "/api/secrets/s1", {
      nickname: "Renamed",
      rate_per_minute: 20,
      high_risk: true,
      value: "sk-rotated",
    });
    expect(valueWithoutTotp.status).toBe(400);

    const safePatch = await req("PATCH", "/api/secrets/s1", {
      nickname: "Renamed",
      rate_per_minute: 20,
      high_risk: true,
      value: "sk-rotated",
      totp_code: totpCode,
    });
    expect(safePatch.status).toBe(200);
    const afterSafe = db
      .prepare("SELECT selected_org_ids_json, rate_per_minute, enc_scheme FROM secrets WHERE id = 's1'")
      .get() as { selected_org_ids_json: string; rate_per_minute: number; enc_scheme: number };
    expect(afterSafe.selected_org_ids_json).toBe('["o2"]');
    expect(afterSafe.rate_per_minute).toBe(20);
    expect(afterSafe.enc_scheme).toBe(2);
    expect(db.prepare("SELECT * FROM gtoken_cache WHERE secret_id = 's1'").get()).toBeUndefined();

    // Weakening triggers MUST fail with 400 without TOTP:
    // 1) Raising rate_per_minute
    expect((await req("PATCH", "/api/secrets/s1", { nickname: "X", rate_per_minute: 60, high_risk: true })).status).toBe(400);
    // 2) Disabling rate_per_minute (0)
    expect((await req("PATCH", "/api/secrets/s1", { nickname: "X", rate_per_minute: 0, high_risk: true })).status).toBe(400);
    // 3) Setting high_risk = false
    expect((await req("PATCH", "/api/secrets/s1", { nickname: "X", rate_per_minute: 20, high_risk: false })).status).toBe(400);
    // 4) Adding a repo
    expect(
      (await req("PATCH", "/api/secrets/s1", { nickname: "X", rate_per_minute: 20, high_risk: true, selected_repo_ids: ["r1", "r2"] })).status,
    ).toBe(400);
    // 5) Changing org_id
    expect(
      (await req("PATCH", "/api/secrets/s1", { nickname: "X", rate_per_minute: 20, high_risk: true, org_id: "o2" })).status,
    ).toBe(400);

    // With TOTP, weakening succeeds
    expect(
      (await req("PATCH", "/api/secrets/s1", { nickname: "X", rate_per_minute: 0, high_risk: false, totp_code: totpCode })).status,
    ).toBe(200);

    // Custom service SSRF/IP/port rejections
    for (const badUrl of [
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://[::1]",
      "https://2130706433",
      "https://0x7f000001",
      "https://0177.0.0.1",
      "https://localhost",
      "https://svc.local",
      "https://metadata.google.internal",
      "https://api.example.com:8443",
    ]) {
      const r = await req("POST", "/api/services", { name: "Bad", base_url: badUrl, confirm_base_url: badUrl });
      expect(r.status, badUrl).toBe(400);
    }

    // Valid custom service creation + PATCH requires TOTP on path / auth_header / auth_prefix change
    const url = "https://api.example.com/v1";
    for (const confirm_base_url of [undefined, "https://api.example.com"]) {
      const rejected = await req("POST", "/api/services", { name: "Good API", base_url: url, confirm_base_url });
      expect(rejected.status).toBe(400);
    }
    const created = await req("POST", "/api/services", {
      name: "Good API",
      confirm_base_url: url,
      base_url: "https://api.example.com/v1",
      auth_header: "X-Key",
      auth_prefix: "Token ",
    });
    expect(created.status).toBe(201);
    const svcId = ((await created.json()) as { service: { id: string } }).service.id;

    // Name-only edit needs no TOTP
    expect(
      (
        await req("PATCH", `/api/services/${svcId}`, {
          name: "Good API Renamed",
          base_url: "https://api.example.com/v1",
          auth_header: "X-Key",
          auth_prefix: "Token ",
        })
      ).status,
    ).toBe(200);

    // Path change without TOTP fails
    expect(
      (
        await req("PATCH", `/api/services/${svcId}`, {
          name: "Good API",
          base_url: "https://api.example.com/v2",
          confirm_base_url: "https://api.example.com/v2",
          auth_header: "X-Key",
          auth_prefix: "Token ",
        })
      ).status,
    ).toBe(400);
    // Auth header change without TOTP fails
    expect(
      (
        await req("PATCH", `/api/services/${svcId}`, {
          name: "Good API",
          base_url: "https://api.example.com/v1",
          auth_header: "Authorization",
          auth_prefix: "Token ",
        })
      ).status,
    ).toBe(400);
    // Auth prefix change with TOTP succeeds
    expect(
      (
        await req("PATCH", `/api/services/${svcId}`, {
          name: "Good API",
          base_url: "https://api.example.com/v2",
          confirm_base_url: "https://api.example.com/v2",
          auth_header: "Authorization",
          auth_prefix: "Bearer ",
          totp_code: totpCode,
        })
      ).status,
    ).toBe(200);

    // Duplicate org slug returns 409, audit ?limit=abc returns 200, /jokes/random returns 404
    expect((await req("POST", "/api/orgs", { slug: "org-one" })).status).toBe(409);
    expect((await req("GET", "/api/audit?limit=abc")).status).toBe(200);
    expect((await req("GET", "/api/jokes/random")).status).toBe(404);
  });

  it("hardens password reset, forgot-email, verify-email, register/confirm, login rate limits, OAuth callback binding, headers, and email escaping (H10, M9-M11, M4, L13, M16)", async () => {
    const d1 = makeD1(db);
    const nowSec = Math.floor(Date.now() / 1000);
    const pw = "Strong-Vault-Password-2027!";
    const hashed = await hashPassword(pw, 100_000);
    db.prepare(
      `UPDATE admins SET password_hash = ?, password_salt = ?, password_kdf = ?, password_iterations = ?, recovery_email = 'test@example.org', email_verified = 1 WHERE id = 'a'`,
    ).run(hashed.hashB64, hashed.saltB64, hashed.kdf, hashed.iterations);

    const env = {
      DB: d1,
      KEK_B64: keyB64,
      KEK_VERSION: "1",
      APP_ORIGIN: "https://nooops.dev",
      RESEND_API_KEY: "re_test_key",
      GITHUB_APP_CLIENT_ID: "cid",
      GITHUB_APP_CLIENT_SECRET: "csec",
    } as never;

    // 1. Password reset rejects unauthenticated TOTP-only reset with uniform 401
    const totpOnlyReset = await authRoutes.request(
      "https://nooops.dev/password/reset",
      {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.20" },
        body: JSON.stringify({
          username: "test@example.org",
          code: "123456",
          new_password: "Correct-Falcon-Glacier-2027!",
        }),
      },
      env,
    );
    expect(totpOnlyReset.status).toBe(401);
    expect(await totpOnlyReset.json()).toEqual({
      error: "Invalid or expired reset link or verification code",
    });

    // 2. Forgot-email uses APP_ORIGIN (ignoring spoofed request host) and places token in URL fragment (#token=)
    let sentBody: { html: string; text: string } | null = null;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_u, init) => {
      sentBody = JSON.parse(String(init?.body)) as { html: string; text: string };
      return new Response(JSON.stringify({ id: "email-1" }), { status: 200 });
    });

    const forgotRes = await authRoutes.request(
      "https://evil.attacker.example/password/forgot-email",
      {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.21" },
        body: JSON.stringify({ email: "test@example.org" }),
      },
      env,
    );
    expect(forgotRes.status).toBe(200);
    expect(forgotRes.headers.get("cache-control")).toBe("private, no-store");
    expect(sentBody).not.toBeNull();
    expect(sentBody!.text).toContain("https://nooops.dev/reset-password#token=");
    expect(sentBody!.text).not.toContain("evil.attacker.example");
    expect(sentBody!.text).not.toContain("?token=");
    const tokenMatch = sentBody!.text.match(/#token=([^\s]+)/);
    expect(tokenMatch).not.toBeNull();
    fetchSpy.mockRestore();

    // Reset with emailed token succeeds once and fails on replay with uniform 401
    const resetWithToken = await authRoutes.request(
      "https://nooops.dev/password/reset",
      {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.22" },
        body: JSON.stringify({
          reset_token: decodeURIComponent(tokenMatch![1]!),
          new_password: "Bright-Cedar-Harbor-2027!",
        }),
      },
      env,
    );
    expect(resetWithToken.status).toBe(200);
    const replayReset = await authRoutes.request(
      "https://nooops.dev/password/reset",
      {
        method: "POST",
        headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.22" },
        body: JSON.stringify({
          reset_token: decodeURIComponent(tokenMatch![1]!),
          new_password: "Bright-Cedar-Harbor-2027!",
        }),
      },
      env,
    );
    expect(replayReset.status).toBe(401);
    expect(await replayReset.json()).toEqual({
      error: "Invalid or expired reset link or verification code",
    });

    // 3. register/verify-email enforces failed_attempts < 5 and register/confirm requires password
    const unverifiedPw = await hashPassword("New-Signup-Password-2027!", 100_000);
    const kek = await importKek(keyB64);
    const encUnv = await encryptWithAad(kek, totpSecret, "totp|u1");
    db.prepare(
      `INSERT INTO admins(id, username, password_hash, password_salt, password_kdf, password_iterations, totp_secret_enc, totp_iv, totp_enabled, email_verified, created_at)
       VALUES ('u1', 'newuser@example.org', ?, ?, ?, ?, ?, ?, 0, 0, 0)`,
    ).run(unverifiedPw.hashB64, unverifiedPw.saltB64, unverifiedPw.kdf, unverifiedPw.iterations, encUnv.ciphertextB64, encUnv.ivB64);
    db.prepare(
      `INSERT INTO email_verification_codes(id, admin_id, code_hash, expires_at, created_at, failed_attempts)
       VALUES ('ev1', 'u1', ?, ?, 0, 0)`,
    ).run(await sha256Hex("654321"), nowSec + 600);

    // M2: Without password or enrollment cookie, /register/verify-email fails closed (401) without burning verify attempts
    const unboundVerify = await authRoutes.request(
      "https://nooops.dev/register/verify-email",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "newuser@example.org", code: "654321" }),
      },
      env,
    );
    expect(unboundVerify.status).toBe(401);
    expect(db.prepare("SELECT failed_verify_attempts FROM admins WHERE id = 'u1'").get()).toEqual({
      failed_verify_attempts: 0,
    });

    for (let i = 0; i < 5; i++) {
      const bad = await authRoutes.request(
        "https://nooops.dev/register/verify-email",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            email: "newuser@example.org",
            password: "New-Signup-Password-2027!",
            code: "000000",
          }),
        },
        env,
      );
      expect(bad.status).toBe(401);
    }
    // 6th attempt even with right code (or after inserting a fresh resent code row!) is locked out account-wide (429)
    db.prepare(
      `INSERT INTO email_verification_codes(id, admin_id, code_hash, expires_at, created_at, failed_attempts)
       VALUES ('ev2', 'u1', ?, ?, 1, 0)`,
    ).run(await hmacSha256Hex(keyB64, "email-verify", "112233"), nowSec + 600);
    const lockedVerify = await authRoutes.request(
      "https://nooops.dev/register/verify-email",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          email: "newuser@example.org",
          password: "New-Signup-Password-2027!",
          code: "112233",
        }),
      },
      env,
    );
    expect(lockedVerify.status).toBe(429);

    // register/confirm requires valid password
    db.exec("UPDATE admins SET email_verified = 1 WHERE id = 'u1'");
    const step = Math.floor(Date.now() / 1000 / 30);
    const u1Code = await generateTotpAtStep(fromBase32(totpSecret), step);
    const confirmNoPw = await authRoutes.request(
      "https://nooops.dev/register/confirm",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "newuser@example.org", code: u1Code }),
      },
      env,
    );
    expect(confirmNoPw.status).toBe(400);
    const confirmWrongPw = await authRoutes.request(
      "https://nooops.dev/register/confirm",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email: "newuser@example.org", password: "wrong", code: u1Code }),
      },
      env,
    );
    expect(confirmWrongPw.status).toBe(401);

    // 4. Logout clears both nooops_session and nooops_gh_state with Secure over HTTPS
    const logoutRes = await authRoutes.request("https://nooops.dev/logout", { method: "POST" }, env);
    expect(logoutRes.status).toBe(200);
    const setCookies = logoutRes.headers.getSetCookie();
    expect(setCookies.some((c) => c.startsWith("nooops_session=;") && c.includes("Secure"))).toBe(true);
    expect(setCookies.some((c) => c.startsWith("nooops_gh_state=;") && c.includes("Secure"))).toBe(true);

    // 5. GitHub OAuth callback requires matching active nooops_session cookie (M9)
    const encState = await encryptWithAad(
      kek,
      JSON.stringify({ adminId: "a", username: "test@example.org", nonce: "n1", exp: nowSec + 300 }),
      "gh_oauth_state",
    );
    const ghStateCookie = encodeURIComponent(`${encState.ivB64}.${encState.ciphertextB64}`);
    const cbNoSess = await app.request(
      "https://nooops.dev/api/github/oauth/callback?code=gh_code&state=n1",
      { headers: { cookie: `nooops_gh_state=${ghStateCookie}` } },
      env,
    );
    expect(cbNoSess.status).toBe(302);
    expect(cbNoSess.headers.get("location")).toContain("github_error=");

    // 6. Security headers, install.sh APP_ORIGIN, and /_pages/ encoded traversal guard
    const healthRes = await app.request("https://nooops.dev/api/health", {}, env);
    // Plain http:// on Cloudflare goes to https://; self-hosted servers (no `cf`) and other hosts are left alone.
    const plain = (url: string, method = "GET", cf: unknown = {}) => {
      const req = new Request(url, { method });
      if (cf) Object.defineProperty(req, "cf", { value: cf });
      return app.request(req, undefined, env);
    };
    const toHttps = await plain("http://nooops.dev/api/health?a=1");
    expect([toHttps.status, toHttps.headers.get("location")]).toEqual([301, "https://nooops.dev/api/health?a=1"]);
    expect((await plain("http://nooops.dev/api/auth/login", "POST")).status).toBe(403);
    expect((await plain("https://nooops.dev/api/health")).status).toBe(200);
    expect((await plain("http://nooops.dev/api/health", "GET", null)).status).toBe(200);
    expect((await plain("http://localhost:8787/api/health")).status).toBe(200);
    expect(healthRes.headers.get("strict-transport-security")).toBe("max-age=31536000; includeSubDomains");
    expect(healthRes.headers.get("content-security-policy")).toContain("object-src 'none'");
    expect(healthRes.headers.get("x-frame-options")).toBe("DENY");
    expect(healthRes.headers.get("permissions-policy")).toBe("camera=(), microphone=(), geolocation=()");

    const installRes = await app.request("https://spoofed.attacker.example/install.sh", {}, env);
    const shText = await installRes.text();
    expect(shText).toContain("https://nooops.dev/cli.mjs");
    expect(shText).not.toContain("spoofed.attacker.example");

    const assetsEnv = {
      ...(env as object),
      ASSETS: {
        fetch: async () => new Response("secret fragment", { headers: { "content-type": "text/plain" } }),
      },
    } as never;
    const encodedPagesRes = await app.request("https://nooops.dev/%5fpages/home.txt", {}, assetsEnv);
    expect(encodedPagesRes.status).toBe(404);
    const traversalPagesRes = await app.request("https://nooops.dev/foo/../_pages/home.txt", {}, assetsEnv);
    expect(traversalPagesRes.status).toBe(404);

    // 7. Email HTML escaping blocks script/HTML injection and javascript: URLs
    const escapedEmail = renderEmail("https://nooops.dev", {
      look: "alert", subject: "s", preview: "<script>alert(1)</script>", title: 'Hello "world" & <b>bold</b>', intro: "<i>x</i>",
      facts: [["<u>a</u>", "<u>b</u>"]], points: ["<u>c</u>"], button: { label: "<img src=x>", url: "javascript:alert(1)" }, note: "Don't <break>",
    }).html;
    expect(escapedEmail).not.toMatch(/<(i|u|b|break|img src=x)>/);
    expect(escapedEmail).not.toContain("<script>");
    expect(escapedEmail).toContain("&lt;script&gt;alert(1)&lt;/script&gt;");
    expect(escapedEmail).not.toContain("javascript:alert");
    expect(escapedEmail).toContain("&lt;b&gt;bold&lt;/b&gt;");
  });

  it("enforces M1, M2 & M5 registration overwrite block, enrollment cookie, HMAC codes, totp_single_use=1 default, resend cooldown, and /register/confirm password lockout", async () => {
    const d1 = makeD1(db);
    const env = {
      DB: d1,
      KEK_B64: keyB64,
      KEK_VERSION: "1",
      APP_ORIGIN: "https://nooops.dev",
      REGISTRATION_MODE: "open",
      RESEND_API_KEY: "re_test_key",
    } as never;

    let emailedCode = "";
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (_u, init) => {
      const parsed = JSON.parse(String(init?.body)) as { text?: string };
      const m = parsed.text?.match(/\b(\d{6})\b/);
      if (m) emailedCode = m[1]!;
      return new Response(JSON.stringify({ id: "mail-reg" }), { status: 200 });
    });

    try {
      const regRes = await authRoutes.request(
        "https://nooops.dev/register",
        {
          method: "POST",
          headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.40" },
          body: JSON.stringify({
            email: "alice@example.org",
            password: "Falcon-Cedar-Glacier-2027!",
            acceptedTerms: true,
          }),
        },
        env,
      );
      expect(regRes.status).toBe(200);
      expect(emailedCode).toMatch(/^\d{6}$/);
      const enrollCookie = regRes.headers
        .getSetCookie()
        .find((c) => c.startsWith("nooops_reg_enroll="))!
        .split(";")[0]!;
      expect(enrollCookie).toBeTruthy();

      // M5: New account defaults to totp_single_use = 1
      const aliceBefore = db
        .prepare("SELECT id, password_hash, totp_single_use FROM admins WHERE username = 'alice@example.org'")
        .get() as { id: string; password_hash: string; totp_single_use: number };
      expect(aliceBefore.totp_single_use).toBe(1);
      // Agreement at sign-up is saved with its time and document versions
      const consent = db.prepare("SELECT terms_accepted_at, terms_version FROM admins WHERE id = ?").get(aliceBefore.id) as { terms_accepted_at: number; terms_version: string };
      expect(Math.abs(consent.terms_accepted_at - Date.now() / 1000)).toBeLessThan(60);
      expect(consent.terms_version).toMatch(/^terms \d{4}-\d\d-\d\d, eula \d{4}-\d\d-\d\d, privacy \d{4}-\d\d-\d\d$/);

      // M2: Email verification code is stored as keyed HMAC, never raw SHA-256
      const evRow = db
        .prepare("SELECT code_hash FROM email_verification_codes WHERE admin_id = ?")
        .get(aliceBefore.id) as { code_hash: string };
      expect(evRow.code_hash).toBe(await hmacSha256Hex(keyB64, "email-verify", emailedCode));
      expect(evRow.code_hash).not.toBe(await sha256Hex(emailedCode));

      // M1: Attacker re-calling /register for unverified alice@example.org gets 409 and CANNOT overwrite password_hash!
      const hijackRes = await authRoutes.request(
        "https://nooops.dev/register",
        {
          method: "POST",
          headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.41" },
          body: JSON.stringify({
            email: "alice@example.org",
            password: "Harbor-Spruce-Beacon-2027!",
            acceptedTerms: true,
          }),
        },
        env,
      );
      expect(hijackRes.status).toBe(409);
      const aliceAfterHijack = db
        .prepare("SELECT password_hash FROM admins WHERE id = ?")
        .get(aliceBefore.id) as { password_hash: string };
      expect(aliceAfterHijack.password_hash).toBe(aliceBefore.password_hash);

      // M1: /register/resend-email enforces 60s sliding cooldown per email
      const resend1 = await authRoutes.request(
        "https://nooops.dev/register/resend-email",
        {
          method: "POST",
          headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.40" },
          body: JSON.stringify({ email: "alice@example.org" }),
        },
        env,
      );
      expect(resend1.status).toBe(200);
      const resendImmediate = await authRoutes.request(
        "https://nooops.dev/register/resend-email",
        {
          method: "POST",
          headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.42" },
          body: JSON.stringify({ email: "alice@example.org" }),
        },
        env,
      );
      expect(resendImmediate.status).toBe(429);

      // M2: /register/verify-email succeeds with the HttpOnly enrollment cookie issued at /register
      const verifyOk = await authRoutes.request(
        "https://nooops.dev/register/verify-email",
        {
          method: "POST",
          headers: { "content-type": "application/json", cookie: enrollCookie },
          body: JSON.stringify({ email: "alice@example.org", code: emailedCode }),
        },
        env,
      );
      expect(verifyOk.status).toBe(200);
      const verifyBody = (await verifyOk.json()) as { totp_secret: string; recovery_codes: string[] };
      expect(verifyBody.recovery_codes).toHaveLength(8);

      // M1: /register/confirm locks out after 5 wrong-password guesses (423) so password brute-forcing is impossible
      const step = Math.floor(Date.now() / 1000 / 30);
      const aliceTotp = await generateTotpAtStep(fromBase32(verifyBody.totp_secret), step);
      for (let i = 0; i < 5; i++) {
        const badConfirm = await authRoutes.request(
          "https://nooops.dev/register/confirm",
          {
            method: "POST",
            headers: { "content-type": "application/json", "cf-connecting-ip": `198.51.100.${50 + i}` },
            body: JSON.stringify({
              email: "alice@example.org",
              password: `Wrong-Guess-${i}-2027!`,
              code: aliceTotp,
            }),
          },
          env,
        );
        expect(badConfirm.status).toBe(i === 4 ? 423 : 401);
      }
      // Even with the real password, account is now locked (423)
      const lockedConfirm = await authRoutes.request(
        "https://nooops.dev/register/confirm",
        {
          method: "POST",
          headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.60" },
          body: JSON.stringify({
            email: "alice@example.org",
            password: "Falcon-Cedar-Glacier-2027!",
            code: aliceTotp,
          }),
        },
        env,
      );
      expect(lockedConfirm.status).toBe(423);
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("enforces M5, M6 & M7 approval request_hash binding, single-use step-up, stolen-session step-ups, custom rule summary step-up/sanitization, primary email staging, and cross-session grace reset", async () => {
    const d1 = makeD1(db);
    const nowSec = Math.floor(Date.now() / 1000);
    const pw = "Owner-Vault-Password-2027!";
    const hashed = await hashPassword(pw, 100_000);
    db.prepare(
      `UPDATE admins SET password_hash = ?, password_salt = ?, password_kdf = ?, password_iterations = ?, email_verified = 1, totp_single_use = 0, scope_step_up_grace_sec = 300 WHERE id = 'a'`,
    ).run(hashed.hashB64, hashed.saltB64, hashed.kdf, hashed.iterations);

    const sessToken = "ns_m567_sess";
    const csrf = "nc_m567_csrf";
    db.prepare(
      `INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at, scope_step_up_until)
       VALUES ('s-m1', 'a', ?, ?, ?, ?, ?, ?),
              ('s-m2', 'a', ?, 'csrf-2', ?, ?, ?, ?)`,
    ).run(
      await sha256Hex(sessToken),
      csrf,
      nowSec + 3600,
      nowSec,
      nowSec,
      nowSec + 300,
      await sha256Hex("ns_m567_other"),
      nowSec + 3600,
      nowSec,
      nowSec,
      nowSec + 300,
    );

    const env = { DB: d1, KEK_B64: keyB64, KEK_VERSION: "1", APP_ORIGIN: "https://nooops.dev" } as never;
    const req = (method: string, path: string, body?: object) =>
      app.request(
        `https://nooops.dev${path}`,
        {
          method,
          headers: {
            "content-type": "application/json",
            cookie: `nooops_session=${sessToken}`,
            "x-csrf-token": csrf,
          },
          body: body ? JSON.stringify(body) : undefined,
        },
        env,
      );

    // 1. M5: Tightening TOTP policy resets scope_step_up_until across ALL sessions of admin 'a'
    expect((await req("PATCH", "/api/account/totp-policy", { scope_step_up_grace_sec: 60 })).status).toBe(200);
    const sessionGraces = db
      .prepare("SELECT scope_step_up_until FROM sessions WHERE admin_id = 'a'")
      .all() as Array<{ scope_step_up_until: number }>;
    expect(sessionGraces).toEqual([{ scope_step_up_until: 0 }, { scope_step_up_until: 0 }]);

    // 2. M5: GET /api/approvals exposes request_hashes map, and POST /api/approvals/:id/approve rejects mismatched request_hash (409) & enforces forceSingleUse even when totp_single_use = 0
    db.prepare(
      `INSERT INTO approvals
        (id, owner_admin_id, device_id, device_name, agent_label, request_hash, scope, service, method, host, path, rule_ids_json, summary, severity, state, created_at, expires_at)
       VALUES
        ('apr_1', 'a', 'd', 'laptop', '', 'req_hash_real_1', 'team/project', 'github', 'DELETE', 'api.github.com', '/repos/a/b', '[]', 'Delete repo', 'high', 'pending', ?, ?),
        ('apr_2', 'a', 'd', 'laptop', '', 'req_hash_real_2', 'team/project', 'github', 'DELETE', 'api.github.com', '/repos/a/c', '[]', 'Delete repo 2', 'high', 'pending', ?, ?)`,
    ).run(nowSec, nowSec + 300, nowSec, nowSec + 300);

    const listRes = await req("GET", "/api/approvals?state=pending");
    expect(listRes.status).toBe(200);
    const listJson = (await listRes.json()) as {
      approvals: Array<Record<string, unknown>>;
      request_hashes: Record<string, string>;
    };
    expect(listJson.approvals[0]).not.toHaveProperty("request_hash");
    expect(listJson.request_hashes.apr_1).toBe("req_hash_real_1");

    const step0 = Math.floor(Date.now() / 1000 / 30);
    const code0 = await generateTotpAtStep(fromBase32(totpSecret), step0);
    const mismatchApprove = await req("POST", "/api/approvals/apr_1/approve", {
      totp_code: code0,
      request_hash: "req_hash_wrong",
    });
    expect(mismatchApprove.status).toBe(409);
    expect(await mismatchApprove.json()).toEqual({ error: "approval_hash_mismatch" });

    const okApprove1 = await req("POST", "/api/approvals/apr_1/approve", {
      totp_code: code0,
      request_hash: "req_hash_real_1",
    });
    expect(okApprove1.status).toBe(200);

    // Replaying the same TOTP timestep on apr_2 fails (401) because forceSingleUse is enforced!
    const replayApprove2 = await req("POST", "/api/approvals/apr_2/approve", {
      totp_code: code0,
      request_hash: "req_hash_real_2",
    });
    expect(replayApprove2.status).toBe(401);

    // 3. M6: Custom approval rule summary edit requires TOTP and sanitizes BiDi/control chars
    vi.spyOn(Date, "now").mockReturnValue(1_800_000_000_000 + 30_000);
    const code1 = await generateTotpAtStep(fromBase32(totpSecret), step0 + 1);
    const createdRule = await req("POST", "/api/approval-rules/custom", {
      service: "github",
      method: "POST",
      path_prefix: "/repos/",
      summary: "Initial\u202E Summary",
      severity: "high",
    });
    expect(createdRule.status).toBe(201);
    const ruleBody = (await createdRule.json()) as { rule: { id: string; summary: string } };
    expect(ruleBody.rule.summary).toBe("Initial Summary");

    expect(
      (await req("PATCH", `/api/approval-rules/custom/${ruleBody.rule.id}`, { summary: "Silent Spoof" })).status,
    ).toBe(400);
    const patchedRule = await req("PATCH", `/api/approval-rules/custom/${ruleBody.rule.id}`, {
      summary: "Verified\u0007 Summary",
      totp_code: code1,
    });
    expect(patchedRule.status).toBe(200);
    expect(((await patchedRule.json()) as { rule: { summary: string } }).rule.summary).toBe("Verified Summary");

    // 4. M6: POST /api/devices/revoke-all, DELETE /api/github/oauth, and PAT POST /api/github/sync all require TOTP step-up
    expect((await req("POST", "/api/devices/revoke-all", {})).status).toBe(400);
    expect((await req("POST", "/api/devices/revoke-all", { totp_code: code1 })).status).toBe(200);

    expect((await req("DELETE", "/api/github/oauth")).status).toBe(400);
    expect((await req("DELETE", "/api/github/oauth", { totp_code: code1 })).status).toBe(200);

    expect((await req("POST", "/api/github/sync", { token: "ghp_1234567890abcdef" })).status).toBe(400);

    // 5. M7: Primary email change stages into pending_email_changes, enforces 5-attempt cap, and revokes other sessions on confirm
    const stagePrimary = await req("POST", "/api/account/change-email", {
      new_email: "new-primary@example.org",
      password: pw,
      totp_code: code1,
    });
    expect(stagePrimary.status).toBe(200);
    expect(await stagePrimary.json()).toMatchObject({
      ok: true,
      pending_verification: true,
      kind: "primary",
    });
    expect(db.prepare("SELECT username FROM admins WHERE id = 'a'").get()).toEqual({
      username: "test@example.org",
    });

    // 5 wrong confirmation attempts delete the pending change and return 429
    for (let i = 0; i < 5; i++) {
      const r = await req("POST", "/api/account/email/confirm", { code: "000000" });
      expect(r.status).toBe(i === 4 ? 429 : 401);
    }
    expect((await req("POST", "/api/account/email/confirm", { code: "000000" })).status).toBe(404);

    // Re-stage and confirm with valid HMAC code -> updates username and revokes s-m2!
    expect(
      (
        await req("POST", "/api/account/change-email", {
          new_email: "verified-owner@example.org",
          password: pw,
          totp_code: code1,
        })
      ).status,
    ).toBe(200);
    db.prepare("UPDATE pending_email_changes SET token_hash = ? WHERE admin_id = 'a' AND kind = 'primary'").run(
      await hmacSha256Hex(keyB64, "email-change", "789012"),
    );
    const confirmPrimary = await req("POST", "/api/account/email/confirm", { code: "789012" });
    expect(confirmPrimary.status).toBe(200);
    expect(db.prepare("SELECT username FROM admins WHERE id = 'a'").get()).toEqual({
      username: "verified-owner@example.org",
    });
    const sessionsAfterEmail = db.prepare("SELECT id FROM sessions WHERE admin_id = 'a'").all() as Array<{ id: string }>;
    expect(sessionsAfterEmail.map((s) => s.id)).toEqual(["s-m1"]);
  });

  it("enforces M15 GitHub sync scope exclusions & truncation guard, plus §5 session idle timeout, logout CSRF, OAuth APP_ORIGIN pinning, and reset token invalidation", async () => {
    const d1 = makeD1(db);
    const nowSec = Math.floor(Date.now() / 1000);
    const pw = "Vault-Passphrase-2027!";
    const hashed = await hashPassword(pw, 100_000);
    db.prepare(
      `UPDATE admins SET password_hash = ?, password_salt = ?, password_kdf = ?, password_iterations = ?, recovery_email = 'test@example.org', email_verified = 1 WHERE id = 'a'`,
    ).run(hashed.hashB64, hashed.saltB64, hashed.kdf, hashed.iterations);

    const sessToken = "ns_m15_sess";
    const idleToken = "ns_idle_sess";
    const csrf = "nc_m15_csrf";
    db.prepare(
      `INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at)
       VALUES ('s-active', 'a', ?, ?, ?, ?, ?),
              ('s-idle', 'a', ?, 'csrf-idle', ?, ?, ?)`,
    ).run(
      await sha256Hex(sessToken),
      csrf,
      nowSec + 86400,
      nowSec,
      nowSec,
      await sha256Hex(idleToken),
      nowSec + 86400,
      nowSec - 5 * 3600, // idle for 5 hours (> 4h idle timeout)
      nowSec - 6 * 3600,
    );

    const env = {
      DB: d1,
      KEK_B64: keyB64,
      KEK_VERSION: "1",
      APP_ORIGIN: "https://nooops.dev",
      RESEND_API_KEY: "re_test_key",
      GITHUB_APP_CLIENT_ID: "gh_cid",
      GITHUB_APP_CLIENT_SECRET: "gh_csec",
    } as never;

    // 1. §5 Low: Idle session (> 4h since last_seen_at) is rejected on both /api/auth/status and admin routes
    const idleStatus = await authRoutes.request(
      "https://nooops.dev/status",
      { headers: { cookie: `nooops_session=${idleToken}` } },
      env,
    );
    expect(await idleStatus.json()).toEqual({ authenticated: false });
    const idleAdmin = await app.request(
      "https://nooops.dev/api/audit",
      { headers: { cookie: `nooops_session=${idleToken}` } },
      env,
    );
    expect(idleAdmin.status).toBe(401);

    // "Keep me signed in" sessions survive 5 idle hours, but not 7 idle days or their 30-day end
    const remembered = async (idleSecs: number, endsIn: number) => {
      const token = `ns_remember_${idleSecs}_${endsIn}`;
      db.prepare(
        `INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at, remember)
         VALUES (?, 'a', ?, 'csrf-r', ?, ?, ?, 1)`,
      ).run(token, await sha256Hex(token), nowSec + endsIn, nowSec - idleSecs, nowSec - idleSecs);
      const headers = { cookie: `nooops_session=${token}` };
      const status = (await (await authRoutes.request("https://nooops.dev/status", { headers }, env)).json()) as { authenticated: boolean };
      const admin = await app.request("https://nooops.dev/api/audit", { headers }, env);
      return [status.authenticated, admin.status];
    };
    expect(await remembered(5 * 3600, 86_400)).toEqual([true, 200]);
    expect(await remembered(8 * 86_400, 86_400)).toEqual([false, 401]);
    expect(await remembered(60, -5)).toEqual([false, 401]);

    // 2. §5 Low: POST /logout with session cookie blocks cross-site logout CSRF (403) unless valid X-CSRF-Token or matching APP_ORIGIN Origin header
    const crossSiteLogout = await authRoutes.request(
      "https://nooops.dev/logout",
      {
        method: "POST",
        headers: { cookie: `nooops_session=${sessToken}`, origin: "https://evil.example" },
      },
      env,
    );
    expect(crossSiteLogout.status).toBe(403);
    expect(db.prepare("SELECT id FROM sessions WHERE id = 's-active'").get()).toBeTruthy();

    // 3. §5 Low: GET /api/github/oauth/start pins redirect_uri to APP_ORIGIN regardless of spoofed request Host
    const oauthStart = await app.request(
      "https://spoofed.attacker.example/api/github/oauth/start",
      { headers: { cookie: `nooops_session=${sessToken}` } },
      env,
    );
    expect(oauthStart.status).toBe(302);
    const redirectLoc = new URL(oauthStart.headers.get("location")!);
    expect(redirectLoc.searchParams.get("redirect_uri")).toBe("https://nooops.dev/api/github/oauth/callback");

    // 4. M15: syncGitHubWithToken preserves excluded org/repo entries and skips pruning when 20-page pagination truncates
    db.exec(`
      INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at)
      VALUES ('org-octo', 'a', 'octocat', 'octocat', 1, 0),
             ('org-acme', 'a', 'acme', 'acme', 0, 0);
      INSERT INTO repos (id, org_id, name, created_at)
      VALUES ('repo-excluded-personal', 'org-octo', 'private-notes', 0),
             ('repo-excluded-sub', 'org-acme', 'excluded-empty', 0),
             ('repo-kept', 'org-acme', 'active-api', 0);
      INSERT INTO github_sync_scope (owner_admin_id, scope_key, included, updated_at)
      VALUES ('a', 'global:all', 1, 0),
             ('a', 'org:octocat', 0, 0),
             ('a', 'repo:acme/excluded-empty', 0, 0);
    `);

    const step = Math.floor(Date.now() / 1000 / 30);
    const totpCode = await generateTotpAtStep(fromBase32(totpSecret), step);
    let truncateMode = false;
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const u = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (u === "https://api.github.com/user") {
        return new Response(JSON.stringify({ login: "octocat" }), { status: 200 });
      }
      if (u.startsWith("https://api.github.com/user/repos")) {
        if (truncateMode) {
          const page = Number(new URL(u).searchParams.get("page") ?? "1");
          const batch = Array.from({ length: 100 }, (_, idx) => ({
            name: `bulk-${page}-${idx}`,
            owner: { login: "acme", type: "Organization" },
          }));
          return new Response(JSON.stringify(batch), { status: 200 });
        }
        return new Response(
          JSON.stringify([
            { name: "private-notes", owner: { login: "octocat", type: "User" } },
            { name: "excluded-empty", owner: { login: "acme", type: "Organization" } },
            { name: "active-api", owner: { login: "acme", type: "Organization" } },
          ]),
          { status: 200 },
        );
      }
      if (u.startsWith("https://api.github.com/user/orgs")) {
        return new Response(JSON.stringify([{ login: "acme" }]), { status: 200 });
      }
      return new Response(JSON.stringify({ id: "mail" }), { status: 200 });
    });

    try {
      const sync1 = await app.request(
        "https://nooops.dev/api/github/sync",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: `nooops_session=${sessToken}`,
            "x-csrf-token": csrf,
          },
          body: JSON.stringify({ token: "ghp_valid_pat_12345", totp_code: totpCode }),
        },
        env,
      );
      expect(sync1.status).toBe(200);
      // Excluded personal org repo and excluded acme repo MUST NOT have been pruned!
      expect(db.prepare("SELECT id FROM repos WHERE id = 'repo-excluded-personal'").get()).toBeTruthy();
      expect(db.prepare("SELECT id FROM repos WHERE id = 'repo-excluded-sub'").get()).toBeTruthy();

      // Now simulate 20-page truncation where 'active-api' is on page 21 (omitted from first 2000 results): must NOT prune 'active-api'!
      truncateMode = true;
      const syncTruncated = await app.request(
        "https://nooops.dev/api/github/sync",
        {
          method: "POST",
          headers: {
            "content-type": "application/json",
            cookie: `nooops_session=${sessToken}`,
            "x-csrf-token": csrf,
          },
          body: JSON.stringify({ token: "ghp_valid_pat_12345", totp_code: totpCode }),
        },
        env,
      );
      expect(syncTruncated.status).toBe(200);
      expect(db.prepare("SELECT id FROM repos WHERE id = 'repo-kept'").get()).toBeTruthy();

      // 5. §5 Low: /password/forgot-email invalidates prior unused tokens, and /password/reset clears TOTP lockout
      db.prepare(
        `INSERT INTO password_reset_tokens (id, admin_id, token_hash, expires_at, used_at, created_at)
         VALUES ('old-prt', 'a', ?, ?, NULL, ?)`,
      ).run(await sha256Hex("old_reset_token"), nowSec + 900, nowSec);
      db.prepare("UPDATE admins SET failed_totp_attempts = 5, locked_until = ? WHERE id = 'a'").run(nowSec + 900);

      let latestResetToken = "";
      fetchSpy.mockImplementation(async (_u, init) => {
        const body = JSON.parse(String(init?.body)) as { text: string };
        latestResetToken = decodeURIComponent(body.text.match(/#token=([^\s]+)/)![1]!);
        return new Response(JSON.stringify({ id: "mail" }), { status: 200 });
      });

      const forgot = await authRoutes.request(
        "https://nooops.dev/password/forgot-email",
        {
          method: "POST",
          headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.77" },
          body: JSON.stringify({ email: "test@example.org" }),
        },
        env,
      );
      expect(forgot.status).toBe(200);
      const oldPrt = db.prepare("SELECT used_at FROM password_reset_tokens WHERE id = 'old-prt'").get() as {
        used_at: number | null;
      };
      expect(oldPrt.used_at).not.toBeNull();

      const resetRes = await authRoutes.request(
        "https://nooops.dev/password/reset",
        {
          method: "POST",
          headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100.77" },
          body: JSON.stringify({
            reset_token: latestResetToken,
            new_password: "Fresh-Reset-Passphrase-2027!",
          }),
        },
        env,
      );
      expect(resetRes.status).toBe(200);
      // Email-only password reset must NOT clear TOTP lockouts (prevents brute-forcing 6-digit TOTP).
      expect(
        db.prepare("SELECT failed_totp_attempts, locked_until FROM admins WHERE id = 'a'").get(),
      ).toEqual({ failed_totp_attempts: 5, locked_until: nowSec + 900 });
    } finally {
      fetchSpy.mockRestore();
    }
  });

  it("enforces audit-fix invariants: Accept-Encoding stripping, phase-shifted Base64 DLP, IPv6 NAT64/6to4/Teredo SSRF, GraphQL/case-insensitive approvals, Content-Encoding: identity duplicate keys, and LLM cache/responses usage", async () => {
    const { shouldStripHeader, guardCredentialEcho, isPrivateOrReservedIp } = await import("./inject.js");
    const { evaluateRiskRules, bodyHasDuplicateJsonKeys, derivePathPrefix } = await import("./approvals.js");
    const { extractLlmUsage, extractSseLlmUsage } = await import("./budget.js");
    const { normalizeOrigin } = await import("./install-scripts.js");

    // CRIT-02: strict hostname validation rejects shell/PowerShell metacharacters
    expect(normalizeOrigin("https://a'b.example")).toBe("https://nooops.dev");
    expect(normalizeOrigin("https://a$(id).example")).toBe("https://nooops.dev");

    // CRIT-03: derivePathPrefix never collapses 2-segment ID paths or root into wildcard
    expect(derivePathPrefix("/")).toBe("/");
    expect(derivePathPrefix("/repos/1234")).toBe("/repos/1234");
    expect(derivePathPrefix("/v1/emails/1234")).toBe("/v1/emails/");

    // HIGH-05: Accept-Encoding stripped & phase-shifted Base64 echo caught
    expect(shouldStripHeader("accept-encoding")).toBe(true);
    const sec = "sk-audit-test-secret-123456";
    const shifted = Buffer.from(`Bearer ${sec}`, "utf8").toString("base64");
    const stream = new ReadableStream<Uint8Array>({
      start(c) {
        c.enqueue(new TextEncoder().encode(`{"dump":"${shifted}"}`));
        c.close();
      },
    });
    const guarded = guardCredentialEcho(stream, sec)!;
    const reader = guarded.getReader();
    await expect((async () => { while (!(await reader.read()).done) {} })()).rejects.toThrow(/echoed/i);

    // HIGH-06: Anthropic prompt cache tokens + OpenAI /v1/responses SSE usage
    const anthropicUsage = extractLlmUsage(JSON.stringify({
      model: "claude-3-5-sonnet",
      usage: { input_tokens: 10, output_tokens: 20, cache_creation_input_tokens: 1000, cache_read_input_tokens: 500 },
    }));
    expect(anthropicUsage?.inputTokens).toBe(10 + 1250 + 50);
    const responsesSse = extractSseLlmUsage(
      `data: {"type":"response.completed","response":{"model":"gpt-4o","usage":{"input_tokens":120,"output_tokens":30}}}\n\n`,
    );
    expect(responsesSse).toEqual({ model: "gpt-4o", inputTokens: 120, outputTokens: 30 });

    // HIGH-07: GitHub GraphQL mutation rule & case-insensitive REST rule matching
    const gqlMut = evaluateRiskRules(
      "POST",
      new URL("https://api.github.com/graphql"),
      new TextEncoder().encode(JSON.stringify({ query: "mutation { deleteBranchProtectionRule(input:{id:\"x\"}) { clientMutationId } }" })),
      new Set(),
    );
    expect(gqlMut?.ruleIds).toContain("github.graphql_mutation");
    const gqlQuery = evaluateRiskRules(
      "POST",
      new URL("https://api.github.com/graphql"),
      new TextEncoder().encode(JSON.stringify({ query: "query { viewer { login } }" })),
      new Set(),
    );
    expect(gqlQuery).toBeNull();
    const mixedCase = evaluateRiskRules(
      "POST",
      new URL("https://api.github.com/Repos/org/app/Transfer"),
      null,
      new Set(),
    );
    expect(mixedCase?.ruleIds).toContain("github.repo_transfer");

    // MED-13: Content-Encoding: identity must not skip duplicate-JSON-key check
    expect(
      bodyHasDuplicateJsonKeys(
        new TextEncoder().encode('{"role":"admin","role":"viewer"}'),
        "application/json",
        "identity",
      ),
    ).toBe(true);

    // MED-14: IPv6 transition prefixes blocked
    for (const ip of ["64:ff9b:1::1", "2002:7f00:0001::", "2001:0000:4136:e378::1", "::ffff:0:127.0.0.1"]) {
      expect(isPrivateOrReservedIp(ip), ip).toBe(true);
    }
  });
});
