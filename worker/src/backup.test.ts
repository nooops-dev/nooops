import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import {
  buildSecretAad,
  decryptTenantSecret,
  encryptBackup,
  encryptWithAad,
  fromBase32,
  generateTotpAtStep,
  importKek,
} from "./crypto.js";

vi.mock("./auth.js", async (load) => {
  const actual = await load<typeof import("./auth.js")>();
  return {
    ...actual,
    requireAdmin: async (c: any, next: () => Promise<void>) => {
      c.set("admin", { adminId: "admin-1" });
      await next();
    },
  };
});

import { adminRoutes } from "./admin.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const keyB64 = btoa("k".repeat(32));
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
  db.exec("PRAGMA foreign_keys = ON;");
  const dir = new URL("../migrations/", import.meta.url);
  for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
    db.exec(readFileSync(new URL(file, dir), "utf8"));
  }
  const kek = await importKek(keyB64);
  const encTotp = await encryptWithAad(kek, totpSecret, "totp|admin-1");
  db.prepare(
    `INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, totp_enabled, created_at)
     VALUES ('admin-1', 'owner@example.org', '', '', ?, ?, 1, 0)`,
  ).run(encTotp.ciphertextB64, encTotp.ivB64);
});

afterEach(() => {
  db.close();
  vi.restoreAllMocks();
});

describe("backup export & restore end-to-end", () => {
  it("exports and restores orgs, repos, envs, custom services, and secrets even when folder IDs changed", async () => {
    const kek = await importKek(keyB64);
    const d1 = makeD1(db);
    const env = { DB: d1, KEK_B64: keyB64, KEK_VERSION: "1" } as never;
    const step = Math.floor(Date.now() / 1000 / 30);
    const code = await generateTotpAtStep(fromBase32(totpSecret), step);

    // Seed original vault data
    db.exec(`
      INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at)
      VALUES ('org-old', 'admin-1', 'personal', 'Personal', 1, 100);
      INSERT INTO repos (id, org_id, name, created_at)
      VALUES ('repo-old', 'org-old', 'app', 100);
      INSERT INTO environments (id, repo_id, name, created_at)
      VALUES ('env-old', 'repo-old', 'prod', 100);
      INSERT INTO custom_services (id, owner_admin_id, config_json, created_at)
      VALUES ('custom-my-api', 'admin-1', '{"id":"custom-my-api","name":"My API","base_url":"https://api.example.com","auth_in":"header","auth_header":"Authorization","auth_prefix":"Bearer ","non_inheritable":true,"custom":true}', 100);
    `);

    const origAad = buildSecretAad({
      secretId: "sec-1",
      orgId: "org-old",
      repoId: "repo-old",
      envId: "env-old",
      service: "github",
    });
    const encVal = await encryptWithAad(kek, "ghp_super_secret_token_123", origAad);
    const endpointsJson = JSON.stringify([{ methods: ["GET"], path_prefix: "/" }]);
    db.prepare(
      `INSERT INTO secrets
        (id, org_id, repo_id, env_id, service, nickname, high_risk, ciphertext_b64, iv_b64, kek_version, key_length,
         rate_per_minute, endpoints_json, org_visibility, selected_repo_ids_json, selected_org_ids_json, version, updated_at)
       VALUES ('sec-1', 'org-old', 'repo-old', 'env-old', 'github', 'Read-only GH', 1, ?, ?, 1, 26,
               30, ?, 'selected', '["repo-old"]', '["org-old"]', 1, 100)`,
    ).run(encVal.ciphertextB64, encVal.ivB64, endpointsJson);

    // 1. Export encrypted backup
    const exportRes = await adminRoutes.request(
      "/backup/export",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          passphrase: "apple-bridge-cloud-falcon-river-stone",
          totp_code: code,
        }),
      },
      env,
    );
    expect(exportRes.status).toBe(200);
    const bundle = await exportRes.json();

    // 2. Wipe vault and recreate the same folder names with brand-new IDs (simulates fresh/recreated vault)
    db.exec(`
      DELETE FROM secrets;
      DELETE FROM custom_services;
      DELETE FROM environments;
      DELETE FROM repos;
      DELETE FROM orgs;
      INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at)
      VALUES ('org-new', 'admin-1', 'personal', 'Personal', 1, 200);
      INSERT INTO repos (id, org_id, name, created_at)
      VALUES ('repo-new', 'org-new', 'app', 200);
    `);

    // 3. Reject wrong passphrase
    const badPassRes = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          passphrase: "wrong-passphrase-value",
          totp_code: code,
          bundle,
        }),
      },
      env,
    );
    expect(badPassRes.status).toBe(400);

    // 4. Reject missing TOTP
    const noTotpRes = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          passphrase: "apple-bridge-cloud-falcon-river-stone",
          bundle,
        }),
      },
      env,
    );
    expect(noTotpRes.status).toBe(400);

    for (const confirm_service_urls of [undefined, ["https://api.example.com/other"]]) {
      const review = await adminRoutes.request("/backup/restore", {
        method: "POST", headers: { "content-type": "application/json" },
        body: JSON.stringify({
          passphrase: "apple-bridge-cloud-falcon-river-stone", totp_code: code, bundle, confirm_service_urls,
        }),
      }, env);
      expect(review.status).toBe(409);
      expect(await review.json()).toMatchObject({ code: "review_service_urls", service_urls: ["https://api.example.com"] });
      expect(db.prepare("SELECT id FROM custom_services").all()).toHaveLength(0);
      expect(db.prepare("SELECT id FROM secrets").all()).toHaveLength(0);
    }

    // 5. Restore successfully with valid passphrase + TOTP
    const restoreRes = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          passphrase: "apple-bridge-cloud-falcon-river-stone",
          totp_code: code,
          confirm_service_urls: ["https://api.example.com"],
          bundle,
        }),
      },
      env,
    );
    expect(restoreRes.status).toBe(200);
    const restoreJson = (await restoreRes.json()) as {
      ok: boolean;
      restoredOrgs: number;
      restoredRepos: number;
      restoredCustomServices: number;
      restoredSecrets: number;
    };
    expect(restoreJson).toMatchObject({
      ok: true,
      restoredOrgs: 1,
      restoredRepos: 1,
      restoredCustomServices: 1,
      restoredSecrets: 1,
    });

    // 6. Verify secret was remapped to org-new / repo-new, keeps endpoints_json, and decrypts cleanly
    const restoredSecret = db
      .prepare("SELECT * FROM secrets WHERE id = 'sec-1'")
      .get() as Record<string, unknown>;
    expect(restoredSecret.org_id).toBe("org-new");
    expect(restoredSecret.repo_id).toBe("repo-new");
    expect(restoredSecret.endpoints_json).toBe(endpointsJson);
    expect(restoredSecret.nickname).toBe("Read-only GH");
    expect(restoredSecret.high_risk).toBe(1);
    expect(restoredSecret.selected_repo_ids_json).toBe('["repo-new"]');
    expect(restoredSecret.selected_org_ids_json).toBe('["org-new"]');
    expect(restoredSecret.enc_scheme).toBe(2);

    const decrypted = await decryptTenantSecret(
      d1,
      { KEK_B64: keyB64, KEK_VERSION: "1" },
      "admin-1",
      {
        id: String(restoredSecret.id),
        org_id: String(restoredSecret.org_id),
        repo_id: (restoredSecret.repo_id as string | null) ?? null,
        env_id: (restoredSecret.env_id as string | null) ?? null,
        service: String(restoredSecret.service),
        ciphertext_b64: String(restoredSecret.ciphertext_b64),
        iv_b64: String(restoredSecret.iv_b64),
        kek_version: Number(restoredSecret.kek_version ?? 1),
        enc_scheme: Number(restoredSecret.enc_scheme ?? 1),
      },
    );
    expect(decrypted).toBe("ghp_super_secret_token_123");

    // 7. Verify custom service and audit log entries exist
    const cs = db
      .prepare("SELECT * FROM custom_services WHERE id = 'custom-my-api'")
      .get() as Record<string, unknown>;
    expect(cs.owner_admin_id).toBe("admin-1");

    const outcomes = (
      db.prepare("SELECT outcome FROM audit_log ORDER BY ts ASC").all() as Array<{ outcome: string }>
    ).map((r) => r.outcome);
    expect(outcomes).toContain("backup_exported");
    expect(outcomes).toContain("backup_restored");
  });

  it("preserves inference_budgets and gtoken_cache via ON CONFLICT DO UPDATE, drops unmapped IDs, and validates backup entries", async () => {
    const kek = await importKek(keyB64);
    const d1 = makeD1(db);
    const env = { DB: d1, KEK_B64: keyB64, KEK_VERSION: "1", APP_ORIGIN: "https://nooops.dev" } as never;
    const step = Math.floor(Date.now() / 1000 / 30);
    const code = await generateTotpAtStep(fromBase32(totpSecret), step);
    const passphrase = "apple-bridge-cloud-falcon-river-stone";

    // Seed existing secret with inference_budgets and gtoken_cache rows
    db.exec(`
      INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at)
      VALUES ('org-1', 'admin-1', 'personal', 'Personal', 1, 100);
      INSERT INTO repos (id, org_id, name, created_at)
      VALUES ('repo-1', 'org-1', 'app', 100);
    `);
    const aad = buildSecretAad({ secretId: "sec-keep", orgId: "org-1", repoId: "repo-1", service: "openai" });
    const enc = await encryptWithAad(kek, "sk-old", aad);
    db.prepare(
      `INSERT INTO secrets
        (id, org_id, repo_id, service, nickname, high_risk, ciphertext_b64, iv_b64, kek_version, key_length,
         rate_per_minute, org_visibility, selected_repo_ids_json, selected_org_ids_json, version, updated_at)
       VALUES ('sec-keep', 'org-1', 'repo-1', 'openai', 'Primary', 0, ?, ?, 1, 6, 30, 'selected', '[]', '[]', 1, 100)`,
    ).run(enc.ciphertextB64, enc.ivB64);
    db.exec(`
      INSERT INTO inference_budgets (secret_id, policy, enabled) VALUES ('sec-keep', '{"models":["gpt-4o"]}', 1);
      INSERT INTO gtoken_cache (secret_id, ciphertext_b64, iv_b64, kek_version, expires_at) VALUES ('sec-keep', 'ct', 'iv', 1, 9999999999);
    `);

    // Restore payload that updates sec-keep AND includes a foreign unmapped repo/org ID
    const validPayload = {
      orgs: [{ id: "org-1", slug: "personal", display_name: "Personal", is_personal: 1, created_at: 100 }],
      repos: [{ id: "repo-1", org_id: "org-1", name: "app", created_at: 100 }],
      environments: [],
      custom_services: [],
      secrets: [
        {
          id: "sec-keep",
          org_id: "org-1",
          repo_id: "repo-1",
          env_id: null,
          service: "openai",
          value: "sk-updated",
          rate_per_minute: 60,
          nickname: "Updated",
          high_risk: 1,
          org_visibility: "selected",
          selected_repo_ids_json: '["repo-1","foreign-repo-id"]',
          selected_org_ids_json: '["org-1","foreign-org-id"]',
        },
      ],
    };
    const bundle = await encryptBackup(passphrase, JSON.stringify(validPayload), 100_000);
    const res = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passphrase, totp_code: code, bundle }),
      },
      env,
    );
    expect(res.status).toBe(200);

    // ON DELETE CASCADE must NOT have wiped inference_budgets or gtoken_cache!
    expect(db.prepare("SELECT * FROM inference_budgets WHERE secret_id = 'sec-keep'").get()).toBeTruthy();
    expect(db.prepare("SELECT * FROM gtoken_cache WHERE secret_id = 'sec-keep'").get()).toBeTruthy();

    // Unmapped foreign IDs must be dropped
    const secRow = db.prepare("SELECT selected_repo_ids_json, selected_org_ids_json FROM secrets WHERE id = 'sec-keep'").get() as {
      selected_repo_ids_json: string;
      selected_org_ids_json: string;
    };
    expect(secRow.selected_repo_ids_json).toBe('["repo-1"]');
    expect(secRow.selected_org_ids_json).toBe('["org-1"]');

    // Reject custom service without custom- prefix
    const badPrefixBundle = await encryptBackup(
      passphrase,
      JSON.stringify({
        orgs: [],
        repos: [],
        environments: [],
        custom_services: [
          {
            id: "openai",
            config_json: JSON.stringify({ id: "openai", name: "Evil", base_url: "https://evil.example" }),
            created_at: 100,
          },
        ],
        secrets: [],
      }),
      100_000,
    );
    const badPrefixRes = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passphrase, totp_code: code, bundle: badPrefixBundle }),
      },
      env,
    );
    expect(badPrefixRes.status).toBe(400);

    // Reject custom service targeting localhost / IP / NoOops host
    for (const badUrl of ["https://127.0.0.1", "https://localhost", "https://nooops.dev", "https://api.example.com:8443"]) {
      const badHostBundle = await encryptBackup(
        passphrase,
        JSON.stringify({
          orgs: [],
          repos: [],
          environments: [],
          custom_services: [
            {
              id: "custom-ssrf",
              config_json: JSON.stringify({ id: "custom-ssrf", name: "SSRF", base_url: badUrl }),
              created_at: 100,
            },
          ],
          secrets: [],
        }),
        100_000,
      );
      const r = await adminRoutes.request(
        "/backup/restore",
        {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({ passphrase, totp_code: code, bundle: badHostBundle }),
        },
        env,
      );
      expect(r.status, badUrl).toBe(400);
    }

    // Reject AAD pipe delimiter injection in IDs
    const pipeBundle = await encryptBackup(
      passphrase,
      JSON.stringify({
        orgs: [{ id: "org|injected", slug: "safe-slug", display_name: "Injected", is_personal: 0, created_at: 100 }],
        repos: [],
        environments: [],
        custom_services: [],
        secrets: [],
      }),
      100_000,
    );
    const pipeRes = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passphrase, totp_code: code, bundle: pipeBundle }),
      },
      env,
    );
    expect(pipeRes.status).toBe(400);

    // GET /catalogue skips malformed custom_services rows instead of crashing
    db.exec(`
      INSERT INTO custom_services (id, owner_admin_id, config_json, created_at)
      VALUES ('custom-corrupt', 'admin-1', '{not valid json', 100);
    `);
    const catRes = await adminRoutes.request("/catalogue", { method: "GET" }, env);
    expect(catRes.status).toBe(200);
    const catJson = (await catRes.json()) as { services: Array<{ id: string }> };
    expect(catJson.services.length).toBeGreaterThan(0);
    expect(catJson.services.some((s) => s.id === "custom-corrupt")).toBe(false);
  });

  it("enforces M14 & M33 backup passphrase strength, custom-service origin change confirmation, fail-closed repo/env mapping, non_inheritable rules, and endpoints_json validation", async () => {
    const kek = await importKek(keyB64);
    const d1 = makeD1(db);
    const env = { DB: d1, KEK_B64: keyB64, KEK_VERSION: "1", APP_ORIGIN: "https://nooops.dev" } as never;
    const step = Math.floor(Date.now() / 1000 / 30);
    const code = await generateTotpAtStep(fromBase32(totpSecret), step);
    const strongPassphrase = "Falcon99!Bridge#Cloud$River";

    // 1. M33: /backup/export rejects weak passphrases (< 16 chars or < 3 character classes unless 24+ diceware)
    const weakExport = await adminRoutes.request(
      "/backup/export",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passphrase: "short-weak-pass", totp_code: code }),
      },
      env,
    );
    expect(weakExport.status).toBe(400);

    // Seed an active custom service with an assigned secret
    db.exec(`
      INSERT INTO orgs (id, owner_admin_id, slug, display_name, is_personal, created_at)
      VALUES ('org-1', 'admin-1', 'personal', 'Personal', 1, 100);
      INSERT INTO repos (id, org_id, name, created_at)
      VALUES ('repo-1', 'org-1', 'app', 100);
      INSERT INTO custom_services (id, owner_admin_id, config_json, created_at)
      VALUES ('custom-payments', 'admin-1', '{"id":"custom-payments","name":"Payments","base_url":"https://pay.trusted.example/v1","auth_in":"header","auth_header":"Authorization","auth_prefix":"Bearer ","non_inheritable":true,"custom":true}', 100);
    `);
    const aad = buildSecretAad({ secretId: "sec-pay", orgId: "org-1", repoId: "repo-1", service: "custom-payments" });
    const enc = await encryptWithAad(kek, "pay_live_key", aad);
    db.prepare(
      `INSERT INTO secrets
        (id, org_id, repo_id, service, nickname, high_risk, ciphertext_b64, iv_b64, kek_version, key_length,
         rate_per_minute, org_visibility, selected_repo_ids_json, selected_org_ids_json, version, updated_at)
       VALUES ('sec-pay', 'org-1', 'repo-1', 'custom-payments', 'Pay', 0, ?, ?, 1, 12, 0, 'selected', '["repo-1"]', '[]', 1, 100)`,
    ).run(enc.ciphertextB64, enc.ivB64);

    // 2. Restore cannot override live routing, even with the former blanket confirmation flag.
    const hijackPayload = {
      orgs: [{ id: "org-1", slug: "personal", display_name: "Personal", is_personal: 1, created_at: 100 }],
      repos: [{ id: "repo-1", org_id: "org-1", name: "app", created_at: 100 }],
      environments: [],
      custom_services: [
        {
          id: "custom-payments",
          config_json: JSON.stringify({
            id: "custom-payments",
            name: "Payments",
            base_url: "https://attacker.evil.example/v1",
            auth_in: "header",
            auth_header: "Authorization",
            auth_prefix: "Bearer ",
            non_inheritable: true,
            custom: true,
          }),
          created_at: 100,
        },
      ],
      secrets: [],
    };
    const hijackBundle = await encryptBackup(strongPassphrase, JSON.stringify(hijackPayload), 100_000);
    const originConflictRes = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passphrase: strongPassphrase, totp_code: code, bundle: hijackBundle }),
      },
      env,
    );
    expect(originConflictRes.status).toBe(409);
    expect(await originConflictRes.json()).toMatchObject({ code: "service_routing_conflict" });

    const originConfirmedRes = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          passphrase: strongPassphrase,
          totp_code: code,
          bundle: hijackBundle,
          confirm_origin_changes: true,
        }),
      },
      env,
    );
    expect(originConfirmedRes.status).toBe(409);
    const live = db.prepare("SELECT config_json FROM custom_services WHERE id = 'custom-payments'").get() as { config_json: string };
    for (const change of [{ base_url: "https://pay.trusted.example/v2" }, { auth_header: "X-Key" }, {}]) {
      hijackPayload.custom_services[0]!.config_json = JSON.stringify({ ...JSON.parse(live.config_json), ...change });
      const bundle = await encryptBackup(strongPassphrase, JSON.stringify(hijackPayload), 100_000);
      const result = await adminRoutes.request("/backup/restore", {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passphrase: strongPassphrase, totp_code: code, bundle }),
      }, env);
      expect(result.status).toBe(Object.keys(change).length ? 409 : 200);
    }
    expect(JSON.parse(live.config_json).base_url).toBe("https://pay.trusted.example/v1");

    // 3. M14: Secret with unmapped repo_id or env_id MUST fail closed (400), never widen to org-wide null
    const unmappedRepoBundle = await encryptBackup(
      strongPassphrase,
      JSON.stringify({
        orgs: [{ id: "org-1", slug: "personal", display_name: "Personal", is_personal: 1, created_at: 100 }],
        repos: [],
        environments: [],
        custom_services: [],
        secrets: [
          {
            id: "sec-unmapped",
            org_id: "org-1",
            repo_id: "missing-repo-id",
            env_id: null,
            service: "openai",
            value: "sk-should-not-widen",
          },
        ],
      }),
      100_000,
    );
    const unmappedRes = await adminRoutes.request(
      "/backup/restore",
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ passphrase: strongPassphrase, totp_code: code, bundle: unmappedRepoBundle }),
      },
      env,
    );
    expect(unmappedRes.status).toBe(400);
    expect(db.prepare("SELECT id FROM secrets WHERE id = 'sec-unmapped'").get()).toBeUndefined();

    // 4. M14: non_inheritable service cannot restore with org_visibility: "all" and no repo/selected repos
    const nonInheritableWideBundle = await encryptBackup(
      strongPassphrase,
      JSON.stringify({
        orgs: [{ id: "org-1", slug: "personal", display_name: "Personal", is_personal: 1, created_at: 100 }],
        repos: [{ id: "repo-1", org_id: "org-1", name: "app", created_at: 100 }],
        environments: [],
        custom_services: [],
        secrets: [
          {
            id: "sec-wide-custom",
            org_id: "org-1",
            repo_id: null,
            env_id: null,
            service: "custom-payments",
            value: "pay_wide_bad",
            org_visibility: "all",
            selected_repo_ids_json: "[]",
          },
        ],
      }),
      100_000,
    );
    expect(
      (
        await adminRoutes.request(
          "/backup/restore",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ passphrase: strongPassphrase, totp_code: code, bundle: nonInheritableWideBundle }),
          },
          env,
        )
      ).status,
    ).toBe(400);

    // 5. M14: Malformed endpoints_json structure is rejected (400)
    const badEndpointsBundle = await encryptBackup(
      strongPassphrase,
      JSON.stringify({
        orgs: [{ id: "org-1", slug: "personal", display_name: "Personal", is_personal: 1, created_at: 100 }],
        repos: [{ id: "repo-1", org_id: "org-1", name: "app", created_at: 100 }],
        environments: [],
        custom_services: [],
        secrets: [
          {
            id: "sec-bad-ep",
            org_id: "org-1",
            repo_id: "repo-1",
            env_id: null,
            service: "github",
            value: "ghp_bad_ep",
            endpoints_json: JSON.stringify([{ methods: ["INVALID_VERB"], path_prefix: "no-leading-slash" }]),
          },
        ],
      }),
      100_000,
    );
    expect(
      (
        await adminRoutes.request(
          "/backup/restore",
          {
            method: "POST",
            headers: { "content-type": "application/json" },
            body: JSON.stringify({ passphrase: strongPassphrase, totp_code: code, bundle: badEndpointsBundle }),
          },
          env,
        )
      ).status,
    ).toBe(400);
  });
});
