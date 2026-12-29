import { describe, expect, it, afterEach, vi } from "vitest";
import {
  chmodSync,
  existsSync,
  mkdirSync,
  mkdtempSync,
  rmSync,
  statSync,
  symlinkSync,
  writeFileSync,
} from "node:fs";
import { request as httpRequest } from "node:http";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { encryptTenantSecret, sha256Hex } from "./crypto.js";
import {
  createPinnedSafeFetch,
  startNodeServer,
  validateResolvedHostIps,
  type RunningNodeServer,
} from "./node-server.js";

const tempDirs: string[] = [];
const servers: RunningNodeServer[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "nooops-selfhost-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  delete process.env.TRUST_PROXY;
  delete process.env.TRUST_CF_HEADER;
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  while (servers.length > 0) {
    const s = servers.pop()!;
    await s.close();
  }
  while (tempDirs.length > 0) {
    const d = tempDirs.pop()!;
    rmSync(d, { recursive: true, force: true });
  }
});

describe("Self-hosted Node.js + SQLite server", () => {
  it("runs all migrations, auto-provisions KEK, enforces 0700/0600 permissions, blocks symlink escapes, sandboxes SVGs, and enforces single-owner registration", async () => {
    const root = makeTempDir();
    const dataDir = join(root, "data");
    const publicDir = join(root, "public");
    mkdirSync(publicDir, { recursive: true });
    writeFileSync(join(publicDir, "index.html"), "<!doctype html><title>NoOops Self-Hosted</title>");
    writeFileSync(join(publicDir, "hello.txt"), "ok-static");
    writeFileSync(join(publicDir, "brand.svg"), '<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>');

    const migrationsDir = join(process.cwd(), "migrations");
    const srv = await startNodeServer({
      host: "127.0.0.1",
      port: 0,
      dataDir,
      migrationsDir,
      publicDir,
      registrationMode: "single",
    });
    servers.push(srv);

    // 1. Auto-provisioned KEK, strict permissions (0700 dataDir, 0600 kek.key, 0600 sqlite), and timeouts
    const kekPath = join(dataDir, "kek.key");
    const dbPath = join(dataDir, "nooops.sqlite");
    expect(existsSync(kekPath)).toBe(true);
    expect(existsSync(dbPath)).toBe(true);
    expect(statSync(dataDir).mode & 0o777).toBe(0o700);
    expect(statSync(kekPath).mode & 0o777).toBe(0o600);
    expect(statSync(dbPath).mode & 0o777).toBe(0o600);
    expect(srv.server.headersTimeout).toBe(30_000);
    expect(srv.server.requestTimeout).toBe(120_000);
    expect(srv.vault.appliedMigrations.length).toBeGreaterThanOrEqual(21);

    // 2. Health endpoint works
    const health = await fetch(`${srv.url}/api/health`);
    expect(health.status).toBe(200);
    const healthJson = (await health.json()) as { ok: boolean; service: string };
    expect(healthJson.ok).toBe(true);
    expect(healthJson.service).toBe("nooops");

    // 3. Static SPA shell + static assets + path traversal & symlink escape blocked + SVG sandboxed
    const spa = await fetch(`${srv.url}/login`);
    expect(spa.status).toBe(200);
    expect(await spa.text()).toContain("NoOops Self-Hosted");

    const asset = await fetch(`${srv.url}/hello.txt`);
    expect(asset.status).toBe(200);
    expect(await asset.text()).toBe("ok-static");

    const traversal = await fetch(`${srv.url}/..%2Fdata%2Fkek.key`);
    expect(traversal.status).toBe(404);

    symlinkSync(kekPath, join(publicDir, "leak.txt"));
    const symlinkEscape = await fetch(`${srv.url}/leak.txt`);
    expect(symlinkEscape.status).toBe(404);

    const svgRes = await fetch(`${srv.url}/brand.svg`);
    expect(svgRes.status).toBe(200);
    expect(svgRes.headers.get("content-type")).toBe("image/svg+xml");
    expect(svgRes.headers.get("content-security-policy")).toBe("sandbox");
    expect(svgRes.headers.get("x-content-type-options")).toBe("nosniff");

    const svgHead = await fetch(`${srv.url}/brand.svg`, { method: "HEAD" });
    expect(svgHead.status).toBe(200);
    expect(svgHead.headers.get("content-security-policy")).toBe("sandbox");
    expect(svgHead.headers.get("x-content-type-options")).toBe("nosniff");

    // 4. First owner can register without RESEND_API_KEY (code logged to stdout)
    const reg1 = await fetch(`${srv.url}/api/auth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: "owner@example.org",
        password: "Correct-Horse-Battery-Staple-99!",
        acceptedTerms: true,
      }),
    });
    expect(reg1.status).toBe(200);
    const reg1Json = (await reg1.json()) as { ok: boolean; delivery?: string };
    expect(reg1Json.ok).toBe(true);
    expect(reg1Json.delivery).toBe("server_logs");

    // Simulate owner completing verification
    await srv.vault.d1
      .prepare("UPDATE admins SET email_verified = 1, totp_enabled = 1 WHERE username = ?")
      .bind("owner@example.org")
      .run();

    // 5. Second registration is automatically blocked (single-owner mode)
    const reg2 = await fetch(`${srv.url}/api/auth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: "stranger@example.org",
        password: "Another-Strong-Password-88!",
        acceptedTerms: true,
      }),
    });
    expect(reg2.status).toBe(403);
  });

  it("tightens dataDir (0700), existing kek.key (0600), and sqlite DB (0600) even when KEK_B64 is provided", async () => {
    const root = makeTempDir();
    const dataDir = join(root, "data");
    mkdirSync(dataDir, { recursive: true, mode: 0o755 });
    chmodSync(dataDir, 0o755);
    const kekPath = join(dataDir, "kek.key");
    const envKek = Buffer.alloc(32, 7).toString("base64");
    writeFileSync(kekPath, `${envKek}\n`, { mode: 0o644 });
    chmodSync(kekPath, 0o644);

    const srv = await startNodeServer({
      host: "127.0.0.1",
      port: 0,
      dataDir,
      migrationsDir: join(process.cwd(), "migrations"),
      publicDir: join(root, "public"),
      kekB64: envKek,
    });
    servers.push(srv);

    expect(statSync(dataDir).mode & 0o777).toBe(0o700);
    expect(statSync(kekPath).mode & 0o777).toBe(0o600);
    expect(statSync(join(dataDir, "nooops.sqlite")).mode & 0o777).toBe(0o600);
  });

  it("blocks cf-connecting-ip / x-forwarded-for spoofing unless TRUST_PROXY=1 (+ TRUST_CF_HEADER=1) (H4)", async () => {
    const root = makeTempDir();
    const migrationsDir = join(process.cwd(), "migrations");

    // 1. Default (TRUST_PROXY unset): strips cf-connecting-ip, x-forwarded-for, x-real-ip, forwarded, true-client-ip, x-client-ip
    const srvDefault = await startNodeServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: join(root, "d1"),
      migrationsDir,
      publicDir: join(root, "p1"),
    });
    servers.push(srvDefault);

    const r1 = await fetch(`${srvDefault.url}/api/device/start`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.99",
        "true-client-ip": "203.0.113.98",
        "x-client-ip": "203.0.113.97",
        forwarded: "for=203.0.113.96",
        "x-forwarded-for": "203.0.113.95, 198.51.100.50",
        "x-real-ip": "203.0.113.94",
      },
      body: JSON.stringify({ scope: "team/project" }),
    });
    expect(r1.status).toBe(200);
    const code1 = ((await r1.json()) as { user_code: string }).user_code;
    const row1 = await srvDefault.vault.d1
      .prepare("SELECT ip FROM device_requests WHERE user_code = ?")
      .bind(code1)
      .first<{ ip: string }>();
    expect(row1?.ip).toBe("127.0.0.1");

    // 2. TRUST_PROXY=1 without TRUST_CF_HEADER=1: strips cf-connecting-ip, selects rightmost x-forwarded-for hop
    const srvProxy = await startNodeServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: join(root, "d2"),
      migrationsDir,
      publicDir: join(root, "p2"),
      trustProxy: true,
    });
    servers.push(srvProxy);

    const r2 = await fetch(`${srvProxy.url}/api/device/start`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.11",
        "x-forwarded-for": "203.0.113.11, 198.51.100.77",
      },
      body: JSON.stringify({ scope: "team/project" }),
    });
    expect(r2.status).toBe(200);
    const code2 = ((await r2.json()) as { user_code: string }).user_code;
    const row2 = await srvProxy.vault.d1
      .prepare("SELECT ip FROM device_requests WHERE user_code = ?")
      .bind(code2)
      .first<{ ip: string }>();
    expect(row2?.ip).toBe("198.51.100.77");

    // Malformed x-real-ip with whitespace falls back cleanly
    const r2Bad = await fetch(`${srvProxy.url}/api/device/start`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "x-real-ip": "1.2.3.4 evil",
        "x-forwarded-for": "10.0.0.1, ::ffff:198.51.100.88",
      },
      body: JSON.stringify({ scope: "team/project" }),
    });
    const code2Bad = ((await r2Bad.json()) as { user_code: string }).user_code;
    const row2Bad = await srvProxy.vault.d1
      .prepare("SELECT ip FROM device_requests WHERE user_code = ?")
      .bind(code2Bad)
      .first<{ ip: string }>();
    expect(row2Bad?.ip).toBe("198.51.100.88");

    // 3. TRUST_PROXY=1 AND TRUST_CF_HEADER=1: honors clean cf-connecting-ip
    const srvCf = await startNodeServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: join(root, "d3"),
      migrationsDir,
      publicDir: join(root, "p3"),
      trustProxy: true,
      trustCfHeader: true,
    });
    servers.push(srvCf);

    const r3 = await fetch(`${srvCf.url}/api/device/start`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "cf-connecting-ip": "203.0.113.55",
        "x-forwarded-for": "198.51.100.1",
      },
      body: JSON.stringify({ scope: "team/project" }),
    });
    const code3 = ((await r3.json()) as { user_code: string }).user_code;
    const row3 = await srvCf.vault.d1
      .prepare("SELECT ip FROM device_requests WHERE user_code = ?")
      .bind(code3)
      .first<{ ip: string }>();
    expect(row3?.ip).toBe("203.0.113.55");
  });

  it("executes concurrent db.batch() transactions atomically without transaction interleaving (M16)", async () => {
    const root = makeTempDir();
    const srv = await startNodeServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: join(root, "data"),
      migrationsDir: join(process.cwd(), "migrations"),
      publicDir: join(root, "public"),
    });
    servers.push(srv);

    const d1 = srv.vault.d1;
    await d1.exec("CREATE TABLE batch_counter (id INTEGER PRIMARY KEY, val INTEGER NOT NULL);");
    await d1.prepare("INSERT INTO batch_counter (id, val) VALUES (1, 0)").run();

    // Run 8 concurrent multi-statement batches via Promise.all
    const batches = Array.from({ length: 8 }, (_, idx) =>
      d1.batch([
        d1.prepare("UPDATE batch_counter SET val = val + 1 WHERE id = 1"),
        d1.prepare("SELECT val FROM batch_counter WHERE id = 1"),
        d1.prepare("UPDATE batch_counter SET val = val + ? WHERE id = 1").bind(idx),
      ]),
    );
    const results = await Promise.all(batches);
    expect(results).toHaveLength(8);

    const finalRow = await d1.prepare("SELECT val FROM batch_counter WHERE id = 1").first<{ val: number }>();
    // 8 * 1 + (0 + 1 + 2 + 3 + 4 + 5 + 6 + 7) = 8 + 28 = 36
    expect(finalRow?.val).toBe(36);

    // Failing batch rolls back atomically alongside concurrent valid batch
    const [okRes, errRes] = await Promise.allSettled([
      d1.batch([d1.prepare("UPDATE batch_counter SET val = val + 10 WHERE id = 1")]),
      d1.batch([
        d1.prepare("UPDATE batch_counter SET val = val + 999 WHERE id = 1"),
        d1.prepare("INSERT INTO batch_counter (id, val) VALUES (1, 0)"), // PK conflict -> ROLLBACK
      ]),
    ]);
    expect(okRes.status).toBe("fulfilled");
    expect(errRes.status).toBe("rejected");
    const afterRollback = await d1.prepare("SELECT val FROM batch_counter WHERE id = 1").first<{ val: number }>();
    expect(afterRollback?.val).toBe(46);
  });

  it("blocks custom-service DNS-rebinding / private-IP SSRF and streams SSE chunks incrementally (M13)", async () => {
    // Unit-check DNS validator across all private/loopback/link-local/CGNAT/metadata/IPv6 ranges
    for (const forbiddenIp of [
      "127.0.0.1",
      "10.0.0.5",
      "172.16.10.2",
      "172.31.255.1",
      "192.168.1.1",
      "169.254.169.254",
      "100.64.0.1",
      "100.127.255.254",
      "0.0.0.0",
      "::1",
      "::",
      "fc00::1",
      "fd00:ec2::254",
      "fe80::1",
      "::ffff:127.0.0.1",
      "::ffff:169.254.169.254",
    ]) {
      await expect(
        validateResolvedHostIps("rebind.example.com", async () => [{ address: forbiddenIp }]),
        forbiddenIp,
      ).rejects.toThrow(/forbidden private or reserved IP/i);
    }

    // Multi-record response with one public IP and one loopback IP must also be rejected
    await expect(
      validateResolvedHostIps("rebind.example.com", async () => [
        { address: "93.184.216.34" },
        { address: "127.0.0.1" },
      ]),
    ).rejects.toThrow(/forbidden private or reserved IP/i);

    await expect(
      validateResolvedHostIps("public.example.com", async () => [{ address: "93.184.216.34" }]),
    ).resolves.toBeUndefined();

    // End-to-end custom service DNS rebinding protection + real SSE chunk streaming over Node HTTP
    const root = makeTempDir();
    const envKek = Buffer.alloc(32, 9).toString("base64");
    let resolvedIps = [{ address: "169.254.169.254" }];
    const srv = await startNodeServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: join(root, "data"),
      migrationsDir: join(process.cwd(), "migrations"),
      publicDir: join(root, "public"),
      kekB64: envKek,
      dnsLookup: async () => resolvedIps,
    });
    servers.push(srv);

    const d1 = srv.vault.d1;
    const devToken = "nooops_dev_selfhost_stream_test";
    await d1
      .prepare(
        `INSERT INTO admins (id, username, password_hash, password_salt, totp_secret_enc, totp_iv, email_verified, created_at)
         VALUES ('a1', 'self@example.org', '', '', '', '', 1, 0)`,
      )
      .run();
    await d1
      .prepare("INSERT INTO orgs (id, slug, display_name, owner_admin_id, created_at) VALUES ('o1', 'team', 'Team', 'a1', 0)")
      .run();
    await d1.prepare("INSERT INTO repos (id, org_id, name, created_at) VALUES ('r1', 'o1', 'app', 0)").run();
    await d1
      .prepare(
        `INSERT INTO devices (id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id)
         VALUES ('d1', 'box', ?, '["team/app"]', '127.0.0.1', '127.0.0.1', 0, 0, 'a1')`,
      )
      .bind(await sha256Hex(devToken))
      .run();
    await d1
      .prepare("INSERT INTO custom_services (id, owner_admin_id, config_json, created_at) VALUES ('rebind-svc', 'a1', ?, 0)")
      .bind(
        JSON.stringify({
          id: "rebind-svc",
          name: "Rebind Test",
          base_url: "https://rebind.example.com",
          auth_in: "header",
          auth_header: "Authorization",
          auth_prefix: "Bearer ",
          custom: true,
        }),
      )
      .run();

    const enc = await encryptTenantSecret(
      d1,
      { KEK_B64: envKek, KEK_VERSION: "1" },
      "a1",
      { secretId: "s1", orgId: "o1", repoId: "r1", service: "rebind-svc" },
      "sk-custom-secret-value-12345",
    );
    await d1
      .prepare(
        `INSERT INTO secrets (id, org_id, repo_id, service, ciphertext_b64, iv_b64, kek_version, enc_scheme, key_length, rate_per_minute, updated_at)
         VALUES ('s1', 'o1', 'r1', 'rebind-svc', ?, ?, ?, ?, 28, 60, 100)`,
      )
      .bind(enc.ciphertextB64, enc.ivB64, enc.kekVersion, enc.encScheme)
      .run();

    // Verify pinned safe fetch rejects loopback DNS results directly
    await expect(
      createPinnedSafeFetch(async () => [{ address: "127.0.0.1" }])("https://rebind.example.com/test"),
    ).rejects.toThrow(/forbidden private or reserved IP/i);

    const realFetch = globalThis.fetch;
    let releaseSecondChunk!: () => void;
    const secondChunkGate = new Promise<void>((resolve) => {
      releaseSecondChunk = resolve;
    });
    const upstreamSpy = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
      const targetUrl = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      if (targetUrl.startsWith("https://rebind.example.com/")) {
        const stream = new ReadableStream<Uint8Array>({
          async start(controller) {
            controller.enqueue(new TextEncoder().encode("data: first-chunk\n\n"));
            await secondChunkGate;
            controller.enqueue(new TextEncoder().encode("data: second-chunk\n\n"));
            controller.close();
          },
        });
        return new Response(stream, {
          status: 200,
          headers: { "content-type": "text/event-stream" },
        });
      }
      return realFetch(input, init);
    });
    vi.stubGlobal("fetch", upstreamSpy);

    // 1. When DNS resolves to 169.254.169.254, request is blocked with 403 before upstream fetch!
    const blockedRes = await realFetch(`${srv.url}/s/team/app/rebind-svc/v1/stream`, {
      headers: { authorization: `Bearer ${devToken}` },
    });
    expect(blockedRes.status).toBe(403);
    expect(blockedRes.headers.get("x-nooops-blocked")).toBe("path_not_allowed");
    expect(upstreamSpy).not.toHaveBeenCalled();

    // 2. When DNS resolves to public IP, Node server flushes first SSE chunk BEFORE second chunk is produced!
    resolvedIps = [{ address: "93.184.216.34" }];
    const streamedText = await new Promise<string>((resolveStream, rejectStream) => {
      const req = httpRequest(
        `${srv.url}/s/team/app/rebind-svc/v1/stream`,
        {
          method: "GET",
          headers: { authorization: `Bearer ${devToken}` },
        },
        (res) => {
          let received = "";
          let released = false;
          res.setEncoding("utf8");
          res.on("data", (chunk: string) => {
            received += chunk;
            if (!released && received.includes("first-chunk")) {
              released = true;
              releaseSecondChunk();
            }
          });
          res.on("end", () => resolveStream(received));
          res.on("error", rejectStream);
        },
      );
      req.on("error", rejectStream);
      req.end();
    });

    expect(streamedText).toContain("data: first-chunk");
    expect(streamedText).toContain("data: second-chunk");
  });

  it("blocks registration when REGISTRATION_MODE=closed (hosted default)", async () => {
    const root = makeTempDir();
    const srv = await startNodeServer({
      host: "127.0.0.1",
      port: 0,
      dataDir: join(root, "data"),
      migrationsDir: join(process.cwd(), "migrations"),
      publicDir: join(root, "public"),
      registrationMode: "closed",
    });
    servers.push(srv);

    const reg = await fetch(`${srv.url}/api/auth/register`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        email: "anyone@example.org",
        password: "Correct-Horse-Battery-Staple-99!",
        acceptedTerms: true,
      }),
    });
    expect(reg.status).toBe(403);
  });
});
