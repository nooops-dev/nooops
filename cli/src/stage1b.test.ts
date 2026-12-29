import { describe, expect, it } from "vitest";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { daemonRequest, probeDaemon } from "./daemon-client.js";
import { describeProtectionLevel } from "./keychain.js";
import {
  cmdDisconnect,
  loadSession,
  loadSessionMetadata,
  migrateSessionStorage,
  saveNewPairing,
  updateSessionPreferences,
  type CliSession,
} from "./index.js";

const DAEMON_MODULE_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../daemon/nooopsd.mjs"),
).href;

interface DaemonModule {
  createNooopsDaemon: (opts?: Record<string, unknown>) => Promise<{
    socketPath: string;
    credPath: string;
    protectionMode: string;
    getProxyPort: () => number | null;
    close: () => Promise<void>;
  }>;
  daemonPermitsScope: (grantedScopes: string[], requestedScope: string) => boolean;
  buildCallUrl: (serverUrl: string, scope: string, service: string, reqPath: string) => string;
}

async function loadDaemonModule(): Promise<DaemonModule> {
  return (await import(DAEMON_MODULE_URL)) as DaemonModule;
}

async function loadDaemonFactory() {
  return (await loadDaemonModule()).createNooopsDaemon;
}

function makeTempDir(prefix = "nooops-stage1b-"): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

async function startMockServer(): Promise<{
  baseUrl: string;
  requests: Array<{ method: string; url: string; auth: string; body: string }>;
  close: () => Promise<void>;
}> {
  const requests: Array<{ method: string; url: string; auth: string; body: string }> = [];
  const server = http.createServer(async (req, res) => {
    const chunks: Buffer[] = [];
    for await (const c of req) chunks.push(c as Buffer);
    const body = Buffer.concat(chunks).toString("utf8");
    const auth = String(req.headers.authorization ?? "");
    requests.push({ method: req.method ?? "GET", url: req.url ?? "/", auth, body });

    if (req.url?.includes("/redirect-trap")) {
      res.writeHead(302, { location: "https://evil.example/steal" });
      res.end();
      return;
    }
    if (req.url === "/api/device/disconnect") {
      res.writeHead(200, { "content-type": "application/json" });
      res.end(JSON.stringify({ revoked: true }));
      return;
    }
    res.writeHead(200, { "content-type": "application/json" });
    res.end(JSON.stringify({ ok: true, sawUrl: req.url, sawMethod: req.method, hadAuth: auth.startsWith("Bearer ") }));
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    requests,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("Stage 1B: nooopsd privilege-separated daemon & CLI integration", () => {
  it("encrypts credentials.enc (0600) with master key, never exposes token, and rejects unknown RPC ops", async () => {
    const dir = makeTempDir();
    const stateDir = path.join(dir, "state");
    const socketPath = path.join(dir, "nooopsd.sock");
    const sessionDir = path.join(dir, "cli");
    const sessionFile = path.join(sessionDir, "session.json");
    const masterKey = crypto.randomBytes(32);

    const createNooopsDaemon = await loadDaemonFactory();
    const daemon = await createNooopsDaemon({
      stateDir,
      socketPath,
      masterKey,
      protectionMode: "systemd-tpm2",
      socketMode: 0o660,
    });

    try {
      const probe = await probeDaemon(socketPath);
      expect(probe).toEqual({ available: true, protectionMode: "systemd-tpm2", openFaceSigning: true });

      const permToken = "nooops_dev_permanent_secret_xyz";
      const saved = await saveNewPairing(
        {
          url: "http://127.0.0.1:8787",
          deviceId: "dev_tpm_1",
          deviceToken: permToken,
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        },
        { sessionDir, sessionFile, env: {}, daemonSocketPath: socketPath, allowCustomSocket: true },
      );

      expect(saved.storage).toBe("systemd-daemon");
      expect(saved.daemonProtectionMode).toBe("systemd-tpm2");

      const credDisk = fs.readFileSync(daemon.credPath, "utf8");
      expect(credDisk).not.toContain(permToken);
      expect(credDisk).not.toContain(masterKey.toString("hex"));
      if (process.platform !== "win32") {
        expect(fs.statSync(daemon.credPath).mode & 0o777).toBe(0o600);
      }

      const sessionDisk = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      expect(sessionDisk.deviceToken).toBe("");
      expect(sessionDisk.tokenStorage).toBe("systemd-daemon");

      const statusRes = await daemonRequest<Record<string, unknown>>(socketPath, "status");
      expect(JSON.stringify(statusRes)).not.toContain(permToken);

      await expect(daemonRequest(socketPath, "dump_token")).rejects.toThrow(/Unknown daemon operation/);

      await expect(loadSession({ sessionDir, sessionFile, env: {}, daemonSocketPath: socketPath })).rejects.toThrow(
        /isolated inside nooopsd/,
      );

      expect(
        describeProtectionLevel("systemd-daemon", {
          sessionFile,
          sessionDir,
          daemonProtectionMode: "systemd-tpm2",
        }),
      ).toContain("TPM2");
    } finally {
      await daemon.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("proxies calls without exposing permanent token, rejects redirects, and enforces local env proxy security", async () => {
    const dir = makeTempDir();
    const stateDir = path.join(dir, "state");
    const socketPath = path.join(dir, "nooopsd.sock");
    const sessionDir = path.join(dir, "cli");
    const sessionFile = path.join(sessionDir, "session.json");
    const masterKey = crypto.randomBytes(32);

    const mock = await startMockServer();
    const createNooopsDaemon = await loadDaemonFactory();
    const daemon = await createNooopsDaemon({
      stateDir,
      socketPath,
      masterKey,
      protectionMode: "systemd-host-key",
    });

    try {
      const permToken = "nooops_dev_daemon_secret_777";
      await saveNewPairing(
        {
          url: mock.baseUrl,
          deviceId: "dev_proxy_1",
          deviceToken: permToken,
          scopes: ["acme/demo", "acme/other"],
          activeScope: "acme/demo",
          expiresAt: null,
        },
        { sessionDir, sessionFile, env: {}, daemonSocketPath: socketPath, allowCustomSocket: true },
      );

      // Direct daemon RPC call injects permanent token outbound and skips redirects
      const callRes = await daemonRequest<{ status: number; body: string }>(socketPath, "call", {
        scope: "acme/demo",
        service: "openai",
        method: "POST",
        path: "/v1/responses",
        body: JSON.stringify({ input: "hi" }),
      });
      expect(callRes.status).toBe(200);
      expect(mock.requests[0]!.auth).toBe(`Bearer ${permToken}`);
      expect(mock.requests[0]!.url).toBe("/s/acme/demo/openai/v1/responses");

      const redirRes = await daemonRequest<{ status: number; location: string | null }>(socketPath, "call", {
        scope: "acme/demo",
        service: "github",
        method: "GET",
        path: "/redirect-trap",
      });
      expect(redirRes.status).toBe(302);
      expect(redirRes.location).toBe("https://evil.example/steal");

      const keyId = crypto.randomUUID();
      const digest = "ab".repeat(32);
      await daemonRequest(socketPath, "sign_openface", { keyId, digest });
      expect(mock.requests.at(-1)!.url).toBe(`/api/sign/${keyId}`);
      expect(mock.requests.at(-1)!.auth).toBe(`Bearer ${permToken}`);
      await expect(daemonRequest(socketPath, "sign_openface", { keyId: "../invalid", digest }))
        .rejects.toThrow(/invalid openface/i);

      // Mint short-lived single-scope local env token
      const minted = await daemonRequest<{ localBaseUrl: string; localToken: string; scope: string }>(
        socketPath,
        "mint_local_env",
        { scope: "acme/demo" },
      );
      expect(minted.localToken).toMatch(/^nooops_local_/);
      expect(minted.localToken).not.toBe(permToken);
      expect(minted.localBaseUrl).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);

      // Valid local proxy request works and swaps to permanent token upstream
      const okProxy = await fetch(`${minted.localBaseUrl}/s/acme/demo/openai/v1/models`, {
        headers: { authorization: `Bearer ${minted.localToken}` },
      });
      expect(okProxy.status).toBe(200);
      expect(mock.requests[mock.requests.length - 1]!.auth).toBe(`Bearer ${permToken}`);

      // Wrong scope rejected with 403
      const wrongScope = await fetch(`${minted.localBaseUrl}/s/acme/other/openai/v1/models`, {
        headers: { authorization: `Bearer ${minted.localToken}` },
      });
      expect(wrongScope.status).toBe(403);

      // Bad token rejected with 401
      const badTok = await fetch(`${minted.localBaseUrl}/s/acme/demo/openai/v1/models`, {
        headers: { authorization: "Bearer nooops_local_invalid" },
      });
      expect(badTok.status).toBe(401);

      // Cross-origin browser request (Origin header) rejected with 403
      const originReq = await fetch(`${minted.localBaseUrl}/s/acme/demo/openai/v1/models`, {
        headers: {
          authorization: `Bearer ${minted.localToken}`,
          origin: "https://evil.example",
        },
      });
      expect(originReq.status).toBe(403);

      // Host header mismatch rejected with 403 (via raw http)
      const port = Number(new URL(minted.localBaseUrl).port);
      const badHostStatus = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            host: "127.0.0.1",
            port,
            path: "/s/acme/demo/openai/v1/models",
            method: "GET",
            headers: { host: "evil.localhost", authorization: `Bearer ${minted.localToken}` },
          },
          (r) => resolve(r.statusCode ?? 0),
        );
        req.on("error", reject);
        req.end();
      });
      expect(badHostStatus).toBe(403);

      // Disconnect revokes server grant, wipes credentials.enc, and invalidates local tokens
      const disc = await daemonRequest<{ cleared: boolean; revoked: boolean }>(socketPath, "disconnect", {
        localOnly: false,
      });
      expect(disc).toEqual({ cleared: true, revoked: true });
      expect(fs.existsSync(daemon.credPath)).toBe(false);

      const postDisc = await fetch(`${minted.localBaseUrl}/s/acme/demo/openai/v1/models`, {
        headers: { authorization: `Bearer ${minted.localToken}` },
      });
      expect(postDisc.status).toBe(401);
    } finally {
      await daemon.close();
      await mock.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("migrates legacy plaintext session into nooopsd cleanly and blocks tampered session.json URL", async () => {
    const dir = makeTempDir();
    const stateDir = path.join(dir, "state");
    const socketPath = path.join(dir, "nooopsd.sock");
    const sessionDir = path.join(dir, "cli");
    const sessionFile = path.join(sessionDir, "session.json");
    const masterKey = crypto.randomBytes(32);

    fs.mkdirSync(sessionDir, { recursive: true });
    fs.writeFileSync(
      sessionFile,
      JSON.stringify(
        {
          url: "https://nooops.dev",
          deviceId: "dev_mig_1",
          deviceToken: "nooops_dev_legacy_to_daemon",
          tokenStorage: "file",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        } satisfies CliSession,
        null,
        2,
      ),
    );

    const createNooopsDaemon = await loadDaemonFactory();
    const daemon = await createNooopsDaemon({
      stateDir,
      socketPath,
      masterKey,
      protectionMode: "systemd-tpm2",
    });

    try {
      const res = await migrateSessionStorage({
        sessionDir,
        sessionFile,
        env: {},
        daemonSocketPath: socketPath,
        allowCustomSocket: true,
      });
      expect(res).toEqual({
        status: "migrated",
        storage: "systemd-daemon",
        daemonProtectionMode: "systemd-tpm2",
      });

      const migratedDisk = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      expect(migratedDisk.deviceToken).toBe("");
      expect(migratedDisk.tokenStorage).toBe("systemd-daemon");

      updateSessionPreferences({ activeScope: "acme/updated" }, { sessionDir, sessionFile, env: {} });
      const meta = await loadSessionMetadata({ sessionDir, sessionFile, env: {}, daemonSocketPath: socketPath });
      expect(meta.activeScope).toBe("acme/updated");
      expect(meta.daemonProtectionMode).toBe("systemd-tpm2");

      // Tamper session.json URL -> CLI metadata check catches mismatch against nooopsd
      migratedDisk.url = "https://attacker.example";
      fs.writeFileSync(sessionFile, JSON.stringify(migratedDisk, null, 2));
      await expect(
        loadSessionMetadata({ sessionDir, sessionFile, env: {}, daemonSocketPath: socketPath }),
      ).rejects.toThrow(/Trusted server mismatch/);
    } finally {
      await daemon.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces daemon-side granted scopes on call and mint_local_env (H1)", async () => {
    const dir = makeTempDir();
    const { createNooopsDaemon, daemonPermitsScope } = await loadDaemonModule();
    expect(daemonPermitsScope([], "acme/demo")).toBe(false);
    expect(daemonPermitsScope(["*"], "acme/demo/prod")).toBe(true);
    expect(daemonPermitsScope(["Acme/*"], "acme/demo/prod")).toBe(true);
    expect(daemonPermitsScope(["acme/demo"], "ACME/DEMO/dev")).toBe(true);
    expect(daemonPermitsScope(["acme/demo/*"], "acme/demo/dev")).toBe(true);
    expect(daemonPermitsScope(["acme/demo/dev"], "acme/demo")).toBe(false);
    expect(daemonPermitsScope(["acme/demo/dev"], "acme/demo/prod")).toBe(false);

    const daemon = await createNooopsDaemon({
      stateDir: path.join(dir, "state"),
      socketPath: path.join(dir, "d.sock"),
      masterKey: crypto.randomBytes(32),
      fetchImpl: async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    });

    try {
      await daemonRequest(
        daemon.socketPath,
        "pair",
        {
          serverUrl: "https://nooops.dev",
          deviceId: "dev_scoped",
          deviceToken: "nooops_dev_scoped_tok",
          scopes: ["acme/allowed"],
          confirmServerChange: true,
        },
        undefined,
        { allowCustomSocket: true },
      );

      // Allowed scope + sub-env succeed
      await expect(
        daemonRequest(daemon.socketPath, "call", {
          scope: "acme/allowed/dev",
          service: "openai",
          method: "GET",
          path: "/v1/models",
        }),
      ).resolves.toMatchObject({ status: 200 });

      await expect(
        daemonRequest(daemon.socketPath, "mint_local_env", { scope: "acme/allowed" }),
      ).resolves.toMatchObject({ scope: "acme/allowed" });

      // Ungranted scope rejected on BOTH call and mint_local_env
      await expect(
        daemonRequest(daemon.socketPath, "call", {
          scope: "acme/forbidden",
          service: "openai",
          method: "GET",
          path: "/v1/models",
        }),
      ).rejects.toThrow('Scope "acme/forbidden" is not granted to this paired device.');

      await expect(
        daemonRequest(daemon.socketPath, "mint_local_env", { scope: "acme/forbidden" }),
      ).rejects.toThrow('Scope "acme/forbidden" is not granted to this paired device.');

      // Empty scopes rejected
      await daemonRequest(
        daemon.socketPath,
        "pair",
        {
          serverUrl: "https://nooops.dev",
          deviceId: "dev_empty_scopes",
          deviceToken: "nooops_dev_empty_tok",
          scopes: [],
          confirmServerChange: true,
        },
        undefined,
        { allowCustomSocket: true },
      );
      await expect(
        daemonRequest(daemon.socketPath, "call", {
          scope: "acme/allowed",
          service: "openai",
          method: "GET",
          path: "/v1/models",
        }),
      ).rejects.toThrow('Scope "acme/allowed" is not granted to this paired device.');
    } finally {
      await daemon.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("gates admin ops (pair, disconnect) with adminToken and allowedServerUrls (H1)", async () => {
    const dir = makeTempDir();
    const adminToken = crypto.randomBytes(32).toString("hex");
    const adminTokenFile = path.join(dir, "admin.token");
    fs.writeFileSync(adminTokenFile, `${adminToken}\n`, { mode: 0o600 });

    const sessionDir = path.join(dir, "cli");
    const sessionFile = path.join(sessionDir, "session.json");
    const createNooopsDaemon = await loadDaemonFactory();
    const daemon = await createNooopsDaemon({
      stateDir: path.join(dir, "state"),
      socketPath: path.join(dir, "d.sock"),
      masterKey: crypto.randomBytes(32),
      adminToken,
      allowedServerUrls: ["https://nooops.dev", "https://app.nooops.dev"],
      fetchImpl: async () => new Response(JSON.stringify({ revoked: true }), { status: 200 }),
    });

    try {
      // 1. Unpaired daemon rejects non-allowlisted serverUrl without adminToken
      await expect(
        daemonRequest(
          daemon.socketPath,
          "pair",
          {
            serverUrl: "https://rogue-vault.example",
            deviceId: "dev_rogue",
            deviceToken: "nooops_dev_rogue_tok",
            scopes: ["acme/app"],
          },
          undefined,
          { allowCustomSocket: true },
        ),
      ).rejects.toThrow(/non-allowlisted server.*admin\.token/i);

      // 2. Unpaired daemon allows first-time pair to allowlisted serverUrl WITHOUT adminToken
      await saveNewPairing(
        {
          url: "https://app.nooops.dev",
          deviceId: "dev_legit_1",
          deviceToken: "nooops_dev_legit_1",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        },
        {
          sessionDir,
          sessionFile,
          env: {},
          daemonSocketPath: daemon.socketPath,
          allowCustomSocket: true,
          daemonAdminTokenPath: path.join(dir, "unreadable-missing.token"),
        },
      );

      // 3. Once paired, unprivileged re-pair and disconnect WITHOUT adminToken are rejected
      await expect(
        daemonRequest(
          daemon.socketPath,
          "pair",
          {
            serverUrl: "https://app.nooops.dev",
            deviceId: "dev_hijack",
            deviceToken: "nooops_dev_hijack_tok",
            scopes: ["*"],
            confirmServerChange: true,
          },
          undefined,
          { allowCustomSocket: true },
        ),
      ).rejects.toThrow(/Re-pairing or disconnecting an active nooopsd requires root authorization/);

      await expect(
        cmdDisconnect(["--keep-agent-config"], {
          sessionDir,
          sessionFile,
          env: {},
          daemonSocketPath: daemon.socketPath,
          daemonAdminTokenPath: path.join(dir, "unreadable-missing.token"),
        }),
      ).rejects.toThrow(/requires root authorization/);
      // Session file must NOT be wiped when daemon refuses unauthorized disconnect
      expect(fs.existsSync(sessionFile)).toBe(true);

      // 4. With readable admin.token (simulating sudo), re-pair to custom URL and disconnect succeed
      await saveNewPairing(
        {
          url: "https://custom-vault.example",
          deviceId: "dev_custom_admin",
          deviceToken: "nooops_dev_custom_admin",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        },
        {
          sessionDir,
          sessionFile,
          env: {},
          daemonSocketPath: daemon.socketPath,
          allowCustomSocket: true,
          daemonAdminTokenPath: adminTokenFile,
        },
      );

      await cmdDisconnect(["--keep-agent-config"], {
        sessionDir,
        sessionFile,
        env: {},
        daemonSocketPath: daemon.socketPath,
        daemonAdminTokenPath: adminTokenFile,
      });
      expect(fs.existsSync(daemon.credPath)).toBe(false);
      expect(fs.existsSync(sessionFile)).toBe(false);
    } finally {
      await daemon.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("recovers cleanly after --rotate-master-key when credentials.enc cannot be decrypted (M23)", async () => {
    const dir = makeTempDir();
    const stateDir = path.join(dir, "state");
    const socketPath = path.join(dir, "d.sock");
    const createNooopsDaemon = await loadDaemonFactory();

    const oldMasterKey = crypto.randomBytes(32);
    const daemon1 = await createNooopsDaemon({
      stateDir,
      socketPath,
      masterKey: oldMasterKey,
    });
    await daemonRequest(
      socketPath,
      "pair",
      {
        serverUrl: "https://nooops.dev",
        deviceId: "dev_before_rotate",
        deviceToken: "nooops_dev_old_mk",
        scopes: ["acme/app"],
      },
      undefined,
      { allowCustomSocket: true },
    );
    await daemon1.close();

    // Start daemon with a brand-new rotated master key while old credentials.enc sits on disk
    const rotatedMasterKey = crypto.randomBytes(32);
    const adminToken = crypto.randomBytes(32).toString("hex");
    const daemon2 = await createNooopsDaemon({
      stateDir,
      socketPath,
      masterKey: rotatedMasterKey,
      adminToken,
      allowedServerUrls: ["https://nooops.dev"],
    });

    try {
      const st = await daemonRequest<{ paired: boolean }>(socketPath, "status");
      expect(st.paired).toBe(false);

      // Re-pairing succeeds cleanly without bricking (treated as unpaired since old creds cannot decrypt)
      const paired = await daemonRequest<{ paired: boolean; deviceId: string }>(
        socketPath,
        "pair",
        {
          serverUrl: "https://nooops.dev",
          deviceId: "dev_after_rotate",
          deviceToken: "nooops_dev_new_mk",
          scopes: ["acme/app"],
        },
        undefined,
        { allowCustomSocket: true },
      );
      expect(paired.paired).toBe(true);
      expect(paired.deviceId).toBe("dev_after_rotate");

      // Also verify disconnect handles undecryptable credentials.enc without throwing
      await daemon2.close();
      const daemon3 = await createNooopsDaemon({
        stateDir,
        socketPath,
        masterKey: crypto.randomBytes(32),
        adminToken,
      });
      try {
        const disc = await daemonRequest<{ cleared: boolean }>(socketPath, "disconnect", { localOnly: true });
        expect(disc.cleared).toBe(true);
        expect(fs.existsSync(daemon3.credPath)).toBe(false);
      } finally {
        await daemon3.close();
      }
    } finally {
      await daemon2.close().catch(() => {});
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces M21 DoS & resource bounds: encoded traversal, response cap, token cap, queue/socket limits", async () => {
    const dir = makeTempDir();
    const { createNooopsDaemon, buildCallUrl } = await loadDaemonModule();

    // Encoded traversal & backslash rejection in daemon buildCallUrl
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "/v1/%2e%2e/secret")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "/v1/%2F..")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "/v1/%5c..")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "/v1\\..\\secret")).toThrow();

    let respondMode: "normal" | "huge" | "slow" = "normal";
    const daemon = await createNooopsDaemon({
      stateDir: path.join(dir, "state"),
      socketPath: path.join(dir, "d.sock"),
      masterKey: crypto.randomBytes(32),
      maxLocalTokens: 2,
      maxRpcQueueDepth: 4,
      maxRpcConnections: 3,
      fetchImpl: async () => {
        if (respondMode === "huge") {
          return new Response("x", {
            status: 200,
            headers: { "content-length": String(20 * 1024 * 1024) },
          });
        }
        if (respondMode === "slow") {
          await new Promise((r) => setTimeout(r, 150));
        }
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });

    try {
      await daemonRequest(
        daemon.socketPath,
        "pair",
        {
          serverUrl: "https://nooops.dev",
          deviceId: "dev_dos",
          deviceToken: "nooops_dev_dos_tok",
          scopes: ["acme/app"],
        },
        undefined,
        { allowCustomSocket: true },
      );

      // Oversize upstream response rejected
      respondMode = "huge";
      await expect(
        daemonRequest(daemon.socketPath, "call", {
          scope: "acme/app",
          service: "openai",
          method: "GET",
          path: "/v1/models",
        }),
      ).rejects.toThrow(/exceeds maximum allowed size/);
      respondMode = "normal";

      // Active localTokens are NOT evicted when cap is reached
      const tok1 = await daemonRequest<{ localToken: string }>(daemon.socketPath, "mint_local_env", {
        scope: "acme/app",
      });
      const tok2 = await daemonRequest<{ localToken: string }>(daemon.socketPath, "mint_local_env", {
        scope: "acme/app",
      });
      expect(tok1.localToken).not.toBe(tok2.localToken);
      await expect(
        daemonRequest(daemon.socketPath, "mint_local_env", { scope: "acme/app" }),
      ).rejects.toThrow("Too many active local environment tokens; wait for expiry or disconnect");

      // Concurrent RPC socket cap rejects excess connections cleanly
      const heldSockets: net.Socket[] = [];
      for (let i = 0; i < 3; i++) {
        const s = net.createConnection(daemon.socketPath);
        await new Promise<void>((resolve) => s.once("connect", () => resolve()));
        heldSockets.push(s);
      }
      const excessReply = await new Promise<string>((resolve) => {
        const s = net.createConnection(daemon.socketPath);
        let buf = "";
        s.setEncoding("utf8");
        s.on("data", (c: string) => {
          buf += c;
        });
        s.on("close", () => resolve(buf));
      });
      expect(excessReply).toContain("Too many concurrent RPC connections");
      for (const s of heldSockets) s.destroy();
      await new Promise((r) => setTimeout(r, 30));

      // Per-socket queue depth cap rejects flood cleanly
      respondMode = "slow";
      const floodReply = await new Promise<string>((resolve) => {
        const s = net.createConnection(daemon.socketPath);
        let buf = "";
        s.setEncoding("utf8");
        s.on("connect", () => {
          const lines = Array.from({ length: 10 }, (_, idx) =>
            JSON.stringify({
              id: `q-${idx}`,
              op: "call",
              params: { scope: "acme/app", service: "openai", method: "GET", path: "/v1/models" },
            }),
          ).join("\n") + "\n";
          s.write(lines);
        });
        s.on("data", (c: string) => {
          buf += c;
        });
        s.on("close", () => resolve(buf));
      });
      expect(floodReply).toContain("RPC queue limit exceeded");
    } finally {
      await daemon.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("warns explicitly on stderr when default daemon socket fails safety check during pairing fallback (M25)", async () => {
    if (process.platform === "win32") return;
    const dir = makeTempDir();
    const fakeDefaultSock = path.join(dir, "nooopsd.sock");
    const server = net.createServer((s) => s.destroy());
    await new Promise<void>((resolve) => server.listen(fakeDefaultSock, resolve));
    // Make socket world-writable so verifyDaemonSocketSafety fails deterministically even as root
    fs.chmodSync(fakeDefaultSock, 0o666);

    const warnings: string[] = [];
    const sessionDir = path.join(dir, "cli");
    const sessionFile = path.join(sessionDir, "session.json");
    try {
      const saved = await saveNewPairing(
        {
          url: "https://nooops.dev",
          deviceId: "dev_warn_fallback",
          deviceToken: "nooops_dev_warn_tok",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        },
        {
          sessionDir,
          sessionFile,
          env: {},
          daemonSocketPath: fakeDefaultSock,
          expectedDefaultSocket: fakeDefaultSock,
          stderrWrite: (chunk) => warnings.push(chunk),
          keychain: {
            storeRaw: () => true,
            loadRaw: () =>
              `nooops-cred-v1:${JSON.stringify({
                version: 1,
                serverUrl: "https://nooops.dev",
                deviceId: "dev_warn_fallback",
                deviceToken: "nooops_dev_warn_tok",
              })}`,
            deleteRaw: () => {},
          },
        },
      );
      expect(saved.storage).toBe("keychain");
      expect(warnings.join("")).toContain("failed safety/health verification");
      expect(warnings.join("")).toContain("world-writable daemon socket");
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

it("rejects direct_call and direct_env by default unless allowDirectMode is enabled (M20)", async () => {
  const dir = makeTempDir();
  const scope = "team/project/dev";
  const service = "openai";
  const key = "mock-key";
  fs.writeFileSync(path.join(dir, "nooops-local"), JSON.stringify([{ scope, service, key }]));
  const create = await loadDaemonFactory();

  // 1. Disabled by default -> direct_call and direct_env rejected
  const lockedDaemon = await create({
    socketPath: path.join(dir, "locked.sock"),
    stateDir: path.join(dir, "locked-state"),
    credentialsDirectory: dir,
    masterKey: crypto.randomBytes(32),
  });
  try {
    await expect(
      daemonRequest(lockedDaemon.socketPath, "direct_call", {
        scope,
        service,
        method: "POST",
        path: "/v1/responses",
        body: "{}",
      }),
    ).rejects.toThrow(/Direct local provider mode is disabled/);
    await expect(
      daemonRequest(lockedDaemon.socketPath, "direct_env", { scope, service }),
    ).rejects.toThrow(/Direct local provider mode is disabled/);
  } finally {
    await lockedDaemon.close();
  }

  // 2. Explicitly opted in via allowDirectMode: true -> works without pairing or hosted fallback
  const calls: string[] = [];
  const daemon = await create({
    socketPath: path.join(dir, "test.sock"),
    stateDir: dir,
    credentialsDirectory: dir,
    allowDirectMode: true,
    masterKey: crypto.randomBytes(32),
    fetchImpl: async (url: string, init: RequestInit) => {
      calls.push(url);
      expect(init.redirect).toBe("manual");
      expect(new Headers(init.headers).get("authorization")).toBe("Bearer mock-key");
      return calls.length === 3 ? Response.redirect("https://invalid.example") : new Response(key);
    },
  });
  try {
    const request = { scope, service, method: "POST", path: "/v1/responses", body: "{}" };
    const rpc = (params: typeof request) => daemonRequest(daemon.socketPath, "direct_call", params);
    await expect(rpc(request)).resolves.toMatchObject({ body: "[REDACTED]" });
    await expect(rpc({ ...request, path: "//evil.test" })).rejects.toThrow();
    await expect(rpc({ ...request, scope: "team/project" })).rejects.toThrow();
    const env = await daemonRequest<{ localBaseUrl: string; localToken: string }>(
      daemon.socketPath,
      "direct_env",
      { scope, service },
    );
    const send = (route: string) =>
      fetch(env.localBaseUrl + "/s/team/project/" + route, {
        method: "POST",
        headers: { authorization: "Bearer " + env.localToken },
        body: "{}",
      });
    expect((await send("env/dev/anthropic/v1/messages")).status).toBe(403);
    expect((await send("openai/v1/responses")).status).toBe(403);
    expect(await (await send("env/dev/openai/v1/responses")).text()).toBe("[REDACTED]");
    await expect(rpc(request)).rejects.toThrow(/failed/);
    expect(calls).toEqual(Array(3).fill("https://api.openai.com/v1/responses"));
  } finally {
    await daemon.close();
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
