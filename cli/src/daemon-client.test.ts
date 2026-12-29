import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";
import { cmdEnv } from "./index.js";
import {
  CALL_TIMEOUT_MS,
  daemonRequest,
  daemonTimeoutMessage,
  probeDaemon,
  verifyDaemonIdentity,
  verifyDaemonSocketSafety,
} from "./daemon-client.js";

const DAEMON_MODULE_URL = pathToFileURL(
  path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../../daemon/nooopsd.mjs"),
).href;

const servers: net.Server[] = [];
const daemons: Array<{ close: () => Promise<void> }> = [];
const dirs: string[] = [];

function makeDir(prefix = "nooops-dc-"): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  dirs.push(dir);
  return dir;
}

/** A daemon that accepts the request and answers after `delayMs`, or never when it is null. */
async function fakeDaemon(delayMs: number | null): Promise<string> {
  const dir = makeDir();
  const socketPath = path.join(dir, "d.sock");
  const server = net.createServer((socket) => {
    socket.on("error", () => {});
    socket.on("data", (chunk) => {
      if (delayMs === null) return;
      const { id } = JSON.parse(String(chunk).trim()) as { id: string };
      setTimeout(() => {
        if (!socket.destroyed) {
          socket.write(
            `${JSON.stringify({ id, ok: true, result: { status: 403, statusText: "Forbidden", location: null, body: "held" } })}\n`,
          );
        }
      }, delayMs);
    });
  });
  servers.push(server);
  await new Promise<void>((resolve) => server.listen(socketPath, resolve));
  return socketPath;
}

afterEach(async () => {
  for (const d of daemons.splice(0)) await d.close();
  for (const s of servers.splice(0)) await new Promise<void>((resolve) => s.close(() => resolve()));
  for (const d of dirs.splice(0)) fs.rmSync(d, { recursive: true, force: true });
});

describe.skipIf(process.platform === "win32")("daemon client timeouts & H3 socket/identity verification", () => {
  it("lets a proxied call wait longer than the server can hold a request for approval", () => {
    expect(CALL_TIMEOUT_MS).toBeGreaterThan(55_000);
    expect(daemonTimeoutMessage("sign_openface")).toBe(daemonTimeoutMessage("call"));
  });

  it("returns the daemon's answer when a held call takes longer than the quick-operation limit", async () => {
    const socketPath = await fakeDaemon(300);
    await expect(daemonRequest(socketPath, "status", {}, 100)).rejects.toThrow(/Timed out waiting for nooopsd \(status\)/);
    const res = await daemonRequest<{ status: number; body: string }>(socketPath, "call", {});
    expect(res.status).toBe(403);
    expect(res.body).toBe("held");
  });

  it("tells the agent a silent call may be waiting for approval, and not to try another route", async () => {
    const socketPath = await fakeDaemon(null);
    const err = await daemonRequest(socketPath, "call", {}, 100).catch((e: Error) => e);
    expect(err).toBeInstanceOf(Error);
    expect((err as Error).message).toBe(daemonTimeoutMessage("call"));
    expect((err as Error).message).toMatch(/waiting for the account owner's approval/);
    expect((err as Error).message).toMatch(/Do not try another route/);
    expect((err as Error).message).toMatch(/retry this exact same request/);
  });

  it("rejects mismatched RPC response ids and world-writable sockets/directories", async () => {
    const dir = makeDir("nooops-dc-sec-");
    const socketPath = path.join(dir, "bad-id.sock");
    const server = net.createServer((socket) => {
      socket.on("error", () => {});
      socket.on("data", () => {
        socket.write(`${JSON.stringify({ id: "wrong-id", ok: true, result: { running: true } })}\n`);
      });
    });
    servers.push(server);
    await new Promise<void>((resolve) => server.listen(socketPath, resolve));

    await expect(daemonRequest(socketPath, "health", {})).rejects.toThrow(/Mismatched response id/);

    fs.chmodSync(socketPath, 0o666);
    expect(() => verifyDaemonSocketSafety(socketPath)).toThrow(/world-writable daemon socket/);
    fs.chmodSync(socketPath, 0o600);

    fs.chmodSync(dir, 0o777);
    expect(() => verifyDaemonSocketSafety(socketPath)).toThrow(/world-writable directory/);
    fs.chmodSync(dir, 0o700);
  });

  it("enforces default socket root parent dir, passwd nooops uid, and refuses custom socket pair without explicit opt-in (H3)", async () => {
    const socketPath = await fakeDaemon(5);
    const myUid = process.getuid?.() ?? 1000;

    // Default socket in a non-root directory is rejected (when running as non-root)
    if (myUid !== 0) {
      expect(() =>
        verifyDaemonSocketSafety(socketPath, {
          expectedDefaultSocket: socketPath,
        }),
      ).toThrow(/non-root directory/);
    }

    // Custom socket refuses `pair` unless allowCustomSocket or NOOOPS_ALLOW_UNSAFE_SOCKET=1
    await expect(
      daemonRequest(
        socketPath,
        "pair",
        {
          serverUrl: "https://nooops.dev",
          deviceId: "dev_1",
          deviceToken: "nooops_dev_secret",
        },
        1000,
        { env: {} },
      ),
    ).rejects.toThrow(/Refusing to send permanent device credentials to custom daemon socket/);

    // probeDaemon reports socketPresent + failureReason when default socket fails safety check
    if (myUid !== 0) {
      const probe = await probeDaemon(socketPath, { expectedDefaultSocket: socketPath });
      expect(probe.available).toBe(false);
      if (!probe.available) {
        expect(probe.socketPresent).toBe(true);
        expect(probe.failureReason).toMatch(/non-root directory/);
      }
    }
  });

  it("verifies Ed25519 daemon identity proof before pair and blocks rogue daemons, symlinks, and bad pubkey permissions (H3)", async () => {
    const dir = makeDir("nooops-dc-id-");
    const myUid = process.getuid?.() ?? 1000;

    const realKeyPair = crypto.generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });
    const rogueKeyPair = crypto.generateKeyPairSync("ed25519", {
      publicKeyEncoding: { type: "spki", format: "pem" },
      privateKeyEncoding: { type: "pkcs8", format: "pem" },
    });

    const pubKeyPath = path.join(dir, "daemon-id.pub");
    fs.writeFileSync(pubKeyPath, realKeyPair.publicKey, { mode: 0o644 });
    fs.chmodSync(pubKeyPath, 0o644);

    const { createNooopsDaemon } = (await import(DAEMON_MODULE_URL)) as {
      createNooopsDaemon: (opts: Record<string, unknown>) => Promise<{
        socketPath: string;
        close: () => Promise<void>;
      }>;
    };

    const realDaemon = await createNooopsDaemon({
      stateDir: path.join(dir, "real-state"),
      socketPath: path.join(dir, "real.sock"),
      masterKey: crypto.randomBytes(32),
      identityKeyPem: realKeyPair.privateKey,
    });
    daemons.push(realDaemon);

    // 1. Default expectedPubKeyOwnerUid is 0 (root): non-root pubkey file is rejected!
    if (myUid !== 0) {
      await expect(
        verifyDaemonIdentity(realDaemon.socketPath, {
          daemonPublicKeyPath: pubKeyPath,
        }),
      ).rejects.toThrow(/not owned by root/);
    }

    // 2. Symlinked daemon-id.pub is rejected
    const symPub = path.join(dir, "sym-daemon-id.pub");
    fs.symlinkSync(pubKeyPath, symPub);
    await expect(
      verifyDaemonIdentity(realDaemon.socketPath, {
        daemonPublicKeyPath: symPub,
        expectedPubKeyOwnerUid: myUid,
      }),
    ).rejects.toThrow(/symlinked/);

    // 3. Group/world-writable daemon-id.pub is rejected
    fs.chmodSync(pubKeyPath, 0o664);
    await expect(
      verifyDaemonIdentity(realDaemon.socketPath, {
        daemonPublicKeyPath: pubKeyPath,
        expectedPubKeyOwnerUid: myUid,
      }),
    ).rejects.toThrow(/group\/world-writable/);
    fs.chmodSync(pubKeyPath, 0o644);

    // 4. Valid Ed25519 challenge-response succeeds against real daemon
    await expect(
      verifyDaemonIdentity(realDaemon.socketPath, {
        daemonPublicKeyPath: pubKeyPath,
        expectedPubKeyOwnerUid: myUid,
      }),
    ).resolves.toBeUndefined();

    // 5. Rogue daemon with wrong Ed25519 key is rejected BEFORE `pair` ever sends `deviceToken`!
    let rogueSawPair = false;
    let rogueSawToken = false;
    const rogueSock = path.join(dir, "rogue.sock");
    const rogueServer = net.createServer((socket) => {
      socket.on("error", () => {});
      socket.setEncoding("utf8");
      socket.on("data", (chunk: string) => {
        if (chunk.includes("SUPER_SECRET_DEVICE_TOKEN")) {
          rogueSawToken = true;
        }
        const req = JSON.parse(chunk.trim()) as { id: string; op: string; params?: { nonce?: string } };
        if (req.op === "pair") {
          rogueSawPair = true;
        }
        if (req.op === "identify") {
          const msg = Buffer.from(`nooopsd-id-v1|${req.params?.nonce ?? ""}`, "utf8");
          const sig = crypto.sign(null, msg, rogueKeyPair.privateKey).toString("base64");
          socket.write(
            `${JSON.stringify({
              id: req.id,
              ok: true,
              result: { signed: true, signatureB64: sig, publicKeyPem: rogueKeyPair.publicKey },
            })}\n`,
          );
          return;
        }
        socket.write(`${JSON.stringify({ id: req.id, ok: true, result: { paired: true } })}\n`);
      });
    });
    servers.push(rogueServer);
    await new Promise<void>((resolve) => rogueServer.listen(rogueSock, resolve));

    await expect(
      daemonRequest(
        rogueSock,
        "pair",
        {
          serverUrl: "https://nooops.dev",
          deviceId: "dev_victim",
          deviceToken: "SUPER_SECRET_DEVICE_TOKEN",
        },
        2000,
        {
          allowCustomSocket: true,
          daemonPublicKeyPath: pubKeyPath,
          expectedPubKeyOwnerUid: myUid,
        },
      ),
    ).rejects.toThrow(/identity.*mismatch|signature verification failed/i);

    expect(rogueSawPair).toBe(false);
    expect(rogueSawToken).toBe(false);
  });
});

describe("nooopsd idle exit", () => {
  type Daemon = { socketPath: string; close: () => Promise<void> };
  const start = async (extra: Record<string, unknown>): Promise<Daemon> => {
    const { createNooopsDaemon } = (await import(DAEMON_MODULE_URL)) as {
      createNooopsDaemon: (opts: Record<string, unknown>) => Promise<Daemon>;
    };
    const dir = makeDir();
    const { privateKey, publicKey } = crypto.generateKeyPairSync("ed25519");
    const daemon = await createNooopsDaemon({
      stateDir: path.join(dir, "state"),
      socketPath: path.join(dir, "d.sock"),
      masterKey: crypto.randomBytes(32),
      adminToken: null,
      identityPrivateKey: privateKey,
      identityPublicKey: publicKey,
      ...extra,
    });
    daemons.push(daemon);
    return daemon;
  };
  const wait = (ms: number) => new Promise((r) => setTimeout(r, ms));

  it("exports only a local token and never falls back to a device token when minting fails", async () => {
    const daemon = await start({});
    const opts = { sessionDir: makeDir(), daemonSocketPath: daemon.socketPath, env: { VITEST: "1" } };
    await daemonRequest(daemon.socketPath, "pair", {
      serverUrl: "https://app.nooops.dev", deviceId: "d", deviceToken: "synthetic-permanent", scopes: ["o/r"],
    }, 2000, { allowCustomSocket: true, env: { NOOOPS_ALLOW_UNSAFE_SOCKET: "1" } });
    const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
    try {
      await cmdEnv(["--scope", "o/r"], opts);
      await cmdEnv(["--scope", "o/r", "--allow-device-token"], opts);
      await expect(cmdEnv(["--scope", "o/other", "--allow-device-token"], opts)).rejects.toThrow(/not granted/);
      expect(stdout).toHaveBeenCalledTimes(2);
      for (const [text] of stdout.mock.calls) {
        expect(text).toContain("nooops_local_");
        expect(text).not.toContain("synthetic-permanent");
      }
    } finally {
      stdout.mockRestore();
    }
  });

  it("leaves when nobody uses it", async () => {
    let idle = 0;
    await start({ idleExitMs: 60, onIdle: () => idle++ });
    await wait(400);
    expect(idle).toBe(1);
  });

  it("stays while a client is connected or a local token is valid, and always without the setting", async () => {
    let idle = 0;
    const onIdle = () => idle++;
    const connected = await start({ idleExitMs: 60, onIdle });
    const client = net.createConnection(connected.socketPath);
    await new Promise((r) => client.once("connect", r));

    const minted = await start({ idleExitMs: 60, onIdle });
    await daemonRequest(minted.socketPath, "pair", {
      serverUrl: "https://app.nooops.dev", deviceId: "d", deviceToken: "t", scopes: ["o/r"],
    }, 2000, { allowCustomSocket: true, env: { NOOOPS_ALLOW_UNSAFE_SOCKET: "1" } });
    await daemonRequest(minted.socketPath, "mint_local_env", { service: "openai", scope: "o/r" }, 2000);

    await start({ onIdle });
    await wait(400);
    expect(idle).toBe(0);
    client.destroy();
    await wait(300);
    expect(idle).toBe(1);
  });
});
