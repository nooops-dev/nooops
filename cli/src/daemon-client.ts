import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";

export const DEFAULT_DAEMON_SOCKET = "/run/nooops/nooopsd.sock";
export const DEFAULT_DAEMON_PUBKEY_PATH = "/etc/nooops/daemon-id.pub";
export const DEFAULT_DAEMON_ADMIN_TOKEN_PATH = "/etc/nooops/admin.token";
export const DEFAULT_DAEMON_USERS_DIR = "/etc/nooops/users";
const MAX_DAEMON_RESP_BYTES = 16 * 1024 * 1024;

export interface DaemonHealthResult {
  running: boolean;
  protectionMode: string;
  version: string;
  openFaceSigning?: boolean;
}

export interface DaemonIdentifyResult {
  signed: boolean;
  signatureB64: string;
  publicKeyPem: string;
}

export interface DaemonStatusResult {
  running: boolean;
  protectionMode: string;
  paired: boolean;
  serverUrl: string | null;
  deviceId: string | null;
  scopes: string[];
  expiresAt: number | null;
}

export interface DaemonCallResult {
  status: number;
  statusText: string;
  location: string | null;
  body: string;
}

export interface DaemonMintLocalEnvResult {
  localBaseUrl: string;
  localToken: string;
  scope: string;
  expiresAt: number;
}

export interface DaemonDisconnectResult {
  cleared: boolean;
  revoked: boolean;
}

export interface DaemonSocketSafetyOptions {
  expectedDefaultSocket?: string;
  passwdPath?: string;
  groupPath?: string;
  myUid?: number;
}

export interface DaemonIdentityVerifyOptions extends DaemonSocketSafetyOptions {
  daemonPublicKeyPath?: string;
  expectedPubKeyOwnerUid?: number;
  platform?: NodeJS.Platform;
}

export interface DaemonRequestOptions extends DaemonIdentityVerifyOptions {
  env?: NodeJS.ProcessEnv;
  allowCustomSocket?: boolean;
}

export type ProbeDaemonResult =
  | { available: true; protectionMode: string; openFaceSigning?: boolean }
  | { available: false; socketPresent?: boolean; failureReason?: string };

export interface DaemonPaths {
  socketPath: string;
  publicKeyPath: string;
  adminTokenPath: string;
}

/**
 * Paths of the nooopsd that serves this Linux user. Users added with `install.sh --add-user` have
 * their own instance; the root-owned directory /etc/nooops/users/<uid> marks it, so a stopped
 * instance never falls back to another user's daemon. Under sudo the calling user's instance is used.
 */
export function defaultDaemonPaths(opts?: {
  uid?: number;
  env?: NodeJS.ProcessEnv;
  usersDir?: string;
}): DaemonPaths {
  let uid = opts?.uid ?? (typeof process.getuid === "function" ? process.getuid() : undefined);
  if (uid === 0) {
    const sudoUid = (opts?.env ?? process.env).SUDO_UID;
    if (sudoUid && /^[1-9][0-9]*$/.test(sudoUid)) uid = Number(sudoUid);
  }
  if (uid !== undefined && uid > 0) {
    const userDir = path.join(opts?.usersDir ?? DEFAULT_DAEMON_USERS_DIR, String(uid));
    if (fs.lstatSync(userDir, { throwIfNoEntry: false })) {
      return {
        socketPath: `/run/nooops-u${uid}/nooopsd.sock`,
        publicKeyPath: path.join(userDir, "daemon-id.pub"),
        adminTokenPath: path.join(userDir, "admin.token"),
      };
    }
  }
  return {
    socketPath: DEFAULT_DAEMON_SOCKET,
    publicKeyPath: DEFAULT_DAEMON_PUBKEY_PATH,
    adminTokenPath: DEFAULT_DAEMON_ADMIN_TOKEN_PATH,
  };
}

export function resolveDaemonSocketPath(
  env: NodeJS.ProcessEnv = process.env,
  explicitSocketPath?: string,
): string | null {
  if (explicitSocketPath !== undefined) {
    return explicitSocketPath ? explicitSocketPath : null;
  }
  if (env.NOOOPS_DISABLE_DAEMON === "1") return null;
  const fromEnv = env.NOOOPS_SOCKET_PATH?.trim();
  if (fromEnv) return fromEnv;
  return defaultDaemonPaths({ env }).socketPath;
}

function lookupNooopsPasswdEntry(passwdPath = "/etc/passwd"): { uid: number; gid: number } | null {
  try {
    if (!fs.existsSync(passwdPath)) return null;
    const raw = fs.readFileSync(passwdPath, "utf8");
    for (const line of raw.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (!trimmed || trimmed.startsWith("#")) continue;
      const parts = trimmed.split(":");
      if (parts[0] === "nooops" && parts.length >= 4) {
        const uid = Number(parts[2]);
        const gid = Number(parts[3]);
        if (Number.isInteger(uid) && uid >= 0) {
          return { uid, gid: Number.isInteger(gid) && gid >= 0 ? gid : -1 };
        }
      }
    }
  } catch {
    return null;
  }
  return null;
}

function lookupAllowedSocketGroupGids(
  myUid: number | undefined,
  nooopsPasswdGid: number | null,
  groupPath = "/etc/group",
): Set<number> {
  const allowed = new Set<number>([0]);
  if (nooopsPasswdGid !== null && nooopsPasswdGid >= 0) {
    allowed.add(nooopsPasswdGid);
  }
  const clientGroupName = myUid !== undefined ? `nooops-u${myUid}` : null;
  try {
    if (fs.existsSync(groupPath)) {
      const raw = fs.readFileSync(groupPath, "utf8");
      for (const line of raw.split(/\r?\n/)) {
        const trimmed = line.trim();
        if (!trimmed || trimmed.startsWith("#")) continue;
        const parts = trimmed.split(":");
        if (parts.length < 3) continue;
        const name = parts[0];
        if (name === "nooops" || (clientGroupName !== null && name === clientGroupName)) {
          const gid = Number(parts[2]);
          if (Number.isInteger(gid) && gid >= 0) {
            allowed.add(gid);
          }
        }
      }
    }
  } catch {
    // Keep root + passwd gid allowlist if /etc/group cannot be read
  }
  return allowed;
}

export function verifyDaemonSocketSafety(socketPath: string, opts?: DaemonSocketSafetyOptions): void {
  if (process.platform === "win32") return;
  const sockStat = fs.lstatSync(socketPath);
  if (sockStat.isSymbolicLink() || !sockStat.isSocket()) {
    throw new Error(`Refusing to connect to non-socket daemon path: ${socketPath}`);
  }
  if ((sockStat.mode & 0o002) !== 0) {
    throw new Error(`Refusing to connect to world-writable daemon socket: ${socketPath}`);
  }
  const dirPath = path.dirname(socketPath);
  const dirStat = fs.lstatSync(dirPath);
  if (dirStat.isSymbolicLink() || !dirStat.isDirectory()) {
    throw new Error(`Refusing to connect to daemon socket in invalid directory: ${dirPath}`);
  }
  if ((dirStat.mode & 0o002) !== 0) {
    throw new Error(`Refusing to connect to daemon socket in world-writable directory: ${dirPath}`);
  }

  const myUid =
    opts?.myUid !== undefined
      ? opts.myUid
      : typeof process.getuid === "function"
        ? process.getuid()
        : undefined;
  const defaultSockets = opts?.expectedDefaultSocket
    ? [opts.expectedDefaultSocket]
    : [DEFAULT_DAEMON_SOCKET, defaultDaemonPaths().socketPath];

  if (defaultSockets.some((candidate) => path.resolve(candidate) === path.resolve(socketPath))) {
    if (dirStat.uid !== 0) {
      throw new Error(
        `Refusing to connect to default daemon socket in non-root directory (uid=${dirStat.uid}): ${dirPath}`,
      );
    }
    if (myUid !== undefined && myUid !== 0 && sockStat.uid === myUid) {
      throw new Error(`Refusing to connect to default daemon socket owned by unprivileged caller: ${socketPath}`);
    }
    const nooopsUser = lookupNooopsPasswdEntry(opts?.passwdPath);
    if (nooopsUser !== null) {
      if (sockStat.uid !== 0 && sockStat.uid !== nooopsUser.uid) {
        throw new Error(
          `Refusing to connect to default daemon socket with unexpected owner uid=${sockStat.uid} (expected root or nooops=${nooopsUser.uid}): ${socketPath}`,
        );
      }
    } else if (sockStat.uid !== 0) {
      throw new Error(
        `Refusing to connect to default daemon socket with non-root owner uid=${sockStat.uid} (system user "nooops" not found): ${socketPath}`,
      );
    }

    if ((dirStat.mode & 0o020) !== 0) {
      const allowedGids = lookupAllowedSocketGroupGids(myUid, nooopsUser?.gid ?? null, opts?.groupPath);
      if (!allowedGids.has(dirStat.gid)) {
        throw new Error(
          `Refusing to connect to default daemon socket in group-writable directory with untrusted group (gid=${dirStat.gid}): ${dirPath}`,
        );
      }
    }
  }
}

/**
 * A proxied call can be held for human approval (40 s by default, 55 s at most on the server),
 * so it must be allowed to wait longer than the quick local operations.
 */
export const CALL_TIMEOUT_MS = 70_000;

const SLOW_CALL_OPS = new Set(["call", "sign_openface"]);

export function daemonTimeoutMessage(op: string): string {
  if (SLOW_CALL_OPS.has(op)) {
    return "NoOops did not answer in time. The request may be waiting for the account owner's approval. Do not try another route. Ask the user, then retry this exact same request.";
  }
  return `Timed out waiting for nooopsd (${op}).`;
}

function sendRawDaemonRpc<T>(
  socketPath: string,
  op: string,
  params: Record<string, unknown>,
  timeoutMs: number,
): Promise<T> {
  const id = crypto.randomUUID();
  return new Promise<T>((resolve, reject) => {
    const socket = net.createConnection(socketPath);
    let buffer = "";
    let bufferedBytes = 0;
    let settled = false;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      fn();
    };

    const timer = setTimeout(() => {
      finish(() => reject(new Error(daemonTimeoutMessage(op))));
    }, timeoutMs);

    socket.setEncoding("utf8");
    socket.on("connect", () => {
      socket.write(`${JSON.stringify({ id, op, params })}\n`);
    });
    socket.on("data", (chunk: string) => {
      bufferedBytes += Buffer.byteLength(chunk, "utf8");
      if (bufferedBytes > MAX_DAEMON_RESP_BYTES) {
        finish(() => reject(new Error("nooopsd response exceeded maximum allowed size.")));
        return;
      }
      buffer += chunk;
      const idx = buffer.indexOf("\n");
      if (idx === -1) return;
      const line = buffer.slice(0, idx).trim();
      try {
        const parsed = JSON.parse(line) as { id?: string; ok?: boolean; result?: T; error?: string };
        if (parsed.id !== id) {
          finish(() => reject(new Error("Mismatched response id from nooopsd.")));
          return;
        }
        if (parsed.ok) {
          finish(() => resolve(parsed.result as T));
        } else {
          finish(() => reject(new Error(parsed.error || `nooopsd ${op} failed`)));
        }
      } catch {
        finish(() => reject(new Error("Invalid response from nooopsd.")));
      }
    });
    socket.on("error", (err) => {
      finish(() => reject(err));
    });
    socket.on("end", () => {
      if (!settled) {
        finish(() => reject(new Error("nooopsd closed connection unexpectedly.")));
      }
    });
  });
}

export async function verifyDaemonIdentity(
  socketPath: string,
  opts?: DaemonIdentityVerifyOptions,
): Promise<void> {
  verifyDaemonSocketSafety(socketPath, opts);
  const pubKeyPath = opts?.daemonPublicKeyPath ?? defaultDaemonPaths().publicKeyPath;
  const platform = opts?.platform ?? process.platform;

  let st: fs.Stats;
  try {
    st = fs.lstatSync(pubKeyPath);
  } catch {
    throw new Error(`Daemon identity public key not found at ${pubKeyPath}.`);
  }
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing symlinked or non-regular daemon identity public key: ${pubKeyPath}`);
  }
  if (platform !== "win32") {
    const expectedOwnerUid = opts?.expectedPubKeyOwnerUid ?? 0;
    if (st.uid !== expectedOwnerUid) {
      throw new Error(`Refusing daemon identity public key not owned by root (uid=${st.uid}): ${pubKeyPath}`);
    }
    if ((st.mode & 0o022) !== 0) {
      throw new Error(
        `Refusing group/world-writable daemon identity public key (mode=${(st.mode & 0o777).toString(8)}): ${pubKeyPath}`,
      );
    }
  }

  const pinnedPem = fs.readFileSync(pubKeyPath, "utf8");
  let pinnedKey: crypto.KeyObject;
  try {
    pinnedKey = crypto.createPublicKey(pinnedPem);
  } catch {
    throw new Error(`Malformed daemon identity public key at ${pubKeyPath}.`);
  }
  if (pinnedKey.asymmetricKeyType !== "ed25519") {
    throw new Error(`Daemon identity public key at ${pubKeyPath} must be an Ed25519 key.`);
  }

  const nonce = crypto.randomBytes(32).toString("hex");
  const res = await sendRawDaemonRpc<DaemonIdentifyResult>(socketPath, "identify", { nonce }, 5_000);
  if (!res || res.signed !== true || typeof res.signatureB64 !== "string" || !res.signatureB64) {
    throw new Error("nooopsd failed to return a signed identity proof.");
  }

  if (typeof res.publicKeyPem === "string" && res.publicKeyPem.trim()) {
    let returnedKey: crypto.KeyObject;
    try {
      returnedKey = crypto.createPublicKey(res.publicKeyPem);
    } catch {
      throw new Error("nooopsd returned an invalid public key during identity verification.");
    }
    const pinnedDer = pinnedKey.export({ type: "spki", format: "der" });
    const returnedDer = returnedKey.export({ type: "spki", format: "der" });
    if (!pinnedDer.equals(returnedDer)) {
      throw new Error(`Daemon identity public key mismatch against root-pinned ${pubKeyPath}.`);
    }
  }

  const message = Buffer.from(`nooopsd-id-v1|${nonce}`, "utf8");
  const sigBytes = Buffer.from(res.signatureB64, "base64");
  if (sigBytes.length === 0 || !crypto.verify(null, message, pinnedKey, sigBytes)) {
    throw new Error(`Daemon identity signature verification failed against root-pinned ${pubKeyPath}.`);
  }
}

export async function daemonRequest<T>(
  socketPath: string,
  op: string,
  params: Record<string, unknown> = {},
  timeoutMs = SLOW_CALL_OPS.has(op) ? CALL_TIMEOUT_MS : 15_000,
  opts?: DaemonRequestOptions,
): Promise<T> {
  verifyDaemonSocketSafety(socketPath, opts);

  if (op === "pair") {
    const env = opts?.env ?? process.env;
    const defaults = defaultDaemonPaths({ env });
    const defaultSocket = opts?.expectedDefaultSocket ?? defaults.socketPath;
    const isDefaultSocket = path.resolve(socketPath) === path.resolve(defaultSocket);
    const allowUnsafe = Boolean(
      opts?.allowCustomSocket ||
        (env.NOOOPS_ALLOW_UNSAFE_SOCKET === "1" && (env.VITEST || env.NOOOPS_TEST_MODE === "1")),
    );

    if (!isDefaultSocket && !allowUnsafe) {
      throw new Error(
        `Refusing to send permanent device credentials to custom daemon socket "${socketPath}". Use ${defaults.socketPath} (or set NOOOPS_ALLOW_UNSAFE_SOCKET=1 in isolated tests).`,
      );
    }

    if (opts?.daemonPublicKeyPath) {
      await verifyDaemonIdentity(socketPath, opts);
    } else if (isDefaultSocket) {
      let hasPubKeyEntry = false;
      try {
        fs.lstatSync(defaults.publicKeyPath);
        hasPubKeyEntry = true;
      } catch {
        hasPubKeyEntry = false;
      }
      if (hasPubKeyEntry) {
        await verifyDaemonIdentity(socketPath, { ...opts, daemonPublicKeyPath: defaults.publicKeyPath });
      } else if ((opts?.platform ?? process.platform) === "linux" && !allowUnsafe) {
        throw new Error(
          `Refusing to pair with nooopsd: missing root-pinned daemon identity key at ${defaults.publicKeyPath}.`,
        );
      }
    }
  }

  return await sendRawDaemonRpc<T>(socketPath, op, params, timeoutMs);
}

/** A per-user daemon may have to start first (socket activation), so allow more than a local round trip. */
const PROBE_TIMEOUT_MS = 5_000;

export async function probeDaemon(
  socketPath: string | null,
  opts?: DaemonRequestOptions,
): Promise<ProbeDaemonResult> {
  if (!socketPath) {
    return { available: false };
  }
  let socketPresent = false;
  try {
    fs.lstatSync(socketPath);
    socketPresent = true;
  } catch {
    return { available: false };
  }
  try {
    verifyDaemonSocketSafety(socketPath, opts);
    const res = await daemonRequest<DaemonHealthResult>(socketPath, "health", {}, PROBE_TIMEOUT_MS, opts);
    if (res?.running) {
      return { available: true, protectionMode: res.protectionMode, openFaceSigning: res.openFaceSigning };
    }
    return { available: false, socketPresent, failureReason: "Daemon health check reported not running." };
  } catch (err) {
    return {
      available: false,
      socketPresent,
      failureReason: err instanceof Error ? err.message : String(err),
    };
  }
}
