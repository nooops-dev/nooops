#!/usr/bin/env node
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as readline from "node:readline/promises";
import { verifyWitnessResponse } from "./openface.js";
import * as crypto from "node:crypto";
import { webcrypto } from "node:crypto";
import { sanitizeSingleLineText } from "@nooops/shared";
import {
  DEFAULT_SCRYPT_PARAMS,
  deleteEncryptedTokenFile,
  deleteTokenFromKeychain,
  describeProtectionLevel,
  loadCredentialFromKeychain,
  loadEncryptedCredential,
  loadTokenFromEnv,
  normalizeTrustedServerUrl,
  osKeychainAdapter,
  redactSecret,
  storeCredentialInKeychain,
  storeEncryptedCredential,
  verifyTrustedServerBinding,
  type KeychainAdapter,
  type TokenStorageBackend,
} from "./keychain.js";
import {
  defaultDaemonPaths,
  daemonRequest,
  probeDaemon,
  resolveDaemonSocketPath,
  type DaemonCallResult,
  type DaemonDisconnectResult,
  type DaemonMintLocalEnvResult,
  type DaemonRequestOptions,
  type DaemonStatusResult,
  type ProbeDaemonResult,
} from "./daemon-client.js";
import {
  clearMenuSurface,
  createMenuSurface,
  selectOption,
  type MenuOptions,
  type SelectItem,
} from "./menu.js";
import { offerOwnDaemon } from "./own-daemon.js";
import {
  CLI_VERSION,
  applyUpdate,
  checkForUpdate,
  reexecUpdatedCli,
  shouldAutoUpdate,
  writeAutoUpdateStamp,
} from "./updater.js";
import { installPreCommitHook, resolveValidatedGitDirs, scanSecretFiles } from "./init.js";
import { EMBEDDED_ROOT } from "./embedded-root.js";
import {
  restoreAgentSetup,
  runAgentSetup,
  upsertCodexConfigToml,
} from "./setup.js";
export { upsertCodexConfigToml };
import { cmdSsh } from "./ssh.js";
import {
  createCliTheme,
  formatKeyValues,
  formatHelpRow,
  formatPanel,
  formatWrappedKeyValues,
  HERO_MIN_COLUMNS,
  HERO_TEXT_WIDTH,
  renderMascotSideBySide,
  wrapMessage,
} from "./ui.js";

const DEFAULT_URL = "https://nooops.dev";
const MAX_BACKUP_FILE_BYTES = 64 * 1024 * 1024;
const MIN_BACKUP_PBKDF2_ITERATIONS = 100_000;
const MAX_BACKUP_PBKDF2_ITERATIONS = 1_000_000;
const SESSION_DIR = path.join(os.homedir(), ".config", "nooops");
const SESSION_FILE = path.join(SESSION_DIR, "session.json");
const SAFE_SEGMENT_RE = /^[A-Za-z0-9._-]+$/;
let lastLoadedDeviceToken: string | null = null;

export function validateScope(activeScope: string): [string, string, string | undefined] {
  const trimmed = String(activeScope ?? "").trim();
  const parts = trimmed.split("/");
  if (parts.length < 2 || parts.length > 3 || parts.some((p) => !p)) {
    throw new Error(`Invalid scope "${activeScope}". Expected owner/repo or owner/repo/env.`);
  }
  for (const part of parts) {
    if (part === "." || part === ".." || !SAFE_SEGMENT_RE.test(part)) {
      throw new Error(`Invalid scope segment "${part}".`);
    }
  }
  return [parts[0]!, parts[1]!, parts[2]];
}

export function parseGitHubRemoteUrl(rawUrl: string): string | null {
  const trimmed = rawUrl.trim();
  const m =
    /^(?:https?:\/\/|ssh:\/\/)?(?:[^@\s]+@)?github\.com[:/]([A-Za-z0-9._-]+)\/([A-Za-z0-9._-]+?)(?:\.git)?\/?$/i.exec(
      trimmed,
    );
  if (!m) return null;
  const candidate = `${m[1]}/${m[2]}`;
  try {
    validateScope(candidate);
    return candidate;
  } catch {
    return null;
  }
}

function isUncOrNetworkPath(raw: string): boolean {
  return raw.startsWith("\\\\") || raw.startsWith("//") || /^\\\\\?\\unc\\/i.test(raw);
}

function readBoundedRegularFile(filePath: string, maxBytes: number = 65536): string | null {
  if (isUncOrNetworkPath(filePath)) return null;
  let st: fs.Stats;
  try {
    st = fs.lstatSync(filePath);
  } catch {
    return null;
  }
  if (st.isSymbolicLink() || !st.isFile() || st.size < 0 || st.size > maxBytes) {
    return null;
  }
  const openFlags =
    process.platform === "win32"
      ? fs.constants.O_RDONLY
      : fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = fs.openSync(filePath, openFlags);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile() || fst.size < 0 || fst.size > maxBytes) {
      return null;
    }
    if (fst.size === 0) return "";
    const toRead = Math.min(maxBytes, fst.size);
    const buf = Buffer.alloc(toRead);
    let offset = 0;
    while (offset < toRead) {
      const n = fs.readSync(fd, buf, offset, toRead - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    if (offset === maxBytes) {
      const probe = Buffer.alloc(1);
      if (fs.readSync(fd, probe, 0, 1, offset) > 0) {
        return null;
      }
    }
    return buf.subarray(0, offset).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore close error
      }
    }
  }
}

/**
 * Walks up from `cwd` to locate `.git` (directory or worktree pointer file),
 * reads `[remote "origin"]` url, and returns `owner/repo` if it points to GitHub.
 */
export function detectGitScope(cwd: string = process.cwd()): string | null {
  try {
    if (!cwd || isUncOrNetworkPath(cwd)) return null;
    let dir = path.resolve(cwd);
    if (isUncOrNetworkPath(dir)) return null;
    for (let depth = 0; depth < 25; depth++) {
      const dotGit = path.join(dir, ".git");
      let hasDotGit = false;
      try {
        fs.lstatSync(dotGit);
        hasDotGit = true;
      } catch {
        hasDotGit = false;
      }
      if (hasDotGit) {
        const validated = resolveValidatedGitDirs(dir);
        if (!validated) return null;

        let configPath = path.join(validated.gitDir, "config");
        const localCfg = readBoundedRegularFile(configPath, 65536);
        let cfg = localCfg;
        if (cfg === null && validated.commonDir !== validated.gitDir) {
          configPath = path.join(validated.commonDir, "config");
          cfg = readBoundedRegularFile(configPath, 65536);
        }
        if (cfg === null) return null;
        const originSection =
          /^[ \t]*\[remote\s+"origin"\]([\s\S]*?)(?:\r?\n[ \t]*\[|(?![\s\S]))/m.exec(cfg);
        if (!originSection) return null;
        const urlMatch = /^[ \t]*url[ \t]*=[ \t]*(.+)$/m.exec(originSection[1]!);
        if (!urlMatch) return null;
        return parseGitHubRemoteUrl(urlMatch[1]!);
      }
      const parent = path.dirname(dir);
      if (parent === dir) break;
      dir = parent;
    }
  } catch {
    return null;
  }
  return null;
}

export function resolveAutoScope(
  savedScope: string | null | undefined,
  grantedScopes: string[],
  env: NodeJS.ProcessEnv = process.env,
  cwd: string = process.cwd(),
): { scope: string | null; source: "env" | "git" | "saved" | "none" } {
  const fromEnv = env.NOOOPS_SCOPE?.trim();
  if (fromEnv) return { scope: fromEnv, source: "env" };

  const cleanSaved = savedScope?.trim() || null;
  const gitScope = detectGitScope(cwd);
  if (gitScope) {
    const lowerGit = gitScope.toLowerCase();
    // Preserve explicit environment sub-scopes (e.g. "acme/webapp/dev" inside "acme/webapp")
    if (cleanSaved && cleanSaved.toLowerCase().startsWith(`${lowerGit}/`)) {
      return { scope: cleanSaved, source: "saved" };
    }
    const exactGrant = grantedScopes.find((g) => g.toLowerCase() === lowerGit);
    if (exactGrant) {
      if (cleanSaved && cleanSaved.toLowerCase() !== lowerGit && !env.VITEST) {
        process.stderr.write(
          `[nooops] Using git-detected scope "${exactGrant}" (session default is "${cleanSaved}"; pass --scope to override).\n`,
        );
      }
      return { scope: exactGrant, source: "git" };
    }
    if (!cleanSaved) {
      const [gitOwner] = lowerGit.split("/");
      for (const g of grantedScopes) {
        const lowerG = g.toLowerCase();
        if (lowerG === "*" || lowerG === gitOwner) {
          return { scope: gitScope, source: "git" };
        }
      }
      if (grantedScopes.length === 0) {
        return { scope: gitScope, source: "git" };
      }
    }
  }

  if (cleanSaved) return { scope: cleanSaved, source: "saved" };
  return { scope: null, source: "none" };
}

export interface CliSession {
  url: string;
  deviceId: string;
  deviceToken: string;
  tokenStorage?: TokenStorageBackend;
  scopes: string[];
  activeScope: string | null;
  expiresAt: number | null;
  legacyUnbound?: boolean;
  daemonProtectionMode?: string;
}

export interface SessionRuntimeOptions {
  sessionDir?: string;
  sessionFile?: string;
  env?: NodeJS.ProcessEnv;
  keychain?: KeychainAdapter;
  promptPassphrase?: (prompt: string) => Promise<string>;
  scryptParams?: { N: number; r: number; p: number };
  fetchImpl?: typeof fetch;
  daemonSocketPath?: string;
  allowCustomSocket?: boolean;
  daemonPublicKeyPath?: string;
  expectedPubKeyOwnerUid?: number;
  daemonAdminTokenPath?: string;
  expectedDefaultSocket?: string;
  passwdPath?: string;
  groupPath?: string;
  myUid?: number;
  stderrWrite?: (chunk: string) => void;
}

export function buildEnvExports(
  baseUrl: string,
  activeScope: string,
  deviceToken: string,
  shell: "sh" | "powershell" = process.platform === "win32" ? "powershell" : "sh",
): string {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  const [owner, repo, env] = validateScope(activeScope);
  const scopePrefix = env
    ? `${cleanBase}/s/${owner}/${repo}/env/${env}`
    : `${cleanBase}/s/${owner}/${repo}`;

  const vars: Array<[string, string]> = [
    ["NOOOPS_SCOPE", activeScope],
    ["OPENAI_BASE_URL", `${scopePrefix}/openai/v1`],
    ["OPENAI_API_KEY", deviceToken],
    ["ANTHROPIC_BASE_URL", `${scopePrefix}/anthropic`],
    ["ANTHROPIC_API_KEY", deviceToken],
    ["DEEPSEEK_BASE_URL", `${scopePrefix}/deepseek`],
    ["DEEPSEEK_API_KEY", deviceToken],
    ["RESEND_BASE_URL", `${scopePrefix}/resend`],
    ["RESEND_API_KEY", deviceToken],
    ["ELEVENLABS_BASE_URL", `${scopePrefix}/elevenlabs`],
    ["ELEVENLABS_API_KEY", deviceToken],
  ];

  if (shell === "powershell") {
    return vars
      .map(([k, v]) => `$env:${k} = '${v.replace(/'/g, "''")}'`)
      .join("\n");
  }
  return vars
    .map(([k, v]) => `export ${k}='${v.replace(/'/g, `'\\''`)}'`)
    .join("\n");
}

export function buildCallUrl(baseUrl: string, activeScope: string, service: string, reqPath: string): string {
  const cleanBase = baseUrl.replace(/\/+$/, "");
  let baseOrigin: string;
  try {
    baseOrigin = new URL(cleanBase).origin;
  } catch {
    throw new Error(`Invalid base URL "${baseUrl}".`);
  }
  const [owner, repo, env] = validateScope(activeScope);
  const cleanService = String(service ?? "").trim();
  if (!SAFE_SEGMENT_RE.test(cleanService) || cleanService === "." || cleanService === "..") {
    throw new Error(`Invalid service "${service}".`);
  }
  const rawPath = String(reqPath ?? "");
  if (!rawPath || /[\r\n\0\\]/.test(rawPath)) {
    throw new Error(`Invalid request path "${reqPath}".`);
  }
  if (rawPath.startsWith("//") || /^[a-zA-Z][a-zA-Z0-9+.-]*:/.test(rawPath)) {
    throw new Error(`Invalid request path "${reqPath}".`);
  }
  const cleanPath = rawPath.startsWith("/") ? rawPath : `/${rawPath}`;
  const pathOnly = cleanPath.split(/[?#]/, 1)[0] ?? "";
  for (const seg of pathOnly.split("/")) {
    if (!seg) continue;
    const lower = seg.toLowerCase();
    if (
      seg === "." ||
      seg === ".." ||
      lower.includes("%2e") ||
      lower.includes("%2f") ||
      lower.includes("%5c")
    ) {
      throw new Error(`Path traversal segment rejected in request path "${reqPath}".`);
    }
  }
  const expectedPrefix = env
    ? `/s/${owner}/${repo}/env/${env}/${cleanService}`
    : `/s/${owner}/${repo}/${cleanService}`;
  const targetUrl = `${cleanBase}${expectedPrefix}${cleanPath}`;
  let parsed: URL;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error(`Invalid target URL derived from path "${reqPath}".`);
  }
  if (parsed.origin !== baseOrigin) {
    throw new Error(`Target URL origin mismatch for request path "${reqPath}".`);
  }
  if (parsed.pathname !== expectedPrefix && !parsed.pathname.startsWith(`${expectedPrefix}/`)) {
    throw new Error(`Target URL escaped expected scope prefix for request path "${reqPath}".`);
  }
  return targetUrl;
}

export function readBackupFileBounded(filePath: string, maxBytes = MAX_BACKUP_FILE_BYTES): string {
  const st = fs.lstatSync(filePath);
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing to read non-regular or symlinked backup file: ${filePath}`);
  }
  if (st.size < 0 || st.size > maxBytes) {
    throw new Error(`Backup file exceeds maximum allowed size (64 MiB): ${filePath}`);
  }
  const content = readBoundedRegularFile(filePath, maxBytes);
  if (content === null) {
    throw new Error(`Backup file exceeds maximum allowed size (64 MiB) or could not be read: ${filePath}`);
  }
  return content;
}

export async function decryptBackupOffline(
  passphrase: string,
  bundleJson: string,
): Promise<string> {
  if (Buffer.byteLength(bundleJson, "utf8") > MAX_BACKUP_FILE_BYTES) {
    throw new Error("Backup payload exceeds maximum allowed size (64 MiB).");
  }
  const bundle = JSON.parse(bundleJson) as {
    format?: unknown;
    kdf?: unknown;
    iterations?: unknown;
    salt_b64?: unknown;
    iv_b64?: unknown;
    ciphertext_b64?: unknown;
  };
  if (
    !bundle ||
    typeof bundle !== "object" ||
    bundle.format !== "nooops-backup-v1" ||
    (bundle.kdf !== "PBKDF2-SHA256" && bundle.kdf !== "PBKDF2-SHA256-CHAINED")
  ) {
    throw new Error("Unsupported backup format");
  }
  if (
    typeof bundle.iterations !== "number" ||
    !Number.isInteger(bundle.iterations) ||
    bundle.iterations < MIN_BACKUP_PBKDF2_ITERATIONS ||
    bundle.iterations > MAX_BACKUP_PBKDF2_ITERATIONS
  ) {
    throw new Error(
      `Invalid backup KDF iterations (expected integer between ${MIN_BACKUP_PBKDF2_ITERATIONS} and ${MAX_BACKUP_PBKDF2_ITERATIONS}).`,
    );
  }
  if (
    typeof bundle.salt_b64 !== "string" ||
    typeof bundle.iv_b64 !== "string" ||
    typeof bundle.ciphertext_b64 !== "string"
  ) {
    throw new Error("Malformed backup bundle fields");
  }
  const te = new TextEncoder();
  const salt = Buffer.from(bundle.salt_b64, "base64");
  const iv = Buffer.from(bundle.iv_b64, "base64");
  if (salt.length < 16) {
    throw new Error("Invalid backup salt length (expected >= 16 bytes).");
  }
  if (iv.length !== 12) {
    throw new Error("Invalid backup IV length (expected 12 bytes).");
  }
  let bits: ArrayBuffer;
  if (bundle.kdf === "PBKDF2-SHA256-CHAINED") {
    const rounds = Math.max(1, Math.ceil(bundle.iterations / 100_000));
    const perRound = Math.min(100_000, Math.max(1, Math.floor(bundle.iterations / rounds)));
    let current: Uint8Array = te.encode(passphrase);
    for (let i = 0; i < rounds; i++) {
      const baseKey = await webcrypto.subtle.importKey("raw", current, "PBKDF2", false, [
        "deriveBits",
      ]);
      bits = await webcrypto.subtle.deriveBits(
        { name: "PBKDF2", hash: "SHA-256", salt, iterations: perRound },
        baseKey,
        256,
      );
      current = new Uint8Array(bits);
    }
  } else {
    const baseKey = await webcrypto.subtle.importKey("raw", te.encode(passphrase), "PBKDF2", false, [
      "deriveBits",
    ]);
    bits = await webcrypto.subtle.deriveBits(
      {
        name: "PBKDF2",
        hash: "SHA-256",
        salt,
        iterations: bundle.iterations,
      },
      baseKey,
      256,
    );
  }
  const aesKey = await webcrypto.subtle.importKey("raw", bits!, { name: "AES-GCM" }, false, [
    "decrypt",
  ]);
  const pt = await webcrypto.subtle.decrypt(
    {
      name: "AES-GCM",
      iv,
      additionalData: te.encode("nooops-backup-v1"),
    },
    aesKey,
    Buffer.from(bundle.ciphertext_b64, "base64"),
  );
  return new TextDecoder().decode(pt);
}

function buildDaemonRpcOpts(opts?: SessionRuntimeOptions, env?: NodeJS.ProcessEnv): DaemonRequestOptions {
  return {
    env: env ?? opts?.env ?? process.env,
    allowCustomSocket: opts?.allowCustomSocket,
    daemonPublicKeyPath: opts?.daemonPublicKeyPath,
    expectedPubKeyOwnerUid: opts?.expectedPubKeyOwnerUid,
    expectedDefaultSocket: opts?.expectedDefaultSocket,
    passwdPath: opts?.passwdPath,
    groupPath: opts?.groupPath,
    myUid: opts?.myUid,
  };
}

function tryReadDaemonAdminToken(explicitPath?: string): string | undefined {
  const tokenPath = explicitPath ?? defaultDaemonPaths().adminTokenPath;
  const raw = readBoundedRegularFile(tokenPath, 4096);
  const trimmed = raw?.trim();
  return trimmed ? trimmed : undefined;
}

function maybeWarnUnsafeDefaultDaemonFallback(
  socketPath: string | null,
  probe: ProbeDaemonResult,
  opts?: SessionRuntimeOptions,
): void {
  if (!socketPath || probe.available || !probe.socketPresent) return;
  const expectedDefault = opts?.expectedDefaultSocket ?? defaultDaemonPaths().socketPath;
  if (path.resolve(socketPath) !== path.resolve(expectedDefault)) return;
  const writeErr = opts?.stderrWrite ?? ((chunk: string) => process.stderr.write(chunk));
  const reason = sanitizeSingleLineText(probe.failureReason ?? "failed safety or health check");
  writeErr(
    `Warning: Found daemon socket at ${socketPath} that failed safety/health verification (${reason}); falling back to local credential storage.\n`,
  );
}

function resolveRuntimePaths(opts?: SessionRuntimeOptions): {
  sessionDir: string;
  sessionFile: string;
  env: NodeJS.ProcessEnv;
  keychain: KeychainAdapter;
  scryptParams: { N: number; r: number; p: number };
  fetchImpl: typeof fetch;
} {
  const sessionDir = opts?.sessionDir ?? SESSION_DIR;
  const sessionFile = opts?.sessionFile ?? path.join(sessionDir, "session.json");
  return {
    sessionDir,
    sessionFile,
    env: opts?.env ?? process.env,
    keychain: opts?.keychain ?? osKeychainAdapter,
    scryptParams: opts?.scryptParams ?? DEFAULT_SCRYPT_PARAMS,
    fetchImpl: opts?.fetchImpl ?? fetch,
  };
}

function writeJsonAtomic(filePath: string, data: unknown): void {
  const dir = path.dirname(filePath);
  const existed = fs.existsSync(dir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!existed || path.basename(dir) === "nooops") {
    try {
      fs.chmodSync(dir, 0o700);
    } catch {
      /* best-effort on non-POSIX */
    }
  }
  const tmp = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(data, null, 2), { mode: 0o600 });
    fs.chmodSync(tmp, 0o600);
    fs.renameSync(tmp, filePath);
  } finally {
    if (fs.existsSync(tmp)) {
      fs.rmSync(tmp, { force: true });
    }
  }
}

async function promptSecretStderr(promptText: string): Promise<string> {
  if (!process.stdin.isTTY) {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    try {
      return (await rl.question(promptText)).trimEnd();
    } finally {
      rl.close();
    }
  }
  return await new Promise<string>((resolve, reject) => {
    const stdin = process.stdin;
    const wasRaw = stdin.isRaw;
    let value = "";
    process.stderr.write(promptText);
    const cleanup = () => {
      stdin.removeListener("data", onData);
      if (typeof stdin.setRawMode === "function") {
        stdin.setRawMode(Boolean(wasRaw));
      }
      stdin.pause();
    };
    const onData = (chunk: Buffer) => {
      const str = chunk.toString("utf8");
      for (const ch of str) {
        if (ch === "\u0003") {
          cleanup();
          process.stderr.write("\n");
          reject(new Error("Passphrase entry cancelled."));
          return;
        }
        if (ch === "\r" || ch === "\n") {
          cleanup();
          process.stderr.write("\n");
          resolve(value);
          return;
        }
        if (ch === "\u007f" || ch === "\b") {
          if (value.length > 0) value = value.slice(0, -1);
          continue;
        }
        value += ch;
      }
    };
    if (typeof stdin.setRawMode === "function") {
      stdin.setRawMode(true);
    }
    stdin.resume();
    stdin.on("data", onData);
  });
}

async function promptNewPassphrase(
  promptFn?: (prompt: string) => Promise<string>,
): Promise<string> {
  const ask = promptFn ?? promptSecretStderr;
  const first = await ask("Create token passphrase (min 8 chars): ");
  if (!first || first.length < 8) {
    throw new Error("Passphrase must be at least 8 characters.");
  }
  const second = await ask("Confirm token passphrase: ");
  if (first !== second) {
    throw new Error("Passphrases did not match.");
  }
  return first;
}

export async function fetchNoRedirects(
  url: string,
  init: RequestInit = {},
  opts?: {
    rejectRedirects?: boolean;
    fetchImpl?: typeof fetch;
    redactToken?: string | null;
  },
): Promise<Response> {
  const parsed = new URL(url);
  normalizeTrustedServerUrl(parsed.origin);
  const fn = opts?.fetchImpl ?? fetch;
  let resp: Response;
  try {
    resp = await fn(url, { ...init, redirect: "manual" });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    throw new Error(redactSecret(msg, opts?.redactToken));
  }
  if (opts?.rejectRedirects && resp.status >= 300 && resp.status < 400) {
    const loc = resp.headers.get("location") ?? "(none)";
    throw new Error(
      `Unexpected redirect (${resp.status}) to "${loc}" rejected to protect credentials.`,
    );
  }
  return resp;
}

export async function loadSessionMetadata(opts?: SessionRuntimeOptions): Promise<CliSession> {
  const { sessionDir, sessionFile, env, keychain } = resolveRuntimePaths(opts);
  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  const envToken = loadTokenFromEnv(env);
  if (envToken) {
    const envUrl = env.NOOOPS_URL?.trim();
    const resolvedUrl = envUrl ? normalizeTrustedServerUrl(envUrl) : DEFAULT_URL;
    let parsedMeta: Partial<CliSession> | null = null;
    if (fs.existsSync(sessionFile)) {
      try {
        parsedMeta = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as Partial<CliSession>;
      } catch {
        parsedMeta = null;
      }
    }
    return {
      url: resolvedUrl,
      deviceId: typeof parsedMeta?.deviceId === "string" ? parsedMeta.deviceId : "(environment)",
      deviceToken: "",
      tokenStorage: "env",
      scopes: Array.isArray(parsedMeta?.scopes) ? parsedMeta.scopes : [],
      activeScope: env.NOOOPS_SCOPE?.trim() || parsedMeta?.activeScope || null,
      expiresAt: typeof parsedMeta?.expiresAt === "number" ? parsedMeta.expiresAt : null,
      legacyUnbound: false,
    };
  }

  const hasSessionFile = fs.existsSync(sessionFile);
  let parsed: CliSession | null = null;
  if (hasSessionFile) {
    parsed = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
    parsed.url = normalizeTrustedServerUrl(parsed.url);
    parsed.activeScope = resolveAutoScope(parsed.activeScope, parsed.scopes ?? [], env).scope;
  }

  if (
    parsed?.tokenStorage === "systemd-daemon" ||
    (!parsed && socketPath && fs.existsSync(socketPath)) ||
    (parsed &&
      process.platform === "linux" &&
      !env.VITEST &&
      socketPath &&
      fs.existsSync(socketPath))
  ) {
    if (!socketPath) {
      throw new Error("nooopsd socket path is disabled.");
    }
    let dStatus: DaemonStatusResult | null = null;
    if (parsed?.tokenStorage === "systemd-daemon" || !parsed) {
      dStatus = await daemonRequest<DaemonStatusResult>(
        socketPath,
        "status",
        {},
        undefined,
        buildDaemonRpcOpts(opts, env),
      );
    } else {
      try {
        const candidate = await daemonRequest<DaemonStatusResult>(
          socketPath,
          "status",
          {},
          undefined,
          buildDaemonRpcOpts(opts, env),
        );
        if (candidate?.paired) dStatus = candidate;
      } catch {
        dStatus = null;
      }
    }
    if (dStatus) {
      if (!dStatus.paired || !dStatus.serverUrl || !dStatus.deviceId) {
        throw new Error("nooopsd is running but not paired. Run `nooops connect` first.");
      }
      const daemonUrl = normalizeTrustedServerUrl(dStatus.serverUrl);
      if (parsed) {
        if (parsed.url !== daemonUrl) {
          throw new Error(
            `Trusted server mismatch: session.json points to "${parsed.url}", ` +
              `but nooopsd is bound to "${daemonUrl}". ` +
              `Changing the server requires explicit re-pairing with \`nooops connect --url ${parsed.url}\`.`,
          );
        }
        if (parsed.deviceId !== dStatus.deviceId) {
          throw new Error("Device identity mismatch between session.json and nooopsd.");
        }
      }
      return {
        url: daemonUrl,
        deviceId: dStatus.deviceId,
        deviceToken: "",
        tokenStorage: "systemd-daemon",
        scopes: parsed?.scopes ?? dStatus.scopes ?? [],
        activeScope: resolveAutoScope(parsed?.activeScope ?? null, parsed?.scopes ?? dStatus.scopes ?? [], env).scope,
        expiresAt: dStatus.expiresAt ?? parsed?.expiresAt ?? null,
        legacyUnbound: false,
        daemonProtectionMode: dStatus.protectionMode,
      };
    }
  }

  if (!parsed) {
    throw new Error("Not connected. Run `nooops connect` first.");
  }

  const storage: TokenStorageBackend = parsed.tokenStorage ?? "file";
  let legacyUnbound = storage === "file";
  if (storage === "keychain") {
    const cred = loadCredentialFromKeychain(sessionDir, keychain);
    if (cred) {
      verifyTrustedServerBinding(cred, parsed.url, parsed.deviceId);
      legacyUnbound = cred.legacyUnbound;
    }
  }

  return {
    ...parsed,
    activeScope: resolveAutoScope(parsed.activeScope, parsed.scopes ?? [], env).scope,
    deviceToken: "",
    tokenStorage: storage,
    legacyUnbound,
  };
}

export async function loadSession(opts?: SessionRuntimeOptions): Promise<CliSession> {
  const { sessionDir, sessionFile, env, keychain } = resolveRuntimePaths(opts);
  const envToken = loadTokenFromEnv(env);

  if (envToken) {
    lastLoadedDeviceToken = envToken;
    const envUrl = env.NOOOPS_URL?.trim();
    const resolvedUrl = envUrl ? normalizeTrustedServerUrl(envUrl) : DEFAULT_URL;
    let parsedMeta: Partial<CliSession> | null = null;
    if (fs.existsSync(sessionFile)) {
      try {
        parsedMeta = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as Partial<CliSession>;
      } catch {
        parsedMeta = null;
      }
    }
    return {
      url: resolvedUrl,
      deviceId: typeof parsedMeta?.deviceId === "string" ? parsedMeta.deviceId : "(environment)",
      deviceToken: envToken,
      tokenStorage: "env",
      scopes: Array.isArray(parsedMeta?.scopes) ? parsedMeta.scopes : [],
      activeScope: env.NOOOPS_SCOPE?.trim() || parsedMeta?.activeScope || null,
      expiresAt: typeof parsedMeta?.expiresAt === "number" ? parsedMeta.expiresAt : null,
      legacyUnbound: false,
    };
  }

  const hasSessionFile = fs.existsSync(sessionFile);
  let parsed: CliSession | null = null;
  if (hasSessionFile) {
    parsed = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
    parsed.url = normalizeTrustedServerUrl(parsed.url);
    parsed.activeScope = resolveAutoScope(parsed.activeScope, parsed.scopes ?? [], env).scope;
  }

  if (!parsed) {
    throw new Error("Not connected. Run `nooops connect` first.");
  }

  const storage: TokenStorageBackend = parsed.tokenStorage ?? "file";
  if (storage === "systemd-daemon") {
    throw new Error(
      "Permanent device token is isolated inside nooopsd and cannot be exported directly.",
    );
  }
  if (storage === "keychain") {
    const cred = loadCredentialFromKeychain(sessionDir, keychain);
    if (cred) {
      verifyTrustedServerBinding(cred, parsed.url, parsed.deviceId);
      lastLoadedDeviceToken = cred.deviceToken;
      if (cred.legacyUnbound) {
        console.error(
          "Notice: your OS Keychain entry uses an older unbound format. Run `nooops migrate` to bind it to this server.",
        );
      }
      return {
        ...parsed,
        deviceToken: cred.deviceToken,
        tokenStorage: "keychain",
        legacyUnbound: cred.legacyUnbound,
      };
    }
    throw new Error("Device token missing from OS Keychain. Run `nooops connect` again.");
  }

  if (storage === "passphrase-file") {
    const ask = opts?.promptPassphrase ?? promptSecretStderr;
    const passphrase = await ask("Enter NoOops token passphrase: ");
    const cred = loadEncryptedCredential(passphrase, sessionDir);
    verifyTrustedServerBinding(cred, parsed.url, parsed.deviceId);
    lastLoadedDeviceToken = cred.deviceToken;
    return {
      ...parsed,
      deviceToken: cred.deviceToken,
      tokenStorage: "passphrase-file",
      legacyUnbound: cred.legacyUnbound,
    };
  }

  if (!parsed.deviceToken) {
    throw new Error("Device token missing from session. Run `nooops connect` again.");
  }
  lastLoadedDeviceToken = parsed.deviceToken;
  console.error(
    `Warning: using legacy unencrypted token in ${sessionFile}. Run \`nooops migrate\` to protect it.`,
  );
  return {
    ...parsed,
    tokenStorage: "file",
    legacyUnbound: true,
  };
}

export function tokenStorageLabel(
  storage?: TokenStorageBackend,
  opts?: { sessionDir?: string; sessionFile?: string; legacyUnbound?: boolean; daemonProtectionMode?: string },
): string {
  return describeProtectionLevel(storage, {
    sessionDir: opts?.sessionDir ?? SESSION_DIR,
    sessionFile: opts?.sessionFile ?? SESSION_FILE,
    legacyUnbound: opts?.legacyUnbound,
    daemonProtectionMode: opts?.daemonProtectionMode,
  });
}

export async function saveNewPairing(
  session: Omit<CliSession, "tokenStorage" | "legacyUnbound" | "daemonProtectionMode">,
  opts?: SessionRuntimeOptions & { keychainOnly?: boolean; forcePassphrase?: boolean; suppressDaemonFallbackWarning?: boolean },
): Promise<{ storage: TokenStorageBackend; daemonProtectionMode?: string }> {
  const { sessionDir, sessionFile, env, keychain, scryptParams } = resolveRuntimePaths(opts);
  const trustedUrl = normalizeTrustedServerUrl(session.url);
  const strictKeychain = Boolean(opts?.keychainOnly || env.NOOOPS_KEYCHAIN_ONLY === "1");
  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  const rpcOpts = buildDaemonRpcOpts(opts, env);

  if (!opts?.forcePassphrase && !strictKeychain && socketPath) {
    const daemonProbe = await probeDaemon(socketPath, rpcOpts);
    if (daemonProbe.available) {
      const adminToken = tryReadDaemonAdminToken(opts?.daemonAdminTokenPath);
      await daemonRequest(
        socketPath,
        "pair",
        {
          serverUrl: trustedUrl,
          deviceId: session.deviceId,
          deviceToken: session.deviceToken,
          scopes: session.scopes,
          expiresAt: session.expiresAt,
          confirmServerChange: true,
          ...(adminToken ? { adminToken } : {}),
        },
        undefined,
        rpcOpts,
      );
      const verified = await daemonRequest<DaemonStatusResult>(socketPath, "status", {}, undefined, rpcOpts);
      if (!verified.paired || verified.serverUrl !== trustedUrl || verified.deviceId !== session.deviceId) {
        throw new Error("nooopsd pairing verification failed.");
      }
      const toDisk: CliSession = {
        url: trustedUrl,
        deviceId: session.deviceId,
        deviceToken: "",
        tokenStorage: "systemd-daemon",
        scopes: session.scopes,
        activeScope: session.activeScope,
        expiresAt: session.expiresAt,
      };
      writeJsonAtomic(sessionFile, toDisk);
      deleteEncryptedTokenFile(sessionDir);
      deleteTokenFromKeychain(sessionDir, keychain);
      return { storage: "systemd-daemon", daemonProtectionMode: verified.protectionMode };
    }
    if (!opts?.suppressDaemonFallbackWarning) {
      maybeWarnUnsafeDefaultDaemonFallback(socketPath, daemonProbe, opts);
    }
  }

  const payload = {
    version: 1 as const,
    serverUrl: trustedUrl,
    deviceId: session.deviceId,
    deviceToken: session.deviceToken,
  };

  if (!opts?.forcePassphrase && storeCredentialInKeychain(payload, sessionDir, keychain)) {
    const toDisk: CliSession = {
      url: trustedUrl,
      deviceId: session.deviceId,
      deviceToken: "",
      tokenStorage: "keychain",
      scopes: session.scopes,
      activeScope: session.activeScope,
      expiresAt: session.expiresAt,
    };
    writeJsonAtomic(sessionFile, toDisk);
    deleteEncryptedTokenFile(sessionDir);
    return { storage: "keychain" };
  }

  if (strictKeychain) {
    throw new Error(
      "OS Keychain is unavailable and --keychain-only forbids encrypted file fallback. " +
        "Enable your OS keyring (macOS Keychain, Windows DPAPI, or Linux secret-tool) or omit --keychain-only to use passphrase encryption.",
    );
  }

  if (!opts?.forcePassphrase) {
    console.error("OS Keychain unavailable. Falling back to passphrase-encrypted local token storage.");
  }
  const passphrase = await promptNewPassphrase(opts?.promptPassphrase);
  storeEncryptedCredential(payload, passphrase, sessionDir, scryptParams);
  const toDisk: CliSession = {
    url: trustedUrl,
    deviceId: session.deviceId,
    deviceToken: "",
    tokenStorage: "passphrase-file",
    scopes: session.scopes,
    activeScope: session.activeScope,
    expiresAt: session.expiresAt,
  };
  writeJsonAtomic(sessionFile, toDisk);
  deleteTokenFromKeychain(sessionDir, keychain);
  return { storage: "passphrase-file" };
}

export function updateSessionPreferences(
  updates: { activeScope: string | null },
  opts?: SessionRuntimeOptions,
): void {
  const { sessionFile, env } = resolveRuntimePaths(opts);
  const envToken = loadTokenFromEnv(env);
  if (envToken && !fs.existsSync(sessionFile)) {
    const envUrl = env.NOOOPS_URL?.trim();
    const prefSession: CliSession = {
      url: envUrl ? normalizeTrustedServerUrl(envUrl) : DEFAULT_URL,
      deviceId: "(environment)",
      deviceToken: "",
      tokenStorage: "env",
      scopes: [],
      activeScope: updates.activeScope,
      expiresAt: null,
    };
    writeJsonAtomic(sessionFile, prefSession);
    return;
  }

  if (!fs.existsSync(sessionFile)) {
    throw new Error("Not connected. Run `nooops connect` first.");
  }
  const parsed = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
  parsed.url = normalizeTrustedServerUrl(parsed.url);
  parsed.activeScope = updates.activeScope;
  // Never write a token onto disk during preference updates when protected externally.
  if (
    parsed.tokenStorage === "systemd-daemon" ||
    parsed.tokenStorage === "keychain" ||
    parsed.tokenStorage === "passphrase-file" ||
    parsed.tokenStorage === "env"
  ) {
    parsed.deviceToken = "";
  }
  writeJsonAtomic(sessionFile, parsed);
}

export async function migrateSessionStorage(
  opts?: SessionRuntimeOptions & { keychainOnly?: boolean; forcePassphrase?: boolean },
): Promise<{ status: "migrated" | "already_protected"; storage: TokenStorageBackend; daemonProtectionMode?: string }> {
  const { sessionDir, sessionFile, env, keychain, scryptParams } = resolveRuntimePaths(opts);
  if (loadTokenFromEnv(env)) {
    throw new Error(
      "Cannot migrate while NOOOPS_DEVICE_TOKEN is set. Unset NOOOPS_DEVICE_TOKEN to migrate local session storage.",
    );
  }
  if (!fs.existsSync(sessionFile)) {
    throw new Error("Not connected. Run `nooops connect` first.");
  }

  const rawSession = fs.readFileSync(sessionFile, "utf8");
  const parsed = JSON.parse(rawSession) as CliSession;
  const trustedUrl = normalizeTrustedServerUrl(parsed.url);
  const prevStorage: TokenStorageBackend = parsed.tokenStorage ?? "file";
  const strictKeychain = Boolean(opts?.keychainOnly || env.NOOOPS_KEYCHAIN_ONLY === "1");
  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);

  if (prevStorage === "systemd-daemon") {
    if (opts?.forcePassphrase || strictKeychain) {
      throw new Error(
        "Device token is isolated inside nooopsd and cannot be exported. Run `nooops connect` to re-pair in another store.",
      );
    }
    const meta = await loadSessionMetadata(opts);
    return {
      status: "already_protected",
      storage: "systemd-daemon",
      daemonProtectionMode: meta.daemonProtectionMode,
    };
  }

  const current = await loadSession(opts);
  const rpcOpts = buildDaemonRpcOpts(opts, env);
  const daemonProbe =
    !opts?.forcePassphrase && !strictKeychain && socketPath
      ? await probeDaemon(socketPath, rpcOpts)
      : { available: false as const };
  if (!daemonProbe.available) {
    maybeWarnUnsafeDefaultDaemonFallback(socketPath, daemonProbe, opts);
  }

  if (!opts?.forcePassphrase && !daemonProbe.available && prevStorage === "keychain" && !current.legacyUnbound) {
    return { status: "already_protected", storage: "keychain" };
  }
  if (opts?.forcePassphrase && prevStorage === "passphrase-file" && !current.legacyUnbound) {
    return { status: "already_protected", storage: "passphrase-file" };
  }

  const payload = {
    version: 1 as const,
    serverUrl: trustedUrl,
    deviceId: current.deviceId,
    deviceToken: current.deviceToken,
  };

  let targetStorage: "systemd-daemon" | "keychain" | "passphrase-file";
  let daemonProtectionMode: string | undefined;

  if (daemonProbe.available && socketPath) {
    const adminToken = tryReadDaemonAdminToken(opts?.daemonAdminTokenPath);
    await daemonRequest(
      socketPath,
      "pair",
      {
        serverUrl: trustedUrl,
        deviceId: current.deviceId,
        deviceToken: current.deviceToken,
        scopes: current.scopes,
        expiresAt: current.expiresAt,
        confirmServerChange: true,
        ...(adminToken ? { adminToken } : {}),
      },
      undefined,
      rpcOpts,
    );
    const verified = await daemonRequest<DaemonStatusResult>(socketPath, "status", {}, undefined, rpcOpts);
    if (!verified.paired || verified.serverUrl !== trustedUrl || verified.deviceId !== current.deviceId) {
      throw new Error("Migration aborted: nooopsd credential verification failed. Your existing session was left unchanged.");
    }
    targetStorage = "systemd-daemon";
    daemonProtectionMode = verified.protectionMode;
  } else if (!opts?.forcePassphrase && storeCredentialInKeychain(payload, sessionDir, keychain)) {
    targetStorage = "keychain";
  } else if (strictKeychain) {
    throw new Error(
      "Migration aborted: OS Keychain is unavailable and --keychain-only forbids encrypted file fallback. " +
        "Your existing session was left unchanged.",
    );
  } else {
    if (!opts?.forcePassphrase) {
      console.error("OS Keychain unavailable. Migrating to passphrase-encrypted token storage.");
    }
    const passphrase = await promptNewPassphrase(opts?.promptPassphrase);
    storeEncryptedCredential(payload, passphrase, sessionDir, scryptParams);
    targetStorage = "passphrase-file";
  }

  const nextSession: CliSession = {
    url: trustedUrl,
    deviceId: current.deviceId,
    deviceToken: "",
    tokenStorage: targetStorage,
    scopes: current.scopes,
    activeScope: current.activeScope,
    expiresAt: current.expiresAt,
  };
  writeJsonAtomic(sessionFile, nextSession);

  // Clean up superseded secret store only after target verification and session.json update succeed.
  if (targetStorage === "systemd-daemon") {
    deleteEncryptedTokenFile(sessionDir);
    deleteTokenFromKeychain(sessionDir, keychain);
  } else if (targetStorage === "keychain" && prevStorage === "passphrase-file") {
    deleteEncryptedTokenFile(sessionDir);
  } else if (targetStorage === "passphrase-file" && prevStorage === "keychain") {
    deleteTokenFromKeychain(sessionDir, keychain);
  }

  return { status: "migrated", storage: targetStorage, daemonProtectionMode };
}

function sleep(ms: number): Promise<void> {
  return new Promise((r) => setTimeout(r, ms));
}

function detectLocalOs(): string {
  const plat = process.platform;
  if (plat === "darwin") return "macos";
  if (plat === "win32") {
    const build = Number(os.release().split(".")[2] ?? 0);
    return build >= 22000 ? "windows11" : "windows10";
  }
  if (plat === "freebsd" || plat === "openbsd" || plat === "netbsd") return plat;
  if (plat === "linux") {
    try {
      const osRelease = fs.readFileSync("/etc/os-release", "utf8");
      const id = osRelease.match(/^ID=["']?([^"'\n]+)["']?/m)?.[1]?.trim().toLowerCase();
      const name = osRelease.match(/^NAME=["']?([^"'\n]+)["']?/m)?.[1]?.trim().toLowerCase();
      return id || name || "linux";
    } catch {
      return "linux";
    }
  }
  return plat;
}

export interface ConnectRuntimeOptions extends SessionRuntimeOptions {
  force?: boolean;
  stdinIsTTY?: boolean;
  confirmPrompt?: (question: string) => Promise<string>;
  stderrWrite?: (chunk: string) => void;
  startIntervalMs?: number;
}

export interface ExistingPairingInspection {
  paired: boolean;
  session?: CliSession;
  detail?: string;
}

export async function inspectExistingPairing(
  opts?: SessionRuntimeOptions,
): Promise<ExistingPairingInspection> {
  const { sessionDir, sessionFile, env, keychain } = resolveRuntimePaths(opts);
  const envToken = loadTokenFromEnv(env);
  if (envToken) {
    const meta = await loadSessionMetadata(opts).catch(() => undefined);
    return { paired: true, session: meta };
  }

  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  const hasSessionFile = fs.existsSync(sessionFile);
  let parsed: CliSession | null = null;
  if (hasSessionFile) {
    try {
      parsed = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      parsed.url = normalizeTrustedServerUrl(parsed.url);
    } catch {
      return {
        paired: true,
        detail: `Existing session file at ${sessionFile} could not be parsed cleanly.`,
      };
    }
  }

  if (parsed?.tokenStorage === "systemd-daemon" || (!parsed && socketPath && fs.existsSync(socketPath))) {
    if (!socketPath) {
      return { paired: false };
    }
    try {
      const dStatus = await daemonRequest<DaemonStatusResult>(
        socketPath,
        "status",
        {},
        undefined,
        buildDaemonRpcOpts(opts, env),
      );
      if (!dStatus.paired || !dStatus.serverUrl || !dStatus.deviceId) {
        return { paired: false };
      }
      return {
        paired: true,
        session: {
          url: normalizeTrustedServerUrl(dStatus.serverUrl),
          deviceId: dStatus.deviceId,
          deviceToken: "",
          tokenStorage: "systemd-daemon",
          scopes: parsed?.scopes ?? dStatus.scopes ?? [],
          activeScope: parsed?.activeScope ?? null,
          expiresAt: dStatus.expiresAt ?? parsed?.expiresAt ?? null,
          legacyUnbound: false,
          daemonProtectionMode: dStatus.protectionMode,
        },
      };
    } catch (err) {
      if (hasSessionFile && parsed) {
        return {
          paired: true,
          session: { ...parsed, deviceToken: "" },
          detail: err instanceof Error ? err.message : String(err),
        };
      }
      return { paired: false };
    }
  }

  if (!parsed) {
    return { paired: false };
  }

  const storage: TokenStorageBackend = parsed.tokenStorage ?? "file";
  if (storage === "keychain") {
    const cred = loadCredentialFromKeychain(sessionDir, keychain);
    if (!cred) return { paired: false };
    try {
      verifyTrustedServerBinding(cred, parsed.url, parsed.deviceId);
    } catch (err) {
      return {
        paired: true,
        session: { ...parsed, deviceToken: "", tokenStorage: "keychain" },
        detail: err instanceof Error ? err.message : String(err),
      };
    }
    return {
      paired: true,
      session: { ...parsed, deviceToken: "", tokenStorage: "keychain", legacyUnbound: cred.legacyUnbound },
    };
  }

  if (storage === "passphrase-file") {
    if (!fs.existsSync(path.join(sessionDir, "token.enc"))) {
      return { paired: false };
    }
    return {
      paired: true,
      session: { ...parsed, deviceToken: "", tokenStorage: "passphrase-file", legacyUnbound: false },
    };
  }

  if (!parsed.deviceToken) {
    return { paired: false };
  }
  return {
    paired: true,
    session: { ...parsed, deviceToken: "", tokenStorage: "file", legacyUnbound: true },
  };
}

export async function confirmRePairIfAlreadyConnected(
  targetUrl: string,
  opts?: ConnectRuntimeOptions,
): Promise<boolean> {
  const existing = await inspectExistingPairing(opts);
  if (!existing.paired) return true;

  const theme = createCliTheme(process.stderr, opts?.env ?? process.env);
  const writeErr = opts?.stderrWrite ?? ((chunk: string) => process.stderr.write(chunk));

  if (opts?.force) {
    writeErr(
      `${theme.warn} ${theme.amber("Already paired")} - continuing because ${theme.bright("--force")} was passed.\n`,
    );
    return true;
  }

  const sess = existing.session;
  const rows: Array<[string, string]> = [];
  if (sess) {
    rows.push(["Endpoint", theme.soft(sanitizeSingleLineText(sess.url))]);
    rows.push(["Device ID", theme.bright(sanitizeSingleLineText(sess.deviceId))]);
    rows.push([
      "Token store",
      tokenStorageLabel(sess.tokenStorage, {
        sessionDir: opts?.sessionDir,
        sessionFile: opts?.sessionFile,
        legacyUnbound: sess.legacyUnbound,
        daemonProtectionMode: sess.daemonProtectionMode,
      }),
    ]);
    rows.push([
      "Active scope",
      sess.activeScope ? theme.green(sanitizeSingleLineText(sess.activeScope)) : theme.muted("(none)"),
    ]);
    rows.push([
      "Granted",
      sess.scopes.length > 0
        ? sess.scopes.map((s) => sanitizeSingleLineText(s)).join(", ")
        : theme.muted("(environment or server managed)"),
    ]);
    rows.push([
      "Expires",
      sess.expiresAt ? new Date(sess.expiresAt * 1000).toISOString() : "until revoked",
    ]);
  }

  const lines: string[] = [
    ...formatKeyValues(rows, theme),
    ...(existing.detail ? [theme.amber(existing.detail)] : []),
    "",
    theme.amber("This device already has an active NoOops pairing."),
    theme.muted("Re-pairing starts a new phone approval and replaces your local credentials"),
    theme.muted("(and rotates the server token if using the same device name)."),
  ];
  if (sess && sess.url !== targetUrl) {
    lines.push(theme.amber(`Target server will also change: ${sess.url} -> ${targetUrl}`));
  }

  const panel = formatPanel(
    `${theme.warn} ${theme.bold(theme.amber("Device already paired"))}`,
    lines,
    {
      tone: "amber",
      footer: theme.muted("Tip: pass --force to skip this prompt."),
      theme,
    },
  );
  writeErr(`\n${panel}\n\n`);

  const interactive = opts?.confirmPrompt ? true : (opts?.stdinIsTTY ?? Boolean(process.stdin.isTTY));
  if (!interactive) {
    throw new Error(
      `Device is already paired (${sess?.url ?? targetUrl}). Run \`nooops disconnect\` first or pass \`--force\` to re-pair.`,
    );
  }

  let answer = "";
  if (opts?.confirmPrompt) {
    answer = await opts.confirmPrompt("  Re-pair this device anyway? [y/N]: ");
  } else {
    const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
    try {
      answer = await rl.question(`  ${theme.bright("Re-pair this device anyway?")} ${theme.muted("[y/N]:")} `);
    } finally {
      rl.close();
    }
  }

  const normalized = answer.trim().toLowerCase();
  if (normalized === "y" || normalized === "yes") {
    return true;
  }
  writeErr(`  ${theme.muted("Cancelled. Keeping existing pairing.")}\n`);
  return false;
}

export async function cmdConnect(args: string[], opts?: ConnectRuntimeOptions): Promise<void> {
  const theme = createCliTheme(process.stderr, opts?.env ?? process.env);
  const writeErr = opts?.stderrWrite ?? ((chunk: string) => process.stderr.write(chunk));
  let url = DEFAULT_URL;
  let explicitUrl = false;
  let name = os.hostname();
  let explicitName = false;
  const detectedOs = detectLocalOs();
  let signingKeyId: string | undefined;
  let scope: string | undefined;
  let keychainOnly = false;
  let forcePassphrase = false;
  let force = Boolean(opts?.force);
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--url" && args[i + 1]) {
      url = args[++i]!;
      explicitUrl = true;
    } else if (args[i] === "--name" && args[i + 1]) {
      name = args[++i]!;
      explicitName = true;
    } else if (args[i] === "--scope" && args[i + 1]) scope = args[++i]!;
    else if (args[i] === "--openface-key") {
      signingKeyId = args[++i];
      if (!signingKeyId || !signingKeyPattern.test(signingKeyId)) throw new Error("Supply the signing Key ID from the Vault.");
      if (!explicitName) name = "OpenFace witness";
    }
    else if (args[i] === "--keychain-only") keychainOnly = true;
    else if (args[i] === "--passphrase") forcePassphrase = true;
    else if (args[i] === "--force" || args[i] === "--yes" || args[i] === "-y") force = true;
  }
  if (keychainOnly && forcePassphrase) {
    throw new Error("Cannot combine --keychain-only and --passphrase.");
  }

  const fetchImpl = opts?.fetchImpl ?? fetch;
  const isInteractive = opts?.stdinIsTTY ?? Boolean(process.stdin.isTTY);
  const promptLine =
    opts?.confirmPrompt ??
    (async (question: string): Promise<string> => {
      const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
      try {
        return await rl.question(question);
      } finally {
        rl.close();
      }
    });
  const useWizard = isInteractive && !explicitUrl && !force;

  if (isInteractive && !signingKeyId && !keychainOnly && !forcePassphrase && opts?.daemonSocketPath === undefined) {
    const done = await offerOwnDaemon({ env: opts?.env ?? process.env, prompt: promptLine, writeErr });
    if (done) return;
  }

  if (useWizard) {
    const intro = renderMascotSideBySide(
      [
        `${theme.dot} ${theme.bold(theme.bright("NoOops Guided Setup"))}`,
        theme.muted("4 quick steps: Server -> Device -> Approve -> Ready"),
      ],
      theme,
      process.stderr.columns ?? 100,
    );
    writeErr(`\n${intro}\n\n`);
    writeErr(`${theme.green("[1/4]")} ${theme.bold(theme.bright("Choose your Vault"))}\n\n`);
    const vault = await selectOption(
      "Vault Server",
      [
        {
          label: "NoOops Cloud",
          badge: "[recommended]",
          badgeTone: "green",
          description: "app.nooops.dev · managed Vault",
        },
        {
          label: "Self-hosted",
          description: "Connect to your own Vault server",
        },
      ],
      { ...opts, hint: "↑↓ Move · Enter Select · Esc Cancel" },
    );
    if (typeof vault !== "number") return;
    const isCloud = vault === 0;
    writeErr(`  ${theme.ok} ${theme.bright(isCloud ? "NoOops Cloud" : "Self-hosted")}\n`);
    if (!isCloud) {
      const rawCustom = (await promptLine(`  Vault HTTPS URL: `)).trim();
      if (!rawCustom) {
        throw new Error("A self-hosted Vault URL is required.");
      }
      url = /^https?:\/\//i.test(rawCustom) ? rawCustom : `https://${rawCustom}`;
    } else {
      url = "https://app.nooops.dev";
    }
    url = normalizeTrustedServerUrl(url);

    // Quick live reachability check so users get immediate feedback before pairing
    try {
      const healthResp = await fetchNoRedirects(
        `${url}/api/health`,
        { method: "GET" },
        { rejectRedirects: true, fetchImpl },
      );
      if (!healthResp.ok) {
        throw new Error(`Vault returned HTTP ${healthResp.status}`);
      }
      const healthJson = (await healthResp.json().catch(() => ({}))) as { catalogueCount?: number };
      const svcNote =
        typeof healthJson.catalogueCount === "number"
          ? ` (${healthJson.catalogueCount} built-in services)`
          : "";
      writeErr(`  ${theme.ok} ${theme.green("Vault reachable")}${theme.muted(svcNote)}\n\n`);
    } catch (err) {
      const detail = err instanceof Error ? err.message : String(err);
      throw new Error(`Could not reach ${url}/api/health (${detail}). Check your URL, HTTPS certificate, or server status.`);
    }

    if (!explicitName) {
      writeErr(`${theme.green("[2/4]")} ${theme.bold(theme.bright("Name this device"))} ${theme.muted("(shown in your dashboard)")}\n`);
      const customName = (await promptLine(`  Name [${name}]: `)).trim();
      if (customName) name = customName;
      writeErr(`  ${theme.ok} ${theme.soft(name)}\n\n`);
    }
  } else {
    url = normalizeTrustedServerUrl(url);
  }

  const shouldProceed = await confirmRePairIfAlreadyConnected(url, { ...opts, force });
  if (!shouldProceed) {
    return;
  }

  if (useWizard) {
    writeErr(`${theme.green("[3/4]")} ${theme.bold(theme.bright("Approve this device"))}\n`);
  }

  if (signingKeyId) {
    const env = opts?.env ?? process.env;
    writeErr("  OpenFace requires a dedicated key with v1 + v2 compatibility enabled.\n");
    if (forcePassphrase) throw new Error("OpenFace needs noninteractive credential storage.");
    if (!keychainOnly && env.NOOOPS_KEYCHAIN_ONLY !== "1") {
      const socket = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
      const daemon = await probeDaemon(socket, buildDaemonRpcOpts(opts, env));
      if (daemon.available && !daemon.openFaceSigning) {
        throw new Error("Update nooopsd to a version with OpenFace signing before pairing.");
      }
      if (!daemon.available) keychainOnly = true;
    }
  }

  const startResp = await fetchNoRedirects(
    `${url}/api/device/start`,
    {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ ...(scope ? { scope } : {}), os: detectedOs, signing_key_id: signingKeyId }),
    },
    { rejectRedirects: true, fetchImpl },
  );
  if (!startResp.ok) {
    throw new Error(`Failed to start pairing (${startResp.status})`);
  }
  const start = (await startResp.json()) as {
    user_code: string;
    device_code: string;
    confirmation_phrase: string;
    signing_key_id?: string;
    verification_uri_complete: string;
    interval: number;
  };
  if (signingKeyId && start.signing_key_id !== signingKeyId) {
    throw new Error("This Vault needs an update to support single-key pairing.");
  }
  let parsedVerifyUri: URL;
  try {
    parsedVerifyUri = new URL(start.verification_uri_complete);
  } catch {
    throw new Error("Server returned an invalid verification URL.");
  }
  if (parsedVerifyUri.origin !== url) {
    throw new Error(
      `Untrusted verification URL origin "${parsedVerifyUri.origin}" does not match "${url}".`,
    );
  }

  const safeUserCode = sanitizeSingleLineText(start.user_code).trim();
  const safeConfirmationPhrase = sanitizeSingleLineText(start.confirmation_phrase).trim();
  if (!safeUserCode || !safeConfirmationPhrase) {
    throw new Error("Server returned an empty approval code or confirmation phrase.");
  }

  const pairingCard = formatPanel(
    `${theme.dot} ${theme.bold(theme.bright("Pair this device on your phone"))}`,
    formatKeyValues(
      [
        ["Open URL", theme.soft(parsedVerifyUri.toString())],
        ["Code", theme.bold(theme.green(safeUserCode))],
        ["Phrase", theme.amber(safeConfirmationPhrase)],
      ],
      theme,
    ),
    {
      tone: "green",
      footer: `${theme.wait} ${theme.muted("Waiting for approval...")}`,
      theme,
    },
  );
  writeErr(`\n${pairingCard}\n`);

  let expectedStorageBackend: string | undefined;
  let warnedDaemonFallback = false;
  if (forcePassphrase) {
    expectedStorageBackend = "passphrase-file";
  } else {
    const curEnv = opts?.env ?? process.env;
    const socketPath = resolveDaemonSocketPath(curEnv, opts?.daemonSocketPath);
    const daemonProbe = await probeDaemon(socketPath, buildDaemonRpcOpts(opts, curEnv));
    if (daemonProbe.available) {
      expectedStorageBackend = "systemd-daemon";
    } else if (!keychainOnly && curEnv.NOOOPS_KEYCHAIN_ONLY !== "1") {
      maybeWarnUnsafeDefaultDaemonFallback(socketPath, daemonProbe, { ...opts, stderrWrite: writeErr });
      warnedDaemonFallback = true;
    }
  }

  const pollMs = opts?.startIntervalMs ?? Math.max(5, start.interval || 5) * 1000;
  while (true) {
    await sleep(pollMs);
    const pollResp = await fetchNoRedirects(
      `${url}/api/device/poll`,
      {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          device_code: start.device_code,
          device_name: name,
          os: detectedOs,
          cli_version: CLI_VERSION,
          ...(expectedStorageBackend ? { storage_backend: expectedStorageBackend } : {}),
        }),
      },
      { rejectRedirects: true, fetchImpl },
    );
    const data = (await pollResp.json()) as {
      status?: string;
      device_id?: string;
      device_token?: string;
      scopes?: string[];
      expires_at?: number | null;
      error?: string;
    };

    if (data.status === "pending" || data.status === "slow_down") continue;
    if (data.status === "approved" && data.device_token && data.device_id) {
      const scopes = (data.scopes ?? []).map((s) => sanitizeSingleLineText(String(s)).trim()).filter(Boolean);
      const defaultScope = scopes.find((s) => s.includes("/")) ?? null;
      const saved = await saveNewPairing(
        {
          url,
          deviceId: sanitizeSingleLineText(data.device_id).trim() || data.device_id,
          deviceToken: data.device_token,
          scopes,
          activeScope: defaultScope,
          expiresAt: data.expires_at ?? null,
        },
        { ...opts, stderrWrite: writeErr, keychainOnly, forcePassphrase, suppressDaemonFallbackWarning: warnedDaemonFallback },
      );
      const storageLabel = tokenStorageLabel(saved.storage, {
        ...opts,
        daemonProtectionMode: saved.daemonProtectionMode,
      });
      if (useWizard) {
        writeErr(`\n${theme.green("[4/4]")} ${theme.bold(theme.green("Connected and ready!"))}\n`);
      }
      const connectedCard = formatPanel(
        `${theme.ok} ${theme.bold(theme.green("Device paired"))}`,
        formatKeyValues(
          [
            ...(url === "https://app.nooops.dev" || url === "https://nooops.dev"
              ? []
              : [["Server", theme.soft(sanitizeSingleLineText(url))] as [string, string]]),
            ["Allowed repos", scopes.length ? scopes.map((s) => sanitizeSingleLineText(s)).join(", ") : theme.muted("(none)")],
            ["Token storage", storageLabel],
            [
              "Active scope",
              defaultScope
                ? theme.green(sanitizeSingleLineText(defaultScope))
                : theme.amber("not set - run `nooops use <owner/repo>`"),
            ],
          ],
          theme,
        ),
        {
          tone: "green",
          footer: theme.muted(signingKeyId ? "Ready for an OpenFace dry run." : "Next: run `nooops setup --agent claude-code` or `nooops status`."),
          theme,
        },
      );
      writeErr(`\n${connectedCard}\n`);
      return;
    }
    throw new Error(`Pairing failed: ${sanitizeSingleLineText(String(data.status ?? data.error ?? "unknown"))}`);
  }
}

function cmdUse(args: string[]): void {
  const scope = args[0];
  if (!scope) {
    throw new Error("Usage: nooops use <owner/repo[/env]>");
  }
  validateScope(scope);
  updateSessionPreferences({ activeScope: scope });
  const theme = createCliTheme(process.stdout);
  console.log(`${theme.ok} Active scope: ${theme.green(scope)}`);
}

async function cmdStatus(): Promise<void> {
  const sess = await loadSessionMetadata();
  const theme = createCliTheme(process.stdout);
  const storeText = tokenStorageLabel(sess.tokenStorage, {
    legacyUnbound: sess.legacyUnbound,
    daemonProtectionMode: sess.daemonProtectionMode,
  });
  const cols = process.stdout.columns ?? 100;
  const rows: Array<[string, string, ((s: string) => string)?]> = [
    ["Version", CLI_VERSION, theme.bright],
    ["Endpoint", sanitizeSingleLineText(sess.url), theme.soft],
    ["Device ID", sanitizeSingleLineText(sess.deviceId), theme.bright],
    ["Token store", storeText],
    [
      "Active scope",
      sess.activeScope ? sanitizeSingleLineText(sess.activeScope) : "(none - run `nooops use <owner/repo>`)",
      sess.activeScope ? theme.green : theme.amber,
    ],
    [
      "Granted",
      sess.scopes.length > 0
        ? sess.scopes.map((s) => sanitizeSingleLineText(s)).join(", ")
        : "(managed by environment or server)",
      sess.scopes.length > 0 ? undefined : theme.muted,
    ],
    [
      "Expires",
      sess.expiresAt ? new Date(sess.expiresAt * 1000).toISOString() : "until revoked",
      sess.expiresAt ? undefined : theme.green,
    ],
  ];

  console.log("");
  if (theme.color && theme.trueColor && cols >= HERO_MIN_COLUMNS) {
    const rightWidth = HERO_TEXT_WIDTH;
    const hero = renderMascotSideBySide(
      [
        `${theme.dot} ${theme.bold(theme.bright("NoOops Device Status"))}`,
        ...formatWrappedKeyValues(rows, theme, rightWidth),
      ],
      theme,
      cols,
    );
    console.log(hero);
  } else {
    const mascotHeader = renderMascotSideBySide(
      [
        `${theme.bold(theme.bright("NoOops"))} ${theme.green("CLI")} ${theme.muted(`· v${CLI_VERSION}`)}`,
        theme.soft(sess.url),
        `${theme.dot} ${theme.bright("Device Status")}`,
      ],
      theme,
      cols,
    );
    console.log(mascotHeader);
    console.log("");
    console.log(formatWrappedKeyValues(rows, theme, Math.max(40, cols - 2)).join("\n"));
  }
  console.log("");
  for (const line of wrapMessage("Saved locally. Check Access → Devices on nooops.dev for live policy & revocation.", process.stdout, { indent: 0 })) {
    console.log(theme.muted(line));
  }
}

async function cmdMigrate(args: string[]): Promise<void> {
  const keychainOnly = args.includes("--keychain-only");
  const forcePassphrase = args.includes("--passphrase");
  if (keychainOnly && forcePassphrase) {
    throw new Error("Cannot combine --keychain-only and --passphrase.");
  }
  const res = await migrateSessionStorage({ keychainOnly, forcePassphrase });
  const label = tokenStorageLabel(res.storage, { daemonProtectionMode: res.daemonProtectionMode });
  const theme = createCliTheme(process.stdout);
  if (res.status === "already_protected") {
    const lines = wrapMessage(label, process.stdout, { prefixWidth: 21 });
    console.log(`${theme.dot} Already protected: ${theme.green(lines[0]!)}`);
    for (const line of lines.slice(1)) console.log(theme.green(line));
  } else {
    const lines = wrapMessage(label, process.stdout, { prefixWidth: 37 });
    console.log(`${theme.ok} Migration complete! Token storage: ${theme.green(lines[0]!)}`);
    for (const line of lines.slice(1)) console.log(theme.green(line));
  }
}

export async function cmdEnv(args: string[], opts?: SessionRuntimeOptions): Promise<void> {
  let allowDeviceToken = false;
  const meta = await loadSessionMetadata(opts);
  const errTheme = createCliTheme(process.stderr);
  let scope = meta.activeScope;
  let shell: "sh" | "powershell" = process.platform === "win32" ? "powershell" : "sh";
  for (let i = 0; i < args.length; i++) {
    if (args[i] === "--scope" && args[i + 1]) scope = args[++i]!;
    else if (args[i] === "--shell" && args[i + 1]) {
      const val = args[++i]!;
      if (val !== "sh" && val !== "powershell") {
        throw new Error('Invalid --shell value. Expected "sh" or "powershell".');
      }
      shell = val;
    } else if (args[i] === "--allow-device-token") {
      allowDeviceToken = true;
    } else {
      throw new Error("Usage: nooops env [--scope owner/repo] [--shell sh|powershell] [--allow-device-token]");
    }
  }
  if (!scope) {
    throw new Error("No active scope set. Run `nooops use <owner/repo>` or pass `--scope owner/repo`.");
  }
  scope = scope.trim();
  validateScope(scope);
  let output: string;
  if (meta.tokenStorage === "systemd-daemon") {
    const socketPath = resolveDaemonSocketPath(opts?.env, opts?.daemonSocketPath);
    if (!socketPath) throw new Error("nooopsd socket path is disabled.");
    const minted = await daemonRequest<DaemonMintLocalEnvResult>(socketPath, "mint_local_env", { scope }, undefined, buildDaemonRpcOpts(opts));
    output = buildEnvExports(minted.localBaseUrl, minted.scope, minted.localToken, shell);
    if (process.stderr.isTTY) {
      const note = wrapMessage(
        "Using short-lived single-scope local proxy token (permanent token remains isolated inside nooopsd).",
        process.stderr,
        { prefixWidth: 2 },
      );
      console.error(`${errTheme.ok} ${errTheme.muted(note[0]!)}`);
      for (const line of note.slice(1)) console.error(errTheme.muted(line));
    }
  } else {
    if (!allowDeviceToken) {
      throw new Error(
        "Device token export blocked. Programs in this shell could use every granted scope. " +
        "Use nooops call, nooops mcp or a nooopsd session. To accept this risk in a trusted shell, run nooops env --allow-device-token.",
      );
    }
    const sess = await loadSession(opts);
    output = buildEnvExports(sess.url, scope, sess.deviceToken, shell);
    console.error(
      process.stderr.isTTY
        ? `${errTheme.warn} ${errTheme.amber("Exporting raw device token because nooopsd is not active. Install nooopsd for short-lived loopback tokens.")}`
        : "[nooops] Warning: Exporting raw device token because nooopsd is not active. Install nooopsd for short-lived loopback tokens.",
    );
  }
  process.stdout.write(`${output}\n`);
  if (process.stderr.isTTY) {
    const flag = meta.tokenStorage === "systemd-daemon" ? "" : " --allow-device-token";
    const command = `nooops env --scope ${scope} --shell ${shell}${flag}`;
    console.error(errTheme.muted(shell === "powershell"
      ? `\n# Apply in PowerShell: $exports = ${command} | Out-String; if ($LASTEXITCODE -eq 0) { Invoke-Expression $exports }`
      : `\n# Apply in shell: exports="$(${command})" && eval "$exports" && unset exports`));
  }
}

function cmdInit(args: string[]): void {
  const hookOnly = args.includes("--hook-only");
  const cwd = process.cwd();
  const theme = createCliTheme(process.stdout);
  const lines: string[] = [];
  if (!hookOnly) {
    const findings = scanSecretFiles(cwd);
    if (findings.length === 0) {
      lines.push(
        `${theme.ok} ${theme.bright("Secret scan:")} no supported key patterns matched in the files scanned.`,
      );
      lines.push(theme.muted("   Other secrets may still be present."));
    } else {
      lines.push(
        `${theme.warn} ${theme.amber(`Secret scan: found ${findings.length} possible key(s) on disk:`)}`,
      );
      for (const f of findings) {
        const safeKeyName = sanitizeSingleLineText(f.keyName).trim() || f.suggestedService.toUpperCase() + "_API_KEY";
        lines.push(
          `   ${theme.muted("•")} ${theme.soft(`${sanitizeSingleLineText(f.file)}:${f.line}`)}  ${theme.bright(safeKeyName)} (${theme.muted(sanitizeSingleLineText(f.maskedPreview))}) -> ${theme.green(f.suggestedService)}`,
        );
      }
      lines.push(theme.amber("   Review each match. Move keys into the vault and rotate any that were exposed."));
    }
  }
  const hookRes = installPreCommitHook(cwd);
  if (hookRes.status === "installed") {
    lines.push(`${theme.ok} ${theme.bright("Pre-commit hook installed:")} ${theme.soft(hookRes.hookPath ?? "")}`);
  } else if (hookRes.status === "already_installed") {
    lines.push(`${theme.dot} ${theme.bright("Pre-commit hook already present:")} ${theme.muted(hookRes.hookPath ?? "")}`);
  } else {
    lines.push(`${theme.muted("• Pre-commit hook skipped: not inside a git repository.")}`);
  }
  console.log(
    formatPanel(`${theme.dot} ${theme.bold(theme.bright("NoOops Repo Guard"))}`, lines, {
      tone: "green",
      theme,
    }),
  );
}

export function formatProxyErrorMessage(rawBody: string): string | null {
  if (!rawBody) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(rawBody);
  } catch {
    return null;
  }
  if (!parsed || typeof parsed !== "object") return null;
  const err = (parsed as { error?: unknown }).error;
  if (typeof err === "string" && err.trim().length > 0) {
    return err.trim();
  }
  if (err && typeof err === "object") {
    const errObj = err as { type?: unknown; message?: unknown };
    if (
      (errObj.type === "nooops_blocked" || errObj.type === "nooops_approval") &&
      typeof errObj.message === "string" &&
      errObj.message.trim().length > 0
    ) {
      return errObj.message.trim();
    }
  }
  return null;
}

async function cmdCall(args: string[], localScope?: string): Promise<void> {
  const [service, method, reqPath, ...rest] = args;
  if (!service || !method || !reqPath) {
    throw new Error("Usage: nooops call <service> <METHOD> <path> [--data JSON|@file]");
  }

  let body: string | undefined;
  for (let i = 0; i < rest.length; i++) {
    if (rest[i] === "--data" && rest[i + 1]) {
      const raw = rest[++i]!;
      body = raw.startsWith("@") ? fs.readFileSync(raw.slice(1), "utf8") : raw;
    }
  }

  const meta = localScope ? { activeScope: localScope, tokenStorage: "systemd-daemon" } : await loadSessionMetadata();
  if (!meta.activeScope) {
    throw new Error("No active scope set. Run `nooops use <owner/repo>` first.");
  }

  const errTheme = createCliTheme(process.stderr);
  const printHttpStatus = (status: number, statusText: string, location?: string | null) => {
    const label = `${status} ${statusText}`;
    if (status >= 300 && status < 400) {
      console.error(`${errTheme.warn} ${errTheme.amber(label)} ${errTheme.muted(`(redirect not followed: ${location ?? "(none)"})`)}`);
    } else if (status >= 200 && status < 300) {
      console.error(`${errTheme.ok} ${errTheme.green(label)}`);
    } else {
      console.error(`${errTheme.err} ${errTheme.red(label)}`);
    }
  };

  if (meta.tokenStorage === "systemd-daemon") {
    const socketPath = resolveDaemonSocketPath(process.env);
    if (!socketPath) throw new Error("nooopsd socket path is disabled.");
    const res = await daemonRequest<DaemonCallResult>(socketPath, localScope ? "direct_call" : "call", {
      scope: meta.activeScope,
      service,
      method: method.toUpperCase(),
      path: reqPath,
      body,
    }, localScope ? 120_000 : undefined);
    printHttpStatus(res.status, res.statusText, res.location);
    if (res.status < 200 || res.status >= 300) {
      const proxyErr = formatProxyErrorMessage(res.body);
      if (proxyErr) {
        console.error(`${errTheme.err} ${errTheme.red(proxyErr)}`);
      }
      process.exitCode = 1;
    }
    process.stdout.write(res.body);
    return;
  }

  const sess = await loadSession();
  const headers: Record<string, string> = {
    authorization: `Bearer ${sess.deviceToken}`,
  };
  if (body !== undefined) headers["content-type"] = "application/json";

  const targetUrl = buildCallUrl(sess.url, sess.activeScope!, service, reqPath);
  const resp = await fetchNoRedirects(
    targetUrl,
    {
      method: method.toUpperCase(),
      headers,
      body,
    },
    { redactToken: sess.deviceToken },
  );
  const text = await resp.text();
  printHttpStatus(resp.status, resp.statusText, resp.headers.get("location"));
  if (!resp.ok) {
    const proxyErr = formatProxyErrorMessage(text);
    if (proxyErr) {
      console.error(`${errTheme.err} ${errTheme.red(proxyErr)}`);
    }
    process.exitCode = 1;
  }
  process.stdout.write(text);
}

export async function cmdDisconnect(
  args: string[],
  opts?: SessionRuntimeOptions & { homeDir?: string },
): Promise<void> {
  const { sessionDir, sessionFile, env, keychain, fetchImpl } = resolveRuntimePaths(opts);
  const localOnly = args.includes("--local-only");
  const keepAgentConfig = args.includes("--keep-agent-config");
  let serverRevoked = false;
  let handledByDaemon = false;

  const socketPath = resolveDaemonSocketPath(env, opts?.daemonSocketPath);
  if (socketPath && fs.existsSync(socketPath)) {
    const meta = await loadSessionMetadata(opts).catch(() => null);
    if (!meta || meta.tokenStorage === "systemd-daemon") {
      const adminToken = tryReadDaemonAdminToken(opts?.daemonAdminTokenPath);
      try {
        const res = await daemonRequest<DaemonDisconnectResult>(
          socketPath,
          "disconnect",
          { localOnly, ...(adminToken ? { adminToken } : {}) },
          undefined,
          buildDaemonRpcOpts(opts, env),
        );
        serverRevoked = res.revoked;
        handledByDaemon = true;
      } catch (err) {
        const code = (err as NodeJS.ErrnoException)?.code;
        if (code === "ENOENT" || code === "ECONNREFUSED") {
          handledByDaemon = false;
        } else {
          throw err;
        }
      }
    }
  }

  if (!handledByDaemon && !localOnly && (fs.existsSync(sessionFile) || loadTokenFromEnv(env))) {
    let loadedToken: string | null = null;
    try {
      const sess = await loadSession(opts);
      loadedToken = sess.deviceToken;
      const resp = await fetchNoRedirects(
        `${normalizeTrustedServerUrl(sess.url)}/api/device/disconnect`,
        {
          method: "POST",
          headers: { authorization: `Bearer ${sess.deviceToken}` },
        },
        { rejectRedirects: true, redactToken: loadedToken, fetchImpl },
      );
      serverRevoked = resp.ok && ((await resp.json()) as { revoked?: boolean }).revoked === true;
    } catch {
      serverRevoked = false;
    }
  }
  deleteTokenFromKeychain(sessionDir, keychain);
  deleteEncryptedTokenFile(sessionDir);
  if (fs.existsSync(sessionFile)) {
    fs.unlinkSync(sessionFile);
  }
  const theme = createCliTheme(process.stdout, env);
  if (localOnly) {
    console.log(`${theme.warn} Local session cleared. This does not revoke server device access.`);
  } else if (serverRevoked) {
    console.log(`${theme.ok} Disconnected and revoked server device grant.`);
  } else {
    console.log(`${theme.warn} Local session cleared. Server revocation unconfirmed - check Access → Devices.`);
  }
  if (!keepAgentConfig) {
    const restored = restoreAgentSetup({ configDir: sessionDir, homeDir: opts?.homeDir ?? os.homedir() });
    if (restored.removedFiles.length > 0 || restored.restoredFiles.length > 0) {
      console.log(`${theme.ok} Restored agent config:`);
      for (const p of restored.removedFiles) {
        console.log(`  ${theme.muted("removed")}  ${theme.soft(p)}`);
      }
      for (const p of restored.restoredFiles) {
        console.log(`  ${theme.muted("restored")} ${theme.soft(p)}`);
      }
    }
  }
}

async function cmdRecover(args: string[]): Promise<void> {
  const file = args[0];
  if (!file) throw new Error("Usage: nooops recover <backup-file>");
  const bundleJson = readBackupFileBounded(file, MAX_BACKUP_FILE_BYTES);
  console.error("Recovery prints decrypted secrets. Use a private terminal and keep the output private.");
  const passphrase = await promptSecretStderr("Backup passphrase: ");
  const plaintext = await decryptBackupOffline(passphrase, bundleJson);
  const safeOut = process.stdout.isTTY
    ? plaintext.replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f-\x9f]/g, "")
    : plaintext;
  process.stdout.write(`${safeOut}\n`);
}

export const NOOOPS_SKILL_MD = `---
name: nooops
description: Use a paired NoOops device to call external APIs without requesting the provider key. Use whenever you need to call OpenAI, GitHub, Stripe, Resend, Cloudflare, or any API stored in the user's NoOops vault.
---

# NoOops Credential Broker

Never read \`.env\`, \`secrets.md\`, or ask the user for raw API keys.

Only perform actions the user requested. Device permissions alone do not establish user intent. Do not print or share device tokens.

## Workflow
1. Check active scope and saved grants with \`nooops_status\` (or \`nooops status\`).
2. Switch repo/environment scope if needed with \`nooops_use\` (or \`nooops use <owner/repo>\`).
3. Make API calls with \`nooops_call\` (or \`nooops call <service> <METHOD> <path> [--data JSON]\`).
   - NoOops injects the real credential outbound on the wire and returns the upstream response.
`;

function cmdSetup(args: string[]): void {
  let agent: string | undefined;
  let dryRun = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--dry-run") {
      dryRun = true;
    } else if (arg === "--agent") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --agent. Expected one of: claude-code, cursor, codex, opencode, all.");
      }
      agent = next;
      i++;
    } else if (arg.startsWith("--agent=")) {
      agent = arg.slice("--agent=".length);
      if (!agent) {
        throw new Error("Missing value for --agent. Expected one of: claude-code, cursor, codex, opencode, all.");
      }
    } else {
      throw new Error(`Unknown option for setup: "${arg}".`);
    }
  }

  const scriptPath = process.argv[1] ?? "";
  const mcpArgs = scriptPath && (scriptPath.endsWith(".mjs") || scriptPath.endsWith(".js"))
    ? [path.resolve(scriptPath), "mcp"]
    : ["mcp"];
  const mcpCmd = mcpArgs.length === 2 ? process.execPath : "nooops";

  const result = runAgentSetup({
    agent,
    dryRun,
    homeDir: os.homedir(),
    configDir: SESSION_DIR,
    skillMarkdown: NOOOPS_SKILL_MD,
    command: mcpCmd,
    args: mcpArgs,
  });

  const theme = createCliTheme(process.stdout);
  if (result.dryRun) {
    console.log(
      `${theme.dot} ${theme.bold(theme.bright("Dry run - planned NoOops Skill & MCP changes"))} ${theme.muted(`(${result.agents.join(", ")})`)}:`,
    );
    for (const action of result.actions) {
      console.log(
        `  ${theme.amber(action.operation.padEnd(6))} ${theme.soft(action.filePath)} ${theme.muted(`(${action.agent}: ${action.description})`)}`,
      );
    }
    return;
  }

  console.log(
    `${theme.ok} ${theme.bold(theme.bright("Configured NoOops Skill & MCP"))} ${theme.muted(`(${result.agents.join(", ")})`)}:`,
  );
  for (const p of result.written) {
    console.log(`  ${theme.green("•")} ${theme.soft(p)}`);
  }
}

async function cmdMcp(): Promise<void> {
  const rl = readline.createInterface({ input: process.stdin, crlfDelay: Infinity });
  const send = (msg: Record<string, unknown>) => {
    process.stdout.write(`${JSON.stringify(msg)}\n`);
  };
  let mcpActiveScope: string | null = process.env.NOOOPS_SCOPE?.trim() || null;
  let mcpScopeInitialized = mcpActiveScope !== null;
  let mcpLoadedToken: string | null = loadTokenFromEnv();

  const resolveMcpScope = (metaActiveScope: string | null): string | null => {
    if (!mcpScopeInitialized) {
      mcpActiveScope = metaActiveScope;
      mcpScopeInitialized = true;
    }
    return mcpActiveScope;
  };

  for await (const line of rl) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    let req: { id?: unknown; method?: string; params?: Record<string, unknown> };
    try {
      req = JSON.parse(trimmed) as { id?: unknown; method?: string; params?: Record<string, unknown> };
    } catch {
      continue;
    }

    const { id, method, params } = req;
    if (method === "notifications/initialized" || id === undefined) {
      continue;
    }

    if (method === "initialize") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          protocolVersion: "2024-11-05",
          capabilities: { tools: {} },
          serverInfo: { name: "nooops", version: CLI_VERSION },
        },
      });
      continue;
    }

    if (method === "tools/list") {
      send({
        jsonrpc: "2.0",
        id,
        result: {
          tools: [
            {
              name: "nooops_status",
              description: "Show the endpoint, active scope and locally saved grants. Current access may differ.",
              inputSchema: { type: "object", properties: {} },
            },
            {
              name: "nooops_use",
              description: "Set the active NoOops repository/environment scope (owner/repo[/env]).",
              inputSchema: {
                type: "object",
                properties: { scope: { type: "string", description: "Scope like owner/repo or owner/repo/env" } },
                required: ["scope"],
              },
            },
            {
              name: "nooops_call",
              description: "Call an external API through NoOops so NoOops injects the real credential outbound.",
              inputSchema: {
                type: "object",
                properties: {
                  service: { type: "string", description: "Service id (e.g. openai, github, stripe, resend)" },
                  method: { type: "string", description: "Choose the documented HTTP method for the requested operation and path. Respect vault restrictions. Never retry with a different method to bypass a denial." },
                  path: { type: "string", description: "Upstream request path starting with /" },
                  body: { type: "string", description: "Optional JSON request body string" },
                },
                required: ["service", "method", "path"],
              },
            },
          ],
        },
      });
      continue;
    }

    if (method === "tools/call") {
      const toolName = String(params?.name ?? "");
      const args = (params?.arguments ?? {}) as Record<string, unknown>;
      try {
        if (toolName === "nooops_status") {
          const sess = await loadSessionMetadata();
          const effectiveScope = resolveMcpScope(sess.activeScope);
          send({
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    {
                      endpoint: sess.url,
                      deviceId: sess.deviceId,
                      tokenStore: tokenStorageLabel(sess.tokenStorage, {
                        legacyUnbound: sess.legacyUnbound,
                        daemonProtectionMode: sess.daemonProtectionMode,
                      }),
                      activeScope: effectiveScope,
                      grantedScopes: sess.scopes,
                      expiresAt: sess.expiresAt
                        ? new Date(sess.expiresAt * 1000).toISOString()
                        : "until revoked",
                    },
                    null,
                    2,
                  ),
                },
              ],
            },
          });
        } else if (toolName === "nooops_use") {
          if (process.env.NOOOPS_SCOPE?.trim()) {
            throw new Error("Scope is pinned by NOOOPS_SCOPE for this session and cannot be changed via nooops_use.");
          }
          const scope = String(args.scope ?? "").trim();
          validateScope(scope);
          mcpActiveScope = scope;
          mcpScopeInitialized = true;
          send({
            jsonrpc: "2.0",
            id,
            result: { content: [{ type: "text", text: `Active scope set to: ${scope}` }] },
          });
        } else if (toolName === "nooops_call") {
          const meta = await loadSessionMetadata();
          const effectiveScope = resolveMcpScope(meta.activeScope);
          if (!effectiveScope) throw new Error("No active scope set. Call nooops_use first.");
          const body = typeof args.body === "string" && args.body.length > 0 ? args.body : undefined;
          const methodName = String(args.method ?? "GET").toUpperCase();
          if (meta.tokenStorage === "systemd-daemon") {
            const socketPath = resolveDaemonSocketPath(process.env);
            if (!socketPath) throw new Error("nooopsd socket path is disabled.");
            const res = await daemonRequest<DaemonCallResult>(socketPath, "call", {
              scope: effectiveScope,
              service: String(args.service ?? ""),
              method: methodName,
              path: String(args.path ?? ""),
              body,
            });
            const locationNote =
              res.status >= 300 && res.status < 400
                ? ` (redirect not followed: ${res.location ?? "(none)"})`
                : "";
            const isError = res.status < 200 || res.status >= 300;
            const proxyErr = isError ? formatProxyErrorMessage(res.body) : null;
            send({
              jsonrpc: "2.0",
              id,
              result: {
                isError,
                content: [{ type: "text", text: `${res.status} ${res.statusText}${locationNote}\n${proxyErr ? `${proxyErr}\n` : ""}${res.body}` }],
              },
            });
          } else {
            const sess = await loadSession();
            mcpLoadedToken = sess.deviceToken;
            const targetUrl = buildCallUrl(
              sess.url,
              effectiveScope,
              String(args.service ?? ""),
              String(args.path ?? ""),
            );
            const headers: Record<string, string> = { authorization: `Bearer ${sess.deviceToken}` };
            if (body) headers["content-type"] = "application/json";
            const resp = await fetchNoRedirects(
              targetUrl,
              {
                method: methodName,
                headers,
                body,
              },
              { redactToken: sess.deviceToken },
            );
            const text = await resp.text();
            const locationNote =
              resp.status >= 300 && resp.status < 400
                ? ` (redirect not followed: ${resp.headers.get("location") ?? "(none)"})`
                : "";
            const isError = !resp.ok;
            const proxyErr = isError ? formatProxyErrorMessage(text) : null;
            send({
              jsonrpc: "2.0",
              id,
              result: {
                isError,
                content: [{ type: "text", text: `${resp.status} ${resp.statusText}${locationNote}\n${proxyErr ? `${proxyErr}\n` : ""}${text}` }],
              },
            });
          }
        } else {
          send({
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Unknown tool: ${toolName}` },
          });
        }
      } catch (err) {
        const rawMsg = err instanceof Error ? err.message : String(err);
        const safeMsg = redactSecret(
          redactSecret(redactSecret(rawMsg, mcpLoadedToken), lastLoadedDeviceToken),
          loadTokenFromEnv(),
        );
        send({
          jsonrpc: "2.0",
          id,
          result: {
            isError: true,
            content: [{ type: "text", text: safeMsg }],
          },
        });
      }
      continue;
    }

    send({
      jsonrpc: "2.0",
      id,
      error: { code: -32601, message: `Method not found: ${String(method)}` },
    });
  }
}

export function formatHelpText(
  stream: { isTTY?: boolean; columns?: number } = process.stdout,
  topic = "all",
  env: NodeJS.ProcessEnv = process.env,
): string {
  const theme = createCliTheme(stream, env);
  const helpCols = stream.columns ?? process.stdout.columns ?? 100;
  const cmdRow = (cmd: string, desc: string) => formatHelpRow(cmd, desc, 46, helpCols, theme.green, theme.muted);
  const envRow = (name: string, desc: string) => formatHelpRow(name, desc, 23, helpCols, theme.soft, theme.muted);

  const brandLine = `${theme.bold(theme.bright("NoOops"))} ${theme.green("CLI")} ${theme.muted(`· v${CLI_VERSION}`)}`;
  const heroLines = [
    brandLine,
    theme.muted("API key vault & outbound credential proxy"),
    theme.muted("for AI and apps."),
    theme.soft("https://nooops.dev"),
  ];
  const header = renderMascotSideBySide(
    topic === "overview" && !theme.color ? [brandLine] : heroLines,
    theme,
    helpCols,
  );
  if (topic === "overview") {
    const quickRow = (cmd: string, desc: string) => formatHelpRow(cmd, desc, 22, helpCols, theme.green, theme.muted);
    const topicsLine = ["device", "agents", "api", "ssh", "openface", "maintenance", "env", "all"]
      .map((t) => theme.soft(t))
      .join(theme.muted("  ·  "));
    const lines = [
      header,
      "",
      quickRow("nooops", "Open the interactive menu"),
      quickRow("nooops connect", "Pair this device with your Vault"),
      quickRow("nooops status", "Check device pairing & active scope"),
      quickRow("nooops use owner/repo", "Select an active project scope"),
      "",
      `  ${theme.bold(theme.bright("More:"))} ${theme.green("nooops help <topic>")}`,
      `  ${topicsLine}`,
    ];
    return theme.color ? `\n${lines.join("\n")}` : lines.join("\n");
  }
  const sections: Record<string, string[]> = {
    openface: [
      theme.bold(theme.bright("OpenFace Witness")),
      cmdRow("nooops connect --openface-key ID", "Pair a dedicated key with OpenFace compatibility (v1 + v2)"),
      cmdRow("nooops sign openface ID", "Read an OpenFace signing request from stdin"),
    ],
    device: [
      theme.bold(theme.bright("Setup & Pairing")),
      cmdRow("nooops connect [--force] [--url URL]", "Pair this device via phone approval"),
      cmdRow("nooops use <owner/repo[/env]>", "Set active project scope"),
      cmdRow("nooops status", "Show device details and token protection level"),
      cmdRow("nooops migrate [--keychain-only|--passphrase]", "Upgrade legacy token storage"),
      cmdRow("nooops disconnect [--local-only] [--keep-agent-config]", "Clear local session, revoke & restore agent config"),
    ],
    api: [
      theme.bold(theme.bright("Using Secrets")),
      cmdRow("nooops call <service> <METHOD> <path>", "Call an upstream API through NoOops"),
      cmdRow("nooops local env|call <scope> <service> ...", "Direct provider execution via nooopsd"),
      cmdRow("nooops env [--scope ...] [--shell sh|powershell]", "Export a short-lived nooopsd token"),
      cmdRow("nooops env --allow-device-token", "Allow full device token export outside nooopsd"),
    ],
    agents: [
      theme.bold(theme.bright("Agents & Secrets")),
      cmdRow("nooops init [--hook-only]", "Scan for secret patterns & install Git hook"),
      cmdRow("nooops setup [--agent claude-code|cursor|codex|opencode|all] [--dry-run]", "Install NoOops Skill & MCP for AI coding agents"),
      cmdRow("nooops mcp", "Run MCP stdio server"),
    ],
    ssh: [
      theme.bold(theme.bright("SSH Access")),
      cmdRow("nooops ssh knock [host] [--user NAME] [--url URL]", "Request phone-approved SSH access to a host"),
      cmdRow("nooops ssh host [--strict] [--yes] [--url URL]", "Register THIS machine as an SSH host (Linux/Windows)"),
      cmdRow("nooops ssh status [--no-probe]", "Show local SSH key and managed hosts"),
      cmdRow("nooops ssh discover", "Scan ~/.ssh/config & known_hosts for existing servers"),
    ],
    maintenance: [
      theme.bold(theme.bright("Updates & Recovery")),
      cmdRow("nooops update [--check]", "Verify and install a 2-of-3 signed CLI update"),
      cmdRow("nooops recover <backup-file>", "Decrypt an offline backup (.nps) and print"),
    ],
    env: [
      theme.bold(theme.bright("Environment Variables")),
      envRow("NOOOPS_DEVICE_TOKEN", "In-memory token fallback (less secure than keyring/daemon)"),
      envRow("NOOOPS_URL", "Trusted server origin override when using NOOOPS_DEVICE_TOKEN"),
      envRow("NOOOPS_SCOPE", "Active scope override (owner/repo[/env])"),
      envRow("NOOOPS_KEYCHAIN_ONLY", "Set to 1 to forbid encrypted-file fallback"),
      envRow("NOOOPS_SOCKET_PATH", "Override nooopsd Unix socket path"),
      envRow("NOOOPS_DISABLE_DAEMON", "Set to 1 to bypass the Linux nooopsd service"),
      envRow("NOOOPS_UPDATE_ENABLED", "Set to 0 to turn off the signed update check"),
      envRow("NOOOPS_NO_UPDATE", "Set to 1 to skip startup update checks"),
      envRow("NO_COLOR", "Set to 1 to disable colored terminal output"),
    ],
  };
  const selected = topic === "all" ? ["device", "agents", "api", "ssh", "openface", "maintenance", "env"] : [topic];
  if (!selected.every(key => Object.hasOwn(sections, key))) return formatHelpText(stream, "overview");
  return ["", header, ...selected.map(key => sections[key]!.join("\n"))].join("\n\n");
}

function printHelp(topic = "overview"): void {
  console.log(formatHelpText(process.stdout, topic));
}

async function cmdUpdate(args: string[]): Promise<void> {
  const theme = createCliTheme(process.stdout);
  const checkOnly = args.includes("--check");
  const force = args.includes("--force");
  const allowHttpLoopback = args.includes("--allow-http-loopback");
  let releaseOrigin: string | undefined;
  let basePath: string | undefined;
  let trustPath = path.join(SESSION_DIR, "trusted-root.json");

  const allowTestFlags = Boolean(process.env.VITEST && process.env.NOOOPS_ALLOW_TEST_UPDATER_FLAGS === "1");
  for (let i = 0; i < args.length; i++) {
    if ((args[i] === "--origin" || args[i] === "--trust" || args[i] === "--base-path") && args[i + 1]) {
      if (!allowTestFlags) {
        throw new Error(`Flag "${args[i]}" is disabled in production builds.`);
      }
      if (args[i] === "--origin") releaseOrigin = args[++i]!;
      else if (args[i] === "--base-path") basePath = args[++i]!;
      else if (args[i] === "--trust") trustPath = args[++i]!;
    }
  }

  if (checkOnly) {
    const res = await checkForUpdate({
      releaseOrigin,
      basePath,
      allowHttpLoopback,
      trustPath,
      initialRoot: EMBEDDED_ROOT,
    });
    if (res.status === "update_available") {
      console.log(
        `${theme.warn} ${theme.amber("Update available:")} ${theme.muted(res.currentVersion)} -> ${theme.green(res.latestVersion)}  ${theme.muted("(run `nooops update`)")}`,
      );
    } else if (res.status === "up_to_date") {
      console.log(`${theme.ok} ${theme.bright("Up to date")} ${theme.muted(`(${res.currentVersion})`)}`);
    } else {
      console.log(`${theme.muted(`• Update check skipped: ${res.reason}`)}`);
    }
    return;
  }

  const targetPath = process.argv[1]
    ? fs.realpathSync(process.argv[1])
    : path.resolve("cli.mjs");
  const applied = await applyUpdate({
    releaseOrigin,
    basePath,
    allowHttpLoopback,
    trustPath,
    initialRoot: EMBEDDED_ROOT,
    targetPath,
    force,
  });
  if (applied.status === "updated") {
    console.log(
      `${theme.ok} Updated CLI ${theme.muted(applied.previousVersion)} -> ${theme.green(applied.newVersion)} ${theme.muted(`(${applied.targetPath})`)}`,
    );
  } else {
    console.log(`${theme.ok} ${theme.bright("CLI is already up to date")} ${theme.muted(`(${applied.version})`)}`);
  }
}

export interface StartupAutoUpdateOptions {
  trustPath?: string;
  stampPath?: string;
  targetPath?: string | null;
  releaseOrigin?: string;
  basePath?: string;
  allowHttpLoopback?: boolean;
  env?: NodeJS.ProcessEnv;
  fetchImpl?: typeof fetch;
}

export async function maybeAutoUpdateOnStartup(
  cmd: string | undefined,
  fullArgs: string[],
  opts?: StartupAutoUpdateOptions,
): Promise<void> {
  // Never let the update check stop a command: not updating is the safe outcome.
  try {
    const env = opts?.env ?? process.env;
    const trustPath = opts?.trustPath ?? path.join(SESSION_DIR, "trusted-root.json");
    const stampPath = opts?.stampPath ?? path.join(SESSION_DIR, "update-check.json");
    const targetPath =
      opts?.targetPath !== undefined
        ? opts.targetPath
        : process.argv[1]
          ? fs.realpathSync(process.argv[1])
          : null;
    const nowMs = Date.now();
    if (!targetPath || !shouldAutoUpdate({ cmd, env, targetPath, stampPath, nowMs })) return;
    writeAutoUpdateStamp(stampPath, nowMs);

    const common = {
      trustPath,
      initialRoot: EMBEDDED_ROOT,
      releaseOrigin: opts?.releaseOrigin,
      basePath: opts?.basePath,
      allowHttpLoopback: opts?.allowHttpLoopback ?? false,
      fetchImpl: opts?.fetchImpl,
    };
    const check = await checkForUpdate({ ...common, timeoutMs: 1500, failOpenOffline: true, stderr: () => {} });
    if (check.status !== "update_available") return;

    const applied = await applyUpdate({ ...common, targetPath });
    if (applied.status === "updated") {
      const reexec = reexecUpdatedCli(targetPath, fullArgs);
      process.exit(reexec.status);
    }
  } catch (err) {
    process.stderr.write(`[nooops] Update check skipped: ${err instanceof Error ? err.message : String(err)}\n`);
  }
}

export interface InteractiveMenuOptions extends MenuOptions {
  platform?: NodeJS.Platform;
  stdinIsTTY?: boolean;
  stdoutIsTTY?: boolean;
  promptLine?: (question: string) => Promise<string>;
  inspectPairing?: () => Promise<{ paired: boolean; session?: CliSession; detail?: string }>;
  dispatch?: (cmd: string, args: string[]) => Promise<void>;
}

export async function cmdInteractiveMenu(opts?: InteractiveMenuOptions): Promise<void> {
  const env = opts?.env ?? process.env;
  const platform = opts?.platform ?? process.platform;
  const writeErr = opts?.stderrWrite ?? ((text: string) => process.stderr.write(text));
  const isTTY = opts?.isTTY ?? Boolean(process.stderr.isTTY);
  const theme = createCliTheme({ isTTY }, env);
  const promptLine =
    opts?.promptLine ??
    (async (question: string): Promise<string> => {
      const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
      try {
        return await rl.question(question);
      } finally {
        rl.close();
      }
    });

  const existing = opts?.inspectPairing
    ? await opts.inspectPairing()
    : await inspectExistingPairing({ env });
  const isPaired = existing.paired && Boolean(existing.session);
  const autoResolved = isPaired
    ? resolveAutoScope(existing.session!.activeScope, existing.session!.scopes ?? [], env)
    : { scope: null, source: "none" as const };
  const activeScope = autoResolved.scope;
  const hasScope = Boolean(activeScope);

  const scopeHint =
    autoResolved.source === "git"
      ? `${activeScope} · auto-detected from git`
      : activeScope || "no active project yet";
  const statusLine = isPaired
    ? `${theme.ok} ${theme.green("Connected")} ${theme.muted(`(${scopeHint})`)}`
    : `${theme.amber("●")} ${theme.bright("Not connected")} ${theme.muted("· pair this device to get started")}`;

  const header = renderMascotSideBySide(
    [
      `${theme.bold(theme.bright("NoOops"))} ${theme.green("CLI")} ${theme.muted(`· v${CLI_VERSION}`)}`,
      statusLine,
      theme.muted("API key vault & outbound credential proxy"),
      theme.soft("https://nooops.dev"),
    ],
    theme,
    opts?.columns ?? process.stderr.columns ?? 100,
  );
  writeErr(`\n${header}\n\n`);

  type ActionEntry = SelectItem & { action: string };
  const connect: ActionEntry = {
    label: "Connect this device",
    badge: isPaired ? "[done]" : "[next]",
    badgeTone: isPaired ? "muted" : "green",
    muted: isPaired,
    command: "nooops connect",
    description: "Pair with your Vault via phone approval",
    action: "connect",
  };
  const project: ActionEntry = {
    label: "Choose a project",
    badge: isPaired && !hasScope ? "[next]" : hasScope ? "[done]" : undefined,
    badgeTone: isPaired && !hasScope ? "green" : "muted",
    muted: hasScope,
    command: "nooops use",
    description: "Choose which repo's keys to use",
    action: "project",
  };
  const check: ActionEntry = {
    label: "Check status",
    badge: isPaired && hasScope ? "[default]" : undefined,
    badgeTone: "green",
    command: "nooops status",
    description: "View device pairing, scope & SSH hosts",
    action: "status",
  };
  const next = !isPaired ? connect : !hasScope ? project : check;

  const hostSupported = platform === "linux" || platform === "win32";
  const ssh: ActionEntry[] = [
    {
      label: "Request SSH access",
      command: "nooops ssh knock",
      description: "Knock on a registered SSH host",
      action: "knock",
    },
  ];
  if (hostSupported) {
    ssh.push({
      label: "Register this computer as a host",
      command: "nooops ssh host",
      description: "Configure sshd on this machine",
      action: "host",
    });
  }

  const groups: Array<{ title: string; summary: string; items: ActionEntry[] }> = [
    {
      title: "Device and project",
      summary: "Connect, switch project, check status",
      items: [connect, project, check],
    },
    {
      title: "Agents and secrets",
      summary: "AI coding agents, secret scan & Git hook",
      items: [
        {
          label: "Set up AI agents",
          command: "nooops setup",
          description: "Wire Claude Code, Cursor, Codex, or OpenCode",
          action: "setup",
        },
        {
          label: "Scan a repo and add the Git hook",
          command: "nooops init",
          description: "Find leaked keys & install pre-commit hook",
          action: "init",
        },
      ],
    },
    {
      title: "SSH access",
      summary: hostSupported ? "Request SSH access, register host" : "Request SSH access",
      items: ssh,
    },
    {
      title: "OpenFace witness",
      summary: "Pair a signing key, signing commands",
      items: [
        {
          label: "Pair a signing key",
          command: "nooops connect --openface-key",
          description: "Pair one Vault Ed25519 witness key",
          action: "pair",
        },
        {
          label: "Show signing commands",
          command: "nooops help openface",
          description: "View OpenFace witness usage & stdin format",
          action: "signHelp",
        },
      ],
    },
    {
      title: "Maintenance and help",
      summary: "Check for updates, full CLI reference",
      items: [
        {
          label: "Check for updates",
          command: "nooops update --check",
          description: "Verify signed TUF release",
          action: "update",
        },
        {
          label: "Show all commands",
          command: "nooops --help",
          description: "Print full CLI reference",
          action: "help",
        },
      ],
    },
  ];

  const mainItems: SelectItem[] = [
    {
      label: next.label,
      badge: !isPaired || !hasScope ? "[next]" : "[default]",
      badgeTone: "green",
      command: next.command,
      description: next.description,
    },
    ...groups.map((group, idx): SelectItem => ({
      label: group.title,
      submenu: true,
      description: group.summary,
      gapBefore: idx === 0,
    })),
    { label: "Quit", muted: true, gapBefore: true },
  ];

  const surface = createMenuSurface();
  let selected = 0;
  let choice: string | null = null;
  try {
    while (true) {
      const picked = await selectOption(
        "Recommended & Tasks",
        mainItems,
        { ...opts, surface, clearOnFinish: false, hint: "↑↓ Move · Enter/→ Open · Esc Quit" },
        selected,
      );
      if (typeof picked !== "number" || picked === mainItems.length - 1) return;
      if (picked === 0) {
        choice = next.action;
        break;
      }
      selected = picked;
      const group = groups[picked - 1]!;
      const actions: SelectItem[] = [
        ...group.items,
        { label: "← Back", muted: true, gapBefore: true },
      ];
      const action = await selectOption(
        `NoOops › ${group.title}`,
        actions,
        {
          ...opts,
          surface,
          clearOnFinish: false,
          allowLeftBack: true,
          hint: "↑↓ Move · Enter Select · ←/Esc Back",
        },
      );
      if (action === "quit") return;
      if (action === "back" || action === group.items.length) continue;
      choice = group.items[action]!.action;
      break;
    }
  } finally {
    clearMenuSurface(surface, writeErr, isTTY);
  }

  if (!choice) return;

  const run =
    opts?.dispatch ??
    (async (subCmd: string, subArgs: string[]) => {
      switch (subCmd) {
        case "connect":
          await cmdConnect(subArgs);
          break;
        case "ssh":
          await cmdSsh(subArgs);
          break;
        case "status":
          await cmdStatus();
          break;
        case "use":
          cmdUse(subArgs);
          break;
        case "setup":
          cmdSetup(subArgs);
          break;
        case "init":
          cmdInit(subArgs);
          break;
        case "update":
          await cmdUpdate(subArgs);
          break;
        case "help":
          printHelp(subArgs[0] ?? "all");
          break;
      }
    });

  switch (choice) {
    case "pair": {
      const id = (await promptLine("  Signing Key ID from the Vault (Enter to cancel) ")).trim();
      if (id) await run("connect", ["--openface-key", id]);
      break;
    }
    case "signHelp":
      await run("help", ["openface"]);
      break;
    case "connect":
      await run("connect", []);
      break;
    case "project": {
      const scopes = (existing.session?.scopes ?? []).filter(scope => scope.includes("/"));
      if (scopes.length) {
        const scopeItems: SelectItem[] = [
          ...scopes.map((scope): SelectItem => ({
            label: scope,
            badge: scope === activeScope ? "[active]" : undefined,
            badgeTone: "green",
          })),
          { label: "Enter another project…", muted: true, gapBefore: true },
        ];
        const picked = await selectOption(
          "Choose a project",
          scopeItems,
          { ...opts, hint: "↑↓ Move · Enter Select · Esc Cancel" },
        );
        if (typeof picked !== "number") return;
        if (picked < scopes.length) {
          await run("use", [scopes[picked]!]);
          break;
        }
      }
      const entered = (await promptLine("  Project (owner/repo) ")).trim();
      if (entered) await run("use", [entered]);
      break;
    }
    case "setup":
      await run("setup", []);
      break;
    case "init":
      await run("init", []);
      break;
    case "status":
      await run("status", []);
      await run("ssh", ["status", "--no-probe"]);
      break;
    case "knock": {
      const host = (await promptLine(`  Host alias (optional, Enter to choose on phone): `)).trim();
      await run("ssh", host ? ["knock", host] : ["knock"]);
      break;
    }
    case "host":
      await run("ssh", ["host"]);
      break;
    case "update":
      await run("update", ["--check"]);
      break;
    case "help":
      await run("help", []);
      break;
  }
}

const signingKeyPattern = /^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/;

async function signOpenFace(args: string[]): Promise<void> {
  const [preset, keyId] = args;
  if (args.length !== 2 || preset !== "openface" || !keyId || !signingKeyPattern.test(keyId)) {
    throw new Error("Usage: nooops sign openface KEY_ID < request.json");
  }
  let input = "";
  process.stdin.setEncoding("utf8");
  for await (const chunk of process.stdin) {
    input += chunk;
    if (input.length > 8192) throw new Error("OpenFace request too large.");
  }
  const request = JSON.parse(input);
  const digest = request?.canonical_digest_hex;
  if (request?.version !== 1 || request.purpose !== "openface-witness-attestation" ||
      typeof request.witness_id !== "string" || !/^[A-Za-z0-9._-]{1,64}$/.test(request.witness_id) ||
      typeof digest !== "string" || !/^[a-f0-9]{64}$/.test(digest)) {
    throw new Error("Invalid OpenFace signing request.");
  }
  const meta = await loadSessionMetadata();
  let result;
  if (meta.tokenStorage === "systemd-daemon") {
    const socket = resolveDaemonSocketPath(process.env);
    if (!socket) throw new Error("No daemon socket configured.");
    const response = await daemonRequest<DaemonCallResult>(socket, "sign_openface", { keyId, digest });
    if (response.status !== 200) throw new Error(`OpenFace signing failed (HTTP ${response.status}).`);
    result = JSON.parse(response.body);
  } else {
    const session = await loadSession();
    const response = await fetchNoRedirects(`${session.url}/api/sign/${keyId}`, {
      method: "POST",
      headers: { authorization: `Bearer ${session.deviceToken}`, "content-type": "application/json" },
      body: JSON.stringify({ digest_hex: digest }),
      signal: AbortSignal.timeout(65_000),
    }, { redactToken: session.deviceToken, rejectRedirects: true });
    if (!response.ok) throw new Error(`OpenFace signing failed (HTTP ${response.status}).`);
    result = await response.json();
  }
  console.log(JSON.stringify(verifyWitnessResponse(result, keyId, request.witness_id, digest)));
}

async function main(): Promise<void> {
  const [cmd, ...args] = process.argv.slice(2);
  if (cmd === "--version" || cmd === "-v" || cmd === "version") {
    console.log(CLI_VERSION);
    return;
  }
  // Asking for help must never run any command (including subcommands like `nooops ssh host --help`).
  if (
    cmd === "--help" ||
    cmd === "-h" ||
    cmd === "help" ||
    args.includes("--help") ||
    args.includes("-h")
  ) {
    const topics: Record<string, string> = {
      connect: "device", status: "device", use: "device", disconnect: "device", migrate: "device",
      local: "api", call: "api", env: "api", ssh: "ssh", sign: "openface",
      setup: "agents", mcp: "agents", init: "agents", update: "maintenance", recover: "maintenance",
    };
    const topic = cmd === "help" || cmd === "--help" || cmd === "-h"
      ? args[0] : cmd && Object.hasOwn(topics, cmd) ? topics[cmd] : undefined;
    printHelp(topic);
    return;
  }
  if (cmd === "local") {
    const [action, scope, service, ...rest] = args;
    if (!scope || !service || !["env", "call"].includes(action!)) {
      throw new Error("Usage: nooops local <env|call> owner/repo[/env] service [METHOD path --data JSON]");
    }
    if (action === "call") return cmdCall([service, ...rest], scope);
    const socket = resolveDaemonSocketPath(process.env);
    if (!socket) throw new Error("Local daemon disabled.");
    const minted = await daemonRequest<DaemonMintLocalEnvResult>(socket, "direct_env", { scope, service });
    const exports = buildEnvExports(minted.localBaseUrl, scope, minted.localToken, "sh");
    console.log(exports.split("\n").filter(line => line.startsWith("export " + service.toUpperCase() + "_")).join("\n"));
    return;
  }
  if (cmd === "sign") return signOpenFace(args);
  await maybeAutoUpdateOnStartup(cmd, process.argv.slice(2));
  switch (cmd) {
    case "connect":
      await cmdConnect(args);
      break;
    case "migrate":
      await cmdMigrate(args);
      break;
    case "use":
      cmdUse(args);
      break;
    case "status":
      await cmdStatus();
      break;
    case "env":
      await cmdEnv(args);
      break;
    case "init":
      cmdInit(args);
      break;
    case "call":
      await cmdCall(args);
      break;
    case "setup":
      cmdSetup(args);
      break;
    case "mcp":
      await cmdMcp();
      break;
    case "disconnect":
      await cmdDisconnect(args);
      break;
    case "ssh":
      await cmdSsh(args);
      break;
    case "update":
      await cmdUpdate(args);
      break;
    case "recover":
      await cmdRecover(args);
      break;
    default:
      if (!cmd && process.stdin.isTTY && process.stdout.isTTY) {
        await cmdInteractiveMenu();
      } else {
        printHelp();
      }
      break;
  }
}

const isMain =
  process.argv[1]?.endsWith("index.js") ||
  process.argv[1]?.endsWith("index.ts") ||
  process.argv[1]?.endsWith("cli.mjs") ||
  process.argv[1]?.endsWith("nooops");
if (isMain) {
  main().catch((err) => {
    const rawMsg = err instanceof Error ? err.message : String(err);
    const safeMsg = redactSecret(redactSecret(rawMsg, lastLoadedDeviceToken), loadTokenFromEnv());
    const theme = createCliTheme(process.stderr);
    const lines = wrapMessage(safeMsg, process.stderr, { prefixWidth: 9 });
    console.error(`${theme.err} ${theme.red("Error:")} ${lines[0]!}`);
    for (const line of lines.slice(1)) console.error(line);
    process.exit(1);
  });
}
