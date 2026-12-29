import { spawnSync, type SpawnSyncOptions } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  canonicalJson,
  compareSemver,
  verifyReleaseBundle,
  verifyRootRotation,
  verifyThresholdSignatures,
  hashMetadataEnvelope,
  type RootMetadata,
  type SignedEnvelope,
  type TargetInfo,
  type TargetsMetadata,
  type TimestampMetadata,
} from "./tuf.js";

export const CLI_VERSION = "0.1.18";
export const DEFAULT_RELEASE_ORIGIN = "https://nooops.dev";
export const DEFAULT_BACKGROUND_TIMEOUT_MS = 1500;
export const DEFAULT_EXPLICIT_TIMEOUT_MS = 10000;
const MAX_METADATA_BYTES = 1024 * 1024;
const MAX_BINARY_BYTES = 64 * 1024 * 1024;
const MAX_ROOT_CHAIN_STEPS = 16;
const MAX_METADATA_VERSION_JUMP = 10_000;

export interface UpdateBaseOptions {
  releaseOrigin?: string;
  basePath?: string;
  allowHttpLoopback?: boolean;
  trustPath: string;
  initialRoot?: SignedEnvelope<RootMetadata>;
  currentVersion?: string;
  targetName?: string;
  timeoutMs?: number;
  fetchImpl?: typeof fetch;
  now?: Date;
  stderr?: (line: string) => void;
}

export interface CheckForUpdateOptions extends UpdateBaseOptions {
  failOpenOffline?: boolean;
  /**
   * When false (the default for check-only mode), anti-rollback timestamp/targets versions
   * are verified against existing state but NOT persisted to disk, preventing check-only
   * runs from poisoning local anti-rollback state.
   */
  persistState?: boolean;
}

export type CheckForUpdateResult =
  | {
      status: "update_available";
      currentVersion: string;
      latestVersion: string;
      targetInfo: TargetInfo;
      verifiedRoot: SignedEnvelope<RootMetadata>;
    }
  | {
      status: "up_to_date";
      currentVersion: string;
      latestVersion: string;
      verifiedRoot: SignedEnvelope<RootMetadata>;
    }
  | {
      status: "offline_skipped";
      currentVersion: string;
      reason: string;
    };

export interface ApplyUpdateOptions extends UpdateBaseOptions {
  targetPath: string;
  stagingDir?: string;
  force?: boolean;
}

export type ApplyUpdateResult =
  | {
      status: "updated";
      previousVersion: string;
      newVersion: string;
      targetPath: string;
      backupPath: string;
      verifiedRoot: SignedEnvelope<RootMetadata>;
    }
  | {
      status: "up_to_date";
      version: string;
      targetPath: string;
      verifiedRoot: SignedEnvelope<RootMetadata>;
    };

export interface ReexecResult {
  reexeced: boolean;
  reason?: "already_reexeced";
  status: number;
  signal: NodeJS.Signals | null;
}

function isLoopbackHost(hostname: string): boolean {
  const host = hostname.toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
}

export function normalizeReleaseOrigin(rawOrigin: string, allowHttpLoopback = false): string {
  const trimmed = String(rawOrigin ?? "").trim();
  if (!trimmed) {
    throw new Error("Release origin cannot be empty.");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid release origin: "${rawOrigin}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Release origin must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Release origin must not contain query parameters or fragments.");
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (cleanPath !== "") {
    throw new Error(`Release origin must not contain a path: "${rawOrigin}".`);
  }
  const allowedHttp = allowHttpLoopback && parsed.protocol === "http:" && isLoopbackHost(parsed.hostname);
  if (parsed.protocol !== "https:" && !allowedHttp) {
    throw new Error(`Insecure release origin "${rawOrigin}". HTTPS is required.`);
  }
  return parsed.origin;
}

function normalizeBasePath(rawBasePath?: string): string {
  if (!rawBasePath) return "";
  const cleaned = rawBasePath.trim().replace(/^\/+|\/+$/g, "");
  if (!cleaned) return "";
  const segments = cleaned.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || !/^[a-zA-Z0-9._-]+$/.test(seg)) {
      throw new Error(`Invalid release basePath segment "${seg}".`);
    }
  }
  return `/${segments.join("/")}`;
}

export function validateSafeRelativeTargetPath(relPath: string): string {
  const trimmed = String(relPath ?? "").trim();
  if (!trimmed || trimmed.startsWith("/") || trimmed.includes("\\") || trimmed.includes("://")) {
    throw new Error(`Unsafe target path "${relPath}".`);
  }
  if (trimmed.includes("?") || trimmed.includes("#") || /[\r\n\0]/.test(trimmed)) {
    throw new Error(`Unsafe characters in target path "${relPath}".`);
  }
  const segments = trimmed.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || !/^[a-zA-Z0-9._-]+$/.test(seg)) {
      throw new Error(`Invalid target path segment "${seg}".`);
    }
  }
  return segments.join("/");
}

function defaultStderr(line: string): void {
  process.stderr.write(`${line}\n`);
}

function ensurePrivateConfigDir(dir: string): void {
  const existed = fs.existsSync(dir);
  fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
  if (!existed || path.basename(dir) === "nooops") {
    try {
      fs.chmodSync(dir, 0o700);
    } catch {
      /* best-effort on platforms without POSIX chmod */
    }
  }
}

function trustedRootChainPath(trustPath: string): string {
  return path.join(path.dirname(trustPath), "trusted-root-chain.json");
}

function persistTrustedRootChainAtomic(
  trustPath: string,
  chain: Array<SignedEnvelope<RootMetadata>>,
): void {
  const dir = path.dirname(trustPath);
  ensurePrivateConfigDir(dir);
  const target = trustedRootChainPath(trustPath);
  const tmpPath = path.join(dir, `.trusted-root-chain-${process.pid}-${crypto.randomUUID()}.tmp`);
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(chain, null, 2)}\n`, { mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, target);
  } finally {
    if (fs.existsSync(tmpPath)) {
      fs.rmSync(tmpPath, { force: true });
    }
  }
}

export function loadTrustedRoot(
  trustPath: string,
  initialRoot?: SignedEnvelope<RootMetadata>,
): SignedEnvelope<RootMetadata> {
  if (fs.existsSync(trustPath)) {
    const diskRoot = JSON.parse(fs.readFileSync(trustPath, "utf8")) as SignedEnvelope<RootMetadata>;
    if (!initialRoot) {
      return diskRoot;
    }
    const diskVersion = diskRoot?.signed?.version;
    const initialVersion = initialRoot.signed.version;
    if (!Number.isInteger(diskVersion) || diskVersion < initialVersion) {
      return initialRoot;
    }
    if (diskVersion === initialVersion) {
      if (canonicalJson(diskRoot.signed) !== canonicalJson(initialRoot.signed)) {
        throw new Error(
          `Trusted root at "${trustPath}" conflicts with compiled-in root v${initialVersion}.`,
        );
      }
      return diskRoot;
    }
    // diskVersion > initialVersion: require a cryptographically verified rotation chain from initialRoot.
    const chainFile = trustedRootChainPath(trustPath);
    if (!fs.existsSync(chainFile)) {
      throw new Error(
        `Trusted root v${diskVersion} at "${trustPath}" is missing its verified rotation chain (${chainFile}).`,
      );
    }
    const chain = JSON.parse(fs.readFileSync(chainFile, "utf8")) as Array<SignedEnvelope<RootMetadata>>;
    if (!Array.isArray(chain) || chain.length === 0) {
      throw new Error(`Trusted root rotation chain at "${chainFile}" is invalid.`);
    }
    const verified = verifyRootRotation(initialRoot, chain, new Date());
    if (
      verified.signed.version !== diskVersion ||
      canonicalJson(verified.signed) !== canonicalJson(diskRoot.signed)
    ) {
      throw new Error(
        `Trusted root v${diskVersion} at "${trustPath}" does not match its verified rotation chain.`,
      );
    }
    return verified;
  }
  if (initialRoot) {
    return initialRoot;
  }
  throw new Error(`Trusted root file not found at "${trustPath}" and no initialRoot provided.`);
}

function updateStatePath(trustPath: string): string {
  return path.join(path.dirname(trustPath), "update-state.json");
}

interface PersistedUpdateState {
  timestampVersion?: number;
  targetsVersion?: number;
}

function loadUpdateState(trustPath: string): { minTimestampVersion?: number; minTargetsVersion?: number } {
  const statePath = updateStatePath(trustPath);
  if (!fs.existsSync(statePath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(statePath, "utf8")) as PersistedUpdateState;
    const minTimestampVersion =
      Number.isInteger(parsed?.timestampVersion) && (parsed.timestampVersion as number) >= 1
        ? parsed.timestampVersion
        : undefined;
    const minTargetsVersion =
      Number.isInteger(parsed?.targetsVersion) && (parsed.targetsVersion as number) >= 1
        ? parsed.targetsVersion
        : undefined;
    return { minTimestampVersion, minTargetsVersion };
  } catch {
    return {};
  }
}

function persistUpdateStateAtomic(
  trustPath: string,
  next: { timestampVersion: number; targetsVersion: number },
): void {
  const statePath = updateStatePath(trustPath);
  const dir = path.dirname(statePath);
  ensurePrivateConfigDir(dir);
  const prev = loadUpdateState(trustPath);
  const payload = {
    timestampVersion: Math.max(prev.minTimestampVersion ?? 0, next.timestampVersion),
    targetsVersion: Math.max(prev.minTargetsVersion ?? 0, next.targetsVersion),
  };
  const tmpPath = path.join(dir, `.update-state-${process.pid}-${crypto.randomUUID()}.tmp`);
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(payload, null, 2)}\n`, { mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, statePath);
  } finally {
    if (fs.existsSync(tmpPath)) {
      fs.rmSync(tmpPath, { force: true });
    }
  }
}

function persistTrustedRootAtomic(trustPath: string, root: SignedEnvelope<RootMetadata>): void {
  const dir = path.dirname(trustPath);
  ensurePrivateConfigDir(dir);
  const tmpPath = path.join(dir, `.trusted-root-${process.pid}-${crypto.randomUUID()}.tmp`);
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(root, null, 2)}\n`, { mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, trustPath);
  } finally {
    if (fs.existsSync(tmpPath)) {
      fs.rmSync(tmpPath, { force: true });
    }
  }
}

function isRedirectError(err: unknown): boolean {
  if (!(err instanceof Error)) return false;
  const msg = `${err.message} ${err.cause instanceof Error ? err.cause.message : ""}`.toLowerCase();
  return msg.includes("redirect");
}

function isOfflineNetworkError(err: unknown): boolean {
  if (isRedirectError(err)) return false;
  if (!(err instanceof Error)) return false;
  if (err.name === "AbortError" || err.name === "TimeoutError") return true;
  const code = (err as { code?: string; cause?: { code?: string } }).code
    ?? (err as { cause?: { code?: string } }).cause?.code;
  if (
    code === "ECONNREFUSED" ||
    code === "ENOTFOUND" ||
    code === "EAI_AGAIN" ||
    code === "ETIMEDOUT" ||
    code === "ECONNRESET" ||
    code === "ENETUNREACH" ||
    code === "EHOSTUNREACH" ||
    code === "UND_ERR_CONNECT_TIMEOUT"
  ) {
    return true;
  }
  return err.name === "TypeError" && err.message.toLowerCase().includes("fetch failed");
}

async function fetchBoundedBytes(
  url: string,
  timeoutMs: number,
  fetchImpl: typeof fetch,
  maxBytes: number,
): Promise<{ status: number; bytes: Uint8Array }> {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let res: Response;
    try {
      res = await fetchImpl(url, {
        method: "GET",
        redirect: "error",
        signal: controller.signal,
      });
    } catch (err) {
      if (isRedirectError(err)) {
        throw new Error(`HTTP redirect rejected for ${url}`, { cause: err });
      }
      throw err;
    }
    if (res.status === 404) {
      return { status: 404, bytes: new Uint8Array(0) };
    }
    if (!res.ok) {
      throw new Error(`HTTP ${res.status} fetching ${url}`);
    }
    const contentLengthHeader = res.headers?.get?.("content-length");
    if (contentLengthHeader) {
      const declaredLen = Number(contentLengthHeader);
      if (Number.isFinite(declaredLen) && declaredLen > maxBytes) {
        controller.abort();
        throw new Error(`Response from ${url} exceeds maximum allowed size (${maxBytes} bytes).`);
      }
    }
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const chunks: Uint8Array[] = [];
      let totalBytes = 0;
      try {
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          if (!value) continue;
          totalBytes += value.byteLength;
          if (totalBytes > maxBytes) {
            await reader.cancel().catch(() => {});
            controller.abort();
            throw new Error(`Response from ${url} exceeds maximum allowed size (${maxBytes} bytes).`);
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const buf = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        buf.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return { status: res.status, bytes: buf };
    }
    const buf = new Uint8Array(await res.arrayBuffer());
    if (buf.byteLength > maxBytes) {
      throw new Error(`Response from ${url} exceeds maximum allowed size (${maxBytes} bytes).`);
    }
    return { status: res.status, bytes: buf };
  } finally {
    clearTimeout(timer);
  }
}

async function fetchRequiredJson<T>(
  url: string,
  timeoutMs: number,
  fetchImpl: typeof fetch,
): Promise<T> {
  const { status, bytes } = await fetchBoundedBytes(url, timeoutMs, fetchImpl, MAX_METADATA_BYTES);
  if (status === 404) {
    throw new Error(`HTTP 404 fetching ${url}`);
  }
  return JSON.parse(Buffer.from(bytes).toString("utf8")) as T;
}

async function fetchOptionalJson<T>(
  url: string,
  timeoutMs: number,
  fetchImpl: typeof fetch,
): Promise<T | null> {
  const { status, bytes } = await fetchBoundedBytes(url, timeoutMs, fetchImpl, MAX_METADATA_BYTES);
  if (status === 404) {
    return null;
  }
  return JSON.parse(Buffer.from(bytes).toString("utf8")) as T;
}

async function fetchRootChain(
  baseUrl: string,
  trustedRoot: SignedEnvelope<RootMetadata>,
  timeoutMs: number,
  fetchImpl: typeof fetch,
): Promise<{ latestRoot: SignedEnvelope<RootMetadata>; rootChain: Array<SignedEnvelope<RootMetadata>> }> {
  const latestRoot = await fetchRequiredJson<SignedEnvelope<RootMetadata>>(
    `${baseUrl}/root.json`,
    timeoutMs,
    fetchImpl,
  );
  const latestVersion = latestRoot?.signed?.version;
  if (!Number.isSafeInteger(latestVersion) || latestVersion < 1) {
    throw new Error(`Invalid root version: ${String(latestVersion)}.`);
  }
  if (latestVersion - trustedRoot.signed.version > MAX_ROOT_CHAIN_STEPS) {
    throw new Error(
      `Root rotation chain exceeds maximum allowed steps (${MAX_ROOT_CHAIN_STEPS}).`,
    );
  }
  if (latestVersion <= trustedRoot.signed.version + 1) {
    return { latestRoot, rootChain: [latestRoot] };
  }

  // Multi-step catch-up: check root-chain.json first, then per-version <v>.root.json files.
  const chainBundle = await fetchOptionalJson<unknown>(
    `${baseUrl}/root-chain.json`,
    timeoutMs,
    fetchImpl,
  );
  if (chainBundle !== null) {
    if (!Array.isArray(chainBundle) || chainBundle.length === 0) {
      throw new Error("Invalid root-chain.json: expected a non-empty array of signed root metadata.");
    }
    if (chainBundle.length > MAX_ROOT_CHAIN_STEPS) {
      throw new Error(
        `Root rotation chain exceeds maximum allowed steps (${MAX_ROOT_CHAIN_STEPS}).`,
      );
    }
    const typedChain = chainBundle as Array<SignedEnvelope<RootMetadata>>;
    const tail = typedChain[typedChain.length - 1];
    if (!tail || typeof tail !== "object" || tail.signed?.version !== latestVersion) {
      throw new Error(
        `Root rotation chain truncation/mismatch rejected: root-chain.json ends at v${String(tail?.signed?.version)}, expected root.json v${latestVersion}.`,
      );
    }
    if (hashMetadataEnvelope(tail) !== hashMetadataEnvelope(latestRoot)) {
      throw new Error("Root rotation chain mismatch: final entry of root-chain.json does not match root.json.");
    }
    const relevant = typedChain.filter(
      (entry) => Number.isInteger(entry?.signed?.version) && entry.signed.version > trustedRoot.signed.version,
    );
    if (relevant.length === 0) {
      throw new Error("Root rotation chain contains no steps advancing beyond trusted root.");
    }
    return { latestRoot, rootChain: relevant };
  }

  const steps: Array<SignedEnvelope<RootMetadata>> = [];
  for (let v = trustedRoot.signed.version + 1; v < latestVersion; v += 1) {
    const step = await fetchRequiredJson<SignedEnvelope<RootMetadata>>(
      `${baseUrl}/${v}.root.json`,
      timeoutMs,
      fetchImpl,
    );
    steps.push(step);
  }
  steps.push(latestRoot);
  return { latestRoot, rootChain: steps };
}

function verifyMetadataBeforeDownload(opts: {
  trustedRoot: SignedEnvelope<RootMetadata>;
  latestRoot?: SignedEnvelope<RootMetadata>;
  rootChain: Array<SignedEnvelope<RootMetadata>>;
  timestamp: SignedEnvelope<TimestampMetadata>;
  targets: SignedEnvelope<TargetsMetadata>;
  targetName: string;
  currentVersion: string;
  now: Date;
  minTimestampVersion?: number;
  minTargetsVersion?: number;
}): { verifiedRoot: SignedEnvelope<RootMetadata>; targetInfo: TargetInfo } {
  const verifiedRoot = verifyRootRotation(opts.trustedRoot, opts.rootChain, opts.now);
  if (
    opts.latestRoot &&
    (verifiedRoot.signed.version !== opts.latestRoot.signed?.version ||
      canonicalJson(verifiedRoot.signed) !== canonicalJson(opts.latestRoot.signed))
  ) {
    throw new Error(
      `Verified root v${verifiedRoot.signed.version} does not match fetched root.json v${String(opts.latestRoot.signed?.version)}.`,
    );
  }

  if (!opts.timestamp?.signed || opts.timestamp.signed.type !== "timestamp") {
    throw new Error('Invalid timestamp metadata: expected type "timestamp".');
  }
  if (!Number.isInteger(opts.timestamp.signed.version) || opts.timestamp.signed.version < 1) {
    throw new Error(`Invalid timestamp version: ${String(opts.timestamp.signed.version)}.`);
  }
  if (
    opts.minTimestampVersion !== undefined &&
    opts.timestamp.signed.version < opts.minTimestampVersion
  ) {
    throw new Error(
      `Timestamp version rollback rejected: v${opts.timestamp.signed.version} < v${opts.minTimestampVersion}.`,
    );
  }
  if (opts.timestamp.signed.version - (opts.minTimestampVersion ?? 0) > MAX_METADATA_VERSION_JUMP) {
    throw new Error(
      `Timestamp version jump rejected: v${opts.timestamp.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP}) from v${opts.minTimestampVersion ?? 0}.`,
    );
  }
  const tsExpiresMs = Date.parse(opts.timestamp.signed.expires);
  if (!Number.isFinite(tsExpiresMs) || tsExpiresMs <= opts.now.getTime()) {
    throw new Error(`TUF timestamp metadata expired at ${opts.timestamp.signed.expires}.`);
  }
  verifyThresholdSignatures(
    opts.timestamp,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.timestamp,
    "timestamp",
  );

  if (!opts.targets?.signed || opts.targets.signed.type !== "targets") {
    throw new Error('Invalid targets metadata: expected type "targets".');
  }
  if (!Number.isInteger(opts.targets.signed.version) || opts.targets.signed.version < 1) {
    throw new Error(`Invalid targets version: ${String(opts.targets.signed.version)}.`);
  }
  if (
    opts.minTargetsVersion !== undefined &&
    opts.targets.signed.version < opts.minTargetsVersion
  ) {
    throw new Error(
      `Targets version rollback rejected: v${opts.targets.signed.version} < v${opts.minTargetsVersion}.`,
    );
  }
  if (opts.targets.signed.version - (opts.minTargetsVersion ?? 0) > MAX_METADATA_VERSION_JUMP) {
    throw new Error(
      `Targets version jump rejected: v${opts.targets.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP}) from v${opts.minTargetsVersion ?? 0}.`,
    );
  }
  const tgExpiresMs = Date.parse(opts.targets.signed.expires);
  if (!Number.isFinite(tgExpiresMs) || tgExpiresMs <= opts.now.getTime()) {
    throw new Error(`TUF targets metadata expired at ${opts.targets.signed.expires}.`);
  }
  verifyThresholdSignatures(
    opts.targets,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.targets,
    "targets",
  );

  if (opts.targets.signed.version !== opts.timestamp.signed.targetsVersion) {
    throw new Error(
      `Targets version mismatch: timestamp expects v${opts.timestamp.signed.targetsVersion}, got v${opts.targets.signed.version}.`,
    );
  }
  if (hashMetadataEnvelope(opts.targets) !== opts.timestamp.signed.targetsSha256.toLowerCase()) {
    throw new Error("Targets metadata SHA-256 does not match signed timestamp.");
  }

  const targetInfo = opts.targets.signed.targets?.[opts.targetName];
  if (!targetInfo) {
    throw new Error(`Target "${opts.targetName}" not found in targets metadata.`);
  }
  if (compareSemver(targetInfo.version, opts.currentVersion) < 0) {
    throw new Error(
      `Version downgrade rejected for "${opts.targetName}": candidate ${targetInfo.version} < current ${opts.currentVersion}.`,
    );
  }
  return { verifiedRoot, targetInfo };
}

/**
 * Check for CLI updates over HTTPS with TUF 2-of-3 verification.
 * Fast 1500ms default timeout; fails open cleanly offline for background auto-checks.
 * All notices go to stderr (never stdout).
 */
export async function checkForUpdate(opts: CheckForUpdateOptions): Promise<CheckForUpdateResult> {
  const currentVersion = opts.currentVersion ?? CLI_VERSION;
  const targetName = opts.targetName ?? "cli.mjs";
  const timeoutMs = opts.timeoutMs ?? DEFAULT_BACKGROUND_TIMEOUT_MS;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? new Date();
  const stderr = opts.stderr ?? defaultStderr;
  const failOpenOffline = opts.failOpenOffline ?? true;

  const origin = normalizeReleaseOrigin(opts.releaseOrigin ?? DEFAULT_RELEASE_ORIGIN, opts.allowHttpLoopback);
  const baseUrl = `${origin}${normalizeBasePath(opts.basePath)}`;
  const trustedRoot = loadTrustedRoot(opts.trustPath, opts.initialRoot);

  let latestRoot: SignedEnvelope<RootMetadata>;
  let rootChain: Array<SignedEnvelope<RootMetadata>>;
  let timestamp: SignedEnvelope<TimestampMetadata>;
  let targets: SignedEnvelope<TargetsMetadata>;

  try {
    [{ latestRoot, rootChain }, timestamp, targets] = await Promise.all([
      fetchRootChain(baseUrl, trustedRoot, timeoutMs, fetchImpl),
      fetchRequiredJson<SignedEnvelope<TimestampMetadata>>(`${baseUrl}/timestamp.json`, timeoutMs, fetchImpl),
      fetchRequiredJson<SignedEnvelope<TargetsMetadata>>(`${baseUrl}/targets.json`, timeoutMs, fetchImpl),
    ]);
  } catch (err) {
    if (failOpenOffline && isOfflineNetworkError(err)) {
      return {
        status: "offline_skipped",
        currentVersion,
        reason: err instanceof Error ? err.message : String(err),
      };
    }
    throw err;
  }

  const { minTimestampVersion, minTargetsVersion } = loadUpdateState(opts.trustPath);
  const { verifiedRoot, targetInfo } = verifyMetadataBeforeDownload({
    trustedRoot,
    latestRoot,
    rootChain,
    timestamp,
    targets,
    targetName,
    currentVersion,
    now,
    minTimestampVersion,
    minTargetsVersion,
  });

  if (!fs.existsSync(opts.trustPath) || verifiedRoot.signed.version > trustedRoot.signed.version) {
    if (rootChain.length > 0 && verifiedRoot.signed.version > trustedRoot.signed.version) {
      persistTrustedRootChainAtomic(opts.trustPath, rootChain);
    }
    persistTrustedRootAtomic(opts.trustPath, verifiedRoot);
  }
  if (opts.persistState === true) {
    persistUpdateStateAtomic(opts.trustPath, {
      timestampVersion: timestamp.signed.version,
      targetsVersion: targets.signed.version,
    });
  }

  const cmp = compareSemver(targetInfo.version, currentVersion);
  if (cmp > 0) {
    stderr(
      `[nooops] Update available: ${currentVersion} -> ${targetInfo.version}. Run "nooops update" to install.`,
    );
    return {
      status: "update_available",
      currentVersion,
      latestVersion: targetInfo.version,
      targetInfo,
      verifiedRoot,
    };
  }

  return {
    status: "up_to_date",
    currentVersion,
    latestVersion: targetInfo.version,
    verifiedRoot,
  };
}

/**
 * Download, verify in a private staging file, back up `<target>.prev`, and atomically swap
 * the target binary (resolving symlinks and preserving executable permissions).
 * Never touches session.json, keychain, or token.enc.
 */
export async function applyUpdate(opts: ApplyUpdateOptions): Promise<ApplyUpdateResult> {
  const currentVersion = opts.currentVersion ?? CLI_VERSION;
  const targetName = opts.targetName ?? "cli.mjs";
  const timeoutMs = opts.timeoutMs ?? DEFAULT_EXPLICIT_TIMEOUT_MS;
  const fetchImpl = opts.fetchImpl ?? fetch;
  const now = opts.now ?? new Date();
  const stderr = opts.stderr ?? defaultStderr;

  const origin = normalizeReleaseOrigin(opts.releaseOrigin ?? DEFAULT_RELEASE_ORIGIN, opts.allowHttpLoopback);
  const baseUrl = `${origin}${normalizeBasePath(opts.basePath)}`;
  const trustedRoot = loadTrustedRoot(opts.trustPath, opts.initialRoot);

  const resolvedTargetPath = fs.realpathSync(opts.targetPath);
  const targetStat = fs.statSync(resolvedTargetPath);
  const existingMode = targetStat.mode & 0o777;
  const targetMode = (existingMode & 0o111) !== 0 ? existingMode : 0o755;

  const [{ latestRoot, rootChain }, timestamp, targets] = await Promise.all([
    fetchRootChain(baseUrl, trustedRoot, timeoutMs, fetchImpl),
    fetchRequiredJson<SignedEnvelope<TimestampMetadata>>(`${baseUrl}/timestamp.json`, timeoutMs, fetchImpl),
    fetchRequiredJson<SignedEnvelope<TargetsMetadata>>(`${baseUrl}/targets.json`, timeoutMs, fetchImpl),
  ]);

  const { minTimestampVersion, minTargetsVersion } = loadUpdateState(opts.trustPath);
  const { verifiedRoot: preVerifiedRoot, targetInfo: preTargetInfo } = verifyMetadataBeforeDownload({
    trustedRoot,
    latestRoot,
    rootChain,
    timestamp,
    targets,
    targetName,
    currentVersion,
    now,
    minTimestampVersion,
    minTargetsVersion,
  });

  if (compareSemver(preTargetInfo.version, currentVersion) === 0 && !opts.force) {
    if (!fs.existsSync(opts.trustPath) || preVerifiedRoot.signed.version > trustedRoot.signed.version) {
      if (rootChain.length > 0 && preVerifiedRoot.signed.version > trustedRoot.signed.version) {
        persistTrustedRootChainAtomic(opts.trustPath, rootChain);
      }
      persistTrustedRootAtomic(opts.trustPath, preVerifiedRoot);
    }
    persistUpdateStateAtomic(opts.trustPath, {
      timestampVersion: timestamp.signed.version,
      targetsVersion: targets.signed.version,
    });
    stderr(`[nooops] Already on latest version ${currentVersion}.`);
    return {
      status: "up_to_date",
      version: currentVersion,
      targetPath: resolvedTargetPath,
      verifiedRoot: preVerifiedRoot,
    };
  }

  const safeRelPath = validateSafeRelativeTargetPath(preTargetInfo.path);
  const { status, bytes } = await fetchBoundedBytes(
    `${baseUrl}/${safeRelPath}`,
    timeoutMs,
    fetchImpl,
    MAX_BINARY_BYTES,
  );
  if (status === 404) {
    throw new Error(`Release artifact "${safeRelPath}" not found at ${baseUrl}.`);
  }

  let createdPrivateStaging = false;
  const stagingRoot = opts.stagingDir
    ? (() => {
        fs.mkdirSync(opts.stagingDir, { recursive: true, mode: 0o700 });
        return opts.stagingDir;
      })()
    : (() => {
        createdPrivateStaging = true;
        const dir = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-update-"));
        fs.chmodSync(dir, 0o700);
        return dir;
      })();

  const stagedFile = path.join(stagingRoot, `candidate-${crypto.randomUUID()}.bin`);
  const targetDir = path.dirname(resolvedTargetPath);
  const backupPath = `${resolvedTargetPath}.prev`;
  const tmpBackupPath = path.join(targetDir, `.nooops-backup-${process.pid}-${crypto.randomUUID()}.tmp`);
  const tmpTargetPath = path.join(targetDir, `.nooops-update-${process.pid}-${crypto.randomUUID()}.tmp`);

  try {
    fs.writeFileSync(stagedFile, bytes, { mode: 0o600 });
    fs.chmodSync(stagedFile, 0o600);
    const stagedBytes = fs.readFileSync(stagedFile);

    const { verifiedRoot, targetInfo } = verifyReleaseBundle({
      trustedRoot,
      rootChain,
      timestamp,
      targets,
      targetName,
      binaryBytes: stagedBytes,
      currentVersion,
      now,
      minTimestampVersion,
      minTargetsVersion,
    });

    if (!fs.existsSync(opts.trustPath) || verifiedRoot.signed.version > trustedRoot.signed.version) {
      persistTrustedRootAtomic(opts.trustPath, verifiedRoot);
    }
    persistUpdateStateAtomic(opts.trustPath, {
      timestampVersion: timestamp.signed.version,
      targetsVersion: targets.signed.version,
    });

    fs.copyFileSync(resolvedTargetPath, tmpBackupPath);
    fs.chmodSync(tmpBackupPath, existingMode || 0o755);
    fs.renameSync(tmpBackupPath, backupPath);

    fs.writeFileSync(tmpTargetPath, stagedBytes, { mode: targetMode });
    fs.chmodSync(tmpTargetPath, targetMode);
    fs.renameSync(tmpTargetPath, resolvedTargetPath);

    stderr(`[nooops] Updated ${targetName}: ${currentVersion} -> ${targetInfo.version}`);

    return {
      status: "updated",
      previousVersion: currentVersion,
      newVersion: targetInfo.version,
      targetPath: resolvedTargetPath,
      backupPath,
      verifiedRoot,
    };
  } finally {
    for (const f of [stagedFile, tmpBackupPath, tmpTargetPath]) {
      if (fs.existsSync(f)) {
        fs.rmSync(f, { force: true });
      }
    }
    if (createdPrivateStaging && fs.existsSync(stagingRoot)) {
      fs.rmSync(stagingRoot, { recursive: true, force: true });
    }
  }
}

/**
 * Re-execute the updated CLI binary once with NOOOPS_UPDATED=1 loop guard.
 */
export function reexecUpdatedCli(
  targetPath: string,
  args: string[],
  env: NodeJS.ProcessEnv = process.env,
  spawnImpl: typeof spawnSync = spawnSync,
): ReexecResult {
  if (env.NOOOPS_UPDATED === "1") {
    return {
      reexeced: false,
      reason: "already_reexeced",
      status: 0,
      signal: null,
    };
  }

  const spawnOpts: SpawnSyncOptions = {
    stdio: "inherit",
    env: {
      ...env,
      NOOOPS_UPDATED: "1",
    },
  };
  const result = spawnImpl(process.execPath, [targetPath, ...args], spawnOpts);
  if (result.error) {
    throw result.error;
  }
  return {
    reexeced: true,
    status: result.status ?? 1,
    signal: result.signal ?? null,
  };
}

// ── Startup update check: on by default, quiet, never blocks a command ──────

/** At most one startup check in this period, so ordinary commands stay fast and quiet. */
export const AUTO_UPDATE_INTERVAL_MS = 6 * 60 * 60 * 1000;

export interface AutoUpdateDecisionInput {
  cmd: string | undefined;
  env: NodeJS.ProcessEnv;
  /** Resolved path of the running program. */
  targetPath: string | null;
  stampPath: string;
  nowMs: number;
}

/**
 * Decide whether this run should look for a signed update. On by default.
 * Off when: NOOOPS_NO_UPDATE=1 or NOOOPS_UPDATE_ENABLED=0, inside tests, when the running file
 * is not an installed cli.mjs (a source checkout must never be overwritten), when that file
 * cannot be replaced by this user (system packages update themselves), or when a check ran recently.
 */
export function shouldAutoUpdate(input: AutoUpdateDecisionInput): boolean {
  const { cmd, env, targetPath } = input;
  if (!cmd || cmd === "update") return false;
  if (env.NOOOPS_NO_UPDATE === "1" || env.NOOOPS_UPDATE_ENABLED === "0" || env.NOOOPS_UPDATED === "1") return false;
  if (env.VITEST && env.NOOOPS_UPDATE_ENABLED !== "1") return false;
  if (env.SUDO_UID || env.SUDO_USER) return false;
  if (typeof process.getuid === "function" && process.getuid() === 0) return false;
  if (!targetPath || path.basename(targetPath) !== "cli.mjs") return false;
  try {
    if (typeof process.getuid === "function") {
      const st = fs.statSync(targetPath);
      if (st.uid !== process.getuid()) return false;
    }
    fs.accessSync(targetPath, fs.constants.W_OK);
    fs.accessSync(path.dirname(targetPath), fs.constants.W_OK);
  } catch {
    return false;
  }
  const last = readAutoUpdateStamp(input.stampPath);
  if (last !== null && input.nowMs >= last && input.nowMs - last < AUTO_UPDATE_INTERVAL_MS) return false;
  return true;
}

export function readAutoUpdateStamp(stampPath: string): number | null {
  try {
    const parsed = JSON.parse(fs.readFileSync(stampPath, "utf8")) as { checkedAt?: unknown };
    return typeof parsed.checkedAt === "number" && Number.isFinite(parsed.checkedAt) ? parsed.checkedAt : null;
  } catch {
    return null;
  }
}

export function writeAutoUpdateStamp(stampPath: string, nowMs: number): void {
  const dir = path.dirname(stampPath);
  let tmpPath: string | null = null;
  try {
    ensurePrivateConfigDir(dir);
    tmpPath = path.join(dir, `.update-check-${process.pid}-${crypto.randomUUID()}.tmp`);
    fs.writeFileSync(tmpPath, `${JSON.stringify({ checkedAt: nowMs })}\n`, { mode: 0o600 });
    fs.chmodSync(tmpPath, 0o600);
    fs.renameSync(tmpPath, stampPath);
  } catch {
    /* a missing stamp only means the next run checks again */
  } finally {
    if (tmpPath && fs.existsSync(tmpPath)) {
      try {
        fs.rmSync(tmpPath, { force: true });
      } catch {
        /* best-effort cleanup */
      }
    }
  }
}
