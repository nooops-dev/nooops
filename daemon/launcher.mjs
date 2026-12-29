#!/usr/bin/env node
import { spawnSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as net from "node:net";
import * as path from "node:path";
import { pathToFileURL } from "node:url";

const DEFAULT_STAGING_DIR = "/var/lib/nooops-staging";
const DEFAULT_LAUNCHER_STATE_DIR = "/var/lib/nooops-launcher";
const DEFAULT_PINNED_TRUST_PATH = "/etc/nooops/trusted-root.json";
const DEFAULT_ACTIVE_PATH = "/usr/local/lib/nooops/nooopsd.mjs";
const DEFAULT_DAEMON_SOCKET_PATH = "/run/nooops/nooopsd.sock";
const DEFAULT_POST_RESTART_PROBE_TIMEOUT_MS = 3000;
const MAX_METADATA_BYTES = 1024 * 1024;
const MAX_BINARY_BYTES = 64 * 1024 * 1024;
const MAX_ROOT_CHAIN_STEPS = 16;
const MAX_METADATA_VERSION_JUMP = 10_000;
const SYSTEMD_SERVICE_RE = /^[a-zA-Z0-9._@-]+\.service$/;

export function validateServiceUnitName(unit) {
  if (typeof unit !== "string" || !unit || !SYSTEMD_SERVICE_RE.test(unit)) {
    throw new Error(
      `Invalid --restart-service unit name "${unit}". Expected a systemd *.service unit.`,
    );
  }
  return unit;
}

function defaultExecRestart(unit) {
  const validUnit = validateServiceUnitName(unit);
  const res = spawnSync("systemctl", ["try-restart", validUnit], {
    encoding: "utf8",
    timeout: 15000,
  });
  if (res.status !== 0) {
    const detail = (res.stderr || res.stdout || "").trim();
    throw new Error(
      `Failed to restart ${validUnit} (exit ${res.status ?? "unknown"})${detail ? `: ${detail}` : "."}`,
    );
  }
}

function defaultIsServiceActive(unit) {
  const validUnit = validateServiceUnitName(unit);
  const res = spawnSync("systemctl", ["is-active", "--quiet", validUnit], {
    encoding: "utf8",
    timeout: 5000,
  });
  return res.status === 0;
}

function probeDaemonHealthOnce(socketPath, timeoutMs) {
  return new Promise((resolve, reject) => {
    const id = crypto.randomUUID();
    const socket = net.createConnection(socketPath);
    let buffer = "";
    let settled = false;

    const finish = (fn) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      socket.destroy();
      fn();
    };

    const timer = setTimeout(() => {
      finish(() => reject(new Error(`Timed out waiting for daemon health check on ${socketPath}`)));
    }, timeoutMs);

    socket.setEncoding("utf8");
    socket.on("connect", () => {
      socket.write(`${JSON.stringify({ id, op: "health", params: {} })}\n`);
    });
    socket.on("data", (chunk) => {
      buffer += chunk;
      if (Buffer.byteLength(buffer, "utf8") > MAX_METADATA_BYTES) {
        finish(() => reject(new Error("Daemon health response too large")));
        return;
      }
      const idx = buffer.indexOf("\n");
      if (idx === -1) return;
      try {
        const parsed = JSON.parse(buffer.slice(0, idx).trim());
        if (parsed?.id === id && parsed?.ok === true && parsed?.result?.running === true) {
          finish(() => resolve(true));
        } else {
          finish(() => reject(new Error(parsed?.error || "Unhealthy daemon response")));
        }
      } catch {
        finish(() => reject(new Error("Invalid JSON from daemon health probe")));
      }
    });
    socket.on("error", (err) => finish(() => reject(err)));
    socket.on("end", () => {
      if (!settled) finish(() => reject(new Error("Daemon socket closed before health reply")));
    });
  });
}

async function defaultProbeDaemonHealth(socketPath, timeoutMs = DEFAULT_POST_RESTART_PROBE_TIMEOUT_MS) {
  const deadline = Date.now() + timeoutMs;
  let lastErr = null;
  while (Date.now() < deadline) {
    const remaining = Math.max(50, deadline - Date.now());
    try {
      const ok = await probeDaemonHealthOnce(socketPath, remaining);
      if (ok) return true;
    } catch (err) {
      lastErr = err;
    }
    if (Date.now() + 100 >= deadline) break;
    await new Promise((r) => setTimeout(r, 100));
  }
  throw lastErr ?? new Error(`Daemon health probe failed on ${socketPath}`);
}

function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Cannot canonicalize non-finite number.");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJson(value[key])}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonicalJson: ${typeof value}`);
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function hashEnvelope(envelope) {
  return sha256Hex(Buffer.from(canonicalJson(envelope), "utf8"));
}

function computeKeyId(publicKeyPem) {
  return sha256Hex(Buffer.from(publicKeyPem, "utf8")).slice(0, 16);
}

function assertNotExpired(expires, now, label) {
  const expiresMs = Date.parse(expires);
  if (!Number.isFinite(expiresMs)) {
    throw new Error(`Invalid expiration timestamp for ${label}: "${expires}".`);
  }
  if (expiresMs <= now.getTime()) {
    throw new Error(`TUF ${label} metadata expired at ${expires}.`);
  }
}

function verifyThresholdSignatures(envelope, keys, role, roleName) {
  if (!envelope || typeof envelope !== "object" || !envelope.signed || !Array.isArray(envelope.signatures)) {
    throw new Error(`Malformed signed envelope for ${roleName}.`);
  }
  if (!role || !Number.isInteger(role.threshold) || role.threshold < 1 || !Array.isArray(role.keyids)) {
    throw new Error(`Invalid role policy for ${roleName}.`);
  }
  const canonicalPayload = Buffer.from(canonicalJson(envelope.signed), "utf8");
  const allowedKeyIds = new Set(role.keyids);
  const validKeyIds = new Set();
  const validSpkiDer = new Set();

  for (const entry of envelope.signatures) {
    if (!entry || typeof entry.keyid !== "string" || typeof entry.sig !== "string") continue;
    if (!allowedKeyIds.has(entry.keyid) || validKeyIds.has(entry.keyid)) continue;
    const publicKeyPem =
      keys && Object.prototype.hasOwnProperty.call(keys, entry.keyid) ? keys[entry.keyid] : undefined;
    if (typeof publicKeyPem !== "string" || !publicKeyPem.trim()) continue;
    if (computeKeyId(publicKeyPem) !== entry.keyid) continue;
    try {
      const pubKey = crypto.createPublicKey(publicKeyPem);
      if (pubKey.asymmetricKeyType !== "ed25519") continue;
      const spkiDer = pubKey.export({ type: "spki", format: "der" }).toString("base64");
      if (validSpkiDer.has(spkiDer)) continue;
      const sigBytes = Buffer.from(entry.sig, "base64");
      if (sigBytes.length > 0 && crypto.verify(null, canonicalPayload, pubKey, sigBytes)) {
        validKeyIds.add(entry.keyid);
        validSpkiDer.add(spkiDer);
      }
    } catch {
      // Ignore malformed signature and continue checking remaining signers.
    }
  }

  if (validKeyIds.size < role.threshold) {
    throw new Error(
      `Insufficient valid signatures for ${roleName}: got ${validKeyIds.size}, required ${role.threshold}.`,
    );
  }
  return [...validKeyIds];
}

function assertValidRootShape(root, label) {
  if (!root || typeof root !== "object" || !root.signed || root.signed.type !== "root") {
    throw new Error(`Invalid ${label} metadata: expected type "root".`);
  }
  if (!Number.isInteger(root.signed.version) || root.signed.version < 1) {
    throw new Error(`Invalid ${label} version: ${String(root.signed.version)}.`);
  }
  if (!root.signed.keys || !root.signed.roles?.root || !root.signed.roles?.targets || !root.signed.roles?.timestamp) {
    throw new Error(`Incomplete ${label} metadata keys or roles.`);
  }
}

function verifyRootRotation(trustedRoot, rootChain, now) {
  assertValidRootShape(trustedRoot, "trusted root");
  verifyThresholdSignatures(
    trustedRoot,
    trustedRoot.signed.keys,
    trustedRoot.signed.roles.root,
    `trusted root v${trustedRoot.signed.version}`,
  );

  let current = trustedRoot;
  for (let i = 0; i < rootChain.length; i += 1) {
    const next = rootChain[i];
    assertValidRootShape(next, `root chain[${i}]`);

    if (i === 0 && next.signed.version === current.signed.version) {
      if (canonicalJson(next.signed) !== canonicalJson(current.signed)) {
        throw new Error(`Root equivocation detected at version ${current.signed.version}.`);
      }
      verifyThresholdSignatures(next, current.signed.keys, current.signed.roles.root, `root v${current.signed.version}`);
      current = next;
      continue;
    }

    if (next.signed.version <= current.signed.version) {
      throw new Error(
        `Root version rollback rejected: received v${next.signed.version}, current is v${current.signed.version}.`,
      );
    }
    if (next.signed.version !== current.signed.version + 1) {
      throw new Error(
        `Root version gap rejected: expected v${current.signed.version + 1}, got v${next.signed.version}.`,
      );
    }

    verifyThresholdSignatures(
      next,
      current.signed.keys,
      current.signed.roles.root,
      `root v${next.signed.version} (previous root threshold)`,
    );
    verifyThresholdSignatures(
      next,
      next.signed.keys,
      next.signed.roles.root,
      `root v${next.signed.version} (new root threshold)`,
    );
    current = next;
  }

  assertNotExpired(current.signed.expires, now, `root v${current.signed.version}`);
  return current;
}

function compareSemver(a, b) {
  const parse = (raw) => {
    const match = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(String(raw ?? "").trim());
    if (!match) {
      throw new Error(`Invalid semantic version "${raw}". Expected major.minor.patch.`);
    }
    return [Number(match[1]), Number(match[2]), Number(match[3])];
  };
  const [aMaj, aMin, aPat] = parse(a);
  const [bMaj, bMin, bPat] = parse(b);
  if (aMaj !== bMaj) return aMaj < bMaj ? -1 : 1;
  if (aMin !== bMin) return aMin < bMin ? -1 : 1;
  if (aPat !== bPat) return aPat < bPat ? -1 : 1;
  return 0;
}

function verifyMetadataBundle({
  trustedRoot,
  stagedRoot,
  rootChain,
  timestamp,
  targets,
  targetName,
  currentVersion,
  now,
  persistedState,
}) {
  const verifiedRoot = verifyRootRotation(trustedRoot, rootChain ?? [], now);
  if (
    stagedRoot &&
    (verifiedRoot.signed.version !== stagedRoot.signed?.version ||
      canonicalJson(verifiedRoot.signed) !== canonicalJson(stagedRoot.signed))
  ) {
    throw new Error(
      `Verified root v${verifiedRoot.signed.version} does not match staged root.json v${String(stagedRoot.signed?.version)}.`,
    );
  }

  if (!timestamp?.signed || timestamp.signed.type !== "timestamp") {
    throw new Error('Invalid timestamp metadata: expected type "timestamp".');
  }
  if (!Number.isInteger(timestamp.signed.version) || timestamp.signed.version < 1) {
    throw new Error(`Invalid timestamp version: ${String(timestamp.signed.version)}.`);
  }
  assertNotExpired(timestamp.signed.expires, now, "timestamp");
  verifyThresholdSignatures(
    timestamp,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.timestamp,
    "timestamp",
  );

  if (!targets?.signed || targets.signed.type !== "targets") {
    throw new Error('Invalid targets metadata: expected type "targets".');
  }
  if (!Number.isInteger(targets.signed.version) || targets.signed.version < 1) {
    throw new Error(`Invalid targets version: ${String(targets.signed.version)}.`);
  }
  assertNotExpired(targets.signed.expires, now, "targets");
  verifyThresholdSignatures(
    targets,
    verifiedRoot.signed.keys,
    verifiedRoot.signed.roles.targets,
    "targets",
  );

  if (targets.signed.version !== timestamp.signed.targetsVersion) {
    throw new Error(
      `Targets version mismatch: timestamp expects v${timestamp.signed.targetsVersion}, got v${targets.signed.version}.`,
    );
  }

  const actualTargetsSha256 = hashEnvelope(targets);
  if (actualTargetsSha256 !== timestamp.signed.targetsSha256.toLowerCase()) {
    throw new Error("Targets metadata SHA-256 does not match signed timestamp.");
  }

  const targetInfo = targets.signed.targets?.[targetName];
  if (!targetInfo || typeof targetInfo.path !== "string" || typeof targetInfo.sha256 !== "string") {
    throw new Error(`Target "${targetName}" not found in targets metadata.`);
  }
  if (compareSemver(targetInfo.version, currentVersion) < 0) {
    throw new Error(
      `Version downgrade rejected for "${targetName}": candidate ${targetInfo.version} < current ${currentVersion}.`,
    );
  }

  const prevTsVer =
    Number.isInteger(persistedState?.timestampVersion) && persistedState.timestampVersion >= 1
      ? persistedState.timestampVersion
      : null;
  const prevTgVer =
    Number.isInteger(persistedState?.targetsVersion) && persistedState.targetsVersion >= 1
      ? persistedState.targetsVersion
      : null;
  const prevSha = typeof persistedState?.sha256 === "string" ? persistedState.sha256.toLowerCase() : null;
  const sameBinary = prevSha !== null && targetInfo.sha256.toLowerCase() === prevSha;

  if (prevTsVer !== null && timestamp.signed.version < prevTsVer) {
    throw new Error(
      `Timestamp version rollback rejected: v${timestamp.signed.version} vs previous v${prevTsVer}.`,
    );
  }
  if (prevTsVer !== null && !sameBinary && timestamp.signed.version === prevTsVer && (prevTgVer === null || targets.signed.version <= prevTgVer)) {
    throw new Error(
      `Timestamp version replay rejected: v${timestamp.signed.version} vs previous v${prevTsVer}.`,
    );
  }
  if (timestamp.signed.version - (prevTsVer ?? 0) > MAX_METADATA_VERSION_JUMP) {
    throw new Error(
      `Timestamp version jump rejected: v${timestamp.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP}) from v${prevTsVer ?? 0}.`,
    );
  }
  if (prevTgVer !== null) {
    if (targets.signed.version < prevTgVer || (!sameBinary && targets.signed.version <= prevTgVer)) {
      throw new Error(
        `Targets version rollback/replay rejected: v${targets.signed.version} vs previous v${prevTgVer}.`,
      );
    }
  }
  if (targets.signed.version - (prevTgVer ?? 0) > MAX_METADATA_VERSION_JUMP) {
    throw new Error(
      `Targets version jump rejected: v${targets.signed.version} exceeds maximum step (+${MAX_METADATA_VERSION_JUMP}) from v${prevTgVer ?? 0}.`,
    );
  }

  return { verifiedRoot, targetInfo };
}

function verifyBinaryBytes(targetName, targetInfo, binaryBytes) {
  if (!Number.isInteger(targetInfo.size) || targetInfo.size < 0 || binaryBytes.byteLength !== targetInfo.size) {
    throw new Error(
      `Target byte size mismatch for "${targetName}": expected ${targetInfo.size}, got ${binaryBytes.byteLength}.`,
    );
  }
  const actualBinarySha256 = sha256Hex(binaryBytes);
  if (actualBinarySha256 !== targetInfo.sha256.toLowerCase()) {
    throw new Error(
      `Target SHA-256 mismatch for "${targetName}": expected ${targetInfo.sha256}, got ${actualBinarySha256}.`,
    );
  }
}

function validateSafeRelativePath(relPath) {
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

/**
 * Copy a staged file into the private root-owned work directory while rejecting symlinks
 * (via lstat + O_NOFOLLOW) to eliminate TOCTOU swaps by an unprivileged staging process.
 */
function copyStagedFileNoFollow(srcPath, destPath, maxBytes) {
  const lstat = fs.lstatSync(srcPath);
  if (lstat.isSymbolicLink() || !lstat.isFile()) {
    throw new Error(`Refusing non-regular or symlinked file in staging: "${srcPath}".`);
  }
  const openFlags =
    fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0) | (fs.constants.O_NONBLOCK ?? 0);
  const fd = fs.openSync(srcPath, openFlags);
  try {
    const fstat = fs.fstatSync(fd);
    if (!fstat.isFile()) {
      throw new Error(`Staged path is not a regular file: "${srcPath}".`);
    }
    if (fstat.size > maxBytes) {
      throw new Error(`Staged file "${srcPath}" exceeds maximum size (${maxBytes} bytes).`);
    }
    const buf = Buffer.allocUnsafe(fstat.size);
    let offset = 0;
    while (offset < fstat.size) {
      const read = fs.readSync(fd, buf, offset, fstat.size - offset, offset);
      if (read === 0) break;
      offset += read;
    }
    const data = offset === fstat.size ? buf : buf.subarray(0, offset);
    fs.writeFileSync(destPath, data, { mode: 0o600 });
    fs.chmodSync(destPath, 0o600);
    return data;
  } finally {
    fs.closeSync(fd);
  }
}

function writeBytesAtomic(destPath, data, mode) {
  const dir = path.dirname(destPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
  const tmpPath = path.join(dir, `.${path.basename(destPath)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  try {
    fs.writeFileSync(tmpPath, data, { mode });
    fs.chmodSync(tmpPath, mode);
    fs.renameSync(tmpPath, destPath);
  } finally {
    if (fs.existsSync(tmpPath)) {
      fs.rmSync(tmpPath, { force: true });
    }
  }
}

function resolveTrustedRoot(pinnedTrustPath, stateTrustPath) {
  if (!fs.existsSync(pinnedTrustPath)) {
    throw new Error(`Pinned trust anchor not found at "${pinnedTrustPath}".`);
  }
  const pinnedRoot = JSON.parse(fs.readFileSync(pinnedTrustPath, "utf8"));
  assertValidRootShape(pinnedRoot, "pinned trusted root");
  verifyThresholdSignatures(
    pinnedRoot,
    pinnedRoot.signed.keys,
    pinnedRoot.signed.roles.root,
    `pinned root v${pinnedRoot.signed.version}`,
  );

  if (fs.existsSync(stateTrustPath)) {
    const stateRoot = JSON.parse(fs.readFileSync(stateTrustPath, "utf8"));
    assertValidRootShape(stateRoot, "state trusted root");
    verifyThresholdSignatures(
      stateRoot,
      stateRoot.signed.keys,
      stateRoot.signed.roles.root,
      `state root v${stateRoot.signed.version}`,
    );
    if (stateRoot.signed.version > pinnedRoot.signed.version) {
      return stateRoot;
    }
  }
  return pinnedRoot;
}

function defaultHealthCheck(candidatePath) {
  const res = spawnSync(process.execPath, ["--check", candidatePath], {
    encoding: "utf8",
    timeout: 5000,
  });
  return res.status === 0;
}

function readLauncherState(statePath) {
  if (!fs.existsSync(statePath)) return {};
  try {
    const parsed = JSON.parse(fs.readFileSync(statePath, "utf8"));
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? parsed : {};
  } catch {
    return {};
  }
}

function recordFailedTargetSha(statePath, baseState, failedSha256, now) {
  const nextState = {
    ...baseState,
    failedTargetSha256: failedSha256.toLowerCase(),
    updatedAt: now.toISOString(),
  };
  writeBytesAtomic(statePath, Buffer.from(`${JSON.stringify(nextState, null, 2)}\n`, "utf8"), 0o600);
}

/**
 * Protected root-owned launcher verifier & promoter:
 * 1. Copies staged files into a private 0700 work directory (no symlinks / no TOCTOU).
 * 2. Verifies TUF 2-of-3 root rotation, timestamp, targets, anti-downgrade, SHA-256 & byte size.
 * 3. Persists verified root.json state, backs up active binary, and promotes atomically.
 * 4. Runs health check and rolls back to previous verified release (or logs recovery steps) on failure.
 */
export async function verifyAndPromoteFromStaging(opts = {}) {
  const stagingDir = path.resolve(opts.stagingDir ?? DEFAULT_STAGING_DIR);
  const launcherStateDir = path.resolve(opts.launcherStateDir ?? DEFAULT_LAUNCHER_STATE_DIR);
  const pinnedTrustPath = path.resolve(opts.pinnedTrustPath ?? DEFAULT_PINNED_TRUST_PATH);
  const stateTrustPath = path.resolve(opts.stateTrustPath ?? path.join(launcherStateDir, "trusted-root.json"));
  const activePath = path.resolve(opts.activePath ?? DEFAULT_ACTIVE_PATH);
  const backupPath = path.resolve(opts.backupPath ?? `${activePath}.prev`);
  const targetName = opts.targetName ?? path.basename(activePath);
  const now = opts.now ?? new Date();
  const healthCheck = opts.healthCheck ?? defaultHealthCheck;
  const stderr = opts.stderr ?? ((line) => process.stderr.write(`${line}\n`));

  fs.mkdirSync(launcherStateDir, { recursive: true, mode: 0o700 });
  fs.chmodSync(launcherStateDir, 0o700);

  const statePath = path.join(launcherStateDir, "state.json");
  const persistedState = readLauncherState(statePath);
  const currentVersion = opts.currentVersion ?? persistedState.currentVersion ?? "0.0.0";
  const trustedRoot = resolveTrustedRoot(pinnedTrustPath, stateTrustPath);

  const workDir = fs.mkdtempSync(path.join(launcherStateDir, "work-"));
  fs.chmodSync(workDir, 0o700);

  try {
    const stagedRootBytes = copyStagedFileNoFollow(
      path.join(stagingDir, "root.json"),
      path.join(workDir, "root.json"),
      MAX_METADATA_BYTES,
    );
    const stagedTimestampBytes = copyStagedFileNoFollow(
      path.join(stagingDir, "timestamp.json"),
      path.join(workDir, "timestamp.json"),
      MAX_METADATA_BYTES,
    );
    const stagedTargetsBytes = copyStagedFileNoFollow(
      path.join(stagingDir, "targets.json"),
      path.join(workDir, "targets.json"),
      MAX_METADATA_BYTES,
    );

    const stagedRoot = JSON.parse(stagedRootBytes.toString("utf8"));
    const timestamp = JSON.parse(stagedTimestampBytes.toString("utf8"));
    const targets = JSON.parse(stagedTargetsBytes.toString("utf8"));

    assertValidRootShape(stagedRoot, "staged root");
    const stagedRootVersion = stagedRoot.signed.version;
    if (!Number.isSafeInteger(stagedRootVersion) || stagedRootVersion < 1) {
      throw new Error(`Invalid staged root version: ${String(stagedRootVersion)}.`);
    }
    if (stagedRootVersion - trustedRoot.signed.version > MAX_ROOT_CHAIN_STEPS) {
      throw new Error(
        `Staged root rotation chain exceeds maximum allowed steps (${MAX_ROOT_CHAIN_STEPS}).`,
      );
    }

    let rootChain = [stagedRoot];
    const stagedChainPath = path.join(stagingDir, "root-chain.json");
    if (fs.existsSync(stagedChainPath)) {
      const chainBytes = copyStagedFileNoFollow(
        stagedChainPath,
        path.join(workDir, "root-chain.json"),
        MAX_METADATA_BYTES,
      );
      const parsedChain = JSON.parse(chainBytes.toString("utf8"));
      if (!Array.isArray(parsedChain) || parsedChain.length === 0) {
        throw new Error("Invalid root-chain.json in staging: expected a non-empty array.");
      }
      if (parsedChain.length > MAX_ROOT_CHAIN_STEPS) {
        throw new Error(
          `Staged root rotation chain exceeds maximum allowed steps (${MAX_ROOT_CHAIN_STEPS}).`,
        );
      }
      const tail = parsedChain[parsedChain.length - 1];
      if (!tail || typeof tail !== "object" || tail.signed?.version !== stagedRootVersion) {
        throw new Error(
          `Root rotation chain truncation/mismatch rejected: root-chain.json ends at v${String(tail?.signed?.version)}, expected root.json v${stagedRootVersion}.`,
        );
      }
      if (hashEnvelope(tail) !== hashEnvelope(stagedRoot)) {
        throw new Error("Root rotation chain mismatch: final entry of root-chain.json does not match staged root.json.");
      }
      if (stagedRootVersion <= trustedRoot.signed.version) {
        rootChain = [stagedRoot];
      } else {
        const relevant = parsedChain.filter(
          (entry) => Number.isInteger(entry?.signed?.version) && entry.signed.version > trustedRoot.signed.version,
        );
        if (relevant.length === 0) {
          throw new Error("Root rotation chain contains no steps advancing beyond trusted root.");
        }
        rootChain = relevant;
      }
    } else if (stagedRootVersion > trustedRoot.signed.version + 1) {
      const steps = [];
      for (let v = trustedRoot.signed.version + 1; v < stagedRootVersion; v += 1) {
        const stepFile = path.join(stagingDir, `${v}.root.json`);
        if (fs.existsSync(stepFile)) {
          const stepBytes = copyStagedFileNoFollow(
            stepFile,
            path.join(workDir, `${v}.root.json`),
            MAX_METADATA_BYTES,
          );
          steps.push(JSON.parse(stepBytes.toString("utf8")));
        }
      }
      steps.push(stagedRoot);
      rootChain = steps;
    }

    // Verify all TUF metadata signatures & monotonicity BEFORE resolving or reading the candidate binary.
    const { verifiedRoot, targetInfo } = verifyMetadataBundle({
      trustedRoot,
      stagedRoot,
      rootChain,
      timestamp,
      targets,
      targetName,
      currentVersion,
      now,
      persistedState,
    });

    const candidateSha256 = targetInfo.sha256.toLowerCase();
    if (
      !opts.force &&
      typeof persistedState.failedTargetSha256 === "string" &&
      persistedState.failedTargetSha256.toLowerCase() === candidateSha256
    ) {
      stderr(
        `[nooops-launcher] Skipping previously failed release ${targetName}@${targetInfo.version} (sha256=${candidateSha256}).`,
      );
      return {
        status: "skipped_failed_target",
        version: currentVersion,
        failedVersion: targetInfo.version,
        failedTargetSha256: candidateSha256,
        activePath,
        verifiedRoot,
      };
    }

    const safeRelPath = validateSafeRelativePath(targetInfo.path);
    if (path.basename(safeRelPath) !== safeRelPath) {
      throw new Error(`Subdirectory target paths are rejected in staging: "${targetInfo.path}".`);
    }
    const resolvedStageArtifact = path.join(stagingDir, safeRelPath);

    const candidateBytes = copyStagedFileNoFollow(
      resolvedStageArtifact,
      path.join(workDir, "candidate.bin"),
      MAX_BINARY_BYTES,
    );

    verifyBinaryBytes(targetName, targetInfo, candidateBytes);

    if (!fs.existsSync(stateTrustPath) || verifiedRoot.signed.version > trustedRoot.signed.version) {
      writeBytesAtomic(stateTrustPath, Buffer.from(`${JSON.stringify(verifiedRoot, null, 2)}\n`, "utf8"), 0o600);
    }

    if (
      !opts.force &&
      persistedState.currentVersion === targetInfo.version &&
      typeof persistedState.sha256 === "string" &&
      persistedState.sha256.toLowerCase() === candidateSha256 &&
      fs.existsSync(activePath) &&
      sha256Hex(fs.readFileSync(activePath)) === candidateSha256
    ) {
      stderr(`[nooops-launcher] ${targetName} ${targetInfo.version} is already up to date (${activePath}).`);
      return {
        status: "up_to_date",
        version: targetInfo.version,
        activePath,
        verifiedRoot,
      };
    }

    const hadPrevious = fs.existsSync(activePath);
    if (hadPrevious) {
      const prevBytes = fs.readFileSync(activePath);
      writeBytesAtomic(backupPath, prevBytes, 0o755);
    }

    writeBytesAtomic(activePath, candidateBytes, 0o755);

    let healthy = false;
    let healthError = "";
    try {
      healthy = Boolean(await healthCheck(activePath));
    } catch (err) {
      healthy = false;
      healthError = err instanceof Error ? err.message : String(err);
    }

    if (!healthy) {
      const reason = healthError || `Startup health check failed for ${targetName}@${targetInfo.version}`;
      if (hadPrevious && fs.existsSync(backupPath)) {
        const backupBytes = fs.readFileSync(backupPath);
        writeBytesAtomic(activePath, backupBytes, 0o755);
        recordFailedTargetSha(statePath, persistedState, candidateSha256, now);
        stderr(
          `[nooops-launcher] Health check failed for ${targetInfo.version}; rolled back to ${currentVersion} (${backupPath}).`,
        );
        return {
          status: "rolled_back",
          activePath,
          backupPath,
          restoredVersion: currentVersion,
          failedVersion: targetInfo.version,
          failedTargetSha256: candidateSha256,
          reason,
        };
      }

      if (fs.existsSync(activePath)) {
        fs.rmSync(activePath, { force: true });
      }
      recordFailedTargetSha(statePath, persistedState, candidateSha256, now);
      const recoverySteps = [
        `1. Verify pinned trust root at ${pinnedTrustPath}`,
        `2. Re-stage a healthy signed release into ${stagingDir} or re-run sudo ./daemon/install.sh`,
        `3. Re-run: sudo node /usr/local/lib/nooops/launcher.mjs --promote`,
      ];
      stderr(`[nooops-launcher] CRITICAL: ${reason}. No previous safe release exists.`);
      for (const step of recoverySteps) {
        stderr(`[nooops-launcher] Recovery: ${step}`);
      }
      return {
        status: "no_safe_release",
        activePath,
        failedVersion: targetInfo.version,
        failedTargetSha256: candidateSha256,
        reason,
        recoverySteps,
      };
    }

    writeBytesAtomic(
      statePath,
      Buffer.from(
        `${JSON.stringify(
          {
            currentVersion: targetInfo.version,
            lastGoodVersion: targetInfo.version,
            targetName,
            sha256: candidateSha256,
            timestampVersion: timestamp.signed.version,
            targetsVersion: targets.signed.version,
            updatedAt: now.toISOString(),
          },
          null,
          2,
        )}\n`,
        "utf8",
      ),
      0o600,
    );

    stderr(`[nooops-launcher] Promoted ${targetName} ${currentVersion} -> ${targetInfo.version} (${activePath}).`);
    return {
      status: "promoted",
      version: targetInfo.version,
      previousVersion: currentVersion,
      sha256: candidateSha256,
      activePath,
      backupPath: hadPrevious ? backupPath : null,
      verifiedRoot,
    };
  } finally {
    if (fs.existsSync(workDir)) {
      fs.rmSync(workDir, { recursive: true, force: true });
    }
  }
}

export async function runPromotion(opts = {}) {
  const restartService =
    opts.restartService !== undefined ? validateServiceUnitName(opts.restartService) : undefined;
  const execRestart = opts.execRestart ?? defaultExecRestart;
  const stderr = opts.stderr ?? ((line) => process.stderr.write(`${line}\n`));
  const launcherStateDir = path.resolve(opts.launcherStateDir ?? DEFAULT_LAUNCHER_STATE_DIR);
  const statePath = path.join(launcherStateDir, "state.json");
  const prePromoteState = readLauncherState(statePath);
  const now = opts.now ?? new Date();
  const daemonSocketPath = opts.daemonSocketPath ?? DEFAULT_DAEMON_SOCKET_PATH;
  const probeTimeoutMs = opts.healthProbeTimeoutMs ?? DEFAULT_POST_RESTART_PROBE_TIMEOUT_MS;

  const result = await verifyAndPromoteFromStaging(opts);
  if (restartService && result.status === "promoted") {
    let postRestartOk = false;
    let postRestartReason = "";
    try {
      await execRestart(restartService);
      stderr(`[nooops-launcher] Requested restart via systemctl try-restart ${restartService}.`);

      const shouldProbe =
        typeof opts.probeDaemonHealth === "function" ||
        fs.existsSync(daemonSocketPath) ||
        (typeof opts.isServiceActive === "function"
          ? Boolean(await opts.isServiceActive(restartService))
          : !opts.execRestart && defaultIsServiceActive(restartService));

      if (shouldProbe) {
        const probeFn = opts.probeDaemonHealth ?? defaultProbeDaemonHealth;
        const healthy = await probeFn(daemonSocketPath, probeTimeoutMs);
        if (!healthy) {
          throw new Error(`Daemon health probe returned unhealthy on ${daemonSocketPath}`);
        }
      }
      postRestartOk = true;
    } catch (err) {
      postRestartOk = false;
      postRestartReason = err instanceof Error ? err.message : String(err);
    }

    if (!postRestartOk) {
      const reason = postRestartReason || `Post-restart health check failed for ${restartService}`;
      if (result.backupPath && fs.existsSync(result.backupPath)) {
        const backupBytes = fs.readFileSync(result.backupPath);
        writeBytesAtomic(result.activePath, backupBytes, 0o755);
        const restoredState = {
          ...prePromoteState,
          currentVersion: prePromoteState.currentVersion ?? result.previousVersion,
          lastGoodVersion: prePromoteState.lastGoodVersion ?? result.previousVersion,
          failedTargetSha256: result.sha256,
          updatedAt: now.toISOString(),
        };
        writeBytesAtomic(statePath, Buffer.from(`${JSON.stringify(restoredState, null, 2)}\n`, "utf8"), 0o600);
        try {
          await execRestart(restartService);
        } catch (restartErr) {
          stderr(
            `[nooops-launcher] Warning: rollback restart of ${restartService} reported: ${restartErr instanceof Error ? restartErr.message : String(restartErr)}`,
          );
        }
        stderr(
          `[nooops-launcher] Post-restart check failed for ${result.version} (${reason}); rolled back to ${result.previousVersion} (${result.backupPath}).`,
        );
        return {
          status: "rolled_back",
          activePath: result.activePath,
          backupPath: result.backupPath,
          restoredVersion: result.previousVersion,
          failedVersion: result.version,
          failedTargetSha256: result.sha256,
          reason,
        };
      }
      throw new Error(reason);
    }
  }
  return result;
}

async function main() {
  const args = process.argv.slice(2);
  const getFlag = (name) => {
    const idx = args.indexOf(name);
    return idx === -1 ? undefined : args[idx + 1];
  };
  const hasRestartFlag = args.includes("--restart-service");
  const restartService = hasRestartFlag ? (getFlag("--restart-service") ?? "") : undefined;

  const result = await runPromotion({
    stagingDir: getFlag("--staging-dir"),
    launcherStateDir: getFlag("--state-dir"),
    pinnedTrustPath: getFlag("--trusted-root"),
    activePath: getFlag("--active-path"),
    targetName: getFlag("--target-name"),
    daemonSocketPath: getFlag("--socket-path"),
    restartService,
  });

  if (result.status === "no_safe_release" || result.status === "rolled_back") {
    process.exit(1);
  }
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    process.stderr.write(
      `[nooops-launcher] Verification/promotion rejected: ${err instanceof Error ? err.message : String(err)}\n`,
    );
    process.exit(1);
  });
}
