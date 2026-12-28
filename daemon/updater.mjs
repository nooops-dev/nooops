#!/usr/bin/env node
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { pathToFileURL } from "node:url";

const DEFAULT_RELEASE_ORIGIN = "https://nooops.dev";
const DEFAULT_STAGING_DIR = "/var/lib/nooops-staging";
const DEFAULT_UPDATER_CONFIG_PATH = "/etc/nooops/updater.json";
const DEFAULT_TARGET_NAME = "nooopsd.mjs";
const DEFAULT_TIMEOUT_MS = 10000;
const MAX_METADATA_BYTES = 1024 * 1024;
const MAX_BINARY_BYTES = 64 * 1024 * 1024;

function isLoopbackHost(hostname) {
  const host = String(hostname).toLowerCase();
  return host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
}

export function normalizePinnedOrigin(rawOrigin, allowHttpLoopback = false) {
  const trimmed = String(rawOrigin ?? "").trim();
  if (!trimmed) {
    throw new Error("Pinned release origin cannot be empty.");
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid pinned release origin: "${rawOrigin}".`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Pinned release origin must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Pinned release origin must not contain query parameters or fragments.");
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (cleanPath !== "") {
    throw new Error(`Pinned release origin must not contain a path: "${rawOrigin}".`);
  }
  const allowedHttp = allowHttpLoopback && parsed.protocol === "http:" && isLoopbackHost(parsed.hostname);
  if (parsed.protocol !== "https:" && !allowedHttp) {
    throw new Error(`Insecure release origin "${rawOrigin}". HTTPS is required.`);
  }
  return parsed.origin;
}

function normalizeBasePath(rawBasePath) {
  if (!rawBasePath) return "";
  const cleaned = String(rawBasePath).trim().replace(/^\/+|\/+$/g, "");
  if (!cleaned) return "";
  const segments = cleaned.split("/");
  for (const seg of segments) {
    if (!seg || seg === "." || seg === ".." || !/^[a-zA-Z0-9._-]+$/.test(seg)) {
      throw new Error(`Invalid release basePath segment "${seg}".`);
    }
  }
  return `/${segments.join("/")}`;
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

function writeFileAtomic(destPath, data, mode = 0o644) {
  const dir = path.dirname(destPath);
  fs.mkdirSync(dir, { recursive: true, mode: 0o755 });
  if (fs.existsSync(destPath) && fs.lstatSync(destPath).isSymbolicLink()) {
    throw new Error(`Refusing to overwrite symlink in staging: ${destPath}`);
  }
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

async function fetchBounded(url, timeoutMs, fetchImpl, maxBytes) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    let res;
    try {
      res = await fetchImpl(url, {
        method: "GET",
        redirect: "error",
        signal: controller.signal,
      });
    } catch (err) {
      const msg = err instanceof Error
        ? `${err.message} ${err.cause instanceof Error ? err.cause.message : ""}`.toLowerCase()
        : "";
      if (msg.includes("redirect")) {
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
        throw new Error(`Response from ${url} exceeds max size (${maxBytes} bytes).`);
      }
    }
    if (res.body && typeof res.body.getReader === "function") {
      const reader = res.body.getReader();
      const chunks = [];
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
            throw new Error(`Response from ${url} exceeds max size (${maxBytes} bytes).`);
          }
          chunks.push(value);
        }
      } finally {
        reader.releaseLock();
      }
      const bytes = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        bytes.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return { status: res.status, bytes };
    }
    const bytes = new Uint8Array(await res.arrayBuffer());
    if (bytes.byteLength > maxBytes) {
      throw new Error(`Response from ${url} exceeds max size (${maxBytes} bytes).`);
    }
    return { status: res.status, bytes };
  } finally {
    clearTimeout(timer);
  }
}

function loadUpdaterConfig(configPath) {
  if (!configPath || !fs.existsSync(configPath)) return {};
  try {
    return JSON.parse(fs.readFileSync(configPath, "utf8"));
  } catch {
    return {};
  }
}

/**
 * Unprivileged release fetcher: downloads TUF metadata and candidate artifact
 * from a pinned HTTPS origin (redirect: "error") into stagingDir only.
 */
export async function stageReleaseFromOrigin(opts = {}) {
  const config = loadUpdaterConfig(opts.configPath ?? process.env.NOOOPS_UPDATER_CONFIG ?? DEFAULT_UPDATER_CONFIG_PATH);
  const origin = normalizePinnedOrigin(
    opts.releaseOrigin ?? process.env.NOOOPS_RELEASE_ORIGIN ?? config.releaseOrigin ?? DEFAULT_RELEASE_ORIGIN,
    opts.allowHttpLoopback ?? false,
  );
  const basePath = normalizeBasePath(opts.basePath ?? config.basePath);
  const baseUrl = `${origin}${basePath}`;
  const stagingDir = path.resolve(opts.stagingDir ?? process.env.NOOOPS_STAGING_DIR ?? config.stagingDir ?? DEFAULT_STAGING_DIR);
  const targetName = validateSafeRelativePath(opts.targetName ?? process.env.NOOOPS_TARGET_NAME ?? config.targetName ?? DEFAULT_TARGET_NAME);
  const timeoutMs = opts.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  const fetchImpl = opts.fetchImpl ?? fetch;

  fs.mkdirSync(stagingDir, { recursive: true, mode: 0o755 });

  const [rootRes, tsRes, targetsRes, chainRes] = await Promise.all([
    fetchBounded(`${baseUrl}/root.json`, timeoutMs, fetchImpl, MAX_METADATA_BYTES),
    fetchBounded(`${baseUrl}/timestamp.json`, timeoutMs, fetchImpl, MAX_METADATA_BYTES),
    fetchBounded(`${baseUrl}/targets.json`, timeoutMs, fetchImpl, MAX_METADATA_BYTES),
    fetchBounded(`${baseUrl}/root-chain.json`, timeoutMs, fetchImpl, MAX_METADATA_BYTES),
  ]);

  if (rootRes.status === 404) throw new Error(`Missing root.json at ${baseUrl}`);
  if (tsRes.status === 404) throw new Error(`Missing timestamp.json at ${baseUrl}`);
  if (targetsRes.status === 404) throw new Error(`Missing targets.json at ${baseUrl}`);

  const targetsJson = JSON.parse(Buffer.from(targetsRes.bytes).toString("utf8"));
  const targetInfo = targetsJson?.signed?.targets?.[targetName];
  if (!targetInfo || typeof targetInfo.path !== "string") {
    throw new Error(`Target "${targetName}" missing in staged targets.json.`);
  }

  const safeTargetRelPath = validateSafeRelativePath(targetInfo.path);
  const artifactRes = await fetchBounded(
    `${baseUrl}/${safeTargetRelPath}`,
    timeoutMs,
    fetchImpl,
    MAX_BINARY_BYTES,
  );
  if (artifactRes.status === 404) {
    throw new Error(`Missing artifact "${safeTargetRelPath}" at ${baseUrl}`);
  }

  writeFileAtomic(path.join(stagingDir, "root.json"), rootRes.bytes, 0o644);
  const chainPath = path.join(stagingDir, "root-chain.json");
  if (chainRes.status === 200) {
    writeFileAtomic(chainPath, chainRes.bytes, 0o644);
  } else if (chainRes.status === 404) {
    fs.rmSync(chainPath, { force: true });
  }
  writeFileAtomic(path.join(stagingDir, "targets.json"), targetsRes.bytes, 0o644);
  const artifactDest = path.join(stagingDir, path.basename(safeTargetRelPath));
  writeFileAtomic(artifactDest, artifactRes.bytes, 0o644);
  // Write timestamp.json LAST because nooops-promote.path triggers on PathChanged=timestamp.json.
  writeFileAtomic(path.join(stagingDir, "timestamp.json"), tsRes.bytes, 0o644);

  return {
    stagingDir,
    targetName,
    artifactPath: artifactDest,
    bytesDownloaded: artifactRes.bytes.byteLength,
  };
}

async function main() {
  const result = await stageReleaseFromOrigin();
  process.stderr.write(
    `[nooops-updater] Staged ${result.targetName} (${result.bytesDownloaded} bytes) in ${result.stagingDir}\n`,
  );
}

const isEntrypoint = process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href;
if (isEntrypoint) {
  main().catch((err) => {
    process.stderr.write(`[nooops-updater] Staging failed: ${err instanceof Error ? err.message : String(err)}\n`);
    process.exit(1);
  });
}
