#!/usr/bin/env node
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as net from "node:net";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const CRED_FILE_FORMAT = "nooopsd-cred-v1";
const CRED_FILE_FORMAT_V2 = "nooopsd-cred-v2";
const CRED_AAD = Buffer.from("nooopsd-cred-v1", "utf8");
const STRICT_URL_HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$/i;
const DEFAULT_SOCKET_PATH = "/run/nooops/nooopsd.sock";
const DEFAULT_STATE_DIR = "/var/lib/nooops";
const DEFAULT_CONFIG_PATH = "/etc/nooops/config.json";
const DEFAULT_ADMIN_TOKEN_PATH = "/etc/nooops/admin.token";
const MAX_RPC_LINE_BYTES = 1024 * 1024;
const MAX_PROXY_BODY_BYTES = 16 * 1024 * 1024;
const MAX_UPSTREAM_RESP_BYTES = 16 * 1024 * 1024;
const MAX_LOCAL_TOKENS = 1024;
const DEFAULT_MAX_RPC_QUEUE_DEPTH = 32;
const DEFAULT_MAX_RPC_CONNECTIONS = 64;
const PROXY_FETCH_TIMEOUT_MS = 70_000;
const CALL_FETCH_TIMEOUT_MS = 65_000;
const DIRECT_FETCH_TIMEOUT_MS = 30_000;
const DISCONNECT_FETCH_TIMEOUT_MS = 10_000;
const ALLOWED_METHODS = new Set(["GET", "POST", "PUT", "PATCH", "DELETE", "HEAD", "OPTIONS"]);
const SAFE_SEGMENT_RE = /^[a-zA-Z0-9._-]+$/;
const IDENTIFY_NONCE_RE = /^[0-9a-f]{32,128}$/;
const ADMIN_AUTH_ERROR =
  "Re-pairing or disconnecting an active nooopsd requires root authorization (/etc/nooops/admin.token); run with sudo.";

export function normalizeTrustedServerUrl(raw) {
  const trimmed = String(raw ?? "").trim();
  if (!trimmed) throw new Error("Server URL cannot be empty.");
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid server URL: "${raw}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Server URL must not contain query parameters or fragments.");
  }
  const host = parsed.hostname.toLowerCase();
  if (!STRICT_URL_HOST_RE.test(host)) {
    throw new Error(`Invalid server URL hostname: "${raw}"`);
  }
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(`Insecure server URL "${raw}". HTTPS is required (except for localhost).`);
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (cleanPath && cleanPath !== "") {
    throw new Error(`Server URL must be an origin without a path: "${raw}"`);
  }
  return parsed.origin;
}

function validateScope(scope) {
  const trimmed = String(scope ?? "").trim();
  const parts = trimmed.split("/");
  if (parts.length < 2 || parts.length > 3 || parts.some((p) => !p)) {
    throw new Error(`Invalid scope "${scope}". Expected owner/repo or owner/repo/env.`);
  }
  for (const part of parts) {
    if (part === "." || part === ".." || !SAFE_SEGMENT_RE.test(part)) {
      throw new Error(`Invalid scope segment "${part}".`);
    }
  }
  return parts;
}

export function daemonPermitsScope(grantedScopes, requestedScope) {
  const [reqOrg, reqRepo, reqEnv] = validateScope(requestedScope);
  if (!Array.isArray(grantedScopes) || grantedScopes.length === 0) {
    return false;
  }
  const org = reqOrg.toLowerCase();
  const repo = reqRepo.toLowerCase();
  const env = reqEnv ? reqEnv.toLowerCase() : null;
  const fullRequested = env ? `${org}/${repo}/${env}` : `${org}/${repo}`;

  for (const rawGrant of grantedScopes) {
    const grant = String(rawGrant ?? "").trim().toLowerCase();
    if (!grant) continue;
    if (grant === "*" || grant === fullRequested) return true;
    if (grant === org || grant === `${org}/*`) return true;
    if (grant === `${org}/${repo}`) return true;
    if (env !== null && grant === `${org}/${repo}/*`) return true;
  }
  return false;
}

export function buildCallUrl(serverUrl, scope, service, reqPath) {
  const base = normalizeTrustedServerUrl(serverUrl);
  const [owner, repo, env] = validateScope(scope);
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
  const targetUrl = `${base}${expectedPrefix}${cleanPath}`;
  let parsed;
  try {
    parsed = new URL(targetUrl);
  } catch {
    throw new Error(`Invalid target URL derived from path "${reqPath}".`);
  }
  if (parsed.origin !== base) {
    throw new Error(`Target URL origin mismatch for request path "${reqPath}".`);
  }
  if (parsed.pathname !== expectedPrefix && !parsed.pathname.startsWith(`${expectedPrefix}/`)) {
    throw new Error(`Target URL escaped expected scope prefix for request path "${reqPath}".`);
  }
  return targetUrl;
}

function redactSecret(text, secret) {
  if (!secret) return text;
  return String(text).split(secret).join("[REDACTED]");
}

function verifyAdminToken(expectedToken, providedToken) {
  if (typeof expectedToken !== "string" || !expectedToken) return false;
  if (typeof providedToken !== "string" || !providedToken.trim()) return false;
  const a = crypto.createHash("sha256").update(expectedToken, "utf8").digest();
  const b = crypto.createHash("sha256").update(providedToken.trim(), "utf8").digest();
  return crypto.timingSafeEqual(a, b);
}

async function readBoundedResponseBytes(resp, maxBytes = MAX_UPSTREAM_RESP_BYTES) {
  const respLenHeader = resp.headers?.get?.("content-length");
  if (respLenHeader) {
    const declaredRespLen = Number(respLenHeader);
    if (Number.isFinite(declaredRespLen) && declaredRespLen > maxBytes) {
      if (resp.body && typeof resp.body.cancel === "function") {
        await resp.body.cancel().catch(() => {});
      }
      throw new Error("Upstream response exceeds maximum allowed size.");
    }
  }
  if (resp.body && typeof resp.body.getReader === "function") {
    const reader = resp.body.getReader();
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
          throw new Error("Upstream response exceeds maximum allowed size.");
        }
        chunks.push(Buffer.from(value));
      }
    } finally {
      reader.releaseLock();
    }
    return Buffer.concat(chunks, totalBytes);
  }
  const buf = Buffer.from(await resp.arrayBuffer());
  if (buf.byteLength > maxBytes) {
    throw new Error("Upstream response exceeds maximum allowed size.");
  }
  return buf;
}

async function readBoundedResponseText(resp, maxBytes = MAX_UPSTREAM_RESP_BYTES) {
  const buf = await readBoundedResponseBytes(resp, maxBytes);
  return buf.toString("utf8");
}

function loadConfig(configPath) {
  if (!configPath || !fs.existsSync(configPath)) return {};
  try {
    return JSON.parse(fs.readFileSync(configPath, "utf8"));
  } catch {
    return {};
  }
}

function resolveMasterKey(explicitPath) {
  const credDir = process.env.CREDENTIALS_DIRECTORY;
  const candidates = [
    explicitPath,
    process.env.NOOOPS_MASTER_KEY_FILE,
    credDir ? path.join(credDir, "nooops-master-key") : null,
  ].filter(Boolean);

  for (const p of candidates) {
    if (fs.existsSync(p)) {
      const buf = fs.readFileSync(p);
      if (buf.length !== 32) {
        throw new Error(`Master key at ${p} must be exactly 32 bytes (got ${buf.length}).`);
      }
      return buf;
    }
  }
  throw new Error("nooops-master-key credential not found in CREDENTIALS_DIRECTORY or NOOOPS_MASTER_KEY_FILE.");
}

function resolveAdminToken(opts, cfg, useSystemDefaults) {
  if (opts.adminToken !== undefined) {
    const trimmed = opts.adminToken === null ? "" : String(opts.adminToken).trim();
    return trimmed || null;
  }
  const credDir = opts.credentialsDirectory ?? process.env.CREDENTIALS_DIRECTORY;
  const candidates = [
    opts.adminTokenFile,
    process.env.NOOOPS_ADMIN_TOKEN_FILE,
    credDir ? path.join(credDir, "nooops-admin-token") : null,
    cfg?.adminTokenPath,
    useSystemDefaults ? DEFAULT_ADMIN_TOKEN_PATH : null,
  ].filter(Boolean);

  for (const candidate of candidates) {
    try {
      if (!fs.existsSync(candidate)) continue;
      const st = fs.lstatSync(candidate);
      if (st.isSymbolicLink() || !st.isFile()) continue;
      const raw = fs.readFileSync(candidate, "utf8").trim();
      if (raw) return raw;
    } catch {
      continue;
    }
  }
  return null;
}

function resolveIdentityKeypair(opts, stateDir) {
  let rawPem = null;
  if (typeof opts.identityKeyPem === "string" && opts.identityKeyPem.trim()) {
    rawPem = opts.identityKeyPem;
  } else {
    const credDir = opts.credentialsDirectory ?? process.env.CREDENTIALS_DIRECTORY;
    const candidates = [
      opts.identityKeyFile,
      process.env.NOOOPS_DAEMON_ID_KEY_FILE,
      credDir ? path.join(credDir, "nooops-daemon-id-key") : null,
      path.join(stateDir, "daemon-id.key"),
    ].filter(Boolean);
    for (const candidate of candidates) {
      try {
        if (!candidate || !fs.existsSync(candidate)) continue;
        const flags = fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW || 0);
        const fd = fs.openSync(candidate, flags);
        try {
          const st = fs.fstatSync(fd);
          if (st.isFile() && st.size > 0 && st.size <= 16384) {
            rawPem = fs.readFileSync(fd, "utf8");
            break;
          }
        } finally {
          fs.closeSync(fd);
        }
      } catch {
        continue;
      }
    }
  }
  if (!rawPem) return { privateKey: null, publicKeyPem: null };
  const privateKey = crypto.createPrivateKey(rawPem);
  if (privateKey.asymmetricKeyType !== "ed25519") {
    throw new Error("Daemon identity key must be an Ed25519 private key.");
  }
  const publicKeyPem = crypto
    .createPublicKey(privateKey)
    .export({ type: "spki", format: "pem" })
    .toString();
  return { privateKey, publicKeyPem };
}

function credAadV2(cfg) {
  const hasBinding = cfg && (cfg.allowedUid !== undefined || (typeof cfg.allowedUser === "string" && cfg.allowedUser.length > 0));
  if (!hasBinding) return null;
  const uidPart = cfg.allowedUid !== undefined ? String(cfg.allowedUid) : "";
  const userPart = typeof cfg.allowedUser === "string" ? cfg.allowedUser : "";
  return Buffer.from(`nooopsd-cred-v2|uid:${uidPart}|user:${userPart}`, "utf8");
}

function encryptCredentials(masterKey, payload, cfg = null) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", masterKey, iv);
  const boundAad = credAadV2(cfg);
  cipher.setAAD(boundAad ?? CRED_AAD);
  const sealedPayload = boundAad && cfg?.allowedUid !== undefined
    ? { ...payload, boundUid: Number(cfg.allowedUid) }
    : payload;
  const pt = Buffer.from(JSON.stringify(sealedPayload), "utf8");
  const ct = Buffer.concat([cipher.update(pt), cipher.final()]);
  const tag = cipher.getAuthTag();
  return {
    format: boundAad ? CRED_FILE_FORMAT_V2 : CRED_FILE_FORMAT,
    alg: "aes-256-gcm",
    iv_b64: iv.toString("base64"),
    tag_b64: tag.toString("base64"),
    ciphertext_b64: ct.toString("base64"),
  };
}

function decryptCredentials(masterKey, envelope, cfg = null) {
  if (!envelope || envelope.alg !== "aes-256-gcm") {
    throw new Error("Unsupported encrypted daemon credentials format.");
  }
  if (envelope.format !== CRED_FILE_FORMAT && envelope.format !== CRED_FILE_FORMAT_V2) {
    throw new Error("Unsupported encrypted daemon credentials format.");
  }
  const iv = Buffer.from(envelope.iv_b64, "base64");
  const tag = Buffer.from(envelope.tag_b64, "base64");
  const ct = Buffer.from(envelope.ciphertext_b64, "base64");
  const decipher = crypto.createDecipheriv("aes-256-gcm", masterKey, iv);
  if (envelope.format === CRED_FILE_FORMAT_V2) {
    const boundAad = credAadV2(cfg);
    if (!boundAad) {
      throw new Error("Daemon credential binding mismatch.");
    }
    decipher.setAAD(boundAad);
  } else {
    decipher.setAAD(CRED_AAD);
  }
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(ct), decipher.final()]).toString("utf8");
  const parsed = JSON.parse(pt);
  if (
    parsed.version !== 1 ||
    typeof parsed.serverUrl !== "string" ||
    typeof parsed.deviceId !== "string" ||
    typeof parsed.deviceToken !== "string" ||
    !parsed.deviceToken
  ) {
    throw new Error("Decrypted daemon credential payload is malformed.");
  }
  if (
    parsed.boundUid !== undefined &&
    cfg?.allowedUid !== undefined &&
    Number(parsed.boundUid) !== Number(cfg.allowedUid)
  ) {
    throw new Error("Daemon credential UID binding mismatch.");
  }
  parsed.serverUrl = normalizeTrustedServerUrl(parsed.serverUrl);
  parsed.scopes = Array.isArray(parsed.scopes) ? parsed.scopes.map(String) : [];
  return parsed;
}

function extractScopeFromProxyUrl(reqUrl) {
  const parsed = new URL(reqUrl || "/", "http://127.0.0.1");
  const segs = parsed.pathname.split("/").filter(Boolean);
  // /s/<owner>/<repo>/env/<env>/... OR /s/<owner>/<repo>/...
  if (segs[0] !== "s" || segs.length < 4) return null;
  if (segs[3] === "env") {
    if (segs.length < 6) return null;
    return `${segs[1]}/${segs[2]}/${segs[4]}`;
  }
  return `${segs[1]}/${segs[2]}`;
}

export async function createNooopsDaemon(opts = {}) {
  const useSystemDefaults = Boolean(
    opts.configPath !== undefined ||
      process.env.NOOOPS_CONFIG_PATH ||
      (opts.stateDir === undefined && opts.socketPath === undefined),
  );
  const cfgPath =
    opts.configPath ?? process.env.NOOOPS_CONFIG_PATH ?? (useSystemDefaults ? DEFAULT_CONFIG_PATH : null);
  const cfg = loadConfig(cfgPath);

  const stateDir = opts.stateDir ?? process.env.NOOOPS_STATE_DIR ?? cfg.stateDir ?? DEFAULT_STATE_DIR;
  const socketPath = opts.socketPath ?? process.env.NOOOPS_SOCKET_PATH ?? cfg.socketPath ?? DEFAULT_SOCKET_PATH;
  const protectionMode =
    opts.protectionMode ?? process.env.NOOOPS_PROTECTION_MODE ?? cfg.protectionMode ?? "systemd-host-key";
  const fetchImpl = opts.fetchImpl ?? fetch;
  const masterKey = opts.masterKey ?? resolveMasterKey(opts.masterKeyFile);
  const credPath = path.join(stateDir, "credentials.enc");

  const adminToken = resolveAdminToken(opts, cfg, useSystemDefaults);
  const rawAllowedUrls = opts.allowedServerUrls ?? cfg.allowedServerUrls;
  const allowedServerUrlSet =
    Array.isArray(rawAllowedUrls) && rawAllowedUrls.length > 0
      ? new Set(rawAllowedUrls.map((u) => normalizeTrustedServerUrl(u)))
      : null;

  const allowDirectMode =
    opts.allowDirectMode !== undefined ? opts.allowDirectMode === true : cfg.allowDirectMode === true;

  const maxLocalTokens = opts.maxLocalTokens ?? MAX_LOCAL_TOKENS;
  const maxRpcQueueDepth = opts.maxRpcQueueDepth ?? DEFAULT_MAX_RPC_QUEUE_DEPTH;
  const maxRpcConnections = opts.maxRpcConnections ?? DEFAULT_MAX_RPC_CONNECTIONS;
  const callTimeoutMs = opts.callFetchTimeoutMs ?? CALL_FETCH_TIMEOUT_MS;
  const directTimeoutMs = opts.directFetchTimeoutMs ?? DIRECT_FETCH_TIMEOUT_MS;
  const disconnectTimeoutMs = opts.disconnectFetchTimeoutMs ?? DISCONNECT_FETCH_TIMEOUT_MS;

  fs.mkdirSync(stateDir, { recursive: true, mode: 0o700 });
  const { privateKey: identityPrivateKey, publicKeyPem: identityPublicKeyPem } = resolveIdentityKeypair(
    opts,
    stateDir,
  );

  /** In-memory short-lived local tokens for `nooops env` -> loopback proxy. */
  const localTokens = new Map();

  // Only the service manager provisions these credentials when allowDirectMode is explicitly enabled.
  const directory = opts.credentialsDirectory ?? process.env.CREDENTIALS_DIRECTORY;
  const providers = new Map([
    ["openai", ["https://api.openai.com", ["/v1/chat/completions", "/v1/responses", "/v1/embeddings"]]],
    ["anthropic", ["https://api.anthropic.com", ["/v1/messages"]]],
    ["deepseek", ["https://api.deepseek.com", ["/chat/completions", "/v1/chat/completions"]]],
  ]);
  const localKeys = new Map();
  if (allowDirectMode && directory) {
    const file = path.join(directory, "nooops-local");
    if (fs.existsSync(file)) {
      let records;
      try {
        records = JSON.parse(fs.readFileSync(file, "utf8"));
      } catch {
        throw new Error("Cannot read local credentials.");
      }
      for (const { scope, service, key } of records) {
        if (
          validateScope(scope).join("/") !== scope ||
          !providers.has(service) ||
          typeof key !== "string" ||
          !/^[!-~]+$/.test(key) ||
          localKeys.has(scope + ":" + service)
        ) {
          throw new Error("Invalid or duplicate local credential.");
        }
        localKeys.set(scope + ":" + service, key);
      }
    }
  }

  function assertDirectModeEnabled() {
    if (!allowDirectMode) {
      throw new Error(
        'Direct local provider mode is disabled. Set "allowDirectMode": true in /etc/nooops/config.json to enable.',
      );
    }
  }

  function localKey(scope, service) {
    assertDirectModeEnabled();
    validateScope(scope);
    const key = localKeys.get(scope + ":" + service);
    if (!key || !providers.has(service)) throw new Error("No local credential for this scope and service.");
    return key;
  }

  async function direct({ scope, service, method, path: route, body }) {
    assertDirectModeEnabled();
    const key = localKey(scope, service);
    const [origin, routes] = providers.get(service);
    if (method !== "POST" || !routes.includes(route)) throw new Error("Local route denied.");
    const headers = new Headers({ "content-type": "application/json" });
    if (service === "anthropic") {
      headers.set("x-api-key", key);
      headers.set("anthropic-version", "2023-06-01");
    } else {
      headers.set("authorization", "Bearer " + key);
    }
    try {
      const response = await fetchImpl(origin + route, {
        method,
        headers,
        body,
        redirect: "manual",
        signal: AbortSignal.timeout(directTimeoutMs),
      });
      if (response.status >= 300 && response.status < 400) throw new Error("Redirect rejected.");
      const type = response.headers.get("content-type")?.startsWith("text/event-stream")
        ? "text/event-stream"
        : "application/json";
      const text = await readBoundedResponseText(response, MAX_UPSTREAM_RESP_BYTES);
      return {
        status: response.status,
        statusText: "",
        location: null,
        type,
        body: redactSecret(text, key),
      };
    } catch (err) {
      if (err instanceof Error && err.message === "Upstream response exceeds maximum allowed size.") {
        throw new Error("Local provider request failed: upstream response exceeds maximum allowed size.");
      }
      throw new Error("Local provider request failed.");
    }
  }

  function readCreds() {
    if (!fs.existsSync(credPath)) return null;
    const raw = JSON.parse(fs.readFileSync(credPath, "utf8"));
    return decryptCredentials(masterKey, raw, cfg);
  }

  function readCredsSafe() {
    if (!fs.existsSync(credPath)) return { creds: null, corrupt: false };
    try {
      return { creds: readCreds(), corrupt: false };
    } catch {
      return { creds: null, corrupt: true };
    }
  }

  function writeCredsAtomic(payload) {
    const cleanPayload = {
      version: 1,
      serverUrl: normalizeTrustedServerUrl(payload.serverUrl),
      deviceId: String(payload.deviceId),
      deviceToken: String(payload.deviceToken),
      scopes: Array.isArray(payload.scopes) ? payload.scopes.map(String) : [],
      expiresAt: typeof payload.expiresAt === "number" ? payload.expiresAt : null,
    };
    const envelope = encryptCredentials(masterKey, cleanPayload, cfg);
    const tmp = `${credPath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
    try {
      fs.writeFileSync(tmp, JSON.stringify(envelope, null, 2), { mode: 0o600 });
      fs.renameSync(tmp, credPath);
      const verified = readCreds();
      if (
        !verified ||
        verified.deviceToken !== cleanPayload.deviceToken ||
        verified.serverUrl !== cleanPayload.serverUrl ||
        verified.deviceId !== cleanPayload.deviceId
      ) {
        throw new Error("Credential verification failed after write.");
      }
      return verified;
    } catch (err) {
      try {
        if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
      } catch {
        // ignore cleanup error
      }
      throw err;
    }
  }

  let proxyServer = null;
  let proxyPort = null;

  async function ensureLoopbackProxy() {
    if (proxyServer && proxyPort !== null) {
      return `http://127.0.0.1:${proxyPort}`;
    }
    proxyServer = http.createServer(async (req, res) => {
      openProxyRequests += 1;
      res.once("close", () => {
        openProxyRequests -= 1;
        lastActivity = Date.now();
      });
      const sendJson = (status, obj) => {
        const body = JSON.stringify(obj);
        res.writeHead(status, {
          "content-type": "application/json",
          "content-length": Buffer.byteLength(body),
          "cache-control": "no-store",
        });
        res.end(body);
      };

      // Reject cross-origin browser requests and DNS-rebinding Host headers.
      if (req.headers.origin) {
        return sendJson(403, { error: "Cross-origin browser requests are rejected by nooopsd." });
      }
      const expectedHost = `127.0.0.1:${proxyPort}`;
      if (req.headers.host !== expectedHost) {
        return sendJson(403, { error: "Invalid Host header." });
      }

      const authHeader = String(req.headers.authorization ?? "");
      const bearerToken = authHeader.toLowerCase().startsWith("bearer ")
        ? authHeader.slice(7).trim()
        : "";
      const apiKeyHeader = String(req.headers["x-api-key"] ?? req.headers["xi-api-key"] ?? "").trim();
      const presentedToken = bearerToken || apiKeyHeader;
      if (!presentedToken) {
        return sendJson(401, { error: "Missing local NoOops token." });
      }

      const tokenEntry = localTokens.get(presentedToken);
      const nowSec = Math.floor(Date.now() / 1000);
      if (!tokenEntry || tokenEntry.expiresAt <= nowSec) {
        if (tokenEntry) localTokens.delete(presentedToken);
        return sendJson(401, { error: "Local NoOops token is invalid or expired. Re-run `nooops env`." });
      }

      const reqUrl = req.url;
      if (
        typeof reqUrl !== "string" ||
        !reqUrl.startsWith("/") ||
        reqUrl.startsWith("//") ||
        /[\r\n\0\\]/.test(reqUrl)
      ) {
        return sendJson(400, { error: "Invalid request URL." });
      }
      const reqPathOnly = reqUrl.split(/[?#]/, 1)[0] ?? "";
      for (const seg of reqPathOnly.split("/")) {
        if (!seg) continue;
        const lower = seg.toLowerCase();
        if (
          seg === "." ||
          seg === ".." ||
          lower.includes("%2e") ||
          lower.includes("%2f") ||
          lower.includes("%5c")
        ) {
          return sendJson(400, { error: "Path traversal rejected." });
        }
      }

      const reqScope = extractScopeFromProxyUrl(reqUrl);
      if (!reqScope || reqScope !== tokenEntry.scope) {
        return sendJson(403, { error: "Local token is not permitted for the requested scope." });
      }

      if (tokenEntry.service) {
        if (!allowDirectMode) {
          return sendJson(403, { error: "Direct local provider mode is disabled." });
        }
        const [owner, repo, env] = validateScope(reqScope);
        const prefix = `/s/${owner}/${repo}${env ? "/env/" + env : ""}/${tokenEntry.service}/`;
        if (!reqUrl.startsWith(prefix)) return sendJson(403, { error: "Local service denied." });
        try {
          const chunks = [];
          let size = 0;
          for await (const chunk of req) {
            size += chunk.length;
            if (size > MAX_RPC_LINE_BYTES) return sendJson(413, { error: "Request too large." });
            chunks.push(chunk);
          }
          const result = await direct({
            ...tokenEntry,
            method: req.method,
            path: reqUrl.slice(prefix.length - 1),
            body: Buffer.concat(chunks),
          });
          res.writeHead(result.status, { "content-type": result.type, "cache-control": "no-store" });
          return res.end(result.body);
        } catch {
          return sendJson(502, { error: "Local provider request rejected or failed." });
        }
      }

      const { creds, corrupt } = readCredsSafe();
      if (corrupt) {
        return sendJson(500, { error: "Daemon credential store unreadable." });
      }
      if (!creds) {
        return sendJson(401, { error: "NoOops daemon is not paired." });
      }
      if (!daemonPermitsScope(creds.scopes, tokenEntry.scope)) {
        return sendJson(403, { error: `Scope "${tokenEntry.scope}" is not granted to this paired device.` });
      }

      let targetUrl;
      try {
        targetUrl = new URL(reqUrl, creds.serverUrl);
      } catch {
        return sendJson(400, { error: "Invalid target URL." });
      }
      if (targetUrl.origin !== creds.serverUrl) {
        return sendJson(403, { error: "Target URL origin mismatch rejected by nooopsd." });
      }
      if (extractScopeFromProxyUrl(`${targetUrl.pathname}${targetUrl.search}`) !== tokenEntry.scope) {
        return sendJson(403, { error: "Normalized target URL escaped authorized scope." });
      }

      try {
        const chunks = [];
        let reqSize = 0;
        for await (const chunk of req) {
          reqSize += chunk.length;
          if (reqSize > MAX_PROXY_BODY_BYTES) {
            return sendJson(413, { error: "Request body exceeds maximum allowed size." });
          }
          chunks.push(chunk);
        }
        const bodyBuf = chunks.length > 0 ? Buffer.concat(chunks) : undefined;

        const outHeaders = new Headers();
        for (const [k, v] of Object.entries(req.headers)) {
          const lower = k.toLowerCase();
          if (
            lower === "host" ||
            lower === "connection" ||
            lower === "content-length" ||
            lower === "transfer-encoding" ||
            lower === "authorization" ||
            lower === "x-api-key" ||
            lower === "xi-api-key" ||
            lower === "origin"
          ) {
            continue;
          }
          if (Array.isArray(v)) {
            for (const item of v) outHeaders.append(k, item);
          } else if (typeof v === "string") {
            outHeaders.set(k, v);
          }
        }
        outHeaders.set("authorization", `Bearer ${creds.deviceToken}`);

        const upstreamResp = await fetchImpl(targetUrl.href, {
          method: req.method || "GET",
          headers: outHeaders,
          body: req.method === "GET" || req.method === "HEAD" ? undefined : bodyBuf,
          redirect: "manual",
          signal: AbortSignal.timeout(PROXY_FETCH_TIMEOUT_MS),
        });

        if (upstreamResp.status >= 300 && upstreamResp.status < 400) {
          return sendJson(502, { error: "Unexpected redirect from upstream rejected by nooopsd." });
        }

        let respBuf;
        try {
          respBuf = await readBoundedResponseBytes(upstreamResp, MAX_PROXY_BODY_BYTES);
        } catch (sizeErr) {
          return sendJson(502, {
            error: sizeErr instanceof Error ? sizeErr.message : "Upstream response exceeds maximum allowed size.",
          });
        }

        const replyHeaders = { "cache-control": "no-store" };
        const ct = upstreamResp.headers.get("content-type");
        if (ct) replyHeaders["content-type"] = ct;
        res.writeHead(upstreamResp.status, replyHeaders);
        res.end(respBuf);
      } catch (err) {
        const msg = redactSecret(err instanceof Error ? err.message : String(err), creds.deviceToken);
        sendJson(502, { error: msg });
      }
    });

    proxyServer.headersTimeout = 15_000;
    proxyServer.requestTimeout = 65_000;
    proxyServer.maxConnections = 128;

    await new Promise((resolve, reject) => {
      proxyServer.once("error", reject);
      proxyServer.listen(0, "127.0.0.1", () => {
        const addr = proxyServer.address();
        proxyPort = typeof addr === "object" && addr ? addr.port : null;
        resolve();
      });
    });

    return `http://127.0.0.1:${proxyPort}`;
  }

  async function handleRpc(op, params = {}) {
    if (op === "health") {
      return { running: true, protectionMode, version: "0.1.18", openFaceSigning: true };
    }

    if (op === "identify") {
      const nonce = typeof params?.nonce === "string" ? params.nonce : "";
      if (!IDENTIFY_NONCE_RE.test(nonce)) {
        throw new Error("Invalid identify challenge nonce.");
      }
      if (!identityPrivateKey || !identityPublicKeyPem) {
        throw new Error("Daemon identity key is not configured.");
      }
      const message = Buffer.from(`nooopsd-id-v1|${nonce}`, "utf8");
      const signatureB64 = crypto.sign(null, message, identityPrivateKey).toString("base64");
      return {
        signed: true,
        signatureB64,
        publicKeyPem: identityPublicKeyPem,
      };
    }

    if (op === "status") {
      const { creds } = readCredsSafe();
      if (!creds) {
        return {
          running: true,
          protectionMode,
          paired: false,
          serverUrl: null,
          deviceId: null,
          scopes: [],
          expiresAt: null,
        };
      }
      return {
        running: true,
        protectionMode,
        paired: true,
        serverUrl: creds.serverUrl,
        deviceId: creds.deviceId,
        scopes: creds.scopes,
        expiresAt: creds.expiresAt,
      };
    }

    if (op === "pair") {
      const serverUrl = normalizeTrustedServerUrl(params.serverUrl);
      const deviceId = String(params.deviceId ?? "").trim();
      const deviceToken = String(params.deviceToken ?? "").trim();
      if (!deviceId || !deviceToken) {
        throw new Error("Missing deviceId or deviceToken.");
      }

      const { creds: existing } = readCredsSafe();
      if (existing !== null) {
        if (adminToken && !verifyAdminToken(adminToken, params.adminToken)) {
          throw new Error(ADMIN_AUTH_ERROR);
        }
        if (existing.serverUrl !== serverUrl && !params.confirmServerChange) {
          throw new Error(
            `Trusted server mismatch: daemon is bound to "${existing.serverUrl}". Changing server requires explicit re-pairing.`,
          );
        }
      }
      if (allowedServerUrlSet && !allowedServerUrlSet.has(serverUrl)) {
        if (!verifyAdminToken(adminToken, params.adminToken)) {
          throw new Error(
            `Pairing nooopsd to non-allowlisted server "${serverUrl}" requires root authorization (/etc/nooops/admin.token); run with sudo.`,
          );
        }
      }

      const saved = writeCredsAtomic({
        serverUrl,
        deviceId,
        deviceToken,
        scopes: params.scopes ?? [],
        expiresAt: params.expiresAt ?? null,
      });
      localTokens.clear();
      return {
        paired: true,
        serverUrl: saved.serverUrl,
        deviceId: saved.deviceId,
        protectionMode,
      };
    }

    if (op === "call" || op === "sign_openface") {
      const { creds, corrupt } = readCredsSafe();
      if (corrupt) {
        throw new Error(
          "Daemon credentials cannot be decrypted (master key may have rotated). Re-pair with `nooops connect --force`.",
        );
      }
      if (!creds) throw new Error("Not paired. Run `nooops connect` first.");
      const headers = { authorization: `Bearer ${creds.deviceToken}` };
      let method, targetUrl, body;
      if (op === "sign_openface") {
        if (typeof params.keyId !== "string" || !/^[a-f0-9]{8}-(?:[a-f0-9]{4}-){3}[a-f0-9]{12}$/.test(params.keyId) ||
            typeof params.digest !== "string" || !/^[a-f0-9]{64}$/.test(params.digest)) {
          throw new Error("Invalid OpenFace signing request.");
        }
        method = "POST";
        targetUrl = `${creds.serverUrl}/api/sign/${params.keyId}`;
        body = JSON.stringify({ digest_hex: params.digest });
      } else {
        method = String(params.method ?? "GET").toUpperCase();
        if (!ALLOWED_METHODS.has(method)) throw new Error(`Disallowed HTTP method "${method}".`);
        validateScope(params.scope);
        if (!daemonPermitsScope(creds.scopes, params.scope)) {
          throw new Error(`Scope "${params.scope}" is not granted to this paired device.`);
        }
        targetUrl = buildCallUrl(creds.serverUrl, params.scope, params.service, params.path);
        body = typeof params.body === "string" && params.body.length > 0 ? params.body : undefined;
      }
      if (body) headers["content-type"] = "application/json";

      let resp;
      let text;
      try {
        resp = await fetchImpl(targetUrl, {
          method,
          headers,
          body,
          redirect: "manual",
          signal: AbortSignal.timeout(callTimeoutMs),
        });
        text = await readBoundedResponseText(resp, MAX_UPSTREAM_RESP_BYTES);
      } catch (err) {
        throw new Error(redactSecret(err instanceof Error ? err.message : String(err), creds.deviceToken));
      }
      return {
        status: resp.status,
        statusText: resp.statusText,
        location: resp.headers.get("location") ?? null,
        body: redactSecret(text, creds.deviceToken),
      };
    }

    if (op === "direct_call") {
      assertDirectModeEnabled();
      return direct(params);
    }

    if (op === "mint_local_env" || op === "direct_env") {
      const service = op === "direct_env" ? params.service : null;
      if (op === "direct_env") {
        assertDirectModeEnabled();
        localKey(params.scope, service);
      } else {
        const { creds, corrupt } = readCredsSafe();
        if (corrupt) {
          throw new Error(
            "Daemon credentials cannot be decrypted (master key may have rotated). Re-pair with `nooops connect --force`.",
          );
        }
        if (!creds) throw new Error("Not paired. Run `nooops connect` first.");
        validateScope(params.scope);
        if (!daemonPermitsScope(creds.scopes, params.scope)) {
          throw new Error(`Scope "${params.scope}" is not granted to this paired device.`);
        }
      }
      validateScope(params.scope);
      const requestedTtl = Number(params.ttlSec ?? 3600);
      const ttlSec = Number.isFinite(requestedTtl) ? Math.min(3600, Math.max(60, Math.floor(requestedTtl))) : 3600;
      const nowSec = Math.floor(Date.now() / 1000);
      for (const [tok, entry] of localTokens.entries()) {
        if (entry.expiresAt <= nowSec) localTokens.delete(tok);
      }
      if (localTokens.size >= maxLocalTokens) {
        throw new Error("Too many active local environment tokens; wait for expiry or disconnect");
      }
      const localBaseUrl = await ensureLoopbackProxy();
      const localToken = `nooops_local_${crypto.randomBytes(16).toString("hex")}`;
      const expiresAt = nowSec + ttlSec;
      localTokens.set(localToken, { service, scope: String(params.scope), expiresAt });
      return {
        localBaseUrl,
        localToken,
        scope: String(params.scope),
        expiresAt,
      };
    }

    if (op === "disconnect") {
      const localOnly = Boolean(params.localOnly);
      let revoked = false;
      const { creds } = readCredsSafe();
      if (creds !== null && adminToken && !verifyAdminToken(adminToken, params.adminToken)) {
        throw new Error(ADMIN_AUTH_ERROR);
      }
      if (!localOnly && creds) {
        try {
          const resp = await fetchImpl(`${creds.serverUrl}/api/device/disconnect`, {
            method: "POST",
            headers: { authorization: `Bearer ${creds.deviceToken}` },
            redirect: "manual",
            signal: AbortSignal.timeout(disconnectTimeoutMs),
          });
          if (resp.status >= 300 && resp.status < 400) {
            revoked = false;
          } else if (resp.ok) {
            const rawText = await readBoundedResponseText(resp, 64 * 1024);
            revoked = JSON.parse(rawText)?.revoked === true;
          }
        } catch {
          revoked = false;
        }
      }
      localTokens.clear();
      if (fs.existsSync(credPath)) fs.unlinkSync(credPath);
      return { cleared: true, revoked };
    }

    throw new Error(`Unknown daemon operation: "${String(op)}"`);
  }

  const activeRpcSockets = new Set();

  // Per-user instances are started by their socket and leave again when idle ("idleExitSeconds").
  // A live `nooops env` token keeps the daemon running: its loopback proxy lives in this process.
  const idleExitMs = Number(opts.idleExitMs ?? (Number(cfg.idleExitSeconds) || 0) * 1000);
  let lastActivity = Date.now();
  let openProxyRequests = 0;
  const isIdle = () => {
    const nowSec = Math.floor(Date.now() / 1000);
    for (const [tok, entry] of localTokens.entries()) {
      if (entry.expiresAt <= nowSec) localTokens.delete(tok);
    }
    return (
      activeRpcSockets.size === 0 &&
      openProxyRequests === 0 &&
      localTokens.size === 0 &&
      Date.now() - lastActivity >= idleExitMs
    );
  };

  const rpcServer = net.createServer((socket) => {
    socket.on("error", () => {});
    if (activeRpcSockets.size >= maxRpcConnections) {
      if (!socket.destroyed && socket.writable) {
        socket.end(`${JSON.stringify({ id: null, ok: false, error: "Too many concurrent RPC connections" })}\n`);
      } else {
        socket.destroy();
      }
      return;
    }

    activeRpcSockets.add(socket);
    socket.setTimeout(opts.rpcIdleTimeoutMs ?? 30_000, () => {
      if (queue.length === 0 && !processing) {
        socket.destroy();
      }
    });
    socket.on("close", () => {
      lastActivity = Date.now();
      activeRpcSockets.delete(socket);
    });

    let buffer = "";
    const queue = [];
    let processing = false;

    const safeWrite = (payload) => {
      if (!socket.destroyed && socket.writable) {
        socket.write(payload);
      }
    };

    const drain = async () => {
      if (processing) return;
      processing = true;
      try {
        while (queue.length > 0 && !socket.destroyed) {
          const line = queue.shift();
          let req;
          try {
            req = JSON.parse(line);
          } catch {
            safeWrite(`${JSON.stringify({ id: null, ok: false, error: "Invalid JSON request" })}\n`);
            continue;
          }
          const id = req?.id ?? null;
          try {
            const result = await handleRpc(req?.op, req?.params);
            safeWrite(`${JSON.stringify({ id, ok: true, result })}\n`);
          } catch (err) {
            safeWrite(
              `${JSON.stringify({
                id,
                ok: false,
                error: err instanceof Error ? err.message : String(err),
              })}\n`,
            );
          }
        }
      } finally {
        processing = false;
        if (queue.length > 0 && !socket.destroyed) {
          void drain();
        }
      }
    };

    socket.setEncoding("utf8");
    socket.on("data", (chunk) => {
      buffer += chunk;
      if (Buffer.byteLength(buffer, "utf8") > MAX_RPC_LINE_BYTES) {
        if (!socket.destroyed && socket.writable) {
          socket.end(`${JSON.stringify({ id: null, ok: false, error: "Request too large" })}\n`);
        }
        buffer = "";
        queue.length = 0;
        return;
      }
      let idx;
      while ((idx = buffer.indexOf("\n")) !== -1) {
        const line = buffer.slice(0, idx).trim();
        buffer = buffer.slice(idx + 1);
        if (!line) continue;
        if (queue.length >= maxRpcQueueDepth) {
          if (!socket.destroyed && socket.writable) {
            socket.end(`${JSON.stringify({ id: null, ok: false, error: "RPC queue limit exceeded" })}\n`);
          } else {
            socket.destroy();
          }
          buffer = "";
          queue.length = 0;
          return;
        }
        queue.push(line);
      }
      if (queue.length > 0) {
        void drain();
      }
    });
  });

  await new Promise((resolve, reject) => {
    rpcServer.once("error", reject);
    if (!opts.socketPath && process.env.LISTEN_FDS === "1") {
      rpcServer.listen({ fd: 3 }, resolve);
      return;
    }
    const sockDir = path.dirname(socketPath);
    fs.mkdirSync(sockDir, { recursive: true, mode: 0o750 });
    if (fs.existsSync(socketPath)) fs.unlinkSync(socketPath);
    rpcServer.listen(socketPath, () => {
      try {
        fs.chmodSync(socketPath, opts.socketMode ?? 0o660);
      } catch {
        // ignore chmod errors if fd-based
      }
      resolve();
    });
  });

  let idleTimer = null;
  if (idleExitMs > 0 && typeof opts.onIdle === "function") {
    idleTimer = setInterval(
      () => {
        if (!isIdle()) return;
        clearInterval(idleTimer);
        // Stop accepting first, so a request that slips in now is still answered. Anything later waits
        // in the socket that systemd holds, and starts a new instance.
        const giveUp = setTimeout(opts.onIdle, 30_000);
        rpcServer.close(() => {
          clearTimeout(giveUp);
          opts.onIdle();
        });
      },
      Math.max(20, Math.min(idleExitMs / 2, 30_000)),
    );
    idleTimer.unref();
  }

  return {
    socketPath,
    credPath,
    protectionMode,
    getProxyPort: () => proxyPort,
    close: async () => {
      if (idleTimer) clearInterval(idleTimer);
      localTokens.clear();
      for (const s of activeRpcSockets) {
        try {
          s.destroy();
        } catch {
          // ignore
        }
      }
      activeRpcSockets.clear();
      await Promise.all([
        new Promise((r) => rpcServer.close(() => r())),
        proxyServer ? new Promise((r) => proxyServer.close(() => r())) : Promise.resolve(),
      ]);
      if (!opts.usingSocketActivation && process.env.LISTEN_FDS !== "1" && fs.existsSync(socketPath)) {
        try {
          fs.unlinkSync(socketPath);
        } catch {
          // ignore
        }
      }
    },
  };
}

export const startDaemon = createNooopsDaemon;

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const daemon = await createNooopsDaemon({
    // Only when systemd owns the socket: nothing else would start the daemon again.
    onIdle: process.env.LISTEN_FDS === "1" ? () => process.exit(0) : undefined,
  });
  const shutdown = async () => {
    await daemon.close();
    process.exit(0);
  };
  process.on("SIGTERM", shutdown);
  process.on("SIGINT", shutdown);
}
