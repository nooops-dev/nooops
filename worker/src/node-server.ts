import { createServer, request as httpRequest, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import { request as httpsRequest } from "node:https";
import { randomBytes } from "node:crypto";
import { lookup as cbLookup } from "node:dns";
import { lookup } from "node:dns/promises";
import { chmodSync, existsSync, mkdirSync, readFileSync, realpathSync, statSync, writeFileSync } from "node:fs";
import { extname, join, resolve, sep } from "node:path";
import { pathToFileURL } from "node:url";
import app from "./index.js";
import type { Env } from "./env.js";
import { isPrivateOrReservedIp, setUpstreamHostValidator } from "./inject.js";
import { openSqliteVault, type OpenedSqliteVault } from "./node-d1.js";

const MAX_BODY_BYTES = 10 * 1024 * 1024; // 10 MiB for authenticated /s/* proxy requests
const MAX_API_BODY_BYTES = 256 * 1024; // 256 KiB default for /api/* routes
const MAX_RESTORE_BODY_BYTES = 2 * 1024 * 1024; // 2 MiB for encrypted backup restore
const MAX_SIGN_BODY_BYTES = 128 * 1024; // 128 KiB for /api/sign/*

function maxBodyBytesForUrl(rawUrl: string | undefined): number {
  const path = (rawUrl ?? "/").split("?", 1)[0] ?? "/";
  if (path.startsWith("/api/backup/restore")) return MAX_RESTORE_BODY_BYTES;
  if (path.startsWith("/api/sign/")) return MAX_SIGN_BODY_BYTES;
  if (path.startsWith("/api/")) return MAX_API_BODY_BYTES;
  if (path.startsWith("/s/")) return MAX_BODY_BYTES;
  return MAX_API_BODY_BYTES;
}

const MIME_TYPES: Record<string, string> = {
  ".html": "text/html; charset=utf-8",
  ".js": "text/javascript; charset=utf-8",
  ".mjs": "text/javascript; charset=utf-8",
  ".css": "text/css; charset=utf-8",
  ".json": "application/json; charset=utf-8",
  ".svg": "image/svg+xml",
  ".png": "image/png",
  ".jpg": "image/jpeg",
  ".jpeg": "image/jpeg",
  ".webp": "image/webp",
  ".ico": "image/x-icon",
  ".txt": "text/plain; charset=utf-8",
  ".xml": "application/xml; charset=utf-8",
  ".woff2": "font/woff2",
  ".webmanifest": "application/manifest+json",
};

function createStaticAssetsFetcher(publicDir: string): Fetcher {
  const root = resolve(publicDir);
  const rootWithSep = root.endsWith(sep) ? root : root + sep;

  return {
    async fetch(input: RequestInfo | URL, init?: RequestInit): Promise<Response> {
      const req = input instanceof Request ? input : new Request(input, init);
      const url = new URL(req.url);
      let decoded: string;
      try {
        decoded = decodeURIComponent(url.pathname);
      } catch {
        return new Response("Bad Request", { status: 400 });
      }

      const rel = decoded === "/" ? "index.html" : decoded.replace(/^\/+/, "");
      const candidate = resolve(root, rel);
      if (candidate !== root && !candidate.startsWith(rootWithSep)) {
        return new Response("Not Found", { status: 404 });
      }

      if (!existsSync(candidate)) {
        return new Response("Not Found", { status: 404 });
      }

      let realRoot: string;
      let realCandidate: string;
      try {
        realRoot = realpathSync(root);
        realCandidate = realpathSync(candidate);
      } catch {
        return new Response("Not Found", { status: 404 });
      }
      const realRootWithSep = realRoot.endsWith(sep) ? realRoot : realRoot + sep;
      if (!realCandidate.startsWith(realRootWithSep)) {
        return new Response("Not Found", { status: 404 });
      }

      const st = statSync(realCandidate);
      if (!st.isFile()) {
        return new Response("Not Found", { status: 404 });
      }

      const ext = extname(realCandidate).toLowerCase();
      const contentType = MIME_TYPES[ext] ?? "application/octet-stream";
      const cacheControl = decoded.startsWith("/assets/")
        ? "public, max-age=31536000, immutable"
        : "no-cache";
      const extraHeaders: Record<string, string> =
        ext === ".svg"
          ? {
              "content-security-policy": "sandbox",
              "x-content-type-options": "nosniff",
            }
          : {};

      if (req.method === "HEAD") {
        return new Response(null, {
          status: 200,
          headers: {
            "content-type": contentType,
            "content-length": String(st.size),
            "cache-control": cacheControl,
            ...extraHeaders,
          },
        });
      }

      const data = readFileSync(realCandidate);
      return new Response(data, {
        status: 200,
        headers: {
          "content-type": contentType,
          "content-length": String(data.byteLength),
          "cache-control": cacheControl,
          ...extraHeaders,
        },
      });
    },
  } as unknown as Fetcher;
}

function loadOrCreateKek(dataDir: string, envKek?: string): string {
  mkdirSync(dataDir, { recursive: true, mode: 0o700 });
  chmodSync(dataDir, 0o700);
  const kekPath = join(dataDir, "kek.key");
  if (existsSync(kekPath)) {
    chmodSync(kekPath, 0o600);
  }

  const trimmed = envKek?.trim();
  if (trimmed) {
    const raw = Buffer.from(trimmed, "base64");
    if (raw.length !== 32) {
      throw new Error("KEK_B64 must decode to exactly 32 bytes (256-bit key).");
    }
    return trimmed;
  }

  if (existsSync(kekPath)) {
    const saved = readFileSync(kekPath, "utf8").trim();
    if (Buffer.from(saved, "base64").length !== 32) {
      throw new Error(`Invalid KEK in ${kekPath}; expected 32-byte base64 key.`);
    }
    return saved;
  }

  const generated = randomBytes(32).toString("base64");
  writeFileSync(kekPath, `${generated}\n`, { mode: 0o600 });
  chmodSync(kekPath, 0o600);
  console.log(
    `[nooops] Generated new 256-bit vault KEK at ${kekPath} (0600). Back up this file alongside your SQLite DB!`,
  );
  return generated;
}

function stripMappedIpv4Prefix(ip: string): string {
  if (/^::ffff:\d{1,3}(?:\.\d{1,3}){3}$/i.test(ip)) {
    return ip.slice(7);
  }
  return ip;
}

function normalizeCleanIp(raw: string | undefined, allowZoneSuffix = false): string | null {
  if (typeof raw !== "string") return null;
  let trimmed = raw.trim();
  if (!trimmed || trimmed.length > 64) return null;
  if (allowZoneSuffix) {
    const zoneIdx = trimmed.indexOf("%");
    if (zoneIdx !== -1) trimmed = trimmed.slice(0, zoneIdx);
  }
  if (!trimmed || /[\s,\x00-\x1f\x7f]/.test(trimmed)) return null;
  trimmed = stripMappedIpv4Prefix(trimmed);
  if (!/^[0-9a-fA-F:.]+$/.test(trimmed)) return null;
  return trimmed;
}

function lastHeaderString(raw: string | string[] | undefined): string | undefined {
  if (typeof raw === "string") return raw;
  if (Array.isArray(raw) && raw.length > 0) return raw[raw.length - 1];
  return undefined;
}

export type DnsLookupFn = (hostname: string) => Promise<Array<{ address: string }>>;

export async function validateResolvedHostIps(
  hostname: string,
  dnsLookup: DnsLookupFn = (h) => lookup(h, { all: true, verbatim: true }),
): Promise<void> {
  const cleanHost = hostname.trim().toLowerCase().replace(/\.$/, "");
  let records: Array<{ address: string }>;
  try {
    records = await dnsLookup(cleanHost);
  } catch {
    throw new Error(`Failed to resolve upstream host "${cleanHost}"`);
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error(`Upstream host "${cleanHost}" resolved to no addresses`);
  }
  for (const rec of records) {
    if (!rec || typeof rec.address !== "string" || isPrivateOrReservedIp(rec.address)) {
      throw new Error(`Upstream host "${cleanHost}" resolved to a forbidden private or reserved IP address`);
    }
  }
}

const INITIAL_GLOBAL_FETCH = globalThis.fetch;

export function createPinnedSafeFetch(dnsLookup?: DnsLookupFn): typeof fetch {
  return async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    // Allow Vitest `vi.stubGlobal("fetch", ...)` mocks to intercept during tests while production
    // always uses the single-lookup DNS-pinned node:http(s) requester with agent: false.
    if (process.env.VITEST && globalThis.fetch !== INITIAL_GLOBAL_FETCH) {
      return globalThis.fetch(input, init);
    }
    const req = input instanceof Request ? input : new Request(input, init);
    const url = new URL(req.url);
    if (url.protocol !== "https:" && url.protocol !== "http:") {
      throw new Error(`Unsupported upstream protocol: ${url.protocol}`);
    }
    const requester = url.protocol === "https:" ? httpsRequest : httpRequest;
    const bodyBuf =
      req.method === "GET" || req.method === "HEAD"
        ? undefined
        : Buffer.from(await req.arrayBuffer());
    const reqHeaders: Record<string, string> = {};
    req.headers.forEach((value, key) => {
      reqHeaders[key] = value;
    });
    if (bodyBuf && !("content-length" in reqHeaders)) {
      reqHeaders["content-length"] = String(bodyBuf.byteLength);
    }

    // Validate resolved IP atomically inside the single socket-connect lookup callback
    // (eliminating DNS-rebinding TOCTOU) and disable keep-alive pooling (`agent: false`).
    const safeLookup: typeof cbLookup = ((
      hostname: string,
      options: unknown,
      callback: (err: NodeJS.ErrnoException | null, address: string | Array<{ address: string; family: number }>, family?: number) => void,
    ) => {
      const cleanHost = hostname.trim().toLowerCase().replace(/\.$/, "");
      const finish = (records: Array<{ address: string; family?: number }>) => {
        if (!records.length) {
          callback(new Error(`Upstream host "${cleanHost}" resolved to no addresses`) as NodeJS.ErrnoException, "");
          return;
        }
        for (const rec of records) {
          if (!rec?.address || isPrivateOrReservedIp(rec.address)) {
            callback(
              new Error(`Upstream host "${cleanHost}" resolved to a forbidden private or reserved IP address`) as NodeJS.ErrnoException,
              "",
            );
            return;
          }
        }
        const wantAll = Boolean(options && typeof options === "object" && (options as { all?: boolean }).all);
        if (wantAll) {
          callback(
            null,
            records.map((r) => ({ address: r.address, family: r.family ?? (r.address.includes(":") ? 6 : 4) })),
          );
        } else {
          const first = records[0]!;
          callback(null, first.address, first.family ?? (first.address.includes(":") ? 6 : 4));
        }
      };
      if (dnsLookup) {
        void dnsLookup(cleanHost)
          .then((recs) => finish(recs))
          .catch(() => callback(new Error(`Failed to resolve upstream host "${cleanHost}"`) as NodeJS.ErrnoException, ""));
        return;
      }
      cbLookup(cleanHost, { all: true, verbatim: true }, (err, addrs) => {
        if (err) {
          callback(err, "");
          return;
        }
        finish(Array.isArray(addrs) ? addrs : []);
      });
    }) as typeof cbLookup;

    return await new Promise<Response>((resolveResp, rejectResp) => {
      const clientReq = requester(
        url,
        {
          method: req.method,
          headers: reqHeaders,
          agent: false,
          lookup: safeLookup,
          ...(init?.signal ? { signal: init.signal } : {}),
        },
        (inRes) => {
          const headers = new Headers();
          for (const [k, v] of Object.entries(inRes.headers)) {
            if (v === undefined) continue;
            if (Array.isArray(v)) {
              for (const item of v) headers.append(k, item);
            } else {
              headers.set(k, v);
            }
          }
          const status = inRes.statusCode ?? 502;
          const statusText = inRes.statusMessage ?? "";
          if (req.method === "HEAD" || status === 204 || status === 304) {
            inRes.resume();
            resolveResp(new Response(null, { status, statusText, headers }));
            return;
          }
          const stream = new ReadableStream<Uint8Array>({
            start(controller) {
              inRes.on("data", (chunk: Buffer) => controller.enqueue(new Uint8Array(chunk)));
              inRes.on("end", () => controller.close());
              inRes.on("error", (err) => controller.error(err));
            },
            cancel() {
              inRes.destroy();
            },
          });
          resolveResp(new Response(stream, { status, statusText, headers }));
        },
      );
      clientReq.on("error", (err) => rejectResp(err));
      if (bodyBuf && bodyBuf.byteLength > 0) {
        clientReq.write(bodyBuf);
      }
      clientReq.end();
    });
  };
}

async function readNodeBody(req: IncomingMessage, maxBytes: number): Promise<Uint8Array | undefined> {
  if (req.method === "GET" || req.method === "HEAD") return undefined;
  const rawLen = req.headers["content-length"];
  if (typeof rawLen === "string" && rawLen.trim() !== "") {
    const declared = Number(rawLen);
    if (Number.isFinite(declared) && declared > maxBytes) {
      throw new Error("PAYLOAD_TOO_LARGE");
    }
  }
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
    total += buf.byteLength;
    if (total > maxBytes) {
      throw new Error("PAYLOAD_TOO_LARGE");
    }
    chunks.push(buf);
  }
  return chunks.length > 0 ? new Uint8Array(Buffer.concat(chunks)) : new Uint8Array(0);
}

export interface NodeServerOptions {
  host?: string;
  port?: number;
  dataDir?: string;
  sqlitePath?: string;
  migrationsDir?: string;
  publicDir?: string;
  appOrigin?: string;
  registrationMode?: string;
  trustProxy?: boolean;
  trustCfHeader?: boolean;
  dnsLookup?: DnsLookupFn;
  kekB64?: string;
  kekVersion?: string;
  kekKeyringJson?: string;
  resendApiKey?: string;
  githubAppSlug?: string;
  githubAppClientId?: string;
  githubAppClientSecret?: string;
  githubMarketplaceWebhookSecret?: string;
  vapidPublicKey?: string;
  vapidPrivateKey?: string;
}

export interface RunningNodeServer {
  server: Server;
  vault: OpenedSqliteVault;
  url: string;
  port: number;
  close(): Promise<void>;
}

const activeServerDnsValidators: Array<(hostname: string) => Promise<void>> = [];

function registerServerDnsValidator(fn: (hostname: string) => Promise<void>): () => void {
  activeServerDnsValidators.push(fn);
  setUpstreamHostValidator(fn);
  return () => {
    const idx = activeServerDnsValidators.lastIndexOf(fn);
    if (idx !== -1) activeServerDnsValidators.splice(idx, 1);
    const next = activeServerDnsValidators[activeServerDnsValidators.length - 1] ?? null;
    setUpstreamHostValidator(next);
  };
}

export async function startNodeServer(opts: NodeServerOptions = {}): Promise<RunningNodeServer> {
  const host = opts.host ?? process.env.HOST ?? "0.0.0.0";
  const port = opts.port ?? Number(process.env.PORT ?? "8787");
  const dataDir = resolve(opts.dataDir ?? process.env.DATA_DIR ?? "/data");
  const sqlitePath = opts.sqlitePath ?? process.env.SQLITE_PATH ?? join(dataDir, "nooops.sqlite");
  const migrationsDir = resolve(
    opts.migrationsDir ??
      process.env.MIGRATIONS_DIR ??
      (existsSync("/app/migrations") ? "/app/migrations" : join(process.cwd(), "worker", "migrations")),
  );
  const publicDir = resolve(
    opts.publicDir ??
      process.env.PUBLIC_DIR ??
      (existsSync("/app/public") ? "/app/public" : join(process.cwd(), "ui", "dist")),
  );

  const kekB64 = loadOrCreateKek(dataDir, opts.kekB64 ?? process.env.KEK_B64);
  const vault = openSqliteVault(sqlitePath, migrationsDir);
  if (vault.appliedMigrations.length > 0) {
    console.log(`[nooops] Applied ${vault.appliedMigrations.length} SQLite migration(s).`);
  }

  const unregisterDnsValidator = registerServerDnsValidator((hostname) =>
    validateResolvedHostIps(hostname, opts.dnsLookup),
  );

  const assets = existsSync(publicDir) ? createStaticAssetsFetcher(publicDir) : undefined;
  const fallbackOrigin = opts.appOrigin ?? process.env.APP_ORIGIN ?? `http://localhost:${port}`;
  const kekKeyringJson = opts.kekKeyringJson ?? process.env.KEK_KEYRING_JSON;

  const env: Env = {
    DB: vault.d1,
    ...(assets ? { ASSETS: assets } : {}),
    KEK_B64: kekB64,
    KEK_VERSION: opts.kekVersion ?? process.env.KEK_VERSION ?? "1",
    ...(kekKeyringJson ? { KEK_KEYRING_JSON: kekKeyringJson } : {}),
    APP_ORIGIN: fallbackOrigin,
    REGISTRATION_MODE: opts.registrationMode ?? process.env.REGISTRATION_MODE ?? "single",
    ...(opts.resendApiKey ?? process.env.RESEND_API_KEY
      ? { RESEND_API_KEY: opts.resendApiKey ?? process.env.RESEND_API_KEY }
      : {}),
    ...(opts.githubAppSlug ?? process.env.GITHUB_APP_SLUG
      ? { GITHUB_APP_SLUG: opts.githubAppSlug ?? process.env.GITHUB_APP_SLUG }
      : {}),
    ...(opts.githubAppClientId ?? process.env.GITHUB_APP_CLIENT_ID
      ? { GITHUB_APP_CLIENT_ID: opts.githubAppClientId ?? process.env.GITHUB_APP_CLIENT_ID }
      : {}),
    ...(opts.githubAppClientSecret ?? process.env.GITHUB_APP_CLIENT_SECRET
      ? { GITHUB_APP_CLIENT_SECRET: opts.githubAppClientSecret ?? process.env.GITHUB_APP_CLIENT_SECRET }
      : {}),
    ...(opts.githubMarketplaceWebhookSecret ?? process.env.GITHUB_MARKETPLACE_WEBHOOK_SECRET
      ? {
          GITHUB_MARKETPLACE_WEBHOOK_SECRET:
            opts.githubMarketplaceWebhookSecret ?? process.env.GITHUB_MARKETPLACE_WEBHOOK_SECRET,
        }
      : {}),
    ...(opts.vapidPublicKey ?? process.env.VAPID_PUBLIC_KEY
      ? { VAPID_PUBLIC_KEY: opts.vapidPublicKey ?? process.env.VAPID_PUBLIC_KEY }
      : {}),
    ...(opts.vapidPrivateKey ?? process.env.VAPID_PRIVATE_KEY
      ? { VAPID_PRIVATE_KEY: opts.vapidPrivateKey ?? process.env.VAPID_PRIVATE_KEY }
      : {}),
    ...(process.env.ADMIN_EMAILS ? { ADMIN_EMAILS: process.env.ADMIN_EMAILS } : {}),
    ...(process.env.TUF_TIMESTAMP_KEY ? { TUF_TIMESTAMP_KEY: process.env.TUF_TIMESTAMP_KEY } : {}),
    SAFE_FETCH: createPinnedSafeFetch(opts.dnsLookup),
  };

  const execCtx = {
    waitUntil(promise: Promise<unknown>) {
      void promise.catch((err) => {
        console.error("[nooops] background task error:", err);
      });
    },
    passThroughOnException() {
      // no-op in Node runtime
    },
  } as unknown as ExecutionContext;

  const handler = async (req: IncomingMessage, res: ServerResponse): Promise<void> => {
    try {
      const trustProxy = opts.trustProxy ?? process.env.TRUST_PROXY === "1";
      const trustCfHeader = trustProxy && (opts.trustCfHeader ?? process.env.TRUST_CF_HEADER === "1");

      const forwardedProto = trustProxy ? lastHeaderString(req.headers["x-forwarded-proto"]) : undefined;
      const protoHops = forwardedProto
        ? forwardedProto.split(",").map((p) => p.trim().toLowerCase()).filter(Boolean)
        : [];
      const lastProto = protoHops.length > 0 ? protoHops[protoHops.length - 1] : undefined;
      const cleanProto =
        lastProto === "https"
          ? "https"
          : lastProto === "http"
            ? "http"
            : fallbackOrigin.startsWith("https://")
              ? "https"
              : "http";

      const forwardedHost = trustProxy ? lastHeaderString(req.headers["x-forwarded-host"]) : undefined;
      const rawHost =
        (forwardedHost ? forwardedHost.split(",")[0]!.trim() : undefined) ??
        req.headers.host ??
        `localhost:${port}`;
      const safeHost = /^[^\s/\x00-\x1f\x7f]+$/.test(rawHost) ? rawHost : `localhost:${port}`;
      const url = `${cleanProto}://${safeHost}${req.url ?? "/"}`;

      const headers = new Headers();
      for (const [k, v] of Object.entries(req.headers)) {
        if (v === undefined) continue;
        if (Array.isArray(v)) {
          for (const item of v) headers.append(k, item);
        } else {
          headers.set(k, v);
        }
      }

      // H4: Always strip spoofable CDN/proxy client-IP headers unless BOTH TRUST_PROXY=1 and TRUST_CF_HEADER=1
      if (!trustCfHeader) {
        headers.delete("cf-connecting-ip");
        headers.delete("true-client-ip");
        headers.delete("x-client-ip");
        headers.delete("forwarded");
      } else {
        const cleanCfIp = normalizeCleanIp(lastHeaderString(req.headers["cf-connecting-ip"]));
        if (cleanCfIp) {
          headers.set("cf-connecting-ip", cleanCfIp);
        } else {
          headers.delete("cf-connecting-ip");
        }
      }

      const socketIp = normalizeCleanIp(req.socket.remoteAddress, true) ?? "127.0.0.1";
      if (!trustProxy) {
        headers.delete("x-forwarded-for");
        headers.delete("x-real-ip");
        headers.set("x-real-ip", socketIp);
      } else {
        const fromRealIp = normalizeCleanIp(lastHeaderString(req.headers["x-real-ip"]));
        let fromXff: string | null = null;
        const rawXff = Array.isArray(req.headers["x-forwarded-for"])
          ? req.headers["x-forwarded-for"].join(",")
          : req.headers["x-forwarded-for"];
        if (typeof rawXff === "string" && rawXff.trim()) {
          const hops = rawXff
            .split(",")
            .map((h) => h.trim())
            .filter(Boolean);
          if (hops.length > 0) {
            fromXff = normalizeCleanIp(hops[hops.length - 1]);
          }
        }
        const resolvedIp = fromXff ?? fromRealIp ?? socketIp;
        headers.set("x-real-ip", resolvedIp);
      }

      let body: Uint8Array | undefined;
      try {
        body = await readNodeBody(req, maxBodyBytesForUrl(req.url));
      } catch (err) {
        if (err instanceof Error && err.message === "PAYLOAD_TOO_LARGE") {
          res.writeHead(413, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "Payload too large" }));
          return;
        }
        throw err;
      }

      const webReq = new Request(url, {
        method: req.method ?? "GET",
        headers,
        body: body ? Buffer.from(body) : undefined,
      });

      const webRes = await app.fetch(webReq, env, execCtx);

      const outHeaders: Record<string, string | string[]> = {};
      webRes.headers.forEach((value, key) => {
        if (key.toLowerCase() === "set-cookie") return;
        outHeaders[key] = value;
      });
      const setCookies =
        typeof webRes.headers.getSetCookie === "function" ? webRes.headers.getSetCookie() : [];
      if (setCookies.length > 0) {
        outHeaders["set-cookie"] = setCookies;
      }

      res.writeHead(webRes.status, outHeaders);
      if (webRes.body && req.method !== "HEAD") {
        const reader = webRes.body.getReader();
        const onClientClose = () => {
          void reader.cancel().catch(() => undefined);
        };
        res.once("close", onClientClose);
        try {
          for await (const chunk of {
            [Symbol.asyncIterator]: () => ({
              next: () => reader.read() as Promise<IteratorResult<Uint8Array>>,
            }),
          }) {
            if (res.writableEnded || res.destroyed) break;
            const ok = res.write(chunk);
            if (!ok && !res.writableEnded && !res.destroyed) {
              await new Promise<void>((resolveDrain) => {
                const onDone = () => {
                  res.off("drain", onDone);
                  res.off("close", onDone);
                  resolveDrain();
                };
                res.once("drain", onDone);
                res.once("close", onDone);
              });
            }
          }
        } finally {
          res.off("close", onClientClose);
        }
        if (!res.writableEnded && !res.destroyed) {
          res.end();
        }
      } else {
        res.end();
      }
    } catch (err) {
      console.error("[nooops] request error:", err);
      if (!res.headersSent) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "Internal server error" }));
      } else {
        res.destroy();
      }
    }
  };

  const server = createServer((req, res) => {
    void handler(req, res);
  });
  server.headersTimeout = 30_000;
  server.requestTimeout = 120_000;

  try {
    await new Promise<void>((resolveListen, rejectListen) => {
      server.once("error", rejectListen);
      server.listen(port, host, () => {
        server.off("error", rejectListen);
        resolveListen();
      });
    });
  } catch (err) {
    unregisterDnsValidator();
    vault.close();
    throw err;
  }

  const addr = server.address();
  const actualPort = typeof addr === "object" && addr ? addr.port : port;
  const boundUrl = `http://${host === "0.0.0.0" ? "127.0.0.1" : host}:${actualPort}`;
  let closed = false;

  return {
    server,
    vault,
    url: boundUrl,
    port: actualPort,
    async close() {
      if (closed) return;
      closed = true;
      unregisterDnsValidator();
      await new Promise<void>((resolveClose) => server.close(() => resolveClose()));
      vault.close();
    },
  };
}

const isMain =
  typeof process.argv[1] === "string" &&
  import.meta.url === pathToFileURL(resolve(process.argv[1])).href;

if (isMain) {
  startNodeServer()
    .then((running) => {
      console.log(`[nooops] Self-hosted server listening on ${running.url}`);
      console.log(`[nooops] Registration mode: ${process.env.REGISTRATION_MODE ?? "single"}`);
      const shutdown = () => {
        console.log("[nooops] Shutting down...");
        void running.close().then(() => process.exit(0));
      };
      process.on("SIGTERM", shutdown);
      process.on("SIGINT", shutdown);
    })
    .catch((err) => {
      console.error("[nooops] Failed to start server:", err);
      process.exit(1);
    });
}
