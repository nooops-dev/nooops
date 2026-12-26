import { createRequire } from "node:module";
import { readFileSync, readdirSync } from "node:fs";
import { describe, expect, it, vi } from "vitest";
import { DEFAULT_CATALOGUE, type ServiceDef } from "@nooops/shared";
import {
  applyCredentialInjection,
  buildPinnedUpstreamUrl,
  guardCredentialEcho,
  isBlockedHost,
  isPrivateOrReservedIp,
  pathOnly,
  permitsMethod,
  presetRules,
  scrubResponseHeaders,
} from "./inject.js";
import { encryptTenantSecret, toBase64 } from "./crypto.js";
import { clampGoogleExpiresIn, getGoogleAccessToken, resolveGoogleTokenUri } from "./gtoken.js";

const OPENAI: ServiceDef = {
  id: "openai",
  name: "OpenAI",
  base_url: "https://api.openai.com",
  auth_in: "header",
  auth_header: "Authorization",
  auth_prefix: "Bearer ",
};

const GEOCODING: ServiceDef = {
  id: "geocoding",
  name: "Google Maps Geocoding",
  base_url: "https://maps.googleapis.com",
  auth_in: "query",
  auth_param: "key",
};

describe("inject: URL pinning & SSRF defense", () => {
  it("allows valid paths and preserves query strings", () => {
    const u = buildPinnedUpstreamUrl("https://api.openai.com", "/v1/responses?foo=1");
    expect(u.toString()).toBe("https://api.openai.com/v1/responses?foo=1");
  });

  it("rejects authority confusion (//evil.com, @evil.com), internal //, and path traversal", () => {
    expect(() => buildPinnedUpstreamUrl("https://api.openai.com", "//evil.com/steal")).toThrow();
    expect(() => buildPinnedUpstreamUrl("https://api.openai.com", "/v1//refunds")).toThrow();
    expect(() => buildPinnedUpstreamUrl("https://api.cloudflare.com", "/client/v4//zones/z1/dns_records")).toThrow();
    expect(() => buildPinnedUpstreamUrl("https://api.openai.com", "/@evil.com/steal")).toThrow();
    expect(() => buildPinnedUpstreamUrl("https://api.openai.com", "/v1/../../admin")).toThrow();
    expect(() => buildPinnedUpstreamUrl("https://api.openai.com", "/v1/%2e%2e/admin")).toThrow();
  });

  it("preserves base_url path prefix and blocks non-443 ports and IP/local/internal hosts", () => {
    const pinned = buildPinnedUpstreamUrl("https://api.example.com/v2/tenant/", "/items?a=1");
    expect(pinned.toString()).toBe("https://api.example.com/v2/tenant/items?a=1");
    const root = buildPinnedUpstreamUrl("https://api.example.com/v2/tenant", "/");
    expect(root.toString()).toBe("https://api.example.com/v2/tenant/");
    expect(() => buildPinnedUpstreamUrl("https://api.example.com/v2/tenant", "/../other")).toThrow();

    for (const badBase of [
      "https://api.example.com:8443",
      "https://127.0.0.1",
      "https://169.254.169.254",
      "https://[::1]",
      "https://2130706433",
      "https://0x7f000001",
      "https://0177.0.0.1",
      "https://localhost",
      "https://service.local",
      "https://metadata.google.internal",
    ]) {
      expect(() => buildPinnedUpstreamUrl(badBase, "/v1/test"), badBase).toThrow();
    }
    expect(isBlockedHost("api.openai.com")).toBe(false);
    expect(isBlockedHost("10.0.0.1")).toBe(true);
    expect(isBlockedHost("0x7f000001")).toBe(true);
  });

  it("accurately classifies private, loopback, CGNAT, metadata, and IPv4-mapped IPv6 addresses (M13)", () => {
    for (const blocked of [
      "127.0.0.1",
      "127.255.255.254",
      "10.0.0.1",
      "172.16.0.1",
      "172.31.255.255",
      "192.168.0.1",
      "169.254.169.254",
      "100.64.0.1",
      "100.127.255.255",
      "0.0.0.0",
      "224.0.0.1",
      "255.255.255.255",
      "::1",
      "::",
      "fc00::1",
      "fd12:3456:789a::1",
      "fe80::1%eth0",
      "::ffff:127.0.0.1",
      "::ffff:7f00:1",
      "::ffff:169.254.169.254",
      "64:ff9b::10.0.0.1",
      "not-an-ip",
    ]) {
      expect(isPrivateOrReservedIp(blocked), blocked).toBe(true);
    }
    for (const allowed of ["93.184.216.34", "1.1.1.1", "8.8.8.8", "172.15.255.255", "172.32.0.1", "100.63.255.255", "2606:4700:4700::1111"]) {
      expect(isPrivateOrReservedIp(allowed), allowed).toBe(false);
    }
  });
});

describe("gtoken: Google token_uri SSRF allowlist, expires_in clamp, DEK decrypt, and updated_at cache invalidation", () => {
  it("allows only trusted Google OAuth2 token URIs and rejects arbitrary URLs without fetching", async () => {
    expect(resolveGoogleTokenUri(undefined)).toBe("https://oauth2.googleapis.com/token");
    expect(resolveGoogleTokenUri("https://oauth2.googleapis.com/token")).toBe("https://oauth2.googleapis.com/token");
    expect(resolveGoogleTokenUri("https://www.googleapis.com/oauth2/v4/token")).toBe(
      "https://www.googleapis.com/oauth2/v4/token",
    );
    expect(() => resolveGoogleTokenUri("https://evil.example/token")).toThrow(/token_uri/i);
    expect(() => resolveGoogleTokenUri("http://oauth2.googleapis.com/token")).toThrow(/token_uri/i);

    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);
    const fakeDb = {
      prepare: () => ({ bind: () => ({ first: async () => null, run: async () => ({ meta: { changes: 0 } }) }) }),
    } as unknown as D1Database;
    const kek = await crypto.subtle.generateKey({ name: "AES-GCM", length: 256 }, false, ["encrypt", "decrypt"]);
    await expect(
      getGoogleAccessToken({
        db: fakeDb,
        kek,
        kekVersion: 1,
        secretId: "sec_1",
        saJsonText: JSON.stringify({
          client_email: "svc@example.iam.gserviceaccount.com",
          private_key: "-----BEGIN PRIVATE KEY-----\nAAAA\n-----END PRIVATE KEY-----",
          token_uri: "https://evil.example/steal",
        }),
        scope: "https://www.googleapis.com/auth/webmasters.readonly",
      }),
    ).rejects.toThrow(/token_uri/i);
    expect(fetchSpy).not.toHaveBeenCalled();
    vi.unstubAllGlobals();
  });

  it("clamps expires_in to [60, 3600], decrypts enc_scheme=2 DEK service accounts, and invalidates cache when secret.updated_at advances", async () => {
    expect(clampGoogleExpiresIn(undefined)).toBe(3600);
    expect(clampGoogleExpiresIn(0)).toBe(3600);
    expect(clampGoogleExpiresIn(-50)).toBe(3600);
    expect(clampGoogleExpiresIn(10)).toBe(60);
    expect(clampGoogleExpiresIn(99_999)).toBe(3600);
    expect(clampGoogleExpiresIn(1800)).toBe(1800);

    const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
    const sqlite = new DatabaseSync(":memory:");
    const dir = new URL("../migrations/", import.meta.url);
    for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
      sqlite.exec(readFileSync(new URL(file, dir), "utf8"));
    }
    const d1 = {
      prepare: (sql: string) => ({
        bind: (...args: (string | number | null)[]) => ({
          first: async () => sqlite.prepare(sql).get(...args) ?? null,
          all: async () => ({ results: sqlite.prepare(sql).all(...args) }),
          run: async () => ({ meta: sqlite.prepare(sql).run(...args) }),
        }),
      }),
    } as unknown as D1Database;

    const rsaPair = await crypto.subtle.generateKey(
      {
        name: "RSASSA-PKCS1-v1_5",
        modulusLength: 2048,
        publicExponent: new Uint8Array([1, 0, 1]),
        hash: "SHA-256",
      },
      true,
      ["sign", "verify"],
    );
    const pkcs8 = new Uint8Array(await crypto.subtle.exportKey("pkcs8", rsaPair.privateKey));
    const pem = `-----BEGIN PRIVATE KEY-----\n${toBase64(pkcs8)}\n-----END PRIVATE KEY-----`;
    const saJson = JSON.stringify({
      client_email: "sa@project.iam.gserviceaccount.com",
      private_key: pem,
    });

    const kekB64 = toBase64(new Uint8Array(32).fill(0x33));
    sqlite.exec(`
      INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, created_at)
        VALUES ('a', 'g@example.org', '', '', '', '', 0);
      INSERT INTO orgs(id, slug, display_name, owner_admin_id, created_at) VALUES ('o', 'team', 'Team', 'a', 0);
      INSERT INTO repos(id, org_id, name, created_at) VALUES ('r', 'o', 'site', 0);
    `);
    const enc = await encryptTenantSecret(
      d1,
      { KEK_B64: kekB64, KEK_VERSION: "1" },
      "a",
      { secretId: "s-gsc", orgId: "o", repoId: "r", service: "gsc" },
      saJson,
    );
    sqlite
      .prepare(
        `INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, kek_version, enc_scheme, key_length, version, updated_at)
         VALUES ('s-gsc', 'o', 'r', 'gsc', ?, ?, ?, ?, ?, 1, 1000)`,
      )
      .run(enc.ciphertextB64, enc.ivB64, enc.kekVersion, enc.encScheme, saJson.length);

    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(2_000 * 1000);
    let mintCounter = 0;
    const fetchSpy = vi.fn(async () => {
      mintCounter++;
      return Response.json({ access_token: `ya29.token_${mintCounter}_long`, expires_in: 86_400 });
    });
    vi.stubGlobal("fetch", fetchSpy);

    try {
      const secretRowV1 = {
        id: "s-gsc",
        org_id: "o",
        repo_id: "r",
        env_id: null,
        service: "gsc",
        ciphertext_b64: enc.ciphertextB64,
        iv_b64: enc.ivB64,
        kek_version: enc.kekVersion,
        enc_scheme: enc.encScheme,
        version: 1,
        updated_at: 1000,
      };

      const tok1 = await getGoogleAccessToken({
        db: d1,
        env: { KEK_B64: kekB64, KEK_VERSION: "1" },
        ownerAdminId: "a",
        secretRow: secretRowV1,
        scope: "https://www.googleapis.com/auth/webmasters.readonly",
      });
      expect(tok1).toBe("ya29.token_1_long");
      expect(fetchSpy).toHaveBeenCalledTimes(1);

      // expires_in: 86400 was clamped to 3600 -> expires_at = 2000 + 3600 = 5600
      const cacheRow = sqlite
        .prepare("SELECT expires_at FROM gtoken_cache WHERE secret_id = 's-gsc'")
        .get() as { expires_at: number };
      expect(cacheRow.expires_at).toBe(5600);

      // Second call with unchanged secret.updated_at hits cache without calling Google
      const tokCached = await getGoogleAccessToken({
        db: d1,
        env: { KEK_B64: kekB64, KEK_VERSION: "1" },
        ownerAdminId: "a",
        secretRow: secretRowV1,
        scope: "https://www.googleapis.com/auth/webmasters.readonly",
      });
      expect(tokCached).toBe("ya29.token_1_long");
      expect(fetchSpy).toHaveBeenCalledTimes(1);

      // Rotating secret (updated_at = 2500 > mint time 2000) invalidates cached token even though expires_at (5600) > now
      nowSpy.mockReturnValue(2_505 * 1000);
      const tokRotated = await getGoogleAccessToken({
        db: d1,
        env: { KEK_B64: kekB64, KEK_VERSION: "1" },
        ownerAdminId: "a",
        secretRow: { ...secretRowV1, version: 2, updated_at: 2500 },
        scope: "https://www.googleapis.com/auth/webmasters.readonly",
      });
      expect(tokRotated).toBe("ya29.token_2_long");
      expect(fetchSpy).toHaveBeenCalledTimes(2);
    } finally {
      sqlite.close();
      vi.unstubAllGlobals();
      nowSpy.mockRestore();
    }
  });
});

describe("inject: strip-then-set & response scrubbing", () => {
  it("strips caller auth, host, cf-*, x-nooops-*, forwarded, x-real-ip, x-client-ip, true-client-ip, origin, and referer headers", () => {
    const url = buildPinnedUpstreamUrl(OPENAI.base_url, "/v1/responses");
    const out = applyCredentialInjection(
      [
        ["authorization", "Bearer CALLER-FAKE"],
        ["AUTHORIZATION", "Bearer ALSO-FAKE"],
        ["Host", "vault.example.org"],
        ["CF-Connecting-IP", "1.2.3.4"],
        ["Forwarded", "for=1.2.3.4;proto=https"],
        ["X-Real-IP", "1.2.3.4"],
        ["X-Client-IP", "1.2.3.4"],
        ["True-Client-IP", "1.2.3.4"],
        ["Origin", "https://app.nooops.dev"],
        ["Referer", "https://app.nooops.dev/secret"],
        ["X-NoOops-Token", "secret"],
        ["Content-Type", "application/json"],
      ],
      url,
      OPENAI,
      "sk-real-key",
    );

    const lowerNames = out.headers.map(([k]) => k.toLowerCase());
    expect(lowerNames).toEqual(["content-type", "authorization"]);
    expect(out.headers[1]?.[1]).toBe("Bearer sk-real-key");
  });

  it("never leaks NoOops tokens sent via x-api-key, xi-api-key, or custom headers to upstream", () => {
    const url = buildPinnedUpstreamUrl(OPENAI.base_url, "/v1/responses");
    const out = applyCredentialInjection(
      [
        ["x-api-key", "nooops_dev_should_strip"],
        ["xi-api-key", "nooops_local_should_strip"],
        ["X-Custom-Header", "prefix NOOOPS_DCY_upper"],
        ["Content-Type", "application/json"],
      ],
      url,
      OPENAI,
      "sk-real-key",
    );
    expect(out.headers).toEqual([
      ["Content-Type", "application/json"],
      ["Authorization", "Bearer sk-real-key"],
    ]);
  });

  it("strips percent-encoded duplicate query param and encodes special chars in secret", () => {
    const url = buildPinnedUpstreamUrl(
      GEOCODING.base_url,
      "/maps/api/geocode/json?k%65y=CALLER&address=Toronto",
    );
    const out = applyCredentialInjection([], url, GEOCODING, "a&admin=1 b");
    expect(out.url.toString()).toBe(
      "https://maps.googleapis.com/maps/api/geocode/json?address=Toronto&key=a%26admin%3D1%20b",
    );
    expect(out.url.toString()).not.toContain("CALLER");
  });

  it("scrubs query-mode credential and upstream CORS headers from proxied responses", () => {
    const scrubbed = scrubResponseHeaders(
      [
        ["location", "http://maps.googleapis.com/maps/api/geocode/json?address=Toronto&key=REAL-KEY"],
        [
          "link",
          '<https://maps.googleapis.com/a?key=REAL-KEY&page=2>; rel="next", <https://maps.googleapis.com/a?page=3&k%65y=REAL-KEY>; rel="last"',
        ],
        ["Access-Control-Allow-Origin", "*"],
        ["Access-Control-Allow-Credentials", "true"],
        ["content-type", "application/json"],
      ],
      GEOCODING,
    );
    expect(scrubbed.map(([k]) => k.toLowerCase())).toEqual(["location", "link", "content-type"]);
    expect(scrubbed[0]?.[1]).toBe("http://maps.googleapis.com/maps/api/geocode/json?address=Toronto");
    expect(scrubbed[0]?.[1]).not.toContain("REAL-KEY");
    expect(scrubbed[1]?.[1]).toBe(
      '<https://maps.googleapis.com/a?page=2>; rel="next", <https://maps.googleapis.com/a?page=3>; rel="last"',
    );
    expect(scrubbed[1]?.[1]).not.toContain("REAL-KEY");
  });

  it("strips query string for audit logs", () => {
    expect(pathOnly("/maps/api/geocode/json?key=SECRET&address=x")).toBe("/maps/api/geocode/json");
  });
});

describe("optional read-only access", () => {
  it("allows unrestricted methods by default and with legacy write presets", () => {
    const legacy = '[{"methods":["GET","POST"],"path_prefix":"/v1/"}]';
    for (const policy of [presetRules(), presetRules("full"), legacy]) {
      for (const method of ["GET", "POST", "DELETE", "PATCH", "HEAD", "OPTIONS", "PROPFIND"]) {
        expect(permitsMethod(policy, method)).toBe(true);
      }
    }
  });
  it("keeps read-only intent across old and new presets", () => {
    for (const policy of [presetRules("read"), '[{"methods":["GET"],"path_prefix":"/domains"}]']) {
      expect(permitsMethod(policy, "GET")).toBe(true);
      expect(permitsMethod(policy, "HEAD")).toBe(true);
      expect(permitsMethod(policy, "POST")).toBe(false);
      expect(permitsMethod(policy, "DELETE")).toBe(false);
    }
    expect(permitsMethod("malformed", "PUT")).toBe(false);
  });
});

describe("provider access", () => {
  it.each(DEFAULT_CATALOGUE)("pins new routes to $id", service => {
    const url = buildPinnedUpstreamUrl(service.base_url, "/new/resource?limit=1");
    expect(url.origin).toBe(new URL(service.base_url).origin);
    expect(url.pathname).toBe("/new/resource");
    expect(permitsMethod(presetRules(), "PATCH")).toBe(true);
  });

  it("blocks credential echoes across chunk boundaries, encodings, and in headers while skipping < 8 char credentials", async () => {
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        for (const chunk of ["data: test-", "key", "123"]) controller.enqueue(new TextEncoder().encode(chunk));
        controller.close();
      },
    });
    await expect(new Response(guardCredentialEcho(body, "test-key123")).text()).rejects.toThrow();
    expect(scrubResponseHeaders([["X-Debug", "Bearer test-key123"]], OPENAI, "test-key123")).toEqual([]);

    const cred = "sk_live_abc+123/xyz";
    const b64 = btoa(cred);
    const b64url = b64.replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
    const lowerPct = encodeURIComponent(cred).replace(/%[0-9A-F]{2}/g, (m) => m.toLowerCase());
    for (const echoed of [b64, b64url, lowerPct]) {
      const stream = guardCredentialEcho(new Response(`leaked: ${echoed}`).body, cred);
      await expect(new Response(stream).text()).rejects.toThrow();
      expect(scrubResponseHeaders([["X-Leak", echoed]], OPENAI, cred)).toEqual([]);
    }

    // Credentials < 8 chars skip substring echo matching to avoid false positives & O(n^2) scans
    const shortStream = guardCredentialEcho(new Response('{"status":"abc","ok":true}').body, "abc");
    expect(await new Response(shortStream).text()).toBe('{"status":"abc","ok":true}');
    expect(scrubResponseHeaders([["X-Status", "abc"]], OPENAI, "abc")).toEqual([["X-Status", "abc"]]);
  });

  it("passes through binary bytes and partial matches", async () => {
    const bytes = new Uint8Array([0, 255, 97, 98, 97, 98]);
    const stream = guardCredentialEcho(new Response(bytes).body, "abc");
    expect(new Uint8Array(await new Response(stream).arrayBuffer())).toEqual(bytes);
  });
});
