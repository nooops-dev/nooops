import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { Hono } from "hono";
import { afterEach, beforeAll, beforeEach, describe, expect, it, vi } from "vitest";

vi.mock("./auth.js", async (load) => {
  const actual = await load<typeof import("./auth.js")>();
  return {
    ...actual,
    requireAdmin: async (c: any, next: () => Promise<void>) => {
      c.set("admin", { adminId: c.req.header("x-test-admin") ?? "a", username: "owner@example.org" });
      await next();
    },
    verifyAdminTotpStepUp: async (_db: unknown, _kek: unknown, _adminId: string, code: string) =>
      code === "123456"
        ? { ok: true as const }
        : { ok: false as const, error: "Invalid authenticator code", status: 401 as const },
  };
});

import { adminRoutes } from "./admin.js";
import { APPROVER_TTL_SEC, approverRoutes, notifyApproverSsh, notifyDecoyAlert, pushPayload } from "./approvers.js";
import { buildSecretAad, encryptWithAad, hmacSha256Hex, importKek, sha256Hex } from "./crypto.js";
import type { Env } from "./env.js";
import { proxyRoutes } from "./proxy.js";
import { b64urlDecode, b64urlEncode, decodeCbor, derToRawSignature, verifyAssertion, verifyRegistration } from "./webauthn.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");
const app = new Hono<{ Bindings: Env }>().route("/api/approver", approverRoutes).route("/api", adminRoutes).route("/s", proxyRoutes);

const ORIGIN = "https://nooops.dev";
const RP_ID = "nooops.dev";
const deviceToken = "nooops_dev_synthetic";
const credential = "synthetic-provider-key";
const kekB64 = btoa("x".repeat(32));
const PUSH_ENDPOINT = "https://web.push.apple.com/synthetic-endpoint";
const enc = new TextEncoder();
const sha = async (data: Uint8Array) => new Uint8Array(await crypto.subtle.digest("SHA-256", data as Uint8Array<ArrayBuffer>));
const cat = (...parts: Uint8Array[]) => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0));
  let at = 0;
  for (const p of parts) { out.set(p, at); at += p.length; }
  return out;
};

/** A software passkey: builds the same bytes a phone's authenticator would. */
class Passkey {
  credentialId = crypto.getRandomValues(new Uint8Array(16));
  counter = 0;
  private constructor(private pair: CryptoKeyPair, private x: Uint8Array, private y: Uint8Array) {}

  static async create(): Promise<Passkey> {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const jwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
    return new Passkey(pair, b64urlDecode(jwk.x!), b64urlDecode(jwk.y!));
  }

  private async authData(flags: number, attested: boolean, rpId = RP_ID): Promise<Uint8Array> {
    const head = cat(await sha(enc.encode(rpId)), new Uint8Array([flags | (attested ? 0x40 : 0)]),
      new Uint8Array([0, 0, (this.counter >> 8) & 0xff, this.counter & 0xff]));
    if (!attested) return head;
    // COSE_Key: {1: 2, 3: -7, -1: 1, -2: x, -3: y}
    const cose = cat(new Uint8Array([0xa5, 0x01, 0x02, 0x03, 0x26, 0x20, 0x01, 0x21, 0x58, 0x20]), this.x, new Uint8Array([0x22, 0x58, 0x20]), this.y);
    return cat(head, new Uint8Array(16), new Uint8Array([0, this.credentialId.length]), this.credentialId, cose);
  }

  private clientData(type: string, challenge: string, origin = ORIGIN): Uint8Array {
    return enc.encode(JSON.stringify({ type, challenge, origin, crossOrigin: false }));
  }

  async register(challenge: string, opts: { flags?: number; origin?: string; rpId?: string } = {}) {
    return {
      client_data_json: b64urlEncode(this.clientData("webauthn.create", challenge, opts.origin)),
      authenticator_data: b64urlEncode(await this.authData(opts.flags ?? 0x05, true, opts.rpId)),
    };
  }

  async assert(challenge: string, opts: { flags?: number; origin?: string; type?: string } = {}) {
    this.counter += 1;
    const authData = await this.authData(opts.flags ?? 0x05, false);
    const clientData = this.clientData(opts.type ?? "webauthn.get", challenge, opts.origin);
    const raw = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, this.pair.privateKey, cat(authData, await sha(clientData)) as Uint8Array<ArrayBuffer>));
    const derInt = (v: Uint8Array) => {
      let i = 0;
      while (i < v.length - 1 && v[i] === 0) i++;
      const body = v[i]! & 0x80 ? cat(new Uint8Array([0]), v.slice(i)) : v.slice(i);
      return cat(new Uint8Array([0x02, body.length]), body);
    };
    const seq = cat(derInt(raw.slice(0, 32)), derInt(raw.slice(32)));
    return {
      client_data_json: b64urlEncode(clientData),
      authenticator_data: b64urlEncode(authData),
      signature: b64urlEncode(cat(new Uint8Array([0x30, seq.length]), seq)),
    };
  }
}

describe("passkey verification", () => {
  const expectFor = (challenge: string) => ({ challenge, origin: ORIGIN, rpId: RP_ID });
  const fields = (o: { client_data_json: string; authenticator_data: string }) => ({
    clientDataJSON: b64urlDecode(o.client_data_json), authenticatorData: b64urlDecode(o.authenticator_data),
  });

  it("accepts a correct registration and rejects every altered one", async () => {
    const key = await Passkey.create();
    const reg = await verifyRegistration({ ...fields(await key.register("chal")), expect: expectFor("chal") });
    expect(reg.credentialId).toBe(b64urlEncode(key.credentialId));
    expect(reg.publicKeyJwk).toMatchObject({ kty: "EC", crv: "P-256" });
    expect(reg.backupEligible).toBe(false);
    expect(reg.backupState).toBe(false);

    const syncedReg = await verifyRegistration({
      ...fields(await key.register("chal-synced", { flags: 0x05 | 0x08 | 0x10 })),
      expect: expectFor("chal-synced"),
    });
    expect(syncedReg.backupEligible).toBe(true);
    expect(syncedReg.backupState).toBe(true);
    const syncedAssert = await verifyAssertion({
      ...fields(await key.assert("chal-assert-synced", { flags: 0x05 | 0x08 | 0x10 })),
      signature: b64urlDecode((await (async () => {
        key.counter -= 1;
        return (await key.assert("chal-assert-synced", { flags: 0x05 | 0x08 | 0x10 })).signature;
      })())),
      publicKeyJwk: syncedReg.publicKeyJwk,
      storedSignCount: 0,
      expect: expectFor("chal-assert-synced"),
    });
    expect(syncedAssert.backupEligible).toBe(true);
    expect(syncedAssert.backupState).toBe(true);
    const bad = [
      key.register("other"),
      key.register("chal", { origin: "https://evil.example" }),
      key.register("chal", { rpId: "evil.example" }),
      key.register("chal", { flags: 0x01 }), // touched, but no Face ID / fingerprint / PIN
      key.register("chal", { flags: 0x04 }),
    ];
    for (const attempt of bad) {
      await expect(verifyRegistration({ ...fields(await attempt), expect: expectFor("chal") })).rejects.toThrow();
    }
    const asGet = await key.assert("chal");
    await expect(verifyRegistration({ ...fields(asGet), expect: expectFor("chal") })).rejects.toThrow();
  });

  it("accepts a correct assertion and rejects forged, replayed or downgraded ones", async () => {
    const key = await Passkey.create();
    const reg = await verifyRegistration({ ...fields(await key.register("r")), expect: expectFor("r") });
    const check = async (a: Awaited<ReturnType<Passkey["assert"]>>, challenge: string, stored = 0, jwk = reg.publicKeyJwk) =>
      verifyAssertion({ ...fields(a), signature: b64urlDecode(a.signature), publicKeyJwk: jwk, storedSignCount: stored, expect: expectFor(challenge) });

    const good = await key.assert("c1");
    expect((await check(good, "c1")).signCount).toBe(1);
    await expect(check(good, "c2")).rejects.toThrow("challenge mismatch");
    await expect(check(good, "c1", 1)).rejects.toThrow("sign counter");
    await expect(check(await key.assert("c1", { flags: 0x01 }), "c1")).rejects.toThrow("user verification");
    await expect(check(await key.assert("c1", { origin: "https://evil.example" }), "c1")).rejects.toThrow("origin");
    await expect(check(await key.assert("c1", { type: "webauthn.create" }), "c1")).rejects.toThrow("ceremony");

    const tampered = await key.assert("c1");
    const auth = b64urlDecode(tampered.authenticator_data);
    auth[36] = auth[36]! ^ 1;
    await expect(check({ ...tampered, authenticator_data: b64urlEncode(auth) }, "c1")).rejects.toThrow("signature invalid");

    const other = await Passkey.create();
    const otherReg = await verifyRegistration({ ...fields(await other.register("r")), expect: expectFor("r") });
    await expect(check(await key.assert("c1"), "c1", 0, otherReg.publicKeyJwk)).rejects.toThrow("signature invalid");
  });

  it("verifies what a real Chromium passkey produced (recorded fixture)", async () => {
    const o = JSON.parse(readFileSync(new URL("./fixtures/chromium-passkey.json", import.meta.url), "utf8"));
    const want = (challenge: string) => ({ challenge, origin: o.origin as string, rpId: "localhost" });
    const reg = await verifyRegistration({ ...fields(o.reg), expect: want(o.regChallenge) });
    expect(reg.credentialId).toBe(o.rawId);
    let count = reg.signCount;
    for (const a of o.assertions) {
      count = (await verifyAssertion({ ...fields(a), signature: b64urlDecode(a.signature), publicKeyJwk: reg.publicKeyJwk, storedSignCount: count, expect: want(a.challenge) })).signCount;
    }
    const [a1, a2] = o.assertions;
    await expect(verifyAssertion({ ...fields(a1), signature: b64urlDecode(a1.signature), publicKeyJwk: reg.publicKeyJwk, storedSignCount: 0, expect: want(a2.challenge) }))
      .rejects.toThrow("challenge mismatch");
    await expect(verifyAssertion({ ...fields(a2), signature: b64urlDecode(a1.signature), publicKeyJwk: reg.publicKeyJwk, storedSignCount: 0, expect: want(a2.challenge) }))
      .rejects.toThrow("signature invalid");
  });

  it("parses signatures and key data strictly", () => {
    expect(() => derToRawSignature(new Uint8Array([0x30, 0x02, 0x02, 0x00]))).toThrow();
    expect(() => derToRawSignature(new Uint8Array(70))).toThrow();
    expect(() => decodeCbor(new Uint8Array([0xbf]))).toThrow();
    expect(() => decodeCbor(new Uint8Array([0x58, 0x20, 0x01]))).toThrow();
    expect(decodeCbor(new Uint8Array([0xa1, 0x01, 0x26]))[0]).toEqual(new Map([[1, -7]]));
  });
});

describe("lock-screen text", () => {
  const approval = { id: "apr_1", method: "DELETE", host: "api.github.com", device_name: "laptop", severity: "critical", scope: "team/project", service: "github-rw", path: "/repos/team/project" };
  it("never carries the path, project or body, and can be reduced to nothing specific", () => {
    const full = JSON.stringify(pushPayload(approval, "full"));
    expect(full).toContain("DELETE on api.github.com from laptop");
    for (const hidden of ["/repos", "team/project", "github-rw"]) expect(full).not.toContain(hidden);
    const minimal = pushPayload(approval, "minimal");
    expect(minimal).toEqual({ approval_id: "apr_1", title: "Approval needed", body: "Open NoOops to review.", severity: "critical" });
  });
});

describe("phone approver", () => {
  let db: InstanceType<typeof DatabaseSync>;
  let nowMs: number;
  let vapid: { VAPID_PUBLIC_KEY: string; VAPID_PRIVATE_KEY: string };
  let pushStatus: number | "throw";
  const upstream = vi.fn();
  const pushes: { url: string; init: RequestInit }[] = [];

  beforeAll(async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign"])) as CryptoKeyPair;
    vapid = {
      VAPID_PUBLIC_KEY: b64urlEncode(new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer)),
      VAPID_PRIVATE_KEY: ((await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey).d!,
    };
  });

  const D1 = () =>
    ({
      prepare: (sql: string) => {
        const bound = (args: (string | number | null)[]) => ({
          first: () => db.prepare(sql).get(...args) ?? null,
          all: () => ({ results: db.prepare(sql).all(...args) }),
          run: () => ({ meta: db.prepare(sql).run(...args) }),
        });
        return { ...bound([]), bind: (...args: (string | number | null)[]) => bound(args) };
      },
      batch: async (stmts: { run: () => unknown }[]) => stmts.map((s) => s.run()),
    }) as unknown as D1Database;

  const env = (extra: Partial<Env> = {}) =>
    ({ DB: D1(), KEK_B64: kekB64, KEK_VERSION: "1", APP_ORIGIN: ORIGIN, APPROVAL_HOLD_MS: "0", ...vapid, ...extra }) as Env;

  const admin = (method: string, route: string, body?: unknown, headers: Record<string, string> = {}, extraEnv: Partial<Env> = {}) =>
    app.request("/api" + route, {
      method, body: body === undefined ? undefined : JSON.stringify(body), headers: { "content-type": "application/json", ...headers },
    }, env(extraEnv));

  let cookie = "";
  const phone = (method: string, route: string, body?: unknown, headers: Record<string, string> = {}) =>
    app.request("/api/approver" + route, {
      method,
      body: body === undefined ? undefined : JSON.stringify(body),
      headers: {
        "content-type": "application/json", cookie,
        ...(method === "GET" ? {} : { origin: ORIGIN, "x-nooops-approver": "1" }),
        ...headers,
      },
    }, env());

  const deleteRepo = (extraEnv: Partial<Env> = {}) =>
    app.request("/s/team/project/github-rw/repos/team/project", {
      method: "DELETE", headers: { authorization: "Bearer " + deviceToken, "user-agent": "agent/1.0" },
    }, env(extraEnv));

  const subscription = (endpoint = PUSH_ENDPOINT) => ({
    endpoint,
    keys: {
      p256dh: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
      auth: "BTBZMqHH6r4Tts7J_aSIgg",
    },
  });

  async function enroll(key: Passkey, overrides: Record<string, unknown> = {}) {
    const options = (await (await admin("POST", "/approvers/enroll/options")).json()) as { challenge: string };
    const res = await admin("POST", "/approvers/enroll", {
      totp_code: "123456", label: "My phone", subscription: subscription(), passkey: await key.register(options.challenge), ...overrides,
    });
    const set = res.headers.get("set-cookie");
    if (res.status === 200 && set) cookie = set.split(";")[0]!;
    return { res, setCookie: set };
  }

  async function verifyPhone(key: Passkey) {
    const { challenge } = (await (await phone("POST", "/verify/challenge")).json()) as { challenge: string };
    return phone("POST", "/verify", await key.assert(challenge));
  }

  async function heldApproval(): Promise<string> {
    const res = await deleteRepo();
    expect(res.status).toBe(403);
    return ((await res.json()) as { error: { approval_id: string } }).error.approval_id;
  }

  const stateOf = (id: string) => (db.prepare("SELECT state FROM approvals WHERE id = ?").get(id) as { state: string }).state;
  const outcomes = () => (db.prepare("SELECT outcome FROM audit_log ORDER BY rowid").all() as { outcome: string }[]).map((r) => r.outcome);

  beforeEach(async () => {
    cookie = "";
    pushStatus = 201;
    pushes.length = 0;
    upstream.mockReset();
    upstream.mockImplementation(async () => Response.json({ ok: true }));
    vi.stubGlobal("fetch", async (url: string, init: RequestInit) => {
      if (/^https:\/\/(web\.push\.apple\.com|fcm\.googleapis\.com|ntfy\.sh)\//.test(String(url))) {
        pushes.push({ url: String(url), init });
        if (pushStatus === "throw") throw new Error("network down");
        return new Response(null, { status: pushStatus });
      }
      return upstream(url, init);
    });
    nowMs = 1800000000000;
    vi.spyOn(Date, "now").mockImplementation(() => nowMs);
    db = new DatabaseSync(":memory:");
    db.exec("PRAGMA foreign_keys = ON");
    const dir = new URL("../migrations/", import.meta.url);
    for (const file of readdirSync(dir).filter((f) => f.endsWith(".sql")).sort()) {
      db.exec(readFileSync(new URL(file, dir), "utf8"));
    }
    db.exec(`
      INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, created_at)
        VALUES ('a', 'a@example.org', '', '', '', '', 0), ('b', 'b@example.org', '', '', '', '', 0);
      INSERT INTO orgs(id, slug, display_name, owner_admin_id, created_at) VALUES ('o', 'team', 'Team', 'a', 0);
      INSERT INTO repos(id, org_id, name, created_at) VALUES ('r', 'o', 'project', 0);
    `);
    db.prepare(`INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id, max_calls)
      VALUES ('d', 'laptop', ?, '["team/project"]', '', '', 0, 0, 'a', 100)`).run(await sha256Hex(deviceToken));
    const kek = await importKek(kekB64);
    const encd = await encryptWithAad(kek, credential, buildSecretAad({ secretId: "k", orgId: "o", repoId: "r", service: "github-rw" }));
    db.prepare(`INSERT INTO secrets(id, org_id, repo_id, service, ciphertext_b64, iv_b64, key_length, updated_at, rate_per_minute)
      VALUES ('k', 'o', 'r', 'github-rw', ?, ?, ?, 0, 1000)`).run(encd.ciphertextB64, encd.ivB64, credential.length);
  });

  afterEach(() => {
    db.close();
    vi.unstubAllGlobals();
    vi.restoreAllMocks();
  });

  it("enrols a phone with a fresh code and gives it a locked-down credential", async () => {
    const key = await Passkey.create();
    expect(((await (await admin("GET", "/approvers")).json()) as { approver: unknown; available: boolean })).toMatchObject({ approver: null, available: true });
    const { res, setCookie } = await enroll(key);
    expect(res.status).toBe(200);
    expect(setCookie).toMatch(/^nooops_approver=nooops_apv_[\w-]+; Path=\/api\/approver; HttpOnly; SameSite=Strict; Max-Age=\d+$/);
    const stored = db.prepare("SELECT token_hash, passkey_public_key, verified_at FROM approvers").get() as Record<string, unknown>;
    expect(stored.token_hash).toBe(await sha256Hex(cookie.split("=")[1]!));
    expect(JSON.stringify(stored)).not.toContain(cookie.split("=")[1]!);
    expect(stored.passkey_public_key).not.toContain('"d"');
    expect(stored.verified_at).toBeNull();
    expect(outcomes()).toContain("approver_enrolled");
    const status = (await (await admin("GET", "/approvers")).json()) as { approver: Record<string, unknown> };
    expect(status.approver).toMatchObject({ label: "My phone", verified: false, lock_screen_detail: "full" });
    expect(JSON.stringify(status)).not.toContain("web.push.apple.com");
  });

  it("refuses enrolment without a code, with a reused challenge, or to an unknown notification host", async () => {
    const key = await Passkey.create();
    expect((await enroll(key, { totp_code: undefined })).res.status).toBe(400);
    expect((await enroll(key, { totp_code: "000000" })).res.status).toBe(401);
    for (const endpoint of ["https://nooops.dev/api/approvals", "https://evil.example/push", "http://web.push.apple.com/x"]) {
      expect((await enroll(key, { subscription: subscription(endpoint) })).res.status, endpoint).toBe(400);
    }
    const options = (await (await admin("POST", "/approvers/enroll/options")).json()) as { challenge: string };
    const passkey = await key.register(options.challenge);
    expect((await admin("POST", "/approvers/enroll", { totp_code: "123456", subscription: subscription(), passkey })).status).toBe(200);
    expect((await admin("POST", "/approvers/enroll", { totp_code: "123456", subscription: subscription(), passkey })).status).toBe(400);
    expect((await admin("POST", "/approvers/enroll/options", undefined, {}, { VAPID_PRIVATE_KEY: undefined })).status).toBe(503);
    expect(db.prepare("SELECT COUNT(*) AS n FROM approvers").get()).toEqual({ n: 1 });
  });

  it("sends one notification when a request is held, with no request details in transit headers", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await heldApproval();
    expect(pushes).toHaveLength(0); // an untested phone gets nothing
    expect((await verifyPhone(key)).status).toBe(200);
    db.exec("DELETE FROM approvals");

    const id = await heldApproval();
    await heldApproval(); // the same request again attaches to the same approval
    expect(pushes).toHaveLength(1);
    const { url, init } = pushes[0]!;
    expect(url).toBe(PUSH_ENDPOINT);
    const headers = new Headers(init.headers);
    expect(headers.get("content-encoding")).toBe("aes128gcm");
    expect(headers.get("ttl")).toBe("300");
    expect(headers.get("authorization")).toMatch(/^vapid t=[\w-]+\.[\w-]+\.[\w-]+, k=/);
    const sent = new TextDecoder("latin1").decode(init.body as Uint8Array);
    for (const hidden of ["repos", "team", "laptop", "DELETE", credential, deviceToken]) expect(sent).not.toContain(hidden);
    expect(db.prepare("SELECT push_sent_at, push_error FROM approvals WHERE id = ?").get(id)).toEqual({ push_sent_at: 1800000000, push_error: null });
    expect(outcomes()).toContain("approval_push_sent");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("keeps the request held when the notification fails", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    pushStatus = 410;
    const id = await heldApproval();
    expect(stateOf(id)).toBe("pending");
    expect(db.prepare("SELECT push_error FROM approvers").get()).toEqual({ push_error: "subscription_gone" });
    expect(outcomes()).toContain("approval_push_failed");
    expect(((await (await admin("GET", "/approvers")).json()) as { approver: { push_problem: boolean } }).approver.push_problem).toBe(true);

    pushStatus = "throw";
    db.exec("DELETE FROM approvals");
    expect(stateOf(await heldApproval())).toBe("pending");
    expect(upstream).not.toHaveBeenCalled();
  });

  it("stops notifying after 10 in 10 minutes but still holds the request", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    for (let i = 0; i < 10; i++) {
      db.prepare(`INSERT INTO approvals(id, owner_admin_id, device_id, device_name, agent_label, request_hash, scope, service, method, host, path, rule_ids_json, summary, severity, state, created_at, expires_at, push_sent_at)
        VALUES (?, 'a', 'd', '', '', ?, '', '', 'DELETE', '', '/', '[]', '', 'high', 'denied', ?, ?, ?)`).run("old" + i, "h" + i, 1800000000 - 60, 1800000000 - 60, 1800000000 - 60);
    }
    const id = await heldApproval();
    expect(pushes).toHaveLength(0);
    expect(stateOf(id)).toBe("pending");
    expect(db.prepare("SELECT push_error FROM approvals WHERE id = ?").get(id)).toEqual({ push_error: "rate_limited" });
  });

  it("approves only with Face ID or fingerprint for that exact request, once (S7)", async () => {
    const key = await Passkey.create();
    await enroll(key);
    const id = await heldApproval();

    // Before the enrolment test passes, the phone cannot approve.
    expect((await phone("POST", `/approvals/${id}/challenge`)).status).toBe(409);
    expect((await verifyPhone(key)).status).toBe(200);

    const list = (await (await phone("GET", "/approvals")).json()) as { approvals: Record<string, unknown>[] };
    expect(list.approvals).toHaveLength(1);
    expect(list.approvals[0]).toMatchObject({ id, method: "DELETE", host: "api.github.com", path: "/repos/team/project", device_name: "laptop" });
    expect(list.approvals[0]).not.toHaveProperty("request_hash");
    expect(list.approvals[0]).not.toHaveProperty("challenge_nonce");

    // No assertion, or one made without user verification, approves nothing.
    expect((await phone("POST", `/approvals/${id}/approve`, {})).status).toBe(400);
    let ch = (await (await phone("POST", `/approvals/${id}/challenge`)).json()) as { challenge: string };
    expect((await phone("POST", `/approvals/${id}/approve`, await key.assert(ch.challenge, { flags: 0x01 }))).status).toBe(403);
    expect(stateOf(id)).toBe("pending");

    // A prompt answered for a different challenge is useless here.
    await phone("POST", `/approvals/${id}/challenge`);
    expect((await phone("POST", `/approvals/${id}/approve`, await key.assert("some-other-challenge"))).status).toBe(403);

    // Someone else's passkey does not work.
    ch = (await (await phone("POST", `/approvals/${id}/challenge`)).json()) as { challenge: string };
    expect((await phone("POST", `/approvals/${id}/approve`, await (await Passkey.create()).assert(ch.challenge))).status).toBe(403);
    expect(stateOf(id)).toBe("pending");
    expect(upstream).not.toHaveBeenCalled();

    ch = (await (await phone("POST", `/approvals/${id}/challenge`)).json()) as { challenge: string };
    const assertion = await key.assert(ch.challenge);
    expect((await phone("POST", `/approvals/${id}/approve`, assertion)).status).toBe(200);
    expect(stateOf(id)).toBe("approved");
    // The same answer cannot be used again.
    expect((await phone("POST", `/approvals/${id}/approve`, assertion)).status).toBe(400);

    expect((await deleteRepo()).status).toBe(200);
    expect(upstream).toHaveBeenCalledOnce();
    expect(stateOf(id)).toBe("consumed");
    expect((await deleteRepo()).status).toBe(403);
    expect(upstream).toHaveBeenCalledOnce();
  });

  it("rejects a passkey answer replayed against another approval (S7)", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    const first = await heldApproval();
    const second = ((await (await app.request("/s/team/project/github-rw/repos/team/other", {
      method: "DELETE", headers: { authorization: "Bearer " + deviceToken },
    }, env())).json()) as { error: { approval_id: string } }).error.approval_id;

    const ch1 = (await (await phone("POST", `/approvals/${first}/challenge`)).json()) as { challenge: string };
    const ch2 = (await (await phone("POST", `/approvals/${second}/challenge`)).json()) as { challenge: string };
    expect(ch1.challenge).not.toBe(ch2.challenge);
    const forFirst = await key.assert(ch1.challenge);
    expect((await phone("POST", `/approvals/${second}/approve`, forFirst)).status).toBe(403);
    expect(stateOf(second)).toBe("pending");
    expect(stateOf(first)).toBe("pending");
    // An expired prompt is also refused.
    const ch = (await (await phone("POST", `/approvals/${first}/challenge`)).json()) as { challenge: string };
    const late = await key.assert(ch.challenge);
    nowMs += 121_000;
    expect((await phone("POST", `/approvals/${first}/approve`, late)).status).toBe(400);
    expect(stateOf(first)).toBe("pending");
  });

  it("lets the phone deny without a passkey and blocks cross-site, device and unknown callers", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    const id = await heldApproval();

    expect((await phone("POST", `/approvals/${id}/deny`, undefined, { origin: "https://evil.example" })).status).toBe(403);
    expect((await phone("POST", `/approvals/${id}/deny`, undefined, { "x-nooops-approver": "" })).status).toBe(403);
    expect((await phone("GET", "/approvals", undefined, { authorization: "Bearer " + deviceToken })).status).toBe(403);
    expect((await phone("POST", `/approvals/${id}/deny`, undefined, { "x-api-key": deviceToken })).status).toBe(403);
    for (const bad of ["", "nooops_approver=nooops_apv_wrong", "nooops_approver=" + deviceToken, "nooops_session=" + cookie.split("=")[1]]) {
      expect((await phone("GET", "/approvals", undefined, { cookie: bad })).status, bad).toBe(401);
      expect((await phone("POST", `/approvals/${id}/deny`, undefined, { cookie: bad })).status, bad).toBe(401);
    }
    expect(stateOf(id)).toBe("pending");

    expect((await phone("GET", `/approvals/${id}`)).status).toBe(200);
    expect((await phone("GET", "/approvals/apr_missing")).status).toBe(404);
    expect((await phone("POST", `/approvals/${id}/deny`)).status).toBe(200);
    expect(stateOf(id)).toBe("denied");
    expect((await phone("POST", `/approvals/${id}/challenge`)).status).toBe(409);
    expect(upstream).not.toHaveBeenCalled();
  });

  const riskyDelete = (n: number) =>
    app.request(`/s/team/project/github-rw/repos/team/project/git/refs/heads/branch-${n}`, {
      method: "DELETE", headers: { authorization: "Bearer " + deviceToken, "user-agent": "agent/1.0" },
    }, env());
  const ordinaryRead = () =>
    app.request("/s/team/project/github-rw/repos/team/project", {
      method: "GET", headers: { authorization: "Bearer " + deviceToken, "user-agent": "agent/1.0" },
    }, env());
  const errorOf = async (res: Response) => ((await res.json()) as { error: { status: string; approval_id: string | null } }).error;

  it("turns 20 rapid risky requests into at most 2 notifications, all blocked and all recorded (M3)", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);

    const results = await Promise.all(Array.from({ length: 20 }, (_, i) => riskyDelete(i)));
    expect(results.every((r) => r.status === 403)).toBe(true);
    expect(pushes.length).toBeGreaterThanOrEqual(1);
    expect(pushes.length).toBeLessThanOrEqual(2);
    expect(upstream).not.toHaveBeenCalled();

    const rows = db.prepare("SELECT state, push_sent_at, push_error FROM approvals").all() as { state: string; push_sent_at: number | null; push_error: string | null }[];
    expect(rows).toHaveLength(5); // max waiting per device
    expect(rows.every((r) => r.state === "pending")).toBe(true);
    expect(rows.filter((r) => r.push_sent_at !== null)).toHaveLength(2);
    expect(rows.filter((r) => r.push_error === "collapsed")).toHaveLength(3);
    const log = outcomes();
    expect(log.filter((o) => o === "approval_created")).toHaveLength(5);
    expect(log.filter((o) => o === "approval_denied")).toHaveLength(15); // refused: too many waiting
    expect(log.filter((o) => o === "approval_push_sent")).toHaveLength(2);

    // Once those have run out of time, the phone is told about a new request again.
    nowMs += 301_000;
    await riskyDelete(99);
    expect(pushes.length).toBe(3);
  });

  it("lets the phone pause a device for an hour: risky requests are refused silently, ordinary ones still work (M3)", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    const id = await heldApproval();
    const other = (await errorOf(await riskyDelete(1))).approval_id!;
    pushes.length = 0;

    expect((await phone("POST", `/approvals/${id}/quiet-deny`, undefined, { origin: "https://evil.example" })).status).toBe(403);
    expect((await phone("POST", `/approvals/${id}/quiet-deny`, undefined, { cookie: "" })).status).toBe(401);
    expect((await phone("POST", "/approvals/apr_missing/quiet-deny")).status).toBe(404);
    expect(stateOf(id)).toBe("pending");

    const res = await phone("POST", `/approvals/${id}/quiet-deny`, { minutes: 0 }); // the phone cannot choose the length
    expect(res.status).toBe(200);
    expect(await res.json()).toEqual({ ok: true, quiet_deny_until: 1800000000 + 3600 });
    expect(db.prepare("SELECT state, deny_reason FROM approvals WHERE id IN (?, ?)").all(id, other)).toEqual([
      { state: "denied", deny_reason: "quiet_deny" }, { state: "denied", deny_reason: "quiet_deny" },
    ]);
    expect(outcomes()).toContain("device_quiet_deny_set");

    const blocked = await riskyDelete(2);
    expect(blocked.status).toBe(403);
    expect((await errorOf(blocked)).status).toBe("approval_denied");
    expect(db.prepare("SELECT COUNT(*) AS n FROM approvals WHERE state = 'pending'").get()).toEqual({ n: 0 });
    expect(pushes).toHaveLength(0);
    expect(upstream).not.toHaveBeenCalled();
    expect((await ordinaryRead()).status).toBe(200);
    expect(upstream).toHaveBeenCalledTimes(1);

    const list = (await (await admin("GET", "/approvals")).json()) as { paused_devices: unknown[] };
    expect(list.paused_devices).toEqual([{ id: "d", name: "laptop", quiet_deny_until: 1800000000 + 3600 }]);

    // The pause ends by itself after an hour...
    nowMs += 3601_000;
    expect(await errorOf(await riskyDelete(3))).toMatchObject({ status: "approval_pending" });
  });

  it("lets the owner pause and resume from the dashboard, with strict input checks (M3)", async () => {
    db.prepare(`INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id)
      VALUES ('other', 'theirs', 'x', '[]', '', '', 0, 0, 'b')`).run();
    for (const minutes of [-1, 1.5, 1441, "60"]) {
      expect((await admin("POST", "/devices/d/quiet-deny", { minutes })).status, String(minutes)).toBe(400);
    }
    expect((await admin("POST", "/devices/missing/quiet-deny", { minutes: 60 })).status).toBe(404);
    expect((await admin("POST", "/devices/other/quiet-deny", { minutes: 60 })).status).toBe(404);
    expect(db.prepare("SELECT quiet_deny_until FROM devices WHERE id = 'other'").get()).toEqual({ quiet_deny_until: null });

    expect((await admin("POST", "/devices/d/quiet-deny", { minutes: 30 })).status).toBe(200);
    expect(await errorOf(await riskyDelete(1))).toMatchObject({ status: "approval_denied" });
    expect((await admin("POST", "/devices/d/quiet-deny", { minutes: 0 })).status).toBe(400);
    expect((await admin("POST", "/devices/d/quiet-deny", { minutes: 0, totp_code: "123456" })).status).toBe(200);
    expect(await errorOf(await riskyDelete(1))).toMatchObject({ status: "approval_pending" });
    expect(outcomes().filter((o) => o.startsWith("device_quiet_deny"))).toEqual(["device_quiet_deny_set", "device_quiet_deny_cleared"]);
    expect(((await (await admin("GET", "/approvals")).json()) as { paused_devices: unknown[] }).paused_devices).toEqual([]);
  });

  it("lets the phone revoke the device behind a request; it then has no access at all (M3)", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    const id = await heldApproval();
    db.exec("INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, created_at) VALUES ('c', 'c@example.org', '', '', '', '', 0)");
    db.prepare(`INSERT INTO approvals(id, owner_admin_id, device_id, device_name, agent_label, request_hash, scope, service, method, host, path, rule_ids_json, summary, severity, state, created_at, expires_at)
      VALUES ('apr_theirs', 'b', 'd', '', '', 'h', '', '', 'DELETE', '', '/', '[]', '', 'high', 'pending', 1800000000, 1800000300)`).run();

    expect((await phone("POST", "/approvals/apr_theirs/revoke-device")).status).toBe(404); // another account's request
    expect((await phone("POST", `/approvals/${id}/revoke-device`, undefined, { "x-nooops-approver": "" })).status).toBe(403);
    expect(db.prepare("SELECT revoked_at FROM devices WHERE id = 'd'").get()).toEqual({ revoked_at: null });

    expect((await phone("POST", `/approvals/${id}/revoke-device`)).status).toBe(200);
    expect(db.prepare("SELECT revoked_at FROM devices WHERE id = 'd'").get()).toEqual({ revoked_at: 1800000000 });
    expect(db.prepare("SELECT state, deny_reason FROM approvals WHERE id = ?").get(id)).toEqual({ state: "denied", deny_reason: "device_revoked" });
    expect(outcomes()).toContain("device_revoked");
    expect([401, 403]).toContain((await ordinaryRead()).status);
    expect(upstream).not.toHaveBeenCalled();
  });

  it("keeps accounts apart, and a replaced or removed phone stops working", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    const id = await heldApproval();
    const oldCookie = cookie;

    // Another account's phone cannot see or decide this approval (and cannot list approvals until verified).
    const otherKey = await Passkey.create();
    const options = (await (await admin("POST", "/approvers/enroll/options", undefined, { "x-test-admin": "b" })).json()) as { challenge: string };
    const other = await admin("POST", "/approvers/enroll", { totp_code: "123456", subscription: subscription(), passkey: await otherKey.register(options.challenge) }, { "x-test-admin": "b" });
    cookie = other.headers.get("set-cookie")!.split(";")[0]!;
    expect((await phone("GET", "/approvals")).status).toBe(403);
    await verifyPhone(otherKey);
    expect(((await (await phone("GET", "/approvals")).json()) as { approvals: unknown[] }).approvals).toEqual([]);
    expect((await phone("GET", `/approvals/${id}`)).status).toBe(404);
    expect((await phone("POST", `/approvals/${id}/deny`)).status).toBe(404);
    expect(stateOf(id)).toBe("pending");

    // Setting up a new phone stages in pending_approvers without cutting off the verified incumbent until /verify succeeds (M4).
    cookie = oldCookie;
    const newKey = await Passkey.create();
    const stagedEnroll = await enroll(newKey);
    expect(stagedEnroll.res.status).toBe(200);
    expect(await stagedEnroll.res.json()).toMatchObject({ pending_verification: true });
    expect(db.prepare("SELECT COUNT(*) AS n FROM approvers WHERE owner_admin_id = 'a'").get()).toEqual({ n: 1 });
    expect(db.prepare("SELECT COUNT(*) AS n FROM pending_approvers WHERE owner_admin_id = 'a'").get()).toEqual({ n: 1 });
    // Old verified phone STILL works while new phone is unverified!
    expect((await phone("GET", "/approvals", undefined, { cookie: oldCookie })).status).toBe(200);
    expect((await phone("GET", "/approvals")).status).toBe(403);
    expect(await (await phone("GET", "/status")).json()).toEqual({ enrolled: true, verified: false });

    // Once the replacement phone proves possession via /verify, it atomically promotes and cuts off oldCookie.
    await verifyPhone(newKey);
    expect(db.prepare("SELECT COUNT(*) AS n FROM pending_approvers WHERE owner_admin_id = 'a'").get()).toEqual({ n: 0 });
    expect((await phone("GET", "/approvals", undefined, { cookie: oldCookie })).status).toBe(401);
    expect((await phone("GET", "/approvals")).status).toBe(200);

    // Removing it needs a code and cuts it off at once.
    expect((await admin("DELETE", "/approvers", {})).status).toBe(400);
    expect((await admin("DELETE", "/approvers", { totp_code: "000000" })).status).toBe(401);
    expect((await admin("DELETE", "/approvers", { totp_code: "123456" })).status).toBe(200);
    expect((await phone("GET", "/approvals")).status).toBe(401);
    expect(outcomes()).toContain("approver_removed");
  });

  it("rejects device credentials on the enrolment endpoints and lets the owner hide lock-screen details", async () => {
    const key = await Passkey.create();
    await enroll(key);
    for (const [method, route] of [["GET", "/approvers"], ["POST", "/approvers/enroll/options"], ["POST", "/approvers/enroll"], ["POST", "/approvers/test"], ["DELETE", "/approvers"]] as const) {
      expect((await admin(method, route, method === "GET" ? undefined : { totp_code: "123456" }, { authorization: "Bearer " + deviceToken })).status, route).toBe(403);
    }
    expect((await admin("PATCH", "/approvers", { lock_screen_detail: "loud" })).status).toBe(400);
    expect((await admin("PATCH", "/approvers", { lock_screen_detail: "minimal" })).status).toBe(200);
    expect(db.prepare("SELECT lock_screen_detail FROM approvers").get()).toEqual({ lock_screen_detail: "minimal" });
    expect((await admin("POST", "/approvers/test")).status).toBe(200);
    expect(pushes).toHaveLength(1);
    pushStatus = 410;
    expect((await admin("POST", "/approvers/test")).status).toBe(502);

    // Rate limit on POST /approvers/test: max 5 per 10 minutes (M15)
    pushStatus = 201;
    expect((await admin("POST", "/approvers/test")).status).toBe(200); // 3
    expect((await admin("POST", "/approvers/test")).status).toBe(200); // 4
    expect((await admin("POST", "/approvers/test")).status).toBe(200); // 5
    const sixthTest = await admin("POST", "/approvers/test");
    expect(sixthTest.status).toBe(429);
    expect(Number(sixthTest.headers.get("retry-after"))).toBeGreaterThanOrEqual(1);
  });

  it("blocks 15-minute pattern grants on critical approvals from the phone (H4)", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    const id = await heldApproval(); // DELETE /repos/team/project is critical

    const chRes = await phone("POST", `/approvals/${id}/challenge`, { allow_pattern_minutes: 15 });
    expect(chRes.status).toBe(400);
    expect(await chRes.json()).toMatchObject({
      error: "15-minute pattern grants are not allowed for critical actions",
    });

    // Even if a normal challenge is requested, passing allow_pattern_minutes: 15 on /approve is rejected
    const normalCh = (await (await phone("POST", `/approvals/${id}/challenge`)).json()) as { challenge: string };
    const approveRes = await phone("POST", `/approvals/${id}/approve`, {
      ...(await key.assert(normalCh.challenge)),
      allow_pattern_minutes: 15,
    });
    expect(approveRes.status).toBe(400);
    expect(stateOf(id)).toBe("pending");
  });

  it("honors lock_screen_detail='minimal' for decoy alert pushes (M15)", async () => {
    const key = await Passkey.create();
    await enroll(key);
    await verifyPhone(key);
    expect((await admin("PATCH", "/approvers", { lock_screen_detail: "minimal" })).status).toBe(200);
    await notifyDecoyAlert(env(), "a", "secret-laptop-name", "canary", "203.0.113.1");
    expect(pushes).toHaveLength(1);
    expect(outcomes()).toContain("approval_push_sent");
  });

  it("pairs a native ES256 approver with a one-time code, supports Bearer auth, and approves with raw or DER signatures", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const pubJwk = (await crypto.subtle.exportKey("jwk", pair.publicKey)) as JsonWebKey;
    const privJwk = (await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey;

    const signRaw = async (chal: string) =>
      new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, pair.privateKey, enc.encode(chal) as Uint8Array<ArrayBuffer>));
    const signDer = async (chal: string) => {
      const raw = await signRaw(chal);
      const derInt = (v: Uint8Array) => {
        let i = 0;
        while (i < v.length - 1 && v[i] === 0) i++;
        const body = v[i]! & 0x80 ? cat(new Uint8Array([0]), v.slice(i)) : v.slice(i);
        return cat(new Uint8Array([0x02, body.length]), body);
      };
      const seq = cat(derInt(raw.slice(0, 32)), derInt(raw.slice(32)));
      return cat(new Uint8Array([0x30, seq.length]), seq);
    };

    // Issuing a pairing code requires TOTP step-up.
    expect((await admin("POST", "/approvers/pair-code", { label: "Pixel" })).status).toBe(400);
    expect((await admin("POST", "/approvers/pair-code", { label: "Pixel", totp_code: "000000" })).status).toBe(401);
    const codeRes = await admin("POST", "/approvers/pair-code", { label: "Pixel", totp_code: "123456" });
    expect(codeRes.status).toBe(200);
    const { code, server_url } = (await codeRes.json()) as { code: string; server_url: string };
    expect(code).toMatch(/^[A-Z2-9]{4}-[A-Z2-9]{4}$/);
    expect(server_url).toBe(ORIGIN);

    // Reject private JWK and insecure UnifiedPush URL.
    const rawPair = (body: unknown) =>
      app.fetch(new Request(`${ORIGIN}/api/approver/pair`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify(body),
      }), env());

    expect((await rawPair({ code, public_key_jwk: privJwk })).status).toBe(400);
    expect((await rawPair({ code, public_key_jwk: pubJwk, push_transport: "unifiedpush", push_endpoint: "http://ntfy.example/topic" })).status).toBe(400);
    const keys = { push_p256dh: subscription().keys.p256dh, push_auth: subscription().keys.auth };
    for (const bad of [
      { push_endpoint: "https://ntfy.sh/upTopic?up=1" }, // no encryption keys
      { push_endpoint: "https://10.0.0.1/x", ...keys },
      { push_endpoint: "https://ntfy.sh.example.org/x", ...keys },
      { push_endpoint: "https://ntfy.sh:8443/x", ...keys },
    ]) expect((await rawPair({ code, public_key_jwk: pubJwk, push_transport: "unifiedpush", ...bad })).status).toBe(400);
    expect((await rawPair({ code, public_key_jwk: pubJwk, push_transport: "fcm", push_endpoint: "token" })).status).toBe(400);

    // Valid pair succeeds and consumes the code atomically.
    const pairOk = await rawPair({
      code,
      label: "Pixel 9",
      public_key_jwk: pubJwk,
      push_transport: "unifiedpush",
      push_endpoint: "https://ntfy.sh/upTestTopic?up=1",
      ...keys,
    });
    expect(pairOk.status).toBe(200);
    const paired = (await pairOk.json()) as { token: string; key_type: string; push_transport: string; verified: boolean };
    expect(paired.token.startsWith("nooops_apv_")).toBe(true);
    expect(paired.key_type).toBe("ecdsa_p256");
    expect(paired.push_transport).toBe("unifiedpush");
    expect(paired.verified).toBe(false);

    // Replay of the same pairing code is rejected.
    expect((await rawPair({ code, public_key_jwk: pubJwk })).status).toBe(401);

    // Bearer auth works without cookie, Origin, or X-NoOops-Approver header.
    const bearer = (method: string, route: string, body?: unknown) =>
      app.fetch(new Request(`${ORIGIN}/api/approver${route}`, {
        method,
        headers: {
          authorization: `Bearer ${paired.token}`,
          ...(body !== undefined ? { "content-type": "application/json" } : {}),
        },
        ...(body !== undefined ? { body: JSON.stringify(body) } : {}),
      }), env());

    const meRes = await bearer("GET", "/me");
    expect(meRes.status).toBe(200);
    expect(await meRes.json()).toMatchObject({ label: "Pixel 9", key_type: "ecdsa_p256", push_transport: "unifiedpush", verified: false });

    // Verify native key using DER-encoded signature (matches Android Keystore SHA256withECDSA).
    const vCh = (await (await bearer("POST", "/verify/challenge")).json()) as { challenge: string };
    expect((await bearer("POST", "/verify", { signature: b64urlEncode(await signDer(vCh.challenge)) })).status).toBe(200);

    // A held request reaches the app through UnifiedPush, encrypted for the keys the app registered.
    expect(await (await bearer("GET", "/me")).json()).toMatchObject({ vapid_public_key: vapid.VAPID_PUBLIC_KEY });
    const ua = await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"]) as CryptoKeyPair;
    const uaPublic = b64urlEncode(new Uint8Array((await crypto.subtle.exportKey("raw", ua.publicKey)) as ArrayBuffer));
    const fcm = { push_transport: "unifiedpush", push_endpoint: "https://fcm.googleapis.com/fcm/send/abc", push_p256dh: uaPublic, push_auth: keys.push_auth };
    expect((await bearer("POST", "/push", { ...fcm, push_auth: undefined })).status).toBe(400);
    expect((await bearer("POST", "/push", fcm)).status).toBe(200);
    expect(db.prepare("SELECT push_endpoint, push_p256dh, push_auth FROM approvers WHERE owner_admin_id = 'a'").get()).toEqual({
      push_endpoint: fcm.push_endpoint, push_p256dh: uaPublic, push_auth: keys.push_auth,
    });
    pushes.length = 0;
    const notified = await heldApproval();
    expect(pushes.map((p) => p.url)).toEqual([fcm.push_endpoint]);
    const headers = pushes[0]!.init.headers as Record<string, string>;
    expect(headers.authorization).toContain(`k=${vapid.VAPID_PUBLIC_KEY}`);
    expect(headers["content-encoding"]).toBe("aes128gcm");
    expect(new TextDecoder().decode(pushes[0]!.init.body as Uint8Array)).not.toContain(notified);
    expect(db.prepare("SELECT push_error FROM approvals WHERE id = ?").get(notified)).toEqual({ push_error: null });
    pushes.length = 0;
    await notifyDecoyAlert(env(), "a", "laptop", "canary", "203.0.113.1");
    await notifyApproverSsh(env(), "a", { title: "SSH", body: "Knock", url: "/approve?code=X", tag: "ssh" });
    expect((await admin("POST", "/approvers/test")).status).toBe(200);
    expect(pushes).toHaveLength(3);

    // With notifications off, nothing is sent and the test says why.
    pushes.length = 0;
    expect((await bearer("POST", "/push", { push_transport: "none" })).status).toBe(200);
    expect(await (await bearer("GET", "/me")).json()).toMatchObject({ verified: true, push_transport: "none" });
    expect((await admin("POST", "/approvers/test")).status).toBe(409);
    await notifyDecoyAlert(env(), "a", "laptop", "canary", "203.0.113.1");
    expect(pushes).toHaveLength(0);

    // Approve a real held request using raw IEEE P1363 signature (and reject a bad signature).
    const id = await heldApproval();
    const badCh = (await (await bearer("POST", `/approvals/${id}/challenge`)).json()) as { challenge: string };
    expect((await bearer("POST", `/approvals/${id}/approve`, { signature: b64urlEncode(await signRaw("wrong-challenge")) })).status).toBe(403);
    expect(stateOf(id)).toBe("pending");

    const okCh = (await (await bearer("POST", `/approvals/${id}/challenge`)).json()) as { challenge: string };
    expect((await bearer("POST", `/approvals/${id}/approve`, { signature: b64urlEncode(await signRaw(okCh.challenge)) })).status).toBe(200);
    expect(stateOf(id)).toBe("approved");
  });

  it("enforces M3 & M4 credential uniqueness, synced_passkey metadata, HMAC pair codes, unverified route stripping, non-destructive pair staging, and 90-day sliding expires_at", async () => {
    // 1. Enroll with synced passkey flag (BE = 0x08) surfaces synced_passkey: true and sets 90-day expires_at
    const incumbentKey = await Passkey.create();
    const ch1 = (await (await admin("POST", "/approvers/enroll/options")).json()) as { challenge: string };
    const enroll1 = await admin("POST", "/approvers/enroll", {
      label: "Primary iPhone",
      totp_code: "123456",
      subscription: subscription(),
      passkey: await incumbentKey.register(ch1.challenge, { flags: 0x05 | 0x08 | 0x10 }),
    });
    expect(enroll1.status).toBe(200);
    const enroll1Json = (await enroll1.json()) as { synced_passkey: boolean; expires_at: number };
    expect(enroll1Json.synced_passkey).toBe(true);
    expect(enroll1Json.expires_at).toBe(Math.floor(nowMs / 1000) + APPROVER_TTL_SEC);
    cookie = enroll1.headers.get("set-cookie")!.split(";")[0]!;
    const incumbentCookie = cookie;

    // Unverified token is blocked (403) on EVERY action/read route except /me, /status, /verify/challenge, /verify
    const heldId = await heldApproval();
    for (const [m, r, b] of [
      ["GET", "/approvals", undefined],
      ["GET", "/pending", undefined],
      ["GET", `/approvals/${heldId}`, undefined],
      ["POST", `/approvals/${heldId}/deny`, undefined],
      ["POST", `/approvals/${heldId}/quiet-deny`, undefined],
      ["POST", `/approvals/${heldId}/revoke-device`, undefined],
      ["POST", `/approvals/${heldId}/challenge`, undefined],
      ["POST", `/approvals/${heldId}/approve`, {}],
      ["POST", "/push", { subscription: subscription() }],
    ] as const) {
      expect([403, 409], `${m} ${r}`).toContain((await phone(m, r, b)).status);
    }

    // Verify incumbent phone
    await verifyPhone(incumbentKey);
    expect((await phone("GET", "/approvals")).status).toBe(200);

    // 2. Cross-account duplicate passkey credential_id is rejected with 409
    const dupOpts = (await (await admin("POST", "/approvers/enroll/options", undefined, { "x-test-admin": "b" })).json()) as { challenge: string };
    const dupRes = await admin(
      "POST",
      "/approvers/enroll",
      {
        totp_code: "123456",
        subscription: subscription(),
        passkey: await incumbentKey.register(dupOpts.challenge),
      },
      { "x-test-admin": "b" },
    );
    expect(dupRes.status).toBe(409);

    // 3. Pair code is stored as keyed HMAC (never raw sha256) and claiming a pair code while incumbent is verified stages in pending_approvers without DoSing incumbent!
    const pairCodeRes = await admin("POST", "/approvers/pair-code", { label: "Replacement Android", totp_code: "123456" });
    expect(pairCodeRes.status).toBe(200);
    const { code } = (await pairCodeRes.json()) as { code: string };
    const normalizedCode = code.replace(/-/g, "");
    const storedPair = db.prepare("SELECT code_hash FROM approver_pair_codes WHERE owner_admin_id = 'a'").get() as { code_hash: string };
    expect(storedPair.code_hash).toBe(await hmacSha256Hex(kekB64, "approver-pair", normalizedCode));
    expect(storedPair.code_hash).not.toBe(await sha256Hex(normalizedCode));

    const nativePair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const nativePubJwk = (await crypto.subtle.exportKey("jwk", nativePair.publicKey)) as JsonWebKey;
    const claimRes = await app.fetch(
      new Request(`${ORIGIN}/api/approver/pair`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ code, public_key_jwk: nativePubJwk, push_transport: "none" }),
      }),
      env(),
    );
    expect(claimRes.status).toBe(200);
    const claimed = (await claimRes.json()) as { token: string; pending_verification: boolean; verified: boolean };
    expect(claimed.pending_verification).toBe(true);
    expect(claimed.verified).toBe(false);

    // Incumbent phone STILL works and receives pushes while claimed pair token is unverified!
    expect((await phone("GET", "/approvals", undefined, { cookie: incumbentCookie })).status).toBe(200);
    const unverifiedBearer = await app.fetch(
      new Request(`${ORIGIN}/api/approver/approvals`, {
        headers: { authorization: `Bearer ${claimed.token}` },
      }),
      env(),
    );
    expect(unverifiedBearer.status).toBe(403);

    // The owner can turn the waiting phone away without losing the one in use.
    expect((await admin("DELETE", "/approvers/pending", undefined, { "x-test-admin": "b" })).status).toBe(404);
    expect((await admin("DELETE", "/approvers/pending", undefined, { authorization: "Bearer " + deviceToken })).status).toBe(403);
    expect((await admin("DELETE", "/approvers/pending")).status).toBe(200);
    expect((await admin("DELETE", "/approvers/pending")).status).toBe(404);
    const turnedAway = await app.fetch(
      new Request(`${ORIGIN}/api/approver/me`, { headers: { authorization: `Bearer ${claimed.token}` } }),
      env(),
    );
    expect(turnedAway.status).toBe(401);
    expect((await phone("GET", "/approvals", undefined, { cookie: incumbentCookie })).status).toBe(200);

    // 4. Advance clock 30 days and complete an approval on incumbent phone -> expires_at slides forward to now + 90d
    nowMs += 30 * 86_400_000;
    const freshId = await heldApproval();
    const apvCh = (await (await phone("POST", `/approvals/${freshId}/challenge`, undefined, { cookie: incumbentCookie })).json()) as { challenge: string };
    const apvOk = await phone(
      "POST",
      `/approvals/${freshId}/approve`,
      await incumbentKey.assert(apvCh.challenge),
      { cookie: incumbentCookie },
    );
    expect(apvOk.status).toBe(200);
    const refreshedRow = db.prepare("SELECT expires_at FROM approvers WHERE owner_admin_id = 'a'").get() as { expires_at: number };
    expect(refreshedRow.expires_at).toBe(Math.floor(nowMs / 1000) + APPROVER_TTL_SEC);

    // 5. Advance clock past 90-day TTL -> server rejects expired approver token with 401 and admin status reports enrolled: false
    nowMs += (APPROVER_TTL_SEC + 60) * 1000;
    expect((await phone("GET", "/approvals", undefined, { cookie: incumbentCookie })).status).toBe(401);
    expect(await (await admin("GET", "/approvers")).json()).toMatchObject({
      approver: null,
      pending_approver: null,
    });
  });
});
