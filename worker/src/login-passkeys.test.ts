import { beforeEach, expect, it, vi } from "vitest";
import { createHash, generateKeyPairSync, randomBytes, sign, type KeyObject } from "node:crypto";
import { openSqliteVault } from "./node-d1.js";
import app from "./index.js";
import { encryptWithAad, fromBase32, generateTotpAtStep, generateTotpSecretBase32, importKek, sha256Hex } from "./crypto.js";
import { verifyRegistration } from "./webauthn.js";

const MIGRATIONS = new URL("../migrations/", import.meta.url).pathname;
const KEK = Buffer.alloc(32, 9).toString("base64");
const ORIGIN = "https://app.nooops.dev";
let env: any, mails: any[];
const run = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).run();
const one = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).first() as Promise<any>;
const now = () => Math.floor(Date.now() / 1000);

beforeEach(() => {
  mails = [];
  env = { DB: openSqliteVault(":memory:", MIGRATIONS).d1, KEK_B64: KEK, KEK_VERSION: "1", APP_ORIGIN: ORIGIN, RESEND_API_KEY: "re_test", REGISTRATION_MODE: "invite" };
  vi.spyOn(globalThis, "fetch").mockImplementation(async (_u, init) => { mails.push(JSON.parse(String(init?.body))); return Response.json({ id: "mail" }); });
});

// ── A passkey in software ────────────────────────────────────────────────────
const head = (major: number, n: number) => (n < 24 ? Buffer.from([(major << 5) | n]) : n < 256 ? Buffer.from([(major << 5) | 24, n]) : Buffer.from([(major << 5) | 25, n >> 8, n & 255]));
const cbor = (v: number | Buffer) => (typeof v === "number" ? (v >= 0 ? head(0, v) : head(1, -1 - v)) : Buffer.concat([head(2, v.length), v]));
const cose = (pairs: [number, number | Buffer][]) => Buffer.concat([head(5, pairs.length), ...pairs.flatMap(([k, v]) => [cbor(k), cbor(v)])]);
const b64 = (s: string) => Buffer.from(s, "base64url");

class Key {
  id = randomBytes(32);
  count = 0;
  userHandle = "";
  priv: KeyObject;
  pub: Buffer;
  constructor(alg: "ES256" | "RS256" = "ES256") {
    const pair = alg === "ES256" ? generateKeyPairSync("ec", { namedCurve: "P-256" }) : generateKeyPairSync("rsa", { modulusLength: 2048 });
    const jwk = pair.publicKey.export({ format: "jwk" }) as Record<string, string>;
    this.priv = pair.privateKey;
    this.pub = alg === "ES256"
      ? cose([[1, 2], [3, -7], [-1, 1], [-2, b64(jwk.x!)], [-3, b64(jwk.y!)]])
      : cose([[1, 3], [3, -257], [-1, b64(jwk.n!)], [-2, b64(jwk.e!)]]);
  }
  data(flags: number, rp = "app.nooops.dev", attested = false) {
    const count = Buffer.alloc(4); count.writeUInt32BE(this.count);
    return Buffer.concat([createHash("sha256").update(rp).digest(), Buffer.from([flags | (attested ? 0x40 : 0)]), count,
      ...(attested ? [Buffer.alloc(16), Buffer.from([0, this.id.length]), this.id, this.pub] : [])]);
  }
  client(type: string, challenge: string, origin = ORIGIN) { return Buffer.from(JSON.stringify({ type, challenge, origin, crossOrigin: false })); }
  create(o: { challenge: string; user: { id: string } }) {
    this.userHandle = o.user.id;
    return { client_data_json: this.client("webauthn.create", o.challenge).toString("base64url"), authenticator_data: this.data(5, undefined, true).toString("base64url") };
  }
  get(challenge: string, x: { origin?: string; rp?: string; flags?: number; type?: string } = {}) {
    const c = this.client(x.type ?? "webauthn.get", challenge, x.origin), a = this.data(x.flags ?? 5, x.rp);
    const signature = sign("sha256", Buffer.concat([a, createHash("sha256").update(c).digest()]), this.priv);
    return { credential_id: this.id.toString("base64url"), user_handle: this.userHandle, client_data_json: c.toString("base64url"), authenticator_data: a.toString("base64url"), signature: signature.toString("base64url") };
  }
}

async function member(name: string) {
  const id = "id-" + name, secret = generateTotpSecretBase32();
  const enc = await encryptWithAad(await importKek(KEK), secret, "totp|" + id);
  await run("INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, totp_enabled, email_verified, created_at) VALUES (?,?,'','',?,?,1,1,?)", id, name + "@example.org", enc.ciphertextB64, enc.ivB64, now());
  await run("INSERT INTO sessions(id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at) VALUES (?,?,?,'csrf',?,?,?)", id, id, await sha256Hex("ns_" + name), now() + 9000, now(), now());
  const call = async (method: string, path: string, body?: unknown, csrf = "csrf") => {
    const res = await app.request(ORIGIN + "/api" + path, {
      method, headers: { "content-type": "application/json", cookie: "nooops_session=ns_" + name, "x-csrf-token": csrf },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }, env);
    return { status: res.status, body: (await res.json()) as any };
  };
  const code = async () => { await run("UPDATE admins SET last_totp_step = 0 WHERE id = ?", id); return generateTotpAtStep(fromBase32(secret), Math.floor(Date.now() / 30000)); };
  const add = async (key: Key, label = "Laptop") => {
    const o = await call("POST", "/account/passkeys/options", { totp_code: await code() });
    expect(o.status).toBe(200);
    return call("POST", "/account/passkeys", { name: label, ...key.create(o.body) });
  };
  return { id, call, code, add };
}
const post = (path: string, body: unknown, cookie = "") => app.request(ORIGIN + "/api/auth/passkey" + path, {
  method: "POST", headers: { "content-type": "application/json", cookie, "cf-connecting-ip": "203.0.113." + Math.floor(Math.random() * 250) }, body: JSON.stringify(body),
}, env);
async function challenge() {
  const res = await post("/options", {});
  return { cookie: res.headers.getSetCookie()[0]!.split(";")[0]!, attrs: res.headers.getSetCookie()[0]!, ...((await res.json()) as { challenge: string; rp_id: string }) };
}
async function signIn(key: Key, x: Parameters<Key["get"]>[1] = {}, extra: Record<string, unknown> = {}) {
  const o = await challenge();
  const res = await post("/login", { ...key.get(o.challenge, x), ...extra }, o.cookie);
  return { status: res.status, body: (await res.json()) as any, session: res.headers.getSetCookie().find((s) => s.startsWith("__Host-nooops_session=") || s.startsWith("nooops_session=")) };
}

it.each(["ES256", "RS256"] as const)("adds a %s passkey and signs in with it, without password or code", async (alg) => {
  const ann = await member("ann"), key = new Key(alg);
  expect((await ann.add(key)).status).toBe(200);
  const res = await signIn(key);
  expect(res).toMatchObject({ status: 200, body: { ok: true, username: "ann@example.org" } });
  expect(res.session).toMatch(/HttpOnly; SameSite=Lax; Max-Age=43200; Secure/);
  const status = await app.request(ORIGIN + "/api/auth/status", { headers: { cookie: res.session!.split(";")[0]! } }, env);
  expect(await status.json()).toMatchObject({ authenticated: true, username: "ann@example.org", csrfToken: res.body.csrfToken });
  expect((await signIn(key, {}, { remember: true })).session).toContain("Max-Age=2592000");
  const list = (await ann.call("GET", "/account/passkeys")).body.passkeys;
  expect(list).toHaveLength(1);
  expect(Object.keys(list[0]).sort()).toEqual(["created_at", "id", "last_used_at", "name"]);
  expect(list[0].last_used_at).toBeGreaterThan(0);
  const outcomes = ((await env.DB.prepare("SELECT outcome FROM audit_log").all()).results as any[]).map((r) => r.outcome);
  expect(outcomes).toEqual(expect.arrayContaining(["passkey_added", "login_success"]));
});

it("refuses a wrong site, type, signature, user, missing PIN or fingerprint, and replays", async () => {
  const ann = await member("ann"), key = new Key();
  await ann.add(key);
  for (const x of [{ origin: "https://app.nooops.dev.evil.example" }, { rp: "evil.example" }, { flags: 1 }, { flags: 4 }, { type: "webauthn.create" }]) {
    expect((await signIn(key, x)).status, JSON.stringify(x)).toBe(401);
  }
  expect((await signIn(key, {}, { user_handle: "someone" })).status).toBe(401);
  expect((await signIn(key, {}, { user_handle: undefined })).status).toBe(401);
  const forged = new Key(); forged.id = key.id; forged.userHandle = key.userHandle;
  expect((await signIn(forged)).status).toBe(401);
  expect((await signIn(new Key())).status).toBe(401);

  const o = await challenge(), answer = key.get(o.challenge);
  expect(o.attrs).toMatch(/Path=\/api\/auth\/passkey; HttpOnly; SameSite=Strict; Max-Age=300; Secure/);
  const other = await challenge();
  expect((await post("/login", answer)).status).toBe(400); // no cookie: not the browser that asked
  expect((await post("/login", answer, other.cookie)).status).toBe(401); // another browser's challenge
  const race = await Promise.all([post("/login", answer, o.cookie), post("/login", answer, o.cookie)]);
  expect(race.map((r) => r.status).sort()).toEqual([200, 400]);
  const late = await challenge();
  await run("UPDATE login_passkey_challenges SET expires_at = ?", now() - 1);
  expect((await post("/login", key.get(late.challenge), late.cookie)).status).toBe(400);
  expect((await one("SELECT COUNT(*) AS n FROM sessions")).n).toBe(2); // the test session and one real sign-in
});

it("needs the counter to rise when the passkey has one", async () => {
  const ann = await member("ann"), key = new Key();
  key.count = 5;
  await ann.add(key);
  expect((await signIn(key)).status).toBe(401);
  key.count = 6;
  expect((await signIn(key)).status).toBe(200);
});

it("follows the same account rules as the password: suspended, unfinished", async () => {
  const ann = await member("ann"), key = new Key();
  await ann.add(key);
  await run("UPDATE admins SET suspended_at = 1 WHERE id = ?", ann.id);
  expect((await signIn(key)).status).toBe(403);
  await run("UPDATE admins SET suspended_at = NULL, totp_enabled = 0 WHERE id = ?", ann.id);
  expect((await signIn(key)).status).toBe(403);
});

it("a signed-in browser cannot add or remove a passkey without a fresh code, and the owner is told", async () => {
  const ann = await member("ann"), bob = await member("bob"), key = new Key();
  expect((await ann.call("POST", "/account/passkeys/options", {})).status).toBe(400);
  expect((await ann.call("POST", "/account/passkeys/options", { totp_code: "000000" })).status).toBe(401);
  expect((await ann.call("POST", "/account/passkeys", { ...key.create({ challenge: "x", user: { id: "y" } }) })).status).toBe(400);
  expect((await ann.call("POST", "/account/passkeys/options", { totp_code: await ann.code() }, "wrong")).status).toBe(403);
  const code = await ann.code();
  const o = await ann.call("POST", "/account/passkeys/options", { totp_code: code });
  expect((await ann.call("POST", "/account/passkeys/options", { totp_code: code })).status).toBe(401); // used code
  // A challenge given to one account does not work for another.
  expect((await bob.call("POST", "/account/passkeys", key.create(o.body))).status).toBe(400);
  expect((await ann.call("POST", "/account/passkeys", { name: "  <b>Work</b>\nPC ", ...key.create(o.body) })).status).toBe(200);
  expect(JSON.stringify(o.body)).not.toContain(ann.id);
  expect(mails).toHaveLength(1);
  expect(mails[0]).toMatchObject({ subject: "Security notice: passkey added" });
  expect(mails[0].html).not.toContain("<b>Work");
  expect((await bob.add(key)).status).toBe(409);

  const id = (await ann.call("GET", "/account/passkeys")).body.passkeys[0].id;
  expect((await bob.call("GET", "/account/passkeys")).body.passkeys).toEqual([]);
  expect((await ann.call("POST", `/account/passkeys/${id}/remove`, {})).status).toBe(400);
  expect((await bob.call("POST", `/account/passkeys/${id}/remove`, { totp_code: await bob.code() })).status).toBe(404);
  expect((await ann.call("POST", `/account/passkeys/${id}/remove`, { totp_code: await ann.code() })).status).toBe(200);
  expect((await signIn(key)).status).toBe(401);
  expect((await one("SELECT COUNT(*) AS n FROM notifications WHERE admin_id = ?", ann.id)).n).toBe(2);
  expect(mails).toHaveLength(2);
});

it("stops at ten passkeys and offers the browser the ones it already has", async () => {
  const ann = await member("ann"), first = new Key();
  await ann.add(first);
  const o = await ann.call("POST", "/account/passkeys/options", { totp_code: await ann.code() });
  expect(o.body.exclude).toEqual([first.id.toString("base64url")]);
  for (let i = 0; i < 9; i++) expect((await ann.add(new Key())).status).toBe(200);
  expect((await ann.call("POST", "/account/passkeys/options", { totp_code: await ann.code() })).status).toBe(409);
});

it("a phone-approval passkey does not sign in, and phone approval still takes ES256 only", async () => {
  const ann = await member("ann"), phone = new Key();
  await run("INSERT INTO approvers(id, owner_admin_id, token_hash, push_endpoint, push_p256dh, push_auth, passkey_credential_id, passkey_public_key, created_at) VALUES ('p',?,'t','','','',?,'{}',0)", ann.id, phone.id.toString("base64url"));
  phone.userHandle = Buffer.from(ann.id).toString("base64url");
  expect((await signIn(phone)).status).toBe(401);
  const rsa = new Key("RS256"), made = rsa.create({ challenge: "abc", user: { id: "" } });
  await expect(verifyRegistration({ clientDataJSON: b64(made.client_data_json), authenticatorData: b64(made.authenticator_data), expect: { challenge: "abc", origin: ORIGIN, rpId: "app.nooops.dev" } })).rejects.toThrow("unsupported");
});

it("limits tries per address", async () => {
  const tries = [];
  for (let i = 0; i < 21; i++) tries.push((await app.request(ORIGIN + "/api/auth/passkey/login", { method: "POST", headers: { "cf-connecting-ip": "203.0.113.9" }, body: "{}" }, env)).status);
  expect(tries.slice(0, 20).every((s) => s === 400)).toBe(true);
  expect(tries[20]).toBe(429);
});
