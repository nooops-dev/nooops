import { readdirSync } from "node:fs";
import { beforeEach, expect, it, vi } from "vitest";
import { openSqliteVault } from "./node-d1.js";
import app from "./index.js";
import { fromBase32, generateTotpAtStep, sha256Hex } from "./crypto.js";

const PASSWORD = "Correct-Horse-Battery-Staple-99!";
const MIGRATIONS = new URL("../migrations/", import.meta.url).pathname;
let env: any, codes: Map<string, string>, ip = 0;
const run = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).run();
const one = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).first() as Promise<any>;

beforeEach(async () => {
  expect(readdirSync(MIGRATIONS).length).toBeGreaterThan(30);
  codes = new Map();
  env = {
    DB: openSqliteVault(":memory:", MIGRATIONS).d1, KEK_B64: Buffer.alloc(32, 9).toString("base64"), KEK_VERSION: "1",
    APP_ORIGIN: "https://app.nooops.dev", RESEND_API_KEY: "re_test", REGISTRATION_MODE: "invite",
    ADMIN_EMAILS: " Boss@Example.org , other@example.org",
  };
  vi.spyOn(globalThis, "fetch").mockImplementation(async (_u, init) => {
    const mail = JSON.parse(String(init?.body));
    codes.set([mail.to].flat()[0], /\b(\d{6})\b/.exec(mail.text)![1]!);
    return Response.json({ id: "mail" });
  });
});

async function member(name: string) {
  const id = "id-" + name;
  await run("INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, totp_enabled, email_verified, created_at) VALUES (?,?,'','','','',1,1,0)", id, name + "@example.org");
  const now = Math.floor(Date.now() / 1000);
  await run("INSERT INTO sessions(id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at) VALUES (?,?,?,'csrf',?,?,?)", id, id, await sha256Hex("ns_" + name), now + 9000, now, now);
  return async (method: string, path: string, body?: unknown) => {
    const res = await app.request("https://app.nooops.dev/api" + path, {
      method, headers: { "content-type": "application/json", cookie: "nooops_session=ns_" + name, "x-csrf-token": "csrf" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }, env);
    return { status: res.status, body: (await res.json()) as any };
  };
}
async function post(path: string, body: unknown) {
  const res = await app.request("https://app.nooops.dev/api/auth/register" + path, {
    method: "POST", headers: { "content-type": "application/json", "cf-connecting-ip": "198.51.100." + (ip++ % 250) }, body: JSON.stringify(body),
  }, env);
  return { status: res.status, body: (await res.json()) as any };
}
const register = (email: string, invite?: string) => post("", { email, password: PASSWORD, acceptedTerms: true, invite });
const verify = (email: string) => post("/verify-email", { email, password: PASSWORD, code: codes.get(email) });
const codeOf = (link: string) => new URL(link).hash.replace("#invite=", "");

it("signs up an invited person once, without letting anyone else in", async () => {
  const boss = await member("boss");
  const made = await boss("POST", "/invites", { note: "  Dana\u202e from work " });
  expect(made.status).toBe(201);
  expect(made.body.link).toMatch(/^https:\/\/app\.nooops\.dev\/register#invite=([0-9A-Z]{4}-){3}[0-9A-Z]{4}$/);
  expect(made.body.invites.items[0]).toMatchObject({ note: "Dana from work", status: "waiting", link: made.body.link });
  const code = codeOf(made.body.link);
  expect(JSON.stringify(await one("SELECT * FROM invites"))).not.toContain(code.replaceAll("-", ""));

  // No invite, or a wrong one: refused before saying anything about the email.
  expect((await register("dana@example.org")).status).toBe(403);
  expect((await register("boss@example.org", "AAAA-BBBB-CCCC-DDDD")).status).toBe(403);
  expect((await one("SELECT COUNT(*) AS n FROM admins")).n).toBe(1);
  expect((await post("/invite", { code })).body).toEqual({ valid: true });
  expect((await post("/invite", { code: "AAAA-BBBB-CCCC-DDDD" })).body).toEqual({ valid: false });

  // Typed by hand: lower case, spaces, and O for 0 all work.
  expect((await register("dana@example.org", code.toLowerCase().replaceAll("-", " ").replaceAll("0", "o"))).status).toBe(200);
  expect((await boss("GET", "/registration")).body.invites.items[0]).toMatchObject({ status: "signing_up", link: null });
  const verified = await verify("dana@example.org");
  expect(verified.status).toBe(200);
  const done = await post("/confirm", { username: "dana@example.org", password: PASSWORD, code: await generateTotpAtStep(fromBase32(verified.body.totp_secret), Math.floor(Date.now() / 30000)) });
  expect(done.status).toBe(200);

  expect((await register("eve@example.org", code)).status).toBe(403);
  expect((await post("/invite", { code })).body).toEqual({ valid: false });
  const list = (await boss("GET", "/registration")).body;
  expect(list).toMatchObject({ state: "invite", server: null, invites: { limit: null, left: null } });
  expect(list.invites.items[0].status).toBe("joined");
  expect(JSON.stringify(list)).not.toContain("dana@example.org"); // the inviter is not told which email joined
  expect((await boss("DELETE", "/invites/" + made.body.id)).status).toBe(404);
});

it("gives 5 invites, returns cancelled and expired ones, and has no limit for listed emails", async () => {
  const ann = await member("ann"), boss = await member("boss");
  const made = await Promise.all(Array.from({ length: 8 }, () => ann("POST", "/invites", {})));
  expect(made.map((m) => m.status).sort()).toEqual([201, 201, 201, 201, 201, 409, 409, 409]);
  const ids = made.filter((m) => m.status === 201).map((m) => m.body.id);
  expect((await ann("GET", "/registration")).body.invites).toMatchObject({ limit: 5, left: 0 });

  expect((await boss("DELETE", "/invites/" + ids[0])).status).toBe(404); // not theirs
  expect((await ann("DELETE", "/invites/" + ids[0])).body.invites.left).toBe(1);
  await run("UPDATE invites SET expires_at = 1 WHERE id = ?", ids[1]);
  expect((await ann("GET", "/registration")).body.invites.left).toBe(2);
  await run("UPDATE invites SET used_at = 1, expires_at = 1 WHERE id = ?", ids[2]);
  expect((await ann("GET", "/registration")).body.invites.left).toBe(2); // used ones stay spent

  for (let i = 0; i < 7; i++) expect((await boss("POST", "/invites", {})).status).toBe(201);
});

it("lets the invited person correct a mistyped email, and stops cancelled or expired invites", async () => {
  const boss = await member("boss");
  const code = codeOf((await boss("POST", "/invites", {})).body.link);
  expect((await register("tpyo@example.org", code)).status).toBe(200);
  expect((await register("typo@example.org", code)).status).toBe(200);
  expect(await one("SELECT id FROM admins WHERE username = 'tpyo@example.org'")).toBeNull();
  // Same email again: continue where they left off, never overwrite the password.
  expect(await register("typo@example.org", code)).toMatchObject({ status: 409, body: { pending: true } });

  await boss("DELETE", "/invites/" + (await one("SELECT id FROM invites")).id);
  expect((await verify("typo@example.org")).status).toBe(403);
  expect((await one("SELECT email_verified AS v FROM admins WHERE username = 'typo@example.org'")).v).toBe(0);

  // The unfinished account does not block a new invite for the same email.
  const next = codeOf((await boss("POST", "/invites", {})).body.link);
  expect((await register("typo@example.org", next)).status).toBe(200);
  expect((await verify("typo@example.org")).status).toBe(200);
  // Left before the authenticator step: the used invite still lets this one person continue.
  expect(await register("typo@example.org", next)).toMatchObject({ status: 409, body: { pending: true } });

  const old = codeOf((await boss("POST", "/invites", {})).body.link);
  await run("UPDATE invites SET expires_at = 1 WHERE used_at IS NULL");
  expect((await register("late@example.org", old)).status).toBe(403);
});

it("has no invites unless the server is invite-only", async () => {
  const boss = await member("boss");
  for (const mode of ["closed", "open", "single"]) {
    env.REGISTRATION_MODE = mode;
    expect((await boss("POST", "/invites", {})).status, mode).toBe(404);
    expect((await boss("GET", "/registration")).body.invites, mode).toBeNull();
  }
});
