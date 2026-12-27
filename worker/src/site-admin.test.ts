import { beforeEach, expect, it, vi } from "vitest";
import { openSqliteVault } from "./node-d1.js";
import app from "./index.js";
import { encryptWithAad, fromBase32, generateTotpAtStep, generateTotpSecretBase32, importKek, sha256Hex } from "./crypto.js";

const MIGRATIONS = new URL("../migrations/", import.meta.url).pathname;
const KEK = Buffer.alloc(32, 9).toString("base64");
let env: any;
const run = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).run();
const one = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).first() as Promise<any>;
const now = () => Math.floor(Date.now() / 1000);

beforeEach(() => {
  env = {
    DB: openSqliteVault(":memory:", MIGRATIONS).d1, KEK_B64: KEK, KEK_VERSION: "1",
    APP_ORIGIN: "https://app.nooops.dev", RESEND_API_KEY: "re_test", REGISTRATION_MODE: "invite", ADMIN_EMAILS: "Boss@Example.org",
  };
  vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({ id: "mail" }));
});

async function member(name: string) {
  const id = "id-" + name, secret = generateTotpSecretBase32();
  const enc = await encryptWithAad(await importKek(KEK), secret, "totp|" + id);
  await run("INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, totp_enabled, email_verified, created_at) VALUES (?,?,'','',?,?,1,1,?)", id, name + "@example.org", enc.ciphertextB64, enc.ivB64, now());
  const login = async () => run("INSERT INTO sessions(id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at) VALUES (?,?,?,'csrf',?,?,?)", id, id, await sha256Hex("ns_" + name), now() + 9000, now(), now());
  await login();
  const call = async (method: string, path: string, body?: unknown) => {
    const res = await app.request("https://app.nooops.dev/api" + path, {
      method, headers: { "content-type": "application/json", cookie: "nooops_session=ns_" + name, "x-csrf-token": "csrf" },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    }, env);
    return { status: res.status, body: (await res.json()) as any };
  };
  const unlock = async () => {
    await run("UPDATE admins SET last_totp_step = 0 WHERE id = ?", id);
    return call("POST", "/site-admin/unlock", { totp_code: await generateTotpAtStep(fromBase32(secret), Math.floor(Date.now() / 30000)) });
  };
  return { id, call, unlock, login };
}
const ROUTES: [string, string, unknown?][] = [
  ["GET", "/site-admin/overview"], ["POST", "/site-admin/unlock", { totp_code: "123456" }], ["PUT", "/site-admin/registration", { state: "open" }],
  ["PATCH", "/site-admin/accounts/id-boss", { suspended: true }], ["DELETE", "/site-admin/invites/x"],
];

it("never makes anyone an admin for being first, being invited, or when nobody is listed", async () => {
  const first = await member("first"), boss = await member("boss");
  const invite = (await boss.call("POST", "/invites", {})).body.id;
  await run("UPDATE invites SET claimed_by = 'id-first', used_at = 1 WHERE id = ?", invite);
  for (const [m, p, b] of ROUTES) expect((await first.call(m, p, b)).status, p).toBe(404);
  expect((await first.unlock()).status).toBe(404);
  expect((await first.call("GET", "/auth/status")).body.site_admin).toBeUndefined();
  for (const none of [undefined, "", " , "]) {
    env.ADMIN_EMAILS = none;
    for (const [m, p, b] of ROUTES) expect((await boss.call(m, p, b)).status, p).toBe(404);
  }
  expect((await one("SELECT COUNT(*) AS n FROM server_settings")).n).toBe(0);
});

it("opens only after a fresh authenticator code, for this session, for 15 minutes", async () => {
  const boss = await member("boss");
  expect((await boss.call("GET", "/auth/status")).body.site_admin).toBe(true);
  for (const [m, p, b] of ROUTES.filter((r) => r[1] !== "/site-admin/unlock")) {
    expect(await boss.call(m, p, b), p).toMatchObject({ status: 403, body: { locked: true } });
  }
  expect((await boss.call("POST", "/site-admin/unlock", { totp_code: "000000" })).status).toBeGreaterThanOrEqual(400);
  expect((await boss.call("GET", "/site-admin/overview")).status).toBe(403);
  expect((await boss.unlock()).status).toBe(200);
  expect((await boss.call("GET", "/site-admin/overview")).status).toBe(200);
  await run("UPDATE sessions SET site_admin_until = ?", now() - 1);
  expect((await boss.call("GET", "/site-admin/overview")).status).toBe(403);
});

it("shows accounts and invites, never notes or vault contents", async () => {
  const boss = await member("boss"), ann = await member("ann");
  await ann.call("POST", "/invites", { note: "private-note" });
  await run("INSERT INTO orgs(id, slug, display_name, owner_admin_id, created_at) VALUES ('o','secret-project','secret-project','id-ann',0)");
  await boss.unlock();
  const res = (await boss.call("GET", "/site-admin/overview")).body;
  expect(res.registration).toEqual({ state: "invite", locked: false, default_invites: 5 });
  expect(res.accounts.find((a: any) => a.id === "id-ann")).toMatchObject({ email: "ann@example.org", finished: true, site_admin: false, waiting: 1, joined: 0 });
  expect(res.accounts.find((a: any) => a.id === "id-boss").site_admin).toBe(true);
  // The ID an admin sees is the one people find in their own Settings.
  const labels = res.accounts.map((a: any) => a.label);
  expect(new Set(labels).size).toBe(2);
  expect(labels[0]).toMatch(/^[0-9A-HJKMNP-TV-Z]{4}-[0-9A-HJKMNP-TV-Z]{4}$/);
  expect((await ann.call("GET", "/auth/status")).body.account_id).toBe(res.accounts.find((a: any) => a.id === "id-ann").label);
  expect(res.invites).toHaveLength(1);
  expect(JSON.stringify(res)).not.toMatch(/private-note|secret-project|password|totp|invite=/);

  expect((await boss.call("DELETE", "/site-admin/invites/" + res.invites[0].id)).status).toBe(200);
  const after = (await boss.call("GET", "/site-admin/overview")).body;
  expect(after.invites).toHaveLength(0);
  expect(after.log.map((l: any) => l.outcome)).toEqual(expect.arrayContaining(["invite_cancelled_by_admin", "site_admin_unlocked"]));
});

it("blocks everything a suspended account owns, and gives it back", async () => {
  const boss = await member("boss"), ann = await member("ann");
  const link = (await ann.call("POST", "/invites", {})).body.link as string;
  await run("INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id) VALUES ('d','laptop',?,'[\"team/app\"]','','',0,0,'id-ann')", await sha256Hex("nooops_dev_" + "a".repeat(32)));
  await run("INSERT INTO ssh_hosts(id, owner_admin_id, slug, hostname, port, host_pubkey, allowed_users_json, host_token_hash, created_at) VALUES ('h','id-ann','srv','srv.example.org',22,'',?,?,0)", JSON.stringify(["deploy"]), await sha256Hex("nooops_host_" + "b".repeat(32)));
  await run("INSERT INTO ssh_keys(id, owner_admin_id, host_id, device_id, device_name, linux_user, public_key, fingerprint, created_at) VALUES ('k','id-ann','h','d','laptop','deploy','ssh-ed25519 AAAA','fp',0)");
  const get = (path: string, token: string) => app.request("https://app.nooops.dev" + path, { headers: { authorization: "Bearer " + token } }, env);
  const keys = async () => (await get("/api/ssh/host/authorized-keys?user=deploy", "nooops_host_" + "b".repeat(32))).text();
  const proxy = async () => (await get("/s/team/app/github/user", "nooops_dev_" + "a".repeat(32))).status;
  const inviteValid = async () => ((await (await app.request("https://app.nooops.dev/api/auth/register/invite", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ code: link.split("=")[1] }),
  }, env)).json()) as any).valid;
  expect(await keys()).toContain("ssh-ed25519");
  const before = await proxy();
  expect(before).not.toBe(401);
  expect(await inviteValid()).toBe(true);

  await boss.unlock();
  expect((await boss.call("PATCH", "/site-admin/accounts/id-ann", { suspended: true })).status).toBe(200);
  expect((await ann.call("GET", "/registration")).status).toBe(401);
  await ann.login(); // even a session made some other way is refused
  expect((await ann.call("GET", "/registration")).status).toBe(401);
  expect(await keys()).toBe("");
  expect(await proxy()).toBe(401);
  expect(await inviteValid()).toBe(false);

  expect((await boss.call("PATCH", "/site-admin/accounts/id-ann", { suspended: false })).status).toBe(200);
  expect(await keys()).toContain("ssh-ed25519");
  expect(await proxy()).toBe(before);
  expect(await inviteValid()).toBe(true);
  expect((await boss.call("PATCH", "/site-admin/accounts/id-boss", { suspended: true })).status).toBe(409); // cannot lock yourself out
});

it("changes how many invites one account has", async () => {
  const boss = await member("boss"), ann = await member("ann");
  await boss.unlock();
  const set = (invite_limit: unknown) => boss.call("PATCH", "/site-admin/accounts/id-ann", { invite_limit });
  for (const bad of [-1, 1.5, "7", 1001, undefined]) expect((await set(bad)).status).toBe(400);
  expect((await set(0)).status).toBe(200);
  expect((await ann.call("POST", "/invites", {})).status).toBe(409);
  await set(7);
  expect((await ann.call("GET", "/registration")).body.invites).toMatchObject({ limit: 7, left: 7 });
  await set(null);
  expect((await ann.call("GET", "/registration")).body.invites.limit).toBe(5);
});

it("switches sign-up between invite-only, open and closed", async () => {
  const boss = await member("boss");
  await boss.unlock();
  const state = async () => ((await (await app.request("https://app.nooops.dev/api/auth/registration", {}, env)).json()) as any).state;
  const signUp = async () => (await app.request("https://app.nooops.dev/api/auth/register", {
    method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ email: "new@example.org", password: "Correct-Horse-Battery-Staple-99!", acceptedTerms: true }),
  }, env)).status;
  expect(await state()).toBe("invite");
  expect((await boss.call("PUT", "/site-admin/registration", { state: "closed" })).status).toBe(200);
  expect(await state()).toBe("closed");
  expect(await signUp()).toBe(403);
  expect((await boss.call("POST", "/invites", {})).status).toBe(409);
  await boss.call("PUT", "/site-admin/registration", { state: "open" });
  expect(await signUp()).toBe(200);
  await boss.call("PUT", "/site-admin/registration", { state: "invite" });
  expect(await state()).toBe("invite");
  expect((await boss.call("PUT", "/site-admin/registration", { state: "maybe" })).status).toBe(400);
});
