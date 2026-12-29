import { beforeEach, expect, it, vi } from "vitest";
import { openSqliteVault } from "./node-d1.js";
import app from "./index.js";
import { encryptWithAad, fromBase32, generateTotpAtStep, generateTotpSecretBase32, hashPassword, importKek, sha256Hex } from "./crypto.js";

const MIGRATIONS = new URL("../migrations/", import.meta.url).pathname;
const KEK = Buffer.alloc(32, 9).toString("base64");
let env: any, secret: string, github: { name: string; owner: { login: string; type: string } }[];
const run = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).run();
const all = async (sql: string) => (await env.DB.prepare(sql).all()).results as any[];
const now = () => Math.floor(Date.now() / 1000);
const repo = (name: string, login = "ann", type = "User") => ({ name, owner: { login, type } });

beforeEach(async () => {
  env = { DB: openSqliteVault(":memory:", MIGRATIONS).d1, KEK_B64: KEK, KEK_VERSION: "1", APP_ORIGIN: "https://app.nooops.dev" };
  github = [repo("web")];
  vi.spyOn(globalThis, "fetch").mockImplementation(async (url) => {
    const path = new URL(String(url)).pathname;
    return Response.json(path === "/user" ? { login: "ann" } : path === "/user/repos" ? github : []);
  });
  secret = generateTotpSecretBase32();
  const pw = await hashPassword("Correct-Horse-Battery-Staple-99!");
  for (const who of ["ann", "bob"]) {
    const enc = await encryptWithAad(await importKek(KEK), secret, "totp|" + who);
    await run("INSERT INTO admins(id, username, password_hash, password_salt, password_kdf, password_iterations, totp_secret_enc, totp_iv, totp_enabled, email_verified, created_at) VALUES (?,?,?,?,?,?,?,?,1,1,0)", who, who + "@example.org", pw.hashB64, pw.saltB64, pw.kdf, pw.iterations, enc.ciphertextB64, enc.ivB64);
    await run("INSERT INTO sessions(id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at) VALUES (?,?,?,'csrf',?,?,?)", who, who, await sha256Hex("ns_" + who), now() + 9000, now(), now());
    await run("INSERT INTO orgs(id, owner_admin_id, slug, display_name, is_personal, created_at) VALUES (?,?,?,?,1,0)", who + "-org", who, who, who);
  }
});
const call = async (method: string, path: string, body?: unknown, who = "ann") => {
  const res = await app.request("https://app.nooops.dev/api" + path, {
    method, headers: { "content-type": "application/json", cookie: "nooops_session=ns_" + who, "x-csrf-token": "csrf" }, body: body ? JSON.stringify(body) : undefined,
  }, env);
  return { status: res.status, body: (await res.json()) as any };
};
const code = async () => { await run("UPDATE admins SET last_totp_step = 0"); return generateTotpAtStep(fromBase32(secret), Math.floor(Date.now() / 30000)); };
const sync = async () => { const res = await call("POST", "/github/sync", { token: "ghp_1234567890abcdef", totp_code: await code() }); expect(res.status, JSON.stringify(res.body)).toBe(200); };
const addKey = async (orgId: string, repoId: string, service = "openai") => {
  const res = await call("POST", "/secrets", { org_id: orgId, repo_id: repoId, service, value: "sk-test-value-123" });
  expect(res.status, JSON.stringify(res.body)).toBe(201);
};
const names = async () => (await all("SELECT name FROM repos ORDER BY name")).map((r) => r.name);

it("keeps a person's folders together, apart from GitHub accounts", async () => {
  const first = await call("POST", "/folders", { name: "homelab" });
  const second = await call("POST", "/folders", { name: "music" });
  expect([first.status, second.status]).toEqual([201, 201]);
  expect(second.body.org_id).toBe(first.body.org_id);
  const { body } = await call("GET", "/tree");
  expect(body.orgs.map((o: any) => [o.slug, o.is_folders])).toEqual([["ann", 0], ["ann-folders", 1]]);
  expect(body.repos.every((r: any) => r.is_manual === 1)).toBe(true);
  expect((await call("GET", "/github/scopes")).body.scopes.map((s: any) => s.key)).toEqual(["org:ann"]);
});

it("refuses bad and repeated names", async () => {
  await call("POST", "/folders", { name: "homelab" });
  expect((await call("POST", "/folders", { name: "HomeLab" })).status).toBe(409);
  for (const name of ["", "a b", "a/b", "..", "x".repeat(65), 5]) expect((await call("POST", "/folders", { name })).status, String(name)).toBe(400);
  expect((await call("POST", "/repos", { org_id: "ann-org", name: "api" })).status).toBe(201);
  expect((await call("POST", "/repos", { org_id: "ann-org", name: "api" })).status).toBe(409);
});

it("gives each person their own folders, even when the name is taken", async () => {
  await run("INSERT INTO orgs(id, owner_admin_id, slug, display_name, is_personal, created_at) VALUES ('x','bob','ann-folders','x',0,0)");
  const made = await call("POST", "/folders", { name: "homelab" });
  expect(made.status).toBe(201);
  const [mine] = await all("SELECT slug FROM orgs WHERE owner_admin_id = 'ann' AND is_folders = 1");
  expect(mine.slug).toMatch(/^ann-folders-[0-9a-f]{4}$/);
  expect((await call("GET", "/tree", undefined, "bob")).body.repos).toEqual([]);
  expect((await call("DELETE", "/repos/" + made.body.id, undefined, "bob")).status).toBe(404);
});

it("GitHub sync leaves hand-made folders alone, with or without keys", async () => {
  const folder = (await call("POST", "/folders", { name: "homelab" })).body;
  await call("POST", "/folders", { name: "empty" });
  const local = (await call("POST", "/repos", { org_id: "ann-org", name: "local" })).body;
  await call("POST", "/repos", { org_id: "ann-org", name: "local-empty" });
  await addKey(folder.org_id, folder.id);
  await addKey("ann-org", local.id);
  // A GitHub account that happens to be called the same as the folders account.
  github.push(repo("tool", "ann-folders", "Organization"));
  await sync();
  await sync();
  expect(await names()).toEqual(["empty", "homelab", "local", "local-empty", "tool", "web"]);
  expect(await all("SELECT name FROM repos WHERE github_missing_at IS NOT NULL")).toEqual([]);
  expect(await all("SELECT name FROM repos WHERE is_manual = 0 ORDER BY name")).toEqual([{ name: "tool" }, { name: "web" }]);
  expect((await all("SELECT org_id FROM repos WHERE name = 'tool'"))[0].org_id).not.toBe(folder.org_id);
});

it("a hand-made repository that appears on GitHub becomes a GitHub one", async () => {
  await call("POST", "/repos", { org_id: "ann-org", name: "web" });
  await sync();
  expect(await all("SELECT name, is_manual FROM repos")).toEqual([{ name: "web", is_manual: 0 }]);
});

it("still removes or flags what GitHub dropped, and can keep it as a folder", async () => {
  github = [repo("web"), repo("old"), repo("gone")];
  await sync();
  const old = (await all("SELECT id FROM repos WHERE name = 'old'"))[0].id;
  await addKey("ann-org", old);
  github = [repo("web")];
  await sync();
  expect(await names()).toEqual(["old", "web"]);
  expect(await all("SELECT kind FROM notifications")).toEqual([{ kind: "repo_missing" }]);
  expect((await call("POST", `/repos/${old}/keep`, {}, "bob")).status).toBe(404);
  expect((await call("POST", `/repos/${old}/keep`, {})).status).toBe(200);
  await sync();
  expect(await all("SELECT is_manual, github_missing_at FROM repos WHERE name = 'old'")).toEqual([{ is_manual: 1, github_missing_at: null }]);
  expect(await all("SELECT kind FROM notifications")).toEqual([]);
  expect((await call("POST", `/repos/${old}/keep`, {})).status).toBe(404);
});

it("holds a homelab service, which needs a folder or repository", async () => {
  const folder = (await call("POST", "/folders", { name: "homelab" })).body;
  const made = await call("POST", "/services", { name: "Jellyfin", confirm_base_url: "https://jellyfin.example.com", base_url: "https://jellyfin.example.com", auth_header: "Authorization", auth_prefix: "MediaBrowser Token=", brand_id: "brand-1002" });
  expect(made.status).toBe(201);
  await addKey(folder.org_id, folder.id, made.body.service.id);
  expect((await call("DELETE", "/repos/" + folder.id)).status).toBe(409);
});

it("backs up and restores folders into one place", async () => {
  const passphrase = "correct horse battery staple orbit lantern 42!";
  const folder = (await call("POST", "/folders", { name: "homelab" })).body;
  await addKey(folder.org_id, folder.id);
  const { body: bundle, status } = await call("POST", "/backup/export", { passphrase, totp_code: await code() });
  expect(status, JSON.stringify(bundle)).toBe(200);
  const restore = async (who: string) => {
    const res = await call("POST", "/backup/restore", { passphrase, bundle: bundle.bundle ?? bundle, totp_code: await code() }, who);
    expect(res.status, JSON.stringify(res.body)).toBe(200);
    return all(`SELECT o.is_folders, r.name, r.is_manual FROM repos r JOIN orgs o ON o.id = r.org_id WHERE o.owner_admin_id = '${who}' ORDER BY r.name`);
  };
  const home = { is_folders: 1, name: "homelab", is_manual: 1 };
  expect(await restore("ann")).toEqual([home]);
  await call("POST", "/folders", { name: "music" }, "bob");
  expect(await restore("bob")).toEqual([home, { ...home, name: "music" }]);
  expect(await all("SELECT owner_admin_id FROM orgs WHERE is_folders = 1 ORDER BY 1")).toEqual([{ owner_admin_id: "ann" }, { owner_admin_id: "bob" }]);
});
