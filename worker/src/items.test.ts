import { beforeEach, expect, it, vi } from "vitest";
import { openSqliteVault } from "./node-d1.js";
import app from "./index.js";
import { FILE_MAX_BYTES, ITEMS_MAX, ITEMS_MAX_BYTES, NOTE_MAX_BYTES } from "./items.js";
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
  const bytes = new Uint8Array(await res.arrayBuffer());
  const json = (res.headers.get("content-type") ?? "").includes("json");
  return { status: res.status, headers: res.headers, bytes, body: json ? JSON.parse(new TextDecoder().decode(bytes)) as any : null };
};
const code = async () => { await run("UPDATE admins SET last_totp_step = 0"); return generateTotpAtStep(fromBase32(secret), Math.floor(Date.now() / 30000)); };
const sync = async () => { const res = await call("POST", "/github/sync", { token: "ghp_1234567890abcdef", totp_code: await code() }); expect(res.status, JSON.stringify(res.body)).toBe(200); };
const b64 = (n: number, fill = 7) => Buffer.alloc(n, fill).toString("base64");
const folder = async (name = "homelab", who = "ann") => (await call("POST", "/folders", { name }, who)).body as { id: string; org_id: string };
const add = async (at: { id: string; org_id: string }, over: object = {}, who = "ann") =>
  call("POST", "/items", { org_id: at.org_id, repo_id: at.id, kind: "note", name: "Router codes", content: "k4tw-9qpz\n<b>x</b>", ...over }, who);
const open = async (id: string, who = "ann") => call("POST", `/items/${id}/open`, { totp_code: await code() }, who);
const list = async (who = "ann") => (await call("GET", "/items", undefined, who)).body.items as any[];

it("keeps a note, lists it without its text, and opens it only with a code", async () => {
  const at = await folder();
  const made = await add(at, { name: "  Router\u202e codes ", content: "k4tw-9qpz \u00e9\n" });
  expect(made.status).toBe(201);
  const [item] = await list();
  expect(item).toMatchObject({ id: made.body.id, name: "Router codes", kind: "note", size: 13, repo_id: at.id });
  expect(Object.keys(item).join()).not.toMatch(/enc|iv|content/);
  const [row] = await all("SELECT * FROM vault_items");
  expect(JSON.stringify(row)).not.toMatch(/Router|k4tw/);
  for (const totp_code of [undefined, 123456, "000"]) expect((await call("POST", `/items/${item.id}/open`, { totp_code })).status).toBeGreaterThanOrEqual(400);
  const seen = await open(item.id);
  expect(seen.body.content).toBe("k4tw-9qpz \u00e9\n");
  expect(seen.headers.get("cache-control")).toContain("no-store");
});

it("sends a file only as a plain download, byte for byte", async () => {
  const at = await folder();
  const raw = Buffer.from([0, 255, 254, 13, 10, 60, 115, 99, 114, 105, 112, 116, 62]);
  const { body } = await add(at, { kind: "file", name: "evil.html", content: raw.toString("base64") });
  const got = await open(body.id);
  expect(Buffer.from(got.bytes)).toEqual(raw);
  expect(got.headers.get("content-type")).toBe("application/octet-stream");
  expect(got.headers.get("content-disposition")).toBe("attachment");
  expect(got.headers.get("x-content-type-options")).toBe("nosniff");
  expect(got.headers.get("cache-control")).toContain("no-store");
});

it("refuses bad names, contents and places", async () => {
  const at = await folder(), bobs = await folder("homelab", "bob");
  for (const over of [{ name: "" }, { name: "x".repeat(101) }, { name: 5 }, { kind: "html" }, { content: "" }, { content: 7 }, { content: "a".repeat(NOTE_MAX_BYTES + 1) }, { content: "\u00e9".repeat(NOTE_MAX_BYTES / 2 + 1) },
    { kind: "file", content: "***" }, { kind: "file", content: b64(FILE_MAX_BYTES + 1) }, { repo_id: bobs.id }, { org_id: bobs.org_id }, { org_id: bobs.org_id, repo_id: bobs.id }, { org_id: null }, { repo_id: "nope" }, { env_id: "nope" }, { repo_id: null, env_id: "x" }]) {
    expect((await add(at, over)).status, JSON.stringify(over).slice(0, 80)).toBe(400);
  }
  expect((await add(at, { content: "a".repeat(NOTE_MAX_BYTES) })).status).toBe(201);
  expect((await add(at, { kind: "file", content: b64(FILE_MAX_BYTES) })).status).toBe(201);
  // One row must stay under the 2 MB a D1 row can hold.
  expect((await all("SELECT MAX(length(content_enc) + length(name_enc)) AS n FROM vault_items"))[0].n).toBeLessThan(1_900_000);
});

it("holds the limits per account, also while editing", async () => {
  const at = await folder(), bobs = await folder("x", "bob");
  const { body } = await add(at, { content: "small" });
  for (let i = 0; i < 4; i++) expect((await add(at, { kind: "file", content: b64(FILE_MAX_BYTES) })).status).toBe(201);
  const rest = ITEMS_MAX_BYTES - 4 * FILE_MAX_BYTES - 5;
  expect((await add(at, { kind: "file", content: b64(rest + 1) })).status).toBe(409);
  expect((await add(at, { kind: "file", content: b64(rest) })).status).toBe(201);
  const { edit_token } = (await open(body.id)).body;
  expect((await call("PATCH", `/items/${body.id}`, { content: "larger", edit_token })).status).toBe(409);
  expect((await call("PATCH", `/items/${body.id}`, { content: "same!", edit_token })).status).toBe(200);
  expect((await add(bobs, {}, "bob")).status).toBe(201);
  await run("DELETE FROM vault_items");
  const results = await Promise.all(Array.from({ length: ITEMS_MAX + 3 }, (_, i) => add(at, { name: "n" + i })));
  expect(results.filter((r) => r.status === 201)).toHaveLength(ITEMS_MAX);
});

it("changes text only after opening it, and never over someone else's change", async () => {
  const at = await folder(), other = await folder("music");
  const { body: { id } } = await add(at);
  expect((await call("PATCH", `/items/${id}`, { content: "new" })).status).toBe(409);
  expect((await call("PATCH", `/items/${id}`, { content: "new", edit_token: "9999999999.abc" })).status).toBe(409);
  const { edit_token } = (await open(id)).body;
  const later = `${Number(edit_token.split(".")[0]) + 60}.${edit_token.split(".")[1]}`;
  expect((await call("PATCH", `/items/${id}`, { content: "new", edit_token: later })).status).toBe(409);
  const { body: second } = await add(at, { name: "other" });
  expect((await call("PATCH", `/items/${second.id}`, { content: "new", edit_token })).status).toBe(409);
  expect((await call("PATCH", `/items/${id}`, { name: "Renamed", content: "new", edit_token, org_id: other.org_id, repo_id: other.id })).status).toBe(200);
  expect((await call("PATCH", `/items/${id}`, { content: "again", edit_token })).status).toBe(409);
  expect((await list()).find((i) => i.id === id)).toMatchObject({ name: "Renamed", size: 3, repo_id: other.id });
  expect((await open(id)).body.content).toBe("new");
  expect((await call("PATCH", `/items/${id}`, { name: "Only the name" })).status).toBe(200);
  expect((await open(id)).body.content).toBe("new");
  const file = await add(at, { kind: "file", content: b64(3) });
  expect((await call("PATCH", `/items/${file.body.id}`, { content: b64(4) })).status).toBe(400);
});

it("shows nothing to other people or to devices", async () => {
  const at = await folder();
  const { body: { id } } = await add(at);
  expect(await list("bob")).toEqual([]);
  expect((await open(id, "bob")).status).toBe(404);
  expect((await call("PATCH", `/items/${id}`, { name: "x" }, "bob")).status).toBe(404);
  expect((await call("DELETE", `/items/${id}`, { totp_code: await code() }, "bob")).status).toBe(404);
  await run("INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at, owner_admin_id) VALUES ('d','laptop',?,'[\"*\"]','','',0,?,'ann')", await sha256Hex("nd_test"), now());
  const device = { authorization: "Bearer nd_test", "x-nooops-token": "nd_test", "content-type": "application/json" };
  for (const [method, path] of [["GET", "/items"], ["POST", "/items"], ["POST", `/items/${id}/open`], ["PATCH", `/items/${id}`], ["DELETE", `/items/${id}`]] as const) {
    expect((await app.request("https://app.nooops.dev/api" + path, { method, headers: device, body: method === "GET" ? undefined : "{}" }, env)).status, method + path).toBe(401);
  }
  // A signed-in page of another site has the cookie but not the CSRF token.
  expect((await app.request(`https://app.nooops.dev/api/items/${id}/open`, { method: "POST", headers: { cookie: "nooops_session=ns_ann" }, body: "{}" }, env)).status).toBe(403);
});

it("is read by no other server file", async () => {
  const { readdirSync, readFileSync } = await import("node:fs");
  const dir = new URL("./", import.meta.url);
  const users = readdirSync(dir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && readFileSync(new URL(f, dir), "utf8").includes("vault_items"));
  expect(users.sort()).toEqual(["items.ts", "notifications.ts"]);
  const importers = readdirSync(dir).filter((f) => f.endsWith(".ts") && !f.endsWith(".test.ts") && readFileSync(new URL(f, dir), "utf8").includes("./items.js"));
  expect(importers).toEqual(["admin.ts"]);
});

it("deletes with a code and writes Activity without the name", async () => {
  const at = await folder();
  const { body: { id } } = await add(at);
  await open(id);
  await call("PATCH", `/items/${id}`, { name: "Secret name" });
  expect((await call("DELETE", `/items/${id}`, {})).status).toBeGreaterThanOrEqual(400);
  expect(await list()).toHaveLength(1);
  expect((await call("DELETE", `/items/${id}`, { totp_code: await code() })).status).toBe(200);
  expect(await list()).toEqual([]);
  const log = await all("SELECT * FROM audit_log WHERE outcome LIKE 'item_%' ORDER BY ts, rowid");
  expect(log.map((l) => l.outcome)).toEqual(["item_added", "item_opened", "item_changed", "item_deleted"]);
  expect(JSON.stringify(log)).not.toMatch(/Router|Secret name|k4tw/);
});

it("a folder or repository with only a note is not empty", async () => {
  const at = await folder();
  const { body: { id } } = await add(at);
  const refused = await call("DELETE", "/repos/" + at.id);
  expect(refused.status).toBe(409);
  expect(refused.body.error).toContain("1 note or file");
  await expect(run("DELETE FROM repos WHERE id = ?", at.id)).rejects.toThrow(/FOREIGN KEY/);

  github = [repo("web"), repo("old")];
  await sync();
  const old = (await all("SELECT id, org_id FROM repos WHERE name = 'old'"))[0];
  expect((await call("PATCH", `/items/${id}`, { org_id: old.org_id, repo_id: old.id })).status).toBe(200);
  github = [repo("web")];
  await sync();
  await sync();
  expect(await all("SELECT github_missing_at > 0 AS gone FROM repos WHERE name = 'old'")).toEqual([{ gone: 1 }]);
  expect((await all("SELECT body FROM notifications"))[0].body).toContain("still holds 1 note or file");
  expect((await call("PATCH", `/items/${id}`, { org_id: at.org_id, repo_id: at.id })).body.pruned_repos).toEqual(["old"]);
  expect(await list()).toHaveLength(1);
});

const passphrase = "correct horse battery staple orbit lantern 42!";
const backup = async () => (await call("POST", "/backup/export", { passphrase, totp_code: await code() })).body;
const restore = async (bundle: unknown, who = "ann") => call("POST", "/backup/restore", { passphrase, bundle, totp_code: await code() }, who);

it("comes back from a backup, here and in another account", async () => {
  const at = await folder();
  await run("INSERT INTO environments(id, repo_id, name, created_at) VALUES ('prod', ?, 'prod', 0)", at.id);
  const note = (await add(at, { content: "first", env_id: "prod" })).body.id;
  const file = (await add(at, { kind: "file", name: "a.bin", content: b64(4, 200) })).body.id;
  await add({ id: null as any, org_id: "ann-org" }, { name: "loose" });
  const bundle = await backup();
  expect(JSON.stringify(bundle)).not.toContain("Router");
  await run("DELETE FROM vault_items WHERE id = ?", file);
  const { edit_token } = (await open(note)).body;
  await call("PATCH", `/items/${note}`, { content: "second", edit_token });
  expect((await restore(bundle)).body).toMatchObject({ ok: true, restoredItems: 3 });
  expect((await list()).map((i) => i.name)).toEqual(["a.bin", "loose", "Router codes"]);
  expect((await open(note)).body.content).toBe("first");
  expect(Buffer.from((await open(file)).bytes)).toEqual(Buffer.alloc(4, 200));

  expect((await restore(bundle, "bob")).status).toBe(200);
  const theirs = await list("bob");
  expect(theirs).toHaveLength(3);
  expect(theirs.map((i) => i.id)).not.toContain(note);
  expect((await open(theirs.find((i) => i.name === "Router codes").id, "bob")).body.content).toBe("first");
  expect(await list()).toHaveLength(3);
});

it("restores old backups, and refuses broken or oversized ones before changing anything", async () => {
  const { decryptBackup, encryptBackup } = await import("./crypto.js");
  const at = await folder();
  const id = (await add(at)).body.id;
  const data = JSON.parse(await decryptBackup(passphrase, await backup()));
  const seal = (d: unknown) => encryptBackup(passphrase, JSON.stringify(d), 100_000);
  const { items, ...old } = data;
  expect((await restore(await seal(old))).body).toMatchObject({ ok: true, restoredItems: 0 });
  const it0 = items[0];
  for (const bad of ["x", [null], [{ ...it0, kind: "html" }], [{ ...it0, name: "" }], [{ ...it0, content_b64: "***" }], [it0, it0], [{ ...it0, repo_id: "gone" }], [{ ...it0, org_id: "gone" }], [{ ...it0, repo_id: null, env_id: "e" }], [{ ...it0, content_b64: b64(NOTE_MAX_BYTES + 1) }],
    Array.from({ length: ITEMS_MAX }, (_, i) => ({ ...it0, id: "n" + i })), Array.from({ length: 5 }, (_, i) => ({ ...it0, id: "f" + i, kind: "file", content_b64: b64(FILE_MAX_BYTES) }))]) {
    const orgs = [...data.orgs, { id: "new", slug: "newcomer", display_name: "newcomer", is_personal: 0, created_at: 0 }];
    const res = await restore(await seal({ ...data, orgs, items: bad }));
    expect(res.status, JSON.stringify(bad).slice(0, 90)).toBe(400);
    expect(await all("SELECT id FROM orgs WHERE slug = 'newcomer'")).toEqual([]);
    expect((await list()).map((i) => i.id)).toEqual([id]);
  }
}, 60_000);

it("a full account still fits in a restore", async () => {
  const at = await folder();
  for (let i = 0; i < 5; i++) expect((await add(at, { kind: "file", name: "f" + i, content: b64(FILE_MAX_BYTES, i) })).status).toBe(201);
  const bundle = await backup();
  expect(JSON.stringify({ passphrase, bundle, totp_code: "000000" }).length).toBeLessThan(9.2 * 1024 * 1024);
  await run("DELETE FROM vault_items");
  expect((await restore(bundle)).body.restoredItems).toBe(5);
}, 60_000);

it("deleting the account deletes its notes and files, and nobody else's", async () => {
  await add(await folder());
  await add(await folder("x", "bob"), {}, "bob");
  const res = await call("DELETE", "/account", { password: "Correct-Horse-Battery-Staple-99!", code: await code(), confirm: "DELETE" });
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  expect(await all("SELECT o.owner_admin_id AS who FROM vault_items i JOIN orgs o ON o.id = i.org_id")).toEqual([{ who: "bob" }]);
});

it("emptying the vault deletes notes and files too, only your own", async () => {
  await add(await folder());
  await add(await folder("x", "bob"), {}, "bob");
  const purge = async (totp: string) => app.request("https://app.nooops.dev/api/secrets", { method: "DELETE", headers: { cookie: "nooops_session=ns_ann", "x-csrf-token": "csrf", "x-totp-code": totp } }, env);
  expect((await purge("")).status).toBeGreaterThanOrEqual(400);
  expect(await list()).toHaveLength(1);
  expect(await (await purge(await code())).json()).toMatchObject({ deleted: 0, deleted_items: 1 });
  expect(await list()).toEqual([]);
  expect(await list("bob")).toHaveLength(1);
});
