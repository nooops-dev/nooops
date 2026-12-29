import { beforeEach, describe, expect, it, vi } from "vitest";
import { openSqliteVault } from "./node-d1.js";
import app from "./index.js";
import {
  isValidCanonicalEd25519Point,
  generateEd25519KeyMaterial,
  importEd25519KeyMaterial,
  SIGNING_KEYS_MAX,
} from "./signing-keys.js";
import {
  decryptBackup,
  encryptBackup,
  encryptWithAad,
  fromBase32,
  generateTotpAtStep,
  generateTotpSecretBase32,
  hashPassword,
  importKek,
  sha256Hex,
} from "./crypto.js";
import { DECOY_TOKEN_PREFIX } from "./decoy.js";

const MIGRATIONS = new URL("../migrations/", import.meta.url).pathname;
const KEK = Buffer.alloc(32, 11).toString("base64");
let env: any;
let secret: string;
const run = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).run();
const all = async (sql: string) => (await env.DB.prepare(sql).all()).results as any[];
const now = () => Math.floor(Date.now() / 1000);

const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x70, 0x03, 0x21, 0x00,
]);

function hexToBytes(hex: string): Uint8Array<ArrayBuffer> {
  const out = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

async function verifyEd25519(pubHex: string, sigHex: string, message: Uint8Array): Promise<boolean> {
  const pub = hexToBytes(pubHex);
  const sig = hexToBytes(sigHex);
  const spki = new Uint8Array(new ArrayBuffer(ED25519_SPKI_PREFIX.length + 32));
  spki.set(ED25519_SPKI_PREFIX, 0);
  spki.set(pub, ED25519_SPKI_PREFIX.length);
  const key = await crypto.subtle.importKey("spki", spki, "Ed25519", false, ["verify"]);
  return crypto.subtle.verify("Ed25519", key, sig, new Uint8Array(message));
}

beforeEach(async () => {
  vi.restoreAllMocks();
  env = {
    DB: openSqliteVault(":memory:", MIGRATIONS).d1,
    KEK_B64: KEK,
    KEK_VERSION: "1",
    APP_ORIGIN: "https://app.nooops.dev",
  };
  secret = generateTotpSecretBase32();
  const pw = await hashPassword("Correct-Horse-Battery-Staple-99!");
  for (const who of ["ann", "bob"]) {
    const enc = await encryptWithAad(await importKek(KEK), secret, "totp|" + who);
    await run(
      "INSERT INTO admins(id, username, password_hash, password_salt, password_kdf, password_iterations, totp_secret_enc, totp_iv, totp_enabled, email_verified, created_at) VALUES (?,?,?,?,?,?,?,?,1,1,0)",
      who,
      who + "@example.org",
      pw.hashB64,
      pw.saltB64,
      pw.kdf,
      pw.iterations,
      enc.ciphertextB64,
      enc.ivB64,
    );
    await run(
      "INSERT INTO sessions(id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at) VALUES (?,?,?,'csrf',?,?,?)",
      who,
      who,
      await sha256Hex("ns_" + who),
      now() + 9000,
      now(),
      now(),
    );
    await run(
      "INSERT INTO orgs(id, owner_admin_id, slug, display_name, is_personal, created_at) VALUES (?,?,?,?,1,0)",
      who + "-org",
      who,
      who,
      who,
    );
  }
});

const call = async (method: string, path: string, body?: unknown, who = "ann") => {
  const res = await app.request(
    "https://app.nooops.dev/api" + path,
    {
      method,
      headers: {
        "content-type": "application/json",
        cookie: "nooops_session=ns_" + who,
        "x-csrf-token": "csrf",
      },
      body: body ? JSON.stringify(body) : undefined,
    },
    env,
  );
  const json = await res.json().catch(() => null) as any;
  return { status: res.status, headers: res.headers, body: json };
};

const signCall = async (keyId: string, token: string, body: unknown) => {
  const res = await app.request(
    `https://app.nooops.dev/api/sign/${keyId}`,
    {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${token}`,
      },
      body: typeof body === "string" ? body : JSON.stringify(body),
    },
    env,
  );
  const json = await res.json().catch(() => null) as any;
  return { status: res.status, headers: res.headers, body: json };
};

const code = async () => {
  await run("UPDATE admins SET last_totp_step = 0");
  return generateTotpAtStep(fromBase32(secret), Math.floor(Date.now() / 30000));
};

const folder = async (name = "infra", who = "ann") =>
  (await call("POST", "/folders", { name }, who)).body as { id: string; org_id: string };

const addDevice = async (
  over: {
    id?: string;
    owner?: string;
    token?: string;
    scopes?: string[];
    policy?: string;
    allowedServices?: string[] | null;
    maxCalls?: number | null;
    dailyCallLimit?: number | null;
    expiresAt?: number | null;
    revokedAt?: number | null;
    quietDenyUntil?: number | null;
  } = {},
) => {
  const token = over.token ?? `nooops_dev_${crypto.randomUUID().replace(/-/g, "")}`;
  const id = over.id ?? crypto.randomUUID();
  await run(
    `INSERT INTO devices(id, owner_admin_id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at,
      expires_at, revoked_at, quiet_deny_until, max_calls, calls_used, policy_preset, allowed_services_json,
      daily_call_limit, daily_calls_used, daily_calls_day, created_at)
     VALUES (?,?,?,?,?,'','',0,?,?,?,?,0,?,?,?,0,NULL,?)`,
    id,
    over.owner ?? "ann",
    "test-device",
    await sha256Hex(token),
    JSON.stringify(over.scopes ?? ["*"]),
    over.expiresAt ?? null,
    over.revokedAt ?? null,
    over.quietDenyUntil ?? null,
    over.maxCalls ?? null,
    over.policy ?? "full",
    over.allowedServices === undefined || over.allowedServices === null ? null : JSON.stringify(over.allowedServices),
    over.dailyCallLimit ?? null,
    now(),
  );
  return { id, token };
};

describe("Ed25519 validation and import", () => {
  it("rejects torsion points, non-canonical y, and non-canonical sign bits", () => {
    const smallOrderHex = [
      "0000000000000000000000000000000000000000000000000000000000000000",
      "0100000000000000000000000000000000000000000000000000000000000000",
      "ecffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac037a",
      "c7176a703d4dd84fba3c0b760d10670f2a2053fa2c39ccc64ec7fd7792ac03fa",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc05",
      "26e8958fc2b227b045c3f489f2ef98f0d5dfac05d3c63339b13802886d53fc85",
      "0100000000000000000000000000000000000000000000000000000000000080",
      "edffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff7f",
    ];
    for (const h of smallOrderHex) {
      expect(isValidCanonicalEd25519Point(hexToBytes(h)), h).toBe(false);
    }
  });

  it("imports 64-hex and 128-hex keys and rejects mismatched public key halves", async () => {
    const gen = await generateEd25519KeyMaterial();
    expect(isValidCanonicalEd25519Point(hexToBytes(gen.publicKeyHex))).toBe(true);

    const from64 = await importEd25519KeyMaterial(gen.seedHex);
    expect(from64).toEqual({ ok: true, seedHex: gen.seedHex, publicKeyHex: gen.publicKeyHex });

    const from128 = await importEd25519KeyMaterial(`  ${gen.seedHex}${gen.publicKeyHex.toUpperCase()}  `);
    expect(from128).toEqual({ ok: true, seedHex: gen.seedHex, publicKeyHex: gen.publicKeyHex });

    const other = await generateEd25519KeyMaterial();
    const mismatch = await importEd25519KeyMaterial(`${gen.seedHex}${other.publicKeyHex}`);
    expect(mismatch.ok).toBe(false);
    expect((await importEd25519KeyMaterial("abcd")).ok).toBe(false);
  });
});

describe("Signing keys API and device signing", () => {
  it("generates an OpenFace Witness key, encrypts it at rest, and never exposes private key material", async () => {
    const at = await folder();
    const created = await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "Primary Witness",
      preset: "openface-witness",
      config: { witness_id: "example-witness" },
      mode: "generate",
      rate_per_minute: 30,
    });
    expect(created.status).toBe(201);
    expect(created.body.public_key_hex).toMatch(/^[0-9a-f]{64}$/);

    const listed = await call("GET", "/signing-keys");
    expect(listed.status).toBe(200);
    expect(listed.body.signing_keys).toHaveLength(1);
    expect(JSON.stringify(listed.body)).not.toMatch(/private_key|seed_hex|enc|iv/);

    const [row] = await all("SELECT * FROM signing_keys");
    expect(row.private_key_enc).toBeTruthy();
    expect(row.private_key_iv).toBeTruthy();
    expect(row.algorithm).toBe("ed25519");
  });

  it("signs valid openface-witness v1 and v2 attestations verified by WebCrypto", async () => {
    const at = await folder();
    const keyMat = await generateEd25519KeyMaterial();
    const created = await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "Imported Witness",
      preset: "openface-witness",
      config: { witness_id: "node-alpha", allow_legacy_v1: true },
      mode: "import",
      private_key_hex: keyMat.seedHex + keyMat.publicKeyHex,
    });
    expect(created.status).toBe(201);
    expect(created.body.public_key_hex).toBe(keyMat.publicKeyHex);

    const [{ slug }] = await all(`SELECT slug FROM orgs WHERE id = '${at.org_id}'`);
    const dev = await addDevice({ scopes: [`${slug}/infra`] });
    const digestHex = "a".repeat(64);
    const res = await signCall(created.body.id, dev.token, { digest_hex: digestHex });
    expect(res.status).toBe(200);
    expect(res.headers.get("cache-control")).toContain("no-store");
    expect(res.body.signed_at).toMatch(/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/);
    expect(res.body.attestation).toMatchObject({
      witness_id: "node-alpha",
      witness_pubkey_hex: keyMat.publicKeyHex,
      signed_at: res.body.signed_at,
      signature_hex: res.body.signature_hex,
      signature_v2_hex: res.body.signature_v2_hex,
    });

    const v1Valid = await verifyEd25519(keyMat.publicKeyHex, res.body.signature_hex, hexToBytes(digestHex));
    const v2Payload = new TextEncoder().encode(
      `openface-witness-v2\nnode-alpha\n${res.body.signed_at}\n${digestHex}`,
    );
    const v2Valid = await verifyEd25519(keyMat.publicKeyHex, res.body.signature_v2_hex, v2Payload);
    expect(v1Valid).toBe(true);
    expect(v2Valid).toBe(true);

    const bad = await signCall(created.body.id, dev.token, { digest_hex: "not-hex" });
    expect(bad.status).toBe(400);

    const log = await all("SELECT outcome, service FROM audit_log WHERE outcome = 'key_signed'");
    expect(log).toEqual([{ outcome: "key_signed", service: "openface-witness" }]);
  });

  it("enforces prefix matching for raw-prefixed keys", async () => {
    const at = await folder();
    const created = await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "Release Signer",
      preset: "raw-prefixed",
      config: { prefix: "my-app-v1\n" },
    });
    expect(created.status).toBe(201);
    const dev = await addDevice({ scopes: ["*"] });

    const rejected = await signCall(created.body.id, dev.token, {
      message_b64: Buffer.from("other-app-v1\npayload").toString("base64"),
    });
    expect(rejected.status).toBe(403);
    expect(rejected.body.error).toBe("prefix_mismatch");

    const rawMsg = Buffer.from("my-app-v1\nhello-world");
    const ok = await signCall(created.body.id, dev.token, {
      message_b64: rawMsg.toString("base64"),
    });
    expect(ok.status).toBe(200);
    expect(await verifyEd25519(created.body.public_key_hex, ok.body.signature_hex, rawMsg)).toBe(true);
  });

  it("enforces scope, org-level wildcards, policy, allowed services, pause, call caps, rate limit, and decoy tokens", async () => {
    const at = await folder("ops");
    const orgKey = await call("POST", "/signing-keys", {
      org_id: at.org_id,
      name: "Org Witness",
      preset: "openface-witness",
      config: { witness_id: "org-node" },
      rate_per_minute: 1,
    });
    expect(orgKey.status).toBe(201);
    const digest = { digest_hex: "b".repeat(64) };

    const [{ slug }] = await all(`SELECT slug FROM orgs WHERE id = '${at.org_id}'`);
    // Repo-scoped device cannot use an org-level key.
    const repoDev = await addDevice({ scopes: [`${slug}/ops`] });
    expect((await signCall(orgKey.body.id, repoDev.token, digest)).status).toBe(403);

    // Org-scoped device can.
    const orgDev = await addDevice({ scopes: [slug] });
    expect((await signCall(orgKey.body.id, orgDev.token, digest)).status).toBe(200);
    // Second request hits rate_per_minute = 1.
    const rl = await signCall(orgKey.body.id, orgDev.token, digest);
    expect(rl.status).toBe(429);
    expect(rl.body.error).toBe("rate_limited");

    // Read-only device blocked.
    const roDev = await addDevice({ policy: "read-only" });
    expect((await signCall(orgKey.body.id, roDev.token, digest)).body.error).toBe("read_only_device");

    // Allowed services mismatch blocked.
    const restrictedDev = await addDevice({ allowedServices: ["openai"] });
    expect((await signCall(orgKey.body.id, restrictedDev.token, digest)).body.error).toBe("service_not_allowed");

    // Quiet deny blocked.
    const quietDev = await addDevice({ quietDenyUntil: now() + 300 });
    expect((await signCall(orgKey.body.id, quietDev.token, digest)).body.error).toBe("quiet_deny_active");

    // Revoked & expired blocked.
    const revDev = await addDevice({ revokedAt: now() - 5 });
    expect((await signCall(orgKey.body.id, revDev.token, digest)).status).toBe(401);
    const expDev = await addDevice({ expiresAt: now() - 5 });
    expect((await signCall(orgKey.body.id, expDev.token, digest)).status).toBe(401);

    // Suspended account blocked.
    const bobDev = await addDevice({ owner: "bob" });
    expect((await signCall(orgKey.body.id, bobDev.token, digest)).status).toBe(404);

    // Decoy token triggers device revocation.
    const victim = await addDevice({ scopes: ["*"] });
    const rawDecoy = `${DECOY_TOKEN_PREFIX}canary123456`;
    await run(
      "INSERT INTO decoy_keys(id, owner_admin_id, device_id, label, token_hash, created_at) VALUES ('dk1','ann',?,'trap',?,?)",
      victim.id,
      await sha256Hex(rawDecoy),
      now(),
    );
    const decoyRes = await signCall(orgKey.body.id, rawDecoy, digest);
    expect(decoyRes.status).toBe(401);
    const [revokedVictim] = await all(`SELECT revoked_at FROM devices WHERE id = '${victim.id}'`);
    expect(revokedVictim.revoked_at).toBeGreaterThan(0);

    // Call cap enforcement (on a key with higher rate limit).
    const capKey = await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "Cap Key",
      preset: "openface-witness",
      config: { witness_id: "cap-node" },
      rate_per_minute: 60,
    });
    const capDev = await addDevice({ maxCalls: 1 });
    expect((await signCall(capKey.body.id, capDev.token, digest)).status).toBe(200);
    expect((await signCall(capKey.body.id, capDev.token, digest)).body.error).toBe("call_cap_reached");

    // Pause blocks signing.
    expect((await call("PATCH", `/signing-keys/${capKey.body.id}`, { enabled: false })).status).toBe(200);
    const freshDev = await addDevice();
    expect((await signCall(capKey.body.id, freshDev.token, digest)).body.error).toBe("signing_key_paused");
  });

  it("supports PATCH move/edit, protects non-empty folders, requires TOTP to delete, and round-trips backups", async () => {
    const f1 = await folder("first");
    const f2 = await folder("second");
    const created = await call("POST", "/signing-keys", {
      org_id: f1.org_id,
      repo_id: f1.id,
      name: "Witness One",
      preset: "openface-witness",
      config: { witness_id: "w-one" },
    });
    const keyId = created.body.id;

    // Folder holding only a signing key cannot be deleted.
    const refused = await call("DELETE", `/repos/${f1.id}`);
    expect(refused.status).toBe(409);
    expect(refused.body.error).toContain("1 signing key");

    // Move key to f2 requires TOTP step-up.
    expect((await call("PATCH", `/signing-keys/${keyId}`, { org_id: f2.org_id, repo_id: f2.id, name: "Witness Moved" })).status).toBe(401);
    expect((await call("PATCH", `/signing-keys/${keyId}`, { org_id: f2.org_id, repo_id: f2.id, name: "Witness Moved", totp_code: await code() })).status).toBe(200);
    expect((await call("DELETE", `/repos/${f1.id}`)).status).toBe(200);

    // Backup export + restore (including into Bob's account).
    const passphrase = "correct horse battery staple orbit lantern 42!";
    const bundle = (await call("POST", "/backup/export", { passphrase, totp_code: await code() })).body;
    expect(JSON.stringify(bundle)).not.toContain("Witness Moved");

    // Delete requires TOTP.
    expect((await call("DELETE", `/signing-keys/${keyId}`, {})).status).toBeGreaterThanOrEqual(400);
    expect((await call("DELETE", `/signing-keys/${keyId}`, { totp_code: await code() })).status).toBe(200);
    expect((await call("GET", "/signing-keys")).body.signing_keys).toEqual([]);

    const restored = await call("POST", "/backup/restore", { passphrase, bundle, totp_code: await code() });
    expect(restored.body).toMatchObject({ ok: true, restoredSigningKeys: 1 });
    const [back] = (await call("GET", "/signing-keys")).body.signing_keys;
    expect(back).toMatchObject({ name: "Witness Moved", public_key_hex: created.body.public_key_hex });

    // Restoring an old backup without signing_keys succeeds cleanly.
    const data = JSON.parse(await decryptBackup(passphrase, bundle));
    const { signing_keys, ...older } = data;
    expect(signing_keys).toHaveLength(1);
    expect(back.config.allow_legacy_v1).toBe(false);
    const legacyKey = { ...signing_keys[0], config_json: JSON.stringify({ witness_id: "w-one" }) };
    const legacyBundle = await encryptBackup(passphrase, JSON.stringify({ ...older, signing_keys: [legacyKey] }), 100_000);
    const restore = async (confirm: boolean) => call("POST", "/backup/restore", {
      passphrase, bundle: legacyBundle, totp_code: await code(), confirm_legacy_openface: confirm,
    });
    expect((await restore(false)).body.error).toContain("Confirm OpenFace compatibility");
    expect((await restore(true)).body.restoredSigningKeys).toBe(1);
    const [legacy] = (await call("GET", "/signing-keys")).body.signing_keys;
    expect(legacy.config.allow_legacy_v1).toBe(true);
    expect(legacy.public_key_hex).toBe(back.public_key_hex);
    const oldBundle = await encryptBackup(passphrase, JSON.stringify(older), 100_000);
    expect((await call("POST", "/backup/restore", { passphrase, bundle: oldBundle, totp_code: await code() })).body.restoredSigningKeys).toBe(0);

    // Over-limit backup rejected.
    const tooMany = Array.from({ length: SIGNING_KEYS_MAX + 1 }, (_, i) => ({ ...signing_keys[0], id: `sk-${i}` }));
    const badBundle = await encryptBackup(passphrase, JSON.stringify({ ...data, signing_keys: tooMany }), 100_000);
    expect((await call("POST", "/backup/restore", { passphrase, bundle: badBundle, totp_code: await code() })).status).toBe(400);

    // Bob restore gets a fresh key id and can sign independently.
    const bobRes = await call("POST", "/backup/restore", { passphrase, bundle, totp_code: await code() }, "bob");
    expect(bobRes.status).toBe(200);
    expect((await call("GET", "/signing-keys", undefined, "bob")).body.signing_keys).toHaveLength(1);
  }, 60_000);

  it("checks OpenFace witness registry status safely", async () => {
    const at = await folder();
    const created = await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "Status Witness",
      preset: "openface-witness",
      config: { witness_id: "status-node" },
    });
    const pub = created.body.public_key_hex;

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      Response.json({ witnesses: [{ id: "status-node", pubkey_hex: pub, status: "active", tier: 0 }] }),
    );
    const live = await call("GET", `/signing-keys/${created.body.id}/openface-status`);
    expect(live.status).toBe(200);
    expect(live.body).toMatchObject({ registered: true, witness_id: "status-node", public_key_hex: pub, status: "active", tier: 0 });

    vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(Response.json({ witnesses: [] }));
    const missing = await call("GET", `/signing-keys/${created.body.id}/openface-status`);
    expect(missing.status).toBe(200);
    expect(missing.body).toMatchObject({ registered: false, witness_id: "status-node", public_key_hex: pub });
  });

  it("emptying the vault and deleting the account purge signing keys cleanly", async () => {
    const at = await folder();
    await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "Ann Key",
      preset: "openface-witness",
      config: { witness_id: "ann-node" },
    });
    const bobAt = await folder("b", "bob");
    await call("POST", "/signing-keys", {
      org_id: bobAt.org_id,
      repo_id: bobAt.id,
      name: "Bob Key",
      preset: "openface-witness",
      config: { witness_id: "bob-node" },
    }, "bob");

    const purge = await app.request(
      "https://app.nooops.dev/api/secrets",
      { method: "DELETE", headers: { cookie: "nooops_session=ns_ann", "x-csrf-token": "csrf", "x-totp-code": await code() } },
      env,
    );
    expect(await purge.json()).toMatchObject({ ok: true, deleted_signing_keys: 1 });
    expect((await call("GET", "/signing-keys")).body.signing_keys).toEqual([]);
    expect((await call("GET", "/signing-keys", undefined, "bob")).body.signing_keys).toHaveLength(1);

    await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "Ann Key 2",
      preset: "openface-witness",
      config: { witness_id: "ann-node-2" },
    });
    const erased = await call("DELETE", "/account", {
      password: "Correct-Horse-Battery-Staple-99!",
      code: await code(),
      confirm: "DELETE",
    });
    expect(erased.status).toBe(200);
    expect(await all("SELECT o.owner_admin_id AS who FROM signing_keys sk JOIN orgs o ON o.id = sk.org_id")).toEqual([{ who: "bob" }]);
  });

  it("enforces security hardening invariants: reserved prefixes, immutable domain config, partial PATCH scope safety, fail-closed allowed_services, default v2-only witness, and validation before cap burn", async () => {
    const at = await folder("hardened");
    // 1. Reject dangerous/reserved raw-prefixed domain prefixes and 1-byte prefix.
    for (const badPrefix of ["{", "[", "SSHSIG", "nooopsd-id-v1|", "openface-witness-v2\n", "a"]) {
      const res = await call("POST", "/signing-keys", {
        org_id: at.org_id,
        repo_id: at.id,
        name: "Bad",
        preset: "raw-prefixed",
        config: { prefix: badPrefix },
      });
      expect(res.status, `prefix=${JSON.stringify(badPrefix)}`).toBe(400);
    }

    // 2. Create a valid raw-prefixed key and confirm domain prefix is immutable via PATCH.
    const rawKey = await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "Immutable Signer",
      preset: "raw-prefixed",
      config: { prefix: "acme-v1:" },
    });
    expect(rawKey.status).toBe(201);
    const mutatePrefix = await call("PATCH", `/signing-keys/${rawKey.body.id}`, {
      config: { prefix: "acme-v2:" },
    });
    expect(mutatePrefix.status).toBe(400);

    // 3. Partial PATCH sending only { org_id, rate_per_minute } preserves repo_id (no silent org-wide widening).
    const partial = await call("PATCH", `/signing-keys/${rawKey.body.id}`, {
      org_id: at.org_id,
      rate_per_minute: 20,
    });
    expect(partial.status).toBe(200);
    const [afterPartial] = await all(`SELECT repo_id FROM signing_keys WHERE id = '${rawKey.body.id}'`);
    expect(afterPartial.repo_id).toBe(at.id);

    // 4. Empty allowed_services ("[]") fails closed on /api/sign/:id.
    const emptySvcDev = await addDevice({ allowedServices: [] });
    const denied = await signCall(rawKey.body.id, emptySvcDev.token, {
      message_b64: Buffer.from("acme-v1:test").toString("base64"),
    });
    expect(denied.status).toBe(403);
    expect(denied.body.error).toBe("service_not_allowed");

    // 5. Malformed payloads / prefix mismatches do not burn max_calls.
    const capped = await addDevice({ maxCalls: 1 });
    expect((await signCall(rawKey.body.id, capped.token, { message_b64: Buffer.from("wrong:x").toString("base64") })).status).toBe(403);
    expect((await signCall(rawKey.body.id, capped.token, { message_b64: Buffer.from("acme-v1:ok").toString("base64") })).status).toBe(200);
    expect((await signCall(rawKey.body.id, capped.token, { message_b64: Buffer.from("acme-v1:ok2").toString("base64") })).status).toBe(429);

    // 6. New openface-witness keys default to v2-only (signature_hex === null, valid signature_v2_hex).
    const v2Only = await call("POST", "/signing-keys", {
      org_id: at.org_id,
      repo_id: at.id,
      name: "V2 Only Witness",
      preset: "openface-witness",
      config: { witness_id: "v2-node" },
    });
    expect(v2Only.status).toBe(201);
    const start = await call("POST", "/device/start", { signing_key_id: v2Only.body.id });
    const pending = await call("GET", "/device/pending?code=" + start.body.user_code);
    expect(pending.status).toBe(400);
    expect(pending.body.error).toContain("OpenFace compatibility");
    const refused = await call("POST", "/device/approve", {
      user_code: start.body.user_code, scopes: ["ann/infra"], allowed_services: [v2Only.body.id],
      policy_preset: "developer", totp_code: await code(),
    });
    expect(refused.body.error).toContain("OpenFace compatibility");
    const digestHex = "c".repeat(64);
    const okDev = await addDevice();
    const signed = await signCall(v2Only.body.id, okDev.token, { digest_hex: digestHex });
    expect(signed.status).toBe(200);
    expect(signed.body.signature_hex).toBeNull();
    expect(signed.body.signature_v2_hex).toMatch(/^[0-9a-f]{128}$/);

    // 7. Pausing works without TOTP, resuming requires TOTP step-up.
    expect((await call("PATCH", `/signing-keys/${v2Only.body.id}`, { enabled: false })).status).toBe(200);
    expect((await call("PATCH", `/signing-keys/${v2Only.body.id}`, { enabled: true })).status).toBe(401);
    expect((await call("PATCH", `/signing-keys/${v2Only.body.id}`, { enabled: true, totp_code: await code() })).status).toBe(200);
  });
});

it("pairs a witness for just one key and rejects a wider grant", async () => {
  const at = await folder();
  const created = await call("POST", "/signing-keys", {
    org_id: at.org_id, repo_id: at.id, name: "Lab witness",
    preset: "openface-witness", config: { witness_id: "lab", allow_legacy_v1: true }, mode: "generate",
  });
  const keyId = created.body.id;
  const start = await call("POST", "/device/start", { signing_key_id: keyId });
  expect(start.status).toBe(200);
  const { user_code, device_code } = start.body;
  const lookup = "/device/pending?code=" + user_code;
  expect((await call("GET", lookup, undefined, "bob")).status).toBe(400);
  const { request } = (await call("GET", lookup)).body;
  expect(request.signing_key_id).toBe(keyId);
  expect(request.requested_scope).toMatch(/\/infra$/);
  const grant = { user_code, scopes: [request.requested_scope], policy_preset: "developer", totp_code: await code() };
  expect((await call("POST", "/device/approve", grant)).status).toBe(400);
  expect((await call("POST", "/device/approve", { ...grant, allowed_services: [keyId] })).status).toBe(200);
  const devices = "/devices?pairing=" + request.id;
  expect((await call("GET", devices)).body.paired_device_id).toBeNull();
  const poll = await call("POST", "/device/poll", { device_code });
  expect(poll.body.status).toBe("approved");
  const connected = (await call("GET", devices)).body;
  expect(connected.paired_device_id).toBe(poll.body.device_id);
  expect(connected.devices[0].id).toBe(poll.body.device_id);
  expect((await call("GET", devices, undefined, "bob")).body.paired_device_id).toBeNull();
  const signed = await signCall(keyId, poll.body.device_token, { digest_hex: "a".repeat(64) });
  expect(signed.status).toBe(200);
});

describe("signing approval policy", () => {
  async function setup(requireApproval: boolean) {
    const at = await folder();
    const key = await call("POST", "/signing-keys", {
      org_id: at.org_id, repo_id: at.id, name: "Approval test", preset: "openface-witness",
      config: { witness_id: "test", require_approval: requireApproval, allow_legacy_v1: true },
    });
    expect(key.status).toBe(201);
    const device = await addDevice({ allowedServices: [key.body.id], maxCalls: 1, dailyCallLimit: 1 });
    const sign = () => signCall(key.body.id, device.token, { digest_hex: "ab".repeat(32) });
    return { sign, keyId: key.body.id };
  }

  it.each([true, false])("honors the key setting when general approvals are enabled=%s", async enabled => {
    if (!enabled) await run("INSERT INTO approval_rules (owner_admin_id, rule_id, enabled, updated_at) VALUES ('ann','*',0,?)", now());
    env.APPROVAL_HOLD_MS = "0";
    const { sign, keyId } = await setup(true);
    const pending = await sign();
    expect(pending.status).toBe(403);
    expect(pending.body.error.status).toBe("approval_pending");
    // Critical approvals are always single-use in the dashboard, phone and API.
    expect(await all("SELECT severity FROM approvals")).toEqual([{ severity: "critical" }]);
    expect(await all("SELECT calls_used, daily_calls_used FROM devices")).toEqual([{ calls_used: 0, daily_calls_used: 0 }]);
    await run("UPDATE approvals SET state='denied'");
    expect((await sign()).body.error.status).toBe("approval_denied");
    const change = await call("PATCH", "/signing-keys/" + keyId, {
      config: { witness_id: "test", require_approval: false }, totp_code: await code(),
    });
    expect(change.status).toBe(200);
    expect((await sign()).status).toBe(200);
  });

  it.each([
    ["paused key", "UPDATE signing_keys SET enabled=0"],
    ["changed key version", "UPDATE signing_keys SET version=version+1"],
    ["expired device", "UPDATE devices SET expires_at=0"],
    ["revoked device", "UPDATE devices SET revoked_at=1"],
    ["removed scope", "UPDATE devices SET scopes_json='[]'"],
    ["removed key grant", "UPDATE devices SET allowed_services_json='[]'"],
    ["suspended owner", "UPDATE admins SET suspended_at=1 WHERE id='ann'"],
    ["quiet deny", "UPDATE devices SET quiet_deny_until=4102444800"],
  ])("cancels a held signature after %s", async (_, change) => {
    env.APPROVAL_HOLD_MS = "2000";
    env.APPROVAL_POLL_MS = "10";
    const { sign } = await setup(true);
    const result = sign();
    await vi.waitFor(async () => {
      expect(await all("SELECT state FROM approvals")).toEqual([{ state: "pending" }]);
    }, { interval: 10 });
    await run(change);
    await run("UPDATE approvals SET state='approved'");
    const response = await result;
    expect(response.status).toBe(403);
    expect(response.body).toEqual({ error: "signing_authorization_changed" });
    expect(await all("SELECT sign_count FROM signing_keys")).toEqual([{ sign_count: 0 }]);
    expect(await all("SELECT calls_used, daily_calls_used FROM devices")).toEqual([{ calls_used: 0, daily_calls_used: 0 }]);
  });

  it("withholds the result if the key is paused before recording success", async () => {
    const { sign } = await setup(false);
    const prepare = env.DB.prepare.bind(env.DB);
    // Simulate a concurrent pause immediately before the final conditional write.
    env.DB.prepare = (sql: string) => {
      if (sql.includes("UPDATE signing_keys SET last_signed_at")) {
        const statement = prepare(sql);
        return {
          bind: (...args: unknown[]) => ({
            async run() {
              await prepare("UPDATE signing_keys SET enabled=0").run();
              return statement.bind(...args).run();
            },
          }),
        };
      }
      return prepare(sql);
    };
    const response = await sign();
    expect(response.status).toBe(403);
    expect(response.body).toEqual({ error: "signing_authorization_changed" });
    expect(await all("SELECT sign_count FROM signing_keys")).toEqual([{ sign_count: 0 }]);
  });

  it("requires fresh approval on retry after changing a key", async () => {
    env.APPROVAL_HOLD_MS = "0";
    const { sign } = await setup(true);
    expect((await sign()).status).toBe(403);
    await run("UPDATE approvals SET state='approved'");
    await run("UPDATE signing_keys SET version=version+1");
    expect((await sign()).body.error.status).toBe("approval_pending");
    await run("UPDATE approvals SET state='approved' WHERE state='pending'");
    expect((await sign()).status).toBe(200);
  });
});
