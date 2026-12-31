import assert from "node:assert/strict";
import { spawnSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readFileSync, readdirSync, rmSync, writeFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { basename, join } from "node:path";
import { after, test } from "node:test";
import { EMBEDDED_ROOT } from "../cli/src/embedded-root.ts";
import {
  generateEd25519Keypair, hashMetadataEnvelope, sha256Hex, signMetadata,
} from "../cli/src/tuf.ts";

// Resolve the updater's TypeScript source without building over the shipped CLI.
const hook = registerHooks({
  resolve(specifier, context, next) {
    return next(specifier === "./tuf.js" ? "./tuf.ts" : specifier, context);
  },
});
const { checkForUpdate } = await import("../cli/src/updater.ts");
hook.deregister();

const dir = mkdtempSync(join(tmpdir(), "preview-signing-"));
after(() => rmSync(dir, { recursive: true, force: true }));
function save(name, data) {
  const file = join(dir, name);
  writeFileSync(file, JSON.stringify(data));
  return file;
}

// Keys exist only in memory and in the environment of the relevant child.
const roots = Array.from({ length: 3 }, generateEd25519Keypair);
const signers = Array.from({ length: 3 }, generateEd25519Keypair);
const clock = generateEd25519Keypair();
const policy = (keys, threshold) => ({ keyids: keys.map(k => k.keyid), threshold });
const root = signMetadata({
  type: "root", version: 1, expires: new Date(Date.now() + 365 * 86400000).toISOString(),
  keys: Object.fromEntries([...roots, ...signers, clock].map(k => [k.keyid, k.publicKeyPem])),
  roles: { root: policy(roots, 2), targets: policy(signers, 2), timestamp: policy([clock], 1) },
}, roots.slice(0, 2));
function pin(value) {
  const digest = sha256Hex(JSON.stringify(value));
  return { root: save(digest + ".json", value), "root-sha256": digest };
}
const version = "0.1.18-preview.2";
const file = join(dir, "nooops-witness-" + version + "-linux-amd64.tar.gz");
const source = process.env.NOOOPS_PREVIEW_TEST_ARCHIVE;
if (source) {
  assert.equal(basename(source), basename(file));
  copyFileSync(source, file);
  assert.equal(sha256Hex(readFileSync(file)), "4839cc00663f1648fd69e594d485e10506e6bb3a65d1f4c59aa19539fa9d21f8");
} else {
  writeFileSync(file, "local test fixture");
}
const defaults = { version, sequence: "2", file, sha256: sha256Hex(readFileSync(file)), ...pin(root) };
const first = { PREVIEW_TARGET_KEY: JSON.stringify(signers[0]) };
const second = { PREVIEW_TARGET_KEY: JSON.stringify(signers[1]), PREVIEW_TIMESTAMP_KEY: JSON.stringify(clock) };

function run(mode, params = {}, env = {}, rejection) {
  const args = Object.entries({ ...defaults, ...params }).flatMap(([key, value]) => ["--" + key, value]);
  const result = spawnSync(process.execPath,
    ["--experimental-strip-types", "scripts/sign-preview.mjs", mode, ...args], { env, encoding: "utf8" });
  assert.ok(!/PRIVATE KEY|privateKeyPem/.test(result.stdout + result.stderr), "Private material in output");
  if (rejection) {
    assert.equal(result.status, 1);
    assert.equal(result.stdout, "");
    assert.match(result.stderr, rejection);
    return;
  }
  assert.equal(result.status, 0, result.stderr);
  return JSON.parse(result.stdout);
}

const partial = run("first", {}, first);
const initial = { metadata: save("first.json", partial) };
const bundle = run("second", initial, second);
const final = { metadata: save("preview.json", bundle) };

test("the production preview root is distinct and rejects rehearsal keys and bundles", () => {
  const path = "scripts/witness-preview-root.json";
  const bytes = readFileSync(path);
  const production = { root: path, "root-sha256": sha256Hex(bytes) };
  assert.ok(!/PRIVATE KEY|privateKeyPem/.test(bytes.toString()));
  assert.equal(Object.keys(JSON.parse(bytes).signed.keys).length, 7);
  run("first", production, first, /wrong key for PREVIEW_TARGET_KEY/);
  run("verify", { ...final, ...production }, {}, /Insufficient valid signatures for timestamp/);
});

test("two isolated signing passes and keyless verification of " + (source ? basename(file) : "fixture"), () => {
  assert.equal(partial.signatures.length, 1);
  assert.deepEqual(bundle.targets.signatures.map(s => s.keyid), root.signed.roles.targets.keyids.slice(0, 2));
  assert.deepEqual(run("verify", final), { verified: basename(file), sequence: 2, sha256: defaults.sha256 });
});

test("one key cannot finish, and two copies of one signature do not meet the threshold", () => {
  run("second", initial, { ...second, ...first }, /wrong key/);
  run("second", initial, { ...second, PREVIEW_TARGET_KEY: JSON.stringify({
    keyid: signers[1].keyid, privateKeyPem: signers[0].privateKeyPem,
  }) }, /wrong key/);
  run("second", initial, { PREVIEW_TARGET_KEY: second.PREVIEW_TARGET_KEY }, /PREVIEW_TIMESTAMP_KEY/);
  const targets = { ...partial, signatures: [...partial.signatures, ...partial.signatures] };
  const timestamp = signMetadata({ ...bundle.timestamp.signed, targetsSha256: hashMetadataEnvelope(targets) }, [clock]);
  run("verify", { metadata: save("duplicate.json", { targets, timestamp }) }, {}, /Insufficient valid signatures/);
});

test("the second job independently checks the archive, signature and signed identity", () => {
  const changed = join(dir, "changed");
  writeFileSync(changed, "changed");
  run("second", { ...initial, file: changed }, second, /filename/);
  const bad = structuredClone(partial);
  bad.signatures[0].sig = "invalid";
  run("second", { metadata: save("bad.json", bad) }, second, /first signer/);
  const extra = structuredClone(partial.signed);
  extra.targets["cli.mjs"] = extra.targets[basename(file)];
  run("second", { metadata: save("extra.json", signMetadata(extra, signers.slice(0, 1))) }, second, /requested preview/);
  const original = readFileSync(file);
  try {
    const altered = Buffer.from(original);
    altered[0] ^= 1;
    writeFileSync(file, altered);
    run("second", initial, second, /digest/);
    run("second", { ...initial, sha256: sha256Hex(altered) }, second, /requested preview/);
    run("verify", { ...final, sha256: sha256Hex(altered) }, {}, /requested preview/);
  } finally {
    writeFileSync(file, original);
  }
});

test("reject stable versions, an unexpected pin, reused keys and weaker signing policies", () => {
  run("first", { version: "0.1.19" }, first, /preview.N/);
  run("first", { "root-sha256": "0".repeat(64) }, first, /fingerprint/);
  run("first", pin(EMBEDDED_ROOT), first, /stable signing key/);
  const weak = structuredClone(root.signed);
  weak.roles.targets.threshold = 1;
  run("first", pin(signMetadata(weak, roots)), first, /role policy/);
  const reused = structuredClone(root.signed);
  reused.roles.targets.keyids[2] = clock.keyid;
  run("first", pin(signMetadata(reused, roots)), first, /repeated/);
});

test("reject stale metadata, swapped timestamps and changed preview numbers", () => {
  const expired = new Date(Date.now() - 86400000).toISOString();
  const timestamp = signMetadata({ ...bundle.timestamp.signed, expires: expired }, [clock]);
  run("verify", { metadata: save("expired.json", { ...bundle, timestamp }) }, {}, /expired/i);
  const swapped = signMetadata({ ...bundle.timestamp.signed, targetsSha256: "0".repeat(64) }, [clock]);
  run("verify", { metadata: save("swapped.json", { ...bundle, timestamp: swapped }) }, {}, /SHA-256/);
  run("verify", { ...final, sequence: "3" }, {}, /requested preview/);
  const next = file.replace("preview.2", "preview.3");
  copyFileSync(file, next);
  run("verify", { ...final, version: "0.1.18-preview.3", file: next }, {}, /requested preview/);
});

test("the real stable updater rejects both preview metadata and a preview root without changing trust", async () => {
  const json = name => JSON.parse(readFileSync("ui/public/" + name + ".json"));
  const stable = { root: json("root"), timestamp: json("timestamp"), targets: json("targets") };
  const trustPath = join(dir, "stable", "trusted-root.json");
  const check = data => checkForUpdate({
    initialRoot: EMBEDDED_ROOT, trustPath, persistState: true, failOpenOffline: false,
    now: new Date(Date.parse(stable.timestamp.signed.expires) - 3600000),
    currentVersion: stable.targets.signed.targets["cli.mjs"].version,
    fetchImpl: async url => {
      const name = basename(new URL(url).pathname, ".json");
      assert.ok(Object.hasOwn(data, name), "unexpected download");
      return Response.json(data[name]);
    },
  });
  const snapshot = () => readdirSync(join(dir, "stable")).sort().map(name =>
    [name, sha256Hex(readFileSync(join(dir, "stable", name)))]);
  assert.equal((await check(stable)).status, "up_to_date");
  const before = snapshot();
  await assert.rejects(check({ root, ...bundle }), /equivocation|root version rollback/i);
  // Give the preview a fresh, larger timestamp so the stable updater has
  // to check the key, even on a device that already installed stable.
  const newer = signMetadata({
    ...bundle.timestamp.signed,
    version: stable.timestamp.signed.version + 1,
    expires: stable.timestamp.signed.expires,
  }, [clock]);
  await assert.rejects(check({ root: stable.root, ...bundle, timestamp: newer }),
    /Insufficient valid signatures for timestamp/);
  assert.deepEqual(snapshot(), before);
  assert.equal((await check(stable)).status, "up_to_date");
});
