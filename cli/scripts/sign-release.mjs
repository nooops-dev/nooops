#!/usr/bin/env node
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Cannot canonicalize non-finite number.");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJson(value[key])}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported value type in canonicalJson: ${typeof value}`);
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function generateEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519", {
    publicKeyEncoding: { type: "spki", format: "pem" },
    privateKeyEncoding: { type: "pkcs8", format: "pem" },
  });
  const keyid = sha256Hex(Buffer.from(publicKey, "utf8")).slice(0, 16);
  return { keyid, publicKeyPem: publicKey, privateKeyPem: privateKey };
}

function signMetadata(signed, signers) {
  const payload = Buffer.from(canonicalJson(signed), "utf8");
  const signatures = signers.map((signer) => ({
    keyid: signer.keyid,
    sig: crypto.sign(null, payload, signer.privateKeyPem).toString("base64"),
  }));
  return { signed, signatures };
}

function isInsideGitRepo(targetDir) {
  let current = path.resolve(targetDir);
  while (true) {
    if (fs.existsSync(path.join(current, ".git"))) {
      return true;
    }
    const parent = path.dirname(current);
    if (parent === current) return false;
    current = parent;
  }
}

function parseSemver(raw) {
  const match = /^v?(\d+)\.(\d+)\.(\d+)$/.exec(String(raw ?? "").trim());
  if (!match) {
    throw new Error(`Invalid semantic version "${raw}". Expected major.minor.patch.`);
  }
  return `${match[1]}.${match[2]}.${match[3]}`;
}

function addDaysIso(days) {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

function writeJsonAtomic(filePath, data, mode = 0o644) {
  const dir = path.dirname(filePath);
  fs.mkdirSync(dir, { recursive: true });
  const tmpPath = path.join(dir, `.${path.basename(filePath)}.${process.pid}.${crypto.randomUUID()}.tmp`);
  try {
    fs.writeFileSync(tmpPath, `${JSON.stringify(data, null, 2)}\n`, { mode });
    fs.chmodSync(tmpPath, mode);
    fs.renameSync(tmpPath, filePath);
  } finally {
    if (fs.existsSync(tmpPath)) {
      fs.rmSync(tmpPath, { force: true });
    }
  }
}

function validateTargetName(name) {
  const trimmed = String(name ?? "").trim();
  if (
    !trimmed ||
    trimmed === "." ||
    trimmed === ".." ||
    path.basename(trimmed) !== trimmed ||
    trimmed.includes("/") ||
    trimmed.includes("\\") ||
    !/^[A-Za-z0-9._-]+$/.test(trimmed)
  ) {
    throw new Error(`Invalid target name "${name}". Must be a flat safe filename.`);
  }
  return trimmed;
}

function verifyRoleKeyMatchesRoot(keyObj, rootEnvelope, roleName) {
  if (!keyObj || typeof keyObj.keyid !== "string" || typeof keyObj.privateKeyPem !== "string") {
    throw new Error(`Malformed ${roleName} signing key file.`);
  }
  const expectedPem =
    rootEnvelope?.signed?.keys && Object.prototype.hasOwnProperty.call(rootEnvelope.signed.keys, keyObj.keyid)
      ? rootEnvelope.signed.keys[keyObj.keyid]
      : undefined;
  if (typeof expectedPem !== "string" || !expectedPem.trim()) {
    throw new Error(`Signing key "${keyObj.keyid}" for ${roleName} is not listed in root.json.`);
  }
  const expectedKeyId = sha256Hex(Buffer.from(expectedPem, "utf8")).slice(0, 16);
  if (expectedKeyId !== keyObj.keyid) {
    throw new Error(`Root key "${keyObj.keyid}" does not match its public key hash.`);
  }
  const expectedPub = crypto.createPublicKey(expectedPem);
  if (expectedPub.asymmetricKeyType !== "ed25519") {
    throw new Error(`Root key "${keyObj.keyid}" is not an Ed25519 key.`);
  }
  const derivedPub = crypto.createPublicKey(keyObj.privateKeyPem);
  if (derivedPub.asymmetricKeyType !== "ed25519") {
    throw new Error(`Loaded ${roleName} private key "${keyObj.keyid}" is not an Ed25519 key.`);
  }
  const expectedDer = expectedPub.export({ type: "spki", format: "der" });
  const derivedDer = derivedPub.export({ type: "spki", format: "der" });
  if (!expectedDer.equals(derivedDer)) {
    throw new Error(`Loaded ${roleName} private key "${keyObj.keyid}" does not match public key in root.json.`);
  }
}

function runKeygen(outDir, opts) {
  const resolvedOut = path.resolve(outDir);
  if (!opts.allowInRepo && isInsideGitRepo(resolvedOut)) {
    throw new Error(
      `Refusing to write signing keys inside a git repository (${resolvedOut}). Store keys outside the repo (or pass --allow-in-repo).`,
    );
  }

  fs.mkdirSync(resolvedOut, { recursive: true, mode: 0o700 });
  fs.chmodSync(resolvedOut, 0o700);

  const rootKeys = [generateEd25519Keypair(), generateEd25519Keypair(), generateEd25519Keypair()];
  const targetsKeys = [generateEd25519Keypair(), generateEd25519Keypair(), generateEd25519Keypair()];
  const timestampKey = generateEd25519Keypair();

  rootKeys.forEach((kp, idx) => writeJsonAtomic(path.join(resolvedOut, `root-${idx + 1}.json`), kp, 0o600));
  targetsKeys.forEach((kp, idx) => writeJsonAtomic(path.join(resolvedOut, `targets-${idx + 1}.json`), kp, 0o600));
  writeJsonAtomic(path.join(resolvedOut, "timestamp-1.json"), timestampKey, 0o600);

  const keysMap = {};
  for (const kp of [...rootKeys, ...targetsKeys, timestampKey]) {
    keysMap[kp.keyid] = kp.publicKeyPem;
  }

  const rootSigned = {
    type: "root",
    version: 1,
    expires: addDaysIso(opts.rootExpiresDays ?? 365),
    keys: keysMap,
    roles: {
      root: { keyids: rootKeys.map((k) => k.keyid), threshold: 2 },
      targets: { keyids: targetsKeys.map((k) => k.keyid), threshold: 2 },
      timestamp: { keyids: [timestampKey.keyid], threshold: 1 },
    },
  };

  const rootEnvelope = signMetadata(rootSigned, rootKeys);
  writeJsonAtomic(path.join(resolvedOut, "root.json"), rootEnvelope, 0o644);

  process.stderr.write(
    `Generated TUF 2-of-3 keys (3 root, 3 targets, 1 timestamp) and initial root.json in ${resolvedOut}\n`,
  );
}

function loadAvailableRoleKeys(keyDir, prefix) {
  const loaded = [];
  for (let i = 1; i <= 10; i += 1) {
    const file = path.join(keyDir, `${prefix}-${i}.json`);
    if (fs.existsSync(file)) {
      loaded.push(JSON.parse(fs.readFileSync(file, "utf8")));
    }
  }
  return loaded;
}

// app.nooops.dev renews timestamp.json every day, with the day number as its version (worker/src/release-label.ts).
// Start from the same number, so a release never looks older than the last renewal.
function nextLabelVersion(filePath) {
  const day = Math.floor((Date.now() - Date.UTC(2026, 8, 1)) / 86_400_000);
  const existing = readExistingVersion(filePath);
  return existing >= day ? existing + 1 : day;
}

function readExistingVersion(filePath) {
  if (!fs.existsSync(filePath)) return 0;
  try {
    const parsed = JSON.parse(fs.readFileSync(filePath, "utf8"));
    return Number.isInteger(parsed?.signed?.version) ? parsed.signed.version : 0;
  } catch {
    return 0;
  }
}

function loadAndValidateRoot(keyDir, rootPath) {
  const resolvedRootPath = rootPath ? path.resolve(rootPath) : path.join(keyDir, "root.json");
  if (!fs.existsSync(resolvedRootPath)) {
    throw new Error(`Root metadata not found: ${resolvedRootPath}`);
  }
  const rootEnvelope = JSON.parse(fs.readFileSync(resolvedRootPath, "utf8"));
  const rootExpiresMs = Date.parse(rootEnvelope?.signed?.expires);
  if (!Number.isFinite(rootExpiresMs) || rootExpiresMs <= Date.now()) {
    throw new Error(`Root metadata at ${resolvedRootPath} is expired or has an invalid expires timestamp.`);
  }
  return rootEnvelope;
}

function collectFilesAndTargets(files, targetName, cleanVersion) {
  const targetsMap = {};
  const artifactsToWrite = [];
  const names = [];
  for (const file of files) {
    const resolvedFile = path.resolve(file);
    if (!fs.existsSync(resolvedFile)) {
      throw new Error(`Release file not found: ${resolvedFile}`);
    }
    const rawName = files.length === 1 && targetName ? targetName : path.basename(resolvedFile);
    const name = validateTargetName(rawName);
    const binaryBytes = fs.readFileSync(resolvedFile);
    targetsMap[name] = {
      version: cleanVersion,
      sha256: sha256Hex(binaryBytes),
      size: binaryBytes.byteLength,
      path: name,
    };
    artifactsToWrite.push({ name, bytes: binaryBytes });
    names.push(name);
  }
  return { targetsMap, artifactsToWrite, names };
}

function writeArtifactsAtomic(resolvedOut, artifactsToWrite) {
  for (const art of artifactsToWrite) {
    const outArtifactPath = path.join(resolvedOut, art.name);
    const tmpArtifact = path.join(resolvedOut, `.${art.name}.${process.pid}.${crypto.randomUUID()}.tmp`);
    try {
      fs.writeFileSync(tmpArtifact, art.bytes, { mode: 0o755 });
      fs.chmodSync(tmpArtifact, 0o755);
      fs.renameSync(tmpArtifact, outArtifactPath);
    } finally {
      if (fs.existsSync(tmpArtifact)) {
        fs.rmSync(tmpArtifact, { force: true });
      }
    }
  }
}

function verifyExistingTargetsSignatures(targetsEnvelope, rootEnvelope) {
  if (!targetsEnvelope || typeof targetsEnvelope !== "object" || targetsEnvelope?.signed?.type !== "targets") {
    throw new Error("Invalid partial targets.json: expected signed.type === 'targets'.");
  }
  if (!Array.isArray(targetsEnvelope.signatures) || targetsEnvelope.signatures.length === 0) {
    throw new Error("Partial targets.json must contain at least one existing signature.");
  }
  const expiresMs = Date.parse(targetsEnvelope.signed.expires);
  if (!Number.isFinite(expiresMs) || expiresMs <= Date.now()) {
    throw new Error("Partial targets.json is expired or has an invalid expires timestamp.");
  }
  const payload = Buffer.from(canonicalJson(targetsEnvelope.signed), "utf8");
  const allowedIds = new Set(rootEnvelope.signed.roles.targets.keyids);
  const seenKeyIds = new Set();
  const seenSpki = new Set();
  const validSignatures = [];
  for (const entry of targetsEnvelope.signatures) {
    if (!entry || typeof entry.keyid !== "string" || typeof entry.sig !== "string") {
      throw new Error("Malformed signature entry in partial targets.json.");
    }
    if (!allowedIds.has(entry.keyid)) {
      throw new Error(`Partial targets.json signature keyid "${entry.keyid}" is not authorized for targets role.`);
    }
    if (seenKeyIds.has(entry.keyid)) {
      throw new Error(`Duplicate signature keyid "${entry.keyid}" in partial targets.json.`);
    }
    const pem = rootEnvelope.signed.keys?.[entry.keyid];
    if (typeof pem !== "string" || sha256Hex(Buffer.from(pem, "utf8")).slice(0, 16) !== entry.keyid) {
      throw new Error(`Invalid root key mapping for "${entry.keyid}".`);
    }
    const pub = crypto.createPublicKey(pem);
    if (pub.asymmetricKeyType !== "ed25519") {
      throw new Error(`Key "${entry.keyid}" is not Ed25519.`);
    }
    const derB64 = pub.export({ type: "spki", format: "der" }).toString("base64");
    if (seenSpki.has(derB64)) {
      throw new Error("Duplicate public key material in partial targets.json.");
    }
    if (!crypto.verify(null, payload, pub, Buffer.from(entry.sig, "base64"))) {
      throw new Error(`Invalid signature from "${entry.keyid}" in partial targets.json.`);
    }
    seenKeyIds.add(entry.keyid);
    seenSpki.add(derB64);
    validSignatures.push({ keyid: entry.keyid, sig: entry.sig });
  }
  return { payload, seenKeyIds, seenSpki, validSignatures };
}

function runSignPartial({ keyDir, version, files, outDir, targetName, rootPath, existingTargetsPath, targetsVersion, targetsExpiresDays }) {
  const resolvedKeyDir = path.resolve(keyDir);
  const resolvedOut = path.resolve(outDir);
  const cleanVersion = parseSemver(version);
  const rootEnvelope = loadAndValidateRoot(resolvedKeyDir, rootPath);

  const allTargetsKeys = loadAvailableRoleKeys(resolvedKeyDir, "targets");
  const allowedTargetsIds = new Set(rootEnvelope.signed.roles.targets.keyids);
  const activeTargetsKeys = allTargetsKeys.filter((k) => allowedTargetsIds.has(k.keyid));
  for (const k of activeTargetsKeys) {
    verifyRoleKeyMatchesRoot(k, rootEnvelope, "targets");
  }
  if (activeTargetsKeys.length < 1) {
    throw new Error(`Need at least 1 targets signing key in ${resolvedKeyDir}, found 0.`);
  }

  const { targetsMap, names } = collectFilesAndTargets(files, targetName, cleanVersion);
  fs.mkdirSync(resolvedOut, { recursive: true });

  const outTargetsPath = path.join(resolvedOut, "targets.json");
  const versionSourcePath = existingTargetsPath ? path.resolve(existingTargetsPath) : outTargetsPath;
  const nextTargetsVersion = targetsVersion ?? readExistingVersion(versionSourcePath) + 1;

  const targetsSigned = {
    type: "targets",
    version: nextTargetsVersion,
    expires: addDaysIso(targetsExpiresDays ?? 90),
    targets: targetsMap,
  };
  const targetsEnvelope = signMetadata(targetsSigned, activeTargetsKeys);
  writeJsonAtomic(outTargetsPath, targetsEnvelope, 0o644);

  process.stderr.write(
    `Partially signed release ${names.join(", ")}@${cleanVersion} (targets v${nextTargetsVersion}, ${activeTargetsKeys.length}/${rootEnvelope.signed.roles.targets.threshold} sigs) -> ${outTargetsPath}\n`,
  );
}

function runCosign({ keyDir, targetsPath, files, outDir, targetName, rootPath, timestampVersion, timestampExpiresDays }) {
  const resolvedKeyDir = path.resolve(keyDir);
  const resolvedOut = path.resolve(outDir);
  const resolvedTargetsPath = path.resolve(targetsPath);
  if (!fs.existsSync(resolvedTargetsPath)) {
    throw new Error(`Partial targets metadata not found: ${resolvedTargetsPath}`);
  }
  const rootEnvelope = loadAndValidateRoot(resolvedKeyDir, rootPath);
  const partialTargets = JSON.parse(fs.readFileSync(resolvedTargetsPath, "utf8"));
  const { payload, seenKeyIds, seenSpki, validSignatures } = verifyExistingTargetsSignatures(partialTargets, rootEnvelope);

  const expectedTargets = partialTargets.signed.targets;
  if (!expectedTargets || typeof expectedTargets !== "object" || Object.keys(expectedTargets).length === 0) {
    throw new Error("Partial targets.json contains no targets.");
  }

  const artifactsToWrite = [];
  const providedNames = new Set();
  for (const file of files) {
    const resolvedFile = path.resolve(file);
    if (!fs.existsSync(resolvedFile)) {
      throw new Error(`Release file not found: ${resolvedFile}`);
    }
    const rawName = files.length === 1 && targetName ? targetName : path.basename(resolvedFile);
    const name = validateTargetName(rawName);
    const info = expectedTargets[name];
    if (!info) {
      throw new Error(`Artifact "${name}" is not listed in partial targets.json.`);
    }
    const bytes = fs.readFileSync(resolvedFile);
    if (bytes.byteLength !== info.size || sha256Hex(bytes) !== String(info.sha256).toLowerCase()) {
      throw new Error(`Artifact "${name}" does not match hash/size in partial targets.json.`);
    }
    providedNames.add(name);
    artifactsToWrite.push({ name, bytes });
  }
  for (const listedName of Object.keys(expectedTargets)) {
    if (!providedNames.has(listedName)) {
      throw new Error(`Partial targets.json lists target "${listedName}" which was not supplied via --file.`);
    }
  }

  const allTargetsKeys = loadAvailableRoleKeys(resolvedKeyDir, "targets");
  const allowedTargetsIds = new Set(rootEnvelope.signed.roles.targets.keyids);
  const activeTargetsKeys = allTargetsKeys.filter((k) => allowedTargetsIds.has(k.keyid));
  for (const k of activeTargetsKeys) {
    verifyRoleKeyMatchesRoot(k, rootEnvelope, "targets");
  }

  const combinedSignatures = [...validSignatures];
  let added = 0;
  for (const signer of activeTargetsKeys) {
    const derB64 = crypto.createPublicKey(signer.privateKeyPem).export({ type: "spki", format: "der" }).toString("base64");
    if (seenKeyIds.has(signer.keyid) || seenSpki.has(derB64)) {
      continue;
    }
    combinedSignatures.push({
      keyid: signer.keyid,
      sig: crypto.sign(null, payload, signer.privateKeyPem).toString("base64"),
    });
    seenKeyIds.add(signer.keyid);
    seenSpki.add(derB64);
    added += 1;
  }

  const targetsThreshold = rootEnvelope.signed.roles.targets.threshold;
  if (added === 0) {
    throw new Error(`No new distinct targets signing key found in ${resolvedKeyDir} to co-sign targets.json.`);
  }
  if (combinedSignatures.length < targetsThreshold) {
    throw new Error(
      `Insufficient total targets signatures after co-signing: got ${combinedSignatures.length}, required ${targetsThreshold}.`,
    );
  }

  const allTimestampKeys = loadAvailableRoleKeys(resolvedKeyDir, "timestamp");
  const allowedTsIds = new Set(rootEnvelope.signed.roles.timestamp.keyids);
  const activeTsKeys = allTimestampKeys.filter((k) => allowedTsIds.has(k.keyid));
  for (const k of activeTsKeys) {
    verifyRoleKeyMatchesRoot(k, rootEnvelope, "timestamp");
  }
  const tsThreshold = rootEnvelope.signed.roles.timestamp.threshold;
  if (activeTsKeys.length < tsThreshold) {
    throw new Error(
      `Need at least ${tsThreshold} timestamp signing key in ${resolvedKeyDir}, found ${activeTsKeys.length}.`,
    );
  }

  fs.mkdirSync(resolvedOut, { recursive: true });
  const outTargetsPath = path.join(resolvedOut, "targets.json");
  const outTimestampPath = path.join(resolvedOut, "timestamp.json");

  const completedTargets = { signed: partialTargets.signed, signatures: combinedSignatures };
  const targetsSha256 = sha256Hex(Buffer.from(canonicalJson(completedTargets), "utf8"));
  const nextTimestampVersion = timestampVersion ?? nextLabelVersion(outTimestampPath);

  const timestampSigned = {
    type: "timestamp",
    version: nextTimestampVersion,
    expires: addDaysIso(timestampExpiresDays ?? 7),
    targetsVersion: partialTargets.signed.version,
    targetsSha256,
  };
  const timestampEnvelope = signMetadata(timestampSigned, activeTsKeys.slice(0, tsThreshold));

  writeJsonAtomic(path.join(resolvedOut, "root.json"), rootEnvelope, 0o644);
  writeJsonAtomic(outTargetsPath, completedTargets, 0o644);
  writeJsonAtomic(outTimestampPath, timestampEnvelope, 0o644);
  writeArtifactsAtomic(resolvedOut, artifactsToWrite);

  process.stderr.write(
    `Co-signed release ${[...providedNames].join(", ")} (targets v${partialTargets.signed.version}, ${combinedSignatures.length}/${targetsThreshold} sigs, timestamp v${nextTimestampVersion}) -> ${resolvedOut}\n`,
  );
}

function runSign({ keyDir, version, files, outDir, targetName, rootPath, targetsVersion, timestampVersion, targetsExpiresDays, timestampExpiresDays }) {
  const resolvedKeyDir = path.resolve(keyDir);
  const resolvedOut = path.resolve(outDir);
  const cleanVersion = parseSemver(version);

  const rootEnvelope = loadAndValidateRoot(resolvedKeyDir, rootPath);

  const allTargetsKeys = loadAvailableRoleKeys(resolvedKeyDir, "targets");
  const allowedTargetsIds = new Set(rootEnvelope.signed.roles.targets.keyids);
  const activeTargetsKeys = allTargetsKeys.filter((k) => allowedTargetsIds.has(k.keyid));
  for (const k of activeTargetsKeys) {
    verifyRoleKeyMatchesRoot(k, rootEnvelope, "targets");
  }
  const targetsThreshold = rootEnvelope.signed.roles.targets.threshold;
  if (activeTargetsKeys.length < targetsThreshold) {
    throw new Error(
      `Need at least ${targetsThreshold} targets signing keys in ${resolvedKeyDir}, found ${activeTargetsKeys.length}.`,
    );
  }
  const signingTargetsKeys = activeTargetsKeys.slice(0, Math.max(targetsThreshold, activeTargetsKeys.length));

  const allTimestampKeys = loadAvailableRoleKeys(resolvedKeyDir, "timestamp");
  const allowedTsIds = new Set(rootEnvelope.signed.roles.timestamp.keyids);
  const activeTsKeys = allTimestampKeys.filter((k) => allowedTsIds.has(k.keyid));
  for (const k of activeTsKeys) {
    verifyRoleKeyMatchesRoot(k, rootEnvelope, "timestamp");
  }
  const tsThreshold = rootEnvelope.signed.roles.timestamp.threshold;
  if (activeTsKeys.length < tsThreshold) {
    throw new Error(
      `Need at least ${tsThreshold} timestamp signing key in ${resolvedKeyDir}, found ${activeTsKeys.length}.`,
    );
  }

  fs.mkdirSync(resolvedOut, { recursive: true });
  const { targetsMap, artifactsToWrite, names } = collectFilesAndTargets(files, targetName, cleanVersion);

  const outTargetsPath = path.join(resolvedOut, "targets.json");
  const outTimestampPath = path.join(resolvedOut, "timestamp.json");

  const nextTargetsVersion = targetsVersion ?? readExistingVersion(outTargetsPath) + 1;
  const nextTimestampVersion = timestampVersion ?? nextLabelVersion(outTimestampPath);

  const targetsSigned = {
    type: "targets",
    version: nextTargetsVersion,
    expires: addDaysIso(targetsExpiresDays ?? 90),
    targets: targetsMap,
  };
  const targetsEnvelope = signMetadata(targetsSigned, signingTargetsKeys);
  const targetsSha256 = sha256Hex(Buffer.from(canonicalJson(targetsEnvelope), "utf8"));

  const timestampSigned = {
    type: "timestamp",
    version: nextTimestampVersion,
    expires: addDaysIso(timestampExpiresDays ?? 7),
    targetsVersion: nextTargetsVersion,
    targetsSha256,
  };
  const timestampEnvelope = signMetadata(timestampSigned, activeTsKeys.slice(0, tsThreshold));

  writeJsonAtomic(path.join(resolvedOut, "root.json"), rootEnvelope, 0o644);
  writeJsonAtomic(outTargetsPath, targetsEnvelope, 0o644);
  writeJsonAtomic(outTimestampPath, timestampEnvelope, 0o644);
  writeArtifactsAtomic(resolvedOut, artifactsToWrite);

  process.stderr.write(
    `Signed release ${names.join(", ")}@${cleanVersion} (targets v${nextTargetsVersion}, timestamp v${nextTimestampVersion}) -> ${resolvedOut}\n`,
  );
}

function usage() {
  process.stderr.write(`Usage:
  sign-release.mjs --keygen <outDir> [--root-expires-days 365] [--allow-in-repo]
  sign-release.mjs --sign <keyDir> --version <semver> --file <artifact> [--file <artifact2> ...] --out <releaseDir> [--target-name <name>]
  sign-release.mjs --sign-partial <keyDir> --version <semver> --file <artifact> [--file ...] --out <partialDir> [--existing-targets <path>]
  sign-release.mjs --cosign <keyDir> --targets <partialTargetsJson> --file <artifact> [--file ...] --out <releaseDir>
`);
}

function main() {
  const args = process.argv.slice(2);
  if (args.length === 0 || args.includes("--help") || args.includes("-h")) {
    usage();
    process.exit(args.length === 0 ? 1 : 0);
  }

  const getFlag = (name) => {
    const idx = args.indexOf(name);
    if (idx === -1) return undefined;
    return args[idx + 1];
  };
  const getFlags = (name) => {
    const values = [];
    for (let i = 0; i < args.length; i += 1) {
      if (args[i] === name && args[i + 1] !== undefined) {
        values.push(args[i + 1]);
        i += 1;
      }
    }
    return values;
  };
  const hasFlag = (name) => args.includes(name);

  const keygenDir = getFlag("--keygen");
  if (keygenDir) {
    runKeygen(keygenDir, {
      allowInRepo: hasFlag("--allow-in-repo"),
      rootExpiresDays: getFlag("--root-expires-days") ? Number(getFlag("--root-expires-days")) : undefined,
    });
    return;
  }

  const signKeyDir = getFlag("--sign");
  if (signKeyDir) {
    const version = getFlag("--version");
    const files = getFlags("--file");
    const outDir = getFlag("--out");
    if (!version || files.length === 0 || !outDir) {
      usage();
      process.exit(1);
    }
    runSign({
      keyDir: signKeyDir,
      version,
      files,
      outDir,
      targetName: getFlag("--target-name"),
      rootPath: getFlag("--root"),
      targetsVersion: getFlag("--targets-version") ? Number(getFlag("--targets-version")) : undefined,
      timestampVersion: getFlag("--timestamp-version") ? Number(getFlag("--timestamp-version")) : undefined,
      targetsExpiresDays: getFlag("--targets-expires-days") ? Number(getFlag("--targets-expires-days")) : undefined,
      timestampExpiresDays: getFlag("--timestamp-expires-days") ? Number(getFlag("--timestamp-expires-days")) : undefined,
    });
    return;
  }

  const signPartialKeyDir = getFlag("--sign-partial");
  if (signPartialKeyDir) {
    const version = getFlag("--version");
    const files = getFlags("--file");
    const outDir = getFlag("--out");
    if (!version || files.length === 0 || !outDir) {
      usage();
      process.exit(1);
    }
    runSignPartial({
      keyDir: signPartialKeyDir,
      version,
      files,
      outDir,
      targetName: getFlag("--target-name"),
      rootPath: getFlag("--root"),
      existingTargetsPath: getFlag("--existing-targets"),
      targetsVersion: getFlag("--targets-version") ? Number(getFlag("--targets-version")) : undefined,
      targetsExpiresDays: getFlag("--targets-expires-days") ? Number(getFlag("--targets-expires-days")) : undefined,
    });
    return;
  }

  const cosignKeyDir = getFlag("--cosign");
  if (cosignKeyDir) {
    const targetsPath = getFlag("--targets");
    const files = getFlags("--file");
    const outDir = getFlag("--out");
    if (!targetsPath || files.length === 0 || !outDir) {
      usage();
      process.exit(1);
    }
    runCosign({
      keyDir: cosignKeyDir,
      targetsPath,
      files,
      outDir,
      targetName: getFlag("--target-name"),
      rootPath: getFlag("--root"),
      timestampVersion: getFlag("--timestamp-version") ? Number(getFlag("--timestamp-version")) : undefined,
      timestampExpiresDays: getFlag("--timestamp-expires-days") ? Number(getFlag("--timestamp-expires-days")) : undefined,
    });
    return;
  }

  usage();
  process.exit(1);
}

main();
