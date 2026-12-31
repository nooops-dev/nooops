// Offline, exact-version signing for the OpenFace witness download.
// stdout carries public metadata only. This tool never writes release files.
import { createPublicKey } from "node:crypto";
import { readFileSync } from "node:fs";
import { basename } from "node:path";
import { parseArgs } from "node:util";
import { EMBEDDED_ROOT } from "../cli/src/embedded-root.ts";
import {
  canonicalJson, computeKeyId, hashMetadataEnvelope, sha256Hex, signMetadata,
  verifyReleaseBundle, verifyRootRotation, verifyThresholdSignatures,
} from "../cli/src/tuf.ts";

const DAY = 86_400_000;
const CHANNEL = "witness-preview";

function requireValid(condition, message) {
  if (!condition) throw new Error(message);
}

function publicKey(pem) {
  const key = createPublicKey(pem);
  requireValid(key.asymmetricKeyType === "ed25519", "Expected Ed25519 public key");
  return key.export({ format: "pem", type: "spki" });
}

function loadRoot(file, pin) {
  const bytes = readFileSync(file);
  requireValid(sha256Hex(bytes) === pin, "Wrong preview root fingerprint");
  const root = JSON.parse(bytes);
  verifyRootRotation(root, []);
  const { roles, keys } = root.signed;
  const seen = new Set(Object.values(EMBEDDED_ROOT.signed.keys).map(publicKey));
  for (const [role, count, threshold] of [["root", 3, 2], ["targets", 3, 2], ["timestamp", 1, 1]]) {
    const { keyids, threshold: actual } = roles[role];
    requireValid(Array.isArray(keyids) && keyids.length === count && actual === threshold,
      "Invalid preview role policy for " + role);
    for (const id of keyids) {
      const pem = publicKey(keys[id]);
      requireValid(keys[id] === pem && computeKeyId(pem) === id && !seen.has(pem),
        "Invalid, repeated or stable signing key");
      seen.add(pem);
    }
  }
  return root;
}

function readSigner(name, id) {
  // Never include the secret or a JSON parser diagnostic containing it in logs.
  try {
    const { keyid, privateKeyPem } = JSON.parse(process.env[name]);
    if (keyid === id && computeKeyId(publicKey(privateKeyPem)) === id) {
      return { keyid, privateKeyPem };
    }
  } catch { /* Redact malformed inputs. */ }
  throw new Error("Missing or wrong key for " + name);
}

function run() {
  const [mode, ...args] = process.argv.slice(2);
  const { values: opts } = parseArgs({
    args,
    options: Object.fromEntries(
      ["version", "sequence", "file", "sha256", "root", "root-sha256", "metadata"]
        .map(name => [name, { type: "string" }]),
    ),
  });
  requireValid(["first", "second", "verify"].includes(mode), "Expected first, second or verify");
  requireValid(mode === "first" ? !opts.metadata : !!opts.metadata, "Unexpected or missing --metadata");
  const match = /^((?:0|[1-9]\d{0,8})(?:\.(?:0|[1-9]\d{0,8})){2})-preview\.([1-9]\d{0,8})$/.exec(opts.version);
  requireValid(match, "Expected X.Y.Z-preview.N");
  const sequence = Number(opts.sequence);
  requireValid(Number.isSafeInteger(sequence) && sequence > 0 && sequence <= 10_000 &&
    String(sequence) === opts.sequence, "Invalid preview sequence");
  const name = "nooops-witness-" + opts.version + "-linux-amd64.tar.gz";
  requireValid(basename(opts.file) === name, "Wrong preview filename");
  const root = loadRoot(opts.root, opts["root-sha256"]);
  const { roles, keys } = root.signed;
  const bytes = readFileSync(opts.file);
  requireValid(bytes.length > 0 && sha256Hex(bytes) === opts.sha256, "Wrong preview archive digest");

  // The shared verifier compares numeric CLI versions. Bind the complete preview
  // identifier separately in signed metadata and in the only permitted target.
  const makeTargets = expires => ({
    type: "targets", version: sequence, expires, channel: CHANNEL, previewVersion: opts.version,
    targets: { [name]: { version: match[1], path: name, size: bytes.length, sha256: opts.sha256 } },
  });
  const now = Date.now();
  const expiresIn = days => new Date(now + days * DAY).toISOString();
  const [first, second] = roles.targets.keyids;
  if (mode === "first") {
    const signer = readSigner("PREVIEW_TARGET_KEY", first);
    return signMetadata(makeTargets(expiresIn(90)), [signer]);
  }

  const metadata = JSON.parse(readFileSync(opts.metadata));
  const targets = mode === "second" ? metadata : metadata.targets;
  const expires = targets.signed.expires;
  requireValid(typeof expires === "string" && Date.parse(expires) > now &&
    Date.parse(expires) <= now + 90 * DAY, "Invalid preview expiry");
  requireValid(canonicalJson(targets.signed) === canonicalJson(makeTargets(expires)),
    "Metadata does not match the requested preview");
  let bundle = metadata;
  if (mode === "second") {
    requireValid(targets.signatures.length === 1, "Expected one initial signature");
    verifyThresholdSignatures(targets, keys, { keyids: [first], threshold: 1 }, "first signer");
    const signer = readSigner("PREVIEW_TARGET_KEY", second);
    const clock = readSigner("PREVIEW_TIMESTAMP_KEY", roles.timestamp.keyids[0]);
    const complete = signMetadata(targets.signed, [signer]);
    const { keyid, sig } = targets.signatures[0];
    complete.signatures.unshift({ keyid, sig });
    const timestamp = signMetadata({
      type: "timestamp", version: sequence, expires: expiresIn(7),
      targetsVersion: sequence, targetsSha256: hashMetadataEnvelope(complete),
    }, [clock]);
    bundle = { targets: complete, timestamp };
  }

  requireValid(bundle.timestamp.signed.version === sequence, "Wrong preview timestamp sequence");
  verifyReleaseBundle({
    trustedRoot: root, targets: bundle.targets, timestamp: bundle.timestamp,
    targetName: name, binaryBytes: bytes, currentVersion: match[1],
    minTargetsVersion: sequence, minTimestampVersion: sequence,
  });
  if (mode === "second") return bundle;
  return { verified: name, sequence, sha256: opts.sha256 };
}

try {
  console.log(JSON.stringify(run(), null, 2));
} catch (error) {
  console.error("Preview rejected: " + error.message);
  process.exitCode = 1;
}
