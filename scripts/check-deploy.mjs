// Validate the actual Wrangler assets. A development CLI build can overwrite ui/public/cli.mjs.
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";
import { isDeepStrictEqual } from "node:util";
import { EMBEDDED_ROOT } from "../cli/src/embedded-root.ts";
import { hashMetadataEnvelope, sha256Hex, verifyThresholdSignatures } from "../cli/src/tuf.ts";

export function checkDeploy(directory) {
  const bytes = name => readFileSync(join(directory, name));
  const json = name => JSON.parse(bytes(name).toString("utf8"));
  const root = json("root.json");
  const targets = json("targets.json");
  const timestamp = json("timestamp.json");
  if (!isDeepStrictEqual(root, EMBEDDED_ROOT)) throw new Error("Unexpected release root");
  for (const [name, envelope] of Object.entries({ root, targets, timestamp })) {
    if (envelope.signed.type !== name) throw new Error("Wrong metadata type for " + name);
    verifyThresholdSignatures(envelope, root.signed.keys, root.signed.roles[name], name);
  }
  for (const envelope of [root, targets]) {
    if (!(Date.parse(envelope.signed.expires) > Date.now())) {
      throw new Error("Expired " + envelope.signed.type + " metadata");
    }
  }
  // The Worker refreshes the static timestamp's expiry while serving it.
  if (timestamp.signed.targetsVersion !== targets.signed.version ||
      timestamp.signed.targetsSha256 !== hashMetadataEnvelope(targets)) {
    throw new Error("Timestamp and targets disagree");
  }
  const version = targets.signed.targets["cli.mjs"]?.version;
  for (const name of ["cli.mjs", "nooopsd.mjs"]) {
    const target = targets.signed.targets[name];
    const file = bytes(name);
    if (!version || target?.version !== version || target.size !== file.length ||
        target.sha256 !== sha256Hex(file)) {
      throw new Error(name + " does not match the signed release. Use a clean checkout.");
    }
  }
  const expected = ["cli.mjs", "nooopsd.mjs", "root.json", "targets.json", "timestamp.json", "sbom.cdx.json"]
    .map(name => sha256Hex(bytes(name)) + "  " + name).sort();
  if (!isDeepStrictEqual(bytes("SHA256SUMS").toString().trimEnd().split("\n").sort(), expected)) {
    throw new Error("Release checksum list mismatch");
  }
  return version;
}

if (process.argv[1] && import.meta.url === pathToFileURL(resolve(process.argv[1])).href) {
  console.log("Verified signed downloads v" + checkDeploy("ui/dist"));
}
