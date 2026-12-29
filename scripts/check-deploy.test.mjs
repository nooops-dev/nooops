import test from "node:test";
import assert from "node:assert/strict";
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { checkDeploy } from "./check-deploy.mjs";
import { sha256Hex } from "../cli/src/tuf.ts";

test("accept a complete signed download set", () => {
  assert.equal(checkDeploy("ui/public"), JSON.parse(readFileSync("ui/public/targets.json")).signed.targets["cli.mjs"].version);
});

for (const name of ["cli.mjs", "nooopsd.mjs", "sbom.cdx.json", "targets.json", "timestamp.json", "root.json"]) {
  test("reject changed " + name, t => {
    const dir = mkdtempSync(join(tmpdir(), "nooops-assets-"));
    t.after(() => rmSync(dir, { recursive: true, force: true }));
    const sums = readFileSync("ui/public/SHA256SUMS", "utf8");
    for (const line of sums.trimEnd().split("\n")) {
      const file = line.split("  ")[1];
      copyFileSync(join("ui/public", file), join(dir, file));
    }
    const file = join(dir, name);
    const original = readFileSync(file);
    if (name.endsWith(".mjs")) {
      writeFileSync(file, "local build");
      // Rewriting the plaintext checksum must not defeat verification.
      writeFileSync(join(dir, "SHA256SUMS"), sums.replace(sha256Hex(original), sha256Hex("local build")));
    } else {
      const obj = JSON.parse(original);
      if (obj.signed) obj.signed.version++;
      else obj.changed = true;
      writeFileSync(file, JSON.stringify(obj));
      writeFileSync(join(dir, "SHA256SUMS"), sums);
    }
    assert.throws(() => checkDeploy(dir), /signature|root|checksum|signed release/i);
  });
}
