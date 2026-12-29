import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { EMBEDDED_ROOT } from "./embedded-root.js";
import { maybeAutoUpdateOnStartup } from "./index.js";
import { AUTO_UPDATE_INTERVAL_MS, readAutoUpdateStamp, shouldAutoUpdate, writeAutoUpdateStamp } from "./updater.js";

let dir: string;
let cli: string;
let stamp: string;
const NOW = 1_800_000_000_000;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-au-"));
  cli = path.join(dir, "cli.mjs");
  fs.writeFileSync(cli, "// installed cli\n");
  stamp = path.join(dir, "cfg", "update-check.json");
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

const decide = (over: Partial<Parameters<typeof shouldAutoUpdate>[0]> = {}) =>
  shouldAutoUpdate({ cmd: "call", env: {}, targetPath: cli, stampPath: stamp, nowMs: NOW, ...over });

describe("startup update check", () => {
  it("is on by default for an installed cli.mjs, for every command including connect and mcp", () => {
    for (const cmd of ["connect", "call", "status", "mcp", "env"]) expect(decide({ cmd })).toBe(true);
  });

  it("can be turned off, and never runs for `update` itself or after a re-exec", () => {
    expect(decide({ env: { NOOOPS_NO_UPDATE: "1" } })).toBe(false);
    expect(decide({ env: { NOOOPS_UPDATE_ENABLED: "0" } })).toBe(false);
    expect(decide({ env: { NOOOPS_UPDATED: "1" } })).toBe(false);
    expect(decide({ cmd: "update" })).toBe(false);
    expect(decide({ cmd: undefined })).toBe(false);
  });

  it("stays off inside tests unless a test opts in", () => {
    expect(decide({ env: { VITEST: "true" } })).toBe(false);
    expect(decide({ env: { VITEST: "true", NOOOPS_UPDATE_ENABLED: "1" } })).toBe(true);
  });

  it("never replaces a source checkout or a file this user cannot write", () => {
    const dev = path.join(dir, "index.js");
    fs.writeFileSync(dev, "// dev build\n");
    expect(decide({ targetPath: dev })).toBe(false);
    expect(decide({ targetPath: null })).toBe(false);
    expect(decide({ targetPath: path.join(dir, "missing", "cli.mjs") })).toBe(false);
    if (process.platform !== "win32" && process.getuid?.() !== 0) {
      fs.chmodSync(cli, 0o444);
      expect(decide()).toBe(false);
    }
  });

  it("checks at most once per interval", () => {
    expect(readAutoUpdateStamp(stamp)).toBeNull();
    writeAutoUpdateStamp(stamp, NOW);
    expect(readAutoUpdateStamp(stamp)).toBe(NOW);
    expect(decide({ nowMs: NOW + 60_000 })).toBe(false);
    expect(decide({ nowMs: NOW + AUTO_UPDATE_INTERVAL_MS - 1 })).toBe(false);
    expect(decide({ nowMs: NOW + AUTO_UPDATE_INTERVAL_MS })).toBe(true);
    // A stamp from the future (clock changed) or a damaged one must not switch updates off.
    expect(decide({ nowMs: NOW - 1 })).toBe(true);
    fs.writeFileSync(stamp, "not json");
    expect(decide({ nowMs: NOW + 1 })).toBe(true);
  });

  it("ships exactly the published trust root, with public keys only", () => {
    const published = JSON.parse(fs.readFileSync(path.resolve(__dirname, "../../ui/public/root.json"), "utf8"));
    expect(EMBEDDED_ROOT).toEqual(published);
    expect(JSON.stringify(EMBEDDED_ROOT)).not.toMatch(/PRIVATE KEY/);
  });

  it("ignores attacker-controlled release origin and trust root env vars during startup auto-update", async () => {
    const seenUrls: string[] = [];
    const trustPath = path.join(dir, "cfg", "trusted-root.json");
    await maybeAutoUpdateOnStartup("status", ["status"], {
      trustPath,
      stampPath: stamp,
      targetPath: cli,
      env: {
        NOOOPS_UPDATE_ENABLED: "1",
        NOOOPS_RELEASE_ORIGIN: "http://127.0.0.1:9999",
        NOOOPS_RELEASE_BASE_PATH: "/evil",
        NOOOPS_ALLOW_HTTP_LOOPBACK: "1",
        NOOOPS_TRUST_ROOT_PATH: path.join(dir, "evil-root.json"),
      },
      fetchImpl: (async (input) => {
        seenUrls.push(String(input));
        throw Object.assign(new Error("connect ECONNREFUSED"), { code: "ECONNREFUSED" });
      }) as typeof fetch,
    });
    expect(seenUrls.length).toBeGreaterThan(0);
    expect(seenUrls.every((u) => u.startsWith("https://nooops.dev/"))).toBe(true);
  });
});
