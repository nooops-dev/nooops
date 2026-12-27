import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { needsOwnDaemon, offerOwnDaemon, type OfferOwnDaemonOptions } from "./own-daemon.js";

let dir = "";
let output = "";
let base: OfferOwnDaemonOptions;

beforeEach(() => {
  dir = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-own-"));
  output = "";
  const configPath = path.join(dir, "config.json");
  const setupPath = path.join(dir, "nooops-setup");
  fs.writeFileSync(configPath, JSON.stringify({ allowedUid: 1001 }));
  fs.writeFileSync(setupPath, "", { mode: 0o755 });
  fs.chmodSync(setupPath, 0o755);
  base = {
    env: {},
    prompt: async () => "",
    writeErr: (chunk) => (output += chunk),
    platform: "linux",
    uid: 1003,
    userName: "alice",
    configPath,
    setupPath,
    setupOwnerUid: fs.statSync(setupPath).uid,
    usersDir: path.join(dir, "users"),
    runSetup: () => true,
  };
});
afterEach(() => fs.rmSync(dir, { recursive: true, force: true }));

describe("offerOwnDaemon", () => {
  it("offers only to a user the installed service does not serve", () => {
    expect(needsOwnDaemon(base)).toBe(true);
    expect(needsOwnDaemon({ ...base, uid: 1001 })).toBe(false);
    expect(needsOwnDaemon({ ...base, uid: 0 })).toBe(false);
    expect(needsOwnDaemon({ ...base, platform: "darwin" })).toBe(false);
    expect(needsOwnDaemon({ ...base, configPath: path.join(dir, "none") })).toBe(false);
    expect(needsOwnDaemon({ ...base, env: { NOOOPS_DISABLE_DAEMON: "1" } })).toBe(false);
    fs.mkdirSync(path.join(dir, "users", "1003"), { recursive: true });
    expect(needsOwnDaemon(base)).toBe(false);
  });

  it("never runs a setup file that others could change", () => {
    fs.chmodSync(base.setupPath!, 0o775);
    expect(needsOwnDaemon(base)).toBe(false);
    fs.chmodSync(base.setupPath!, 0o755);
    expect(needsOwnDaemon({ ...base, setupOwnerUid: 4242 })).toBe(false);
    fs.renameSync(base.setupPath!, `${base.setupPath}.real`);
    fs.symlinkSync(`${base.setupPath}.real`, base.setupPath!);
    expect(needsOwnDaemon(base)).toBe(false);
  });

  it("sets up on yes, continues on no, and names the admin command without rights", async () => {
    const calls: string[] = [];
    expect(await offerOwnDaemon({ ...base, runSetup: (_p, user) => calls.push(user) > 0 })).toBe(true);
    expect(calls).toEqual(["alice"]);
    expect(output).toContain("Log out and in again");
    expect(await offerOwnDaemon({ ...base, prompt: async () => "n" })).toBe(false);
    output = "";
    expect(await offerOwnDaemon({ ...base, runSetup: () => false })).toBe(true);
    expect(output).toContain("--add-user alice");
  });
});
