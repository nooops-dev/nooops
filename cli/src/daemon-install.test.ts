import { spawnSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

const installer = fs.readFileSync(fileURLToPath(new URL("../../daemon/install.sh", import.meta.url)), "utf8");

/** Returns the inline `node -e '...'` script in install.sh that contains `marker`. */
function inlineScript(marker: string): string {
  const matches = [...installer.matchAll(/"\$\{NODE_BIN\}" -e '([^']*)'/g)]
    .map((m) => m[1] ?? "")
    .filter((s) => s.includes(marker));
  expect(matches, `inline script containing ${marker}`).toHaveLength(1);
  return matches[0] ?? "";
}

let dir = "";
const run = (script: string, ...args: string[]) => {
  const result = spawnSync(process.execPath, ["-e", script, ...args], { cwd: dir, encoding: "utf8" });
  expect(result.stderr).toBe("");
  expect(result.status).toBe(0);
};

describe("daemon/install.sh inline Node.js steps", () => {
  beforeEach(() => {
    dir = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-install-"));
  });
  afterEach(() => {
    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("writes the private and public identity keys to their own files", () => {
    const priv = path.join(dir, "daemon-id.key");
    const pub = path.join(dir, "daemon-id.pub");
    run(inlineScript("generateKeyPairSync"), priv, pub);
    expect(fs.readdirSync(dir).sort()).toEqual(["daemon-id.key", "daemon-id.pub"]);
    expect(fs.statSync(priv).mode & 0o777).toBe(0o600);
    expect(fs.readFileSync(pub, "utf8")).not.toContain("PRIVATE");
    const signature = crypto.sign(null, Buffer.from("x"), fs.readFileSync(priv, "utf8"));
    expect(crypto.verify(null, Buffer.from("x"), fs.readFileSync(pub, "utf8"), signature)).toBe(true);
  });

  it("upgrades an existing config without losing fields", () => {
    const cfg = path.join(dir, "config.json");
    fs.writeFileSync(cfg, JSON.stringify({ clientGroup: "nooops-u1000", allowedServerUrls: ["https://app.nooops.dev"] }));
    const script = inlineScript("const [, cfgPath, extraUrl]");
    run(script, cfg, "");
    expect(JSON.parse(fs.readFileSync(cfg, "utf8"))).toEqual({
      clientGroup: "nooops-u1000",
      allowedServerUrls: ["https://app.nooops.dev"],
    });
    run(script, cfg, "https://vault.example.com");
    expect(JSON.parse(fs.readFileSync(cfg, "utf8")).allowedServerUrls).toEqual([
      "https://app.nooops.dev",
      "https://vault.example.com",
    ]);
  });

  it("writes a complete config on a fresh install", () => {
    const cfg = path.join(dir, "config.json");
    run(inlineScript("allowDirectMode"), cfg, "systemd-host-key", "alice", "1000", "nooops-u1000", "");
    expect(fs.readdirSync(dir)).toEqual(["config.json"]);
    expect(JSON.parse(fs.readFileSync(cfg, "utf8"))).toMatchObject({
      protectionMode: "systemd-host-key",
      allowedUser: "alice",
      allowedUid: 1000,
      clientGroup: "nooops-u1000",
      allowedServerUrls: ["https://nooops.dev", "https://app.nooops.dev"],
    });
  });

  it("writes a separate config for an added user and keeps the trusted servers", () => {
    const base = path.join(dir, "base.json");
    const cfg = path.join(dir, "config.json");
    fs.writeFileSync(base, JSON.stringify({ allowedServerUrls: ["https://vault.example.com"] }));
    run(
      inlineScript("allowDirectMode"),
      ...[cfg, "systemd-host-key", "alice", "1003", "nooops-u1003", ""],
      ...["/var/lib/nooops-u1003", "/run/nooops-u1003/nooopsd.sock", base, "600"],
    );
    expect(JSON.parse(fs.readFileSync(cfg, "utf8"))).toEqual({
      protectionMode: "systemd-host-key",
      allowedUser: "alice",
      allowedUid: 1003,
      clientGroup: "nooops-u1003",
      allowedServerUrls: ["https://vault.example.com"],
      stateDir: "/var/lib/nooops-u1003",
      socketPath: "/run/nooops-u1003/nooopsd.sock",
      idleExitSeconds: 600,
    });
  });

  it("lets the authorized user reach the socket and keeps instances apart", () => {
    const unit = (name: string) =>
      fs.readFileSync(fileURLToPath(new URL(`../../daemon/systemd/${name}`, import.meta.url)), "utf8");
    for (const name of ["nooopsd.socket", "nooopsd@.socket"]) {
      expect(unit(name)).toContain("DirectoryMode=0755");
      expect(unit(name)).toContain("SocketMode=0660");
    }
    expect(unit("nooopsd@.socket")).toContain("SocketGroup=nooops-u%i");
    const service = unit("nooopsd@.service");
    expect(service).toContain("User=nooops-d%i");
    expect(service).not.toContain("WantedBy=");
    expect(service).toContain("PartOf=nooopsd.service");
    expect(service).toContain("nooops-master-key-u%i.cred");
    // Same hardening as the main service.
    const hardening = (text: string) => text.slice(text.indexOf("NoNewPrivileges"), text.search(/\n\n(#|\[Install\])/)).replace(/^(ReadWrite|Inaccessible)Paths=.*\n/gm, "");
    expect(hardening(service)).toBe(hardening(unit("nooopsd.service")));
  });

  it("records the installed daemon version and hash for the launcher", () => {
    const daemon = path.join(dir, "nooopsd.mjs");
    const state = path.join(dir, "state.json");
    fs.writeFileSync(daemon, 'version: "1.2.3"');
    const initScript = [...installer.matchAll(/"\$\{NODE_BIN\}" -e '([\s\S]*?)'/g)]
      .map((m) => m[1] ?? "")
      .find((s) => s.includes("lastGoodVersion") && !s.includes("newParsed"));
    expect(initScript).toBeTruthy();
    run(initScript!, daemon, state);
    expect(JSON.parse(fs.readFileSync(state, "utf8"))).toMatchObject({
      currentVersion: "1.2.3",
      sha256: crypto.createHash("sha256").update('version: "1.2.3"').digest("hex"),
    });
  });
});
