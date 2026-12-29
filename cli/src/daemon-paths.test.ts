import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { DEFAULT_DAEMON_SOCKET, daemonRequest, defaultDaemonPaths } from "./daemon-client.js";

let usersDir = "";
beforeEach(() => {
  usersDir = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-users-"));
  fs.mkdirSync(path.join(usersDir, "1003"));
});
afterEach(() => fs.rmSync(usersDir, { recursive: true, force: true }));

describe("defaultDaemonPaths", () => {
  it("gives an added user their own socket, identity key and admin token", () => {
    expect(defaultDaemonPaths({ uid: 1003, usersDir })).toEqual({
      socketPath: "/run/nooops-u1003/nooopsd.sock",
      publicKeyPath: path.join(usersDir, "1003", "daemon-id.pub"),
      adminTokenPath: path.join(usersDir, "1003", "admin.token"),
    });
  });

  it("keeps the main service for everyone else", () => {
    expect(defaultDaemonPaths({ uid: 1001, usersDir }).socketPath).toBe(DEFAULT_DAEMON_SOCKET);
    expect(defaultDaemonPaths({ uid: 0, env: {}, usersDir }).socketPath).toBe(DEFAULT_DAEMON_SOCKET);
  });

  it("follows the calling user under sudo, and ignores SUDO_UID otherwise", () => {
    expect(defaultDaemonPaths({ uid: 0, env: { SUDO_UID: "1003" }, usersDir }).socketPath).toContain("u1003");
    expect(defaultDaemonPaths({ uid: 0, env: { SUDO_UID: "../1003" }, usersDir }).socketPath).toBe(DEFAULT_DAEMON_SOCKET);
    expect(defaultDaemonPaths({ uid: 1001, env: { SUDO_UID: "1003" }, usersDir }).socketPath).toBe(DEFAULT_DAEMON_SOCKET);
  });
});

it("does not pair with another user's instance", async () => {
  await expect(daemonRequest("/run/nooops-u4242424/nooopsd.sock", "pair", {}, 500, { env: {} })).rejects.toThrow();
});
