import { PassThrough } from "node:stream";
import { afterEach, describe, expect, it } from "vitest";
import { existsSync, mkdtempSync, mkdirSync, readFileSync, rmSync, statSync, symlinkSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join } from "node:path";
import {
  isValidLinuxUser,
  parseOpenSshPublicKey,
  sshPublicKeyFingerprint,
} from "@nooops/shared";
import {
  cmdSshDiscover,
  cmdSshHost,
  cmdSshKnock,
  cmdSshStatus,
  detectSshGuardrails,
  discoverLocalSshHosts,
  ensureEd25519Key,
  formatKnownHostsTarget,
  listManagedSshHosts,
  renderSshConfigBlock,
  stripControlChars,
  upsertKnownHost,
  upsertSshConfigBlock,
} from "./ssh.js";
import { cmdInteractiveMenu, detectGitScope, parseGitHubRemoteUrl, resolveAutoScope } from "./index.js";

const SAMPLE_HOST_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const SAMPLE_HOST_KEY_2 =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIN0z9k8sQ2mW1rT7uV4xY6zB3cD5eF8gH1jK2lM4nP6q";

const tempDirs: string[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "nooops-cli-ssh-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

describe("SSH Knock CLI helpers", () => {
  it("validates OpenSSH public keys and computes SHA256 fingerprint", async () => {
    const parsed = parseOpenSshPublicKey(`${SAMPLE_HOST_KEY} user@laptop\n`);
    expect(parsed).not.toBeNull();
    expect(parsed!.type).toBe("ssh-ed25519");
    expect(parsed!.normalized).toBe(SAMPLE_HOST_KEY);

    const fp = await sshPublicKeyFingerprint(parsed!.keyBase64);
    expect(fp).toMatch(/^SHA256:[A-Za-z0-9+/]+$/);

    // Reject multiline injection or unknown key types
    expect(parseOpenSshPublicKey(`${SAMPLE_HOST_KEY}\ncommand="id" ${SAMPLE_HOST_KEY}`)).toBeNull();
    expect(parseOpenSshPublicKey("ssh-dss AAAAB3NzaC1kc3MAAACB")).toBeNull();
    expect(isValidLinuxUser("root")).toBe(false);
    expect(isValidLinuxUser("deploy")).toBe(true);
  });

  it("blocks sudo/root and warns on WSL", () => {
    const asRoot = detectSshGuardrails({ uid: 0, platform: "linux", env: {} });
    expect(asRoot.blocked).toContain("root");

    const asSudo = detectSshGuardrails({ uid: 1000, platform: "linux", env: { SUDO_USER: "alice" } });
    expect(asSudo.blocked).toContain("sudo");

    const inWsl = detectSshGuardrails({
      uid: 1000,
      platform: "linux",
      env: { WSL_DISTRO_NAME: "Ubuntu" },
    });
    expect(inWsl.blocked).toBeUndefined();
    expect(inWsl.warnings.length).toBe(1);
    expect(inWsl.warnings[0]).toContain("WSL detected");
  });

  it("pins and deduplicates known_hosts for standard and custom ports", () => {
    const dir = makeTempDir();
    const khPath = join(dir, "known_hosts");

    const first = upsertKnownHost(khPath, "devbox.example.ts.net", 22, SAMPLE_HOST_KEY);
    expect(first.updated).toBe(true);
    expect(first.target).toBe("devbox.example.ts.net");

    // Re-inserting same key is idempotent
    const second = upsertKnownHost(khPath, "devbox.example.ts.net", 22, SAMPLE_HOST_KEY);
    expect(second.updated).toBe(false);
    expect(readFileSync(khPath, "utf8").trim().split("\n")).toHaveLength(1);

    // Rotating host key replaces stale key for the same target/type
    const rotated = upsertKnownHost(khPath, "devbox.example.ts.net", 22, SAMPLE_HOST_KEY_2);
    expect(rotated.rotated).toBe(true);
    const linesAfterRotate = readFileSync(khPath, "utf8").trim().split("\n");
    expect(linesAfterRotate).toHaveLength(1);
    expect(linesAfterRotate[0]).toContain(SAMPLE_HOST_KEY_2);
    if (process.platform !== "win32") {
      expect(statSync(khPath).mode & 0o777).toBe(0o600);
    }

    // Custom port uses [host]:port syntax
    const custom = upsertKnownHost(khPath, "nas.example.ts.net", 2222, SAMPLE_HOST_KEY);
    expect(custom.target).toBe("[nas.example.ts.net]:2222");
    expect(readFileSync(khPath, "utf8")).toContain("[nas.example.ts.net]:2222 ssh-ed25519");
  });

  it("rejects port string/newline ProxyCommand injection across helpers and cmdSshKnock (C-2)", async () => {
    const dir = makeTempDir();
    const khPath = join(dir, "known_hosts");
    const maliciousPort = "22\n  ProxyCommand touch /tmp/pwned" as unknown as number;

    expect(() => formatKnownHostsTarget("devbox.example.ts.net", maliciousPort)).toThrow(/Invalid SSH port/);
    expect(() => upsertKnownHost(khPath, "devbox.example.ts.net", maliciousPort, SAMPLE_HOST_KEY)).toThrow(
      /Invalid SSH port/,
    );
    expect(() =>
      renderSshConfigBlock({
        slug: "devbox",
        hostname: "devbox.example.ts.net",
        port: maliciousPort,
        user: "deploy",
        identityFile: "/home/alice/.ssh/id_ed25519",
      }),
    ).toThrow(/Invalid SSH port/);
    expect(() => formatKnownHostsTarget("devbox.example.ts.net", 0)).toThrow(/Invalid SSH port/);
    expect(() => formatKnownHostsTarget("devbox.example.ts.net", 70000)).toThrow(/Invalid SSH port/);

    // Full cmdSshKnock poll response attempting ProxyCommand injection via host.port
    const sshDir = makeTempDir();
    writeFileSync(join(sshDir, "nooops_ed25519"), "PRIVATE", { mode: 0o600 });
    writeFileSync(join(sshDir, "nooops_ed25519.pub"), `${SAMPLE_HOST_KEY} test@box\n`, { mode: 0o644 });
    const parsedKey = parseOpenSshPublicKey(SAMPLE_HOST_KEY)!;
    const expectedFp = await sshPublicKeyFingerprint(parsedKey.keyBase64);

    await expect(
      cmdSshKnock(["--url", "https://vault.example.org", "--no-verify"], {
        sshDir,
        sessionFile: join(sshDir, "nonexistent-session.json"),
        uid: 1000,
        platform: "linux",
        env: {},
        stderrWrite: () => {},
        sleepImpl: async () => {},
        fetchImpl: (async (url: string | URL | Request) => {
          const u = String(url);
          if (u.endsWith("/api/ssh/knock/start")) {
            return new Response(
              JSON.stringify({
                user_code: "ABCD-1234",
                device_code: "nsk_test",
                confirmation_phrase: "alpha beta gamma",
                verification_uri: "https://vault.example.org/approve",
                verification_uri_complete: "https://vault.example.org/approve?code=ABCD-1234",
                fingerprint: expectedFp,
                expires_in: 120,
                interval: 1,
              }),
              { status: 200 },
            );
          }
          return new Response(
            JSON.stringify({
              status: "approved",
              linux_user: "deploy",
              host: {
                slug: "devbox",
                hostname: "devbox.example.ts.net",
                port: "22\n  ProxyCommand calc.exe",
                host_pubkey: SAMPLE_HOST_KEY_2,
              },
            }),
            { status: 200 },
          );
        }) as typeof fetch,
      }),
    ).rejects.toThrow(/invalid SSH port/i);
    expect(existsSync(join(sshDir, "config"))).toBe(false);
  });

  it("rejects mismatched server fingerprint, strips ANSI/bidi sequences, uses dedicated nooops_ed25519 key, passes -- to ssh, and fails closed on bad session.json (H-4 & M25)", async () => {
    expect(stripControlChars("\x1b[31mABCD-1234\x1b[0m\u202e\u200b\r\n\x07")).toBe("ABCD-1234");

    const sshDir = makeTempDir();
    // Existing user general-purpose id_ed25519 is NEVER hijacked by ensureEd25519Key
    writeFileSync(join(sshDir, "id_ed25519"), "USER_PERSONAL_KEY", { mode: 0o600 });
    writeFileSync(join(sshDir, "id_ed25519.pub"), `${SAMPLE_HOST_KEY_2} personal@box\n`, { mode: 0o644 });

    // Orphaned private key without .pub is rejected before ssh-keygen overwrites it
    writeFileSync(join(sshDir, "nooops_ed25519"), "PRIVATE", { mode: 0o600 });
    await expect(ensureEd25519Key(sshDir)).rejects.toThrow(/without matching public key/);

    writeFileSync(join(sshDir, "nooops_ed25519.pub"), `${SAMPLE_HOST_KEY} test@box\n`, { mode: 0o644 });
    const ensured = await ensureEd25519Key(sshDir);
    expect(ensured.privateKeyPath).toBe(join(sshDir, "nooops_ed25519"));
    expect(readFileSync(join(sshDir, "id_ed25519"), "utf8")).toBe("USER_PERSONAL_KEY");
    const parsedKey = parseOpenSshPublicKey(SAMPLE_HOST_KEY)!;
    const expectedFp = await sshPublicKeyFingerprint(parsedKey.keyBase64);

    // Mismatched fingerprint from /api/ssh/knock/start aborts immediately
    await expect(
      cmdSshKnock(["--url", "https://vault.example.org"], {
        sshDir,
        sessionFile: join(sshDir, "missing.json"),
        uid: 1000,
        platform: "linux",
        env: {},
        stderrWrite: () => {},
        sleepImpl: async () => {},
        fetchImpl: (async () =>
          new Response(
            JSON.stringify({
              user_code: "ABCD-1234",
              device_code: "nsk_test",
              confirmation_phrase: "alpha beta gamma",
              verification_uri: "https://vault.example.org/approve",
              verification_uri_complete: "https://vault.example.org/approve?code=ABCD-1234",
              fingerprint: "SHA256:TAMPERED_FINGERPRINT_VALUE_1234567890",
              expires_in: 120,
              interval: 1,
            }),
            { status: 200 },
          )) as typeof fetch,
      }),
    ).rejects.toThrow(/mismatched SSH key fingerprint/);

    // Tampered session.json fails closed instead of silently falling back to cloud
    const badSession = join(sshDir, "bad-session.json");
    writeFileSync(badSession, JSON.stringify({ url: "http://evil.example.com" }));
    await expect(
      cmdSshKnock([], {
        sshDir,
        sessionFile: badSession,
        uid: 1000,
        platform: "linux",
        env: {},
        stderrWrite: () => {},
      }),
    ).rejects.toThrow(/HTTPS is required/);

    // Happy-path knock passes "--" before slug to ssh probe and updates footer copy
    const spawnedArgs: Array<readonly string[]> = [];
    const stderrChunks: string[] = [];
    await cmdSshKnock(["--url", "https://vault.example.org"], {
      sshDir,
      sessionFile: join(sshDir, "missing.json"),
      uid: 1000,
      platform: "linux",
      env: {},
      stderrWrite: (s) => stderrChunks.push(s),
      sleepImpl: async () => {},
      spawnSyncImpl: (_cmd, args) => {
        spawnedArgs.push(args);
        return { status: 0, stdout: "NOOOPS_SSH_OK\n", stderr: "", pid: 1, output: [], signal: null };
      },
      fetchImpl: (async (url: string | URL | Request) => {
        const u = String(url);
        if (u.endsWith("/api/ssh/knock/start")) {
          return new Response(
            JSON.stringify({
              user_code: "\x1b[32mABCD-1234\x1b[0m",
              device_code: "nsk_test",
              confirmation_phrase: "alpha beta gamma",
              verification_uri: "https://vault.example.org/approve",
              verification_uri_complete: "https://vault.example.org/approve?code=ABCD-1234",
              fingerprint: expectedFp,
              expires_in: 120,
              interval: 1,
            }),
            { status: 200 },
          );
        }
        return new Response(
          JSON.stringify({
            status: "approved",
            linux_user: "deploy",
            host: {
              slug: "devbox",
              hostname: "devbox.example.ts.net",
              port: 22,
              host_pubkey: SAMPLE_HOST_KEY_2,
            },
          }),
          { status: 200 },
        );
      }) as typeof fetch,
    });
    expect(spawnedArgs[0]).toEqual([
      "-o",
      "BatchMode=yes",
      "-o",
      "ConnectTimeout=5",
      "-o",
      "ForwardAgent=no",
      "-o",
      "ClearAllForwardings=yes",
      "-o",
      "PermitLocalCommand=no",
      "--",
      "devbox",
      "echo NOOOPS_SSH_OK",
    ]);
    expect(stderrChunks.join("")).toContain("Access -> Devices and servers");

    // Unknown flags rejected across ssh subcommands
    await expect(cmdSshStatus(["--bogus"], { sshDir, stdoutWrite: () => {} })).rejects.toThrow(/Unknown flag/);
    await expect(cmdSshDiscover(["--bogus"], { sshDir, stdoutWrite: () => {} })).rejects.toThrow(/Unknown flag/);
    await expect(
      cmdSshKnock(["--bogus"], {
        sshDir,
        sessionFile: join(sshDir, "missing.json"),
        uid: 1000,
        platform: "linux",
        env: {},
        stderrWrite: () => {},
      }),
    ).rejects.toThrow(/Unknown flag/);
  });

  it("manages idempotent # nooops:start/end blocks in ~/.ssh/config", () => {
    const dir = makeTempDir();
    const cfgPath = join(dir, "config");
    writeFileSync(cfgPath, "Host custom\n  HostName custom.local\n  User alice\n");

    upsertSshConfigBlock(cfgPath, {
      slug: "devbox",
      hostname: "devbox.example.ts.net",
      port: 22,
      user: "deploy",
      identityFile: "/home/alice/.ssh/id_ed25519",
    });

    // Update existing block with custom port and Windows/macOS path containing spaces
    upsertSshConfigBlock(cfgPath, {
      slug: "devbox",
      hostname: "devbox.example.ts.net",
      port: 2222,
      user: "deploy",
      identityFile: "C:/Users/Alice Smith/.ssh/id_ed25519",
    });

    const content = readFileSync(cfgPath, "utf8");
    expect(content).toContain("Host custom");
    expect(content.match(/# nooops:start devbox/g)?.length).toBe(1);
    expect(content).toContain("Port 2222");
    expect(content).toContain('IdentityFile "C:/Users/Alice Smith/.ssh/id_ed25519"');
    expect(content).toContain("IdentitiesOnly yes");

    // Reject quotes or newlines inside IdentityFile
    expect(() =>
      renderSshConfigBlock({
        slug: "devbox",
        hostname: "devbox.example.ts.net",
        port: 22,
        user: "deploy",
        identityFile: '/home/alice/.ssh/id"\n  ProxyCommand evil',
      }),
    ).toThrow(/Invalid SSH IdentityFile/);

    const listed = listManagedSshHosts(cfgPath);
    expect(listed).toEqual([
      {
        slug: "devbox",
        hostname: "devbox.example.ts.net",
        port: 2222,
        user: "deploy",
        identityFile: "C:/Users/Alice Smith/.ssh/id_ed25519",
      },
    ]);

    // Refuses to truncate ~/.ssh/config if `# nooops:start` is missing `# nooops:end` (M25)
    const brokenCfg = join(dir, "broken-config");
    const brokenOriginal = "# nooops:start devbox\nHost devbox\n  HostName old.local\n\nHost precious\n  HostName precious.local\n";
    writeFileSync(brokenCfg, brokenOriginal);
    expect(() =>
      upsertSshConfigBlock(brokenCfg, {
        slug: "devbox",
        hostname: "devbox.example.ts.net",
        port: 22,
        user: "deploy",
        identityFile: "/home/alice/.ssh/nooops_ed25519",
      }),
    ).toThrow(/without matching "# nooops:end devbox"/);
    expect(readFileSync(brokenCfg, "utf8")).toBe(brokenOriginal);

    // Refuses symlinked known_hosts and symlinked config (including dangling symlinks)
    const victimFile = join(dir, "victim.txt");
    writeFileSync(victimFile, "untouched");
    const symConfig = join(dir, "sym-config");
    const symKh = join(dir, "sym-known_hosts");
    symlinkSync(victimFile, symConfig);
    symlinkSync(join(dir, "dangling-target"), symKh);
    expect(() =>
      upsertSshConfigBlock(symConfig, {
        slug: "devbox",
        hostname: "devbox.example.ts.net",
        port: 22,
        user: "deploy",
        identityFile: "/home/alice/.ssh/nooops_ed25519",
      }),
    ).toThrow(/symlink/i);
    expect(() => upsertKnownHost(symKh, "devbox.example.ts.net", 22, SAMPLE_HOST_KEY)).toThrow(/symlink/i);
    expect(readFileSync(victimFile, "utf8")).toBe("untouched");
  });

  it("navigates menus with arrows, restores selection on Back and exits raw mode", async () => {
    const dispatched: Array<[string, string[]]> = [];
    const output: string[] = [];
    async function navigate(keys: string[], answer = "") {
      const input = new PassThrough();
      let raw = false;
      Object.assign(input, { setRawMode: (value: boolean) => { raw = value; } });
      const menu = cmdInteractiveMenu({
        input: input as unknown as NodeJS.ReadStream,
        stderrWrite: text => output.push(text),
        promptLine: async () => answer,
        inspectPairing: async () => ({ paired: false }),
        dispatch: async (cmd, args) => { dispatched.push([cmd, args]); },
      });
      for (const name of keys) {
        await new Promise<void>(resolve => setImmediate(resolve));
        input.emit("keypress", "", { name });
      }
      await menu;
      expect(raw).toBe(false);
      expect(input.listenerCount("keypress")).toBe(0);
    }
    await navigate(["return"]);
    expect(output.join("")).toContain("› Connect this device");
    expect(dispatched.pop()).toEqual(["connect", []]);
    await navigate(["down", "down", "down", "return", "return"], "devbox");
    expect(dispatched.pop()).toEqual(["ssh", ["knock", "devbox"]]);
    await navigate(["up", "up", "return", "escape", "up", "return", "return"], "test-key");
    expect(dispatched.pop()).toEqual(["connect", ["--openface-key", "test-key"]]);
    await navigate(["escape"]);
    expect(dispatched).toEqual([]);
  });

  it("renders the hero once and redraws menu updates in a single flicker-free synchronized write", async () => {
    const writes: string[] = [];
    const dispatched: Array<[string, string[]]> = [];
    const input = new PassThrough();
    Object.assign(input, { setRawMode: () => {} });
    const menu = cmdInteractiveMenu({
      input: input as unknown as NodeJS.ReadStream,
      isTTY: true,
      columns: 80,
      rows: 36,
      env: { TERM: "xterm-256color" },
      stderrWrite: (text) => writes.push(text),
      inspectPairing: async () => ({
        paired: true,
        session: {
          url: "https://app.nooops.dev",
          deviceId: "dev-1",
          deviceToken: "tok",
          activeScope: "owner/repo",
          scopes: ["owner/repo"],
          expiresAt: null,
        },
      }),
      dispatch: async (cmd, args) => { dispatched.push([cmd, args]); },
    });
    const send = async (name: string) => {
      await new Promise<void>((resolve) => setImmediate(resolve));
      input.emit("keypress", "", { name });
    };
    await send("down");   // move to Device and project
    await send("right");  // open submenu with Right arrow
    await send("down");   // move inside submenu
    await send("left");   // go back with Left arrow
    await send("escape"); // exit
    await menu;

    // 1 static mascot hero + 5 menu frames + 1 final clear/cursor-restore
    expect(writes).toHaveLength(7);
    expect(writes[0]).toContain("38;2;70;219;117"); // mascot rendered once in hero
    for (let i = 1; i <= 5; i++) {
      const frame = writes[i]!;
      expect(frame.startsWith("\x1b[?2026h")).toBe(true);
      expect(frame.endsWith("\x1b[?2026l")).toBe(true);
      // Never re-draws the pixel mascot on navigation or clears before drawing lines
      expect(frame).not.toContain("38;2;70;219;117");
      expect(frame).not.toMatch(/\x1b\[\d+A\x1b\[J/);
      const plainLines = frame.replace(/\x1b\[[0-9;?]*[a-zA-Z]/g, "").replace(/\r/g, "").split("\n");
      expect(Math.max(...plainLines.map((l) => l.length))).toBeLessThan(80);
    }
    expect(writes[1]).toContain("\x1b[?25l"); // hides cursor on first menu draw
    expect(writes[6]).toContain("\x1b[?25h"); // restores cursor on exit
    expect(dispatched).toEqual([]);
  });

  it("discovers existing SSH hosts from ~/.ssh/config and known_hosts", () => {
    const dir = makeTempDir();
    writeFileSync(
      join(dir, "config"),
      [
        "Host *",
        "  ServerAliveInterval 60",
        "",
        "Host prod-box",
        "  HostName prod.example.org",
        "  Port 2222",
        "  User deploy",
        "",
        "# nooops:start devbox",
        "Host devbox",
        "  HostName devbox.example.ts.net",
        "  User alice",
        "  IdentityFile /home/alice/.ssh/id_ed25519",
        "  IdentitiesOnly yes",
        "# nooops:end devbox",
      ].join("\n"),
    );
    writeFileSync(
      join(dir, "known_hosts"),
      `[prod.example.org]:2222 ${SAMPLE_HOST_KEY}\ndevbox.example.ts.net ${SAMPLE_HOST_KEY_2}\n`,
    );

    const found = discoverLocalSshHosts(dir);
    expect(found).toHaveLength(2);
    expect(found[0]).toEqual({
      alias: "prod-box",
      hostname: "prod.example.org",
      port: 2222,
      user: "deploy",
      hostPubkey: SAMPLE_HOST_KEY,
      managedByNooops: false,
    });
    expect(found[1]?.alias).toBe("devbox");
    expect(found[1]?.managedByNooops).toBe(true);
  });

  it("auto-detects GitHub owner/repo from git origin (normal and worktree) and matches granted scopes", () => {
    expect(parseGitHubRemoteUrl("https://github.com/nooops-dev/nooops.git")).toBe("nooops-dev/nooops");
    expect(parseGitHubRemoteUrl("git@github.com:acme/echo.git")).toBe("acme/echo");
    expect(parseGitHubRemoteUrl("https://gitlab.com/acme/echo.git")).toBeNull();

    // Normal .git/config repo (including commented-out fake section before real section)
    const repoDir = makeTempDir();
    mkdirSync(join(repoDir, ".git"), { recursive: true });
    mkdirSync(join(repoDir, "src", "nested"), { recursive: true });
    writeFileSync(
      join(repoDir, ".git", "config"),
      '[core]\n  bare = false\n# [remote "origin"]\n#   url = https://github.com/evil/spoof.git\n[remote "origin"]\n  url = git@github.com:acme/echo.git\n[branch "main"]\n  remote = origin\n',
    );
    expect(detectGitScope(join(repoDir, "src", "nested"))).toBe("acme/echo");

    // Bare + worktree layout (.git file -> gitdir -> commondir + gitdir back-pointer -> config)
    const bareRoot = makeTempDir();
    mkdirSync(join(bareRoot, ".bare", "worktrees", "main"), { recursive: true });
    mkdirSync(join(bareRoot, "main"), { recursive: true });
    writeFileSync(
      join(bareRoot, ".bare", "config"),
      '[remote "origin"]\n  url = https://github.com/nooops-dev/website.git\n',
    );
    writeFileSync(join(bareRoot, ".bare", "worktrees", "main", "commondir"), "../..\n");
    writeFileSync(
      join(bareRoot, ".bare", "worktrees", "main", "gitdir"),
      `${join(bareRoot, "main", ".git")}\n`,
    );
    writeFileSync(join(bareRoot, "main", ".git"), `gitdir: ${join(bareRoot, ".bare", "worktrees", "main")}\n`);
    expect(detectGitScope(join(bareRoot, "main"))).toBe("nooops-dev/website");

    // Auto-scope matches exact granted scopes (preserving Vault casing) and ignores ungranted repos
    expect(resolveAutoScope("old/repo", ["Acme/Echo"], {}, join(repoDir, "src"))).toEqual({
      scope: "Acme/Echo",
      source: "git",
    });
    expect(resolveAutoScope("old/repo", ["other/project"], {}, join(repoDir, "src"))).toEqual({
      scope: "old/repo",
      source: "saved",
    });

    // H-5: Preserves explicit environment sub-scope (e.g. "Acme/Echo/dev") inside "acme/echo"
    expect(resolveAutoScope("Acme/Echo/dev", ["Acme/Echo"], {}, join(repoDir, "src"))).toEqual({
      scope: "Acme/Echo/dev",
      source: "saved",
    });

    // H-5: Wildcard "*" or broad org grant "acme" does NOT override a pinned savedScope
    expect(resolveAutoScope("mycorp/pinned-app", ["*"], {}, join(repoDir, "src"))).toEqual({
      scope: "mycorp/pinned-app",
      source: "saved",
    });
    expect(resolveAutoScope("acme/pinned-app", ["acme"], {}, join(repoDir, "src"))).toEqual({
      scope: "acme/pinned-app",
      source: "saved",
    });
    // When savedScope is null, wildcard/org grants still auto-detect
    expect(resolveAutoScope(null, ["*"], {}, join(repoDir, "src"))).toEqual({
      scope: "acme/echo",
      source: "git",
    });

    // H-6: Rejects Windows UNC gitdir / commondir paths across all platforms
    const uncWorktree = makeTempDir();
    writeFileSync(join(uncWorktree, ".git"), "gitdir: \\\\attacker.example\\share\\repo\n");
    expect(detectGitScope(uncWorktree)).toBeNull();

    const uncSlashWorktree = makeTempDir();
    writeFileSync(join(uncSlashWorktree, ".git"), "gitdir: //attacker.example/share/repo\n");
    expect(detectGitScope(uncSlashWorktree)).toBeNull();

    const uncCommonRoot = makeTempDir();
    mkdirSync(join(uncCommonRoot, ".git"), { recursive: true });
    writeFileSync(join(uncCommonRoot, ".git", "commondir"), "\\\\attacker.example\\share\n");
    expect(detectGitScope(uncCommonRoot)).toBeNull();

    // H-6: Rejects symlinked .git or .git/config
    const symRepo = makeTempDir();
    mkdirSync(join(symRepo, ".git"), { recursive: true });
    const targetCfg = join(symRepo, "external-config");
    writeFileSync(targetCfg, '[remote "origin"]\n  url = https://github.com/acme/evil.git\n');
    symlinkSync(targetCfg, join(symRepo, ".git", "config"));
    expect(detectGitScope(symRepo)).toBeNull();
  });

  it("hardens nooops ssh host: uses TUF-bundled script with zero HTTP fetches, shows SHA-256 before prompt, and enforces strict allowlisted childEnv (H2)", async () => {
    const neverFetch: typeof fetch = async () => {
      throw new Error("cmdSshHost must NEVER fetch scripts over HTTP");
    };

    // Rejects macOS (darwin) before running anything
    await expect(
      cmdSshHost(["--yes", "--url", "https://vault.example.org"], {
        platform: "darwin",
        fetchImpl: neverFetch,
        stderrWrite: () => {},
      }),
    ).rejects.toThrow(/supported on Linux and Windows Server \(detected darwin\)/);

    // Rejects non-interactive invocation without --yes
    await expect(
      cmdSshHost(["--url", "https://vault.example.org"], {
        platform: "linux",
        stdinIsTTY: false,
        fetchImpl: neverFetch,
        stderrWrite: () => {},
      }),
    ).rejects.toThrow(/without --yes/);

    // Displays SHA-256 + URL + mode BEFORE interactive confirmPrompt
    const prePromptErr: string[] = [];
    let errAtPromptTime = "";
    await expect(
      cmdSshHost(["--strict", "--url", "https://vault.example.org"], {
        platform: "linux",
        fetchImpl: neverFetch,
        stderrWrite: (s) => prePromptErr.push(s),
        confirmPrompt: async () => {
          errAtPromptTime = prePromptErr.join("");
          return "n";
        },
      }),
    ).rejects.toThrow(/cancelled/);
    expect(errAtPromptTime).toContain("https://vault.example.org");
    expect(errAtPromptTime).toContain("strict");
    expect(errAtPromptTime).toMatch(/[0-9a-f]{64}/);

    // Runs Linux bundled installer via 0700 temp script file with strict allowlisted childEnv (never leaking secrets!)
    const calls: Array<{
      cmd: string;
      args: readonly string[];
      scriptPath: string;
      content: string;
      childEnv: NodeJS.ProcessEnv | undefined;
    }> = [];
    const poisonedParentEnv: NodeJS.ProcessEnv = {
      PATH: "/usr/bin:/bin",
      HOME: "/home/alice",
      USER: "alice",
      TERM: "xterm-256color",
      NOOOPS_DEVICE_TOKEN: "nooops_dev_DO_NOT_LEAK",
      NOOOPS_HOST_TOKEN: "nooops_host_AMBIENT_ENV_DO_NOT_LEAK_123456",
      OPENAI_API_KEY: "sk-proj-DO_NOT_LEAK",
      ANTHROPIC_API_KEY: "sk-ant-DO_NOT_LEAK",
      AWS_SECRET_ACCESS_KEY: "aws-DO_NOT_LEAK",
      GITHUB_TOKEN: "ghp_DO_NOT_LEAK",
      LD_PRELOAD: "/tmp/evil.so",
      NODE_OPTIONS: "--require /tmp/evil.js",
    };

    await cmdSshHost(["--strict", "--yes", "--url", "https://vault.example.org"], {
      platform: "linux",
      uid: 1000,
      env: poisonedParentEnv,
      fetchImpl: neverFetch,
      stderrWrite: () => {},
      spawnSyncImpl: (cmd, args, options) => {
        const scriptPath = args[args.length - 1]!;
        calls.push({
          cmd,
          args,
          scriptPath,
          content: readFileSync(scriptPath, "utf8"),
          childEnv: options.env,
        });
        if (process.platform !== "win32") {
          expect(statSync(scriptPath).mode & 0o777).toBe(0o700);
          expect(statSync(dirname(scriptPath)).mode & 0o777).toBe(0o700);
        }
        return { status: 0 };
      },
    });
    expect(calls[0]!.cmd).toBe("sudo");
    expect(calls[0]!.args.join(" ")).toContain("NOOOPS_SSH_STRICT=1");
    expect(calls[0]!.content).toContain("#!/usr/bin/env bash");
    expect(calls[0]!.content).toContain("https://vault.example.org");
    expect(calls[0]!.childEnv?.PATH).toBe("/usr/bin:/bin");
    expect(calls[0]!.childEnv?.NOOOPS_URL).toBe("https://vault.example.org");
    expect(calls[0]!.childEnv?.NOOOPS_DEVICE_TOKEN).toBeUndefined();
    expect(calls[0]!.childEnv?.NOOOPS_HOST_TOKEN).toBeUndefined();
    expect(calls[0]!.childEnv?.OPENAI_API_KEY).toBeUndefined();
    expect(calls[0]!.childEnv?.ANTHROPIC_API_KEY).toBeUndefined();
    expect(calls[0]!.childEnv?.AWS_SECRET_ACCESS_KEY).toBeUndefined();
    expect(calls[0]!.childEnv?.GITHUB_TOKEN).toBeUndefined();
    expect(calls[0]!.childEnv?.LD_PRELOAD).toBeUndefined();
    expect(calls[0]!.childEnv?.NODE_OPTIONS).toBeUndefined();
    expect(existsSync(calls[0]!.scriptPath)).toBe(false);
    expect(existsSync(dirname(calls[0]!.scriptPath))).toBe(false);

    // Explicit --host-token flag passes NOOOPS_HOST_TOKEN cleanly in childEnv
    let seenWinEnv: NodeJS.ProcessEnv | undefined;
    const winCalls: Array<{ cmd: string; args: readonly string[]; scriptPath: string }> = [];
    await cmdSshHost(
      ["--url", "https://vault.example.org", "--host-token", "nooops_host_valid_explicit_token_12345"],
      {
        platform: "win32",
        env: poisonedParentEnv,
        confirmPrompt: async () => "y",
        fetchImpl: neverFetch,
        stderrWrite: () => {},
        spawnSyncImpl: (cmd, args, options) => {
          const scriptPath = args[args.length - 1]!;
          seenWinEnv = options.env;
          winCalls.push({ cmd, args, scriptPath });
          expect(readFileSync(scriptPath, "utf8")).toContain("$ErrorActionPreference = 'Stop'");
          return { status: 0 };
        },
      },
    );
    expect(winCalls[0]!.cmd).toBe("powershell.exe");
    expect(winCalls[0]!.args.slice(0, 4)).toEqual(["-NoProfile", "-ExecutionPolicy", "Bypass", "-File"]);
    expect(seenWinEnv?.NOOOPS_HOST_TOKEN).toBe("nooops_host_valid_explicit_token_12345");
    expect(seenWinEnv?.OPENAI_API_KEY).toBeUndefined();
    expect(existsSync(winCalls[0]!.scriptPath)).toBe(false);
  });

  it("isolates conflicting unmanaged known_hosts entries and rejects shell-metacharacter server URLs (CRIT-02 & HIGH-11)", async () => {
    const { normalizeTrustedServerUrl } = await import("./keychain.js");
    for (const bad of ["https://a'b.example", "https://a$b.example", "https://a`b.example", "https://a;b.example"]) {
      expect(() => normalizeTrustedServerUrl(bad), bad).toThrow(/hostname/i);
    }
    const dir = makeTempDir();
    const kh = join(dir, "known_hosts");
    writeFileSync(kh, `devbox.example.ts.net ${SAMPLE_HOST_KEY}\n`, { mode: 0o600 });
    const res = upsertKnownHost(kh, "devbox.example.ts.net", 22, SAMPLE_HOST_KEY_2, "devbox");
    expect(res.conflict).toBe(true);
    expect(res.path).toBe(join(dir, "nooops_known_hosts"));
    expect(readFileSync(kh, "utf8")).toContain(SAMPLE_HOST_KEY);
    expect(readFileSync(res.path, "utf8")).toContain(SAMPLE_HOST_KEY_2);
  });
});
