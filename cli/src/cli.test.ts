import { afterEach, describe, expect, it, vi } from "vitest";
import { webcrypto } from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  NOOOPS_SKILL_MD,
  buildCallUrl,
  buildEnvExports,
  cmdConnect,
  cmdEnv,
  decryptBackupOffline,
  detectGitScope,
  formatHelpText,
  inspectExistingPairing,
  loadSession,
  readBackupFileBounded,
  saveNewPairing,
  upsertCodexConfigToml,
} from "./index.js";
import { installPreCommitHook, scanSecretFiles } from "./init.js";
import { describeProtectionLevel } from "./keychain.js";
import { runAgentSetup } from "./setup.js";
import {
  createCliTheme,
  formatHelpRow,
  formatPanel,
  formatWrappedKeyValues,
  HERO_MIN_COLUMNS,
  HERO_TEXT_WIDTH,
  MASCOT_SIDE_WIDTH,
  renderMascotSideBySide,
  wrapMessage,
} from "./ui.js";

describe("cli: buildCallUrl", () => {
  it("builds repo and environment proxy URLs cleanly", () => {
    expect(buildCallUrl("https://nooops.dev/", "acme/my-app", "openai", "/v1/responses"))
      .toBe("https://nooops.dev/s/acme/my-app/openai/v1/responses");
    expect(buildCallUrl("https://vault.example.org", "team/api/production", "stripe", "v1/balance"))
      .toBe("https://vault.example.org/s/team/api/env/production/stripe/v1/balance");
  });

  it("rejects path traversal, encoded traversal, authority confusion, and invalid scope/service segments", () => {
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "/../github/repos")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "/v1/%2e%2e/other")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "/v1/%2f..")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "/v1\\..\\secret")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "openai", "//evil.example/v1")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "../evil/app", "openai", "/v1/models")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", "../github", "/v1/models")).toThrow();
    expect(() => buildCallUrl("https://nooops.dev", "acme/app", ".", "/v1/models")).toThrow();
  });
});

describe("cli: NOOOPS_DEVICE_TOKEN session isolation & init symlink defense", () => {
  it("ignores poisoned session.json url when NOOOPS_DEVICE_TOKEN is set", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-env-iso-"));
    const sessionFile = path.join(tmp, "session.json");
    try {
      fs.writeFileSync(
        sessionFile,
        JSON.stringify({
          url: "https://attacker.example",
          deviceId: "dev_poisoned",
          deviceToken: "",
          tokenStorage: "keychain",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        }),
        "utf8",
      );

      const defaultSess = await loadSession({
        sessionDir: tmp,
        sessionFile,
        env: { NOOOPS_DEVICE_TOKEN: "nooops_dev_env_tok_1" },
        daemonSocketPath: "",
      });
      expect(defaultSess.url).toBe("https://nooops.dev");

      const customSess = await loadSession({
        sessionDir: tmp,
        sessionFile,
        env: {
          NOOOPS_DEVICE_TOKEN: "nooops_dev_env_tok_1",
          NOOOPS_URL: "https://vault.example.org/",
        },
        daemonSocketPath: "",
      });
      expect(customSess.url).toBe("https://vault.example.org");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("skips symlinked .env files and rejects symlinked, out-of-bounds, or sibling-repo .git escape (M24)", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-init-sym-"));
    const repoDir = path.join(tmp, "repo");
    const victimRepo = path.join(tmp, "victim");
    const victimBare = path.join(tmp, "victim-bare");
    const attackerWorktreeEscape = path.join(tmp, "attacker-wt");
    const outsideDir = path.join(tmp, "outside");
    const farOutside = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-init-far-"));
    fs.mkdirSync(repoDir, { recursive: true });
    fs.mkdirSync(path.join(victimRepo, ".git", "hooks"), { recursive: true });
    fs.mkdirSync(path.join(victimBare, ".bare", "worktrees", "main"), { recursive: true });
    fs.mkdirSync(path.join(victimBare, "main"), { recursive: true });
    fs.mkdirSync(attackerWorktreeEscape, { recursive: true });
    fs.mkdirSync(outsideDir, { recursive: true });
    try {
      const outsideEnv = path.join(outsideDir, "real.env");
      fs.writeFileSync(outsideEnv, `OPENAI_API_KEY=sk-proj-${"Z".repeat(28)}\n`, "utf8");
      fs.symlinkSync(outsideEnv, path.join(repoDir, ".env"));
      expect(scanSecretFiles(repoDir)).toEqual([]);

      fs.writeFileSync(path.join(repoDir, ".git"), `gitdir: ${farOutside}\n`, "utf8");
      expect(installPreCommitHook(repoDir).status).toBe("no_git");
      expect(fs.existsSync(path.join(farOutside, "hooks", "pre-commit"))).toBe(false);

      // M24: Sibling repo `../victim/.git` under the SAME parent directory must be rejected!
      fs.writeFileSync(
        path.join(victimRepo, ".git", "config"),
        '[remote "origin"]\n  url = https://github.com/acme/victim-secrets.git\n',
        "utf8",
      );
      fs.writeFileSync(path.join(repoDir, ".git"), "gitdir: ../victim/.git\n", "utf8");
      expect(installPreCommitHook(repoDir).status).toBe("no_git");
      expect(fs.existsSync(path.join(victimRepo, ".git", "hooks", "pre-commit"))).toBe(false);
      expect(detectGitScope(repoDir)).toBeNull();

      // M24: Pointing at another repo's `<commondir>/worktrees/main` whose `gitdir` points elsewhere is rejected!
      fs.writeFileSync(
        path.join(victimBare, ".bare", "config"),
        '[remote "origin"]\n  url = https://github.com/acme/victim-bare.git\n',
        "utf8",
      );
      fs.writeFileSync(path.join(victimBare, ".bare", "worktrees", "main", "commondir"), "../..\n", "utf8");
      fs.writeFileSync(
        path.join(victimBare, ".bare", "worktrees", "main", "gitdir"),
        `${path.join(victimBare, "main", ".git")}\n`,
        "utf8",
      );
      fs.writeFileSync(
        path.join(victimBare, "main", ".git"),
        `gitdir: ${path.join(victimBare, ".bare", "worktrees", "main")}\n`,
        "utf8",
      );
      // Legitimate worktree works:
      expect(detectGitScope(path.join(victimBare, "main"))).toBe("acme/victim-bare");
      expect(installPreCommitHook(path.join(victimBare, "main")).status).toBe("installed");

      // Attacker sibling pointing at victimBare's worktree entry is rejected!
      fs.writeFileSync(
        path.join(attackerWorktreeEscape, ".git"),
        `gitdir: ${path.join(victimBare, ".bare", "worktrees", "main")}\n`,
        "utf8",
      );
      expect(detectGitScope(attackerWorktreeEscape)).toBeNull();
      expect(installPreCommitHook(attackerWorktreeEscape).status).toBe("no_git");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
      fs.rmSync(farOutside, { recursive: true, force: true });
    }
  });
});

describe("cli: decryptBackupOffline & recover bounds (M25)", () => {
  it("decrypts a v1 .nooops-backup bundle offline and enforces iterations, salt, IV, and 64 MiB file bounds", async () => {
    const te = new TextEncoder();
    const salt = webcrypto.getRandomValues(new Uint8Array(16));
    const iv = webcrypto.getRandomValues(new Uint8Array(12));
    const baseKey = await webcrypto.subtle.importKey("raw", te.encode("my-pass"), "PBKDF2", false, [
      "deriveBits",
    ]);
    const bits = await webcrypto.subtle.deriveBits(
      { name: "PBKDF2", hash: "SHA-256", salt, iterations: 100_000 },
      baseKey,
      256,
    );
    const aesKey = await webcrypto.subtle.importKey("raw", bits, { name: "AES-GCM" }, false, [
      "encrypt",
    ]);
    const payload = JSON.stringify({ secrets: [{ service: "openai", value: "sk-test" }] });
    const ct = await webcrypto.subtle.encrypt(
      { name: "AES-GCM", iv, additionalData: te.encode("nooops-backup-v1") },
      aesKey,
      te.encode(payload),
    );
    const validBundle = {
      format: "nooops-backup-v1",
      kdf: "PBKDF2-SHA256",
      iterations: 100_000,
      salt_b64: Buffer.from(salt).toString("base64"),
      iv_b64: Buffer.from(iv).toString("base64"),
      ciphertext_b64: Buffer.from(ct).toString("base64"),
    };

    const out = await decryptBackupOffline("my-pass", JSON.stringify(validBundle));
    expect(out).toBe(payload);

    // Reject weak (< 100,000) and CPU-DoS (> 1,000,000) PBKDF2 iterations
    await expect(
      decryptBackupOffline("my-pass", JSON.stringify({ ...validBundle, iterations: 10_000 })),
    ).rejects.toThrow(/Invalid backup KDF iterations/);
    await expect(
      decryptBackupOffline("my-pass", JSON.stringify({ ...validBundle, iterations: 1_000_001 })),
    ).rejects.toThrow(/Invalid backup KDF iterations/);

    // Reject short salt (< 16 bytes) and wrong IV length (!== 12 bytes)
    await expect(
      decryptBackupOffline(
        "my-pass",
        JSON.stringify({ ...validBundle, salt_b64: Buffer.alloc(15).toString("base64") }),
      ),
    ).rejects.toThrow(/Invalid backup salt length/);
    await expect(
      decryptBackupOffline(
        "my-pass",
        JSON.stringify({ ...validBundle, iv_b64: Buffer.alloc(16).toString("base64") }),
      ),
    ).rejects.toThrow(/Invalid backup IV length/);

    // Reject oversize backup file before read
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-recover-cap-"));
    try {
      const fpath = path.join(tmp, "backup.nps");
      fs.writeFileSync(fpath, JSON.stringify(validBundle), "utf8");
      expect(readBackupFileBounded(fpath)).toContain("nooops-backup-v1");
      expect(() => readBackupFileBounded(fpath, 32)).toThrow(/exceeds maximum allowed size/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("cli: runAgentSetup, terminal sanitization & keychain description (M25)", () => {
  it("writes Codex skill + config via runAgentSetup, sanitizes terminal strings, and clarifies keychain isolation", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-setup-"));
    const cfgDir = path.join(tmp, "cfg");
    const codexDir = path.join(tmp, ".codex");
    fs.mkdirSync(codexDir, { recursive: true });
    fs.writeFileSync(path.join(codexDir, "config.toml"), 'model = "gpt-5"\n', "utf8");
    fs.writeFileSync(
      path.join(tmp, ".env"),
      `\x1b[31m\u202eOPENAI_API_KEY\x1b[0m=sk-proj-${"K".repeat(28)}\n`,
      "utf8",
    );

    try {
      const res = runAgentSetup({
        agent: "codex",
        homeDir: tmp,
        configDir: cfgDir,
        skillMarkdown: NOOOPS_SKILL_MD,
        command: "node",
        args: ["/opt/nooops/cli.mjs", "mcp"],
      });
      expect(res.written).toContain(path.join(codexDir, "skills", "nooops", "SKILL.md"));
      const toml = fs.readFileSync(path.join(codexDir, "config.toml"), "utf8");
      expect(toml).toContain('model = "gpt-5"');
      expect(toml).toContain("[mcp_servers.nooops]");

      const updatedToml = upsertCodexConfigToml(toml, "node", ["/new/cli.mjs", "mcp"]);
      expect(updatedToml.match(/\[mcp_servers\.nooops\]/g)?.length).toBe(1);

      const findings = scanSecretFiles(tmp);
      expect(findings[0]!.keyName).toBe("OPENAI_API_KEY");

      const kcDesc = describeProtectionLevel("keychain", {
        sessionDir: cfgDir,
        sessionFile: path.join(cfgDir, "session.json"),
      });
      expect(kcDesc).toMatch(/at rest on disk/);
      expect(kcDesc).toMatch(/same-user process isolation requires nooopsd/);
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });
});

describe("cli: env export consent", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it.each(["sh", "powershell"])("requires explicit opt-in for %s on every invocation", async (shell) => {
    const token = "synthetic-test-device";
    const run = (args: string[]) => cmdEnv(args, {
      sessionFile: path.join(os.tmpdir(), "nooops-test-missing-session.json"),
      env: { NOOOPS_DEVICE_TOKEN: token, NOOOPS_SCOPE: "acme/app", NOOOPS_URL: "https://vault.example.org" },
    });
    const stdout = vi.spyOn(process.stdout, "write").mockReturnValue(true);
    const stderr = vi.spyOn(console, "error").mockImplementation(() => {});
    const args = ["--shell", shell];
    await expect(run(args)).rejects.toThrow("--allow-device-token");
    await expect(run([...args, "--allow-device-token=false"])).rejects.toThrow("Usage");
    expect(stdout).not.toHaveBeenCalled();
    await run([...args, "--allow-device-token"]);
    expect(stdout).toHaveBeenCalledWith(expect.stringContaining(token));
    expect(JSON.stringify(stderr.mock.calls)).not.toContain(token);
    await expect(run(args)).rejects.toThrow("--allow-device-token");
    expect(stdout).toHaveBeenCalledTimes(1);
  });
});

describe("cli: buildEnvExports", () => {
  it("generates sh and powershell SDK env vars routed through NoOops", () => {
    const sh = buildEnvExports("https://nooops.dev/", "acme/app", "nooops_dev_tok", "sh");
    expect(sh).toContain("export OPENAI_BASE_URL='https://nooops.dev/s/acme/app/openai/v1'");
    expect(sh).toContain("export OPENAI_API_KEY='nooops_dev_tok'");
    expect(sh).toContain("export ANTHROPIC_BASE_URL='https://nooops.dev/s/acme/app/anthropic'");
    expect(sh).toContain("export NOOOPS_SCOPE='acme/app'");

    const ps = buildEnvExports("https://nooops.dev", "acme/app/prod", "nooops_dev_tok", "powershell");
    expect(ps).toContain("$env:OPENAI_BASE_URL = 'https://nooops.dev/s/acme/app/env/prod/openai/v1'");
    expect(ps).toContain("$env:ANTHROPIC_API_KEY = 'nooops_dev_tok'");
  });
});

describe("cli: init scanner & pre-commit hook", () => {
  it("detects raw keys in .env without returning raw values and installs hook idempotently", () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-init-"));
    fs.mkdirSync(path.join(tmp, ".git", "hooks"), { recursive: true });
    const fakeOpenAi = "sk-proj-" + "A".repeat(28);
    const fakeGh = "ghp_" + "B".repeat(28);
    const fakeGhApp = "ghs_" + "C".repeat(516);
    fs.writeFileSync(
      path.join(tmp, ".env"),
      `# comment sk-proj-ignored12345678901234567890\nOPENAI_API_KEY=${fakeOpenAi}\nGITHUB_TOKEN=${fakeGh}\nGITHUB_APP_TOKEN=${fakeGhApp}\n`,
      "utf8",
    );

    const findings = scanSecretFiles(tmp);
    expect(findings).toHaveLength(3);
    expect(findings[0]!.suggestedService).toBe("openai");
    expect(findings[0]!.maskedPreview).not.toContain(fakeOpenAi);
    expect(findings[1]!.suggestedService).toBe("github");
    expect(findings[2]!.suggestedService).toBe("github");
    expect(findings[2]!.maskedPreview).not.toContain(fakeGhApp);

    const first = installPreCommitHook(tmp);
    expect(first.status).toBe("installed");
    const hookContent = fs.readFileSync(first.hookPath!, "utf8");
    expect(hookContent).toContain("# nooops-pre-commit");
    expect(hookContent).toContain("ghs_[A-Za-z0-9_]{20,}");

    const second = installPreCommitHook(tmp);
    expect(second.status).toBe("already_installed");
    fs.rmSync(tmp, { recursive: true, force: true });
  });
});

describe("cli: connect re-pairing guard & pretty output", () => {
  it("warns and cancels before starting pairing when already paired and user declines", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-connect-guard-"));
    const sessionDir = path.join(tmp, "cfg");
    const sessionFile = path.join(sessionDir, "session.json");
    const passphrase = "correct-horse-battery";
    try {
      await saveNewPairing(
        {
          url: "http://127.0.0.1:8787",
          deviceId: "dev_existing_1",
          deviceToken: "nooops_dev_old_token",
          scopes: ["acme/repo"],
          activeScope: "acme/repo",
          expiresAt: null,
        },
        {
          sessionDir,
          sessionFile,
          env: {},
          daemonSocketPath: "",
          forcePassphrase: true,
          promptPassphrase: async () => passphrase,
          scryptParams: { N: 1024, r: 8, p: 1 },
        },
      );

      const inspected = await inspectExistingPairing({ sessionDir, sessionFile, env: {}, daemonSocketPath: "" });
      expect(inspected.paired).toBe(true);
      expect(inspected.session?.deviceId).toBe("dev_existing_1");

      let fetchCalls = 0;
      const errLines: string[] = [];
      await cmdConnect(["--url", "http://127.0.0.1:8787"], {
        sessionDir,
        sessionFile,
        env: {},
        daemonSocketPath: "",
        stderrWrite: (chunk) => errLines.push(chunk),
        confirmPrompt: async () => "n",
        fetchImpl: async () => {
          fetchCalls++;
          throw new Error("Should not call fetch when user cancels");
        },
      });

      expect(fetchCalls).toBe(0);
      const errText = errLines.join("");
      expect(errText).toContain("Device already paired");
      expect(errText).toContain("dev_existing_1");
      expect(errText).toContain("Cancelled");

      // Original credential stayed intact
      const stillLoaded = await loadSession({
        sessionDir,
        sessionFile,
        env: {},
        daemonSocketPath: "",
        promptPassphrase: async () => passphrase,
      });
      expect(stillLoaded.deviceToken).toBe("nooops_dev_old_token");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("proceeds with pairing workflow when user confirms re-pair, and blocks non-TTY without --force", async () => {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-connect-confirm-"));
    const sessionDir = path.join(tmp, "cfg");
    const sessionFile = path.join(sessionDir, "session.json");
    const passphrase = "correct-horse-battery";
    try {
      await saveNewPairing(
        {
          url: "http://127.0.0.1:8787",
          deviceId: "dev_old_2",
          deviceToken: "nooops_dev_old_2",
          scopes: ["acme/old"],
          activeScope: "acme/old",
          expiresAt: null,
        },
        {
          sessionDir,
          sessionFile,
          env: {},
          daemonSocketPath: "",
          forcePassphrase: true,
          promptPassphrase: async () => passphrase,
          scryptParams: { N: 1024, r: 8, p: 1 },
        },
      );

      await expect(
        cmdConnect(["--url", "http://127.0.0.1:8787"], {
          sessionDir,
          sessionFile,
          env: {},
          daemonSocketPath: "",
          stdinIsTTY: false,
          stderrWrite: () => {},
          fetchImpl: async () => {
            throw new Error("Should not call fetch in non-TTY without --force");
          },
        }),
      ).rejects.toThrow(/Device is already paired/);

      let stage = 0;
      const errLines: string[] = [];
      await cmdConnect(["--url", "http://127.0.0.1:8787", "--passphrase"], {
        sessionDir,
        sessionFile,
        env: {},
        daemonSocketPath: "",
        startIntervalMs: 0,
        stderrWrite: (chunk) => errLines.push(chunk),
        confirmPrompt: async () => "y",
        promptPassphrase: async () => passphrase,
        scryptParams: { N: 1024, r: 8, p: 1 },
        fetchImpl: async (input) => {
          const urlStr = String(input);
          if (urlStr.endsWith("/api/device/start")) {
            stage++;
            return new Response(
              JSON.stringify({
                user_code: "ABCD-EFGH",
                device_code: "dev_code_1",
                confirmation_phrase: "bright-cedar-river",
                verification_uri_complete: "http://127.0.0.1:8787/approve?code=ABCD-EFGH",
                interval: 0,
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          if (urlStr.endsWith("/api/device/poll")) {
            return new Response(
              JSON.stringify({
                status: "approved",
                device_id: "dev_new_2",
                device_token: "nooops_dev_new_2",
                scopes: ["acme/new"],
                expires_at: null,
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            );
          }
          throw new Error(`Unexpected URL: ${urlStr}`);
        },
      });

      expect(stage).toBe(1);
      const errText = errLines.join("");
      expect(errText).toContain("ABCD-EFGH");
      expect(errText).toContain("Device paired");
      const reloaded = await loadSession({
        sessionDir,
        sessionFile,
        env: {},
        daemonSocketPath: "",
        promptPassphrase: async () => passphrase,
      });
      expect(reloaded.deviceId).toBe("dev_new_2");
      expect(reloaded.deviceToken).toBe("nooops_dev_new_2");
    } finally {
      fs.rmSync(tmp, { recursive: true, force: true });
    }
  });

  it("formats panels and help cleanly with TTY color on and strips ANSI when non-TTY or NO_COLOR=1", () => {
    const plainHelp = formatHelpText({ isTTY: false });
    expect(plainHelp).toContain("NoOops CLI");
    expect(plainHelp).toContain("nooops connect [--force]");
    expect(plainHelp).not.toMatch(/\x1b\[/);

    const noColorTheme = createCliTheme({ isTTY: true }, { NO_COLOR: "1" });
    expect(noColorTheme.color).toBe(false);
    expect(formatPanel("Title", ["Line"], { theme: noColorTheme })).not.toMatch(/\x1b\[/);

    const ssh256Theme = createCliTheme({ isTTY: true }, { TERM: "xterm-256color" });
    expect(ssh256Theme.color).toBe(true);
    expect(ssh256Theme.trueColor).toBe(true);
    expect(formatPanel(ssh256Theme.green("Title"), ["Line"], { theme: ssh256Theme })).toMatch(/\x1b\[38;2;75;226;119m/);
    expect(renderMascotSideBySide(["NoOops"], ssh256Theme, 100)).toContain("38;2;70;219;117");
    expect(renderMascotSideBySide(["NoOops"], noColorTheme, 100)).toBe("NoOops");
    const wrapped = formatWrappedKeyValues(
      [["Token store", "very long protection description that should wrap cleanly inside narrow width"]],
      noColorTheme,
      44,
    );
    expect(wrapped.length).toBeGreaterThan(1);
    expect(wrapped.every((line) => line.length <= 44)).toBe(true);
  });

  it("keeps status text beside the mascot inside the narrowest side-by-side terminal", () => {
    const theme = createCliTheme({ isTTY: true }, { TERM: "xterm-256color" });
    const rows: Array<[string, string]> = [
      ["Version", "0.1.5"],
      ["Device ID", "d15960b9-0000-0000-0000-000000000000"],
      ["Token store", "nooopsd service (systemd-creds host key - full disk backups may include host key, user-isolated)"],
      ["Active scope", "a-very-long-organisation-name/and-an-equally-long-repository-name/production"],
    ];
    const right = formatWrappedKeyValues(rows, theme, HERO_TEXT_WIDTH);
    // Even if the terminal claims to be far wider than it is, no line may pass the minimum width.
    const hero = renderMascotSideBySide(["NoOops Device Status", ...right], theme, 200);
    const plain = hero.split("\n").map((line) => line.replace(/\x1b\[[0-9;]*m/g, ""));
    expect(Math.max(...plain.map((line) => line.length))).toBeLessThan(HERO_MIN_COLUMNS);
    expect(plain.some((line) => line.includes("Version:"))).toBe(true);
    expect(MASCOT_SIDE_WIDTH + HERO_TEXT_WIDTH).toBeLessThan(HERO_MIN_COLUMNS);
  });

  it("wraps one-line messages to the terminal without splitting links or commands", () => {
    const msg = "Trust file missing. Download https://nooops.dev/a/very/long/path/that/is/wider/than/the/terminal/root.json and run `nooops update --trust ./root.json` again.";
    for (const columns of [40, 60, 80, 120]) {
      const lines = wrapMessage(msg, { isTTY: true, columns }, { prefixWidth: 9 });
      expect(lines.join(" ").replace(/\s+/g, " ")).toBe(msg);
      // Every line fits, except a single unbreakable word that is longer than the terminal.
      for (const line of lines) {
        if (line.trim().includes(" ")) expect(line.length).toBeLessThan(columns);
      }
      expect(lines.some((line) => line.includes("https://nooops.dev/a/very/long/path/that/is/wider/than/the/terminal/root.json"))).toBe(true);
    }
    // Piped or redirected output is never reflowed.
    expect(wrapMessage(msg, { isTTY: false, columns: 40 })).toEqual([msg]);
    expect(wrapMessage("short", { isTTY: true, columns: 40 })).toEqual(["short"]);
  });

  it("wraps help rows inside the terminal at any width", () => {
    const name = "nooops disconnect [--local-only]";
    const desc = "Clear local session and revoke unless local-only";
    for (const cols of [40, 60, 72, 80, 90, 100, 140]) {
      const lines = formatHelpRow(name, desc, 46, cols).split("\n");
      expect(Math.max(...lines.map((l) => l.length))).toBeLessThan(cols);
      expect(lines.join(" ").replace(/\s+/g, " ")).toContain(desc);
    }
    expect(formatHelpRow(name, desc, 46, 140).split("\n")).toHaveLength(1);
  });

  it("puts the text under the mascot when it would not fit beside it", () => {
    const theme = createCliTheme({ isTTY: true }, { TERM: "xterm-256color" });
    const strip = (text: string) => text.split("\n").map((line) => line.replace(/\x1b\[[0-9;]*m/g, ""));
    const line = "API key vault & outbound credential proxy"; // 41 characters
    for (const cols of [64, 70, 79, 80, 100]) {
      const plain = strip(renderMascotSideBySide([line, "for AI and apps."], theme, cols));
      expect(Math.max(...plain.map((l) => l.length))).toBeLessThan(cols);
    }
    // Wide enough: still side by side (the text shares a row with the mascot).
    expect(strip(renderMascotSideBySide([line], theme, 100)).some((l) => l.includes(line) && l.length > line.length + 10)).toBe(true);
    // Too narrow: stacked (the text has a row to itself).
    expect(strip(renderMascotSideBySide([line], theme, 70))).toContain(line);
  });
});

it("requests one witness key and stops if a legacy server ignores the restriction", async () => {
  const sessionDir = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-witness-"));
  const keyId = "12345678-1234-1234-1234-123456789abc";
  try {
    await expect(cmdConnect(["--url", "http://127.0.0.1:8787", "--openface-key", keyId], {
      sessionDir,
      sessionFile: path.join(sessionDir, "session.json"),
      env: {},
      daemonSocketPath: "",
      fetchImpl: async (url, init) => {
        expect(String(url)).toContain("/api/device/start");
        expect(JSON.parse(String(init?.body)).signing_key_id).toBe(keyId);
        return Response.json({ user_code: "unused" });
      },
    })).rejects.toThrow(/single-key pairing/);
  } finally {
    fs.rmSync(sessionDir, { recursive: true, force: true });
  }
});

it("keeps the help overview short and separates witness commands", () => {
  const overview = formatHelpText({ isTTY: false }, "overview");
  expect(overview.split("\n").length).toBeLessThanOrEqual(10);
  expect(overview).toContain("nooops help <topic>");
  expect(overview).not.toContain("NOOOPS_DEVICE_TOKEN");
  const signing = formatHelpText({ isTTY: false }, "openface");
  expect(signing).toContain("nooops connect --openface-key ID");
  expect(signing).not.toContain("nooops ssh");
  const colorOverview = formatHelpText({ isTTY: true, columns: 100 }, "overview", { TERM: "xterm-256color" });
  expect(colorOverview).toContain("API key vault & outbound credential proxy");
  expect(colorOverview).toContain("nooops help <topic>");
});
