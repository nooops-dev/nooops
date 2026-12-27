import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  CODEX_MANAGED_BEGIN,
  CODEX_MANAGED_END,
  detectInstalledAgents,
  removeCodexManagedBlock,
  restoreAgentSetup,
  runAgentSetup,
  upsertCodexConfigToml,
} from "./setup.js";
import { NOOOPS_SKILL_MD, formatHelpText, formatProxyErrorMessage } from "./index.js";

function makeTempDirs(prefix = "nooops-agent-setup-"): {
  root: string;
  homeDir: string;
  configDir: string;
  cleanup: () => void;
} {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), prefix));
  const homeDir = path.join(root, "home");
  const configDir = path.join(root, "config");
  fs.mkdirSync(homeDir, { recursive: true });
  return {
    root,
    homeDir,
    configDir,
    cleanup: () => fs.rmSync(root, { recursive: true, force: true }),
  };
}

describe("cli: setup.ts multi-agent setup & reversible restore", () => {
  it("configures claude-code skills and .claude.json while preserving existing keys", () => {
    const { homeDir, configDir, cleanup } = makeTempDirs();
    try {
      const claudeCfg = path.join(homeDir, ".claude.json");
      const original = {
        theme: "dark",
        mcpServers: {
          other: { type: "stdio", command: "other-mcp", args: [] },
        },
      };
      fs.writeFileSync(claudeCfg, JSON.stringify(original, null, 2) + "\n", "utf8");

      const res = runAgentSetup({
        agent: "claude-code",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
        command: "nooops",
        args: ["mcp"],
      });

      expect(res.dryRun).toBe(false);
      expect(res.agents).toEqual(["claude-code"]);

      const claudeSkill = path.join(homeDir, ".claude", "skills", "nooops", "SKILL.md");
      const agentsSkill = path.join(homeDir, ".agents", "skills", "nooops", "SKILL.md");
      expect(fs.readFileSync(claudeSkill, "utf8")).toBe(NOOOPS_SKILL_MD);
      expect(fs.readFileSync(agentsSkill, "utf8")).toBe(NOOOPS_SKILL_MD);

      const parsed = JSON.parse(fs.readFileSync(claudeCfg, "utf8"));
      expect(parsed.theme).toBe("dark");
      expect(parsed.mcpServers.other).toEqual(original.mcpServers.other);
      expect(parsed.mcpServers.nooops).toEqual({
        type: "stdio",
        command: "nooops",
        args: ["mcp"],
      });

      const manifestPath = path.join(configDir, "setup-state.json");
      expect(fs.existsSync(manifestPath)).toBe(true);
      if (process.platform !== "win32") {
        expect(fs.statSync(manifestPath).mode & 0o777).toBe(0o600);
      }

      const restored = restoreAgentSetup({ configDir, homeDir });
      expect(restored.removedFiles).toContain(claudeSkill);
      expect(restored.removedFiles).toContain(agentsSkill);
      expect(restored.restoredFiles).toContain(claudeCfg);
      expect(fs.existsSync(claudeSkill)).toBe(false);
      expect(fs.existsSync(agentsSkill)).toBe(false);
      expect(JSON.parse(fs.readFileSync(claudeCfg, "utf8"))).toEqual(original);
      expect(fs.existsSync(manifestPath)).toBe(false);
    } finally {
      cleanup();
    }
  });

  it("configures cursor mcp.json and rule file and removes brand-new files on restore", () => {
    const { homeDir, configDir, cleanup } = makeTempDirs();
    try {
      const res = runAgentSetup({
        agent: "cursor",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
        command: "/usr/local/bin/nooops",
        args: ["mcp"],
      });
      expect(res.agents).toEqual(["cursor"]);

      const mcpPath = path.join(homeDir, ".cursor", "mcp.json");
      const rulePath = path.join(homeDir, ".cursor", "rules", "nooops.mdc");
      expect(JSON.parse(fs.readFileSync(mcpPath, "utf8"))).toEqual({
        mcpServers: {
          nooops: { command: "/usr/local/bin/nooops", args: ["mcp"] },
        },
      });
      expect(fs.readFileSync(rulePath, "utf8")).toContain("nooops_call");

      const restored = restoreAgentSetup({ configDir, homeDir });
      expect(restored.removedFiles).toContain(mcpPath);
      expect(restored.removedFiles).toContain(rulePath);
      expect(fs.existsSync(mcpPath)).toBe(false);
      expect(fs.existsSync(rulePath)).toBe(false);
    } finally {
      cleanup();
    }
  });

  it("configures codex with managed TOML markers idempotently and restores original TOML", () => {
    const { homeDir, configDir, cleanup } = makeTempDirs();
    try {
      const codexDir = path.join(homeDir, ".codex");
      fs.mkdirSync(codexDir, { recursive: true });
      const tomlPath = path.join(codexDir, "config.toml");
      const originalToml = 'model = "gpt-5"\n\n[mcp_servers.other]\ncommand = "other"\nargs = []\n';
      fs.writeFileSync(tomlPath, originalToml, "utf8");

      runAgentSetup({
        agent: "codex",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
        command: "node",
        args: ["/opt/nooops/cli.mjs", "mcp"],
      });

      const firstToml = fs.readFileSync(tomlPath, "utf8");
      expect(firstToml).toContain(CODEX_MANAGED_BEGIN);
      expect(firstToml).toContain(CODEX_MANAGED_END);
      expect(firstToml).toContain('model = "gpt-5"');
      expect(firstToml).toContain("[mcp_servers.other]");
      expect(firstToml).toContain("[mcp_servers.nooops]");

      // Idempotent re-run updates managed block in place without duplicating.
      runAgentSetup({
        agent: "codex",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
        command: "nooops",
        args: ["mcp"],
      });
      const secondToml = fs.readFileSync(tomlPath, "utf8");
      expect(secondToml.match(/# BEGIN NOOOPS MANAGED/g)?.length).toBe(1);
      expect(secondToml.match(/\[mcp_servers\.nooops\]/g)?.length).toBe(1);
      expect(secondToml).toContain('command = "nooops"');

      // Also verify direct upsert replaces an older unmarked section cleanly.
      const upgraded = upsertCodexConfigToml(
        'model = "gpt-5"\n\n[mcp_servers.nooops]\ncommand = "old"\nargs = ["mcp"]\n\n[other]\nfoo = 1\n',
        "nooops",
        ["mcp"],
      );
      expect(upgraded.match(/\[mcp_servers\.nooops\]/g)?.length).toBe(1);
      expect(upgraded).toContain("[other]\nfoo = 1");
      expect(removeCodexManagedBlock(upgraded)).toContain("[other]\nfoo = 1");

      const restored = restoreAgentSetup({ configDir, homeDir });
      expect(restored.restoredFiles).toContain(tomlPath);
      const afterToml = fs.readFileSync(tomlPath, "utf8");
      expect(afterToml).not.toContain(CODEX_MANAGED_BEGIN);
      expect(afterToml).not.toContain("[mcp_servers.nooops]");
      expect(afterToml).toContain('model = "gpt-5"');
      expect(afterToml).toContain("[mcp_servers.other]");
    } finally {
      cleanup();
    }
  });

  it("configures opencode.json preserving existing keys and restores previous nooops entry", () => {
    const { homeDir, configDir, cleanup } = makeTempDirs();
    try {
      const ocDir = path.join(homeDir, ".config", "opencode");
      fs.mkdirSync(ocDir, { recursive: true });
      const ocPath = path.join(ocDir, "opencode.json");
      const prevEntry = { type: "local", command: ["custom-nooops", "mcp"], enabled: false };
      const original = {
        model: "test-model",
        mcp: {
          nooops: prevEntry,
          docs: { type: "local", command: ["docs-mcp"], enabled: true },
        },
      };
      fs.writeFileSync(ocPath, JSON.stringify(original, null, 2) + "\n", "utf8");

      runAgentSetup({
        agent: "opencode",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
        command: "nooops",
        args: ["mcp"],
      });

      // Re-run must NOT overwrite manifest's previousValue with our own entry.
      runAgentSetup({
        agent: "opencode",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
        command: "/bin/nooops",
        args: ["mcp"],
      });

      const patched = JSON.parse(fs.readFileSync(ocPath, "utf8"));
      expect(patched.model).toBe("test-model");
      expect(patched.mcp.docs).toEqual(original.mcp.docs);
      expect(patched.mcp.nooops).toEqual({
        type: "local",
        command: ["/bin/nooops", "mcp"],
        enabled: true,
      });

      restoreAgentSetup({ configDir, homeDir });
      expect(JSON.parse(fs.readFileSync(ocPath, "utf8"))).toEqual(original);
    } finally {
      cleanup();
    }
  });

  it("supports agent=all, preserves manifest entries across incremental setup runs, and restores all", () => {
    const { homeDir, configDir, cleanup } = makeTempDirs();
    try {
      // Incremental run: cursor first, then all.
      runAgentSetup({
        agent: "cursor",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
      });
      const resAll = runAgentSetup({
        agent: "all",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
      });
      expect(resAll.agents).toEqual(["claude-code", "cursor", "codex", "opencode"]);

      const manifest = JSON.parse(
        fs.readFileSync(path.join(configDir, "setup-state.json"), "utf8"),
      );
      expect(manifest.patchedJson[path.join(homeDir, ".cursor", "mcp.json")].existedBefore).toBe(false);
      expect(manifest.patchedJson[path.join(homeDir, ".claude.json")].existedBefore).toBe(false);
      expect(manifest.patchedJson[path.join(homeDir, ".config", "opencode", "opencode.json")].existedBefore).toBe(false);
      expect(manifest.patchedToml[path.join(homeDir, ".codex", "config.toml")].existedBefore).toBe(false);

      restoreAgentSetup({ configDir, homeDir });
      expect(fs.existsSync(path.join(homeDir, ".claude.json"))).toBe(false);
      expect(fs.existsSync(path.join(homeDir, ".cursor", "mcp.json"))).toBe(false);
      expect(fs.existsSync(path.join(homeDir, ".cursor", "rules", "nooops.mdc"))).toBe(false);
      expect(fs.existsSync(path.join(homeDir, ".codex", "config.toml"))).toBe(false);
      expect(fs.existsSync(path.join(homeDir, ".codex", "skills", "nooops", "SKILL.md"))).toBe(false);
      expect(fs.existsSync(path.join(homeDir, ".config", "opencode", "opencode.json"))).toBe(false);
      expect(fs.existsSync(path.join(homeDir, ".claude", "skills", "nooops", "SKILL.md"))).toBe(false);
      expect(fs.existsSync(path.join(homeDir, ".agents", "skills", "nooops", "SKILL.md"))).toBe(false);
    } finally {
      cleanup();
    }
  });

  it("auto-detects installed agents, defaults to claude-code, honors dryRun with zero writes, and rejects unknown agents", () => {
    const { homeDir, configDir, cleanup } = makeTempDirs();
    try {
      expect(detectInstalledAgents(homeDir)).toEqual([]);

      const dryEmpty = runAgentSetup({
        dryRun: true,
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
      });
      expect(dryEmpty.dryRun).toBe(true);
      expect(dryEmpty.agents).toEqual(["claude-code"]);
      expect(dryEmpty.written).toEqual([]);
      expect(dryEmpty.actions.length).toBeGreaterThan(0);
      expect(fs.existsSync(configDir)).toBe(false);
      expect(fs.existsSync(path.join(homeDir, ".claude.json"))).toBe(false);

      fs.mkdirSync(path.join(homeDir, ".cursor"), { recursive: true });
      fs.mkdirSync(path.join(homeDir, ".config", "opencode"), { recursive: true });
      expect(detectInstalledAgents(homeDir)).toEqual(["cursor", "opencode"]);

      const dryDetected = runAgentSetup({
        dryRun: true,
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
      });
      expect(dryDetected.agents).toEqual(["cursor", "opencode"]);
      expect(fs.existsSync(configDir)).toBe(false);

      expect(() =>
        runAgentSetup({
          agent: "unknown-editor",
          homeDir,
          configDir,
          skillMarkdown: NOOOPS_SKILL_MD,
        }),
      ).toThrow(/Unknown agent "unknown-editor"/);
    } finally {
      cleanup();
    }
  });

  it("removes empty mcpServers container added to pre-existing JSON without mcpServers", () => {
    const { homeDir, configDir, cleanup } = makeTempDirs();
    try {
      const claudeCfg = path.join(homeDir, ".claude.json");
      fs.writeFileSync(claudeCfg, JSON.stringify({ theme: "dark" }, null, 2) + "\n", "utf8");

      runAgentSetup({
        agent: "claude-code",
        homeDir,
        configDir,
        skillMarkdown: NOOOPS_SKILL_MD,
      });

      restoreAgentSetup({ configDir, homeDir });
      expect(JSON.parse(fs.readFileSync(claudeCfg, "utf8"))).toEqual({ theme: "dark" });
    } finally {
      cleanup();
    }
  });

  it("blocks tampered setup-state.json out-of-allowlist paths, symlinks, forbidden keyPaths, and invalid mcpServerName", () => {
    const { root, homeDir, configDir, cleanup } = makeTempDirs();
    try {
      const victimFile = path.join(root, "important.txt");
      fs.writeFileSync(victimFile, "do-not-delete", "utf8");

      const claudeCfg = path.join(homeDir, ".claude.json");
      fs.writeFileSync(claudeCfg, JSON.stringify({ safe: true }, null, 2) + "\n", "utf8");

      const skillDir = path.join(homeDir, ".claude", "skills", "nooops");
      fs.mkdirSync(skillDir, { recursive: true });
      const symlinkSkill = path.join(skillDir, "SKILL.md");
      fs.symlinkSync(victimFile, symlinkSkill);

      fs.mkdirSync(configDir, { recursive: true });
      fs.writeFileSync(
        path.join(configDir, "setup-state.json"),
        JSON.stringify({
          version: 1,
          createdFiles: [victimFile, symlinkSkill],
          patchedJson: {
            [claudeCfg]: {
              existedBefore: true,
              keyPath: ["__proto__", "polluted"],
              hadPrevious: true,
              previousValue: "yes",
            },
            [victimFile]: {
              existedBefore: false,
              keyPath: ["mcpServers", "nooops"],
              hadPrevious: false,
            },
          },
          patchedToml: {
            [victimFile]: { existedBefore: false },
          },
        }),
        "utf8",
      );

      const restored = restoreAgentSetup({ configDir, homeDir });
      expect(restored.removedFiles).toEqual([]);
      expect(restored.restoredFiles).toEqual([]);
      expect(restored.skippedFiles).toContain(victimFile);
      expect(restored.skippedFiles).toContain(symlinkSkill);
      expect(restored.skippedFiles).toContain(claudeCfg);
      expect(fs.readFileSync(victimFile, "utf8")).toBe("do-not-delete");
      expect(({} as Record<string, unknown>).polluted).toBeUndefined();

      expect(() =>
        runAgentSetup({
          agent: "codex",
          homeDir,
          configDir,
          skillMarkdown: NOOOPS_SKILL_MD,
          mcpServerName: "bad]\n[evil",
        }),
      ).toThrow(/Invalid MCP server name/);
      expect(() => upsertCodexConfigToml("", "cmd", [], "__proto__")).toThrow(/Invalid MCP server name/);

      // Rejects symlinked parent directory before writing any agent config (M25)
      const outsideDir = path.join(root, "outside-cursor");
      fs.mkdirSync(outsideDir, { recursive: true });
      fs.symlinkSync(outsideDir, path.join(homeDir, ".cursor"));
      expect(() =>
        runAgentSetup({
          agent: "cursor",
          homeDir,
          configDir,
          skillMarkdown: NOOOPS_SKILL_MD,
        }),
      ).toThrow(/symlinked or non-directory parent/);
      expect(fs.existsSync(path.join(outsideDir, "mcp.json"))).toBe(false);
    } finally {
      cleanup();
    }
  });
});

describe("cli: formatProxyErrorMessage & help output", () => {
  it("extracts messages from nooops_blocked, nooops_approval, and legacy string error bodies", () => {
    expect(
      formatProxyErrorMessage(
        JSON.stringify({
          error: { type: "nooops_blocked", code: "method_denied", message: "POST is blocked by policy." },
        }),
      ),
    ).toBe("POST is blocked by policy.");

    expect(
      formatProxyErrorMessage(
        JSON.stringify({
          error: { type: "nooops_approval", status: "pending", message: "Approval required before proceeding." },
        }),
      ),
    ).toBe("Approval required before proceeding.");

    expect(formatProxyErrorMessage(JSON.stringify({ error: "Invalid device token" }))).toBe(
      "Invalid device token",
    );

    expect(formatProxyErrorMessage("not json")).toBeNull();
    expect(formatProxyErrorMessage(JSON.stringify({ ok: true }))).toBeNull();
  });

  it("documents setup flags and disconnect --keep-agent-config in help text", () => {
    const help = formatHelpText({ isTTY: false });
    expect(help).toContain("nooops setup [--agent claude-code|cursor|codex|opencode|all] [--dry-run]");
    expect(help).toContain("--keep-agent-config");
  });
});
