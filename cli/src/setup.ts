import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";

export type SetupAgentName = "claude-code" | "cursor" | "codex" | "opencode";
export type SetupAgent = SetupAgentName | "all";

export const INDIVIDUAL_SETUP_AGENTS: readonly SetupAgentName[] = [
  "claude-code",
  "cursor",
  "codex",
  "opencode",
];

export const SUPPORTED_SETUP_AGENTS: readonly SetupAgent[] = [
  ...INDIVIDUAL_SETUP_AGENTS,
  "all",
];

export const CODEX_MANAGED_BEGIN = "# BEGIN NOOOPS MANAGED";
export const CODEX_MANAGED_END = "# END NOOOPS MANAGED";
const SETUP_STATE_FILENAME = "setup-state.json";
const MCP_SERVER_NAME_RE = /^[A-Za-z0-9_-]+$/;
const FORBIDDEN_JSON_KEYS = new Set(["__proto__", "constructor", "prototype"]);

export const NOOOPS_CURSOR_RULE_MDC = `---
description: Use NoOops MCP tools for external API calls without reading raw API keys
globs:
alwaysApply: true
---

# NoOops Credential Broker

Never read \`.env\`, \`secrets.md\`, or ask the user for raw API keys.
Only perform actions the user requested. Do not print or share device tokens.

When calling external APIs (OpenAI, GitHub, Stripe, Resend, Cloudflare, or any vaulted service):
1. Check active scope and saved grants with \`nooops_status\`.
2. Switch repo/environment scope if needed with \`nooops_use\`.
3. Make API calls with \`nooops_call\`.
`;

export interface SetupAction {
  agent: SetupAgentName;
  filePath: string;
  kind: "skill" | "rule" | "mcp-json" | "mcp-toml";
  operation: "create" | "update";
  description: string;
}

export interface RunAgentSetupOptions {
  agent?: string;
  dryRun?: boolean;
  homeDir: string;
  configDir: string;
  skillMarkdown: string;
  command?: string;
  args?: string[];
  mcpServerName?: string;
}

export interface RunAgentSetupResult {
  agents: SetupAgentName[];
  actions: SetupAction[];
  written: string[];
  dryRun: boolean;
}

export interface PatchedJsonEntry {
  existedBefore: boolean;
  keyPath: string[];
  hadPrevious: boolean;
  previousValue?: unknown;
  hadParent?: boolean;
}

export interface PatchedTomlEntry {
  existedBefore: boolean;
}

export interface SetupStateManifest {
  version: 1;
  createdFiles: string[];
  patchedJson: Record<string, PatchedJsonEntry>;
  patchedToml: Record<string, PatchedTomlEntry>;
}

export interface RestoreAgentSetupResult {
  restoredFiles: string[];
  removedFiles: string[];
  skippedFiles: string[];
}

function validateMcpServerName(name: string): string {
  if (typeof name !== "string" || !MCP_SERVER_NAME_RE.test(name) || FORBIDDEN_JSON_KEYS.has(name)) {
    throw new Error(`Invalid MCP server name "${String(name)}". Expected /^[A-Za-z0-9_-]+$/.`);
  }
  return name;
}

function escapeRegExp(value: string): string {
  return value.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function escapeTomlString(value: string): string {
  return value
    .replace(/\\/g, "\\\\")
    .replace(/"/g, '\\"')
    .replace(/\x08/g, "\\b")
    .replace(/\f/g, "\\f")
    .replace(/\r/g, "\\r")
    .replace(/\n/g, "\\n")
    .replace(/\t/g, "\\t")
    .replace(/[\x00-\x1f\x7f]/g, (ch) => `\\u${ch.charCodeAt(0).toString(16).padStart(4, "0")}`);
}

function lstatOrNull(targetPath: string): fs.Stats | null {
  try {
    return fs.lstatSync(targetPath);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "ENOENT") {
      return null;
    }
    throw err;
  }
}

/**
 * Verifies that `rootDir` and every existing ancestor component between `rootDir` and `filePath`
 * is a real directory (not a symlink), and that `filePath` itself (if present) is a regular file
 * (not a symlink). When `createDirs` is true, creates missing intermediate directories safely.
 */
function ensureNonSymlinkParentDirs(filePath: string, rootDir: string, createDirs: boolean, dirMode?: number): void {
  const resolvedRoot = path.resolve(rootDir);
  const rootStat = lstatOrNull(resolvedRoot);
  if (rootStat) {
    if (rootStat.isSymbolicLink() || !rootStat.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory root path: ${resolvedRoot}`);
    }
  } else if (createDirs) {
    fs.mkdirSync(resolvedRoot, { recursive: true, ...(dirMode !== undefined ? { mode: dirMode } : {}) });
    const createdRootStat = lstatOrNull(resolvedRoot);
    if (!createdRootStat || createdRootStat.isSymbolicLink() || !createdRootStat.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory root path: ${resolvedRoot}`);
    }
  }

  const resolvedFile = path.resolve(filePath);
  const rel = path.relative(resolvedRoot, resolvedFile);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    throw new Error(`Target path "${filePath}" escapes root directory "${resolvedRoot}".`);
  }

  const parts = rel.split(path.sep);
  let cursor = resolvedRoot;
  for (let i = 0; i < parts.length - 1; i++) {
    cursor = path.join(cursor, parts[i]!);
    const st = lstatOrNull(cursor);
    if (st) {
      if (st.isSymbolicLink() || !st.isDirectory()) {
        throw new Error(`Refusing to write agent config inside symlinked or non-directory parent: ${cursor}`);
      }
    } else if (createDirs) {
      fs.mkdirSync(cursor, dirMode !== undefined ? { mode: dirMode } : undefined);
      const after = lstatOrNull(cursor);
      if (!after || after.isSymbolicLink() || !after.isDirectory()) {
        throw new Error(`Refusing to write agent config inside symlinked or non-directory parent: ${cursor}`);
      }
    }
  }

  const targetStat = lstatOrNull(resolvedFile);
  if (targetStat && (targetStat.isSymbolicLink() || !targetStat.isFile())) {
    throw new Error(`Refusing to overwrite symlink or non-regular file: ${filePath}`);
  }
}

function writeTextAtomic(filePath: string, content: string, mode?: number, rootDir?: string, dirMode?: number): void {
  if (rootDir !== undefined) {
    ensureNonSymlinkParentDirs(filePath, rootDir, true, dirMode);
  } else {
    const dir = path.dirname(filePath);
    const dirStat = lstatOrNull(dir);
    if (dirStat && (dirStat.isSymbolicLink() || !dirStat.isDirectory())) {
      throw new Error(`Refusing to write inside symlinked or non-directory parent: ${dir}`);
    }
    const existingStat = lstatOrNull(filePath);
    if (existingStat && (existingStat.isSymbolicLink() || !existingStat.isFile())) {
      throw new Error(`Refusing to overwrite symlink: ${filePath}`);
    }
    fs.mkdirSync(dir, { recursive: true, mode: dirMode ?? 0o700 });
  }
  let targetMode = mode;
  if (targetMode === undefined && fs.existsSync(filePath)) {
    try {
      targetMode = fs.lstatSync(filePath).mode & 0o777;
    } catch {
      /* leave undefined */
    }
  }
  if (targetMode === undefined) {
    targetMode = 0o600;
  }
  const tmp = `${filePath}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmp, content, { encoding: "utf8", mode: targetMode });
    fs.chmodSync(tmp, targetMode);
    fs.renameSync(tmp, filePath);
  } finally {
    if (fs.existsSync(tmp)) {
      fs.rmSync(tmp, { force: true });
    }
  }
}

function readManifest(configDir: string): SetupStateManifest {
  const manifestPath = path.join(configDir, SETUP_STATE_FILENAME);
  if (!fs.existsSync(manifestPath)) {
    return {
      version: 1,
      createdFiles: [],
      patchedJson: {},
      patchedToml: {},
    };
  }
  const parsed = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as Partial<SetupStateManifest>;
  return {
    version: 1,
    createdFiles: Array.isArray(parsed.createdFiles)
      ? parsed.createdFiles.filter((p): p is string => typeof p === "string")
      : [],
    patchedJson:
      parsed.patchedJson && typeof parsed.patchedJson === "object" && !Array.isArray(parsed.patchedJson)
        ? (parsed.patchedJson as Record<string, PatchedJsonEntry>)
        : {},
    patchedToml:
      parsed.patchedToml && typeof parsed.patchedToml === "object" && !Array.isArray(parsed.patchedToml)
        ? (parsed.patchedToml as Record<string, PatchedTomlEntry>)
        : {},
  };
}

function writeManifest(configDir: string, manifest: SetupStateManifest): void {
  const manifestPath = path.join(configDir, SETUP_STATE_FILENAME);
  writeTextAtomic(manifestPath, JSON.stringify(manifest, null, 2) + "\n", 0o600, configDir, 0o700);
}

function isPlainObject(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function readJsonObjectOrThrow(filePath: string): Record<string, unknown> {
  const raw = fs.readFileSync(filePath, "utf8");
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (err) {
    const detail = err instanceof Error ? err.message : String(err);
    throw new Error(`Refusing to modify malformed JSON config at ${filePath}: ${detail}`);
  }
  if (!isPlainObject(parsed)) {
    throw new Error(`Refusing to modify JSON config at ${filePath}: expected a top-level object.`);
  }
  return parsed;
}

function assertSafeKeyPath(keyPath: string[]): void {
  if (!Array.isArray(keyPath) || keyPath.length === 0) {
    throw new Error("Invalid empty JSON key path.");
  }
  for (const segment of keyPath) {
    if (typeof segment !== "string" || !segment || FORBIDDEN_JSON_KEYS.has(segment)) {
      throw new Error(`Forbidden JSON key path segment "${String(segment)}".`);
    }
  }
}

function setNestedJsonKey(
  root: Record<string, unknown>,
  keyPath: string[],
  value: unknown,
): void {
  assertSafeKeyPath(keyPath);
  let cursor: Record<string, unknown> = root;
  for (let i = 0; i < keyPath.length - 1; i++) {
    const segment = keyPath[i]!;
    const existing = Object.prototype.hasOwnProperty.call(cursor, segment) ? cursor[segment] : undefined;
    if (!isPlainObject(existing)) {
      cursor[segment] = {};
    }
    cursor = cursor[segment] as Record<string, unknown>;
  }
  cursor[keyPath[keyPath.length - 1]!] = value;
}

function inspectNestedJsonKey(
  root: Record<string, unknown>,
  keyPath: string[],
): { hadPrevious: boolean; previousValue?: unknown; hadParent: boolean } {
  assertSafeKeyPath(keyPath);
  let cursor: Record<string, unknown> = root;
  for (let i = 0; i < keyPath.length - 1; i++) {
    const segment = keyPath[i]!;
    if (!Object.prototype.hasOwnProperty.call(cursor, segment) || !isPlainObject(cursor[segment])) {
      return { hadPrevious: false, hadParent: false };
    }
    cursor = cursor[segment] as Record<string, unknown>;
  }
  const leaf = keyPath[keyPath.length - 1]!;
  if (Object.prototype.hasOwnProperty.call(cursor, leaf)) {
    return {
      hadPrevious: true,
      previousValue: cursor[leaf],
      hadParent: true,
    };
  }
  return { hadPrevious: false, hadParent: true };
}

function deleteNestedJsonKey(
  root: Record<string, unknown>,
  keyPath: string[],
  pruneEmptyParent: boolean,
): void {
  assertSafeKeyPath(keyPath);
  const parents: Array<{ obj: Record<string, unknown>; key: string }> = [];
  let cursor: Record<string, unknown> = root;
  for (let i = 0; i < keyPath.length - 1; i++) {
    const segment = keyPath[i]!;
    if (!Object.prototype.hasOwnProperty.call(cursor, segment)) {
      return;
    }
    const next = cursor[segment];
    if (!isPlainObject(next)) {
      return;
    }
    parents.push({ obj: cursor, key: segment });
    cursor = next;
  }
  const leaf = keyPath[keyPath.length - 1]!;
  if (Object.prototype.hasOwnProperty.call(cursor, leaf)) {
    delete cursor[leaf];
  }
  if (pruneEmptyParent) {
    for (let i = parents.length - 1; i >= 0; i--) {
      const { obj, key } = parents[i]!;
      const child = Object.prototype.hasOwnProperty.call(obj, key) ? obj[key] : undefined;
      if (isPlainObject(child) && Object.keys(child).length === 0) {
        delete obj[key];
      } else {
        break;
      }
    }
  }
}

export function detectInstalledAgents(homeDir: string): SetupAgentName[] {
  const detected: SetupAgentName[] = [];
  if (
    fs.existsSync(path.join(homeDir, ".claude")) ||
    fs.existsSync(path.join(homeDir, ".claude.json"))
  ) {
    detected.push("claude-code");
  }
  if (fs.existsSync(path.join(homeDir, ".cursor"))) {
    detected.push("cursor");
  }
  if (fs.existsSync(path.join(homeDir, ".codex"))) {
    detected.push("codex");
  }
  if (fs.existsSync(path.join(homeDir, ".config", "opencode"))) {
    detected.push("opencode");
  }
  return detected;
}

export function resolveSetupAgents(agent: string | undefined, homeDir: string): SetupAgentName[] {
  if (agent === undefined) {
    const detected = detectInstalledAgents(homeDir);
    return detected.length > 0 ? detected : ["claude-code"];
  }
  const normalized = agent.trim().toLowerCase();
  if (normalized === "all") {
    return [...INDIVIDUAL_SETUP_AGENTS];
  }
  if ((INDIVIDUAL_SETUP_AGENTS as readonly string[]).includes(normalized)) {
    return [normalized as SetupAgentName];
  }
  throw new Error(
    `Unknown agent "${agent}". Expected one of: ${SUPPORTED_SETUP_AGENTS.join(", ")}.`,
  );
}

export function upsertCodexConfigToml(
  existing: string,
  command: string,
  args: string[],
  mcpServerName = "nooops",
): string {
  const safeName = validateMcpServerName(mcpServerName);
  const block = [
    CODEX_MANAGED_BEGIN,
    `[mcp_servers.${safeName}]`,
    `command = "${escapeTomlString(command)}"`,
    `args = [${args.map((a) => `"${escapeTomlString(a)}"`).join(", ")}]`,
    CODEX_MANAGED_END,
  ].join("\n");

  const beginCount = (existing.match(new RegExp(`^[ \\t]*${escapeRegExp(CODEX_MANAGED_BEGIN)}[ \\t]*$`, "gm")) ?? []).length;
  const endCount = (existing.match(new RegExp(`^[ \\t]*${escapeRegExp(CODEX_MANAGED_END)}[ \\t]*$`, "gm")) ?? []).length;
  if (beginCount !== endCount || beginCount > 1) {
    throw new Error("Malformed Codex config: unbalanced NoOops managed markers.");
  }

  const managedRe = new RegExp(
    `^[ \\t]*${escapeRegExp(CODEX_MANAGED_BEGIN)}[\\s\\S]*?^[ \\t]*${escapeRegExp(CODEX_MANAGED_END)}[ \\t]*$`,
    "m",
  );
  if (managedRe.test(existing)) {
    return existing.replace(managedRe, () => block);
  }

  const sectionRe = new RegExp(
    `^[ \\t]*\\[mcp_servers\\.${escapeRegExp(safeName)}\\][ \\t]*(?:\\r?\\n[\\s\\S]*?(?=\\r?\\n[ \\t]*\\[|$)|$)`,
    "m",
  );
  if (sectionRe.test(existing)) {
    return existing.replace(sectionRe, () => block);
  }

  const trimmed = existing.trimEnd();
  return trimmed ? `${trimmed}\n\n${block}\n` : `${block}\n`;
}

export function removeCodexManagedBlock(existing: string): string {
  const managedBlockRe = new RegExp(
    `(?:\\r?\\n){0,2}^[ \\t]*${escapeRegExp(CODEX_MANAGED_BEGIN)}[\\s\\S]*?^[ \\t]*${escapeRegExp(CODEX_MANAGED_END)}[ \\t]*(?:\\r?\\n)?`,
    "m",
  );
  if (!managedBlockRe.test(existing)) {
    return existing;
  }
  const replaced = existing.replace(managedBlockRe, (match) => {
    const startsWithNewline = /^\r?\n/.test(match);
    const endsWithNewline = /\r?\n$/.test(match);
    if (startsWithNewline && endsWithNewline) {
      return "\n";
    }
    return "";
  });
  return replaced.replace(/^\r?\n+/, "");
}

interface PlannedWrite {
  action: SetupAction;
  writeType: "file" | "json" | "toml";
  content?: string;
  keyPath?: string[];
  jsonValue?: unknown;
  mcpServerName?: string;
}

export function runAgentSetup(opts: RunAgentSetupOptions): RunAgentSetupResult {
  const agents = resolveSetupAgents(opts.agent, opts.homeDir);
  const dryRun = Boolean(opts.dryRun);
  const command = opts.command ?? "nooops";
  const args = opts.args ?? ["mcp"];
  const mcpServerName = validateMcpServerName(opts.mcpServerName ?? "nooops");
  const planned: PlannedWrite[] = [];

  for (const agent of agents) {
    if (agent === "claude-code") {
      const claudeSkillPath = path.join(opts.homeDir, ".claude", "skills", "nooops", "SKILL.md");
      planned.push({
        action: {
          agent,
          filePath: claudeSkillPath,
          kind: "skill",
          operation: fs.existsSync(claudeSkillPath) ? "update" : "create",
          description: "Write NoOops skill for Claude Code",
        },
        writeType: "file",
        content: opts.skillMarkdown,
      });

      const universalSkillPath = path.join(opts.homeDir, ".agents", "skills", "nooops", "SKILL.md");
      planned.push({
        action: {
          agent,
          filePath: universalSkillPath,
          kind: "skill",
          operation: fs.existsSync(universalSkillPath) ? "update" : "create",
          description: "Write universal NoOops agent skill",
        },
        writeType: "file",
        content: opts.skillMarkdown,
      });

      const claudeCfgPath = path.join(opts.homeDir, ".claude.json");
      planned.push({
        action: {
          agent,
          filePath: claudeCfgPath,
          kind: "mcp-json",
          operation: fs.existsSync(claudeCfgPath) ? "update" : "create",
          description: `Set mcpServers.${mcpServerName} stdio entry`,
        },
        writeType: "json",
        keyPath: ["mcpServers", mcpServerName],
        jsonValue: { type: "stdio", command, args },
      });
    } else if (agent === "cursor") {
      const cursorMcpPath = path.join(opts.homeDir, ".cursor", "mcp.json");
      planned.push({
        action: {
          agent,
          filePath: cursorMcpPath,
          kind: "mcp-json",
          operation: fs.existsSync(cursorMcpPath) ? "update" : "create",
          description: `Set mcpServers.${mcpServerName} entry for Cursor`,
        },
        writeType: "json",
        keyPath: ["mcpServers", mcpServerName],
        jsonValue: { command, args },
      });

      const cursorRulePath = path.join(opts.homeDir, ".cursor", "rules", "nooops.mdc");
      planned.push({
        action: {
          agent,
          filePath: cursorRulePath,
          kind: "rule",
          operation: fs.existsSync(cursorRulePath) ? "update" : "create",
          description: "Write NoOops rule for Cursor",
        },
        writeType: "file",
        content: NOOOPS_CURSOR_RULE_MDC,
      });
    } else if (agent === "codex") {
      const codexSkillPath = path.join(opts.homeDir, ".codex", "skills", "nooops", "SKILL.md");
      planned.push({
        action: {
          agent,
          filePath: codexSkillPath,
          kind: "skill",
          operation: fs.existsSync(codexSkillPath) ? "update" : "create",
          description: "Write NoOops skill for Codex",
        },
        writeType: "file",
        content: opts.skillMarkdown,
      });

      const codexTomlPath = path.join(opts.homeDir, ".codex", "config.toml");
      planned.push({
        action: {
          agent,
          filePath: codexTomlPath,
          kind: "mcp-toml",
          operation: fs.existsSync(codexTomlPath) ? "update" : "create",
          description: `Upsert managed [mcp_servers.${mcpServerName}] block`,
        },
        writeType: "toml",
        mcpServerName,
      });
    } else if (agent === "opencode") {
      const opencodeCfgPath = path.join(opts.homeDir, ".config", "opencode", "opencode.json");
      planned.push({
        action: {
          agent,
          filePath: opencodeCfgPath,
          kind: "mcp-json",
          operation: fs.existsSync(opencodeCfgPath) ? "update" : "create",
          description: `Set mcp.${mcpServerName} local server entry for OpenCode`,
        },
        writeType: "json",
        keyPath: ["mcp", mcpServerName],
        jsonValue: { type: "local", command: [command, ...args], enabled: true },
      });
    }
  }

  const actions = planned.map((p) => p.action);
  if (dryRun) {
    return {
      agents,
      actions,
      written: [],
      dryRun: true,
    };
  }

  // Validate all target paths (rejecting symlinked parent directories or symlinked files)
  // and preload existing JSON files before touching any file or manifest.
  const preloadedJson = new Map<string, Record<string, unknown>>();
  for (const item of planned) {
    ensureNonSymlinkParentDirs(item.action.filePath, opts.homeDir, false);
    if (item.writeType === "json" && fs.existsSync(item.action.filePath)) {
      preloadedJson.set(item.action.filePath, readJsonObjectOrThrow(item.action.filePath));
    }
  }
  ensureNonSymlinkParentDirs(path.join(opts.configDir, SETUP_STATE_FILENAME), opts.configDir, false, 0o700);

  // Build and persist reversible manifest BEFORE writing/modifying any file.
  const manifest = readManifest(opts.configDir);
  const createdSet = new Set(manifest.createdFiles);
  for (const item of planned) {
    const filePath = item.action.filePath;
    if (item.writeType === "file") {
      if (!fs.existsSync(filePath) && !createdSet.has(filePath)) {
        createdSet.add(filePath);
        manifest.createdFiles.push(filePath);
      }
    } else if (item.writeType === "json") {
      if (!Object.prototype.hasOwnProperty.call(manifest.patchedJson, filePath)) {
        const existingObj = preloadedJson.get(filePath);
        const keyPath = item.keyPath!;
        if (existingObj) {
          const prev = inspectNestedJsonKey(existingObj, keyPath);
          manifest.patchedJson[filePath] = {
            existedBefore: true,
            keyPath: [...keyPath],
            hadPrevious: prev.hadPrevious,
            ...(prev.hadPrevious ? { previousValue: prev.previousValue } : {}),
            hadParent: prev.hadParent,
          };
        } else {
          manifest.patchedJson[filePath] = {
            existedBefore: false,
            keyPath: [...keyPath],
            hadPrevious: false,
            hadParent: false,
          };
        }
      }
    } else if (item.writeType === "toml") {
      if (!Object.prototype.hasOwnProperty.call(manifest.patchedToml, filePath)) {
        manifest.patchedToml[filePath] = {
          existedBefore: fs.existsSync(filePath),
        };
      }
    }
  }
  writeManifest(opts.configDir, manifest);

  const written: string[] = [];
  for (const item of planned) {
    const filePath = item.action.filePath;
    if (item.writeType === "file") {
      writeTextAtomic(filePath, item.content!, undefined, opts.homeDir);
      written.push(filePath);
    } else if (item.writeType === "json") {
      const obj = preloadedJson.get(filePath) ?? {};
      setNestedJsonKey(obj, item.keyPath!, item.jsonValue);
      preloadedJson.set(filePath, obj);
      writeTextAtomic(filePath, JSON.stringify(obj, null, 2) + "\n", undefined, opts.homeDir);
      written.push(filePath);
    } else if (item.writeType === "toml") {
      ensureNonSymlinkParentDirs(filePath, opts.homeDir, false);
      const prev = fs.existsSync(filePath) ? fs.readFileSync(filePath, "utf8") : "";
      const next = upsertCodexConfigToml(prev, command, args, item.mcpServerName);
      writeTextAtomic(filePath, next, undefined, opts.homeDir);
      written.push(filePath);
    }
  }

  return {
    agents,
    actions,
    written,
    dryRun: false,
  };
}

function isAllowedNonSymlinkTarget(
  filePath: string,
  allowedSet: Set<string>,
  resolvedHome: string,
): boolean {
  const resolved = path.resolve(filePath);
  if (!allowedSet.has(resolved)) {
    return false;
  }
  const rel = path.relative(resolvedHome, resolved);
  if (!rel || rel.startsWith("..") || path.isAbsolute(rel)) {
    return false;
  }
  const parts = rel.split(path.sep);
  let cursor = resolvedHome;
  for (let i = 0; i < parts.length; i++) {
    cursor = path.join(cursor, parts[i]!);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(cursor);
    } catch {
      return false;
    }
    if (st.isSymbolicLink()) {
      return false;
    }
    if (i < parts.length - 1) {
      if (!st.isDirectory()) return false;
    } else {
      if (!st.isFile()) return false;
    }
  }
  return true;
}

function isAllowedRestoreKeyPath(keyPath: unknown): keyPath is string[] {
  return (
    Array.isArray(keyPath) &&
    keyPath.length === 2 &&
    ((keyPath[0] === "mcpServers" && keyPath[1] === "nooops") ||
      (keyPath[0] === "mcp" && keyPath[1] === "nooops"))
  );
}

export function restoreAgentSetup(opts: { configDir: string; homeDir?: string }): RestoreAgentSetupResult {
  const manifestPath = path.join(opts.configDir, SETUP_STATE_FILENAME);
  const resolvedHome = path.resolve(opts.homeDir ?? os.homedir());
  const restoredFiles: string[] = [];
  const removedFiles: string[] = [];
  const skippedFiles: string[] = [];

  if (!fs.existsSync(manifestPath)) {
    return { restoredFiles, removedFiles, skippedFiles };
  }

  try {
    if (fs.lstatSync(manifestPath).isSymbolicLink()) {
      skippedFiles.push(manifestPath);
      return { restoredFiles, removedFiles, skippedFiles };
    }
  } catch {
    skippedFiles.push(manifestPath);
    return { restoredFiles, removedFiles, skippedFiles };
  }

  const allowedCreated = new Set([
    path.resolve(resolvedHome, ".claude", "skills", "nooops", "SKILL.md"),
    path.resolve(resolvedHome, ".agents", "skills", "nooops", "SKILL.md"),
    path.resolve(resolvedHome, ".cursor", "rules", "nooops.mdc"),
    path.resolve(resolvedHome, ".codex", "skills", "nooops", "SKILL.md"),
  ]);
  const allowedPatchedJson = new Set([
    path.resolve(resolvedHome, ".claude.json"),
    path.resolve(resolvedHome, ".cursor", "mcp.json"),
    path.resolve(resolvedHome, ".config", "opencode", "opencode.json"),
  ]);
  const allowedPatchedToml = new Set([
    path.resolve(resolvedHome, ".codex", "config.toml"),
  ]);

  let manifest: SetupStateManifest;
  try {
    manifest = readManifest(opts.configDir);
  } catch {
    skippedFiles.push(manifestPath);
    return { restoredFiles, removedFiles, skippedFiles };
  }

  for (const filePath of manifest.createdFiles) {
    if (!isAllowedNonSymlinkTarget(filePath, allowedCreated, resolvedHome)) {
      skippedFiles.push(filePath);
      continue;
    }
    const resolved = path.resolve(filePath);
    fs.unlinkSync(resolved);
    removedFiles.push(resolved);
  }

  for (const [filePath, entry] of Object.entries(manifest.patchedJson)) {
    if (
      !entry ||
      typeof entry !== "object" ||
      !isAllowedRestoreKeyPath(entry.keyPath) ||
      !isAllowedNonSymlinkTarget(filePath, allowedPatchedJson, resolvedHome)
    ) {
      skippedFiles.push(filePath);
      continue;
    }
    const resolved = path.resolve(filePath);
    let parsed: Record<string, unknown>;
    try {
      parsed = readJsonObjectOrThrow(resolved);
    } catch {
      skippedFiles.push(filePath);
      continue;
    }
    if (entry.hadPrevious) {
      setNestedJsonKey(parsed, entry.keyPath, entry.previousValue);
      writeTextAtomic(resolved, JSON.stringify(parsed, null, 2) + "\n");
      restoredFiles.push(resolved);
    } else {
      const shouldPruneParent = !entry.existedBefore || entry.hadParent === false;
      deleteNestedJsonKey(parsed, entry.keyPath, shouldPruneParent);
      if (!entry.existedBefore && Object.keys(parsed).length === 0) {
        fs.unlinkSync(resolved);
        removedFiles.push(resolved);
      } else {
        writeTextAtomic(resolved, JSON.stringify(parsed, null, 2) + "\n");
        restoredFiles.push(resolved);
      }
    }
  }

  for (const [filePath, entry] of Object.entries(manifest.patchedToml)) {
    if (
      !entry ||
      typeof entry !== "object" ||
      !isAllowedNonSymlinkTarget(filePath, allowedPatchedToml, resolvedHome)
    ) {
      skippedFiles.push(filePath);
      continue;
    }
    const resolved = path.resolve(filePath);
    const current = fs.readFileSync(resolved, "utf8");
    const cleaned = removeCodexManagedBlock(current);
    if (!entry.existedBefore && cleaned.trim() === "") {
      fs.unlinkSync(resolved);
      removedFiles.push(resolved);
    } else {
      writeTextAtomic(resolved, cleaned);
      restoredFiles.push(resolved);
    }
  }

  if (fs.existsSync(manifestPath)) {
    fs.unlinkSync(manifestPath);
  }

  return { restoredFiles, removedFiles, skippedFiles };
}
