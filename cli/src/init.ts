import * as fs from "node:fs";
import * as path from "node:path";
import { sanitizeSingleLineText } from "@nooops/shared";

export interface SecretFinding {
  file: string;
  line: number;
  keyName: string;
  maskedPreview: string;
  suggestedService: string;
}

const SCAN_FILES = [".env", ".env.local", ".env.development", ".env.production", "secrets.md"];

const KEY_PATTERNS: Array<{ service: string; regex: RegExp }> = [
  { service: "anthropic", regex: /\bsk-ant-[A-Za-z0-9_-]{16,}\b/ },
  { service: "openai", regex: /\bsk-(?:proj-)?[A-Za-z0-9_-]{20,}\b/ },
  { service: "stripe", regex: /\bsk_(?:live|test)_[A-Za-z0-9]{16,}\b/ },
  { service: "github", regex: /\b(?:ghp_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b/ },
  { service: "resend", regex: /\bre_[A-Za-z0-9_]{20,}\b/ },
  { service: "tavily", regex: /\btvly-[A-Za-z0-9_-]{16,}\b/ },
  { service: "slack", regex: /\bxox[bpa]-[A-Za-z0-9-]{16,}\b/ },
  { service: "gemini", regex: /\bAIza[0-9A-Za-z_-]{35}\b/ },
  { service: "aws", regex: /\bAKIA[0-9A-Z]{16}\b/ },
];

function maskValue(raw: string): string {
  if (raw.length <= 10) return `${raw.slice(0, 3)}…`;
  return `${raw.slice(0, 6)}…${raw.slice(-4)}`;
}

export function scanSecretFiles(rootDir: string): SecretFinding[] {
  const findings: SecretFinding[] = [];
  for (const rel of SCAN_FILES) {
    const full = path.join(rootDir, rel);
    let st: fs.Stats;
    try {
      st = fs.lstatSync(full);
    } catch {
      continue;
    }
    if (st.isSymbolicLink() || !st.isFile()) continue;
    const lines = fs.readFileSync(full, "utf8").split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      const line = lines[i]!;
      if (/^\s*#/.test(line)) continue;
      for (const { service, regex } of KEY_PATTERNS) {
        const match = line.match(regex);
        if (!match) continue;
        const eqIdx = line.indexOf("=");
        const rawKeyName =
          eqIdx > 0
            ? line.slice(0, eqIdx).replace(/^export\s+/, "").trim()
            : service.toUpperCase() + "_API_KEY";
        const keyName = sanitizeSingleLineText(rawKeyName).trim() || service.toUpperCase() + "_API_KEY";
        findings.push({
          file: rel,
          line: i + 1,
          keyName,
          maskedPreview: maskValue(match[0]),
          suggestedService: service,
        });
        break;
      }
    }
  }
  return findings;
}

const HOOK_MARKER = "# nooops-pre-commit";

const PRE_COMMIT_SNIPPET = `${HOOK_MARKER}
if git diff --cached -U0 --diff-filter=ACM | grep -E '^\\+.*(sk-proj-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{16,}|sk_live_[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|ghs_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,}|AIza[0-9A-Za-z_-]{35}|AKIA[0-9A-Z]{16})' >/dev/null 2>&1; then
  echo "" >&2
  echo "  [NoOops] Commit blocked: a staged change looks like an API key." >&2
  echo "  Review the match. Remove any real key from the commit and store it in your vault." >&2
  echo "  (Bypass once with: git commit --no-verify)" >&2
  echo "" >&2
  exit 1
fi
`;

function isUncOrNetworkPath(raw: string): boolean {
  return raw.startsWith("\\\\") || raw.startsWith("//") || /^\\\\\?\\unc\\/i.test(raw);
}

function isWithinDir(candidate: string, allowedParent: string): boolean {
  const rel = path.relative(allowedParent, candidate);
  return rel !== "" && !rel.startsWith("..") && !path.isAbsolute(rel);
}

function lstatSafe(target: string): fs.Stats | null {
  try {
    return fs.lstatSync(target);
  } catch {
    return null;
  }
}

function readSmallRegularFile(filePath: string, maxBytes = 65536): string | null {
  if (isUncOrNetworkPath(filePath)) return null;
  const st = lstatSafe(filePath);
  if (!st || st.isSymbolicLink() || !st.isFile() || st.size < 0 || st.size > maxBytes) {
    return null;
  }
  const openFlags =
    process.platform === "win32"
      ? fs.constants.O_RDONLY
      : fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0);
  let fd: number | null = null;
  try {
    fd = fs.openSync(filePath, openFlags);
    const fst = fs.fstatSync(fd);
    if (!fst.isFile() || fst.size < 0 || fst.size > maxBytes) return null;
    if (fst.size === 0) return "";
    const buf = Buffer.alloc(fst.size);
    let offset = 0;
    while (offset < fst.size) {
      const n = fs.readSync(fd, buf, offset, fst.size - offset, offset);
      if (n <= 0) break;
      offset += n;
    }
    return buf.subarray(0, offset).toString("utf8");
  } catch {
    return null;
  } finally {
    if (fd !== null) {
      try {
        fs.closeSync(fd);
      } catch {
        // ignore
      }
    }
  }
}

export interface ValidatedGitDirs {
  gitDir: string;
  commonDir: string;
}

/**
 * Safely resolves `.git` at `worktreeRoot` (either a `.git` directory or a `.git` pointer file).
 * If `.git` is a file pointer, it is accepted ONLY if:
 *   1. `gitdir` resolves strictly inside `worktreeRoot` (with any `commondir` also inside `worktreeRoot`), OR
 *   2. `gitdir` is `<commondir>/worktrees/<name>` AND `<gitdir>/gitdir` points back to this exact `<worktreeRoot>/.git` file.
 * This blocks malicious `.git` files pointing at sibling repositories (`../victim/.git`).
 */
export function resolveValidatedGitDirs(worktreeRoot: string): ValidatedGitDirs | null {
  if (!worktreeRoot || isUncOrNetworkPath(worktreeRoot)) return null;
  const resolvedRoot = path.resolve(worktreeRoot);
  if (isUncOrNetworkPath(resolvedRoot)) return null;
  const dotGit = path.join(resolvedRoot, ".git");
  const stat = lstatSafe(dotGit);
  if (!stat || stat.isSymbolicLink()) return null;

  if (stat.isDirectory()) {
    const commonDirFile = path.join(dotGit, "commondir");
    const commonFileStat = lstatSafe(commonDirFile);
    if (commonFileStat) {
      if (commonFileStat.isSymbolicLink() || !commonFileStat.isFile()) return null;
      const rawCommon = readSmallRegularFile(commonDirFile);
      if (rawCommon === null) return null;
      const trimmedCommon = rawCommon.trim();
      if (!trimmedCommon || isUncOrNetworkPath(trimmedCommon) || /[\r\n\0]/.test(trimmedCommon)) {
        return null;
      }
      const commonDir = path.resolve(dotGit, trimmedCommon);
      if (isUncOrNetworkPath(commonDir)) return null;
      let realRoot: string;
      let realCommon: string;
      try {
        realRoot = fs.realpathSync(resolvedRoot);
        const cs = lstatSafe(commonDir);
        if (!cs || cs.isSymbolicLink() || !cs.isDirectory()) return null;
        realCommon = fs.realpathSync(commonDir);
      } catch {
        return null;
      }
      if (realCommon !== path.join(realRoot, ".git") && !isWithinDir(realCommon, realRoot)) {
        return null;
      }
      return { gitDir: dotGit, commonDir };
    }
    return { gitDir: dotGit, commonDir: dotGit };
  }

  if (!stat.isFile()) return null;

  const rawDotGit = readSmallRegularFile(dotGit);
  if (!rawDotGit) return null;
  const m = /^gitdir:\s*(.+)$/im.exec(rawDotGit);
  if (!m) return null;
  const rawGitDir = m[1]!.trim();
  if (!rawGitDir || isUncOrNetworkPath(rawGitDir) || /[\r\n\0]/.test(rawGitDir)) {
    return null;
  }

  const gitDir = path.resolve(resolvedRoot, rawGitDir);
  if (isUncOrNetworkPath(gitDir)) return null;
  const gitDirStat = lstatSafe(gitDir);
  if (!gitDirStat || gitDirStat.isSymbolicLink() || !gitDirStat.isDirectory()) return null;

  let realRoot: string;
  let realDotGit: string;
  let realGitDir: string;
  try {
    realRoot = fs.realpathSync(resolvedRoot);
    realDotGit = fs.realpathSync(dotGit);
    realGitDir = fs.realpathSync(gitDir);
  } catch {
    return null;
  }

  // Case 1: gitdir is strictly inside this repository root (e.g. git submodule inside .git/modules/...)
  if (isWithinDir(realGitDir, realRoot)) {
    let commonDir = gitDir;
    const commonDirFile = path.join(gitDir, "commondir");
    const commonFileStat = lstatSafe(commonDirFile);
    if (commonFileStat) {
      if (commonFileStat.isSymbolicLink() || !commonFileStat.isFile()) return null;
      const rawCommon = readSmallRegularFile(commonDirFile);
      if (rawCommon === null) return null;
      const trimmedCommon = rawCommon.trim();
      if (!trimmedCommon || isUncOrNetworkPath(trimmedCommon) || /[\r\n\0]/.test(trimmedCommon)) {
        return null;
      }
      commonDir = path.resolve(gitDir, trimmedCommon);
      if (isUncOrNetworkPath(commonDir)) return null;
      const commonDirStat = lstatSafe(commonDir);
      if (!commonDirStat || commonDirStat.isSymbolicLink() || !commonDirStat.isDirectory()) return null;
      let realCommonDir: string;
      try {
        realCommonDir = fs.realpathSync(commonDir);
      } catch {
        return null;
      }
      if (!isWithinDir(realCommonDir, realRoot)) return null;
    }
    return { gitDir, commonDir };
  }

  // Case 2: Linked git worktree (`<commondir>/worktrees/<name>`) with bidirectional `<gitdir>/gitdir` proof.
  const commonDirFile = path.join(gitDir, "commondir");
  const rawCommon = readSmallRegularFile(commonDirFile);
  if (rawCommon === null) return null;
  const trimmedCommon = rawCommon.trim();
  if (!trimmedCommon || isUncOrNetworkPath(trimmedCommon) || /[\r\n\0]/.test(trimmedCommon)) {
    return null;
  }
  const commonDir = path.resolve(gitDir, trimmedCommon);
  if (isUncOrNetworkPath(commonDir)) return null;
  const commonDirStat = lstatSafe(commonDir);
  if (!commonDirStat || commonDirStat.isSymbolicLink() || !commonDirStat.isDirectory()) return null;

  let realCommonDir: string;
  try {
    realCommonDir = fs.realpathSync(commonDir);
  } catch {
    return null;
  }

  const worktreeName = path.basename(realGitDir);
  if (
    !worktreeName ||
    worktreeName === "." ||
    worktreeName === ".." ||
    path.dirname(realGitDir) !== path.join(realCommonDir, "worktrees")
  ) {
    return null;
  }

  const backPointerFile = path.join(gitDir, "gitdir");
  const rawBackPointer = readSmallRegularFile(backPointerFile);
  if (!rawBackPointer) return null;
  const trimmedBackPointer = rawBackPointer.trim();
  if (!trimmedBackPointer || isUncOrNetworkPath(trimmedBackPointer) || /[\r\n\0]/.test(trimmedBackPointer)) {
    return null;
  }
  const resolvedBackPointer = path.resolve(gitDir, trimmedBackPointer);
  const backPointerStat = lstatSafe(resolvedBackPointer);
  if (!backPointerStat || backPointerStat.isSymbolicLink() || !backPointerStat.isFile()) {
    return null;
  }
  let realBackPointer: string;
  try {
    realBackPointer = fs.realpathSync(resolvedBackPointer);
  } catch {
    return null;
  }
  if (realBackPointer !== realDotGit) {
    return null;
  }

  return { gitDir, commonDir };
}

function resolveGitHooksDir(rootDir: string): string | null {
  const dirs = resolveValidatedGitDirs(rootDir);
  if (!dirs) return null;

  const hooksDir = path.join(dirs.commonDir, "hooks");
  const hooksStat = lstatSafe(hooksDir);
  if (hooksStat && (hooksStat.isSymbolicLink() || !hooksStat.isDirectory())) {
    return null;
  }
  return hooksDir;
}

export function installPreCommitHook(rootDir: string): {
  status: "installed" | "already_installed" | "no_git";
  hookPath?: string;
} {
  const hooksDir = resolveGitHooksDir(rootDir);
  if (!hooksDir) return { status: "no_git" };
  fs.mkdirSync(hooksDir, { recursive: true });
  const hookPath = path.join(hooksDir, "pre-commit");
  const hookStat = lstatSafe(hookPath);
  if (hookStat) {
    if (hookStat.isSymbolicLink() || !hookStat.isFile()) {
      throw new Error(`Refusing to modify non-regular or symlinked pre-commit hook: ${hookPath}`);
    }
    const existing = fs.readFileSync(hookPath, "utf8");
    if (existing.includes(HOOK_MARKER)) {
      return { status: "already_installed", hookPath };
    }
    fs.writeFileSync(hookPath, `${existing.trimEnd()}\n\n${PRE_COMMIT_SNIPPET}`, { mode: 0o755 });
    fs.chmodSync(hookPath, 0o755);
    return { status: "installed", hookPath };
  }
  fs.writeFileSync(hookPath, `#!/bin/sh\n\n${PRE_COMMIT_SNIPPET}`, { mode: 0o755 });
  fs.chmodSync(hookPath, 0o755);
  return { status: "installed", hookPath };
}
