import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import * as readline from "node:readline/promises";
import { spawnSync, type SpawnSyncReturns } from "node:child_process";
import {
  isValidLinuxUser,
  isValidSshHostname,
  isValidSshHostSlug,
  isValidSshPort,
  parseOpenSshPublicKey,
  sanitizeSingleLineText,
  sshHostInstallScript,
  sshHostWindowsInstallScript,
  sshPublicKeyFingerprint,
  type SshKnockPollResponse,
  type SshKnockStartResponse,
} from "@nooops/shared";
import { loadTokenFromEnv, normalizeTrustedServerUrl } from "./keychain.js";
import { createCliTheme, formatKeyValues, formatPanel } from "./ui.js";

const DEFAULT_CLOUD_URL = "https://app.nooops.dev";
const NOOOPS_SSH_KEY_BASENAME = "nooops_ed25519";
const HOST_TOKEN_RE = /^nooops_host_[A-Za-z0-9_-]{16,128}$/;
const SSH_HOST_CHILD_ENV_ALLOWLIST = [
  "PATH",
  "HOME",
  "USER",
  "LOGNAME",
  "SUDO_USER",
  "TERM",
  "LANG",
  "LC_ALL",
  "SystemRoot",
  "SystemDrive",
  "ProgramData",
  "ProgramFiles",
  "COMPUTERNAME",
  "USERNAME",
  "USERPROFILE",
  "TEMP",
  "TMP",
  "PATHEXT",
  "WINDIR",
  "ComSpec",
] as const;

export function stripControlChars(value: unknown): string {
  if (typeof value !== "string") return "";
  return sanitizeSingleLineText(value).trim();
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

function ensureSafeSshDir(sshDir: string): void {
  const existing = lstatOrNull(sshDir);
  if (existing) {
    if (existing.isSymbolicLink() || !existing.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory SSH path: ${sshDir}`);
    }
  } else {
    fs.mkdirSync(sshDir, { recursive: true, mode: 0o700 });
    const created = lstatOrNull(sshDir);
    if (!created || created.isSymbolicLink() || !created.isDirectory()) {
      throw new Error(`Refusing to use symlinked or non-directory SSH path: ${sshDir}`);
    }
  }
  try {
    fs.chmodSync(sshDir, 0o700);
  } catch {
    // Windows ignores POSIX chmod
  }
}

function readSshFileIfRegular(filePath: string): string | null {
  const st = lstatOrNull(filePath);
  if (!st) return null;
  if (st.isSymbolicLink() || !st.isFile()) {
    throw new Error(`Refusing to read symlinked or non-regular SSH file: ${filePath}`);
  }
  return fs.readFileSync(filePath, "utf8");
}

function writeSshFileAtomic(filePath: string, content: string, mode = 0o600): void {
  const dir = path.dirname(filePath);
  ensureSafeSshDir(dir);
  const st = lstatOrNull(filePath);
  if (st && (st.isSymbolicLink() || !st.isFile())) {
    throw new Error(`Refusing to overwrite symlinked or non-regular SSH file: ${filePath}`);
  }
  const tmpPath = path.join(
    dir,
    `.${path.basename(filePath)}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`,
  );
  try {
    fs.writeFileSync(tmpPath, content, { encoding: "utf8", mode });
    try {
      fs.chmodSync(tmpPath, mode);
    } catch {
      // Windows ignores POSIX chmod
    }
    fs.renameSync(tmpPath, filePath);
  } finally {
    if (fs.existsSync(tmpPath)) {
      fs.rmSync(tmpPath, { force: true });
    }
  }
}

export interface SshGuardrailResult {
  blocked?: string;
  warnings: string[];
}

export function detectSshGuardrails(opts?: {
  env?: NodeJS.ProcessEnv;
  uid?: number | null;
  platform?: NodeJS.Platform;
}): SshGuardrailResult {
  const env = opts?.env ?? process.env;
  const platform = opts?.platform ?? process.platform;
  const uid =
    opts?.uid !== undefined
      ? opts.uid
      : typeof process.getuid === "function"
        ? process.getuid()
        : null;

  const warnings: string[] = [];
  if (platform !== "win32" && (uid === 0 || Boolean(env.SUDO_USER))) {
    return {
      blocked:
        "Refusing to run `nooops ssh knock` as root or under sudo. Run as your normal user so keys are stored in your own ~/.ssh directory.",
      warnings,
    };
  }

  if (env.WSL_DISTRO_NAME) {
    warnings.push(
      `WSL detected (${env.WSL_DISTRO_NAME}): keys and ~/.ssh/config will be written inside WSL, not Windows PowerShell (~\\.ssh). If you connect from Windows PowerShell or VS Code on Windows, run this command in PowerShell instead.`,
    );
  }

  return { warnings };
}

export interface EnsureKeyResult {
  privateKeyPath: string;
  publicKeyPath: string;
  publicKey: string;
  fingerprint: string;
  created: boolean;
}

export type SpawnSyncFn = (
  command: string,
  args: readonly string[],
  options: { encoding: "utf8"; stdio: ["ignore", "pipe", "pipe"] },
) => SpawnSyncReturns<string>;

export async function ensureEd25519Key(
  sshDir: string,
  opts?: {
    hostname?: string;
    spawnSyncImpl?: SpawnSyncFn;
  },
): Promise<EnsureKeyResult> {
  ensureSafeSshDir(sshDir);

  const privateKeyPath = path.join(sshDir, NOOOPS_SSH_KEY_BASENAME);
  const publicKeyPath = path.join(sshDir, `${NOOOPS_SSH_KEY_BASENAME}.pub`);
  const privStat = lstatOrNull(privateKeyPath);
  const pubStat = lstatOrNull(publicKeyPath);
  if (privStat && (privStat.isSymbolicLink() || !privStat.isFile())) {
    throw new Error(`Refusing to use symlinked or non-regular SSH private key: ${privateKeyPath}`);
  }
  if (pubStat && (pubStat.isSymbolicLink() || !pubStat.isFile())) {
    throw new Error(`Refusing to use symlinked or non-regular SSH public key: ${publicKeyPath}`);
  }
  const hasPrivate = privStat !== null;
  const hasPublic = pubStat !== null;
  let created = false;

  if (hasPrivate && !hasPublic) {
    throw new Error(
      `Found private key at ${privateKeyPath} without matching public key ${publicKeyPath}. Restore the .pub file (for example: ssh-keygen -y -f "${privateKeyPath}" > "${publicKeyPath}") or move the key aside before running \`nooops ssh knock\`.`,
    );
  }
  if (!hasPrivate && hasPublic) {
    throw new Error(
      `Found public key at ${publicKeyPath} without matching private key ${privateKeyPath}. Restore the private key or remove the orphaned .pub file before running \`nooops ssh knock\`.`,
    );
  }

  if (!hasPrivate && !hasPublic) {
    const runSpawn: SpawnSyncFn = opts?.spawnSyncImpl ?? (spawnSync as unknown as SpawnSyncFn);
    const hostLabel = (opts?.hostname ?? os.hostname()).replace(/[^A-Za-z0-9._-]/g, "_") || "device";
    const res = runSpawn(
      "ssh-keygen",
      ["-t", "ed25519", "-N", "", "-C", `nooops@${hostLabel}`, "-f", privateKeyPath],
      { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
    );
    if (res.error || res.status !== 0) {
      const detail = res.error?.message || (res.stderr || res.stdout || "").trim() || `exit ${res.status}`;
      throw new Error(`Failed to generate SSH key with ssh-keygen (${detail}). Ensure OpenSSH client is installed.`);
    }
    created = true;
  }

  const rawPub = fs.readFileSync(publicKeyPath, "utf8").trim();
  const parsed = parseOpenSshPublicKey(rawPub);
  if (!parsed) {
    throw new Error(`Existing public key at ${publicKeyPath} is not a valid OpenSSH public key.`);
  }
  const fingerprint = await sshPublicKeyFingerprint(parsed.keyBase64);
  return {
    privateKeyPath,
    publicKeyPath,
    publicKey: parsed.normalized,
    fingerprint,
    created,
  };
}

export function formatKnownHostsTarget(hostname: string, port: number): string {
  if (!isValidSshPort(port)) {
    throw new Error(`Invalid SSH port "${String(port)}".`);
  }
  return port === 22 ? hostname : `[${hostname}]:${port}`;
}

export function upsertKnownHost(
  knownHostsPath: string,
  hostname: string,
  port: number,
  hostPubkey: string,
  slug?: string,
): { updated: boolean; rotated: boolean; conflict: boolean; target: string; path: string } {
  if (!isValidSshHostname(hostname)) {
    throw new Error(`Invalid SSH hostname "${hostname}".`);
  }
  if (!isValidSshPort(port)) {
    throw new Error(`Invalid SSH port "${String(port)}".`);
  }
  const parsed = parseOpenSshPublicKey(hostPubkey);
  if (!parsed) {
    throw new Error("Server returned an invalid SSH host public key.");
  }

  const dir = path.dirname(knownHostsPath);
  ensureSafeSshDir(dir);

  const target = formatKnownHostsTarget(hostname.trim(), port);
  const marker = slug && isValidSshHostSlug(slug) ? ` # nooops-managed:${slug}` : " # nooops-managed";
  const entryCore = `${target} ${parsed.normalized}`;
  const entry = `${entryCore}${marker}`;

  const rawExisting = readSshFileIfRegular(knownHostsPath);
  const existing = rawExisting !== null ? rawExisting.split(/\r?\n/) : [];

  // Never silently overwrite an existing unmanaged host key in ~/.ssh/known_hosts.
  const unmanagedConflict = existing.some((line) => {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.includes("# nooops-managed")) return false;
    const parts = trimmed.split(/\s+/);
    if (parts.length < 3 || parts[0] !== target || parts[1] !== parsed.type) return false;
    return `${parts[0]} ${parts[1]} ${parts[2]}` !== entryCore;
  });
  if (unmanagedConflict) {
    const isolatedPath = path.join(dir, "nooops_known_hosts");
    const isoRes = upsertKnownHost(isolatedPath, hostname, port, hostPubkey, slug);
    return { ...isoRes, conflict: true, path: isolatedPath };
  }

  let rotated = false;
  const filtered = existing.filter((line) => {
    const trimmed = line.trim();
    if (!trimmed) return false;
    if (trimmed === entry || trimmed === entryCore) return false;
    const parts = trimmed.split(/\s+/);
    if (parts.length >= 3 && parts[0] === target && parts[1] === parsed.type && trimmed.includes("# nooops-managed")) {
      rotated = true;
      return false;
    }
    return true;
  });

  const alreadyPresent = existing.some((line) => {
    const t = line.trim();
    return t === entry || t === entryCore;
  });
  filtered.push(entry);
  writeSshFileAtomic(knownHostsPath, `${filtered.join("\n")}\n`, 0o600);
  return { updated: !alreadyPresent, rotated, conflict: false, target, path: knownHostsPath };
}

export interface ManagedSshConfigEntry {
  slug: string;
  hostname: string;
  port: number;
  user: string;
  identityFile: string;
  userKnownHostsFile?: string;
}

export function renderSshConfigBlock(entry: ManagedSshConfigEntry): string {
  if (!isValidSshHostSlug(entry.slug)) {
    throw new Error(`Invalid SSH host slug "${entry.slug}".`);
  }
  if (!isValidSshHostname(entry.hostname)) {
    throw new Error(`Invalid SSH hostname "${entry.hostname}".`);
  }
  if (!isValidSshPort(entry.port)) {
    throw new Error(`Invalid SSH port "${String(entry.port)}".`);
  }
  if (!isValidLinuxUser(entry.user)) {
    throw new Error(`Invalid Linux username "${entry.user}".`);
  }
  if (
    typeof entry.identityFile !== "string" ||
    !entry.identityFile.trim() ||
    /[\r\n\0"]/.test(entry.identityFile)
  ) {
    throw new Error("Invalid SSH IdentityFile path.");
  }
  if (
    entry.userKnownHostsFile !== undefined &&
    (typeof entry.userKnownHostsFile !== "string" ||
      !entry.userKnownHostsFile.trim() ||
      /[\r\n\0"]/.test(entry.userKnownHostsFile))
  ) {
    throw new Error("Invalid SSH UserKnownHostsFile path.");
  }
  const lines = [
    `# nooops:start ${entry.slug}`,
    `Host ${entry.slug}`,
    `  HostName ${entry.hostname}`,
  ];
  if (entry.port !== 22) {
    lines.push(`  Port ${entry.port}`);
  }
  lines.push(
    `  User ${entry.user}`,
    `  IdentityFile "${entry.identityFile}"`,
    `  IdentitiesOnly yes`,
    `  ForwardAgent no`,
    `  ClearAllForwardings yes`,
    `  PermitLocalCommand no`,
  );
  if (entry.userKnownHostsFile) {
    lines.push(`  UserKnownHostsFile "${entry.userKnownHostsFile}"`);
  }
  lines.push(`# nooops:end ${entry.slug}`);
  return lines.join("\n");
}

export function upsertSshConfigBlock(configPath: string, entry: ManagedSshConfigEntry): void {
  const dir = path.dirname(configPath);
  ensureSafeSshDir(dir);

  const block = renderSshConfigBlock(entry);
  const startMarker = `# nooops:start ${entry.slug}`;
  const endMarker = `# nooops:end ${entry.slug}`;

  const existing = readSshFileIfRegular(configPath) ?? "";
  const lines = existing ? existing.split(/\r?\n/) : [];

  // Pre-validate managed markers so an unclosed `# nooops:start` never truncates user config.
  let openSlug: string | null = null;
  for (const rawLine of lines) {
    const trimmed = rawLine.trim();
    if (trimmed.startsWith("# nooops:start ")) {
      const slug = trimmed.slice("# nooops:start ".length).trim();
      if (openSlug !== null) {
        throw new Error(
          `Malformed SSH config at ${configPath}: found "${trimmed}" before "# nooops:end ${openSlug}".`,
        );
      }
      openSlug = slug;
    } else if (trimmed.startsWith("# nooops:end ")) {
      const slug = trimmed.slice("# nooops:end ".length).trim();
      if (openSlug !== slug) {
        throw new Error(
          `Malformed SSH config at ${configPath}: unexpected "${trimmed}" without matching "# nooops:start ${slug}".`,
        );
      }
      openSlug = null;
    }
  }
  if (openSlug !== null) {
    throw new Error(
      `Malformed SSH config at ${configPath}: found "# nooops:start ${openSlug}" without matching "# nooops:end ${openSlug}".`,
    );
  }

  const out: string[] = [];
  let skipping = false;
  let replaced = false;

  for (const line of lines) {
    if (line.trim() === startMarker) {
      skipping = true;
      if (!replaced) {
        out.push(block);
        replaced = true;
      }
      continue;
    }
    if (skipping) {
      if (line.trim() === endMarker) {
        skipping = false;
      }
      continue;
    }
    out.push(line);
  }

  if (skipping) {
    throw new Error(
      `Malformed SSH config at ${configPath}: found "${startMarker}" without matching "${endMarker}".`,
    );
  }

  if (!replaced) {
    while (out.length > 0 && out[0] === "") {
      out.shift();
    }
    if (out.length > 0) {
      out.unshift(block, "");
    } else {
      out.push(block);
    }
  }

  const finalText = `${out.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd()}\n`;
  writeSshFileAtomic(configPath, finalText, 0o600);
}

export function listManagedSshHosts(configPath: string): ManagedSshConfigEntry[] {
  if (!fs.existsSync(configPath)) return [];
  const lines = fs.readFileSync(configPath, "utf8").split(/\r?\n/);
  const entries: ManagedSshConfigEntry[] = [];
  let current: Partial<ManagedSshConfigEntry> | null = null;

  for (const rawLine of lines) {
    const line = rawLine.trim();
    if (line.startsWith("# nooops:start ")) {
      current = { slug: line.slice("# nooops:start ".length).trim(), port: 22 };
      continue;
    }
    if (line.startsWith("# nooops:end ")) {
      const port = current?.port ?? 22;
      if (
        typeof current?.slug === "string" &&
        isValidSshHostSlug(current.slug) &&
        typeof current.hostname === "string" &&
        isValidSshHostname(current.hostname) &&
        typeof current.user === "string" &&
        isValidLinuxUser(current.user) &&
        isValidSshPort(port) &&
        typeof current.identityFile === "string" &&
        Boolean(current.identityFile.trim()) &&
        !/[\r\n\0"]/.test(current.identityFile)
      ) {
        entries.push({
          slug: current.slug,
          hostname: current.hostname,
          port,
          user: current.user,
          identityFile: current.identityFile,
        });
      }
      current = null;
      continue;
    }
    if (!current) continue;
    const match = /^([A-Za-z]+)\s+(.+)$/.exec(line);
    if (!match) continue;
    const [, key, val] = match;
    if (key === "HostName") current.hostname = val!.trim();
    else if (key === "Port") {
      const rawPort = val!.trim();
      current.port = /^\d+$/.test(rawPort) ? Number(rawPort) : NaN;
    } else if (key === "User") current.user = val!.trim();
    else if (key === "IdentityFile") {
      let idVal = val!.trim();
      if (idVal.length >= 2 && idVal.startsWith('"') && idVal.endsWith('"')) {
        idVal = idVal.slice(1, -1);
      }
      current.identityFile = idVal;
    }
  }
  return entries;
}

function readExistingSessionUrl(
  sessionFile: string,
  env: NodeJS.ProcessEnv = process.env,
): string | null {
  const envUrl = env.NOOOPS_URL?.trim();
  if (envUrl) {
    return normalizeTrustedServerUrl(envUrl);
  }
  if (!fs.existsSync(sessionFile)) return null;
  let parsed: { url?: unknown };
  try {
    parsed = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as { url?: unknown };
  } catch {
    throw new Error(
      `Malformed session file at ${sessionFile}. Fix or delete it, or re-run \`nooops connect\`.`,
    );
  }
  if (typeof parsed?.url !== "string" || !parsed.url.trim()) {
    throw new Error(`Session file at ${sessionFile} is missing a valid server "url".`);
  }
  return normalizeTrustedServerUrl(parsed.url.trim());
}

export interface SshKnockOptions {
  sshDir?: string;
  sessionFile?: string;
  env?: NodeJS.ProcessEnv;
  uid?: number | null;
  platform?: NodeJS.Platform;
  stdinIsTTY?: boolean;
  fetchImpl?: typeof fetch;
  spawnSyncImpl?: SpawnSyncFn;
  sleepImpl?: (ms: number) => Promise<void>;
  stderrWrite?: (chunk: string) => void;
  promptLine?: (question: string) => Promise<string>;
}

function formatExpiry(expiresAt: number | null | undefined): string {
  if (!expiresAt) return "until revoked";
  const d = new Date(expiresAt * 1000);
  const pad = (n: number) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}-${pad(d.getUTCMonth() + 1)}-${pad(d.getUTCDate())} ${pad(d.getUTCHours())}:${pad(d.getUTCMinutes())}:${pad(d.getUTCSeconds())} UTC`;
}

export async function cmdSshKnock(args: string[], opts?: SshKnockOptions): Promise<void> {
  const env = opts?.env ?? process.env;
  const theme = createCliTheme(process.stderr, env);
  const writeErr = opts?.stderrWrite ?? ((chunk: string) => process.stderr.write(chunk));
  const fetchImpl = opts?.fetchImpl ?? fetch;
  const sleep = opts?.sleepImpl ?? ((ms: number) => new Promise((r) => setTimeout(r, ms)));
  const sshDir = opts?.sshDir ?? path.join(os.homedir(), ".ssh");
  const sessionFile = opts?.sessionFile ?? path.join(os.homedir(), ".config", "nooops", "session.json");

  const guard = detectSshGuardrails({ env, uid: opts?.uid, platform: opts?.platform });
  if (guard.blocked) {
    throw new Error(guard.blocked);
  }
  for (const w of guard.warnings) {
    writeErr(`${theme.warn} ${theme.amber(w)}\n`);
  }

  let hostHint: string | undefined;
  let linuxUser: string | undefined;
  let deviceName = os.hostname();
  let explicitUrl: string | undefined;
  let skipVerify = false;

  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--user") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --user.");
      }
      linuxUser = args[++i]!;
    } else if (arg === "--name") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --name.");
      }
      deviceName = args[++i]!;
    } else if (arg === "--url") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --url.");
      }
      explicitUrl = args[++i]!;
    } else if (arg === "--no-verify") {
      skipVerify = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}" for \`nooops ssh knock\`.`);
    } else if (!hostHint) {
      hostHint = arg;
    } else {
      throw new Error(`Unexpected extra argument "${arg}" for \`nooops ssh knock\`.`);
    }
  }

  if (linuxUser && !isValidLinuxUser(linuxUser)) {
    throw new Error(`Invalid Linux username "${linuxUser}" (root is not allowed).`);
  }

  const sessionUrl = readExistingSessionUrl(sessionFile, env);
  const url = normalizeTrustedServerUrl(explicitUrl ?? sessionUrl ?? DEFAULT_CLOUD_URL);
  const envToken = loadTokenFromEnv(env);
  const sendDeviceBearer =
    Boolean(envToken) && (!explicitUrl || (sessionUrl !== null && url === sessionUrl));

  writeErr(`\n${theme.green("[1/4]")} ${theme.bold(theme.bright("Preparing local SSH key"))}\n`);
  const key = await ensureEd25519Key(sshDir, { spawnSyncImpl: opts?.spawnSyncImpl });
  writeErr(
    `  ${theme.ok} ${key.created ? "Generated new ED25519 key" : "Using existing ED25519 key"} ${theme.muted(`(${key.fingerprint})`)}\n\n`,
  );

  writeErr(`${theme.green("[2/4]")} ${theme.bold(theme.bright("Knocking on NoOops"))}\n`);
  const startHeaders: Record<string, string> = { "content-type": "application/json" };
  if (sendDeviceBearer && envToken) {
    startHeaders.authorization = `Bearer ${envToken}`;
  }
  const startResp = await fetchImpl(`${url}/api/ssh/knock/start`, {
    method: "POST",
    headers: startHeaders,
    redirect: "error",
    body: JSON.stringify({
      public_key: key.publicKey,
      device_name: deviceName,
      ...(hostHint ? { host_hint: hostHint } : {}),
      ...(linuxUser ? { linux_user: linuxUser } : {}),
      os: `${process.platform}/${os.release()}`,
    }),
  });
  if (!startResp.ok) {
    const errJson = (await startResp.json().catch(() => ({}))) as { error?: string };
    const safeErr = stripControlChars(errJson.error);
    throw new Error(safeErr || `Failed to start SSH knock (HTTP ${startResp.status})`);
  }
  const start = (await startResp.json()) as SshKnockStartResponse;
  if (start.fingerprint !== key.fingerprint) {
    throw new Error("Server returned a mismatched SSH key fingerprint. Aborting.");
  }
  let parsedVerify: URL;
  try {
    parsedVerify = new URL(start.verification_uri_complete);
  } catch {
    throw new Error("Server returned an invalid verification URL.");
  }
  if (parsedVerify.origin !== url) {
    throw new Error(`Untrusted verification URL origin "${parsedVerify.origin}" does not match "${url}".`);
  }

  const safeUserCode = stripControlChars(start.user_code);
  const safePhrase = stripControlChars(start.confirmation_phrase);
  if (!safeUserCode || !safePhrase) {
    throw new Error("Server returned an empty approval code or confirmation phrase.");
  }

  const rows: Array<[string, string]> = [
    ["Open URL", theme.green(parsedVerify.toString())],
    ["Code", theme.bold(theme.bright(safeUserCode))],
    ["Phrase", theme.bold(theme.green(safePhrase))],
    ["Device", theme.soft(stripControlChars(deviceName))],
    ["Key", theme.muted(key.fingerprint)],
  ];
  if (hostHint) rows.push(["Target host", theme.soft(stripControlChars(hostHint))]);
  if (linuxUser) rows.push(["Linux user", theme.soft(linuxUser)]);

  const panel = formatPanel(
    `${theme.dot} ${theme.bold(theme.bright("Approve SSH Knock on your phone"))}`,
    formatKeyValues(rows, theme),
    {
      tone: "green",
      footer: theme.muted("Verify the 3-word phrase and key fingerprint before approving."),
      theme,
    },
  );
  writeErr(`\n${panel}\n\n`);
  writeErr(`${theme.green("[3/4]")} ${theme.bold(theme.bright("Waiting for approval..."))}\n`);

  let intervalMs = Math.max(4, start.interval || 5) * 1000;
  const deadline = Date.now() + Math.max(60, start.expires_in || 300) * 1000;
  let approved: SshKnockPollResponse | null = null;

  while (Date.now() < deadline) {
    await sleep(intervalMs);
    const pollResp = await fetchImpl(`${url}/api/ssh/knock/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      redirect: "error",
      body: JSON.stringify({ device_code: start.device_code }),
    });
    const poll = (await pollResp.json().catch(() => ({}))) as SshKnockPollResponse;
    if (poll.status === "pending") continue;
    if (poll.status === "slow_down") {
      intervalMs += 2000;
      continue;
    }
    if (poll.status === "approved" && poll.host && poll.linux_user) {
      approved = poll;
      break;
    }
    if (poll.status === "denied") {
      throw new Error(stripControlChars(poll.error) || "SSH knock was denied.");
    }
    throw new Error(stripControlChars(poll.error) || "SSH knock expired before approval.");
  }

  if (!approved || !approved.host || typeof approved.linux_user !== "string") {
    throw new Error("Timed out waiting for SSH knock approval.");
  }

  const approvedHost = approved.host as unknown as Record<string, unknown>;
  if (typeof approvedHost.slug !== "string" || !isValidSshHostSlug(approvedHost.slug)) {
    throw new Error("Server returned an invalid SSH host slug.");
  }
  if (typeof approvedHost.hostname !== "string" || !isValidSshHostname(approvedHost.hostname)) {
    throw new Error("Server returned an invalid SSH hostname.");
  }
  if (!isValidSshPort(approvedHost.port)) {
    throw new Error(`Server returned an invalid SSH port "${stripControlChars(String(approvedHost.port))}".`);
  }
  if (typeof approvedHost.host_pubkey !== "string" || !parseOpenSshPublicKey(approvedHost.host_pubkey)) {
    throw new Error("Server returned an invalid SSH host public key.");
  }
  if (!isValidLinuxUser(approved.linux_user)) {
    throw new Error("Server returned an invalid Linux username.");
  }

  const approvedSlug = approvedHost.slug;
  if (hostHint && approvedSlug.toLowerCase() !== hostHint.trim().toLowerCase()) {
    throw new Error(
      `Server returned host "${approvedSlug}", which does not match requested host "${stripControlChars(hostHint)}". Aborting.`,
    );
  }
  const approvedHostname = approvedHost.hostname;
  const approvedPort = approvedHost.port;
  const approvedHostPubkey = approvedHost.host_pubkey;
  const approvedUser = approved.linux_user;

  writeErr(`  ${theme.ok} ${theme.green("Approved")} ${theme.muted(`(${approvedUser}@${approvedSlug})`)}\n\n`);
  writeErr(`${theme.green("[4/4]")} ${theme.bold(theme.bright("Configuring local SSH"))}\n`);

  const knownHostsPath = path.join(sshDir, "known_hosts");
  const configPath = path.join(sshDir, "config");
  const kh = upsertKnownHost(knownHostsPath, approvedHostname, approvedPort, approvedHostPubkey, approvedSlug);
  if (kh.conflict) {
    writeErr(
      `  ${theme.warn} ${theme.amber(`Warning: ${knownHostsPath} already has a different key for ${kh.target}; left untouched and isolated NoOops pin in ${kh.path}.`)}\n`,
    );
  } else if (kh.rotated) {
    writeErr(
      `  ${theme.warn} ${theme.amber(`Notice: rotated existing NoOops host key for ${kh.target} in ${kh.path}`)}\n`,
    );
  }
  writeErr(`  ${theme.ok} Pinned host key in ${theme.muted(kh.path)} (${kh.target})\n`);

  upsertSshConfigBlock(configPath, {
    slug: approvedSlug,
    hostname: approvedHostname,
    port: approvedPort,
    user: approvedUser,
    identityFile: key.privateKeyPath,
    ...(kh.conflict ? { userKnownHostsFile: kh.path } : {}),
  });
  writeErr(`  ${theme.ok} Updated ${theme.muted(configPath)} with Host ${theme.bright(approvedSlug)}\n`);

  let liveVerified = false;
  if (!skipVerify) {
    const runSpawn: SpawnSyncFn = opts?.spawnSyncImpl ?? (spawnSync as unknown as SpawnSyncFn);
    for (let attempt = 1; attempt <= 3; attempt++) {
      const check = runSpawn(
        "ssh",
        [
          "-o", "BatchMode=yes",
          "-o", "ConnectTimeout=5",
          "-o", "ForwardAgent=no",
          "-o", "ClearAllForwardings=yes",
          "-o", "PermitLocalCommand=no",
          "--",
          approvedSlug,
          "echo NOOOPS_SSH_OK",
        ],
        { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
      );
      if (!check.error && check.status === 0 && (check.stdout || "").includes("NOOOPS_SSH_OK")) {
        liveVerified = true;
        break;
      }
      if (attempt < 3) {
        writeErr(`  ${theme.muted(`Waiting for host sync (attempt ${attempt}/3)...`)}\n`);
        await sleep(5000);
      }
    }
  }

  const readyRows: Array<[string, string]> = [
    ["Connect with", theme.bold(theme.green(`ssh ${approvedSlug}`))],
    ["Target", theme.soft(`${approvedUser}@${approvedHostname}:${approvedPort}`)],
    ["Expires", theme.soft(formatExpiry(approved.expires_at))],
    [
      "Live check",
      skipVerify
        ? theme.muted("skipped (--no-verify)")
        : liveVerified
          ? theme.green("connected")
          : theme.amber("pending host sync (try `ssh " + approvedSlug + "` in ~30s)"),
    ],
  ];
  const readyPanel = formatPanel(
    `${theme.ok} ${theme.bold(theme.green("SSH Ready"))}`,
    formatKeyValues(readyRows, theme),
    {
      tone: "green",
      footer: theme.muted("Revoke anytime from your phone or dashboard -> Access -> Devices and servers."),
      theme,
    },
  );
  writeErr(`\n${readyPanel}\n`);
}

export async function cmdSshStatus(
  args: string[],
  opts?: {
    sshDir?: string;
    env?: NodeJS.ProcessEnv;
    spawnSyncImpl?: SpawnSyncFn;
    stdoutWrite?: (chunk: string) => void;
  },
): Promise<void> {
  const env = opts?.env ?? process.env;
  const theme = createCliTheme(process.stdout, env);
  const writeOut = opts?.stdoutWrite ?? ((chunk: string) => process.stdout.write(chunk));
  const sshDir = opts?.sshDir ?? path.join(os.homedir(), ".ssh");
  let noProbe = false;
  for (const arg of args) {
    if (arg === "--no-probe") {
      noProbe = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}" for \`nooops ssh status\`.`);
    } else {
      throw new Error(`Unexpected argument "${arg}" for \`nooops ssh status\`.`);
    }
  }

  const pubPath = path.join(sshDir, `${NOOOPS_SSH_KEY_BASENAME}.pub`);
  let keyLine = theme.muted(`(no ~/.ssh/${NOOOPS_SSH_KEY_BASENAME}.pub yet)`);
  const rawPub = lstatOrNull(pubPath)?.isFile() ? fs.readFileSync(pubPath, "utf8") : null;
  if (rawPub !== null) {
    const parsed = parseOpenSshPublicKey(rawPub);
    if (parsed) {
      keyLine = theme.soft(await sshPublicKeyFingerprint(parsed.keyBase64));
    }
  }

  const configPath = path.join(sshDir, "config");
  const hosts = listManagedSshHosts(configPath);
  const lines: string[] = [
    ...formatKeyValues([["Local key", keyLine]], theme),
    "",
  ];

  if (hosts.length === 0) {
    lines.push(theme.muted("No NoOops-managed SSH hosts yet. Run `nooops ssh knock <host>` to request access."));
  } else {
    const runSpawn: SpawnSyncFn = opts?.spawnSyncImpl ?? (spawnSync as unknown as SpawnSyncFn);
    for (const h of hosts) {
      let state = theme.muted("configured");
      if (!noProbe) {
        const res = runSpawn(
          "ssh",
          [
            "-o", "BatchMode=yes",
            "-o", "ConnectTimeout=4",
            "-o", "ForwardAgent=no",
            "-o", "ClearAllForwardings=yes",
            "-o", "PermitLocalCommand=no",
            "--",
            h.slug,
            "echo OK",
          ],
          { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] },
        );
        state =
          !res.error && res.status === 0
            ? theme.green("reachable")
            : theme.amber("unreachable or revoked");
      }
      lines.push(
        `  ${theme.bright(h.slug)}  ${theme.soft(`${h.user}@${h.hostname}:${h.port}`)}  ${state}`,
      );
    }
  }

  const panel = formatPanel(
    `${theme.dot} ${theme.bold(theme.bright("NoOops SSH Status"))}`,
    lines,
    { tone: "green", theme },
  );
  writeOut(`${panel}\n`);
}

export interface DiscoveredSshHost {
  alias: string;
  hostname: string;
  port: number;
  user: string | null;
  hostPubkey: string | null;
  managedByNooops: boolean;
}

export function discoverLocalSshHosts(sshDir: string): DiscoveredSshHost[] {
  const configPath = path.join(sshDir, "config");
  const knownHostsPath = path.join(sshDir, "known_hosts");

  const knownKeyMap = new Map<string, string>();
  if (fs.existsSync(knownHostsPath)) {
    for (const raw of fs.readFileSync(knownHostsPath, "utf8").split(/\r?\n/)) {
      const line = raw.trim();
      if (!line || line.startsWith("#") || line.startsWith("|")) continue;
      const parts = line.split(/\s+/);
      if (parts.length < 3) continue;
      const targets = parts[0]!.split(",");
      const parsed = parseOpenSshPublicKey(`${parts[1]} ${parts[2]}`);
      if (!parsed) continue;
      for (const target of targets) {
        const key = target.trim().toLowerCase();
        // Prefer ssh-ed25519 over other key types
        if (!knownKeyMap.has(key) || parsed.type === "ssh-ed25519") {
          knownKeyMap.set(key, parsed.normalized);
        }
      }
    }
  }

  if (!fs.existsSync(configPath)) return [];
  const managedSlugs = new Set(listManagedSshHosts(configPath).map((h) => h.slug.toLowerCase()));
  const lines = fs.readFileSync(configPath, "utf8").split(/\r?\n/);

  const discovered: DiscoveredSshHost[] = [];
  let cur: { alias: string; hostname?: string; port: number; user?: string } | null = null;

  const flush = () => {
    if (!cur) return;
    const hostname = cur.hostname || cur.alias;
    if (isValidSshHostname(hostname) && isValidSshPort(cur.port)) {
      const khTarget = formatKnownHostsTarget(hostname, cur.port).toLowerCase();
      discovered.push({
        alias: cur.alias,
        hostname,
        port: cur.port,
        user: cur.user && isValidLinuxUser(cur.user) ? cur.user : null,
        hostPubkey: knownKeyMap.get(khTarget) ?? null,
        managedByNooops: managedSlugs.has(cur.alias.toLowerCase()),
      });
    }
    cur = null;
  };

  for (const raw of lines) {
    const line = raw.trim();
    if (!line || line.startsWith("#")) continue;
    const match = /^([A-Za-z]+)\s+(.+)$/.exec(line);
    if (!match) continue;
    const key = match[1]!.toLowerCase();
    const val = match[2]!.trim();
    if (key === "host") {
      flush();
      const firstAlias = val.split(/\s+/)[0] ?? "";
      if (!firstAlias || /[*?!]/.test(firstAlias)) {
        cur = null;
      } else {
        cur = { alias: firstAlias, port: 22 };
      }
      continue;
    }
    if (!cur) continue;
    if (key === "hostname") cur.hostname = val;
    else if (key === "port") cur.port = /^\d+$/.test(val) ? Number(val) : -1;
    else if (key === "user") cur.user = val;
  }
  flush();

  return discovered;
}

export async function cmdSshDiscover(
  args: string[],
  opts?: {
    sshDir?: string;
    env?: NodeJS.ProcessEnv;
    stdoutWrite?: (chunk: string) => void;
  },
): Promise<void> {
  for (const arg of args) {
    if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}" for \`nooops ssh discover\`.`);
    }
    throw new Error(`Unexpected argument "${arg}" for \`nooops ssh discover\`.`);
  }
  const env = opts?.env ?? process.env;
  const theme = createCliTheme(process.stdout, env);
  const writeOut = opts?.stdoutWrite ?? ((chunk: string) => process.stdout.write(chunk));
  const sshDir = opts?.sshDir ?? path.join(os.homedir(), ".ssh");

  const hosts = discoverLocalSshHosts(sshDir);
  if (hosts.length === 0) {
    writeOut(
      `${theme.muted("No existing SSH hosts found in ~/.ssh/config. Register hosts in your dashboard -> Access -> Devices and servers.")}\n`,
    );
    return;
  }

  const lines: string[] = [];
  for (const h of hosts) {
    const tag = h.managedByNooops ? theme.green("[managed]") : theme.soft("[unmanaged]");
    const userPart = h.user ? `${h.user}@` : "";
    lines.push(`  ${theme.bright(h.alias)}  ${theme.soft(`${userPart}${h.hostname}:${h.port}`)}  ${tag}`);
    if (h.hostPubkey) {
      lines.push(`    ${theme.muted(`Host key: ${h.hostPubkey.slice(0, 64)}...`)}`);
    } else {
      lines.push(`    ${theme.amber(`No pinned key in known_hosts -> ssh-keyscan -p ${h.port} -t ed25519 ${h.hostname}`)}`);
    }
  }

  const panel = formatPanel(
    `${theme.dot} ${theme.bold(theme.bright(`Discovered ${hosts.length} local SSH host${hosts.length === 1 ? "" : "s"}`))}`,
    lines,
    {
      tone: "green",
      footer: theme.muted("Register any unmanaged host in Dashboard -> Access -> Devices and servers to enable 1-tap phone lock & revoke."),
      theme,
    },
  );
  writeOut(`${panel}\n`);
}

export async function cmdSshHost(
  args: string[],
  opts?: {
    sessionFile?: string;
    env?: NodeJS.ProcessEnv;
    platform?: NodeJS.Platform;
    uid?: number | null;
    hostname?: string;
    hostToken?: string;
    stdinIsTTY?: boolean;
    confirmPrompt?: (question: string) => Promise<string>;
    fetchImpl?: typeof fetch;
    stderrWrite?: (chunk: string) => void;
    spawnSyncImpl?: (
      command: string,
      args: readonly string[],
      options: { stdio: "inherit"; env?: NodeJS.ProcessEnv },
    ) => { status: number | null; error?: Error };
  },
): Promise<void> {
  const env = opts?.env ?? process.env;
  const platform = opts?.platform ?? process.platform;
  const theme = createCliTheme(process.stderr, env);
  const writeErr = opts?.stderrWrite ?? ((chunk: string) => process.stderr.write(chunk));
  const sessionFile = opts?.sessionFile ?? path.join(os.homedir(), ".config", "nooops", "session.json");

  let explicitUrl: string | undefined;
  let explicitHostToken: string | undefined = opts?.hostToken?.trim() || undefined;
  let strict = false;
  let kick = false;
  let yes = false;
  for (let i = 0; i < args.length; i++) {
    const arg = args[i]!;
    if (arg === "--url") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --url.");
      }
      explicitUrl = args[++i]!;
    } else if (arg === "--host-token") {
      const next = args[i + 1];
      if (!next || next.startsWith("-")) {
        throw new Error("Missing value for --host-token.");
      }
      explicitHostToken = args[++i]!.trim();
    } else if (arg === "--strict") {
      strict = true;
      kick = true;
    } else if (arg === "--kick") {
      kick = true;
    } else if (arg === "--yes" || arg === "-y") {
      yes = true;
    } else if (arg.startsWith("-")) {
      throw new Error(`Unknown flag "${arg}" for \`nooops ssh host\`.`);
    } else {
      throw new Error(`Unexpected argument "${arg}" for \`nooops ssh host\`.`);
    }
  }

  if (explicitHostToken !== undefined && !HOST_TOKEN_RE.test(explicitHostToken)) {
    throw new Error("Invalid --host-token format (expected nooops_host_<token>).");
  }

  if (platform !== "linux" && platform !== "win32") {
    throw new Error(`nooops ssh host is supported on Linux and Windows Server (detected ${platform}).`);
  }

  let url = explicitUrl ?? readExistingSessionUrl(sessionFile, env) ?? DEFAULT_CLOUD_URL;
  url = normalizeTrustedServerUrl(url);

  // Check root-pinned nooopsd allowedServerUrls when running on Linux so a tampered
  // user-writable session.json cannot silently steer `sudo` SSH enrollment to a rogue server.
  if (platform === "linux" && !explicitUrl) {
    const uid =
      opts?.uid !== undefined
        ? opts.uid
        : typeof process.getuid === "function"
          ? process.getuid()
          : null;
    const cfgCandidates = [
      uid !== null && uid > 0 ? `/etc/nooops/users/${uid}/config.json` : null,
      "/etc/nooops/config.json",
    ].filter((p): p is string => Boolean(p));
    for (const cfgPath of cfgCandidates) {
      try {
        if (!fs.existsSync(cfgPath)) continue;
        const raw = JSON.parse(fs.readFileSync(cfgPath, "utf8")) as { allowedServerUrls?: unknown };
        if (Array.isArray(raw.allowedServerUrls) && raw.allowedServerUrls.length > 0) {
          const allowed = raw.allowedServerUrls
            .filter((u): u is string => typeof u === "string")
            .map((u) => {
              try { return normalizeTrustedServerUrl(u); } catch { return ""; }
            })
            .filter(Boolean);
          if (allowed.length > 0 && !allowed.includes(url)) {
            throw new Error(
              `Refusing sudo SSH host enrollment against "${url}" because it is not listed in ${cfgPath} allowedServerUrls. Pass --url explicitly if intended.`,
            );
          }
          break;
        }
      } catch (err) {
        if (err instanceof Error && err.message.startsWith("Refusing sudo SSH host enrollment")) {
          throw err;
        }
      }
    }
  }

  const isWin = platform === "win32";
  const scriptText = isWin ? sshHostWindowsInstallScript(url) : sshHostInstallScript(url);
  if (!scriptText.trim()) {
    throw new Error("Bundled host installer script is empty.");
  }
  const scriptSha256 = crypto.createHash("sha256").update(scriptText, "utf8").digest("hex");
  const modeLabel = strict
    ? "strict (only NoOops & emergency keys, kick-on-revoke=1)"
    : kick
      ? "additive (kick-on-revoke=1)"
      : "additive (kick-on-revoke=0)";

  const machineHost = stripControlChars(opts?.hostname ?? os.hostname()) || "host";
  writeErr(
    `\n${theme.green("[1/2]")} ${theme.bold(theme.bright("Prepared TUF-bundled SSH host installer"))}\n` +
      `  ${theme.muted("Vault URL:")}  ${theme.soft(url)}\n` +
      `  ${theme.muted("Mode:")}       ${theme.soft(modeLabel)}\n` +
      `  ${theme.muted("SHA-256:")}    ${theme.muted(scriptSha256)}\n`,
  );

  if (!yes) {
    writeErr(
      `\n${theme.warn} ${theme.amber(`Warning: THIS machine (${machineHost}) will be configured as an SSH server (modifies sshd_config and installs background key sync).`)}\n`,
    );
    const question = `  Configure THIS machine (${machineHost}) as a NoOops SSH host? [y/N]: `;
    let answer: string;
    if (opts?.confirmPrompt) {
      answer = await opts.confirmPrompt(question);
    } else {
      const isInteractive = opts?.stdinIsTTY ?? Boolean(process.stdin.isTTY);
      if (!isInteractive) {
        throw new Error(
          `Refusing to configure THIS machine (${machineHost}) as an SSH server in non-interactive mode without --yes. Pass --yes (-y) to confirm.`,
        );
      }
      const rl = readline.createInterface({ input: process.stdin, output: process.stderr });
      try {
        answer = await rl.question(question);
      } finally {
        rl.close();
      }
    }
    const normalizedAnswer = answer.trim().toLowerCase();
    if (normalizedAnswer !== "y" && normalizedAnswer !== "yes") {
      throw new Error("SSH host setup cancelled.");
    }
  }

  writeErr(`${theme.green("[2/2]")} ${theme.bold(theme.bright("Running host registration & sync setup"))}\n`);
  const childEnv: NodeJS.ProcessEnv = {};
  for (const key of SSH_HOST_CHILD_ENV_ALLOWLIST) {
    const val = env[key];
    if (typeof val === "string") {
      childEnv[key] = val;
    }
  }
  childEnv.NOOOPS_URL = url;
  childEnv.NOOOPS_SSH_STRICT = strict ? "1" : "0";
  childEnv.NOOOPS_KICK_ON_REVOKE = kick ? "1" : "0";
  if (explicitHostToken) {
    childEnv.NOOOPS_HOST_TOKEN = explicitHostToken;
  }

  const runSpawn =
    opts?.spawnSyncImpl ??
    ((cmd: string, cmdArgs: readonly string[], options: { stdio: "inherit"; env?: NodeJS.ProcessEnv }) =>
      spawnSync(cmd, cmdArgs, options));

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "nooops-ssh-host-"));
  try {
    try {
      fs.chmodSync(tmpDir, 0o700);
    } catch {
      // Windows ignores POSIX chmod
    }
    const scriptPath = path.join(tmpDir, isWin ? "ssh-host.ps1" : "ssh-host.sh");
    fs.writeFileSync(scriptPath, scriptText, { encoding: "utf8", mode: 0o700 });
    try {
      fs.chmodSync(scriptPath, 0o700);
    } catch {
      // Windows ignores POSIX chmod
    }

    let res: { status: number | null; error?: Error };
    if (isWin) {
      res = runSpawn(
        "powershell.exe",
        ["-NoProfile", "-ExecutionPolicy", "Bypass", "-File", scriptPath],
        {
          stdio: "inherit",
          env: childEnv,
        },
      );
    } else {
      const uid =
        opts?.uid !== undefined
          ? opts.uid
          : typeof process.getuid === "function"
            ? process.getuid()
            : null;
      const isRoot = uid === 0;
      const cmd = isRoot ? "bash" : "sudo";
      const cmdArgs = isRoot
        ? [scriptPath]
        : [
            ...(explicitHostToken ? ["--preserve-env=NOOOPS_HOST_TOKEN"] : []),
            "env",
            `NOOOPS_URL=${url}`,
            `NOOOPS_SSH_STRICT=${strict ? "1" : "0"}`,
            `NOOOPS_KICK_ON_REVOKE=${kick ? "1" : "0"}`,
            "bash",
            scriptPath,
          ];
      res = runSpawn(cmd, cmdArgs, {
        stdio: "inherit",
        env: childEnv,
      });
    }

    if (res.error || res.status !== 0) {
      const detail = res.error?.message || `exit code ${res.status ?? "unknown"}`;
      throw new Error(`SSH host setup did not complete (${detail}).`);
    }
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
}

export async function cmdSsh(args: string[], opts?: SshKnockOptions): Promise<void> {
  const [sub, ...rest] = args;
  if (sub === "knock") {
    return cmdSshKnock(rest, opts);
  }
  if (sub === "host" || sub === "register") {
    return cmdSshHost(rest, {
      sessionFile: opts?.sessionFile,
      env: opts?.env,
      platform: opts?.platform,
      uid: opts?.uid,
      stdinIsTTY: opts?.stdinIsTTY,
      confirmPrompt: opts?.promptLine,
      fetchImpl: opts?.fetchImpl,
      stderrWrite: opts?.stderrWrite,
    });
  }
  if (sub === "status") {
    return cmdSshStatus(rest, opts);
  }
  if (sub === "discover") {
    return cmdSshDiscover(rest, opts);
  }
  throw new Error(
    "Usage:\n  nooops ssh knock [host] [--user <name>] [--name <device>] [--url <url>]\n  nooops ssh host [--strict] [--kick] [--yes] [--url <url>]\n  nooops ssh status [--no-probe]\n  nooops ssh discover",
  );
}
