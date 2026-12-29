import { execFileSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";

const SERVICE = "nooops-device-token";
const ACCOUNT = "nooops";
const DPAPI_FILE = "token.dpapi";
const ENCRYPTED_TOKEN_FILE = "token.enc";
const EXEC_TIMEOUT_MS = 3000;
const CRED_ENVELOPE_PREFIX = "nooops-cred-v1:";
const ENCRYPTED_AAD = Buffer.from("nooops-token-enc-v1", "utf8");

export const DEFAULT_SCRYPT_PARAMS = {
  N: 131_072,
  r: 8,
  p: 1,
} as const;

export type TokenStorageBackend = "systemd-daemon" | "keychain" | "passphrase-file" | "env" | "file";

export interface ProtectedCredentialPayload {
  version: 1;
  serverUrl: string;
  deviceId: string;
  deviceToken: string;
}

export interface LoadedCredential {
  deviceToken: string;
  /** Bound server URL if stored in v1 server-bound format; null for legacy raw tokens. */
  boundServerUrl: string | null;
  /** Bound device ID if stored in v1 server-bound format; null for legacy raw tokens. */
  boundDeviceId: string | null;
  legacyUnbound: boolean;
}

export interface EncryptedTokenFile {
  format: "nooops-token-v1";
  kdf: "scrypt";
  scrypt: { N: number; r: number; p: number };
  salt_b64: string;
  iv_b64: string;
  tag_b64: string;
  ciphertext_b64: string;
}

export interface KeychainAdapter {
  storeRaw(value: string, sessionDir: string): boolean;
  loadRaw(sessionDir: string): string | null;
  deleteRaw(sessionDir: string): void;
}

/**
 * Normalize and validate a NoOops server origin.
 * Requires HTTPS except for loopback addresses (localhost / 127.0.0.1 / ::1) used in local development.
 */
const STRICT_URL_HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$/i;

export function normalizeTrustedServerUrl(raw: string): string {
  const trimmed = raw.trim();
  if (!trimmed) {
    throw new Error("Server URL cannot be empty.");
  }
  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid server URL: "${raw}"`);
  }
  if (parsed.username || parsed.password) {
    throw new Error("Server URL must not contain embedded credentials.");
  }
  if (parsed.search || parsed.hash) {
    throw new Error("Server URL must not contain query parameters or fragments.");
  }
  const host = parsed.hostname.toLowerCase();
  if (!STRICT_URL_HOST_RE.test(host)) {
    throw new Error(`Invalid server URL hostname: "${raw}"`);
  }
  const isLoopback = host === "localhost" || host === "127.0.0.1" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new Error(`Insecure server URL "${raw}". HTTPS is required (except for localhost).`);
  }
  const cleanPath = parsed.pathname.replace(/\/+$/, "");
  if (cleanPath && cleanPath !== "") {
    throw new Error(`Server URL must be an origin without a path: "${raw}"`);
  }
  return parsed.origin;
}

export function encodeCredentialPayload(payload: ProtectedCredentialPayload): string {
  const normalized: ProtectedCredentialPayload = {
    version: 1,
    serverUrl: normalizeTrustedServerUrl(payload.serverUrl),
    deviceId: payload.deviceId,
    deviceToken: payload.deviceToken,
  };
  return `${CRED_ENVELOPE_PREFIX}${JSON.stringify(normalized)}`;
}

export function decodeCredentialPayload(raw: string): LoadedCredential {
  const trimmed = raw.trim();
  if (trimmed.startsWith(CRED_ENVELOPE_PREFIX)) {
    const jsonPart = trimmed.slice(CRED_ENVELOPE_PREFIX.length);
    let parsed: Partial<ProtectedCredentialPayload>;
    try {
      parsed = JSON.parse(jsonPart) as Partial<ProtectedCredentialPayload>;
    } catch {
      throw new Error("Stored credential payload is corrupted.");
    }
    if (
      parsed.version !== 1 ||
      typeof parsed.serverUrl !== "string" ||
      typeof parsed.deviceId !== "string" ||
      typeof parsed.deviceToken !== "string" ||
      !parsed.deviceToken
    ) {
      throw new Error("Stored credential payload is malformed.");
    }
    return {
      deviceToken: parsed.deviceToken,
      boundServerUrl: normalizeTrustedServerUrl(parsed.serverUrl),
      boundDeviceId: parsed.deviceId,
      legacyUnbound: false,
    };
  }
  if (!trimmed) {
    throw new Error("Stored credential is empty.");
  }
  return {
    deviceToken: trimmed,
    boundServerUrl: null,
    boundDeviceId: null,
    legacyUnbound: true,
  };
}

export function verifyTrustedServerBinding(
  credential: LoadedCredential,
  sessionUrl: string,
  sessionDeviceId?: string,
): void {
  const normalizedSessionUrl = normalizeTrustedServerUrl(sessionUrl);
  if (credential.boundServerUrl && credential.boundServerUrl !== normalizedSessionUrl) {
    throw new Error(
      `Trusted server mismatch: session.json points to "${normalizedSessionUrl}", ` +
        `but your stored credential is bound to "${credential.boundServerUrl}". ` +
        `Changing the server requires explicit re-pairing with \`nooops connect --url ${normalizedSessionUrl}\`.`,
    );
  }
  if (credential.boundDeviceId && sessionDeviceId && credential.boundDeviceId !== sessionDeviceId) {
    throw new Error(
      "Device identity mismatch between session.json and protected credential storage. " +
        "Re-pair this device with `nooops connect`.",
    );
  }
}

export function redactSecret(text: string, secret?: string | null): string {
  if (!secret) return text;
  return text.split(secret).join("[REDACTED]");
}

const MACOS_SECURITY_BIN = "/usr/bin/security";

function linuxSecretToolBin(): string {
  return fs.existsSync("/usr/bin/secret-tool") ? "/usr/bin/secret-tool" : "/bin/secret-tool";
}

function windowsPowershellBin(): string {
  const rawRoot = process.env.SystemRoot ?? "";
  const safeRoot = /^[A-Za-z]:\\Windows$/i.test(rawRoot) ? rawRoot : "C:\\Windows";
  return path.join(safeRoot, "System32", "WindowsPowerShell", "v1.0", "powershell.exe");
}

/**
 * Default OS Keychain adapter (macOS Keychain, Linux secret-tool, Windows DPAPI).
 * Never assumes SSH means a keyring is unavailable; always probes the actual OS backend.
 */
export const osKeychainAdapter: KeychainAdapter = {
  storeRaw(value: string, sessionDir: string): boolean {
    if (!value) return false;
    try {
      if (process.platform === "darwin") {
        if (/[\r\n\0]/.test(value)) return false;
        const escaped = value.replace(/\\/g, "\\\\").replace(/"/g, '\\"');
        execFileSync(
          MACOS_SECURITY_BIN,
          ["-i"],
          {
            input: `add-generic-password -U -a "${ACCOUNT}" -s "${SERVICE}" -w "${escaped}"\n`,
            stdio: ["pipe", "ignore", "ignore"],
            timeout: EXEC_TIMEOUT_MS,
          },
        );
        return true;
      }
      if (process.platform === "linux") {
        execFileSync(
          linuxSecretToolBin(),
          ["store", "--label=NoOops Device Token", "service", SERVICE, "account", ACCOUNT],
          { input: value, stdio: ["pipe", "ignore", "ignore"], timeout: EXEC_TIMEOUT_MS },
        );
        return true;
      }
      if (process.platform === "win32") {
        fs.mkdirSync(sessionDir, { recursive: true, mode: 0o700 });
        const encrypted = execFileSync(
          windowsPowershellBin(),
          [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$raw = [Console]::In.ReadToEnd(); $sec = ConvertTo-SecureString -String $raw -AsPlainText -Force; ConvertFrom-SecureString -SecureString $sec",
          ],
          { input: value, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"], timeout: EXEC_TIMEOUT_MS },
        ).trim();
        if (!encrypted) return false;
        const target = path.join(sessionDir, DPAPI_FILE);
        const tmp = `${target}.tmp.${process.pid}.${crypto.randomBytes(6).toString("hex")}`;
        try {
          fs.writeFileSync(tmp, encrypted, { mode: 0o600 });
          fs.renameSync(tmp, target);
          return true;
        } finally {
          try {
            if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
          } catch {
            // ignore cleanup error
          }
        }
      }
    } catch {
      return false;
    }
    return false;
  },

  loadRaw(sessionDir: string): string | null {
    try {
      if (process.platform === "darwin") {
        const out = execFileSync(
          MACOS_SECURITY_BIN,
          ["find-generic-password", "-a", ACCOUNT, "-s", SERVICE, "-w"],
          { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: EXEC_TIMEOUT_MS },
        ).trim();
        return out || null;
      }
      if (process.platform === "linux") {
        const out = execFileSync(
          linuxSecretToolBin(),
          ["lookup", "service", SERVICE, "account", ACCOUNT],
          { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"], timeout: EXEC_TIMEOUT_MS },
        ).trim();
        return out || null;
      }
      if (process.platform === "win32") {
        const dpapiPath = path.join(sessionDir, DPAPI_FILE);
        if (!fs.existsSync(dpapiPath)) return null;
        const encrypted = fs.readFileSync(dpapiPath, "utf8").trim();
        if (!encrypted) return null;
        const out = execFileSync(
          windowsPowershellBin(),
          [
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            "$enc = [Console]::In.ReadToEnd(); $sec = ConvertTo-SecureString -String $enc; $bstr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($sec); try { [Runtime.InteropServices.Marshal]::PtrToStringAuto($bstr) } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($bstr) }",
          ],
          { input: encrypted, encoding: "utf8", stdio: ["pipe", "pipe", "ignore"], timeout: EXEC_TIMEOUT_MS },
        ).trim();
        return out || null;
      }
    } catch {
      return null;
    }
    return null;
  },

  deleteRaw(sessionDir: string): void {
    try {
      if (process.platform === "darwin") {
        execFileSync(
          MACOS_SECURITY_BIN,
          ["delete-generic-password", "-a", ACCOUNT, "-s", SERVICE],
          { stdio: "ignore", timeout: EXEC_TIMEOUT_MS },
        );
      } else if (process.platform === "linux") {
        execFileSync(
          linuxSecretToolBin(),
          ["clear", "service", SERVICE, "account", ACCOUNT],
          { stdio: "ignore", timeout: EXEC_TIMEOUT_MS },
        );
      } else if (process.platform === "win32") {
        const dpapiPath = path.join(sessionDir, DPAPI_FILE);
        if (fs.existsSync(dpapiPath)) fs.unlinkSync(dpapiPath);
      }
    } catch {
      // Best-effort cleanup
    }
  },
};

/**
 * Store a server-bound credential in OS Keychain and immediately verify read-back.
 */
export function storeCredentialInKeychain(
  payload: ProtectedCredentialPayload,
  sessionDir: string,
  adapter: KeychainAdapter = osKeychainAdapter,
): boolean {
  const encoded = encodeCredentialPayload(payload);
  if (!adapter.storeRaw(encoded, sessionDir)) {
    return false;
  }
  const readBack = adapter.loadRaw(sessionDir);
  if (!readBack) {
    return false;
  }
  try {
    const decoded = decodeCredentialPayload(readBack);
    return (
      decoded.deviceToken === payload.deviceToken &&
      decoded.boundServerUrl === normalizeTrustedServerUrl(payload.serverUrl) &&
      decoded.boundDeviceId === payload.deviceId
    );
  } catch {
    return false;
  }
}

export function loadCredentialFromKeychain(
  sessionDir: string,
  adapter: KeychainAdapter = osKeychainAdapter,
): LoadedCredential | null {
  const raw = adapter.loadRaw(sessionDir);
  if (!raw) return null;
  return decodeCredentialPayload(raw);
}

/** Backward-compatible helpers */
export function storeTokenInKeychain(token: string, sessionDir: string): boolean {
  return osKeychainAdapter.storeRaw(token, sessionDir);
}

export function loadTokenFromKeychain(sessionDir: string): string | null {
  const raw = osKeychainAdapter.loadRaw(sessionDir);
  if (!raw) return null;
  try {
    return decodeCredentialPayload(raw).deviceToken;
  } catch {
    return null;
  }
}

export function deleteTokenFromKeychain(
  sessionDir: string,
  adapter: KeychainAdapter = osKeychainAdapter,
): void {
  adapter.deleteRaw(sessionDir);
}

export function encryptedTokenPath(sessionDir: string): string {
  return path.join(sessionDir, ENCRYPTED_TOKEN_FILE);
}

export function deleteEncryptedTokenFile(sessionDir: string): void {
  const filePath = encryptedTokenPath(sessionDir);
  try {
    if (fs.existsSync(filePath)) fs.unlinkSync(filePath);
  } catch {
    // Best-effort cleanup
  }
}

/**
 * Encrypt a server-bound credential payload with a user-supplied passphrase.
 * Uses scrypt KDF + AES-256-GCM with random salt and IV.
 * Never derives keys from machine IDs or usernames, and never stores the passphrase.
 */
export function encryptCredentialWithPassphrase(
  payload: ProtectedCredentialPayload,
  passphrase: string,
  scryptParams: { N: number; r: number; p: number } = DEFAULT_SCRYPT_PARAMS,
): EncryptedTokenFile {
  if (!passphrase || passphrase.length < 8) {
    throw new Error("Passphrase must be at least 8 characters.");
  }
  const salt = crypto.randomBytes(16);
  const iv = crypto.randomBytes(12);
  const maxmem = Math.max(256 * 1024 * 1024, 256 * scryptParams.N * scryptParams.r);
  const key = crypto.scryptSync(passphrase, salt, 32, {
    N: scryptParams.N,
    r: scryptParams.r,
    p: scryptParams.p,
    maxmem,
  });
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  cipher.setAAD(ENCRYPTED_AAD);
  const plaintext = Buffer.from(encodeCredentialPayload(payload), "utf8");
  const ciphertext = Buffer.concat([cipher.update(plaintext), cipher.final()]);
  const tag = cipher.getAuthTag();
  key.fill(0);

  return {
    format: "nooops-token-v1",
    kdf: "scrypt",
    scrypt: { N: scryptParams.N, r: scryptParams.r, p: scryptParams.p },
    salt_b64: salt.toString("base64"),
    iv_b64: iv.toString("base64"),
    tag_b64: tag.toString("base64"),
    ciphertext_b64: ciphertext.toString("base64"),
  };
}

export function decryptCredentialWithPassphrase(
  bundle: EncryptedTokenFile,
  passphrase: string,
): LoadedCredential {
  if (bundle.format !== "nooops-token-v1" || bundle.kdf !== "scrypt" || !bundle.scrypt) {
    throw new Error("Unsupported encrypted token file format.");
  }
  if (
    typeof bundle.salt_b64 !== "string" ||
    typeof bundle.iv_b64 !== "string" ||
    typeof bundle.tag_b64 !== "string" ||
    typeof bundle.ciphertext_b64 !== "string"
  ) {
    throw new Error("Malformed encrypted token file fields.");
  }
  const salt = Buffer.from(bundle.salt_b64, "base64");
  const iv = Buffer.from(bundle.iv_b64, "base64");
  const tag = Buffer.from(bundle.tag_b64, "base64");
  const ciphertext = Buffer.from(bundle.ciphertext_b64, "base64");
  if (salt.length < 16 || iv.length !== 12 || tag.length !== 16) {
    throw new Error("Invalid cryptographic parameters in encrypted token file.");
  }
  const { N, r, p } = bundle.scrypt;
  if (
    !Number.isInteger(N) ||
    N < 1024 ||
    N > 1_048_576 ||
    (N & (N - 1)) !== 0 ||
    !Number.isInteger(r) ||
    r < 1 ||
    r > 16 ||
    !Number.isInteger(p) ||
    p < 1 ||
    p > 8
  ) {
    throw new Error("Invalid scrypt parameters in encrypted token file.");
  }
  const maxmem = Math.min(512 * 1024 * 1024, Math.max(256 * 1024 * 1024, 256 * N * r));
  const key = crypto.scryptSync(passphrase, salt, 32, { N, r, p, maxmem });
  try {
    const decipher = crypto.createDecipheriv("aes-256-gcm", key, iv);
    decipher.setAAD(ENCRYPTED_AAD);
    decipher.setAuthTag(tag);
    const plaintext = Buffer.concat([decipher.update(ciphertext), decipher.final()]).toString("utf8");
    return decodeCredentialPayload(plaintext);
  } catch {
    throw new Error("Failed to decrypt token file. Check your passphrase or ensure token.enc was not modified.");
  } finally {
    key.fill(0);
  }
}

/**
 * Atomically write passphrase-encrypted token.enc (0600) and verify read-back before returning.
 */
export function storeEncryptedCredential(
  payload: ProtectedCredentialPayload,
  passphrase: string,
  sessionDir: string,
  scryptParams: { N: number; r: number; p: number } = DEFAULT_SCRYPT_PARAMS,
): string {
  fs.mkdirSync(sessionDir, { recursive: true, mode: 0o700 });
  const bundle = encryptCredentialWithPassphrase(payload, passphrase, scryptParams);
  const target = encryptedTokenPath(sessionDir);
  const tmp = `${target}.tmp.${process.pid}.${crypto.randomBytes(4).toString("hex")}`;
  try {
    fs.writeFileSync(tmp, JSON.stringify(bundle, null, 2), { mode: 0o600 });
    fs.renameSync(tmp, target);
    const verified = loadEncryptedCredential(passphrase, sessionDir);
    if (
      verified.deviceToken !== payload.deviceToken ||
      verified.boundServerUrl !== normalizeTrustedServerUrl(payload.serverUrl) ||
      verified.boundDeviceId !== payload.deviceId
    ) {
      throw new Error("Encrypted token verification failed after write.");
    }
    return target;
  } catch (err) {
    try {
      if (fs.existsSync(tmp)) fs.unlinkSync(tmp);
    } catch {
      // ignore cleanup error
    }
    throw err;
  }
}

export function loadEncryptedCredential(passphrase: string, sessionDir: string): LoadedCredential {
  const target = encryptedTokenPath(sessionDir);
  if (!fs.existsSync(target)) {
    throw new Error(`Encrypted token file missing at ${target}. Run \`nooops connect\` to re-pair.`);
  }
  let parsed: EncryptedTokenFile;
  try {
    parsed = JSON.parse(fs.readFileSync(target, "utf8")) as EncryptedTokenFile;
  } catch {
    throw new Error(`Encrypted token file at ${target} is unreadable.`);
  }
  return decryptCredentialWithPassphrase(parsed, passphrase);
}

export function loadTokenFromEnv(env: NodeJS.ProcessEnv = process.env): string | null {
  const raw = env.NOOOPS_DEVICE_TOKEN?.trim();
  return raw ? raw : null;
}

export function describeProtectionLevel(
  storage: TokenStorageBackend | undefined,
  opts: { sessionFile: string; sessionDir: string; legacyUnbound?: boolean; daemonProtectionMode?: string },
): string {
  if (storage === "env") {
    return "Environment variable (NOOOPS_DEVICE_TOKEN - less secure, container/automation fallback; not saved to disk)";
  }
  if (storage === "systemd-daemon") {
    if (opts.daemonProtectionMode === "systemd-tpm2") {
      return "nooopsd service (systemd-creds TPM2, server-bound, user-isolated)";
    }
    if (opts.daemonProtectionMode === "systemd-host-key") {
      return "nooopsd service (systemd-creds host key - full disk backups may include host key, user-isolated)";
    }
    return `nooopsd service (${opts.daemonProtectionMode ?? "isolated daemon"}, server-bound)`;
  }
  if (storage === "keychain") {
    const base =
      process.platform === "win32"
        ? "Windows account encryption (DPAPI)"
        : process.platform === "linux"
          ? "OS Keychain (secret-tool)"
          : "OS Keychain";
    const note = "protects token at rest on disk; same-user process isolation requires nooopsd";
    return opts.legacyUnbound
      ? `${base} (legacy unbound format - run \`nooops migrate\` to bind trusted server; ${note})`
      : `${base} (server-bound, ${note})`;
  }
  if (storage === "passphrase-file") {
    return `Passphrase-encrypted file (${encryptedTokenPath(opts.sessionDir)}, server-bound, at-rest protection; same-user process isolation requires nooopsd)`;
  }
  return `Legacy unencrypted file (${opts.sessionFile}) - run \`nooops migrate\` to protect your token`;
}
