const te = new TextEncoder();
const td = new TextDecoder();

// Cloudflare Workers WebCrypto caps each PBKDF2 call at 100,000 iterations.
// Stronger hashes chain 6x 100,000-iteration PBKDF2-SHA256 rounds (600,000 total).
export const LOGIN_PBKDF2_ITERATIONS = 100_000;
export const BACKUP_PBKDF2_ITERATIONS = 600_000;
export const MIN_BACKUP_PBKDF2_ITERATIONS = 100_000;
export const MAX_BACKUP_PBKDF2_ITERATIONS = 1_000_000;
export const STRONG_PBKDF2_ITERATIONS = 600_000;
export const PASSWORD_KDF_LEGACY = "pbkdf2-sha256-100k";
export const PASSWORD_KDF_CHAINED_600K = "pbkdf2-sha256-chained-600k";
const WORKER_PBKDF2_MAX_PER_CALL = 100_000;
const TOTP_PERIOD_SECS = 30;
const TOTP_DIGITS = 6;
const BASE32_ALPHABET = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

export type Bytes = Uint8Array<ArrayBuffer>;

export function toBase64(bytes: Uint8Array): string {
  let bin = "";
  for (let i = 0; i < bytes.length; i++) {
    bin += String.fromCharCode(bytes[i]!);
  }
  return btoa(bin);
}

export function fromBase64(b64: string): Bytes {
  const bin = atob(b64);
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) {
    out[i] = bin.charCodeAt(i);
  }
  return out;
}

export function randomBytes(len: number): Bytes {
  const out = new Uint8Array(new ArrayBuffer(len));
  crypto.getRandomValues(out);
  return out;
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i]! ^ b[i]!;
  }
  return diff === 0;
}

export async function sha256Hex(input: string): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", te.encode(input));
  return Array.from(new Uint8Array(digest))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

/**
 * Keyed HMAC-SHA256 digest (hex) using KEK material with explicit domain separation
 * for low-entropy / short-lived codes (email verification codes, approver pair codes).
 */
export async function hmacSha256Hex(
  kekBase64: string,
  domain: string,
  message: string,
): Promise<string> {
  const raw = fromBase64(kekBase64.trim());
  const hmacKey = await crypto.subtle.importKey(
    "raw",
    raw,
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const payload = te.encode(`nooops-hmac-v1|${domain.length}:${domain}|${message}`);
  const sig = await crypto.subtle.sign("HMAC", hmacKey, payload);
  return Array.from(new Uint8Array(sig))
    .map((b) => b.toString(16).padStart(2, "0"))
    .join("");
}

export function generateToken(prefix: string, byteLen = 32): string {
  const raw = randomBytes(byteLen);
  const b64url = toBase64(raw).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
  return `${prefix}${b64url}`;
}

export interface KekEnvLike {
  KEK_B64: string;
  KEK_VERSION?: string;
  KEK_KEYRING_JSON?: string;
}

export function activeKekVersion(env: { KEK_VERSION?: string }): number {
  const parsed = Number(env.KEK_VERSION || "1");
  if (!Number.isInteger(parsed) || parsed < 1) {
    throw new Error("KEK_VERSION must be a positive integer");
  }
  return parsed;
}

export async function importKek(kekBase64: string): Promise<CryptoKey> {
  const raw = fromBase64(kekBase64.trim());
  if (raw.length !== 32) {
    throw new Error("KEK must be a 32-byte (256-bit) base64 key");
  }
  return crypto.subtle.importKey("raw", raw, { name: "AES-GCM" }, false, ["encrypt", "decrypt"]);
}

export async function importKekForVersion(env: KekEnvLike, version?: number | null): Promise<CryptoKey> {
  const activeVer = activeKekVersion(env);
  const targetVer = version ?? activeVer;
  if (!Number.isInteger(targetVer) || targetVer < 1) {
    throw new Error(`Invalid KEK version: ${String(version)}`);
  }
  if (env.KEK_KEYRING_JSON && env.KEK_KEYRING_JSON.trim()) {
    let parsed: unknown;
    try {
      parsed = JSON.parse(env.KEK_KEYRING_JSON);
    } catch {
      throw new Error("Invalid KEK_KEYRING_JSON: must be valid JSON object");
    }
    if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) {
      throw new Error("Invalid KEK_KEYRING_JSON: must be a version-to-key map");
    }
    const candidate = (parsed as Record<string, unknown>)[String(targetVer)];
    if (typeof candidate === "string" && candidate.trim()) {
      return importKek(candidate);
    }
  }
  if (targetVer === activeVer || (!env.KEK_KEYRING_JSON && targetVer === 1)) {
    return importKek(env.KEK_B64);
  }
  throw new Error(`KEK version ${targetVer} is not available in KEK_KEYRING_JSON`);
}

export function buildSecretAad(parts: {
  secretId: string;
  orgId: string;
  repoId?: string | null;
  envId?: string | null;
  service: string;
}): string {
  return `${parts.secretId}|${parts.orgId}|${parts.repoId ?? ""}|${parts.envId ?? ""}|${parts.service}`;
}

function lp(val: string | null | undefined): string {
  const s = val ?? "";
  return `${s.length}:${s}`;
}

/**
 * Collision-free length-prefixed AAD for envelope-encrypted (enc_scheme = 2) tenant secrets.
 */
export function buildSecretAadV2(parts: {
  adminId: string;
  secretId: string;
  orgId: string;
  repoId?: string | null;
  envId?: string | null;
  service: string;
}): string {
  return `nooops-secret-v2|${lp(parts.adminId)}|${lp(parts.secretId)}|${lp(parts.orgId)}|${lp(parts.repoId)}|${lp(parts.envId)}|${lp(parts.service)}`;
}

function buildAdminDekAad(adminId: string, kekVersion: number): string {
  return `nooops-admin-dek-v1|${lp(adminId)}|v:${kekVersion}`;
}

export async function getOrCreateAdminDek(
  db: D1Database,
  env: KekEnvLike,
  adminId: string,
): Promise<{ dek: CryptoKey; kekVersion: number }> {
  if (!adminId) {
    throw new Error("Missing adminId for tenant DEK lookup");
  }
  let row = await db
    .prepare(
      "SELECT wrapped_dek_b64, dek_iv_b64, kek_version FROM admin_deks WHERE admin_id = ?",
    )
    .bind(adminId)
    .first<{ wrapped_dek_b64: string; dek_iv_b64: string; kek_version: number }>();

  if (!row) {
    const kekVersion = activeKekVersion(env);
    const kek = await importKekForVersion(env, kekVersion);
    const rawDek = randomBytes(32);
    const dekB64 = toBase64(rawDek);
    const wrapped = await encryptWithAad(
      kek,
      dekB64,
      buildAdminDekAad(adminId, kekVersion),
    );
    const now = Date.now();
    await db
      .prepare(
        `INSERT OR IGNORE INTO admin_deks (admin_id, wrapped_dek_b64, dek_iv_b64, kek_version, created_at, rotated_at)
         VALUES (?, ?, ?, ?, ?, ?)`,
      )
      .bind(adminId, wrapped.ciphertextB64, wrapped.ivB64, kekVersion, now, now)
      .run();

    row = await db
      .prepare(
        "SELECT wrapped_dek_b64, dek_iv_b64, kek_version FROM admin_deks WHERE admin_id = ?",
      )
      .bind(adminId)
      .first<{ wrapped_dek_b64: string; dek_iv_b64: string; kek_version: number }>();
  }

  if (!row) {
    throw new Error("Failed to provision tenant DEK");
  }

  const kek = await importKekForVersion(env, row.kek_version);
  const unwrappedB64 = await decryptWithAad(
    kek,
    row.wrapped_dek_b64,
    row.dek_iv_b64,
    buildAdminDekAad(adminId, row.kek_version),
  );
  const rawDek = fromBase64(unwrappedB64);
  if (rawDek.length !== 32) {
    throw new Error("Corrupt tenant DEK length");
  }
  const dek = await crypto.subtle.importKey("raw", rawDek, { name: "AES-GCM" }, false, [
    "encrypt",
    "decrypt",
  ]);
  return { dek, kekVersion: row.kek_version };
}

export async function encryptTenantSecret(
  db: D1Database,
  env: KekEnvLike,
  adminId: string,
  parts: {
    secretId: string;
    orgId: string;
    repoId?: string | null;
    envId?: string | null;
    service: string;
  },
  plaintext: string,
): Promise<{ ciphertextB64: string; ivB64: string; kekVersion: number; encScheme: 2 }> {
  const { dek, kekVersion } = await getOrCreateAdminDek(db, env, adminId);
  const aad = buildSecretAadV2({ adminId, ...parts });
  const enc = await encryptWithAad(dek, plaintext, aad);
  return {
    ciphertextB64: enc.ciphertextB64,
    ivB64: enc.ivB64,
    kekVersion,
    encScheme: 2,
  };
}

export async function decryptTenantSecret(
  db: D1Database,
  env: KekEnvLike,
  adminId: string | null | undefined,
  row: {
    id: string;
    org_id: string;
    repo_id?: string | null;
    env_id?: string | null;
    service: string;
    ciphertext_b64: string;
    iv_b64: string;
    kek_version?: number | null;
    enc_scheme?: number | null;
  },
): Promise<string> {
  const scheme = row.enc_scheme ?? 1;
  if (scheme === 2) {
    if (!adminId) {
      throw new Error("Missing tenant adminId for enc_scheme=2 secret decryption");
    }
    const { dek } = await getOrCreateAdminDek(db, env, adminId);
    const aad = buildSecretAadV2({
      adminId,
      secretId: row.id,
      orgId: row.org_id,
      repoId: row.repo_id,
      envId: row.env_id,
      service: row.service,
    });
    return decryptWithAad(dek, row.ciphertext_b64, row.iv_b64, aad);
  }
  const kek = await importKekForVersion(env, row.kek_version ?? 1);
  const aad = buildSecretAad({
    secretId: row.id,
    orgId: row.org_id,
    repoId: row.repo_id,
    envId: row.env_id,
    service: row.service,
  });
  return decryptWithAad(kek, row.ciphertext_b64, row.iv_b64, aad);
}

export async function encryptWithAad(
  kek: CryptoKey,
  plaintext: string,
  aad: string,
): Promise<{ ciphertextB64: string; ivB64: string }> {
  return encryptBytesWithAad(kek, te.encode(plaintext), aad);
}

export async function encryptBytesWithAad(
  kek: CryptoKey,
  plaintext: Bytes,
  aad: string,
): Promise<{ ciphertextB64: string; ivB64: string }> {
  const iv = randomBytes(12);
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: te.encode(aad) },
    kek,
    plaintext,
  );
  return { ciphertextB64: toBase64(new Uint8Array(ct)), ivB64: toBase64(iv) };
}

export async function decryptWithAad(
  kek: CryptoKey,
  ciphertextB64: string,
  ivB64: string,
  aad: string,
): Promise<string> {
  return td.decode(await decryptBytesWithAad(kek, ciphertextB64, ivB64, aad));
}

export async function decryptBytesWithAad(
  kek: CryptoKey,
  ciphertextB64: string,
  ivB64: string,
  aad: string,
): Promise<Bytes> {
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv: fromBase64(ivB64), additionalData: te.encode(aad) },
    kek,
    fromBase64(ciphertextB64),
  );
  return new Uint8Array(pt);
}

async function derivePbkdf2KeyBytes(
  secret: string | Bytes,
  salt: Bytes,
  iterations: number,
): Promise<Bytes> {
  const raw = typeof secret === "string" ? te.encode(secret) : secret;
  const baseKey = await crypto.subtle.importKey("raw", raw, "PBKDF2", false, [
    "deriveBits",
  ]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", hash: "SHA-256", salt, iterations },
    baseKey,
    256,
  );
  return new Uint8Array(bits);
}

async function deriveChainedPbkdf2KeyBytes(
  secret: string,
  salt: Bytes,
  totalIterations: number,
): Promise<Bytes> {
  const rounds = Math.max(1, Math.ceil(totalIterations / WORKER_PBKDF2_MAX_PER_CALL));
  const perRound = Math.min(WORKER_PBKDF2_MAX_PER_CALL, Math.max(1, Math.floor(totalIterations / rounds)));
  let current: string | Bytes = secret;
  for (let i = 0; i < rounds; i++) {
    current = await derivePbkdf2KeyBytes(current, salt, perRound);
  }
  return current as Bytes;
}

export async function hashPassword(
  password: string,
  iterations = STRONG_PBKDF2_ITERATIONS,
  kdf = iterations > WORKER_PBKDF2_MAX_PER_CALL ? PASSWORD_KDF_CHAINED_600K : PASSWORD_KDF_LEGACY,
): Promise<{ hashB64: string; saltB64: string; kdf: string; iterations: number }> {
  const salt = randomBytes(16);
  const derived = kdf === PASSWORD_KDF_CHAINED_600K
    ? await deriveChainedPbkdf2KeyBytes(password, salt, iterations)
    : await derivePbkdf2KeyBytes(password, salt, iterations);
  return { hashB64: toBase64(derived), saltB64: toBase64(salt), kdf, iterations };
}

export async function verifyPassword(
  password: string,
  storedHashB64: string,
  saltB64: string,
  iterations = LOGIN_PBKDF2_ITERATIONS,
  kdf = iterations > WORKER_PBKDF2_MAX_PER_CALL ? PASSWORD_KDF_CHAINED_600K : PASSWORD_KDF_LEGACY,
): Promise<boolean> {
  if (kdf !== PASSWORD_KDF_CHAINED_600K && kdf !== PASSWORD_KDF_LEGACY) {
    return false;
  }
  if (!Number.isInteger(iterations) || iterations < 1 || iterations > MAX_BACKUP_PBKDF2_ITERATIONS) {
    return false;
  }
  const salt = fromBase64(saltB64);
  const stored = fromBase64(storedHashB64);
  const derived = kdf === PASSWORD_KDF_CHAINED_600K
    ? await deriveChainedPbkdf2KeyBytes(password, salt, iterations)
    : await derivePbkdf2KeyBytes(password, salt, iterations);
  return constantTimeEqual(derived, stored);
}

// ── RFC 6238 TOTP (HMAC-SHA1, 6 digits, 30s period) ─────────────────────────

export function toBase32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = "";
  for (let i = 0; i < bytes.length; i++) {
    value = (value << 8) | bytes[i]!;
    bits += 8;
    while (bits >= 5) {
      out += BASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) {
    out += BASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return out;
}

export function fromBase32(input: string): Bytes {
  const clean = input.toUpperCase().replace(/=+$/, "").replace(/\s+/g, "");
  let bits = 0;
  let value = 0;
  const out: number[] = [];
  for (const ch of clean) {
    const idx = BASE32_ALPHABET.indexOf(ch);
    if (idx === -1) throw new Error("Invalid Base32 character");
    value = (value << 5) | idx;
    bits += 5;
    if (bits >= 8) {
      out.push((value >>> (bits - 8)) & 0xff);
      bits -= 8;
    }
  }
  return new Uint8Array(new Uint8Array(out));
}

export function generateTotpSecretBase32(): string {
  return toBase32(randomBytes(20));
}

export function buildOtpAuthUri(accountName: string, secretBase32: string, issuer = "NoOops"): string {
  const label = encodeURIComponent(`${issuer}:${accountName}`);
  const iss = encodeURIComponent(issuer);
  return `otpauth://totp/${label}?secret=${secretBase32}&issuer=${iss}&algorithm=SHA1&digits=6&period=30`;
}

export async function generateTotpAtStep(secretBytes: Bytes, step: number): Promise<string> {
  const counter = new Uint8Array(8);
  const view = new DataView(counter.buffer);
  view.setUint32(0, Math.floor(step / 0x1_0000_0000), false);
  view.setUint32(4, step >>> 0, false);

  const key = await crypto.subtle.importKey(
    "raw",
    secretBytes,
    { name: "HMAC", hash: "SHA-1" },
    false,
    ["sign"],
  );
  const hmac = new Uint8Array(await crypto.subtle.sign("HMAC", key, counter));
  const offset = hmac[hmac.length - 1]! & 0x0f;
  const code =
    (((hmac[offset]! & 0x7f) << 24) |
      ((hmac[offset + 1]! & 0xff) << 16) |
      ((hmac[offset + 2]! & 0xff) << 8) |
      (hmac[offset + 3]! & 0xff)) %
    10 ** TOTP_DIGITS;
  return code.toString().padStart(TOTP_DIGITS, "0");
}

/**
 * Verifies a 6-digit TOTP code within ±1 step (30s) and returns the matched
 * timestep so callers can enforce atomic single-use replay protection in D1.
 */
export async function verifyTotpCode(
  secretBase32: string,
  code: string,
  nowMs = Date.now(),
): Promise<{ valid: true; step: number } | { valid: false }> {
  const clean = code.trim();
  if (!/^\d{6}$/.test(clean)) return { valid: false };

  const secretBytes = fromBase32(secretBase32);
  const currentStep = Math.floor(nowMs / 1000 / TOTP_PERIOD_SECS);
  const codeBytes = te.encode(clean);

  for (const delta of [-1, 0, 1]) {
    const step = currentStep + delta;
    const expected = await generateTotpAtStep(secretBytes, step);
    if (constantTimeEqual(codeBytes, te.encode(expected))) {
      return { valid: true, step };
    }
  }
  return { valid: false };
}

// ── Passphrase-Encrypted .nooops-backup Bundle ──────────────────────────────

export interface BackupBundle {
  format: "nooops-backup-v1";
  kdf: "PBKDF2-SHA256" | "PBKDF2-SHA256-CHAINED";
  iterations: number;
  salt_b64: string;
  iv_b64: string;
  ciphertext_b64: string;
}

export async function encryptBackup(
  passphrase: string,
  payloadJson: string,
  iterations = BACKUP_PBKDF2_ITERATIONS,
): Promise<BackupBundle> {
  const salt = randomBytes(16);
  const iv = randomBytes(12);
  const useChained = iterations > WORKER_PBKDF2_MAX_PER_CALL;
  const keyBytes = useChained
    ? await deriveChainedPbkdf2KeyBytes(passphrase, salt, iterations)
    : await derivePbkdf2KeyBytes(passphrase, salt, iterations);
  const aesKey = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [
    "encrypt",
  ]);
  const aad = te.encode("nooops-backup-v1");
  const ct = await crypto.subtle.encrypt(
    { name: "AES-GCM", iv, additionalData: aad },
    aesKey,
    te.encode(payloadJson),
  );
  return {
    format: "nooops-backup-v1",
    kdf: useChained ? "PBKDF2-SHA256-CHAINED" : "PBKDF2-SHA256",
    iterations,
    salt_b64: toBase64(salt),
    iv_b64: toBase64(iv),
    ciphertext_b64: toBase64(new Uint8Array(ct)),
  };
}

export async function decryptBackup(passphrase: string, bundle: BackupBundle): Promise<string> {
  if (
    !bundle ||
    typeof bundle !== "object" ||
    bundle.format !== "nooops-backup-v1" ||
    (bundle.kdf !== "PBKDF2-SHA256" && bundle.kdf !== "PBKDF2-SHA256-CHAINED")
  ) {
    throw new Error("Unsupported backup format");
  }
  if (
    typeof bundle.iterations !== "number" ||
    !Number.isInteger(bundle.iterations) ||
    bundle.iterations < MIN_BACKUP_PBKDF2_ITERATIONS ||
    bundle.iterations > MAX_BACKUP_PBKDF2_ITERATIONS
  ) {
    throw new Error("Invalid backup KDF iterations");
  }
  if (
    typeof bundle.salt_b64 !== "string" ||
    typeof bundle.iv_b64 !== "string" ||
    typeof bundle.ciphertext_b64 !== "string"
  ) {
    throw new Error("Malformed backup bundle");
  }
  const salt = fromBase64(bundle.salt_b64);
  const iv = fromBase64(bundle.iv_b64);
  if (salt.length < 16 || iv.length !== 12) {
    throw new Error("Invalid backup cryptographic parameters");
  }
  const keyBytes = bundle.kdf === "PBKDF2-SHA256-CHAINED"
    ? await deriveChainedPbkdf2KeyBytes(passphrase, salt, bundle.iterations)
    : await derivePbkdf2KeyBytes(passphrase, salt, bundle.iterations);
  const aesKey = await crypto.subtle.importKey("raw", keyBytes, { name: "AES-GCM" }, false, [
    "decrypt",
  ]);
  const pt = await crypto.subtle.decrypt(
    { name: "AES-GCM", iv, additionalData: te.encode("nooops-backup-v1") },
    aesKey,
    fromBase64(bundle.ciphertext_b64),
  );
  return td.decode(pt);
}
