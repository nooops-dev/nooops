import { Hono } from "hono";
import { sanitizeSingleLineText, type DevicePolicyPreset } from "@nooops/shared";
import type { Env } from "./env.js";
import { notSuspended, verifyAdminTotpStepUp, type AdminContext } from "./auth.js";
import { recordAudit, type RecordAuditParams } from "./audit.js";
import {
  constantTimeEqual,
  decryptWithAad,
  encryptWithAad,
  fromBase64,
  getOrCreateAdminDek,
  importKekForVersion,
  randomBytes,
  sha256Hex,
  toBase64,
  type Bytes,
} from "./crypto.js";
import { clientIp } from "./device.js";
import { DECOY_TOKEN_PREFIX, decoyUnauthorizedResponse, handleDecoyTrigger } from "./decoy.js";
import { pruneEmptyMissingRepos } from "./notifications.js";
import { checkAndIncrementRateLimit } from "./ratelimit.js";
import {
  DEFAULT_HOLD_MS,
  DEFAULT_POLL_MS,
  MASTER_RULE_ID,
  evaluateRiskRules,
  gateRiskyRequest,
  loadCustomApprovalRules,
  loadDisabledRules,
  recordApprovalConsumed,
} from "./approvals.js";
import { notifyApprover } from "./approvers.js";

export type SigningKeyPreset = "openface-witness" | "raw-prefixed";
export const SIGNING_KEYS_MAX = 50;
const NAME_MAX = 80;
const WITNESS_ID_RE = /^[A-Za-z0-9._-]{1,64}$/;
const HEX_64_RE = /^[0-9a-f]{64}$/;
const HEX_128_RE = /^[0-9a-f]{128}$/;
const MAX_SIGN_BODY_BYTES = 128 * 1024;
const MAX_RAW_MESSAGE_BYTES = 64 * 1024;
const MAX_PREFIX_BYTES = 256;
const OPENFACE_WITNESSES_URL = "https://openface.co/api/v1/witnesses";
const OPENFACE_FETCH_TIMEOUT_MS = 6_000;
const OPENFACE_MAX_BYTES = 256 * 1024;

// ASN.1 DER prefixes for Ed25519 keys in WebCrypto.
const ED25519_PKCS8_PREFIX = new Uint8Array([
  0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06,
  0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20,
]);
const ED25519_SPKI_PREFIX = new Uint8Array([
  0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65,
  0x70, 0x03, 0x21, 0x00,
]);

const OWNED = "org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)";
const READ_ONLY_PRESETS = new Set(["read-only"]);
const te = new TextEncoder();
const nowSecs = () => Math.floor(Date.now() / 1000);
const lp = (s: string | null | undefined) => {
  const v = s ?? "";
  return `${v.length}:${v}`;
};
const keyAad = (adminId: string, keyId: string, preset: SigningKeyPreset, pubHex: string) =>
  `nooops-signing-key-v1|${lp(adminId)}|${lp(keyId)}|${lp(preset)}|${lp(pubHex)}`;
const keyAadV2 = (
  adminId: string,
  keyId: string,
  preset: SigningKeyPreset,
  pubHex: string,
  orgId: string,
  repoId: string | null,
  envId: string | null,
  configJson: string,
) =>
  `nooops-signing-key-v2|${lp(adminId)}|${lp(keyId)}|${lp(preset)}|${lp(pubHex)}|${lp(orgId)}|${lp(repoId)}|${lp(envId)}|${lp(configJson)}`;

async function decryptSigningSeed(
  dek: CryptoKey,
  adminId: string,
  row: Pick<StoredSigningKey, "id" | "preset" | "public_key_hex" | "org_id" | "repo_id" | "env_id" | "config_json" | "private_key_enc" | "private_key_iv">,
): Promise<string> {
  try {
    return await decryptWithAad(
      dek,
      row.private_key_enc,
      row.private_key_iv,
      keyAadV2(adminId, row.id, row.preset, row.public_key_hex, row.org_id, row.repo_id, row.env_id, row.config_json),
    );
  } catch {
    // Dual-read fallback for keys encrypted before placement/config AAD binding (v1).
    return await decryptWithAad(
      dek,
      row.private_key_enc,
      row.private_key_iv,
      keyAad(adminId, row.id, row.preset, row.public_key_hex),
    );
  }
}

// ── Hex & Base64url helpers ──────────────────────────────────────────────────

function toHex(bytes: Uint8Array): string {
  let out = "";
  for (let i = 0; i < bytes.length; i++) out += bytes[i]!.toString(16).padStart(2, "0");
  return out;
}

function fromHex(hex: string): Bytes | null {
  if (hex.length % 2 !== 0 || !/^[0-9a-fA-F]*$/.test(hex)) return null;
  const out = new Uint8Array(new ArrayBuffer(hex.length / 2));
  for (let i = 0; i < out.length; i++) out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  return out;
}

function fromBase64Url(s: string): Bytes {
  const pad = s.length % 4 === 0 ? "" : "=".repeat(4 - (s.length % 4));
  return fromBase64(s.replace(/-/g, "+").replace(/_/g, "/") + pad);
}

// ── Ed25519 curve validation & WebCrypto helpers ────────────────────────────

const ED_P = (1n << 255n) - 19n;

function modP(a: bigint): bigint {
  const r = a % ED_P;
  return r >= 0n ? r : r + ED_P;
}

function modPow(base: bigint, exp: bigint, mod: bigint): bigint {
  let res = 1n;
  let b = ((base % mod) + mod) % mod;
  let e = exp;
  while (e > 0n) {
    if (e & 1n) res = (res * b) % mod;
    b = (b * b) % mod;
    e >>= 1n;
  }
  return res;
}

const ED_D = modP(-121665n * modPow(121666n, ED_P - 2n, ED_P));
const ED_SQRT_M1 = modPow(2n, (ED_P - 1n) / 4n, ED_P);

interface ProjPoint {
  X: bigint;
  Y: bigint;
  Z: bigint;
}

function edDouble(p: ProjPoint): ProjPoint {
  // Extended/projective twisted Edwards doubling (a = -1)
  const A = modP(p.X * p.X);
  const B = modP(p.Y * p.Y);
  const C = modP(2n * p.Z * p.Z);
  const D = modP(-A);
  const E = modP((p.X + p.Y) * (p.X + p.Y) - A - B);
  const G = modP(D + B);
  const F = modP(G - C);
  const H = modP(D - B);
  return {
    X: modP(E * F),
    Y: modP(G * H),
    Z: modP(F * G),
  };
}

/**
 * Rejects non-canonical y (>= p), non-canonical sign bit for x = 0, points off the
 * twisted Edwards curve, and all 8 small-order / torsion points ([8]P == identity).
 */
export function isValidCanonicalEd25519Point(bytes: Uint8Array): boolean {
  if (bytes.length !== 32) return false;
  const sign = (bytes[31]! >> 7) & 1;
  let y = 0n;
  for (let i = 0; i < 32; i++) {
    const b = i === 31 ? bytes[i]! & 0x7f : bytes[i]!;
    y |= BigInt(b) << BigInt(i * 8);
  }
  if (y >= ED_P) return false;

  const y2 = modP(y * y);
  const u = modP(y2 - 1n);
  const v = modP(ED_D * y2 + 1n);
  if (v === 0n) return false;

  let x = modP(u * modPow(v, 3n, ED_P) * modPow(modP(u * modPow(v, 7n, ED_P)), (ED_P - 5n) / 8n, ED_P));
  const check = modP(v * x * x);
  if (check === modP(-u)) {
    x = modP(x * ED_SQRT_M1);
  } else if (check !== u) {
    return false;
  }
  if (x === 0n && sign === 1) return false;
  if ((x & 1n) !== BigInt(sign)) x = modP(-x);

  // [8]P == identity iff P lies in the 8-element torsion subgroup.
  const q = edDouble(edDouble(edDouble({ X: x, Y: y, Z: 1n })));
  if (q.X === 0n && modP(q.Y - q.Z) === 0n) return false;
  return true;
}

function buildPkcs8(seed: Uint8Array): Bytes {
  const out = new Uint8Array(new ArrayBuffer(ED25519_PKCS8_PREFIX.length + 32));
  out.set(ED25519_PKCS8_PREFIX, 0);
  out.set(seed, ED25519_PKCS8_PREFIX.length);
  return out;
}

function buildSpki(pub: Uint8Array): Bytes {
  const out = new Uint8Array(new ArrayBuffer(ED25519_SPKI_PREFIX.length + 32));
  out.set(ED25519_SPKI_PREFIX, 0);
  out.set(pub, ED25519_SPKI_PREFIX.length);
  return out;
}

export async function deriveEd25519PublicKey(seed: Uint8Array): Promise<string> {
  if (seed.length !== 32) throw new Error("Ed25519 seed must be 32 bytes");
  const pkcs8 = buildPkcs8(seed);
  try {
    const priv = await crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", true, ["sign"]);
    const jwk = await crypto.subtle.exportKey("jwk", priv) as { x?: string };
    if (!jwk.x) throw new Error("Could not derive Ed25519 public key");
    const pubBytes = fromBase64Url(jwk.x);
    if (!isValidCanonicalEd25519Point(pubBytes)) {
      throw new Error("Derived Ed25519 public key is not a valid canonical point");
    }
    return toHex(pubBytes);
  } finally {
    pkcs8.fill(0);
  }
}

export async function generateEd25519KeyMaterial(): Promise<{ seedHex: string; publicKeyHex: string }> {
  const seed = randomBytes(32);
  try {
    const publicKeyHex = await deriveEd25519PublicKey(seed);
    return { seedHex: toHex(seed), publicKeyHex };
  } finally {
    seed.fill(0);
  }
}

export async function importEd25519KeyMaterial(
  raw: unknown,
): Promise<{ ok: true; seedHex: string; publicKeyHex: string } | { ok: false; error: string }> {
  if (typeof raw !== "string") return { ok: false, error: "Provide a 64-hex seed or 128-hex Ed25519 private key" };
  const clean = raw.trim().toLowerCase();
  if (!HEX_64_RE.test(clean) && !HEX_128_RE.test(clean)) {
    return { ok: false, error: "Private key must be 64 hex characters (32-byte seed) or 128 hex characters (Go Ed25519 key)" };
  }
  const bytes = fromHex(clean);
  if (!bytes) return { ok: false, error: "Invalid hex encoding" };
  const seed = new Uint8Array(new ArrayBuffer(32));
  seed.set(bytes.subarray(0, 32), 0);
  try {
    const publicKeyHex = await deriveEd25519PublicKey(seed);
    if (bytes.length === 64) {
      const suppliedPub = bytes.subarray(32, 64);
      if (!isValidCanonicalEd25519Point(suppliedPub)) {
        return { ok: false, error: "The public key half of the imported key is not a valid canonical Ed25519 point" };
      }
      const derivedPub = fromHex(publicKeyHex)!;
      if (!constantTimeEqual(suppliedPub, derivedPub)) {
        return { ok: false, error: "The public key half does not match the private key seed" };
      }
    }
    return { ok: true, seedHex: toHex(seed), publicKeyHex };
  } catch {
    return { ok: false, error: "Could not import Ed25519 private key" };
  } finally {
    bytes.fill(0);
    seed.fill(0);
  }
}

export async function signAndVerifyEd25519(
  seedHex: string,
  expectedPubHex: string,
  message: Bytes,
): Promise<string> {
  const seed = fromHex(seedHex);
  const pub = fromHex(expectedPubHex);
  if (!seed || seed.length !== 32 || !pub || pub.length !== 32) {
    throw new Error("Stored signing key material is invalid");
  }
  if (!isValidCanonicalEd25519Point(pub)) {
    throw new Error("Stored public key is not a valid canonical Ed25519 point");
  }
  const pkcs8 = buildPkcs8(seed);
  const spki = buildSpki(pub);
  try {
    const [privKey, pubKey] = await Promise.all([
      crypto.subtle.importKey("pkcs8", pkcs8, "Ed25519", false, ["sign"]),
      crypto.subtle.importKey("spki", spki, "Ed25519", false, ["verify"]),
    ]);
    const sigBuf = await crypto.subtle.sign("Ed25519", privKey, message);
    const sig = new Uint8Array(sigBuf);
    const ok = await crypto.subtle.verify("Ed25519", pubKey, sig, message);
    if (!ok) throw new Error("Self-verification of Ed25519 signature failed");
    return toHex(sig);
  } finally {
    seed.fill(0);
    pkcs8.fill(0);
  }
}

// ── Config & validation helpers ──────────────────────────────────────────────

interface SigningKeyConfig {
  witness_id?: string;
  prefix?: string;
  allow_legacy_v1?: boolean;
  require_approval?: boolean;
}

interface StoredSigningKey {
  id: string;
  org_id: string;
  repo_id: string | null;
  env_id: string | null;
  name: string;
  preset: SigningKeyPreset;
  algorithm: "ed25519";
  public_key_hex: string;
  config_json: string;
  rate_per_minute: number;
  enabled: number;
  version: number;
  private_key_enc: string;
  private_key_iv: string;
  last_signed_at: number | null;
  sign_count: number;
  created_at: number;
  updated_at: number;
}

function cleanName(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const n = sanitizeSingleLineText(raw).trim();
  return n && [...n].length <= NAME_MAX ? n : null;
}

function parseRatePerMinute(raw: unknown, fallback = 60): number | null {
  if (raw === undefined) return fallback;
  if (typeof raw !== "number" || !Number.isInteger(raw) || raw < 0 || raw > 6000) return null;
  return raw;
}

const RESERVED_PREFIX_RE = /^(?:\s*[\{\[]|sshsig|nooops|openface-witness)/i;

function parseConfig(
  preset: SigningKeyPreset,
  raw: unknown,
): { ok: true; config: SigningKeyConfig } | { ok: false; error: string } {
  const obj = raw && typeof raw === "object" && !Array.isArray(raw) ? (raw as Record<string, unknown>) : {};
  const requireApproval = obj.require_approval === true;
  if (preset === "openface-witness") {
    const witnessId = typeof obj.witness_id === "string" ? obj.witness_id.trim() : "";
    if (!WITNESS_ID_RE.test(witnessId)) {
      return { ok: false, error: "Witness ID must be 1-64 characters using letters, numbers, dots, underscores, or hyphens" };
    }
    const allowLegacyV1 = obj.allow_legacy_v1 === true;
    return {
      ok: true,
      config: {
        witness_id: witnessId,
        allow_legacy_v1: allowLegacyV1,
        ...(requireApproval ? { require_approval: true } : {}),
      },
    };
  }
  const prefix = typeof obj.prefix === "string" ? obj.prefix : "";
  const prefixBytes = te.encode(prefix);
  if (prefixBytes.length < 2 || prefixBytes.length > MAX_PREFIX_BYTES || prefix.trim().length < 2) {
    return { ok: false, error: `Prefix must be 2-${MAX_PREFIX_BYTES} UTF-8 bytes` };
  }
  if (/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/.test(prefix)) {
    return { ok: false, error: "Prefix cannot contain control characters" };
  }
  if (RESERVED_PREFIX_RE.test(prefix)) {
    return { ok: false, error: "Prefix uses a reserved protocol marker ({, [, SSHSIG, nooops, openface-witness)" };
  }
  return {
    ok: true,
    config: {
      prefix,
      ...(requireApproval ? { require_approval: true } : {}),
    },
  };
}

function safeParseConfig(json: string): SigningKeyConfig {
  try {
    const parsed = JSON.parse(json) as unknown;
    return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as SigningKeyConfig) : {};
  } catch {
    return {};
  }
}

function publicKeySummary(row: Omit<StoredSigningKey, "private_key_enc" | "private_key_iv">) {
  return {
    id: row.id,
    org_id: row.org_id,
    repo_id: row.repo_id,
    env_id: row.env_id,
    name: row.name,
    preset: row.preset,
    algorithm: row.algorithm,
    public_key_hex: row.public_key_hex,
    config: safeParseConfig(row.config_json),
    rate_per_minute: row.rate_per_minute,
    enabled: Boolean(row.enabled),
    version: row.version,
    last_signed_at: row.last_signed_at,
    sign_count: row.sign_count,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

// ── Backup / restore / purge ─────────────────────────────────────────────────

export interface BackupSigningKey {
  id: string;
  org_id: string;
  repo_id: string | null;
  env_id: string | null;
  name: string;
  preset: SigningKeyPreset;
  public_key_hex: string;
  config_json?: string;
  config?: SigningKeyConfig;
  rate_per_minute?: number;
  enabled?: number | boolean;
  seed_hex: string;
  created_at?: number;
  updated_at?: number;
}

export async function exportSigningKeys(env: Env, adminId: string): Promise<BackupSigningKey[]> {
  const rows = (await env.DB.prepare(`SELECT * FROM signing_keys WHERE ${OWNED}`).bind(adminId).all<StoredSigningKey>()).results ?? [];
  if (!rows.length) return [];
  const { dek } = await getOrCreateAdminDek(env.DB, env, adminId);
  const out: BackupSigningKey[] = [];
  for (const r of rows) {
    const seedHex = await decryptSigningSeed(dek, adminId, r);
    out.push({
      id: r.id,
      org_id: r.org_id,
      repo_id: r.repo_id,
      env_id: r.env_id,
      name: r.name,
      preset: r.preset,
      public_key_hex: r.public_key_hex,
      config_json: r.config_json,
      rate_per_minute: r.rate_per_minute,
      enabled: r.enabled,
      seed_hex: seedHex,
      created_at: r.created_at,
      updated_at: r.updated_at,
    });
  }
  return out;
}

export const purgeSigningKeys = (db: D1Database, adminId: string) =>
  db.prepare(`DELETE FROM signing_keys WHERE ${OWNED}`).bind(adminId);

export async function restoreSigningKeys(
  env: Env,
  adminId: string,
  raw: unknown,
  place: (item: BackupSigningKey) => { orgId: string; repoId: string | null; envId: string | null } | null,
  confirmLegacyOpenFace = false,
): Promise<D1PreparedStatement[] | string> {
  if (raw === undefined) return [];
  const invalid = "Backup contains an invalid signing key";
  if (!Array.isArray(raw)) return invalid;
  if (!raw.length) return [];
  if (raw.length > SIGNING_KEYS_MAX) {
    return `This backup exceeds the limit of ${SIGNING_KEYS_MAX} signing keys.`;
  }

  const mine = new Set(
    ((await env.DB.prepare(`SELECT id FROM signing_keys WHERE ${OWNED}`).bind(adminId).all<{ id: string }>()).results ?? []).map((r) => r.id),
  );
  const { dek } = await getOrCreateAdminDek(env.DB, env, adminId);
  const seen = new Set<string>();
  const now = nowSecs();
  const time = (t: unknown) => (typeof t === "number" && Number.isSafeInteger(t) && t > 0 && t <= now ? t : now);
  const stmts: D1PreparedStatement[] = [];

  for (const item of raw as BackupSigningKey[]) {
    if (
      !item ||
      typeof item.id !== "string" ||
      !/^[A-Za-z0-9._-]{1,128}$/.test(item.id) ||
      seen.has(item.id) ||
      (item.preset !== "openface-witness" && item.preset !== "raw-prefixed")
    ) {
      return invalid;
    }
    seen.add(item.id);
    const name = cleanName(item.name);
    if (!name) return invalid;
    const rate = parseRatePerMinute(item.rate_per_minute, 60);
    if (rate === null) return invalid;
    let rawCfg = item.config !== undefined ? item.config : typeof item.config_json === "string" ? safeParseConfig(item.config_json) : {};
    // Pre-0.1.17 keys always returned both signatures. Never infer consent for a new key.
    if (item.preset === "openface-witness" && rawCfg && typeof rawCfg === "object") {
      if (rawCfg.allow_legacy_v1 === undefined) {
        if (!confirmLegacyOpenFace) {
          return "This backup contains older OpenFace keys. Confirm OpenFace compatibility and enter a fresh authenticator code to restore both signatures.";
        }
        rawCfg = { ...rawCfg, allow_legacy_v1: true };
      } else if (typeof rawCfg.allow_legacy_v1 !== "boolean") return invalid;
    }
    const cfg = parseConfig(item.preset, rawCfg);
    if (!cfg.ok) return invalid;
    const imported = await importEd25519KeyMaterial(item.seed_hex);
    if (!imported.ok) return invalid;
    if (typeof item.public_key_hex === "string" && item.public_key_hex.toLowerCase() !== imported.publicKeyHex) {
      return invalid;
    }
    const at = place(item);
    if (!at) return "Backup contains a signing key without its folder";
    let id = item.id;
    if (!mine.has(id) && (await env.DB.prepare("SELECT 1 FROM signing_keys WHERE id = ?").bind(id).first())) {
      id = crypto.randomUUID();
    }
    mine.add(id);
    const configJson = JSON.stringify(cfg.config);
    const enc = await encryptWithAad(
      dek,
      imported.seedHex,
      keyAadV2(adminId, id, item.preset, imported.publicKeyHex, at.orgId, at.repoId, at.envId, configJson),
    );
    const enabled = item.enabled === false || item.enabled === 0 ? 0 : 1;
    stmts.push(
      env.DB.prepare(
        `INSERT INTO signing_keys (id, org_id, repo_id, env_id, name, preset, algorithm, public_key_hex, config_json, rate_per_minute, enabled, private_key_enc, private_key_iv, created_at, updated_at)
         VALUES (?, ?, ?, ?, ?, ?, 'ed25519', ?, ?, ?, ?, ?, ?, ?, ?)
         ON CONFLICT(id) DO UPDATE SET org_id = excluded.org_id, repo_id = excluded.repo_id, env_id = excluded.env_id,
           name = excluded.name, preset = excluded.preset, public_key_hex = excluded.public_key_hex,
           config_json = excluded.config_json, rate_per_minute = excluded.rate_per_minute, enabled = excluded.enabled,
           version = signing_keys.version + 1, private_key_enc = excluded.private_key_enc,
           private_key_iv = excluded.private_key_iv, updated_at = excluded.updated_at
         WHERE signing_keys.org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)`,
      ).bind(
        id,
        at.orgId,
        at.repoId,
        at.envId,
        name,
        item.preset,
        imported.publicKeyHex,
        configJson,
        rate,
        enabled,
        enc.ciphertextB64,
        enc.ivB64,
        time(item.created_at),
        time(item.updated_at),
        adminId,
      ),
    );
  }
  if (mine.size > SIGNING_KEYS_MAX) {
    return `This backup would take you over the limit of ${SIGNING_KEYS_MAX} signing keys. Delete some first.`;
  }
  return stmts;
}

// ── Admin routes (/api/signing-keys) ─────────────────────────────────────────

export function registerSigningKeyRoutes(routes: Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>): void {
  const audit = (
    env: Env,
    admin: AdminContext,
    req: Request,
    scope: string,
    method: string,
    path: string,
    outcome: RecordAuditParams["outcome"],
    status = 200,
  ) =>
    recordAudit({
      db: env.DB,
      ownerAdminId: admin.adminId,
      actorType: "admin",
      actorId: admin.adminId,
      ip: clientIp(req),
      scope,
      service: "signing",
      method,
      path,
      status,
      durationMs: 0,
      outcome,
    });

  const placeError = async (db: D1Database, adminId: string, org: unknown, repo: unknown, env: unknown): Promise<string | null> => {
    if (typeof org !== "string" || (repo !== null && typeof repo !== "string") || (env !== null && typeof env !== "string")) {
      return "Choose a folder or repository";
    }
    if (!(await db.prepare("SELECT 1 FROM orgs WHERE id = ? AND owner_admin_id = ?").bind(org, adminId).first())) {
      return "Account not found";
    }
    if (repo && !(await db.prepare("SELECT 1 FROM repos WHERE id = ? AND org_id = ?").bind(repo, org).first())) {
      return "Choose a folder or repository in this account";
    }
    if (env && !(repo && (await db.prepare("SELECT 1 FROM environments WHERE id = ? AND repo_id = ?").bind(env, repo).first()))) {
      return "Choose an environment in this repository";
    }
    return null;
  };

  routes.get("/signing-keys", async (c) => {
    const { adminId } = c.get("admin");
    const rows = (await c.env.DB.prepare(
      `SELECT id, org_id, repo_id, env_id, name, preset, algorithm, public_key_hex, config_json,
              rate_per_minute, enabled, version, last_signed_at, sign_count, created_at, updated_at
       FROM signing_keys WHERE ${OWNED} ORDER BY name ASC`,
    ).bind(adminId).all<Omit<StoredSigningKey, "private_key_enc" | "private_key_iv">>()).results ?? [];
    return c.json({ signing_keys: rows.map(publicKeySummary) });
  });

  routes.post("/signing-keys", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as {
      org_id?: unknown;
      repo_id?: unknown;
      env_id?: unknown;
      name?: unknown;
      preset?: unknown;
      config?: unknown;
      mode?: unknown;
      private_key_hex?: unknown;
      rate_per_minute?: unknown;
    } | null;

    const preset = body?.preset;
    if (preset !== "openface-witness" && preset !== "raw-prefixed") {
      return c.json({ error: "Choose a signing key preset" }, 400);
    }
    const name = cleanName(body?.name);
    if (!name) return c.json({ error: `Give it a name of up to ${NAME_MAX} characters` }, 400);
    const cfg = parseConfig(preset, body?.config);
    if (!cfg.ok) return c.json({ error: cfg.error }, 400);
    const rate = parseRatePerMinute(body?.rate_per_minute, 60);
    if (rate === null) return c.json({ error: "Rate limit must be an integer between 0 and 6000 per minute" }, 400);

    const org = body?.org_id as string;
    const repo = (body?.repo_id ?? null) as string | null;
    const envId = (body?.env_id ?? null) as string | null;
    const wrong = await placeError(c.env.DB, admin.adminId, org, repo, envId);
    if (wrong) return c.json({ error: wrong }, 400);

    let seedHex: string;
    let publicKeyHex: string;
    if (body?.mode === "import" || body?.private_key_hex !== undefined) {
      const imported = await importEd25519KeyMaterial(body?.private_key_hex);
      if (!imported.ok) return c.json({ error: imported.error }, 400);
      seedHex = imported.seedHex;
      publicKeyHex = imported.publicKeyHex;
    } else if (body?.mode === undefined || body?.mode === "generate") {
      const gen = await generateEd25519KeyMaterial();
      seedHex = gen.seedHex;
      publicKeyHex = gen.publicKeyHex;
    } else {
      return c.json({ error: "Choose generate or import" }, 400);
    }

    const id = crypto.randomUUID();
    const configJson = JSON.stringify(cfg.config);
    const { dek } = await getOrCreateAdminDek(c.env.DB, c.env, admin.adminId);
    const enc = await encryptWithAad(
      dek,
      seedHex,
      keyAadV2(admin.adminId, id, preset, publicKeyHex, org, repo, envId, configJson),
    );
    const now = nowSecs();
    const added = await c.env.DB.prepare(
      `INSERT INTO signing_keys (id, org_id, repo_id, env_id, name, preset, algorithm, public_key_hex, config_json, rate_per_minute, enabled, private_key_enc, private_key_iv, created_at, updated_at)
       SELECT ?, ?, ?, ?, ?, ?, 'ed25519', ?, ?, ?, 1, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) < ? FROM signing_keys WHERE ${OWNED})`,
    ).bind(
      id,
      org,
      repo,
      envId,
      name,
      preset,
      publicKeyHex,
      configJson,
      rate,
      enc.ciphertextB64,
      enc.ivB64,
      now,
      now,
      SIGNING_KEYS_MAX,
      admin.adminId,
    ).run();
    if ((added.meta?.changes ?? 0) !== 1) {
      return c.json({ error: `You can keep up to ${SIGNING_KEYS_MAX} signing keys. Delete some first.` }, 409);
    }
    await audit(c.env, admin, c.req.raw, repo ?? org, "POST", "/api/signing-keys", "signing_key_added", 201);
    return c.json({
      id,
      public_key_hex: publicKeyHex,
      preset,
      config: cfg.config,
      signing_key: {
        id,
        org_id: org,
        repo_id: repo,
        env_id: envId,
        name,
        preset,
        algorithm: "ed25519",
        public_key_hex: publicKeyHex,
        config: cfg.config,
        rate_per_minute: rate,
        enabled: true,
        version: 1,
        last_signed_at: null,
        sign_count: 0,
        created_at: now,
        updated_at: now,
      },
    }, 201);
  });

  routes.patch("/signing-keys/:id", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => null)) as {
      name?: unknown;
      org_id?: unknown;
      repo_id?: unknown;
      env_id?: unknown;
      config?: unknown;
      rate_per_minute?: unknown;
      enabled?: unknown;
      totp_code?: string;
    } | null;
    if (!body) return c.json({ error: "Nothing to change" }, 400);

    const row = await c.env.DB.prepare(
      `SELECT id, org_id, repo_id, env_id, name, preset, public_key_hex, config_json, rate_per_minute, enabled, version, private_key_enc, private_key_iv
       FROM signing_keys WHERE id = ? AND ${OWNED}`,
    ).bind(id, admin.adminId).first<StoredSigningKey>();
    if (!row) return c.json({ error: "Signing key not found" }, 404);

    const name = body.name === undefined ? row.name : cleanName(body.name);
    if (!name) return c.json({ error: `Give it a name of up to ${NAME_MAX} characters` }, 400);
    const rate = parseRatePerMinute(body.rate_per_minute, row.rate_per_minute);
    if (rate === null) return c.json({ error: "Rate limit must be an integer between 0 and 6000 per minute" }, 400);
    let enabled = row.enabled;
    if (body.enabled !== undefined) {
      if (typeof body.enabled !== "boolean") return c.json({ error: "enabled must be a boolean" }, 400);
      enabled = body.enabled ? 1 : 0;
    }
    // Fix partial-PATCH scope widening: only clear repo_id / env_id when org actually changed or explicitly supplied.
    const orgChanged = body.org_id !== undefined && body.org_id !== row.org_id;
    const org = (body.org_id !== undefined ? body.org_id : row.org_id) as string;
    const repo = ("repo_id" in body ? (body.repo_id ?? null) : orgChanged ? null : row.repo_id) as string | null;
    const envId = (
      "env_id" in body
        ? (body.env_id ?? null)
        : orgChanged || ("repo_id" in body && repo !== row.repo_id)
          ? null
          : row.env_id
    ) as string | null;
    const scopeChanged = org !== row.org_id || repo !== row.repo_id || envId !== row.env_id;
    if (scopeChanged) {
      const wrong = await placeError(c.env.DB, admin.adminId, org, repo, envId);
      if (wrong) return c.json({ error: wrong }, 400);
    }

    const oldCfg = safeParseConfig(row.config_json);
    let configJson = row.config_json;
    let approvalDisabled = false;
    if (body.config !== undefined) {
      const cfg = parseConfig(row.preset, body.config);
      if (!cfg.ok) return c.json({ error: cfg.error }, 400);
      if (
        (row.preset === "raw-prefixed" && cfg.config.prefix !== oldCfg.prefix) ||
        (row.preset === "openface-witness" && cfg.config.witness_id !== oldCfg.witness_id) ||
        (row.preset === "openface-witness" &&
          "allow_legacy_v1" in (body.config as Record<string, unknown>) &&
          Boolean(cfg.config.allow_legacy_v1) !== (oldCfg.allow_legacy_v1 !== false))
      ) {
        return c.json(
          { error: "Domain prefix, witness ID, and legacy v1 mode cannot be changed after creation. Create a new signing key instead." },
          400,
        );
      }
      approvalDisabled = oldCfg.require_approval === true && cfg.config.require_approval !== true;
      configJson = JSON.stringify({
        ...oldCfg,
        ...(cfg.config.require_approval ? { require_approval: true } : { require_approval: undefined }),
      });
    }

    const resuming = row.enabled === 0 && enabled === 1;
    const rateWeakened = row.rate_per_minute > 0 && (rate === 0 || rate > row.rate_per_minute);
    const needsStepUp = scopeChanged || resuming || rateWeakened || approvalDisabled;
    if (needsStepUp) {
      const step = await verifyAdminTotpStepUp(
        c.env.DB,
        await importKekForVersion(c.env),
        admin.adminId,
        typeof body.totp_code === "string" ? body.totp_code : "",
        { env: c.env },
      );
      if (!step.ok) return c.json({ error: step.error }, step.status);
    }

    let nextEnc = row.private_key_enc;
    let nextIv = row.private_key_iv;
    if (scopeChanged || configJson !== row.config_json) {
      const { dek } = await getOrCreateAdminDek(c.env.DB, c.env, admin.adminId);
      const seedHex = await decryptSigningSeed(dek, admin.adminId, row);
      const reEnc = await encryptWithAad(
        dek,
        seedHex,
        keyAadV2(admin.adminId, row.id, row.preset, row.public_key_hex, org, repo, envId, configJson),
      );
      nextEnc = reEnc.ciphertextB64;
      nextIv = reEnc.ivB64;
    }

    const updated = await c.env.DB.prepare(
      `UPDATE signing_keys
       SET org_id = ?, repo_id = ?, env_id = ?, name = ?, config_json = ?, rate_per_minute = ?, enabled = ?,
           private_key_enc = ?, private_key_iv = ?, version = version + 1, updated_at = ?
       WHERE id = ? AND version = ? AND ${OWNED}`,
    ).bind(org, repo, envId, name, configJson, rate, enabled, nextEnc, nextIv, nowSecs(), id, row.version, admin.adminId).run();
    if ((updated.meta?.changes ?? 0) !== 1) {
      return c.json({ error: "This signing key was changed elsewhere. Reload and try again." }, 409);
    }
    const pruned = scopeChanged ? await pruneEmptyMissingRepos(c.env.DB, admin.adminId) : [];
    await audit(c.env, admin, c.req.raw, repo ?? org, "PATCH", `/api/signing-keys/${id}`, "signing_key_changed");
    return c.json({ ok: true, pruned_repos: pruned });
  });

  routes.delete("/signing-keys/:id", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
    const row = await c.env.DB.prepare(`SELECT org_id, repo_id FROM signing_keys WHERE id = ? AND ${OWNED}`)
      .bind(id, admin.adminId)
      .first<{ org_id: string; repo_id: string | null }>();
    if (!row) return c.json({ error: "Signing key not found" }, 404);
    const step = await verifyAdminTotpStepUp(
      c.env.DB,
      await importKekForVersion(c.env),
      admin.adminId,
      typeof body?.totp_code === "string" ? body.totp_code : "",
      { env: c.env },
    );
    if (!step.ok) return c.json({ error: step.error }, step.status);
    await c.env.DB.prepare(`DELETE FROM signing_keys WHERE id = ? AND ${OWNED}`).bind(id, admin.adminId).run();
    const pruned = await pruneEmptyMissingRepos(c.env.DB, admin.adminId);
    await audit(c.env, admin, c.req.raw, row.repo_id ?? row.org_id, "DELETE", `/api/signing-keys/${id}`, "signing_key_deleted");
    return c.json({ ok: true, pruned_repos: pruned });
  });

  routes.get("/signing-keys/:id/openface-status", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const row = await c.env.DB.prepare(
      `SELECT preset, public_key_hex, config_json FROM signing_keys WHERE id = ? AND ${OWNED}`,
    ).bind(id, admin.adminId).first<{ preset: SigningKeyPreset; public_key_hex: string; config_json: string }>();
    if (!row) return c.json({ error: "Signing key not found" }, 404);
    if (row.preset !== "openface-witness") {
      return c.json({ error: "Status checks are only available for OpenFace Witness keys" }, 400);
    }

    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), OPENFACE_FETCH_TIMEOUT_MS);
    try {
      const upstream = await fetch(OPENFACE_WITNESSES_URL, {
        headers: { Accept: "application/json", "User-Agent": "nooops-signing-status/1.0" },
        signal: controller.signal,
      });
      if (!upstream.ok) {
        return c.json({ registered: false, error: `Registry returned HTTP ${upstream.status}` }, 502);
      }
      const reader = upstream.body?.getReader();
      if (!reader) return c.json({ registered: false, error: "Empty registry response" }, 502);
      const chunks: Uint8Array[] = [];
      let total = 0;
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        total += value.byteLength;
        if (total > OPENFACE_MAX_BYTES) {
          await reader.cancel().catch(() => {});
          return c.json({ registered: false, error: "Registry response exceeded size limit" }, 502);
        }
        chunks.push(value);
      }
      const combined = new Uint8Array(total);
      let offset = 0;
      for (const ch of chunks) {
        combined.set(ch, offset);
        offset += ch.byteLength;
      }
      const parsed = JSON.parse(new TextDecoder().decode(combined)) as unknown;
      const list = Array.isArray(parsed)
        ? parsed
        : parsed && typeof parsed === "object" && Array.isArray((parsed as { witnesses?: unknown }).witnesses)
          ? (parsed as { witnesses: unknown[] }).witnesses
          : [];
      const cfg = safeParseConfig(row.config_json);
      const targetPub = row.public_key_hex.toLowerCase();
      const targetId = cfg.witness_id ?? "";
      const match = list.find((entry) => {
        if (!entry || typeof entry !== "object") return false;
        const e = entry as Record<string, unknown>;
        const pub = String(e.pubkey_hex ?? e.public_key_hex ?? e.pubkey ?? "").toLowerCase();
        return pub === targetPub;
      }) as Record<string, unknown> | undefined;

      if (!match) {
        return c.json({
          registered: false,
          witness_id: targetId,
          configured_witness_id: targetId,
          witness_id_matches: false,
          public_key_hex: targetPub,
        });
      }
      const registryId =
        typeof match.id === "string" ? match.id : typeof match.witness_id === "string" ? match.witness_id : targetId;
      return c.json({
        registered: true,
        witness_id: registryId,
        configured_witness_id: targetId,
        witness_id_matches: !targetId || registryId === targetId,
        public_key_hex: targetPub,
        status: typeof match.status === "string" ? match.status : "active",
        tier: match.tier ?? null,
      });
    } catch {
      return c.json({ registered: false, error: "Could not reach OpenFace witness registry" }, 502);
    } finally {
      clearTimeout(timer);
    }
  });
}

// ── Device signing route (/api/sign/:id) ─────────────────────────────────────

function parseGrantedScopes(raw: string): string[] {
  try {
    const parsed = JSON.parse(raw) as unknown;
    return Array.isArray(parsed) ? parsed.filter((s): s is string => typeof s === "string") : [];
  } catch {
    return [];
  }
}

function isSigningServiceAllowed(
  allowedServicesJson: string | null,
  preset: SigningKeyPreset,
  keyId: string,
): boolean {
  if (allowedServicesJson === null || allowedServicesJson === "") return true;
  try {
    const parsed = JSON.parse(allowedServicesJson) as unknown;
    // Fail closed when allowed_services_json is malformed or empty array ("[]").
    if (!Array.isArray(parsed) || parsed.length === 0) return false;
    return parsed.includes("signing") || parsed.includes(preset) || parsed.includes(keyId);
  } catch {
    return false;
  }
}

async function readJsonBodyWithCap(req: Request, maxBytes: number): Promise<unknown | "too_large" | "invalid"> {
  const lenHeader = req.headers.get("content-length");
  if (lenHeader !== null && lenHeader.trim() !== "") {
    const declared = Number(lenHeader);
    if (!Number.isFinite(declared) || declared < 0 || declared > maxBytes) return "too_large";
  }
  const reader = req.body?.getReader();
  if (!reader) return "invalid";
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => {});
      return "too_large";
    }
    chunks.push(value);
  }
  const combined = new Uint8Array(total);
  let offset = 0;
  for (const ch of chunks) {
    combined.set(ch, offset);
    offset += ch.byteLength;
  }
  try {
    return JSON.parse(new TextDecoder().decode(combined));
  } catch {
    return "invalid";
  }
}

export const signRoutes = new Hono<{ Bindings: Env }>();

signRoutes.use("*", async (c, next) => {
  await next();
  c.header("Cache-Control", "private, no-store");
});

signRoutes.post("/:id", async (c) => {
  const started = Date.now();
  const ip = clientIp(c.req.raw);
  const keyId = c.req.param("id");
  const authHeader = c.req.header("authorization") ?? "";
  const rawToken = authHeader.startsWith("Bearer ") ? authHeader.slice("Bearer ".length).trim() : "";

  if (!rawToken) {
    return c.json({ error: "Missing device token" }, 401);
  }
  if (rawToken.startsWith(DECOY_TOKEN_PREFIX)) {
    let waitUntil: ((p: Promise<unknown>) => void) | undefined;
    try {
      const ctx = c.executionCtx;
      waitUntil = (p) => ctx.waitUntil(p);
    } catch {
      waitUntil = undefined;
    }
    const triggered = await handleDecoyTrigger(
      c.env,
      rawToken,
      ip,
      "POST",
      `/api/sign/${keyId}`,
      waitUntil,
    );
    if (triggered) return decoyUnauthorizedResponse();
    return decoyUnauthorizedResponse();
  }
  if (!rawToken.startsWith("nooops_dev_")) {
    return decoyUnauthorizedResponse();
  }

  const tokenHash = await sha256Hex(rawToken);
  const nowSec = nowSecs();
  const todayUtc = new Date(nowSec * 1000).toISOString().slice(0, 10);

  const device = await c.env.DB.prepare(
    `SELECT id, owner_admin_id, scopes_json, expires_at, revoked_at, quiet_deny_until,
            max_calls, calls_used, policy_preset, allowed_services_json,
            daily_call_limit, daily_calls_used, daily_calls_day
     FROM devices WHERE token_hash = ? ${notSuspended("owner_admin_id")}`,
  ).bind(tokenHash).first<{
    id: string;
    owner_admin_id: string | null;
    scopes_json: string;
    expires_at: number | null;
    revoked_at: number | null;
    quiet_deny_until: number | null;
    max_calls: number | null;
    calls_used: number;
    policy_preset: DevicePolicyPreset;
    allowed_services_json: string | null;
    daily_call_limit: number | null;
    daily_calls_used: number;
    daily_calls_day: string | null;
  }>();

  if (
    !device ||
    !device.owner_admin_id ||
    device.revoked_at !== null ||
    (device.expires_at !== null && device.expires_at <= nowSec)
  ) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device?.owner_admin_id,
      actorType: "device",
      actorId: device?.id ?? "unknown",
      ip,
      scope: `sign:${keyId}`,
      service: "signing",
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 401,
      durationMs: Date.now() - started,
      outcome: "caller_not_permitted",
    });
    return c.json({ error: "Invalid or revoked device token" }, 401);
  }

  if (device.quiet_deny_until !== null && device.quiet_deny_until > nowSec) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: `sign:${keyId}`,
      service: "signing",
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "policy_blocked",
    });
    return c.json({ error: "quiet_deny_active" }, 403);
  }

  if (READ_ONLY_PRESETS.has(device.policy_preset)) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: `sign:${keyId}`,
      service: "signing",
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "policy_blocked",
    });
    return c.json({ error: "read_only_device" }, 403);
  }

  const row = await c.env.DB.prepare(
    `SELECT sk.*, o.slug AS org_slug, r.name AS repo_name, e.name AS env_name
     FROM signing_keys sk
     JOIN orgs o ON o.id = sk.org_id
     LEFT JOIN repos r ON r.id = sk.repo_id
     LEFT JOIN environments e ON e.id = sk.env_id
     WHERE sk.id = ? AND o.owner_admin_id = ?`,
  ).bind(keyId, device.owner_admin_id).first<StoredSigningKey & { org_slug: string; repo_name: string | null; env_name: string | null }>();

  if (!row) {
    return c.json({ error: "Signing key not found" }, 404);
  }

  const scopeLabel = row.repo_name
    ? row.env_name
      ? `${row.org_slug}/${row.repo_name}/${row.env_name}`
      : `${row.org_slug}/${row.repo_name}`
    : row.org_slug;

  const granted = parseGrantedScopes(device.scopes_json);
  const scopeOk = row.repo_name
    ? granted.includes("*") ||
      granted.includes(row.org_slug) ||
      granted.includes(`${row.org_slug}/${row.repo_name}`) ||
      (row.env_name !== null && granted.includes(`${row.org_slug}/${row.repo_name}/${row.env_name}`))
    : granted.includes("*") || granted.includes(row.org_slug);

  if (!scopeOk) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: row.preset,
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "scope_mismatch",
    });
    return c.json({ error: "scope_mismatch" }, 403);
  }

  if (!isSigningServiceAllowed(device.allowed_services_json, row.preset, row.id)) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: row.preset,
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "policy_blocked",
    });
    return c.json({ error: "service_not_allowed" }, 403);
  }

  if (!row.enabled) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: row.preset,
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "policy_blocked",
    });
    return c.json({ error: "signing_key_paused" }, 403);
  }

  const body = await readJsonBodyWithCap(c.req.raw, MAX_SIGN_BODY_BYTES);
  if (body === "too_large") return c.json({ error: "Request body too large" }, 413);
  if (body === "invalid" || !body || typeof body !== "object" || Array.isArray(body)) {
    return c.json({ error: "Invalid JSON body" }, 400);
  }

  const cfg = safeParseConfig(row.config_json);
  const payload = body as Record<string, unknown>;

  // Validate payload format and prefix BEFORE incrementing device call caps so malformed
  // 400/403 requests never burn finite max_calls quotas.
  let digestHex = "";
  let msgBytes: Bytes | null = null;
  if (row.preset === "openface-witness") {
    digestHex = typeof payload.digest_hex === "string" ? payload.digest_hex.trim().toLowerCase() : "";
    if (!HEX_64_RE.test(digestHex)) {
      return c.json({ error: "digest_hex must be 64 lowercase hexadecimal characters (SHA-256)" }, 400);
    }
    if (!WITNESS_ID_RE.test(cfg.witness_id ?? "")) {
      return c.json({ error: "Configured witness_id is invalid" }, 500);
    }
  } else {
    if (typeof payload.message_hex === "string") {
      msgBytes = fromHex(payload.message_hex.trim());
    } else if (typeof payload.message_b64 === "string") {
      try {
        msgBytes = fromBase64(payload.message_b64.trim());
      } catch {
        msgBytes = null;
      }
    }
    if (!msgBytes || msgBytes.length === 0 || msgBytes.length > MAX_RAW_MESSAGE_BYTES) {
      return c.json({ error: `Provide message_b64 or message_hex between 1 and ${MAX_RAW_MESSAGE_BYTES} bytes` }, 400);
    }
    const prefixBytes = te.encode(cfg.prefix ?? "");
    if (
      prefixBytes.length === 0 ||
      msgBytes.length < prefixBytes.length ||
      !constantTimeEqual(msgBytes.subarray(0, prefixBytes.length), prefixBytes)
    ) {
      await recordAudit({
        db: c.env.DB,
        ownerAdminId: device.owner_admin_id,
        actorType: "device",
        actorId: device.id,
        ip,
        scope: scopeLabel,
        service: row.preset,
        method: "POST",
        path: `/api/sign/${keyId}`,
        status: 403,
        durationMs: Date.now() - started,
        outcome: "policy_blocked",
      });
      return c.json({ error: "prefix_mismatch" }, 403);
    }
  }

  const rl = await checkAndIncrementRateLimit(c.env.DB, `${device.id}:${row.id}`, row.rate_per_minute, nowSec);
  if (!rl.allowed) {
    c.header("Retry-After", String(rl.retryAfterSec));
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: row.preset,
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 429,
      durationMs: Date.now() - started,
      outcome: "rate_limited",
    });
    return c.json({ error: "rate_limited" }, 429);
  }

  const capRes = await c.env.DB.prepare(
    `UPDATE devices
     SET last_seen_at = ?,
         last_ip = ?,
         calls_used = calls_used + 1,
         daily_calls_used = CASE WHEN daily_calls_day = ? THEN daily_calls_used + 1 ELSE 1 END,
         daily_calls_day = ?
     WHERE id = ?
       AND (max_calls IS NULL OR calls_used < max_calls)
       AND (daily_call_limit IS NULL OR daily_calls_day IS NULL OR daily_calls_day != ? OR daily_calls_used < daily_call_limit)`,
  ).bind(nowSec, ip, todayUtc, todayUtc, device.id, todayUtc).run();

  if ((capRes.meta?.changes ?? 0) === 0 && (device.max_calls !== null || device.daily_call_limit !== null)) {
    const isTotal = device.max_calls !== null && device.calls_used >= device.max_calls;
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: row.preset,
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 429,
      durationMs: Date.now() - started,
      outcome: isTotal ? "call_cap_reached" : "daily_cap_reached",
    });
    return c.json({ error: isTotal ? "call_cap_reached" : "daily_cap_reached" }, 429);
  }

  const refundCall = () => c.env.DB.prepare(
    `UPDATE devices
     SET calls_used = MAX(calls_used - 1, 0),
         daily_calls_used = CASE WHEN daily_calls_day = ? THEN MAX(daily_calls_used - 1, 0) ELSE daily_calls_used END
     WHERE id = ? AND token_hash = ?`,
  ).bind(todayUtc, device.id, tokenHash).run().catch(() => undefined);

  // Bind delayed approvals and retries to the same key generation and device grant.
  const grant = [
    device.scopes_json, device.allowed_services_json, device.policy_preset,
    device.expires_at, device.max_calls, device.daily_call_limit,
  ] as const;
  // Optional human approval hold: triggers when the key has require_approval=true or matches a custom approval rule.
  let consumedApprovalId: string | null = null;
  const disabledRules = await loadDisabledRules(c.env.DB, device.owner_admin_id);
  // A key's explicit approval requirement is independent of the general rule switch.
  if (cfg.require_approval === true || !disabledRules.has(MASTER_RULE_ID)) {
    const reqUrl = new URL(c.req.url);
    const bodyBytesForGate = te.encode(JSON.stringify(payload));
    const customRules = cfg.require_approval ? [] : await loadCustomApprovalRules(c.env.DB, device.owner_admin_id);
    const match = cfg.require_approval === true
      ? { ruleIds: ["signing.key_policy"], summary: `Sign with ${row.name}`, severity: "critical" as const }
      : evaluateRiskRules("POST", reqUrl, bodyBytesForGate, disabledRules, {
          service: row.preset,
          customRules,
          relativePath: `/api/sign/${row.id}`,
        }) ??
        evaluateRiskRules("POST", reqUrl, bodyBytesForGate, disabledRules, {
          service: "signing",
          customRules,
          relativePath: `/api/sign/${row.id}`,
        });
    if (match) {
      const clamp = (raw: string | undefined, fallback: number, max: number) => {
        const n = raw === undefined ? fallback : Number(raw);
        return Number.isFinite(n) ? Math.min(Math.max(n, 0), max) : fallback;
      };
      const gate = await gateRiskyRequest({
        db: c.env.DB,
        ownerAdminId: device.owner_admin_id,
        device: { id: device.id },
        ip,
        scope: scopeLabel,
        service: row.preset,
        method: "POST",
        url: reqUrl,
        auditPath: `/api/sign/${keyId}`,
        secretId: await sha256Hex(JSON.stringify([row.id, row.public_key_hex, match.severity, ...grant])),
        secretVersion: row.version,
        body: bodyBytesForGate,
        headers: c.req.raw.headers,
        contentType: c.req.header("content-type"),
        userAgent: c.req.header("user-agent"),
        match,
        holdMs: clamp(c.env.APPROVAL_HOLD_MS, DEFAULT_HOLD_MS, 55_000),
        pollMs: clamp(c.env.APPROVAL_POLL_MS, DEFAULT_POLL_MS, 5_000),
        notify: (approval) => notifyApprover(c.env, device.owner_admin_id!, approval, ip),
      });
      if (!gate.forward) {
        await refundCall();
        return gate.response;
      }
      consumedApprovalId = gate.approvalId;
    }
  }

  // Compare the exact grant, including NULLs. Check before opening the key after
  // a wait and again atomically with recording success before returning any signature.
  const stillAuthorized = `id = ? AND version = ? AND enabled = 1 AND public_key_hex = ?
    AND EXISTS (
      SELECT 1 FROM devices d JOIN orgs o ON o.owner_admin_id = d.owner_admin_id
      LEFT JOIN repos r ON r.id = signing_keys.repo_id
      LEFT JOIN environments e ON e.id = signing_keys.env_id
      WHERE o.id = signing_keys.org_id AND o.slug = ? AND r.name IS ? AND e.name IS ?
        AND d.id = ? AND d.token_hash = ? AND d.owner_admin_id = ? ${notSuspended("d.owner_admin_id")}
        AND d.revoked_at IS NULL AND (d.expires_at IS NULL OR d.expires_at > ?)
        AND (d.quiet_deny_until IS NULL OR d.quiet_deny_until <= ?)
        AND d.scopes_json = ? AND d.allowed_services_json IS ? AND d.policy_preset = ?
        AND d.expires_at IS ? AND d.max_calls IS ? AND d.daily_call_limit IS ?
    )`;
  const params = (at: number) => [
    row.id, row.version, row.public_key_hex, row.org_slug, row.repo_name, row.env_name,
    device.id, tokenHash, device.owner_admin_id, at, at, ...grant,
  ];
  const cancelSigning = async () => {
    await refundCall();
    await recordAudit({
      db: c.env.DB, ownerAdminId: device.owner_admin_id, actorType: "device", actorId: device.id,
      ip, scope: scopeLabel, service: row.preset, method: "POST", path: `/api/sign/${keyId}`,
      status: 403, durationMs: Date.now() - started, outcome: "policy_blocked",
    });
    return c.json({ error: "signing_authorization_changed" }, 403);
  };
  if (consumedApprovalId) {
    const allowed = await c.env.DB.prepare(`SELECT 1 FROM signing_keys WHERE ${stillAuthorized}`)
      .bind(...params(nowSecs())).first();
    if (!allowed) return cancelSigning();
  }

  const { dek } = await getOrCreateAdminDek(c.env.DB, c.env, device.owner_admin_id);
  const seedHex = await decryptSigningSeed(dek, device.owner_admin_id, row);

  const signingTime = nowSecs();
  const recordSignature = async () => {
    const result = await c.env.DB.prepare(
      `UPDATE signing_keys SET last_signed_at = ?, sign_count = sign_count + 1 WHERE ${stillAuthorized}`,
    ).bind(signingTime, ...params(nowSecs())).run();
    return result.meta?.changes === 1;
  };

  if (row.preset === "openface-witness") {
    const witnessId = cfg.witness_id ?? "";
    const digestBytes = fromHex(digestHex)!;
    const signedAt = new Date(signingTime * 1000).toISOString().replace(/\.\d{3}Z$/, "Z");
    const v2Message = te.encode(`openface-witness-v2\n${witnessId}\n${signedAt}\n${digestHex}`) as Bytes;

    // Legacy unprefixed raw 32-byte sigV1 is kept for existing keys (allow_legacy_v1 === undefined)
    // and opt-in keys (allow_legacy_v1 === true); new keys default to v2-only (allow_legacy_v1 === false).
    const includeV1 = cfg.allow_legacy_v1 !== false;
    const sigV2 = await signAndVerifyEd25519(seedHex, row.public_key_hex, v2Message);
    const sigV1 = includeV1 ? await signAndVerifyEd25519(seedHex, row.public_key_hex, digestBytes) : null;

    if (!await recordSignature()) return cancelSigning();
    if (consumedApprovalId) {
      await recordApprovalConsumed(c.env.DB, device.owner_admin_id, consumedApprovalId, device.id, ip, 200).catch(() => undefined);
    }

    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: row.preset,
      method: "POST",
      path: `/api/sign/${keyId}`,
      status: 200,
      durationMs: Date.now() - started,
      outcome: "key_signed",
    });

    return c.json({
      key_id: row.id,
      preset: row.preset,
      public_key_hex: row.public_key_hex,
      witness_id: witnessId,
      digest_hex: digestHex,
      signed_at: signedAt,
      signature_hex: sigV1,
      signature_v2_hex: sigV2,
      attestation: {
        witness_id: witnessId,
        witness_pubkey_hex: row.public_key_hex,
        signed_at: signedAt,
        signature_hex: sigV1,
        signature_v2_hex: sigV2,
      },
    });
  }

  // raw-prefixed preset
  const signatureHex = await signAndVerifyEd25519(seedHex, row.public_key_hex, msgBytes!);
  const signatureBytes = fromHex(signatureHex)!;

  if (!await recordSignature()) return cancelSigning();
  if (consumedApprovalId) {
    await recordApprovalConsumed(c.env.DB, device.owner_admin_id, consumedApprovalId, device.id, ip, 200).catch(() => undefined);
  }

  await recordAudit({
    db: c.env.DB,
    ownerAdminId: device.owner_admin_id,
    actorType: "device",
    actorId: device.id,
    ip,
    scope: scopeLabel,
    service: row.preset,
    method: "POST",
    path: `/api/sign/${keyId}`,
    status: 200,
    durationMs: Date.now() - started,
    outcome: "key_signed",
  });

  return c.json({
    key_id: row.id,
    preset: row.preset,
    public_key_hex: row.public_key_hex,
    signature_hex: signatureHex,
    signature_b64: toBase64(signatureBytes),
  });
});
