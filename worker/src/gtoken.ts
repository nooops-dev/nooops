import {
  activeKekVersion,
  decryptTenantSecret,
  decryptWithAad,
  encryptWithAad,
  fromBase64,
  importKekForVersion,
  toBase64,
  type KekEnvLike,
} from "./crypto.js";

const GOOGLE_TOKEN_URL = "https://oauth2.googleapis.com/token";
export const ALLOWED_GOOGLE_TOKEN_URIS = new Set([
  "https://oauth2.googleapis.com/token",
  "https://www.googleapis.com/oauth2/v4/token",
]);
const GRANT_TYPE = "urn:ietf:params:oauth:grant-type:jwt-bearer";
const SKEW_SECS = 300;
const LIFETIME_SECS = 3600;
const MIN_LIFETIME_SECS = 60;

interface ServiceAccountJson {
  client_email: string;
  private_key: string;
  token_uri?: string;
}

export interface GoogleSecretRowLike {
  id: string;
  org_id: string;
  repo_id?: string | null;
  env_id?: string | null;
  service: string;
  ciphertext_b64: string;
  iv_b64: string;
  kek_version?: number | null;
  enc_scheme?: number | null;
  version?: number | null;
  updated_at?: number | null;
}

function b64url(bytes: Uint8Array): string {
  return toBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

function pemToPkcs8Der(pem: string): Uint8Array<ArrayBuffer> {
  const clean = pem
    .replace(/-----BEGIN PRIVATE KEY-----/g, "")
    .replace(/-----END PRIVATE KEY-----/g, "")
    .replace(/\s+/g, "");
  return fromBase64(clean);
}

export function resolveGoogleTokenUri(rawTokenUri?: string): string {
  const trimmed = rawTokenUri?.trim();
  if (!trimmed) return GOOGLE_TOKEN_URL;
  if (!ALLOWED_GOOGLE_TOKEN_URIS.has(trimmed)) {
    throw new Error("Rejected untrusted Google service-account token_uri");
  }
  return trimmed;
}

export function clampGoogleExpiresIn(rawExpiresIn: unknown): number {
  const parsed = Number(rawExpiresIn);
  const fallback = Number.isFinite(parsed) && parsed > 0 ? Math.trunc(parsed) : LIFETIME_SECS;
  return Math.min(LIFETIME_SECS, Math.max(MIN_LIFETIME_SECS, fallback));
}

async function signJwtRs256(sa: ServiceAccountJson, scope: string): Promise<{ jwt: string; tokenUri: string }> {
  const now = Math.floor(Date.now() / 1000);
  const aud = resolveGoogleTokenUri(sa.token_uri);
  const te = new TextEncoder();

  const header = b64url(te.encode(JSON.stringify({ alg: "RS256", typ: "JWT" })));
  const claims = b64url(
    te.encode(
      JSON.stringify({
        iss: sa.client_email,
        scope,
        aud,
        exp: now + LIFETIME_SECS,
        iat: now,
      }),
    ),
  );
  const signingInput = `${header}.${claims}`;

  const keyDer = pemToPkcs8Der(sa.private_key);
  const signingKey = await crypto.subtle.importKey(
    "pkcs8",
    keyDer,
    { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const sig = new Uint8Array(
    await crypto.subtle.sign("RSASSA-PKCS1-v1_5", signingKey, te.encode(signingInput)),
  );
  return { jwt: `${signingInput}.${b64url(sig)}`, tokenUri: aud };
}

function buildCacheAad(secretId: string, secretUpdatedAt?: number | null, secretVersion?: number | null): string {
  if ((secretUpdatedAt != null && secretUpdatedAt > 0) || (secretVersion != null && secretVersion > 1)) {
    return `gtoken|${secretId}|v:${secretVersion ?? 1}|u:${secretUpdatedAt ?? 0}`;
  }
  return `gtoken|${secretId}`;
}

export async function getGoogleAccessToken(params: {
  db: D1Database;
  scope: string;
  secretId?: string;
  saJsonText?: string;
  kek?: CryptoKey;
  kekVersion?: number;
  env?: KekEnvLike;
  ownerAdminId?: string | null;
  secretRow?: GoogleSecretRowLike;
  secretUpdatedAt?: number | null;
  secretVersion?: number | null;
}): Promise<string> {
  const nowSec = Math.floor(Date.now() / 1000);
  const secretId = params.secretRow?.id ?? params.secretId;
  if (!secretId) {
    throw new Error("Missing secretId for Google OAuth2 token exchange");
  }
  const secretUpdatedAt = params.secretUpdatedAt ?? params.secretRow?.updated_at ?? null;
  const secretVersion = params.secretVersion ?? params.secretRow?.version ?? null;
  const aad = buildCacheAad(secretId, secretUpdatedAt, secretVersion);

  const cached = await params.db
    .prepare("SELECT ciphertext_b64, iv_b64, kek_version, expires_at FROM gtoken_cache WHERE secret_id = ?")
    .bind(secretId)
    .first<{ ciphertext_b64: string; iv_b64: string; kek_version?: number; expires_at: number }>();

  // Cache entry is valid only if it outlives the skew window AND was minted after secret.updated_at.
  const predatesSecretUpdate =
    secretUpdatedAt != null &&
    (cached ? cached.expires_at <= secretUpdatedAt || cached.expires_at - LIFETIME_SECS < secretUpdatedAt : false);

  if (cached && cached.expires_at > nowSec + SKEW_SECS && !predatesSecretUpdate) {
    try {
      const decryptKey = params.env
        ? await importKekForVersion(params.env, cached.kek_version ?? 1)
        : params.kek;
      if (decryptKey) {
        return await decryptWithAad(decryptKey, cached.ciphertext_b64, cached.iv_b64, aad);
      }
    } catch {
      // Cache entry encrypted with older KEK, stale secret version/updated_at AAD, or tampered; re-mint below
    }
  }

  let saJsonText = params.saJsonText;
  if (saJsonText === undefined) {
    if (!params.secretRow || !params.env) {
      throw new Error("Missing Google service-account secret material");
    }
    saJsonText = await decryptTenantSecret(params.db, params.env, params.ownerAdminId, params.secretRow);
  }

  let sa: ServiceAccountJson;
  try {
    sa = JSON.parse(saJsonText) as ServiceAccountJson;
  } catch {
    throw new Error("Invalid Google service-account JSON");
  }
  if (!sa.client_email || !sa.private_key) {
    throw new Error("Google service-account JSON missing client_email or private_key");
  }

  const { jwt, tokenUri } = await signJwtRs256(sa, params.scope);
  const resp = await fetch(tokenUri, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({ grant_type: GRANT_TYPE, assertion: jwt }),
    redirect: "manual",
  });

  if (!resp.ok) {
    throw new Error(`Google token endpoint returned ${resp.status}`);
  }
  const data = (await resp.json()) as { access_token?: string; expires_in?: number };
  if (!data.access_token) {
    throw new Error("Google token endpoint returned no access_token");
  }

  const ttlSecs = clampGoogleExpiresIn(data.expires_in);
  const expiresAt = Math.max(nowSec + ttlSecs, (secretUpdatedAt ?? 0) + 1);
  const targetKekVersion = params.env ? activeKekVersion(params.env) : (params.kekVersion ?? 1);
  const encryptKey = params.env ? await importKekForVersion(params.env, targetKekVersion) : params.kek;
  if (!encryptKey) {
    throw new Error("Missing KEK for Google OAuth2 token cache");
  }

  const enc = await encryptWithAad(encryptKey, data.access_token, aad);
  await params.db
    .prepare(
      `INSERT INTO gtoken_cache (secret_id, ciphertext_b64, iv_b64, kek_version, expires_at)
       VALUES (?, ?, ?, ?, ?)
       ON CONFLICT(secret_id) DO UPDATE SET
         ciphertext_b64 = excluded.ciphertext_b64,
         iv_b64 = excluded.iv_b64,
         kek_version = excluded.kek_version,
         expires_at = excluded.expires_at`,
    )
    .bind(secretId, enc.ciphertextB64, enc.ivB64, targetKekVersion, expiresAt)
    .run();

  return data.access_token;
}

export async function forgetGoogleAccessToken(db: D1Database, secretId: string): Promise<void> {
  await db.prepare("DELETE FROM gtoken_cache WHERE secret_id = ?").bind(secretId).run();
}
