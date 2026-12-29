import { notSuspended } from "./auth.js";
import {
  estimate,
  estimateMicroUsd,
  extractLlmUsage,
  extractSseLlmUsage,
  policyMicroUsd,
  reconcileBudgetUsage,
  refundBudgetReservation,
  reserve,
  type BudgetReservation,
  type Policy,
} from "./budget.js";
import { Hono, type Context } from "hono";
import {
  type DevicePolicyPreset,
  type OrgVisibility,
  type ServiceDef,
} from "@nooops/shared";
import { CATALOGUE } from "./catalogue.js";
import type { Env } from "./env.js";
import { decryptTenantSecret, sha256Hex } from "./crypto.js";
import {
  applyCredentialInjection,
  buildPinnedUpstreamUrl,
  guardCredentialEcho,
  permitsMethod,
  scrubResponseHeaders,
  validateUpstreamHost,
  type HeaderPair,
} from "./inject.js";
import { formatScope, isScopeGranted, resolveWinningSecret, type TargetScope } from "./scope.js";
import { checkAndIncrementRateLimit } from "./ratelimit.js";
import { forgetGoogleAccessToken, getGoogleAccessToken } from "./gtoken.js";
import { recordAudit, updateAuditOutcome } from "./audit.js";
import { clientIp } from "./device.js";
import {
  DEFAULT_HOLD_MS,
  DEFAULT_POLL_MS,
  MASTER_RULE_ID,
  approvalBlockResponse,
  bodyHasDuplicateJsonKeys,
  duplicateJsonKeysResponse,
  evaluateRiskRules,
  gateRiskyRequest,
  hasActivePatternGrant,
  isNoOopsHost,
  loadCustomApprovalRules,
  loadDisabledRules,
  recordApprovalConsumed,
} from "./approvals.js";
import { notifyApprover } from "./approvers.js";
import { DECOY_TOKEN_PREFIX, handleDecoyTrigger } from "./decoy.js";

export const MAX_PROXY_BODY_BYTES = 10 * 1024 * 1024;

const CATALOGUE_BY_ID = new Map<string, ServiceDef>(CATALOGUE.map((s) => [s.id, s]));

interface SecretRow {
  id: string;
  org_id: string;
  repo_id: string | null;
  env_id: string | null;
  service: string;
  ciphertext_b64: string;
  iv_b64: string;
  kek_version: number;
  enc_scheme: number;
  version: number;
  updated_at: number;
  budget: string | null;
  rate_per_minute: number;
  endpoints_json: string | null;
  org_visibility: OrgVisibility;
  selected_repo_ids_json: string;
  selected_org_ids_json: string;
}

const READ_ONLY_METHODS = new Set(["GET", "HEAD", "OPTIONS"]);
const METERED_LLM_SERVICES = new Set([
  "openai",
  "anthropic",
  "deepseek",
  "openrouter",
  "gemini",
  "xai",
  "mistral",
  "groq",
  "together",
  "fireworks",
  "cohere",
  "cerebras",
  "sambanova",
  "replicate",
  "perplexity",
  "huggingface",
  "novita",
  "lepton",
  "hyperbolic",
  "featherless",
  "lambda",
  "baseten",
]);
const METERED_LLM_HOST_TO_SERVICE: Record<string, string> = {
  "api.openai.com": "openai",
  "api.anthropic.com": "anthropic",
  "api.deepseek.com": "deepseek",
  "openrouter.ai": "openrouter",
  "generativelanguage.googleapis.com": "gemini",
  "api.x.ai": "xai",
  "api.mistral.ai": "mistral",
  "api.groq.com": "groq",
  "api.together.xyz": "together",
  "api.fireworks.ai": "fireworks",
  "api.cohere.com": "cohere",
  "api.cerebras.ai": "cerebras",
  "api.sambanova.ai": "sambanova",
  "api.replicate.com": "replicate",
  "api.perplexity.ai": "perplexity",
  "api-inference.huggingface.co": "huggingface",
  "api.novita.ai": "novita",
  "api.hyperbolic.xyz": "hyperbolic",
  "api.featherless.ai": "featherless",
  "api.lambda.ai": "lambda",
  "inference.baseten.co": "baseten",
};
const MAX_USAGE_BODY_BYTES = 262_144;
const MAX_SSE_SCAN_BYTES = 32 * 1024 * 1024;
const SSE_HEAD_BYTES = 16 * 1024;
const SSE_TAIL_BYTES = 64 * 1024;
const OVERSIZED_SPEND_FALLBACK_MICRO_USD = 5_000;

class ProxyBodyTooLargeError extends Error {
  constructor() {
    super("Proxy request body exceeds MAX_PROXY_BODY_BYTES");
  }
}

async function readStreamingBodyWithCap(
  req: Request,
  maxBytes = MAX_PROXY_BODY_BYTES,
): Promise<Uint8Array<ArrayBuffer>> {
  const rawContentLength = req.headers.get("content-length");
  if (rawContentLength !== null && rawContentLength.trim() !== "") {
    const declared = Number(rawContentLength);
    if (!Number.isFinite(declared) || declared < 0 || declared > maxBytes) {
      throw new ProxyBodyTooLargeError();
    }
  }
  const reader = req.body?.getReader();
  if (!reader) {
    return new Uint8Array(new ArrayBuffer(0));
  }
  const chunks: Uint8Array[] = [];
  let total = 0;
  while (true) {
    const { done, value } = await reader.read();
    if (done) break;
    if (!value || value.byteLength === 0) continue;
    total += value.byteLength;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new ProxyBodyTooLargeError();
    }
    chunks.push(value);
  }
  const out = new Uint8Array(new ArrayBuffer(total));
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.byteLength;
  }
  return out;
}

function parseGrantedScopes(scopesJson: string): string[] {
  try {
    const parsed: unknown = JSON.parse(scopesJson);
    if (!Array.isArray(parsed)) return [];
    return parsed.filter((s): s is string => typeof s === "string");
  } catch {
    return [];
  }
}

function resolveMeteredServiceKey(serviceId: string, pinnedHost?: string): string | null {
  const lowerId = serviceId.toLowerCase();
  if (METERED_LLM_SERVICES.has(lowerId)) return lowerId;
  if (pinnedHost) {
    const mapped = METERED_LLM_HOST_TO_SERVICE[pinnedHost.toLowerCase()];
    if (mapped) return mapped;
  }
  return null;
}

function safeWaitUntil(c: Context<{ Bindings: Env }>): ((p: Promise<unknown>) => void) | undefined {
  try {
    const ctx = c.executionCtx;
    if (ctx && typeof ctx.waitUntil === "function") {
      return (p) => ctx.waitUntil(p);
    }
  } catch {
    /* non-Worker test environment */
  }
  return undefined;
}

export function proxyBlockResponse(
  status: number,
  code: string,
  message: string,
  extraHeaders?: Record<string, string>,
): Response {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "private, no-store",
    "x-nooops-blocked": code,
  });
  if (extraHeaders) {
    for (const [k, v] of Object.entries(extraHeaders)) {
      headers.set(k, v);
    }
  }
  return new Response(
    JSON.stringify({
      error: {
        type: "nooops_blocked",
        code,
        message,
      },
    }),
    { status, headers },
  );
}

function checkDevicePolicy(
  policyPreset: DevicePolicyPreset | string | null | undefined,
  allowedServicesJson: string | null,
  method: string,
  serviceId: string,
): { code: string; message: string } | null {
  if (policyPreset === "read-only" && !READ_ONLY_METHODS.has(method)) {
    return {
      code: "policy_blocked",
      message:
        "Blocked by NoOops: this device has a read-only policy and cannot perform mutating requests. Do not retry around this policy; ask the user to update the device policy if needed.",
    };
  }
  if (policyPreset === "developer" && method === "DELETE") {
    return {
      code: "policy_blocked",
      message:
        "Blocked by NoOops: this device has a developer policy that denies DELETE requests. Do not retry or work around this block; ask the user.",
    };
  }
  if (allowedServicesJson !== null) {
    let allowed: unknown;
    try {
      allowed = JSON.parse(allowedServicesJson);
    } catch {
      return {
        code: "policy_blocked",
        message: `Blocked by NoOops: service "${serviceId}" is not allowed for this device. Do not retry with another route; ask the user to check device allowed services.`,
      };
    }
    if (!Array.isArray(allowed) || !allowed.includes(serviceId)) {
      return {
        code: "policy_blocked",
        message: `Blocked by NoOops: service "${serviceId}" is not allowed for this device. Do not retry with another service; ask the user to update allowed services.`,
      };
    }
  }
  return null;
}

async function loadCandidateSecrets(
  db: D1Database,
  ownerAdminId: string | null,
  serviceId: string,
): Promise<SecretRow[]> {
  const candidatesRes = await db
    .prepare(
      `SELECT s.id, s.org_id, s.repo_id, s.env_id, s.service, s.ciphertext_b64, s.iv_b64,
              s.kek_version, s.enc_scheme, s.version, s.updated_at,
              CASE WHEN b.enabled = 1 THEN b.policy END AS budget,
              s.rate_per_minute, s.endpoints_json, s.org_visibility,
              s.selected_repo_ids_json, s.selected_org_ids_json
       FROM secrets s
       JOIN orgs o ON o.id = s.org_id
       LEFT JOIN inference_budgets b ON b.secret_id = s.id
       WHERE o.owner_admin_id = ? AND s.service = ?
       ORDER BY s.updated_at DESC, s.id ASC`,
    )
    .bind(ownerAdminId, serviceId)
    .all<SecretRow>();
  return candidatesRes.results ?? [];
}

export const proxyRoutes = new Hono<{ Bindings: Env }>();

async function handleProxy(
  c: Context<{ Bindings: Env }>,
  target: TargetScope,
  serviceId: string,
  upstreamRestPathAndQuery: string,
): Promise<Response> {
  const started = Date.now();
  const ip = clientIp(c.req.raw);
  const scopeLabel = formatScope(target);
  const method = c.req.method.toUpperCase();
  const waitUntil = safeWaitUntil(c);

  // 1. Authenticate device token (Bearer header, x-api-key, or xi-api-key for transparent SDKs - never query string)
  const authHeader = c.req.header("authorization") ?? "";
  const xApiKey = (c.req.header("x-api-key") ?? "").trim();
  const xiApiKey = (c.req.header("xi-api-key") ?? "").trim();
  const bearerMatch = /^bearer\s+(.+)$/i.exec(authHeader.trim());
  const bearerToken = bearerMatch ? bearerMatch[1]!.trim() : "";

  const decoyCandidate = bearerToken.startsWith(DECOY_TOKEN_PREFIX)
    ? bearerToken
    : xApiKey.startsWith(DECOY_TOKEN_PREFIX)
      ? xApiKey
      : xiApiKey.startsWith(DECOY_TOKEN_PREFIX)
        ? xiApiKey
        : "";
  if (decoyCandidate) {
    await handleDecoyTrigger(c.env, decoyCandidate, ip, method, upstreamRestPathAndQuery, waitUntil).catch(() => false);
    return proxyBlockResponse(401, "invalid_credentials", "Authentication failed.");
  }

  let rawToken = "";
  let tokenSource: "authorization" | "x-api-key" | "xi-api-key" = "authorization";
  if (bearerToken.startsWith("nooops_dev_")) {
    rawToken = bearerToken;
    tokenSource = "authorization";
  } else if (xApiKey.startsWith("nooops_dev_")) {
    rawToken = xApiKey;
    tokenSource = "x-api-key";
  } else if (xiApiKey.startsWith("nooops_dev_")) {
    rawToken = xiApiKey;
    tokenSource = "xi-api-key";
  }

  if (!rawToken) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: null,
      actorType: "device",
      actorId: "anonymous",
      ip,
      scope: scopeLabel,
      service: serviceId,
      method,
      path: upstreamRestPathAndQuery,
      status: 401,
      durationMs: Date.now() - started,
      outcome: "caller_not_permitted",
    });
    return proxyBlockResponse(
      401,
      "invalid_credentials",
      "Authentication failed.",
    );
  }

  const tokenHash = await sha256Hex(rawToken);
  const nowSec = Math.floor(Date.now() / 1000);

  const device = await c.env.DB.prepare(
    `SELECT id, owner_admin_id, scopes_json, expires_at, revoked_at, max_calls, calls_used,
            policy_preset, allowed_services_json, daily_call_limit, daily_calls_used, daily_calls_day,
            github_repo_only, daily_spend_limit_micro_usd, daily_spend_used_micro_usd, daily_spend_day
     FROM devices WHERE token_hash = ? ${notSuspended("owner_admin_id")}`,
  )
    .bind(tokenHash)
    .first<{
      id: string;
      owner_admin_id: string | null;
      scopes_json: string;
      expires_at: number | null;
      revoked_at: number | null;
      max_calls: number | null;
      calls_used: number;
      policy_preset: DevicePolicyPreset;
      allowed_services_json: string | null;
      daily_call_limit: number | null;
      daily_calls_used: number;
      daily_calls_day: string | null;
      github_repo_only: number;
      daily_spend_limit_micro_usd: number | null;
      daily_spend_used_micro_usd: number;
      daily_spend_day: string | null;
    }>();

  if (!device || device.revoked_at !== null || (device.expires_at !== null && device.expires_at < nowSec)) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device?.owner_admin_id,
      actorType: "device",
      actorId: device?.id ?? "unknown",
      ip,
      scope: scopeLabel,
      service: serviceId,
      method,
      path: upstreamRestPathAndQuery,
      status: 401,
      durationMs: Date.now() - started,
      outcome: "caller_not_permitted",
    });
    return proxyBlockResponse(
      401,
      "device_inactive",
      "Blocked by NoOops: this device token is expired or revoked. Do not retry around it; ask the user to re-approve this device.",
    );
  }

  const grantedScopes = parseGrantedScopes(device.scopes_json);
  if (!isScopeGranted(grantedScopes, target)) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: serviceId,
      method,
      path: upstreamRestPathAndQuery,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "scope_mismatch",
    });
    return proxyBlockResponse(
      403,
      "scope_mismatch",
      `Blocked by NoOops: this device is not permitted for scope "${scopeLabel}". Granted scopes: ${grantedScopes.join(", ") || "(none)"}. Do not retry against another route; ask the user to update device scopes.`,
    );
  }

  const policyError = checkDevicePolicy(
    device.policy_preset,
    device.allowed_services_json,
    method,
    serviceId,
  );
  if (policyError) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: serviceId,
      method,
      path: upstreamRestPathAndQuery,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "policy_blocked",
    });
    return proxyBlockResponse(403, policyError.code, policyError.message);
  }

  // Enforce per-device daily spend cap on metered LLM services before consuming a call slot
  const todayUtc = new Date(Date.now()).toISOString().slice(0, 10);
  if (METERED_LLM_SERVICES.has(serviceId.toLowerCase()) && device.daily_spend_limit_micro_usd !== null) {
    const effectiveSpendUsed =
      device.daily_spend_day === todayUtc ? (device.daily_spend_used_micro_usd ?? 0) : 0;
    if (effectiveSpendUsed >= device.daily_spend_limit_micro_usd) {
      await recordAudit({
        db: c.env.DB,
        ownerAdminId: device.owner_admin_id,
        actorType: "device",
        actorId: device.id,
        ip,
        scope: scopeLabel,
        service: serviceId,
        method,
        path: upstreamRestPathAndQuery,
        status: 429,
        durationMs: Date.now() - started,
        outcome: "spend_cap_reached",
      });
      return proxyBlockResponse(
        429,
        "spend_cap_reached",
        "Blocked by NoOops: this device has reached its daily spend cap. Do not retry around this limit. Ask the user to raise or reset the cap in Security -> Devices.",
      );
    }
  }

  // Update last_seen_at / last_ip and atomically enforce optional total and daily per-device call caps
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
  )
    .bind(nowSec, ip, todayUtc, todayUtc, device.id, todayUtc)
    .run();
  if ((capRes.meta?.changes ?? 0) === 0) {
    const latest = await c.env.DB.prepare(
      "SELECT max_calls, calls_used, daily_call_limit, daily_calls_used, daily_calls_day FROM devices WHERE id = ?",
    )
      .bind(device.id)
      .first<{
        max_calls: number | null;
        calls_used: number;
        daily_call_limit: number | null;
        daily_calls_used: number;
        daily_calls_day: string | null;
      }>();
    const cur = latest ?? device;
    const isTotalCap = cur.max_calls !== null && cur.calls_used >= cur.max_calls;
    const outcome = isTotalCap ? "call_cap_reached" : "daily_cap_reached";
    const message = isTotalCap
      ? `Blocked by NoOops: this device reached its total call cap (${cur.max_calls}). Do not retry; ask the user to raise or reset the cap in Security -> Devices.`
      : `Blocked by NoOops: this device reached its daily call limit (${cur.daily_call_limit ?? device.daily_call_limit}). Do not retry around this limit today; ask the user to raise or reset it.`;
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: serviceId,
      method,
      path: upstreamRestPathAndQuery,
      status: 429,
      durationMs: Date.now() - started,
      outcome,
    });
    return proxyBlockResponse(429, outcome, message);
  }

  let callRefunded = false;
  const refundCall = async (): Promise<void> => {
    if (callRefunded) return;
    callRefunded = true;
    await c.env.DB.prepare(
      `UPDATE devices
       SET calls_used = MAX(calls_used - 1, 0),
           daily_calls_used = CASE WHEN daily_calls_day = ? THEN MAX(daily_calls_used - 1, 0) ELSE daily_calls_used END
       WHERE id = ?`,
    )
      .bind(todayUtc, device.id)
      .run();
  };

  // 2. Lookup service in catalogue
  let service = CATALOGUE_BY_ID.get(serviceId);
  let isCustomService = false;
  if (!service && device.owner_admin_id) {
    const custom = await c.env.DB.prepare("SELECT config_json FROM custom_services WHERE id = ? AND owner_admin_id = ?")
      .bind(serviceId, device.owner_admin_id)
      .first<{ config_json: string }>();
    if (custom) {
      service = JSON.parse(custom.config_json) as ServiceDef;
      isCustomService = true;
    }
  }
  if (!service) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: serviceId,
      method,
      path: upstreamRestPathAndQuery,
      status: 404,
      durationMs: Date.now() - started,
      outcome: "unknown_upstream",
    });
    return proxyBlockResponse(
      404,
      "unknown_service",
      `Blocked by NoOops: unknown service "${serviceId}". Do not retry guessing service names; ask the user to check the vault catalogue.`,
    );
  }
  if (service.custom) {
    isCustomService = true;
  }

  // 3. Resolve Org / Repo / Environment IDs scoped to the device's owner
  const orgRow = await c.env.DB.prepare(
    "SELECT id FROM orgs WHERE slug = ? AND owner_admin_id = ?",
  )
    .bind(target.org, device.owner_admin_id)
    .first<{ id: string }>();
  if (!orgRow) {
    return proxyBlockResponse(
      404,
      "unknown_scope",
      `Blocked by NoOops: unknown organization/account "${target.org}". Do not retry; ask the user to check the scope.`,
    );
  }

  const repoRow = await c.env.DB.prepare("SELECT id FROM repos WHERE org_id = ? AND name = ?")
    .bind(orgRow.id, target.repo)
    .first<{ id: string }>();
  if (!repoRow) {
    return proxyBlockResponse(
      404,
      "unknown_scope",
      `Blocked by NoOops: unknown repo "${target.org}/${target.repo}". Do not retry; ask the user to check the scope.`,
    );
  }

  let envId: string | null = null;
  if (target.env) {
    const envRow = await c.env.DB.prepare("SELECT id FROM environments WHERE repo_id = ? AND name = ?")
      .bind(repoRow.id, target.env)
      .first<{ id: string }>();
    if (!envRow) {
      return proxyBlockResponse(
        404,
        "unknown_scope",
        `Blocked by NoOops: unknown environment "${scopeLabel}". Do not retry; ask the user to check the scope.`,
      );
    }
    envId = envRow.id;
  }

  const candidates = await loadCandidateSecrets(c.env.DB, device.owner_admin_id, service.id);
  let winning = resolveWinningSecret(candidates, service, {
    orgId: orgRow.id,
    repoId: repoRow.id,
    envId,
  });

  if (!winning) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: service.id,
      method,
      path: upstreamRestPathAndQuery,
      status: 404,
      durationMs: Date.now() - started,
      outcome: "unknown_upstream",
    });
    return proxyBlockResponse(
      404,
      "key_not_configured",
      `Blocked by NoOops: no "${service.id}" key is configured for "${scopeLabel}". Do not search for raw keys; ask the user to add the key in NoOops.`,
    );
  }

  // 4. Pin URL, block NoOops loopbacks / private DNS resolutions, and enforce optional read-only access
  let pinnedUrl: URL;
  try {
    pinnedUrl = buildPinnedUpstreamUrl(service.base_url, upstreamRestPathAndQuery);
  } catch (err) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: service.id,
      method,
      path: upstreamRestPathAndQuery,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "path_not_allowed",
    });
    return proxyBlockResponse(
      403,
      "path_not_allowed",
      `Blocked by NoOops: ${err instanceof Error ? err.message : "invalid upstream path"}. Do not retry with altered paths.`,
    );
  }

  // Match the final URL, including custom services pinned to the GitHub API.
  // This is a REST path filter. Provider permissions still govern request bodies.
  const outsideGitHubRepo = (): boolean => {
    if (pinnedUrl.hostname.toLowerCase().replace(/\.$/, "") !== "api.github.com") return false;
    const [, route, owner, repo] = pinnedUrl.pathname.split("/");
    return route !== "repos" || owner?.toLowerCase() !== target.org.toLowerCase() ||
      repo?.toLowerCase() !== target.repo.toLowerCase();
  };
  if (device.github_repo_only && outsideGitHubRepo()) {
    await refundCall();
    await recordAudit({
      db: c.env.DB, ownerAdminId: device.owner_admin_id, actorType: "device", actorId: device.id,
      ip, scope: scopeLabel, service: service.id, method, path: upstreamRestPathAndQuery,
      status: 403, durationMs: Date.now() - started, outcome: "policy_blocked",
    });
    return proxyBlockResponse(403, "policy_blocked",
      "This device can only use GitHub REST paths under /repos/{owner}/{repo} matching the selected scope.");
  }

  const ownerAdminId = device.owner_admin_id;
  if (isNoOopsHost(pinnedUrl.hostname, c.env.APP_ORIGIN, new URL(c.req.raw.url).host)) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: service.id,
      method,
      path: upstreamRestPathAndQuery,
      status: 403,
      durationMs: Date.now() - started,
      outcome: "path_not_allowed",
    });
    return proxyBlockResponse(
      403,
      "path_not_allowed",
      "Blocked by NoOops: NoOops cannot be used as an upstream destination. Do not retry.",
    );
  }

  if (isCustomService) {
    try {
      await validateUpstreamHost(pinnedUrl.hostname);
    } catch {
      try {
        await refundCall();
      } catch {
        /* non-fatal */
      }
      await recordAudit({
        db: c.env.DB,
        ownerAdminId,
        actorType: "device",
        actorId: device.id,
        ip,
        scope: scopeLabel,
        service: service.id,
        method,
        path: upstreamRestPathAndQuery,
        status: 403,
        durationMs: Date.now() - started,
        outcome: "path_not_allowed",
      });
      return proxyBlockResponse(
        403,
        "path_not_allowed",
        "Blocked by NoOops: custom service upstream host resolved to a forbidden private or reserved address. Do not retry.",
      );
    }
  }

  if (!permitsMethod(winning.endpoints_json, method)) {
    const status = 405;
    const outcome = "method_not_allowed";
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: service.id,
      method,
      path: upstreamRestPathAndQuery,
      status,
      durationMs: Date.now() - started,
      outcome,
    });
    return proxyBlockResponse(
      status,
      outcome,
      "Blocked by NoOops: this key is configured as read-only and does not permit this HTTP method. Do not retry or work around it; ask the user.",
    );
  }

  // 5. Rate limit per (device, secret) - checked BEFORE consuming any single-use human approval (M10)!
  const rlBucketKey = `${device.id}:${winning.id}`;
  const rlWindowStart = Math.floor(nowSec / 60) * 60;
  const rl = await checkAndIncrementRateLimit(
    c.env.DB,
    rlBucketKey,
    winning.rate_per_minute,
    nowSec,
  );
  if (!rl.allowed) {
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: service.id,
      method,
      path: upstreamRestPathAndQuery,
      status: 429,
      durationMs: Date.now() - started,
      outcome: "rate_limited",
    });
    return proxyBlockResponse(
      429,
      "rate_limited",
      `Blocked by NoOops: rate limit exceeded for this key. Wait ${rl.retryAfterSec} seconds before retrying; do not retry around this limit.`,
      { "retry-after": String(rl.retryAfterSec) },
    );
  }

  let rateLimitRefunded = winning.rate_per_minute <= 0;
  const refundRateLimit = async (): Promise<void> => {
    if (rateLimitRefunded) return;
    rateLimitRefunded = true;
    try {
      await c.env.DB.prepare(
        "UPDATE rate_limits SET count = MAX(0, count - 1) WHERE bucket_key = ? AND window_start = ?",
      )
        .bind(rlBucketKey, rlWindowStart)
        .run();
    } catch {
      /* non-fatal */
    }
  };

  // 5b. Read request body via streaming byte-capped reader (M12: hard 10 MiB cap even without Content-Length)
  const hasBody = method !== "GET" && method !== "HEAD";
  let bodyBytes: Uint8Array<ArrayBuffer>;
  try {
    if (!hasBody) {
      const rawCl = c.req.header("content-length");
      if (rawCl !== undefined && rawCl.trim() !== "" && Number(rawCl) > MAX_PROXY_BODY_BYTES) {
        throw new ProxyBodyTooLargeError();
      }
      bodyBytes = new Uint8Array(new ArrayBuffer(0));
    } else {
      bodyBytes = await readStreamingBodyWithCap(c.req.raw, MAX_PROXY_BODY_BYTES);
    }
  } catch (err) {
    if (err instanceof ProxyBodyTooLargeError) {
      try {
        await refundCall();
      } catch {
        /* non-fatal */
      }
      await refundRateLimit();
      await recordAudit({
        db: c.env.DB,
        ownerAdminId,
        actorType: "device",
        actorId: device.id,
        ip,
        scope: scopeLabel,
        service: service.id,
        method,
        path: upstreamRestPathAndQuery,
        status: 413,
        durationMs: Date.now() - started,
        outcome: "policy_blocked",
      }).catch(() => undefined);
      return proxyBlockResponse(
        413,
        "payload_too_large",
        "Blocked by NoOops: request body exceeds the 10 MiB proxy limit. Do not retry with oversized payloads.",
      );
    }
    throw err;
  }

  // 5c. Atomic per-device daily spend pre-reservation on metered LLM services - BEFORE consuming approvals (M10)
  const meteredServiceKey = resolveMeteredServiceKey(service.id, pinnedUrl.hostname);
  let spendReservedMicroUsd = 0;
  let spendReserveDay = todayUtc;
  const refundSpendReserve = async (): Promise<void> => {
    if (spendReservedMicroUsd <= 0) return;
    const toRefund = spendReservedMicroUsd;
    spendReservedMicroUsd = 0;
    try {
      await c.env.DB.prepare(
        "UPDATE devices SET daily_spend_used_micro_usd = MAX(0, daily_spend_used_micro_usd - ?) WHERE id = ? AND daily_spend_day = ?",
      )
        .bind(toRefund, device.id, spendReserveDay)
        .run();
    } catch {
      /* non-fatal */
    }
  };

  if (meteredServiceKey !== null && device.daily_spend_limit_micro_usd !== null) {
    const reqBodyBytes = hasBody ? bodyBytes.byteLength : 0;
    const minReserve = Math.max(100, Math.ceil((reqBodyBytes || 200) * 1));
    spendReserveDay = new Date(Date.now()).toISOString().slice(0, 10);
    const spendRes = await c.env.DB.prepare(
      `UPDATE devices
       SET daily_spend_used_micro_usd = CASE WHEN daily_spend_day = ? THEN daily_spend_used_micro_usd + ? ELSE ? END,
           daily_spend_day = ?
       WHERE id = ?
         AND daily_spend_limit_micro_usd IS NOT NULL
         AND (CASE WHEN daily_spend_day = ? THEN daily_spend_used_micro_usd ELSE 0 END) + ? <= daily_spend_limit_micro_usd`,
    )
      .bind(spendReserveDay, minReserve, minReserve, spendReserveDay, device.id, spendReserveDay, minReserve)
      .run();
    if ((spendRes.meta?.changes ?? 0) === 0) {
      try {
        await refundCall();
      } catch {
        /* non-fatal */
      }
      await refundRateLimit();
      await recordAudit({
        db: c.env.DB,
        ownerAdminId: device.owner_admin_id,
        actorType: "device",
        actorId: device.id,
        ip,
        scope: scopeLabel,
        service: service.id,
        method,
        path: upstreamRestPathAndQuery,
        status: 429,
        durationMs: Date.now() - started,
        outcome: "spend_cap_reached",
      });
      return proxyBlockResponse(
        429,
        "spend_cap_reached",
        "Blocked by NoOops: this device has reached its daily spend cap. Do not retry around this limit. Ask the user to raise or reset the cap in Security -> Devices.",
      );
    }
    spendReservedMicroUsd = minReserve;
  }

  // 5d. Inference budget validation & atomic reservation - BEFORE consuming approvals (M10, M17)
  let approvedBody: string | undefined;
  let reservedBudgetCost: number | null = null;
  let budgetPolicy: Policy | null = null;
  let budgetReservation: BudgetReservation | null = null;
  const refundBudgetReserve = async (): Promise<void> => {
    if (!budgetReservation) return;
    const toRefund = budgetReservation;
    budgetReservation = null;
    reservedBudgetCost = null;
    await refundBudgetReservation(c.env.DB, toRefund).catch(() => undefined);
  };

  const refundAllPreFlight = async (): Promise<void> => {
    try {
      await refundCall();
    } catch {
      /* non-fatal */
    }
    await refundRateLimit();
    await refundSpendReserve();
    await refundBudgetReserve();
  };

  if (winning.budget != null) {
    if (
      method !== "POST" ||
      pinnedUrl.search ||
      c.req.header("content-encoding") ||
      c.req.header("content-type")?.split(";")[0]?.trim() !== "application/json"
    ) {
      await refundSpendReserve();
      await refundRateLimit();
      return proxyBlockResponse(
        403,
        "budget_policy_blocked",
        "Blocked by NoOops: this key has an inference budget and requires a plain JSON inference POST without query parameters or content encoding. Do not retry around this policy.",
      );
    }
    budgetPolicy = JSON.parse(winning.budget) as Policy;
    const usage = estimate(budgetPolicy, pinnedUrl.pathname, new TextDecoder().decode(bodyBytes));
    if (!usage) {
      await refundSpendReserve();
      await refundRateLimit();
      return proxyBlockResponse(
        403,
        "budget_policy_blocked",
        "Blocked by NoOops: request is outside the configured inference budget policy. Do not retry around this policy; ask the user to review the model and token limits.",
      );
    }
    const reserveDate = new Date(Date.now());
    const reserveDay = reserveDate.toISOString().slice(0, 10);
    if (!(await reserve(c.env.DB, winning.id, winning.budget, usage, reserveDate))) {
      await refundSpendReserve();
      await refundRateLimit();
      return proxyBlockResponse(
        429,
        "budget_exhausted",
        "Blocked by NoOops: inference budget exhausted or policy changed. Do not retry around this limit; ask the user to review the budget.",
      );
    }
    approvedBody = usage.normalized;
    reservedBudgetCost = usage.cost;
    budgetReservation = {
      secretId: winning.id,
      cost: usage.cost,
      input: usage.input,
      output: usage.output,
      day: reserveDay,
      month: reserveDay.slice(0, 7),
    };
  }

  // 5e. Human approval gate for risky requests (fail closed on error) + post-hold TOCTOU verification (M9, M10, M11)
  let consumedApprovalId: string | null = null;
  if (ownerAdminId) {
    let duplicateKeysDetected = false;
    try {
      const disabledRules = await loadDisabledRules(c.env.DB, ownerAdminId);
      if (!disabledRules.has(MASTER_RULE_ID)) {
        const customRules = await loadCustomApprovalRules(c.env.DB, ownerAdminId);
        const match = evaluateRiskRules(
          method,
          pinnedUrl,
          hasBody ? bodyBytes : null,
          disabledRules,
          {
            service: service.id,
            customRules,
            headers: c.req.raw.headers,
            relativePath: upstreamRestPathAndQuery.split("?")[0] ?? "/",
          },
        );
        if (match) {
          if (
            hasBody &&
            bodyHasDuplicateJsonKeys(
              bodyBytes,
              c.req.header("content-type"),
              c.req.header("content-encoding"),
            )
          ) {
            duplicateKeysDetected = true;
          } else {
            // Never allow a 15-minute pattern grant to bypass a critical-severity rule.
            const patternAllowed =
              match.severity !== "critical" &&
              (await hasActivePatternGrant(
                c.env.DB,
                ownerAdminId,
                device.id,
                scopeLabel,
                service.id,
                method,
                pinnedUrl.host,
                pinnedUrl.pathname,
                nowSec,
              ));
            if (patternAllowed) {
              await recordAudit({
                db: c.env.DB,
                ownerAdminId,
                actorType: "device",
                actorId: device.id,
                ip,
                scope: scopeLabel,
                service: service.id,
                method,
                path: upstreamRestPathAndQuery,
                status: 0,
                durationMs: Date.now() - started,
                outcome: "approval_grant_used",
              }).catch(() => undefined);
            }
            if (!patternAllowed) {
              const clamp = (raw: string | undefined, fallback: number, max: number) => {
                const n = raw === undefined ? fallback : Number(raw);
                return Number.isFinite(n) ? Math.min(Math.max(n, 0), max) : fallback;
              };
              const gate = await gateRiskyRequest({
                db: c.env.DB,
                ownerAdminId,
                device,
                ip,
                scope: scopeLabel,
                service: service.id,
                serviceDef: service,
                secretId: winning.id,
                secretVersion: winning.version ?? 1,
                method,
                url: pinnedUrl,
                auditPath: upstreamRestPathAndQuery,
                body: bodyBytes,
                headers: c.req.raw.headers,
                contentType: c.req.header("content-type"),
                userAgent: c.req.header("user-agent"),
                match,
                holdMs: clamp(c.env.APPROVAL_HOLD_MS, DEFAULT_HOLD_MS, 55_000),
                pollMs: clamp(c.env.APPROVAL_POLL_MS, DEFAULT_POLL_MS, 5_000),
                notify: (approval) => notifyApprover(c.env, ownerAdminId, approval, ip),
              });
              if (!gate.forward) {
                await refundAllPreFlight();
                return gate.response;
              }
              consumedApprovalId = gate.approvalId;
            }
          }
        }
      }
    } catch {
      await refundAllPreFlight();
      return approvalBlockResponse("approval_unavailable", null, null);
    }

    if (duplicateKeysDetected) {
      await refundAllPreFlight();
      await recordAudit({
        db: c.env.DB,
        ownerAdminId,
        actorType: "device",
        actorId: device.id,
        ip,
        scope: scopeLabel,
        service: service.id,
        method,
        path: upstreamRestPathAndQuery,
        status: 400,
        durationMs: Date.now() - started,
        outcome: "policy_blocked",
      }).catch(() => undefined);
      return duplicateJsonKeysResponse();
    }

    // M10: Post-hold TOCTOU re-verification of device liveness, quiet-deny, scope, policy,
    // custom service DNS, and winning secret id/version/method policy before decrypting or fetching!
    if (consumedApprovalId !== null) {
      const postHoldNowSec = Math.floor(Date.now() / 1000);
      const freshDevice = await c.env.DB.prepare(
        `SELECT d.id, d.owner_admin_id, d.scopes_json, d.expires_at, d.revoked_at, d.quiet_deny_until,
                d.policy_preset, d.allowed_services_json, d.max_calls, d.daily_call_limit,
                d.github_repo_only, d.daily_spend_limit_micro_usd, a.suspended_at AS owner_suspended_at
         FROM devices d
         LEFT JOIN admins a ON a.id = d.owner_admin_id
         WHERE d.id = ?`,
      )
        .bind(device.id)
        .first<{
          id: string;
          owner_admin_id: string | null;
          scopes_json: string;
          expires_at: number | null;
          revoked_at: number | null;
          quiet_deny_until: number | null;
          policy_preset: DevicePolicyPreset;
          allowed_services_json: string | null;
          max_calls: number | null;
          daily_call_limit: number | null;
          github_repo_only: number;
          daily_spend_limit_micro_usd: number | null;
          owner_suspended_at: number | null;
        }>();

      if (
        !freshDevice ||
        freshDevice.owner_admin_id !== ownerAdminId ||
        freshDevice.owner_suspended_at !== null ||
        freshDevice.revoked_at !== null ||
        (freshDevice.expires_at !== null && freshDevice.expires_at < postHoldNowSec)
      ) {
        await refundAllPreFlight();
        await recordAudit({
          db: c.env.DB,
          ownerAdminId,
          actorType: "device",
          actorId: device.id,
          ip,
          scope: scopeLabel,
          service: service.id,
          method,
          path: upstreamRestPathAndQuery,
          status: 401,
          durationMs: Date.now() - started,
          outcome: "caller_not_permitted",
        });
        return proxyBlockResponse(
          401,
          "device_inactive",
          "Blocked by NoOops: this device token was revoked or expired while waiting for approval.",
        );
      }

      // Preflight reserved capacity under the original limits. A human approval
      // must not carry that reservation across a newly imposed or tighter cap.
      const tightened = (before: number | null, after: number | null) =>
        after !== null && (before === null || after < before);
      if (
        (freshDevice.github_repo_only && outsideGitHubRepo()) ||
        tightened(device.max_calls, freshDevice.max_calls) ||
        tightened(device.daily_call_limit, freshDevice.daily_call_limit) ||
        (meteredServiceKey !== null && tightened(device.daily_spend_limit_micro_usd, freshDevice.daily_spend_limit_micro_usd))
      ) {
        await refundAllPreFlight();
        await recordAudit({
          db: c.env.DB, ownerAdminId, actorType: "device", actorId: device.id, ip,
          scope: scopeLabel, service: service.id, method, path: upstreamRestPathAndQuery,
          status: 403, durationMs: Date.now() - started, outcome: "approval_denied",
        });
        return approvalBlockResponse("approval_denied", consumedApprovalId, null,
          "device limits tightened while waiting for approval");
      }

      if (freshDevice.quiet_deny_until !== null && freshDevice.quiet_deny_until > postHoldNowSec) {
        await refundAllPreFlight();
        await recordAudit({
          db: c.env.DB,
          ownerAdminId,
          actorType: "system",
          actorId: "quiet_deny",
          ip,
          scope: scopeLabel,
          service: service.id,
          method,
          path: upstreamRestPathAndQuery,
          status: 403,
          durationMs: Date.now() - started,
          outcome: "approval_denied",
        });
        return approvalBlockResponse(
          "approval_denied",
          consumedApprovalId,
          null,
          "risky requests from this device are paused",
        );
      }

      const freshScopes = parseGrantedScopes(freshDevice.scopes_json);
      if (!isScopeGranted(freshScopes, target)) {
        await refundAllPreFlight();
        await recordAudit({
          db: c.env.DB,
          ownerAdminId,
          actorType: "device",
          actorId: device.id,
          ip,
          scope: scopeLabel,
          service: service.id,
          method,
          path: upstreamRestPathAndQuery,
          status: 403,
          durationMs: Date.now() - started,
          outcome: "scope_mismatch",
        });
        return proxyBlockResponse(
          403,
          "scope_mismatch",
          `Blocked by NoOops: device scope changed while waiting for approval and no longer permits "${scopeLabel}".`,
        );
      }

      const freshPolicyErr = checkDevicePolicy(
        freshDevice.policy_preset,
        freshDevice.allowed_services_json,
        method,
        serviceId,
      );
      if (freshPolicyErr) {
        await refundAllPreFlight();
        await recordAudit({
          db: c.env.DB,
          ownerAdminId,
          actorType: "device",
          actorId: device.id,
          ip,
          scope: scopeLabel,
          service: service.id,
          method,
          path: upstreamRestPathAndQuery,
          status: 403,
          durationMs: Date.now() - started,
          outcome: "policy_blocked",
        });
        return proxyBlockResponse(403, freshPolicyErr.code, freshPolicyErr.message);
      }

      if (isCustomService) {
        const freshCustom = await c.env.DB.prepare(
          "SELECT config_json FROM custom_services WHERE id = ? AND owner_admin_id = ?",
        )
          .bind(serviceId, ownerAdminId)
          .first<{ config_json: string }>();
        if (!freshCustom) {
          await refundAllPreFlight();
          return proxyBlockResponse(
            404,
            "unknown_service",
            `Blocked by NoOops: custom service "${serviceId}" was removed while waiting for approval.`,
          );
        }
        const freshServiceDef = JSON.parse(freshCustom.config_json) as ServiceDef;
        if (freshServiceDef.base_url !== service.base_url ||
            freshServiceDef.auth_in !== service.auth_in ||
            freshServiceDef.auth_header !== service.auth_header ||
            freshServiceDef.auth_prefix !== service.auth_prefix) {
          await refundAllPreFlight();
          return approvalBlockResponse(
            "approval_denied",
            consumedApprovalId,
            null,
            "custom service upstream changed while waiting for approval",
          );
        }
        try {
          await validateUpstreamHost(pinnedUrl.hostname);
        } catch {
          await refundAllPreFlight();
          await recordAudit({
            db: c.env.DB,
            ownerAdminId,
            actorType: "device",
            actorId: device.id,
            ip,
            scope: scopeLabel,
            service: service.id,
            method,
            path: upstreamRestPathAndQuery,
            status: 403,
            durationMs: Date.now() - started,
            outcome: "path_not_allowed",
          });
          return proxyBlockResponse(
            403,
            "path_not_allowed",
            "Blocked by NoOops: custom service upstream host resolved to a forbidden private or reserved address.",
          );
        }
      }

      const freshCandidates = await loadCandidateSecrets(c.env.DB, ownerAdminId, service.id);
      const freshWinning = resolveWinningSecret(freshCandidates, service, {
        orgId: orgRow.id,
        repoId: repoRow.id,
        envId,
      });
      if (
        !freshWinning ||
        freshWinning.id !== winning.id ||
        freshWinning.budget !== winning.budget ||
        (freshWinning.version ?? 1) !== (winning.version ?? 1)
      ) {
        await refundAllPreFlight();
        await recordAudit({
          db: c.env.DB,
          ownerAdminId,
          actorType: "system",
          actorId: "secret_changed",
          ip,
          scope: scopeLabel,
          service: service.id,
          method,
          path: upstreamRestPathAndQuery,
          status: 403,
          durationMs: Date.now() - started,
          outcome: "approval_denied",
        });
        return approvalBlockResponse(
          "approval_denied",
          consumedApprovalId,
          null,
          "target key or budget changed while waiting for approval; retry to request approval for the current key",
        );
      }

      if (!permitsMethod(freshWinning.endpoints_json, method)) {
        await refundAllPreFlight();
        await recordAudit({
          db: c.env.DB,
          ownerAdminId,
          actorType: "device",
          actorId: device.id,
          ip,
          scope: scopeLabel,
          service: service.id,
          method,
          path: upstreamRestPathAndQuery,
          status: 405,
          durationMs: Date.now() - started,
          outcome: "method_not_allowed",
        });
        return proxyBlockResponse(
          405,
          "method_not_allowed",
          "Blocked by NoOops: this key was switched to read-only while waiting for approval.",
        );
      }

      winning = freshWinning;
    }
  }

  // 6. Decrypt key via tenant envelope encryption (supports enc_scheme=1 & enc_scheme=2 DEKs + keyring) & inject
  const credential =
    service.auth_in === "google_sa"
      ? await getGoogleAccessToken({
          db: c.env.DB,
          env: c.env,
          ownerAdminId: device.owner_admin_id,
          secretRow: winning,
          scope: service.auth_scope!,
        })
      : await decryptTenantSecret(c.env.DB, c.env, device.owner_admin_id, winning);

  const inboundHeaders: HeaderPair[] = [];
  c.req.raw.headers.forEach((value, key) => {
    if (!approvedBody || ["content-type", "anthropic-version"].includes(key.toLowerCase())) {
      inboundHeaders.push([key, value]);
    }
  });

  const injected = applyCredentialInjection(inboundHeaders, pinnedUrl, service, credential);
  const outHeaders = new Headers();
  for (const [k, v] of injected.headers) {
    outHeaders.append(k, v);
  }

  let body: BodyInit | undefined = !hasBody ? undefined : approvedBody ?? bodyBytes;
  // Inject stream_options.include_usage=true on OpenAI-compatible streaming chat completions
  // so upstreams always return the trailing token usage event for spend metering.
  if (
    hasBody &&
    !approvedBody &&
    method === "POST" &&
    meteredServiceKey !== null &&
    meteredServiceKey !== "anthropic" &&
    meteredServiceKey !== "gemini" &&
    pinnedUrl.pathname.toLowerCase().endsWith("/chat/completions") &&
    (c.req.header("content-type") ?? "").toLowerCase().includes("application/json")
  ) {
    try {
      const parsedReq = JSON.parse(new TextDecoder().decode(bodyBytes)) as Record<string, unknown>;
      if (parsedReq && typeof parsedReq === "object" && !Array.isArray(parsedReq) && parsedReq.stream === true) {
        const curOpts =
          parsedReq.stream_options && typeof parsedReq.stream_options === "object" && !Array.isArray(parsedReq.stream_options)
            ? (parsedReq.stream_options as Record<string, unknown>)
            : {};
        if (curOpts.include_usage !== true) {
          parsedReq.stream_options = { ...curOpts, include_usage: true };
          body = JSON.stringify(parsedReq);
        }
      }
    } catch {
      /* leave original body unchanged */
    }
  }

  const outboundFetch = isCustomService && c.env.SAFE_FETCH ? c.env.SAFE_FETCH : fetch;
  let upstreamResp: Response;
  try {
    upstreamResp = await outboundFetch(injected.url.toString(), {
      method,
      headers: outHeaders,
      body,
      redirect: "manual",
    });
  } catch {
    await refundSpendReserve();
    await refundBudgetReserve();
    await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: service.id,
      method,
      path: upstreamRestPathAndQuery,
      status: 502,
      durationMs: Date.now() - started,
      outcome: "upstream_error",
    }).catch((err) => {
      console.error("[nooops] upstream_error audit write failed:", err);
    });
    if (consumedApprovalId && ownerAdminId) {
      await recordApprovalConsumed(c.env.DB, ownerAdminId, consumedApprovalId, device.id, ip, 502).catch((err) => {
        console.error("[nooops] recordApprovalConsumed failed:", err);
      });
    }
    return proxyBlockResponse(
      502,
      "upstream_unreachable",
      "Upstream service is unreachable. Wait briefly before retrying.",
    );
  }

  if (consumedApprovalId && ownerAdminId) {
    await recordApprovalConsumed(c.env.DB, ownerAdminId, consumedApprovalId, device.id, ip, upstreamResp.status).catch(
      (err) => {
        console.error("[nooops] recordApprovalConsumed failed:", err);
      },
    );
  }

  if (service.auth_in === "google_sa" && upstreamResp.status === 401) {
    await forgetGoogleAccessToken(c.env.DB, winning.id).catch(() => undefined);
  }

  // Track key health (non-fatal to upstream response)
  try {
    const healthNow = Math.floor(Date.now() / 1000);
    if (upstreamResp.status === 401) {
      await c.env.DB.prepare("UPDATE secrets SET last_used_at = ?, last_provider_401_at = ? WHERE id = ?")
        .bind(healthNow, healthNow, winning.id)
        .run();
    } else if (upstreamResp.status >= 200 && upstreamResp.status < 300) {
      await c.env.DB.prepare("UPDATE secrets SET last_used_at = ?, last_provider_401_at = NULL WHERE id = ?")
        .bind(healthNow, winning.id)
        .run();
    } else {
      await c.env.DB.prepare("UPDATE secrets SET last_used_at = ? WHERE id = ?")
        .bind(healthNow, winning.id)
        .run();
    }
  } catch {
    /* non-fatal */
  }

  // Track actual LLM token spend & reconcile pre-reserved spend / inference budget (non-fatal)
  if (upstreamResp.status >= 400) {
    await refundSpendReserve();
    await refundBudgetReserve();
  } else if (upstreamResp.status < 200 || upstreamResp.status >= 300) {
    await refundSpendReserve();
  } else if (meteredServiceKey !== null || reservedBudgetCost !== null) {
    const contentType = (upstreamResp.headers.get("content-type") ?? "").toLowerCase();
    const contentLengthRaw = upstreamResp.headers.get("content-length");
    const contentLength = contentLengthRaw === null ? null : Number(contentLengthRaw);
    const declaredOversized = contentLength !== null && Number.isFinite(contentLength) && contentLength > MAX_USAGE_BODY_BYTES;
    const isJson = contentType.includes("application/json") && !contentType.includes("text/event-stream");
    const isSse = contentType.includes("text/event-stream");

    const applyUsageReconciliation = async (
      usage: ReturnType<typeof extractLlmUsage>,
      oversized: boolean,
    ): Promise<void> => {
      const spendDay = new Date(Date.now()).toISOString().slice(0, 10);
      if (meteredServiceKey !== null) {
        if (usage) {
          const actualMicroUsd = estimateMicroUsd(meteredServiceKey, usage.model, usage.inputTokens, usage.outputTokens);
          if (spendReservedMicroUsd > 0) {
            const delta = actualMicroUsd - spendReservedMicroUsd;
            if (delta !== 0) {
              await c.env.DB.prepare(
                `UPDATE devices
                 SET daily_spend_used_micro_usd = CASE WHEN daily_spend_day = ? THEN MAX(0, daily_spend_used_micro_usd + ?) ELSE ? END,
                     daily_spend_day = ?
                 WHERE id = ?`,
              )
                .bind(spendReserveDay, delta, actualMicroUsd, spendDay, device.id)
                .run();
            }
          } else if (actualMicroUsd > 0) {
            await c.env.DB.prepare(
              `UPDATE devices
               SET daily_spend_used_micro_usd = CASE WHEN daily_spend_day = ? THEN daily_spend_used_micro_usd + ? ELSE ? END,
                   daily_spend_day = ?
               WHERE id = ?`,
            )
              .bind(spendDay, actualMicroUsd, actualMicroUsd, spendDay, device.id)
              .run();
          }
        } else if (spendReservedMicroUsd > 0 && oversized) {
          const extra = Math.max(0, OVERSIZED_SPEND_FALLBACK_MICRO_USD - spendReservedMicroUsd);
          if (extra > 0) {
            await c.env.DB.prepare(
              `UPDATE devices
               SET daily_spend_used_micro_usd = CASE WHEN daily_spend_day = ? THEN daily_spend_used_micro_usd + ? ELSE ? END,
                   daily_spend_day = ?
               WHERE id = ?`,
            )
              .bind(spendReserveDay, extra, OVERSIZED_SPEND_FALLBACK_MICRO_USD, spendDay, device.id)
              .run();
          }
        }
      }
      if (reservedBudgetCost !== null && budgetPolicy && usage) {
        const policyActualCost = policyMicroUsd(budgetPolicy, usage.inputTokens, usage.outputTokens);
        await reconcileBudgetUsage(c.env.DB, winning.id, reservedBudgetCost, policyActualCost, new Date(Date.now()));
      }
    };

    const readCappedText = async (resp: Response): Promise<{ text: string | null; exceeded: boolean }> => {
      const reader = resp.body?.getReader();
      if (!reader) return { text: null, exceeded: false };
      const chunks: Uint8Array[] = [];
      let totalBytes = 0;
      let exceeded = false;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value) continue;
        totalBytes += value.byteLength;
        if (totalBytes > MAX_USAGE_BODY_BYTES) {
          exceeded = true;
          void reader.cancel().catch(() => undefined);
          break;
        }
        chunks.push(value);
      }
      if (exceeded) return { text: null, exceeded: true };
      const buf = new Uint8Array(totalBytes);
      let offset = 0;
      for (const chunk of chunks) {
        buf.set(chunk, offset);
        offset += chunk.byteLength;
      }
      return { text: new TextDecoder().decode(buf), exceeded: false };
    };

    const readSseHeadTail = async (resp: Response): Promise<{ text: string; exceeded: boolean }> => {
      const reader = resp.body?.getReader();
      if (!reader) return { text: "", exceeded: false };
      const headChunks: Uint8Array[] = [];
      let headLen = 0;
      let tailBuf = new Uint8Array(0);
      let totalBytes = 0;
      let exceeded = false;
      while (true) {
        const { done, value } = await reader.read();
        if (done) break;
        if (!value || value.byteLength === 0) continue;
        totalBytes += value.byteLength;
        if (totalBytes > MAX_SSE_SCAN_BYTES) {
          exceeded = true;
          void reader.cancel().catch(() => undefined);
          break;
        }
        if (headLen < SSE_HEAD_BYTES) {
          const sliceLen = Math.min(value.byteLength, SSE_HEAD_BYTES - headLen);
          headChunks.push(value.subarray(0, sliceLen));
          headLen += sliceLen;
        }
        if (totalBytes > SSE_HEAD_BYTES) {
          const combined = new Uint8Array(tailBuf.length + value.length);
          combined.set(tailBuf);
          combined.set(value, tailBuf.length);
          tailBuf = combined.length > SSE_TAIL_BYTES ? combined.slice(combined.length - SSE_TAIL_BYTES) : combined;
        }
      }
      const headBuf = new Uint8Array(headLen);
      let offset = 0;
      for (const ch of headChunks) {
        headBuf.set(ch, offset);
        offset += ch.byteLength;
      }
      const dec = new TextDecoder("utf-8", { fatal: false });
      return {
        text: tailBuf.length > 0 ? `${dec.decode(headBuf)}\n${dec.decode(tailBuf)}` : dec.decode(headBuf),
        exceeded,
      };
    };

    if (declaredOversized && !isSse) {
      await applyUsageReconciliation(null, true).catch(() => undefined);
    } else if (isJson) {
      try {
        const { text, exceeded } = await readCappedText(upstreamResp.clone());
        const usage = text !== null ? extractLlmUsage(text) : null;
        await applyUsageReconciliation(usage, exceeded);
      } catch {
        /* never break the upstream response stream */
      }
    } else if (isSse) {
      const cloned = upstreamResp.clone();
      const sseTask = (async () => {
        try {
          const { text, exceeded } = await readSseHeadTail(cloned);
          const usage = text ? extractSseLlmUsage(text) : null;
          await applyUsageReconciliation(usage, exceeded && !usage);
        } catch {
          /* non-fatal; pre-reserved floor remains billed */
        }
      })();
      if (waitUntil) {
        waitUntil(sseTask);
      } else {
        await sseTask;
      }
    }
  }

  const respHeadersRaw: HeaderPair[] = [];
  upstreamResp.headers.forEach((value, key) => {
    respHeadersRaw.push([key, value]);
  });
  const scrubbed = scrubResponseHeaders(respHeadersRaw, service, credential);
  const respHeaders = new Headers();
  const isRedirect = upstreamResp.status >= 300 && upstreamResp.status < 400;
  let proxyOrigin = "";
  try {
    proxyOrigin = new URL(c.req.url).origin.toLowerCase();
  } catch {
    proxyOrigin = "";
  }
  for (const [k, v] of scrubbed) {
    if (isRedirect && k.toLowerCase() === "location") {
      // Prevent SDKs from leaking x-api-key / xi-api-key cross-origin or pivoting Bearer same-origin on 3xx.
      let blockLocation = tokenSource !== "authorization";
      if (!blockLocation) {
        const trimmedLoc = v.trim();
        if (!/^https:\/\//i.test(trimmedLoc)) {
          blockLocation = true;
        } else {
          try {
            const parsedLoc = new URL(trimmedLoc);
            if (proxyOrigin && parsedLoc.origin.toLowerCase() === proxyOrigin) {
              blockLocation = true;
            }
          } catch {
            blockLocation = true;
          }
        }
      }
      if (blockLocation) {
        respHeaders.set("X-NoOops-Upstream-Location", v);
        respHeaders.set("X-NoOops-Redirect-Blocked", "1");
        continue;
      }
    }
    respHeaders.append(k, v);
  }
  respHeaders.set("Cache-Control", "private, no-store");
  respHeaders.set("Pragma", "no-cache");

  let auditId: string | null = null;
  try {
    auditId = await recordAudit({
      db: c.env.DB,
      ownerAdminId: device.owner_admin_id,
      actorType: "device",
      actorId: device.id,
      ip,
      scope: scopeLabel,
      service: service.id,
      method,
      path: upstreamRestPathAndQuery,
      status: upstreamResp.status,
      durationMs: Date.now() - started,
      costCad: service.cost_per_call_cad ?? 0,
      outcome: "forwarded",
    });
  } catch (err) {
    console.error("[nooops] post-fetch audit write failed:", err);
  }

  const guardedBody = guardCredentialEcho(upstreamResp.body, credential, async () => {
    await updateAuditOutcome(c.env.DB, auditId, "credential_echo_blocked", 502).catch((err) => {
      console.error("[nooops] credential_echo_blocked audit update failed:", err);
    });
  });

  return new Response(guardedBody, {
    status: upstreamResp.status,
    headers: respHeaders,
  });
}

function extractRestPath(rawUrl: string, routeSegments: number): string {
  const u = new URL(rawUrl);
  const parts = u.pathname.split("/");
  const startIdx = (parts[1] === "s" ? 2 : 1) + routeSegments;
  const restParts = parts.slice(startIdx);
  const rest = restParts.length === 0 ? "/" : `/${restParts.join("/")}`;
  return `${rest}${u.search}`;
}

proxyRoutes.all("/:owner/:repo/env/:env/:service/*", async (c) => {
  const { owner, repo, env, service } = c.req.param();
  return handleProxy(c, { org: owner, repo, env }, service, extractRestPath(c.req.url, 5));
});

proxyRoutes.all("/:owner/:repo/:service/*", async (c) => {
  const { owner, repo, service } = c.req.param();
  return handleProxy(c, { org: owner, repo }, service, extractRestPath(c.req.url, 3));
});
