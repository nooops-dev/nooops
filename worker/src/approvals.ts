// Human approval for risky agent requests (docs/PHONE_APPROVAL.md, milestone M1).
//
// A request that matches an enabled risk rule is held until the account owner
// approves that exact request. Anything else - deny, timeout, error - blocks it.
import {
  sanitizeDisplayText,
  sanitizeSingleLineText,
  type AuditOutcome,
  type ServiceDef,
} from "@nooops/shared";
import { CATALOGUE } from "./catalogue.js";
import { recordAudit } from "./audit.js";
import { sha256Hex } from "./crypto.js";
import { NOOOPS_TOKEN_VALUE_RE, shouldStripHeader, type HeaderPair } from "./inject.js";

export type Severity = "low" | "medium" | "high" | "critical";
export type CustomRuleSeverity = "medium" | "high" | "critical";
export type ApprovalState = "pending" | "approved" | "denied" | "expired" | "consumed";
export type ApprovalBlockStatus =
  | "approval_pending"
  | "approval_denied"
  | "approval_expired"
  | "approval_unavailable"
  | "approval_body_too_large"
  | "approval_cooldown";

export const APPROVAL_TTL_SEC = 300;
export const DEFAULT_HOLD_MS = 40_000;
export const DEFAULT_POLL_MS = 1_000;
export const MAX_PENDING_PER_DEVICE = 5;
export const MAX_PENDING_APPROVALS = MAX_PENDING_PER_DEVICE;
export const DENIAL_COOLDOWN_COUNT = 3;
export const DENIAL_COOLDOWN_WINDOW_SEC = 300;
export const MAX_HASHED_BODY_BYTES = 10 * 1024 * 1024;
export const APPROVAL_RETENTION_SEC = 7 * 24 * 60 * 60;
export const PATTERN_GRANT_MINUTES = 15;
/** Rule id used in approval_rules for the account-wide on/off switch. */
export const MASTER_RULE_ID = "*";

const SEVERITY_RANK: Record<Severity, number> = { low: 0, medium: 1, high: 2, critical: 3 };
const CATALOGUE_BY_ID = new Map<string, ServiceDef>(CATALOGUE.map((s) => [s.id, s]));
const MAX_JSON_DEPTH = 128;

export interface RiskRule {
  id: string;
  provider: string;
  summary: string;
  severity: Severity;
  methods: readonly string[];
  /** Pinned upstream host. Omitted for generic rules. */
  host?: string;
  /** Anchored pattern tested against the normalized upstream path. */
  path?: RegExp;
  /** Every listed field must equal this value in the JSON request body. */
  bodyJson?: Record<string, unknown>;
  /** Returns true when this rule needs the request body to decide a match for the given URL. */
  needsBody?: (url: URL) => boolean;
  /** Custom body predicate evaluated when needsBody returns true (or when bodyJson is absent). */
  bodyMatch?: (
    url: URL,
    body: Uint8Array | null,
    ctx?: { hasContentEncoding: boolean; contentType: string },
  ) => boolean;
}

function skipJsonWs(text: string, idx: number): number {
  let i = idx;
  while (i < text.length) {
    const c = text.charCodeAt(i);
    if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d) {
      i++;
    } else {
      break;
    }
  }
  return i;
}

function scanJsonString(text: string, startIdx: number): { value: string; next: number } | null {
  if (text.charCodeAt(startIdx) !== 0x22 /* " */) return null;
  let j = startIdx + 1;
  while (j < text.length) {
    const c = text.charCodeAt(j);
    if (c === 0x5c /* \ */) {
      j += 2;
      continue;
    }
    if (c === 0x22 /* " */) {
      try {
        const decoded = JSON.parse(text.slice(startIdx, j + 1)) as string;
        return { value: decoded, next: j + 1 };
      } catch {
        return null;
      }
    }
    j++;
  }
  return null;
}

function scanJsonValueForDuplicates(
  text: string,
  startIdx: number,
  depth: number,
): { dup: boolean; next: number } | null {
  if (depth > MAX_JSON_DEPTH) return { dup: true, next: startIdx };
  let i = skipJsonWs(text, startIdx);
  if (i >= text.length) return null;
  const ch = text.charCodeAt(i);

  if (ch === 0x7b /* { */) {
    i = skipJsonWs(text, i + 1);
    if (i < text.length && text.charCodeAt(i) === 0x7d /* } */) {
      return { dup: false, next: i + 1 };
    }
    const seen = new Set<string>();
    while (i < text.length) {
      i = skipJsonWs(text, i);
      const keyToken = scanJsonString(text, i);
      if (!keyToken) return null;
      if (seen.has(keyToken.value)) return { dup: true, next: keyToken.next };
      seen.add(keyToken.value);
      i = skipJsonWs(text, keyToken.next);
      if (text.charCodeAt(i) !== 0x3a /* : */) return null;
      const valRes = scanJsonValueForDuplicates(text, i + 1, depth + 1);
      if (!valRes) return null;
      if (valRes.dup) return valRes;
      i = skipJsonWs(text, valRes.next);
      const sep = text.charCodeAt(i);
      if (sep === 0x2c /* , */) {
        i++;
        continue;
      }
      if (sep === 0x7d /* } */) {
        return { dup: false, next: i + 1 };
      }
      return null;
    }
    return null;
  }

  if (ch === 0x5b /* [ */) {
    i = skipJsonWs(text, i + 1);
    if (i < text.length && text.charCodeAt(i) === 0x5d /* ] */) {
      return { dup: false, next: i + 1 };
    }
    while (i < text.length) {
      const elemRes = scanJsonValueForDuplicates(text, i, depth + 1);
      if (!elemRes) return null;
      if (elemRes.dup) return elemRes;
      i = skipJsonWs(text, elemRes.next);
      const sep = text.charCodeAt(i);
      if (sep === 0x2c /* , */) {
        i++;
        continue;
      }
      if (sep === 0x5d /* ] */) {
        return { dup: false, next: i + 1 };
      }
      return null;
    }
    return null;
  }

  if (ch === 0x22 /* " */) {
    const strToken = scanJsonString(text, i);
    return strToken ? { dup: false, next: strToken.next } : null;
  }

  // Primitive literal (number, true, false, null)
  let j = i;
  while (j < text.length) {
    const c = text.charCodeAt(j);
    if (c === 0x20 || c === 0x09 || c === 0x0a || c === 0x0d || c === 0x2c || c === 0x5d || c === 0x7d) {
      break;
    }
    j++;
  }
  return j > i ? { dup: false, next: j } : null;
}

/**
 * Returns true if `text` is valid JSON that contains duplicate object keys at any nesting level
 * (including Unicode-escaped duplicates such as `"\u0066orce"` vs `"force"`), or exceeds max depth.
 */
export function hasDuplicateJsonKeys(text: string): boolean {
  const trimmed = text.trim();
  if (!trimmed || (!trimmed.startsWith("{") && !trimmed.startsWith("["))) return false;
  try {
    JSON.parse(trimmed);
  } catch {
    return false;
  }
  const res = scanJsonValueForDuplicates(trimmed, 0, 0);
  if (!res) return true; // fail closed if valid JSON could not be scanned
  return res.dup;
}

/**
 * Checks whether raw request body bytes carry a JSON payload with duplicate object keys.
 */
export function bodyHasDuplicateJsonKeys(
  body: Uint8Array | null | undefined,
  contentType?: string,
  contentEncoding?: string,
): boolean {
  if (!body || body.byteLength === 0) return false;
  const enc = (contentEncoding ?? "").trim().toLowerCase();
  if (enc.length > 0 && enc !== "identity") return false;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return false;
  }
  const trimmed = text.trim();
  if (!trimmed) return false;
  const mediaType = (contentType ?? "").split(";")[0]!.trim().toLowerCase();
  const isCandidateJson =
    mediaType === "application/json" ||
    mediaType.endsWith("+json") ||
    trimmed.startsWith("{") ||
    trimmed.startsWith("[");
  if (!isCandidateJson) return false;
  return hasDuplicateJsonKeys(trimmed);
}

export function canonicalizeJsonValue(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    return Number.isFinite(value) ? JSON.stringify(value) : "null";
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalizeJsonValue(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts: string[] = [];
    for (const k of keys) {
      if (obj[k] === undefined) continue;
      parts.push(`${JSON.stringify(k)}:${canonicalizeJsonValue(obj[k])}`);
    }
    return `{${parts.join(",")}}`;
  }
  return "null";
}

function bodyHasConfirmTrue(
  url: URL,
  body: Uint8Array | null,
  ctx?: { hasContentEncoding: boolean; contentType: string },
): boolean {
  if (url.searchParams.getAll("confirm").some((v) => v.trim().toLowerCase() === "true")) {
    return true;
  }
  if (ctx?.hasContentEncoding) return true;
  if (ctx?.contentType?.startsWith("multipart/")) return true;
  if (!body || body.byteLength === 0) return false;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return true;
  }
  const trimmed = text.trim();
  if (trimmed.startsWith("{") || ctx?.contentType === "application/json" || ctx?.contentType?.endsWith("+json")) {
    if (hasDuplicateJsonKeys(trimmed)) return true;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return true;
      const confirm = (parsed as Record<string, unknown>).confirm;
      return confirm === true || (typeof confirm === "string" && confirm.trim().toLowerCase() === "true");
    } catch {
      return true;
    }
  }
  return new URLSearchParams(text).getAll("confirm").some((v) => v.trim().toLowerCase() === "true");
}

function graphqlBodyIsMutation(body: Uint8Array | null, hasContentEncoding: boolean): boolean {
  if (hasContentEncoding) return true;
  if (!body || body.byteLength === 0) return true;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return true;
  }
  const trimmed = text.trim();
  if (!trimmed) return true;
  let query = "";
  if (trimmed.startsWith("{")) {
    if (hasDuplicateJsonKeys(trimmed)) return true;
    try {
      const parsed = JSON.parse(trimmed) as unknown;
      if (!parsed || typeof parsed !== "object" || Array.isArray(parsed)) return true;
      const q = (parsed as Record<string, unknown>).query;
      if (typeof q !== "string") return true;
      query = q;
    } catch {
      return true;
    }
  } else {
    query = trimmed;
  }
  // Strip GraphQL line comments (#...) and double-quoted string literals before checking for mutation.
  const stripped = query
    .replace(/#[^\n\r]*/g, " ")
    .replace(/"(?:\\.|[^"\\])*"/g, '""');
  return /\bmutation\b/i.test(stripped);
}

// Provider rules come first; generic rules last (spec §7.1).
export const RISK_RULES: readonly RiskRule[] = [
  {
    id: "github.delete_repo",
    provider: "GitHub",
    summary: "Delete a GitHub repository",
    severity: "critical",
    methods: ["DELETE"],
    host: "api.github.com",
    path: /^\/repos\/[^/]+\/[^/]+$/i,
  },
  {
    id: "github.force_ref",
    provider: "GitHub",
    summary: "Force-update a Git branch or tag",
    severity: "critical",
    methods: ["PATCH"],
    host: "api.github.com",
    path: /^\/repos\/[^/]+\/[^/]+\/git\/refs\/.+$/i,
    bodyJson: { force: true },
  },
  {
    id: "github.branch_protection_off",
    provider: "GitHub",
    summary: "Remove GitHub branch protection",
    severity: "critical",
    methods: ["DELETE"],
    host: "api.github.com",
    path: /^\/repos\/[^/]+\/[^/]+\/branches\/.+\/protection(\/.*)?$/i,
  },
  {
    id: "github.branch_protection_put",
    provider: "GitHub",
    summary: "Change GitHub branch protection",
    severity: "high",
    methods: ["PUT"],
    host: "api.github.com",
    path: /^\/repos\/[^/]+\/[^/]+\/branches\/.+\/protection(\/.*)?$/i,
  },
  {
    id: "github.repo_transfer",
    provider: "GitHub",
    summary: "Transfer a GitHub repository",
    severity: "critical",
    methods: ["POST"],
    host: "api.github.com",
    path: /^\/repos\/[^/]+\/[^/]+\/transfer$/i,
  },
  {
    id: "github.ruleset_change",
    provider: "GitHub",
    summary: "Change GitHub repository rulesets",
    severity: "high",
    methods: ["POST", "PUT", "PATCH", "DELETE"],
    host: "api.github.com",
    path: /^\/repos\/[^/]+\/[^/]+\/rulesets(\/[^/]+)?$/i,
  },
  {
    id: "github.key_create",
    provider: "GitHub",
    summary: "Add a GitHub SSH, GPG, signing, or deploy key",
    severity: "critical",
    methods: ["POST"],
    host: "api.github.com",
    path: /^(?:\/user\/(?:keys|gpg_keys|ssh_signing_keys)|\/repos\/[^/]+(?:\/[^/]+)?\/keys)$/i,
  },
  {
    id: "github.graphql_mutation",
    provider: "GitHub",
    summary: "Execute a GitHub GraphQL mutation",
    severity: "high",
    methods: ["POST"],
    host: "api.github.com",
    path: /^\/graphql$/i,
    needsBody: () => true,
    bodyMatch: (_url, body, ctx) => graphqlBodyIsMutation(body, Boolean(ctx?.hasContentEncoding)),
  },
  {
    id: "stripe.refund",
    provider: "Stripe",
    summary: "Refund a Stripe payment",
    severity: "critical",
    methods: ["POST"],
    host: "api.stripe.com",
    path: /^\/v1\/refunds$/i,
  },
  {
    id: "stripe.charge",
    provider: "Stripe",
    summary: "Charge a card with Stripe",
    severity: "critical",
    methods: ["POST"],
    host: "api.stripe.com",
    path: /^\/v1\/(charges|payment_intents\/[^/]+\/confirm|payment_intents)$/i,
    needsBody: (url) => normalizeMatchPath(url.pathname).toLowerCase() === "/v1/payment_intents",
    bodyMatch: (url, body, ctx) =>
      normalizeMatchPath(url.pathname).toLowerCase() !== "/v1/payment_intents" || bodyHasConfirmTrue(url, body, ctx),
  },
  {
    id: "stripe.capture",
    provider: "Stripe",
    summary: "Capture a Stripe payment",
    severity: "critical",
    methods: ["POST"],
    host: "api.stripe.com",
    path: /^\/v1\/(charges|payment_intents)\/[^/]+\/capture$/i,
  },
  {
    id: "stripe.transfer_payout",
    provider: "Stripe",
    summary: "Move money out with Stripe",
    severity: "critical",
    methods: ["POST"],
    host: "api.stripe.com",
    path: /^\/v1\/(transfers|payouts)$/i,
  },
  {
    id: "stripe.billing_create",
    provider: "Stripe",
    summary: "Create a Stripe subscription or payment link",
    severity: "high",
    methods: ["POST"],
    host: "api.stripe.com",
    path: /^\/v1\/(subscriptions|payment_links)$/i,
  },
  {
    id: "anthropic.admin_key_update",
    provider: "Anthropic",
    summary: "Change an Anthropic API key",
    severity: "high",
    methods: ["POST", "PUT", "PATCH", "DELETE"],
    host: "api.anthropic.com",
    path: /^\/v1\/organizations\/api_keys(\/.*)?$/i,
  },
  {
    id: "openai.admin_keys",
    provider: "OpenAI",
    summary: "Change OpenAI organization settings",
    severity: "high",
    methods: ["POST", "PUT", "PATCH", "DELETE"],
    host: "api.openai.com",
    path: /^\/v1\/organization(\/.*)?$/i,
  },
  {
    id: "cloudflare.dns_write",
    provider: "Cloudflare",
    summary: "Change Cloudflare DNS records",
    severity: "high",
    methods: ["POST", "PUT", "PATCH"],
    host: "api.cloudflare.com",
    path: /^\/client\/v4\/zones\/[^/]+\/dns_records(\/.*)?$/i,
  },
  {
    id: "cloudflare.token_create",
    provider: "Cloudflare",
    summary: "Create a Cloudflare API token",
    severity: "critical",
    methods: ["POST"],
    host: "api.cloudflare.com",
    path: /^\/client\/v4\/(?:user\/tokens|accounts\/[^/]+\/tokens)$/i,
  },
  {
    id: "generic.delete",
    provider: "Any service",
    summary: "Delete something",
    severity: "high",
    methods: ["DELETE"],
  },
];

const RULE_IDS = new Set(RISK_RULES.map((r) => r.id));
export function isKnownRuleId(id: string): boolean {
  return id === MASTER_RULE_ID || RULE_IDS.has(id);
}

/** Upper-cases percent escapes and decodes unreserved characters so equivalent paths hash alike. */
export function normalizePath(pathname: string): string {
  return pathname.replace(/%([0-9a-fA-F]{2})/g, (_m, hex: string) => {
    const ch = String.fromCharCode(parseInt(hex, 16));
    return /[A-Za-z0-9\-._~]/.test(ch) ? ch : `%${hex.toUpperCase()}`;
  });
}

/** Normalizes a path for risk-rule matching: collapses repeated slashes and strips trailing slash (except "/"). */
export function normalizeMatchPath(pathname: string): string {
  const collapsed = normalizePath(pathname).replace(/\/+/g, "/");
  return collapsed.length > 1 && collapsed.endsWith("/") ? collapsed.slice(0, -1) : collapsed;
}

function hasDotSegment(pathname: string): boolean {
  return normalizePath(pathname).split("/").some((seg) => seg === ".." || seg === ".");
}

export function sortedQuery(search: string): string {
  const raw = search.startsWith("?") ? search.slice(1) : search;
  if (!raw) return "";
  const pairs = raw
    .split("&")
    .filter(Boolean)
    .map((pair, idx) => {
      const eqIdx = pair.indexOf("=");
      const key = eqIdx === -1 ? pair : pair.slice(0, eqIdx);
      return { pair, key, idx };
    });
  pairs.sort((a, b) => (a.key < b.key ? -1 : a.key > b.key ? 1 : a.idx - b.idx));
  return pairs.map((p) => p.pair).join("&");
}

function rulePathMatches(rule: RiskRule, method: string, url: URL): boolean {
  if (!rule.methods.includes(method)) return false;
  if (rule.host && rule.host !== url.hostname.toLowerCase()) return false;
  if (rule.path && !rule.path.test(normalizeMatchPath(url.pathname))) return false;
  return true;
}

function customRulePathMatches(matchPath: string, rawPrefix: string): boolean {
  let decodedPath = matchPath;
  let decodedPrefix = normalizePath(rawPrefix).replace(/\/+/g, "/");
  try {
    decodedPath = decodeURIComponent(matchPath);
  } catch {
    /* keep normalized path */
  }
  try {
    decodedPrefix = decodeURIComponent(decodedPrefix).replace(/\/+/g, "/");
  } catch {
    /* keep normalized prefix */
  }
  const lowerPath = decodedPath.toLowerCase();
  const lowerPrefix = decodedPrefix.toLowerCase();
  if (lowerPrefix === "/") return lowerPath.startsWith("/");
  if (lowerPrefix.endsWith("/")) {
    const bare = lowerPrefix.slice(0, -1);
    return lowerPath === bare || lowerPath.startsWith(lowerPrefix);
  }
  return lowerPath.startsWith(lowerPrefix);
}

/** True when deciding a match requires reading the request body. */
export function rulesNeedBody(method: string, url: URL, disabled: ReadonlySet<string>): boolean {
  return RISK_RULES.some(
    (r) =>
      !disabled.has(r.id) &&
      rulePathMatches(r, method, url) &&
      (Boolean(r.bodyJson) || Boolean(r.needsBody?.(url))),
  );
}

export interface CustomApprovalRule {
  id: string;
  owner_admin_id: string;
  service: string;
  method: string;
  path_prefix: string;
  summary: string;
  severity: CustomRuleSeverity;
  enabled: number;
  created_at: number;
  updated_at: number;
}

export interface RuleMatch {
  ruleIds: string[];
  summary: string;
  severity: Severity;
}

export interface EvaluateRiskOptions {
  service?: string;
  customRules?: readonly CustomApprovalRule[];
  headers?: Headers | Record<string, string>;
  contentEncoding?: string;
  relativePath?: string;
}

function readOptionHeader(headers: Headers | Record<string, string> | HeaderPair[] | undefined, name: string): string {
  if (!headers) return "";
  if (headers instanceof Headers) return (headers.get(name) ?? "").trim();
  const target = name.toLowerCase();
  if (Array.isArray(headers)) {
    for (const [k, v] of headers) {
      if (k.toLowerCase() === target && typeof v === "string") return v.trim();
    }
    return "";
  }
  for (const [k, v] of Object.entries(headers)) {
    if (k.toLowerCase() === target && typeof v === "string") return v.trim();
  }
  return "";
}

export function evaluateRiskRules(
  method: string,
  url: URL,
  body: Uint8Array | null,
  disabled: ReadonlySet<string>,
  options?: EvaluateRiskOptions,
): RuleMatch | null {
  let parsedBody: unknown;
  let parsed = false;
  let parseFailed = false;
  const matched: Array<{ id: string; summary: string; severity: Severity }> = [];
  const normalizedMethod = method.toUpperCase();
  const matchPath = normalizeMatchPath(url.pathname);
  const contentEncodingRaw = (options?.contentEncoding ?? readOptionHeader(options?.headers, "content-encoding")).trim();
  const hasContentEncoding = contentEncodingRaw.length > 0 && contentEncodingRaw.toLowerCase() !== "identity";
  const contentType = readOptionHeader(options?.headers, "content-type").split(";")[0]!.trim().toLowerCase();

  for (const rule of RISK_RULES) {
    if (disabled.has(rule.id) || !rulePathMatches(rule, normalizedMethod, url)) continue;
    if (rule.bodyJson) {
      if (hasContentEncoding) {
        matched.push({ id: rule.id, summary: rule.summary, severity: rule.severity });
        continue;
      }
      if (!body || body.byteLength === 0) continue;
      if (!parsed) {
        parsed = true;
        try {
          const decoded = new TextDecoder("utf-8", { fatal: true }).decode(body);
          if (hasDuplicateJsonKeys(decoded)) {
            parseFailed = true;
            parsedBody = undefined;
          } else {
            parsedBody = JSON.parse(decoded);
          }
        } catch {
          parseFailed = true;
          parsedBody = undefined;
        }
      }
      // Fail closed on unparseable, duplicate-key, or non-object bodies for body-inspected rules.
      if (parseFailed || !parsedBody || typeof parsedBody !== "object" || Array.isArray(parsedBody)) {
        matched.push({ id: rule.id, summary: rule.summary, severity: rule.severity });
        continue;
      }
      const obj = parsedBody as Record<string, unknown>;
      if (!Object.entries(rule.bodyJson).every(([k, v]) => obj[k] === v)) continue;
    }
    if (rule.bodyMatch && !rule.bodyMatch(url, body, { hasContentEncoding, contentType })) continue;
    matched.push({ id: rule.id, summary: rule.summary, severity: rule.severity });
  }

  if (options?.customRules && options.customRules.length > 0) {
    const reqService = options.service?.toLowerCase();
    for (const rule of options.customRules) {
      if (!rule.enabled) continue;
      const serviceOk = rule.service === "*" || (reqService !== undefined && rule.service.toLowerCase() === reqService);
      if (!serviceOk) continue;
      const methodOk = rule.method === "*" || rule.method.toUpperCase() === normalizedMethod;
      if (!methodOk) continue;
      const relMatchPath = options?.relativePath ? normalizeMatchPath(options.relativePath) : null;
      if (
        !customRulePathMatches(matchPath, rule.path_prefix) &&
        !(relMatchPath && customRulePathMatches(relMatchPath, rule.path_prefix))
      ) {
        continue;
      }
      const severity: Severity =
        rule.severity === "critical" || rule.severity === "high" || rule.severity === "medium" ? rule.severity : "high";
      matched.push({ id: `custom:${rule.id}`, summary: rule.summary, severity });
    }
  }

  if (matched.length === 0) return null;
  const severity = matched.reduce<Severity>(
    (max, r) => (SEVERITY_RANK[r.severity] > SEVERITY_RANK[max] ? r.severity : max),
    "low",
  );
  return { ruleIds: matched.map((r) => r.id), summary: matched[0]!.summary, severity };
}

export function matchRiskRules(
  method: string,
  url: URL,
  body: Uint8Array | null,
  disabled: ReadonlySet<string>,
  options?: EvaluateRiskOptions,
): RuleMatch | null {
  return evaluateRiskRules(method, url, body, disabled, options);
}

const VOLATILE_TRANSPORT_HEADERS = new Set([
  "user-agent",
  "accept-encoding",
  "connection",
  "content-length",
  "host",
  "accept-language",
]);

function extractHeaderEntries(headers?: Headers | Record<string, string> | HeaderPair[]): HeaderPair[] {
  if (!headers) return [];
  if (headers instanceof Headers) {
    const out: HeaderPair[] = [];
    headers.forEach((value, key) => {
      out.push([key, value]);
    });
    return out;
  }
  if (Array.isArray(headers)) {
    return headers.filter((pair): pair is HeaderPair => Array.isArray(pair) && typeof pair[0] === "string" && typeof pair[1] === "string");
  }
  const out: HeaderPair[] = [];
  for (const [k, v] of Object.entries(headers)) {
    if (typeof v === "string") out.push([k, v]);
  }
  return out;
}

function canonicalHeadersSection(
  headers?: Headers | Record<string, string> | HeaderPair[],
  serviceDef?: Pick<ServiceDef, "auth_in" | "auth_header">,
): string {
  const entries = extractHeaderEntries(headers);
  if (entries.length === 0) return "";
  const pairs: HeaderPair[] = [];
  for (const [rawName, rawValue] of entries) {
    const lower = rawName.trim().toLowerCase();
    if (!lower || VOLATILE_TRANSPORT_HEADERS.has(lower)) continue;
    if (shouldStripHeader(lower, serviceDef)) continue;
    if (NOOOPS_TOKEN_VALUE_RE.test(rawValue)) continue;
    const trimmed = rawValue.trim().replace(/\s+/g, " ");
    if (!trimmed) continue;
    const norm = lower === "content-type" || lower === "content-encoding" ? trimmed.toLowerCase() : trimmed;
    pairs.push([lower, norm]);
  }
  pairs.sort((a, b) => (a[0] < b[0] ? -1 : a[0] > b[0] ? 1 : a[1] < b[1] ? -1 : a[1] > b[1] ? 1 : 0));
  return pairs.map(([k, v]) => `${k}:${v}`).join("\n");
}

function canonicalizeBodyForHash(
  body: Uint8Array,
  contentType?: string,
  contentEncoding?: string,
): Uint8Array {
  if (body.byteLength === 0) return body;
  if (contentEncoding && contentEncoding.trim().length > 0) return body;
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return body;
  }
  const trimmed = text.trim();
  if (!trimmed) return body;
  const mediaType = (contentType ?? "").split(";")[0]!.trim().toLowerCase();
  const isExplicitNonJson = mediaType !== "" && mediaType !== "application/json" && !mediaType.endsWith("+json");
  if (isExplicitNonJson) return body;
  if (
    mediaType === "application/json" ||
    mediaType.endsWith("+json") ||
    trimmed.startsWith("{") ||
    trimmed.startsWith("[")
  ) {
    if (hasDuplicateJsonKeys(trimmed)) return body;
    try {
      const parsed: unknown = JSON.parse(trimmed);
      return new TextEncoder().encode(canonicalizeJsonValue(parsed));
    } catch {
      return body;
    }
  }
  return body;
}

export interface CanonicalRequestHashInput {
  method: string;
  url: URL;
  scope: string;
  service: string;
  body: Uint8Array;
  headers?: Headers | Record<string, string> | HeaderPair[];
  serviceDef?: Pick<ServiceDef, "auth_in" | "auth_header">;
  secretId?: string;
  secretVersion?: number | null;
  contentType?: string;
}

/**
 * Canonical fingerprint of one request (spec §6.3), computed over the pinned
 * upstream URL, recursively canonicalized JSON body, all forwarded non-volatile
 * headers, scope, service, and winning secret identity (`secretId:vVersion`).
 */
export async function canonicalRequestHash(input: CanonicalRequestHashInput): Promise<string> {
  const effectiveContentType = input.contentType ?? readOptionHeader(input.headers, "content-type");
  const effectiveEncoding = readOptionHeader(input.headers, "content-encoding");
  const canonicalBody = canonicalizeBodyForHash(input.body, effectiveContentType, effectiveEncoding);
  const bodyHash = await sha256Bytes(canonicalBody);
  const effectiveServiceDef = input.serviceDef ?? CATALOGUE_BY_ID.get(input.service);
  const headerSection = canonicalHeadersSection(input.headers, effectiveServiceDef);
  const parts = [
    input.method.toUpperCase(),
    `${input.url.protocol}//${input.url.host.toLowerCase()}${normalizePath(input.url.pathname)}`,
    sortedQuery(input.url.search),
    bodyHash,
    input.scope,
    input.service,
  ];
  if (headerSection) parts.push(headerSection);
  if (input.secretId) {
    parts.push(`secret:${input.secretId}:v${input.secretVersion ?? 1}`);
  }
  return sha256Hex(parts.join("\n"));
}

export const computeApprovalRequestHash = canonicalRequestHash;

async function sha256Bytes(bytes: Uint8Array): Promise<string> {
  const digest = await crypto.subtle.digest("SHA-256", bytes as unknown as ArrayBuffer);
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, "0")).join("");
}

// ── Redaction (S6) ──────────────────────────────────────────────────────────

const SECRET_KEY_NAME = /(key|token|secret|password|passwd|authorization|cookie|credential|signature)/i;
const SECRET_VALUE = /^(sk-|sk_live_|sk_test_|rk_live_|rk_test_|ghp_|gho_|ghu_|ghs_|ghr_|github_pat_|AKIA|xox[a-z]-|nooops_|re_[A-Za-z0-9]{8}|AIza|Bearer\s)/;
const MASK = "••••";

export function redactValue(key: string, value: unknown, depth = 0): unknown {
  if (SECRET_KEY_NAME.test(key)) return MASK;
  if (typeof value === "string") {
    const clean = sanitizeDisplayText(value);
    if (SECRET_VALUE.test(clean.trim())) return MASK;
    return clean.length > 200 ? `${clean.slice(0, 200)}…` : clean;
  }
  if (value === null || typeof value !== "object") return value;
  if (depth >= 6) return "…";
  if (Array.isArray(value)) {
    const out = value.slice(0, 20).map((v) => redactValue("", v, depth + 1));
    if (value.length > 20) out.push(`… ${value.length - 20} more`);
    return out;
  }
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
    const cleanKey = sanitizeSingleLineText(k);
    out[cleanKey] = redactValue(cleanKey, v, depth + 1);
  }
  return out;
}

const MAX_SUMMARY_CHARS = 2000;

/** Redacted, size-limited description of a request body. Non-JSON bodies are never echoed. */
export function summarizeBody(body: Uint8Array, contentType: string | undefined): string {
  if (body.byteLength === 0) return "";
  const type = (contentType ?? "").split(";")[0]!.trim().toLowerCase();
  let text: string;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(body);
  } catch {
    return `(${body.byteLength} bytes, binary)`;
  }
  if (type === "application/x-www-form-urlencoded") {
    const pairs: string[] = [];
    for (const [k, v] of new URLSearchParams(text)) {
      const safeKey = sanitizeSingleLineText(k);
      const safeVal = sanitizeSingleLineText(String(redactValue(safeKey, v)));
      pairs.push(`${safeKey} = ${safeVal}`);
    }
    return sanitizeDisplayText(clip(pairs.join("\n")));
  }
  try {
    return sanitizeDisplayText(clip(JSON.stringify(redactValue("", JSON.parse(text)), null, 2)));
  } catch {
    return `(${body.byteLength} bytes, not shown)`;
  }
}

export function summarizeQuery(search: string): string {
  const params = new URLSearchParams(search);
  const pairs: string[] = [];
  for (const [k, v] of [...params].sort(([a], [b]) => a.localeCompare(b))) {
    const safeKey = sanitizeSingleLineText(k);
    const safe = sanitizeSingleLineText(String(redactValue(safeKey, v)));
    pairs.push(`${safeKey}=${safe.length > 64 ? `${safe.slice(0, 64)}…` : safe}`);
  }
  return sanitizeDisplayText(clip(pairs.join("&")));
}

function clip(text: string): string {
  return text.length > MAX_SUMMARY_CHARS ? `${text.slice(0, MAX_SUMMARY_CHARS)}\n… (shortened)` : text;
}

/** Display-only label from the caller's User-Agent. Printable ASCII, 80 characters at most. */
export function sanitizeAgentLabel(userAgent: string | undefined): string {
  return (
    sanitizeSingleLineText(userAgent ?? "")
      .replace(/[^\x20-\x7E]/g, "")
      .replace(/[<>"'`&]/g, "")
      .trim()
      .slice(0, 80) || "unknown"
  );
}

// ── Responses to the agent (spec §6.4) ──────────────────────────────────────

const BLOCK_MESSAGES: Record<ApprovalBlockStatus, string> = {
  approval_pending:
    "Blocked by NoOops: this request needs human approval. An approval request was sent to the account owner. Do not try another route. Wait for the user, then retry this exact same request. It will go through once approved.",
  approval_denied:
    "Blocked by NoOops: the account owner denied this request. Do not retry it and do not try another route. Tell the user it was denied.",
  approval_expired:
    "Blocked by NoOops: the approval request expired without a decision. Do not try another route. Ask the user, then retry this exact same request to create a new approval request.",
  approval_unavailable:
    "Blocked by NoOops: this request needs human approval, but approval is not available right now. Do not try another route. Tell the user to check approvals in their NoOops dashboard.",
  approval_body_too_large:
    "Blocked by NoOops: this request needs human approval, but its body is too large to review. Do not try another route. Tell the user.",
  approval_cooldown:
    "Blocked by NoOops: too many risky requests from this device were recently denied. Do not retry it and do not try another route. Wait 5 minutes and ask the user before making further risky requests.",
};

export function approvalBlockResponse(
  status: ApprovalBlockStatus,
  approvalId: string | null,
  expiresAtSec: number | null,
  reason?: string,
): Response {
  const headers = new Headers({
    "content-type": "application/json; charset=utf-8",
    "cache-control": "private, no-store",
    "x-nooops-approval": status,
  });
  if (approvalId) headers.set("x-nooops-approval-id", approvalId);
  return new Response(
    JSON.stringify({
      error: {
        type: "nooops_approval",
        status,
        ...(approvalId ? { approval_id: approvalId } : {}),
        message: BLOCK_MESSAGES[status],
        ...(reason ? { reason } : {}),
        ...(expiresAtSec ? { expires_at: new Date(expiresAtSec * 1000).toISOString() } : {}),
      },
    }),
    { status: 403, headers },
  );
}

// ── Storage ─────────────────────────────────────────────────────────────────

export interface ApprovalRow {
  id: string;
  owner_admin_id: string;
  device_id: string;
  device_name: string;
  agent_label: string;
  request_hash: string;
  scope: string;
  service: string;
  method: string;
  host: string;
  path: string;
  query_summary: string;
  body_summary: string;
  rule_ids_json: string;
  summary: string;
  severity: Severity;
  state: ApprovalState;
  deny_reason: string | null;
  created_at: number;
  expires_at: number;
  decided_at: number | null;
  decided_by: string | null;
  consumed_at: number | null;
  consumed_status: number | null;
  derived_path_prefix?: string;
}

/**
 * Serializes an approval row for owner/phone display, including the exact
 * `derived_path_prefix` that a 15-minute pattern grant would authorize.
 */
export function serializeApproval<T extends { path: string; rule_ids_json?: string }>(
  row: T,
): Omit<T, "rule_ids_json"> & { rule_ids: string[]; derived_path_prefix: string } {
  const { rule_ids_json, ...rest } = row;
  let ruleIds: string[] = [];
  if (typeof rule_ids_json === "string") {
    try {
      const parsed: unknown = JSON.parse(rule_ids_json);
      if (Array.isArray(parsed)) {
        ruleIds = parsed.filter((x): x is string => typeof x === "string");
      }
    } catch {
      /* keep empty */
    }
  }
  return {
    ...rest,
    rule_ids: ruleIds,
    derived_path_prefix: derivePathPrefix(row.path),
  };
}

function newApprovalId(): string {
  const alphabet = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
  const bytes = crypto.getRandomValues(new Uint8Array(22));
  let out = "apr_";
  for (const b of bytes) out += alphabet[b % 62];
  return out;
}

/** Rule ids the account has switched off. Includes MASTER_RULE_ID when approvals are off entirely. */
export async function loadDisabledRules(db: D1Database, ownerAdminId: string): Promise<Set<string>> {
  const res = await db
    .prepare("SELECT rule_id FROM approval_rules WHERE owner_admin_id = ? AND enabled = 0")
    .bind(ownerAdminId)
    .all<{ rule_id: string }>();
  return new Set((res.results ?? []).map((r) => r.rule_id));
}

/** Loads enabled custom approval rules owned by this admin. */
export async function loadCustomApprovalRules(
  db: D1Database,
  ownerAdminId: string,
): Promise<CustomApprovalRule[]> {
  const res = await db
    .prepare(
      `SELECT id, owner_admin_id, service, method, path_prefix, summary, severity, enabled, created_at, updated_at
       FROM custom_approval_rules
       WHERE owner_admin_id = ? AND enabled = 1
       ORDER BY created_at ASC`,
    )
    .bind(ownerAdminId)
    .all<CustomApprovalRule>();
  return res.results ?? [];
}

/** Derives a safe path prefix for a 15-minute approve-a-pattern grant. Always starts with `/`. */
export function derivePathPrefix(path: string): string {
  const raw = (path.split("?")[0] ?? "").split("#")[0] || "/";
  const normalized = normalizePath(raw.startsWith("/") ? raw : `/${raw}`);
  if (normalized === "/") return "/";
  const hasTrailingSlash = normalized.endsWith("/");
  const parts = normalized.split("/").filter(Boolean);
  if (parts.length === 0) return "/";
  if (parts.length === 3 && parts[0] === "repos") {
    return hasTrailingSlash ? `/${parts.join("/")}/` : `/${parts.join("/")}`;
  }
  const last = parts[parts.length - 1]!;
  const looksLikeId =
    /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i.test(last) ||
    /^\d{4,}$/.test(last) ||
    /^[0-9a-f]{16,}$/i.test(last) ||
    /^(ch|pi|re|sub|cus|in|tr|po|pm|seti|tok|acct|src|card|ba|evt|cs|si|ii|price|prod)_[A-Za-z0-9]{8,}$/.test(last);
  // Only generalize trailing IDs when at least 2 parent segments remain (avoid /repos/ or / wildcards).
  if (looksLikeId && parts.length >= 3) {
    return `/${parts.slice(0, -1).join("/")}/`;
  }
  return hasTrailingSlash && parts.length >= 2 ? `/${parts.join("/")}/` : `/${parts.join("/")}`;
}

function grantPathMatches(normPath: string, normPrefix: string): boolean {
  if (normPrefix === "/") return normPath.startsWith("/");
  if (normPrefix.endsWith("/")) return normPath.startsWith(normPrefix);
  return normPath === normPrefix || normPath.startsWith(`${normPrefix}/`);
}

export async function hasActivePatternGrant(
  db: D1Database,
  ownerAdminId: string,
  deviceId: string,
  scope: string,
  service: string,
  method: string,
  host: string,
  path: string,
  nowSec: number,
): Promise<boolean> {
  if (hasDotSegment(path)) return false;
  const dev = await db
    .prepare("SELECT quiet_deny_until, revoked_at FROM devices WHERE id = ? AND owner_admin_id = ?")
    .bind(deviceId, ownerAdminId)
    .first<{ quiet_deny_until: number | null; revoked_at: number | null }>();
  if (!dev || dev.revoked_at !== null || (dev.quiet_deny_until !== null && dev.quiet_deny_until > nowSec)) {
    return false;
  }
  const normPath = normalizePath((path.split("?")[0] ?? "").split("#")[0] || "/");
  const rows = await db
    .prepare(
      `SELECT path_prefix FROM approval_pattern_grants
       WHERE owner_admin_id = ? AND device_id = ? AND scope = ? AND service = ? AND method = ? AND host = ?
         AND revoked_at IS NULL AND expires_at > ?`,
    )
    .bind(ownerAdminId, deviceId, scope, service.toLowerCase(), method.toUpperCase(), host.toLowerCase(), nowSec)
    .all<{ path_prefix: string }>();
  return (rows.results ?? []).some((row) => grantPathMatches(normPath, normalizePath(row.path_prefix)));
}

export async function createPatternGrant(
  db: D1Database,
  ownerAdminId: string,
  approval: Pick<ApprovalRow, "device_id" | "scope" | "service" | "method" | "host" | "path"> & { severity?: Severity },
  minutes: number,
  nowSec: number,
  ip = "unknown",
  actorId = ownerAdminId,
): Promise<{ id: string; path_prefix: string; expires_at: number }> {
  if (minutes !== PATTERN_GRANT_MINUTES) {
    throw new Error(`Pattern grant duration must be ${PATTERN_GRANT_MINUTES} minutes`);
  }
  if (approval.severity === "critical") {
    throw new Error("15-minute pattern grants are not allowed for critical actions");
  }
  const id = "apg_" + crypto.randomUUID().replace(/-/g, "");
  const pathPrefix = derivePathPrefix(approval.path);
  const expiresAt = nowSec + PATTERN_GRANT_MINUTES * 60;
  await db
    .prepare(
      `INSERT INTO approval_pattern_grants
         (id, owner_admin_id, device_id, scope, service, method, host, path_prefix, created_at, expires_at)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(
      id,
      ownerAdminId,
      approval.device_id,
      approval.scope,
      approval.service.toLowerCase(),
      approval.method.toUpperCase(),
      approval.host.toLowerCase(),
      pathPrefix,
      nowSec,
      expiresAt,
    )
    .run();
  await recordAudit({
    db,
    ownerAdminId,
    actorType: "admin",
    actorId,
    ip,
    scope: approval.scope,
    service: approval.service,
    method: approval.method,
    path: pathPrefix,
    status: 200,
    durationMs: 0,
    outcome: "approval_pattern_granted",
  });
  return { id, path_prefix: pathPrefix, expires_at: expiresAt };
}

interface AuditCtx {
  db: D1Database;
  ownerAdminId: string;
  ip: string;
}

async function auditApproval(
  ctx: AuditCtx,
  row: Pick<ApprovalRow, "scope" | "service" | "method" | "path">,
  actorType: "admin" | "device" | "system",
  actorId: string,
  outcome: AuditOutcome,
  status: number,
): Promise<void> {
  await recordAudit({
    db: ctx.db,
    ownerAdminId: ctx.ownerAdminId,
    actorType,
    actorId,
    ip: ctx.ip,
    scope: row.scope,
    service: row.service,
    method: row.method,
    path: row.path,
    status,
    durationMs: 0,
    outcome,
  });
}

/** Marks overdue approvals expired, records each, and drops old decided rows. */
export async function expireStaleApprovals(db: D1Database, ownerAdminId: string, nowSec: number): Promise<void> {
  const stale = await db
    .prepare(
      `SELECT id, scope, service, method, path FROM approvals
       WHERE owner_admin_id = ? AND state IN ('pending', 'approved') AND expires_at < ? LIMIT 50`,
    )
    .bind(ownerAdminId, nowSec)
    .all<Pick<ApprovalRow, "id" | "scope" | "service" | "method" | "path">>();
  for (const row of stale.results ?? []) {
    const res = await db
      .prepare("UPDATE approvals SET state = 'expired' WHERE id = ? AND state IN ('pending', 'approved') AND expires_at < ?")
      .bind(row.id, nowSec)
      .run();
    if ((res.meta?.changes ?? 0) > 0) {
      await auditApproval({ db, ownerAdminId, ip: "unknown" }, row, "system", row.id, "approval_expired", 410);
    }
  }
  await db
    .prepare("DELETE FROM approvals WHERE owner_admin_id = ? AND created_at < ?")
    .bind(ownerAdminId, nowSec - APPROVAL_RETENTION_SEC)
    .run();
}

/** Atomic single-use consume (S2, S3, S8): only an approved, unexpired approval can be spent, once. */
async function tryConsume(db: D1Database, id: string, nowSec: number): Promise<boolean> {
  const res = await db
    .prepare(
      "UPDATE approvals SET state = 'consumed', consumed_at = ? WHERE id = ? AND state = 'approved' AND expires_at >= ?",
    )
    .bind(nowSec, id, nowSec)
    .run();
  return (res.meta?.changes ?? 0) > 0;
}

export interface GateInput {
  db: D1Database;
  ownerAdminId: string;
  device: { id: string };
  ip: string;
  scope: string;
  service: string;
  serviceDef?: Pick<ServiceDef, "auth_in" | "auth_header">;
  secretId?: string;
  secretVersion?: number | null;
  method: string;
  url: URL;
  /** Path and query as the agent sent them, for the audit log (query is dropped there). */
  auditPath: string;
  body: Uint8Array;
  headers?: Headers | Record<string, string> | HeaderPair[];
  contentType: string | undefined;
  userAgent: string | undefined;
  match: RuleMatch;
  holdMs: number;
  pollMs: number;
  now?: () => number;
  sleep?: (ms: number) => Promise<void>;
  /** Called once when a new approval is created (push notification). Must not throw. */
  notify?: (approval: {
    id: string;
    method: string;
    host: string;
    device_name: string;
    severity: string;
    scope: string;
    service: string;
    path: string;
    derived_path_prefix?: string;
  }) => Promise<void>;
}

export type GateResult =
  | { forward: true; approvalId: string }
  | { forward: false; response: Response };

const defaultSleep = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

export function duplicateJsonKeysResponse(): Response {
  return new Response(
    JSON.stringify({
      error: {
        type: "nooops_blocked",
        code: "duplicate_json_keys",
        message:
          "Blocked by NoOops: JSON request body contains duplicate object keys and cannot be safely evaluated or approved. Remove duplicate keys before retrying.",
      },
    }),
    {
      status: 400,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "private, no-store",
        "x-nooops-blocked": "duplicate_json_keys",
      },
    },
  );
}

/**
 * Decides whether a risky request may be forwarded right now.
 * Returns forward only after atomically consuming an approval for this exact request.
 */
export async function gateRiskyRequest(input: GateInput): Promise<GateResult> {
  const { db, ownerAdminId, device } = input;
  const now = input.now ?? (() => Math.floor(Date.now() / 1000));
  const sleep = input.sleep ?? defaultSleep;
  const ctx: AuditCtx = { db, ownerAdminId, ip: input.ip };
  const auditRow = { scope: input.scope, service: input.service, method: input.method, path: input.auditPath };
  const block = (status: ApprovalBlockStatus, id: string | null, expiresAt: number | null, reason?: string): GateResult => ({
    forward: false,
    response: approvalBlockResponse(status, id, expiresAt, reason),
  });

  if (hasDotSegment(input.url.pathname)) {
    return block("approval_unavailable", null, null, "path contains dot segments");
  }

  const contentEncoding = readOptionHeader(input.headers, "content-encoding");
  if (bodyHasDuplicateJsonKeys(input.body, input.contentType, contentEncoding)) {
    return { forward: false, response: duplicateJsonKeysResponse() };
  }

  let nowSec = now();
  const dev = await db
    .prepare("SELECT name, quiet_deny_until, revoked_at FROM devices WHERE id = ? AND owner_admin_id = ?")
    .bind(device.id, ownerAdminId)
    .first<{ name: string; quiet_deny_until: number | null; revoked_at: number | null }>();
  if (!dev || dev.revoked_at !== null) return block("approval_denied", null, null, "device revoked");
  if (dev.quiet_deny_until !== null && dev.quiet_deny_until > nowSec) {
    await auditApproval(ctx, auditRow, "system", "quiet_deny", "approval_denied", 403);
    return block("approval_denied", null, null, "risky requests from this device are paused");
  }

  await expireStaleApprovals(db, ownerAdminId, nowSec);
  const hash = await canonicalRequestHash({
    method: input.method,
    url: input.url,
    scope: input.scope,
    service: input.service,
    body: input.body,
    headers: input.headers,
    serviceDef: input.serviceDef,
    secretId: input.secretId,
    secretVersion: input.secretVersion,
    contentType: input.contentType,
  });

  const latest = () =>
    db
      .prepare(
        `SELECT id, state, expires_at FROM approvals
         WHERE owner_admin_id = ? AND device_id = ? AND request_hash = ?
           AND state IN ('pending', 'approved', 'denied') AND expires_at >= ?
         ORDER BY created_at DESC, rowid DESC LIMIT 1`,
      )
      .bind(ownerAdminId, device.id, hash, nowSec)
      .first<{ id: string; state: ApprovalState; expires_at: number }>();

  let current = await latest();

  if (current?.state === "approved") {
    if (await tryConsume(db, current.id, nowSec)) return { forward: true, approvalId: current.id };
    current = await latest(); // lost a race to an identical request
    if (current?.state === "approved") current = null;
  }
  if (current?.state === "denied") {
    return block("approval_denied", current.id, null);
  }

  if (!current) {
    // Per-device denial cooldown: >= 3 explicit owner denials in the last 5 minutes pauses new approval creation.
    const recentDenied = await db
      .prepare(
        `SELECT COUNT(*) AS n FROM approvals
         WHERE owner_admin_id = ? AND device_id = ? AND state = 'denied'
           AND deny_reason IS NULL AND decided_at >= ?`,
      )
      .bind(ownerAdminId, device.id, nowSec - DENIAL_COOLDOWN_WINDOW_SEC)
      .first<{ n: number }>();
    if ((recentDenied?.n ?? 0) >= DENIAL_COOLDOWN_COUNT) {
      await auditApproval(ctx, auditRow, "system", "denial_cooldown", "approval_denied", 403);
      return block(
        "approval_cooldown",
        null,
        nowSec + DENIAL_COOLDOWN_WINDOW_SEC,
        "too many recently denied requests from this device",
      );
    }

    const id = newApprovalId();
    const expiresAt = nowSec + APPROVAL_TTL_SEC;
    const cleanDeviceName = sanitizeSingleLineText(dev.name).trim().slice(0, 80) || "device";
    const cleanPath = sanitizeSingleLineText(normalizePath(input.url.pathname)).slice(0, 1024) || "/";
    const cleanScope = sanitizeSingleLineText(input.scope).slice(0, 200);
    const cleanService = sanitizeSingleLineText(input.service).slice(0, 64);
    const cleanSummary = sanitizeSingleLineText(input.match.summary).slice(0, 200);

    // Atomic MAX_PENDING_PER_DEVICE cap inside the INSERT itself so concurrent requests cannot exceed 5.
    const inserted = await db
      .prepare(
        `INSERT OR IGNORE INTO approvals
           (id, owner_admin_id, device_id, device_name, agent_label, request_hash, scope, service, method, host, path,
            query_summary, body_summary, rule_ids_json, summary, severity, state, created_at, expires_at)
         SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, ?
         WHERE (
           SELECT COUNT(*) FROM approvals
           WHERE owner_admin_id = ? AND device_id = ? AND state = 'pending' AND expires_at >= ?
         ) < ?`,
      )
      .bind(
        id,
        ownerAdminId,
        device.id,
        cleanDeviceName,
        sanitizeAgentLabel(input.userAgent),
        hash,
        cleanScope,
        cleanService,
        input.method,
        input.url.host.toLowerCase(),
        cleanPath,
        summarizeQuery(input.url.search),
        summarizeBody(input.body, input.contentType),
        JSON.stringify(input.match.ruleIds),
        cleanSummary,
        input.match.severity,
        nowSec,
        expiresAt,
        ownerAdminId,
        device.id,
        nowSec,
        MAX_PENDING_PER_DEVICE,
      )
      .run();

    if ((inserted.meta?.changes ?? 0) > 0) {
      await auditApproval(ctx, auditRow, "device", device.id, "approval_created", 202);
      current = { id, state: "pending", expires_at: expiresAt };
      if (input.notify) {
        try {
          await input.notify({
            id,
            method: input.method,
            host: input.url.host.toLowerCase(),
            device_name: cleanDeviceName,
            severity: input.match.severity,
            scope: cleanScope,
            service: cleanService,
            path: sanitizeSingleLineText(input.auditPath.split("?")[0] ?? ""),
            derived_path_prefix: derivePathPrefix(cleanPath),
          });
        } catch {
          /* a failed notification never changes the decision: the request stays held */
        }
      }
    } else {
      current = await latest(); // an identical request may have created it first
      if (!current) {
        const pending = await db
          .prepare(
            "SELECT COUNT(*) AS n FROM approvals WHERE owner_admin_id = ? AND device_id = ? AND state = 'pending' AND expires_at >= ?",
          )
          .bind(ownerAdminId, device.id, nowSec)
          .first<{ n: number }>();
        if ((pending?.n ?? 0) >= MAX_PENDING_PER_DEVICE) {
          await auditApproval(ctx, auditRow, "system", "max_pending", "approval_denied", 403);
          return block(
            "approval_denied",
            null,
            null,
            "too many requests from this device are already waiting for approval",
          );
        }
        return block("approval_unavailable", null, null);
      }
    }
  }

  // Hold the connection, checking for a decision at most once per poll interval.
  const approvalId = current.id;
  let expiresAt = current.expires_at;
  const polls = input.pollMs > 0 ? Math.floor(input.holdMs / input.pollMs) : 0;
  for (let i = 0; ; i++) {
    const row = await db
      .prepare("SELECT state, expires_at FROM approvals WHERE id = ? AND owner_admin_id = ?")
      .bind(approvalId, ownerAdminId)
      .first<{ state: ApprovalState; expires_at: number }>();
    nowSec = now();
    if (!row) return block("approval_unavailable", null, null);
    expiresAt = row.expires_at;
    if (row.state === "approved") {
      if (await tryConsume(db, approvalId, nowSec)) return { forward: true, approvalId };
      // An identical concurrent request used it. This one must be approved separately.
      return block("approval_pending", null, null, "an identical request already used this approval; retry to request another");
    }
    if (row.state === "denied") return block("approval_denied", approvalId, null);
    if (row.state === "expired" || row.state === "consumed" || row.expires_at < nowSec) {
      return block("approval_expired", approvalId, null);
    }
    if (i >= polls) break;
    await sleep(input.pollMs);
  }
  return block("approval_pending", approvalId, expiresAt);
}

/** Records that an approved request was forwarded, with the provider's status code. */
export async function recordApprovalConsumed(
  db: D1Database,
  ownerAdminId: string,
  approvalId: string,
  deviceId: string,
  ip: string,
  upstreamStatus: number,
): Promise<void> {
  await db
    .prepare("UPDATE approvals SET consumed_status = ? WHERE id = ? AND owner_admin_id = ?")
    .bind(upstreamStatus, approvalId, ownerAdminId)
    .run();
  const row = await db
    .prepare("SELECT scope, service, method, path FROM approvals WHERE id = ? AND owner_admin_id = ?")
    .bind(approvalId, ownerAdminId)
    .first<Pick<ApprovalRow, "scope" | "service" | "method" | "path">>();
  if (row) await auditApproval({ db, ownerAdminId, ip }, row, "device", deviceId, "approval_consumed", upstreamStatus);
}

/**
 * Owner decision. Compare-and-set from pending only (S8): a second decision,
 * or a decision after expiry, changes nothing.
 */
export async function decideApproval(
  db: D1Database,
  ownerAdminId: string,
  approvalId: string,
  decision: "approved" | "denied",
  decidedBy: string,
  ip: string,
  nowSec: number,
): Promise<{ ok: true } | { ok: false; status: 404 | 409; error: string }> {
  await expireStaleApprovals(db, ownerAdminId, nowSec);
  const res = await db
    .prepare(
      `UPDATE approvals SET state = ?, decided_at = ?, decided_by = ?
       WHERE id = ? AND owner_admin_id = ? AND state = 'pending' AND expires_at >= ?`,
    )
    .bind(decision, nowSec, decidedBy, approvalId, ownerAdminId, nowSec)
    .run();
  const row = await db
    .prepare("SELECT state, scope, service, method, path FROM approvals WHERE id = ? AND owner_admin_id = ?")
    .bind(approvalId, ownerAdminId)
    .first<Pick<ApprovalRow, "state" | "scope" | "service" | "method" | "path">>();
  if (!row) return { ok: false, status: 404, error: "Approval not found" };
  if ((res.meta?.changes ?? 0) === 0) {
    return { ok: false, status: 409, error: `This request was already ${row.state}` };
  }
  await auditApproval(
    { db, ownerAdminId, ip },
    row,
    "admin",
    decidedBy,
    decision === "approved" ? "approval_approved" : "approval_denied",
    decision === "approved" ? 200 : 403,
  );
  return { ok: true };
}

/** Revoking a device denies everything it still has waiting (spec §15). */
export async function denyPendingForDevices(
  db: D1Database,
  ownerAdminId: string,
  deviceId: string | null,
  nowSec: number,
  reason: "device_revoked" | "quiet_deny" = "device_revoked",
): Promise<void> {
  const sql =
    "UPDATE approvals SET state = 'denied', deny_reason = ?, decided_at = ? WHERE owner_admin_id = ? AND state IN ('pending', 'approved')" +
    (deviceId ? " AND device_id = ?" : "");
  const stmt = db.prepare(sql);
  await (deviceId ? stmt.bind(reason, nowSec, ownerAdminId, deviceId) : stmt.bind(reason, nowSec, ownerAdminId)).run();
  const grantSql =
    "UPDATE approval_pattern_grants SET revoked_at = ? WHERE owner_admin_id = ? AND revoked_at IS NULL" +
    (deviceId ? " AND device_id = ?" : "");
  const grantStmt = db.prepare(grantSql);
  await (deviceId ? grantStmt.bind(nowSec, ownerAdminId, deviceId) : grantStmt.bind(nowSec, ownerAdminId)).run();
}

// ── Pause and revoke a device (spec §10) ────────────────────────────────────

export const QUIET_DENY_DEFAULT_MINUTES = 60;
export const QUIET_DENY_MAX_MINUTES = 24 * 60;

type DeviceActionResult = { ok: true; until: number | null } | { ok: false; status: 400 | 404; error: string };

/**
 * Pauses a device: every risky request from it is refused without asking, and
 * whatever it still has waiting is denied. `minutes: 0` lifts the pause.
 * Ordinary (non-risky) requests are not affected.
 */
export async function setDeviceQuietDeny(
  db: D1Database,
  ownerAdminId: string,
  deviceId: string,
  minutes: unknown,
  ip: string,
  nowSec: number,
): Promise<DeviceActionResult> {
  if (typeof minutes !== "number" || !Number.isInteger(minutes) || minutes < 0 || minutes > QUIET_DENY_MAX_MINUTES) {
    return { ok: false, status: 400, error: `minutes must be a whole number from 0 to ${QUIET_DENY_MAX_MINUTES}` };
  }
  const until = minutes === 0 ? null : nowSec + minutes * 60;
  const res = await db
    .prepare("UPDATE devices SET quiet_deny_until = ? WHERE id = ? AND owner_admin_id = ? AND revoked_at IS NULL")
    .bind(until, deviceId, ownerAdminId)
    .run();
  if ((res.meta?.changes ?? 0) === 0) return { ok: false, status: 404, error: "Device not found" };
  if (until !== null) {
    await denyPendingForDevices(db, ownerAdminId, deviceId, nowSec, "quiet_deny");
    await db
      .prepare(
        "UPDATE approval_pattern_grants SET revoked_at = ? WHERE owner_admin_id = ? AND device_id = ? AND revoked_at IS NULL",
      )
      .bind(nowSec, ownerAdminId, deviceId)
      .run();
  }
  await recordAudit({
    db, ownerAdminId, actorType: "admin", actorId: ownerAdminId, ip, scope: "-", service: "nooops", method: "POST",
    path: `/api/devices/${deviceId}/quiet-deny`, status: 200, durationMs: 0,
    outcome: until === null ? "device_quiet_deny_cleared" : "device_quiet_deny_set",
  });
  return { ok: true, until };
}

/** Revokes one device and denies whatever it still has waiting. */
export async function revokeDevice(
  db: D1Database,
  ownerAdminId: string,
  deviceId: string,
  ip: string,
  nowSec: number,
  actor?: { actorType?: "admin" | "system"; actorId?: string },
): Promise<void> {
  const res = await db
    .prepare("UPDATE devices SET revoked_at = ? WHERE id = ? AND owner_admin_id = ? AND revoked_at IS NULL")
    .bind(nowSec, deviceId, ownerAdminId)
    .run();
  await denyPendingForDevices(db, ownerAdminId, deviceId, nowSec);
  await db
    .prepare(
      "UPDATE approval_pattern_grants SET revoked_at = ? WHERE owner_admin_id = ? AND device_id = ? AND revoked_at IS NULL",
    )
    .bind(nowSec, ownerAdminId, deviceId)
    .run();
  await db
    .prepare(
      "UPDATE decoy_keys SET revoked_at = ? WHERE owner_admin_id = ? AND device_id = ? AND revoked_at IS NULL",
    )
    .bind(nowSec, ownerAdminId, deviceId)
    .run();
  if ((res.meta?.changes ?? 0) > 0) {
    await recordAudit({
      db,
      ownerAdminId,
      actorType: actor?.actorType ?? "admin",
      actorId: actor?.actorId ?? ownerAdminId,
      ip,
      scope: "-",
      service: "nooops",
      method: "DELETE",
      path: `/api/devices/${deviceId}`,
      status: 200,
      durationMs: 0,
      outcome: "device_revoked",
    });
  }
}

// ── Self-protection (spec §6.6) ─────────────────────────────────────────────

/** True when a host is NoOops itself: the proxy must never forward there. */
export function isNoOopsHost(hostname: string, appOrigin: string | undefined, requestHost?: string): boolean {
  const host = hostname.toLowerCase().replace(/\.$/, "");
  const own = new Set<string>(["nooops.dev"]);
  try {
    if (appOrigin) own.add(new URL(appOrigin).hostname.toLowerCase().replace(/\.$/, ""));
  } catch {
    /* ignore a malformed APP_ORIGIN */
  }
  if (requestHost) {
    try {
      own.add(new URL(`https://${requestHost}`).hostname.toLowerCase().replace(/\.$/, ""));
    } catch {
      const bare = requestHost.trim().toLowerCase().replace(/\.$/, "");
      if (bare) own.add(bare);
    }
  }
  for (const o of own) {
    if (host === o || host.endsWith(`.${o}`)) return true;
  }
  return false;
}

/** Device or loopback tokens must never be accepted by owner-only endpoints. */
export function carriesDeviceToken(headers: Headers): boolean {
  for (const name of ["authorization", "x-api-key", "xi-api-key", "proxy-authorization"]) {
    const v = headers.get(name) ?? "";
    if (/nooops_(dev|local|dcy)_/i.test(v)) return true;
  }
  return false;
}
