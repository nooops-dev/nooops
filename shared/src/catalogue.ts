export type AuthIn = "header" | "query" | "google_sa";

// Older rows store method lists per path. Require explicit non-empty read-only method lists.
export function isReadOnly(encoded?: string | null): boolean {
  if (encoded == null) return false;
  try {
    const rules = JSON.parse(encoded);
    if (!Array.isArray(rules) || rules.length === 0) return false;
    return rules.every(
      (rule) =>
        rule &&
        typeof rule === "object" &&
        Array.isArray(rule.methods) &&
        rule.methods.length > 0 &&
        rule.methods.every(
          (method: unknown) =>
            typeof method === "string" && ["GET", "HEAD"].includes(method.toUpperCase()),
        ),
    );
  } catch {
    return false;
  }
}

export interface ServiceDef {
  id: string;
  name: string;
  base_url: string;
  auth_in: AuthIn;
  auth_header?: string;
  auth_prefix?: string;
  auth_param?: string;
  auth_scope?: string;
  /** High-privilege write services cannot be silently inherited from Org level. */
  non_inheritable?: boolean;
  signup_url?: string;
  cost_per_call_cad?: number;
  /** Optional data URL for an owner-created service icon. */
  icon_data_url?: string;
  /** ID from the bundled searchable service brand directory. */
  brand_id?: string;
  custom?: boolean;
}

const VALID_PARAM_RE = /^[A-Za-z0-9_.-]+$/;
const VALID_HEADER_NAME_RE = /^[!#$%&'*+\-.^_`|~0-9A-Za-z]+$/;
const CONTROL_CHARS_RE = /[\x00-\x1f\x7f]/;
const GOOGLE_SCOPE_PREFIX = "https://www.googleapis.com/auth/";

export function validateServiceDef(s: ServiceDef): string[] {
  const errors: string[] = [];

  if (!s.id || !/^[a-z0-9-]+$/.test(s.id)) {
    errors.push(`${s.id || "<empty>"}: service id must be lowercase alphanumeric + '-'`);
  }
  if (!s.base_url.startsWith("https://")) {
    errors.push(`${s.id}: base_url must start with https://`);
  }
  try {
    const u = new URL(s.base_url);
    if (u.protocol !== "https:") {
      errors.push(`${s.id}: base_url protocol must be https:`);
    }
    if (u.username || u.password) {
      errors.push(`${s.id}: base_url must not contain userinfo credentials`);
    }
    if (u.search || u.hash) {
      errors.push(`${s.id}: base_url must not contain query parameters or fragments`);
    }
  } catch {
    errors.push(`${s.id}: base_url is not a valid URL`);
  }

  if (s.auth_in !== "google_sa" && s.auth_scope) {
    errors.push(`${s.id}: auth_scope is only valid when auth_in is "google_sa"`);
  }

  if (s.auth_in === "header") {
    const hdr = s.auth_header?.trim() ?? "";
    if (!hdr) {
      errors.push(`${s.id}: auth_header must not be empty in header mode`);
    } else if (!VALID_HEADER_NAME_RE.test(hdr)) {
      errors.push(`${s.id}: auth_header must be a valid HTTP header token without whitespace or control chars`);
    }
    if (s.auth_prefix !== undefined && CONTROL_CHARS_RE.test(s.auth_prefix)) {
      errors.push(`${s.id}: auth_prefix must not contain CR, LF, or control characters`);
    }
    if (s.auth_param) {
      errors.push(`${s.id}: auth_param must not be set in header mode`);
    }
  } else if (s.auth_in === "query") {
    if (!s.auth_param?.trim()) {
      errors.push(`${s.id}: auth_param must not be empty in query mode`);
    } else if (!VALID_PARAM_RE.test(s.auth_param)) {
      errors.push(`${s.id}: auth_param may contain only letters, digits, '_', '-' and '.'`);
    }
    if (s.auth_header || s.auth_prefix) {
      errors.push(`${s.id}: auth_header/auth_prefix must not be set in query mode`);
    }
  } else if (s.auth_in === "google_sa") {
    if (!s.auth_scope?.trim()) {
      errors.push(`${s.id}: auth_scope is required in google_sa mode`);
    } else {
      const scopes = s.auth_scope.trim().split(/\s+/);
      if (!scopes.every((sc) => sc.startsWith(GOOGLE_SCOPE_PREFIX))) {
        errors.push(`${s.id}: auth_scope URLs must start with ${GOOGLE_SCOPE_PREFIX}`);
      }
    }
    if (s.auth_header || s.auth_param) {
      errors.push(`${s.id}: google_sa must not set auth_header or auth_param`);
    }
  }

  return errors;
}

export function validateCatalogue(services: ServiceDef[]): void {
  const seen = new Set<string>();
  const allErrors: string[] = [];
  for (const s of services) {
    if (seen.has(s.id)) {
      allErrors.push(`duplicate service id: ${s.id}`);
    }
    seen.add(s.id);
    allErrors.push(...validateServiceDef(s));
  }
  if (allErrors.length > 0) {
    throw new Error(`Invalid catalogue:\n- ${allErrors.join("\n- ")}`);
  }
}

export const DEFAULT_CATALOGUE: ServiceDef[] = [
  {
    id: "openai",
    name: "OpenAI",
    base_url: "https://api.openai.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://platform.openai.com/api-keys",
  },
  {
    id: "deepseek",
    name: "DeepSeek",
    base_url: "https://api.deepseek.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://platform.deepseek.com/api_keys",
  },
  {
    id: "tavily",
    name: "Tavily",
    base_url: "https://api.tavily.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://tavily.com/",
    cost_per_call_cad: 0.008,
  },
  {
    id: "pexels",
    name: "Pexels",
    base_url: "https://api.pexels.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "",
    signup_url: "https://www.pexels.com/api/",
  },
  {
    id: "elevenlabs",
    name: "ElevenLabs",
    base_url: "https://api.elevenlabs.io",
    auth_in: "header",
    auth_header: "xi-api-key",
    auth_prefix: "",
    signup_url: "https://elevenlabs.io/",
  },
  {
    id: "resend",
    name: "Resend",
    base_url: "https://api.resend.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://resend.com/api-keys",
  },
  {
    id: "stripe",
    name: "Stripe",
    base_url: "https://api.stripe.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://dashboard.stripe.com/apikeys",
  },
  {
    id: "cloudflare",
    name: "Cloudflare",
    base_url: "https://api.cloudflare.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://dash.cloudflare.com/profile/api-tokens",
  },
  {
    id: "cloudflare-rw",
    name: "Cloudflare (Read/Write)",
    base_url: "https://api.cloudflare.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://dash.cloudflare.com/profile/api-tokens",
  },
  {
    id: "github",
    name: "GitHub",
    base_url: "https://api.github.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    signup_url: "https://github.com/settings/tokens",
  },
  {
    id: "github-rw",
    name: "GitHub (Read/Write)",
    base_url: "https://api.github.com",
    auth_in: "header",
    auth_header: "Authorization",
    auth_prefix: "Bearer ",
    non_inheritable: true,
    signup_url: "https://github.com/settings/tokens",
  },
  {
    id: "geocoding",
    name: "Google Maps Geocoding",
    base_url: "https://maps.googleapis.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://console.cloud.google.com/apis/credentials",
  },
  {
    id: "pagespeed",
    name: "Google PageSpeed Insights",
    base_url: "https://www.googleapis.com",
    auth_in: "query",
    auth_param: "key",
    signup_url: "https://console.cloud.google.com/apis/credentials",
  },
  {
    id: "gsc",
    name: "Google Search Console",
    base_url: "https://searchconsole.googleapis.com",
    auth_in: "google_sa",
    auth_scope: "https://www.googleapis.com/auth/webmasters.readonly",
    signup_url: "https://console.cloud.google.com/iam-admin/serviceaccounts",
  },
  {
    id: "stitch",
    name: "Google Stitch",
    base_url: "https://stitch.googleapis.com",
    auth_in: "header",
    auth_header: "X-Goog-Api-Key",
    auth_prefix: "",
    signup_url: "https://stitch.withgoogle.com/settings",
  },
];

validateCatalogue(DEFAULT_CATALOGUE);
