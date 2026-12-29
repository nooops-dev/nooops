export interface Env {
  DB: D1Database;
  ASSETS?: Fetcher;
  KEK_B64: string;
  KEK_VERSION: string;
  /** Optional JSON map of version -> base64 32-byte KEK (e.g. {"1":"...","2":"..."}) for zero-downtime KEK rotation. */
  KEK_KEYRING_JSON?: string;
  APP_ORIGIN: string;
  RESEND_API_KEY?: string;
  GITHUB_APP_SLUG?: string;
  GITHUB_APP_CLIENT_ID?: string;
  GITHUB_APP_CLIENT_SECRET?: string;
  GITHUB_MARKETPLACE_WEBHOOK_SECRET?: string;
  /** Optional overrides for the approval hold loop (milliseconds). */
  APPROVAL_HOLD_MS?: string;
  APPROVAL_POLL_MS?: string;
  /** Web Push (VAPID) key pair, base64url. The private half is a Worker secret. */
  VAPID_PUBLIC_KEY?: string;
  VAPID_PRIVATE_KEY?: string;
  /**
   * Controls /api/auth/register* availability:
   * - "closed" (default when unset): registrations return 403
   * - "single": allows only the first verified owner account (recommended for self-hosting)
   * - "open": allows public account registration
   * - "invite": needs an invite from an existing account (used by app.nooops.dev)
   * With "single" and "open", the server owner can switch registration on or off in Settings.
   */
  REGISTRATION_MODE?: string;
  /**
   * Comma-separated sign-in emails that may open /admin. They also have no invite limit.
   * Kept as a Worker secret. Unset means nobody.
   */
  ADMIN_EMAILS?: string;
  /**
   * The timestamp key file from sign-release.mjs --keygen, as JSON. Kept as a Worker secret.
   * Lets the server keep timestamp.json valid between releases. It cannot sign software.
   */
  TUF_TIMESTAMP_KEY?: string;
  /** Optional DNS-pinned fetch implementation (used by self-hosted Node server for custom services). */
  SAFE_FETCH?: typeof fetch;
}
