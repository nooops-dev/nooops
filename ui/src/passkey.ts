// Browser side of phone approval: passkeys, push subscription and the phone API.
import { ApiError } from "./api.js";

type Buf = Uint8Array<ArrayBuffer>;

export function b64uEncode(input: ArrayBuffer | Uint8Array): string {
  const bytes = input instanceof Uint8Array ? input : new Uint8Array(input);
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64uDecode(text: string): Buf {
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function isStandalone(): boolean {
  return window.matchMedia("(display-mode: standalone)").matches || (navigator as { standalone?: boolean }).standalone === true;
}

export function isIos(): boolean {
  return /iPhone|iPad|iPod/.test(navigator.userAgent) || (navigator.platform === "MacIntel" && navigator.maxTouchPoints > 1);
}

/** Brave on Android cannot reach the phone's passkey storage ("credential manager" error). */
export function isBraveOnAndroid(): boolean {
  return "brave" in navigator && /Android/.test(navigator.userAgent);
}

export function phoneApprovalSupported(): boolean {
  return "serviceWorker" in navigator && "PushManager" in window && "Notification" in window && "PublicKeyCredential" in window;
}

/** Must be called from a tap. Returns the push subscription in the shape the server stores. */
export async function subscribeToPush(vapidPublicKey: string): Promise<{ endpoint: string; keys: { p256dh: string; auth: string } }> {
  const permission = await Notification.requestPermission();
  if (permission !== "granted") throw new Error("Notifications are blocked for NoOops. Allow them in your phone's settings, then try again.");
  const registration = await navigator.serviceWorker.register("/sw.js");
  await navigator.serviceWorker.ready;
  const appServerKey = b64uDecode(vapidPublicKey);
  let sub = await registration.pushManager.getSubscription();
  if (sub) {
    const curKey = sub.options?.applicationServerKey ? new Uint8Array(sub.options.applicationServerKey) : null;
    const sameVapidKey =
      curKey !== null &&
      curKey.byteLength === appServerKey.byteLength &&
      curKey.every((b, idx) => b === appServerKey[idx]);
    if (!sameVapidKey || !sub.getKey("p256dh") || !sub.getKey("auth")) {
      // Only unsubscribe if the server's VAPID public key rotated or keys are missing;
      // never tear down a working push subscription before new enrollment succeeds.
      await sub.unsubscribe().catch(() => undefined);
      sub = null;
    }
  }
  if (!sub) {
    sub = await registration.pushManager.subscribe({ userVisibleOnly: true, applicationServerKey: appServerKey });
  }
  const p256dh = sub.getKey("p256dh");
  const auth = sub.getKey("auth");
  if (!p256dh || !auth) throw new Error("This browser did not provide notification keys.");
  return { endpoint: sub.endpoint, keys: { p256dh: b64uEncode(p256dh), auth: b64uEncode(auth) } };
}

/** Unsubscribes Web Push and unregisters the NoOops service worker when removing phone approval. */
export async function unsubscribeFromPush(): Promise<void> {
  try {
    if (!("serviceWorker" in navigator)) return;
    const registrations = await navigator.serviceWorker.getRegistrations();
    for (const reg of registrations) {
      const swUrl = reg.active?.scriptURL || reg.waiting?.scriptURL || reg.installing?.scriptURL || "";
      if (!swUrl.endsWith("/sw.js")) continue;
      try {
        const existing = await reg.pushManager?.getSubscription();
        if (existing) await existing.unsubscribe();
      } catch {
        // Best-effort push unsubscribe.
      }
      try {
        await reg.unregister();
      } catch {
        // Best-effort service worker cleanup.
      }
    }
  } catch {
    // Ignore when service workers are unavailable.
  }
}

export interface EnrollOptions {
  challenge: string;
  rp: { id: string; name: string };
  user: { id: string; name: string; display_name: string };
}

export async function createPasskey(options: EnrollOptions): Promise<{ client_data_json: string; authenticator_data: string }> {
  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: b64uDecode(options.challenge),
      rp: options.rp,
      user: { id: b64uDecode(options.user.id), name: options.user.name, displayName: options.user.display_name },
      pubKeyCredParams: [{ type: "public-key", alg: -7 }],
      // Platform passkey protected by your device biometrics or PIN. The server always names the
      // credential ID when asking for an assertion, so a discoverable resident key is not required,
      // allowing browsers like Brave on Android to create platform-bound credentials reliably.
      authenticatorSelection: { authenticatorAttachment: "platform", userVerification: "required", residentKey: "discouraged", requireResidentKey: false },
      attestation: "none",
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("No passkey was created.");
  const response = credential.response as AuthenticatorAttestationResponse;
  if (typeof response.getAuthenticatorData !== "function") throw new Error("This browser is too old for passkey approval. Update it and try again.");
  return { client_data_json: b64uEncode(response.clientDataJSON), authenticator_data: b64uEncode(response.getAuthenticatorData()) };
}

/** Whether this device can do Face ID, fingerprint or screen-lock checks for passkeys. Unknown counts as yes. */
export async function devicePasskeyReady(): Promise<boolean> {
  try {
    return (await window.PublicKeyCredential?.isUserVerifyingPlatformAuthenticatorAvailable?.()) !== false;
  } catch {
    return true;
  }
}

export interface AssertionRequest {
  challenge: string;
  credential_id: string;
  rp_id: string;
}

/** Shows the Face ID / fingerprint prompt for one challenge. */
export async function getAssertion(req: AssertionRequest): Promise<{ client_data_json: string; authenticator_data: string; signature: string }> {
  const credential = (await navigator.credentials.get({
    publicKey: {
      challenge: b64uDecode(req.challenge),
      rpId: req.rp_id,
      allowCredentials: [{ type: "public-key", id: b64uDecode(req.credential_id) }],
      userVerification: "required",
      timeout: 60_000,
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new Error("The check was cancelled.");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    client_data_json: b64uEncode(response.clientDataJSON),
    authenticator_data: b64uEncode(response.authenticatorData),
    signature: b64uEncode(response.signature),
  };
}

/** Calls the phone-only API. Authenticated by the approver cookie this phone received at setup. */
export async function phoneApi<T>(path: string, init: { method?: "GET" | "POST"; body?: unknown } = {}): Promise<T> {
  const method = init.method ?? "GET";
  const resp = await fetch("/api/approver" + path, {
    method,
    credentials: "include",
    cache: "no-store",
    headers: method === "GET" ? {} : { "content-type": "application/json", "x-nooops-approver": "1" },
    body: method === "GET" ? undefined : JSON.stringify(init.body ?? {}),
  });
  const data = (await resp.json().catch(() => ({}))) as T & { error?: string };
  if (!resp.ok) throw new ApiError(data.error || `Request failed (${resp.status})`, resp.status);
  return data;
}

/** Turns a cancelled or failed passkey prompt into a short message. */
export function passkeyErrorMessage(err: unknown): string {
  if (err instanceof ApiError) return err.message;
  if (err instanceof DOMException) {
    // The browser's own wording is kept at the end so a problem can be reported exactly.
    const detail = ` (${err.name}: ${err.message})`;
    if (err.name === "NotAllowedError" || err.name === "AbortError") return "The check was cancelled or the phone did not allow it. Nothing was approved." + detail;
    if (isBraveOnAndroid() || /credential manager/i.test(err.message)) {
      return "This browser could not reach your phone's passkey storage. Nothing was approved." + detail;
    }
    return "Your phone could not use a passkey here. Check that a screen lock is set and that saving passkeys is turned on, then try again. Nothing was approved." + detail;
  }
  if (err instanceof Error && err.message) return err.message;
  return "Something went wrong. Nothing was approved.";
}

// ── Passkeys that sign in to the dashboard ───────────────────────────────────

/** Passkeys need HTTPS (or localhost) and a real host name, so they cannot work on an address like http://192.168.1.5. */
export function loginPasskeySupported(): boolean {
  return window.isSecureContext && "PublicKeyCredential" in window && !/^[\d.]+$|:/.test(window.location.hostname);
}

export interface NewLoginPasskey extends EnrollOptions {
  exclude: string[];
}

/** The passkey may live on this device, in a password manager or on a security key: the browser asks. */
export async function createLoginPasskey(options: NewLoginPasskey): Promise<{ client_data_json: string; authenticator_data: string }> {
  const credential = (await navigator.credentials.create({
    publicKey: {
      challenge: b64uDecode(options.challenge),
      rp: options.rp,
      user: { id: b64uDecode(options.user.id), name: options.user.name, displayName: options.user.display_name },
      // RS256 (-257) is what many Windows Hello computers make.
      pubKeyCredParams: [{ type: "public-key", alg: -7 }, { type: "public-key", alg: -257 }],
      excludeCredentials: options.exclude.map((id) => ({ type: "public-key", id: b64uDecode(id) })),
      // Discoverable, because the sign-in page asks for no email address.
      authenticatorSelection: { userVerification: "required", residentKey: "required", requireResidentKey: true },
      attestation: "none",
      timeout: 120_000,
    },
  })) as PublicKeyCredential | null;
  if (!credential) throw new DOMException("No passkey was made", "NotAllowedError");
  const response = credential.response as AuthenticatorAttestationResponse;
  if (typeof response.getAuthenticatorData !== "function") throw new Error("This browser is too old for passkeys. Update it and try again.");
  return { client_data_json: b64uEncode(response.clientDataJSON), authenticator_data: b64uEncode(response.getAuthenticatorData()) };
}

export async function askForLoginPasskey(request: { challenge: string; rp_id: string }) {
  const credential = (await navigator.credentials.get({
    publicKey: { challenge: b64uDecode(request.challenge), rpId: request.rp_id, userVerification: "required", timeout: 120_000 },
  })) as PublicKeyCredential | null;
  if (!credential) throw new DOMException("No passkey was used", "NotAllowedError");
  const response = credential.response as AuthenticatorAssertionResponse;
  return {
    credential_id: b64uEncode(credential.rawId),
    user_handle: response.userHandle ? b64uEncode(response.userHandle) : "",
    client_data_json: b64uEncode(response.clientDataJSON),
    authenticator_data: b64uEncode(response.authenticatorData),
    signature: b64uEncode(response.signature),
  };
}

export function loginPasskeyError(err: unknown, doing: "add" | "sign-in"): string {
  if (err instanceof DOMException) {
    if (err.name === "InvalidStateError") return "This device already has a passkey for your account.";
    if (err.name === "NotAllowedError" || err.name === "AbortError") {
      return doing === "add" ? "No passkey was added: the request was closed or ran out of time." : "No passkey was used. Try again, or sign in with your password.";
    }
    if (err.name === "SecurityError") return "Passkeys only work on this server's own address.";
    return `This browser could not use a passkey (${err.name}). ${doing === "add" ? "Try another browser." : "Sign in with your password."}`;
  }
  return err instanceof Error && err.message ? err.message : "Something went wrong. Try again.";
}
