// Web Push from a Worker using only Web Crypto: VAPID (RFC 8292) and
// aes128gcm message encryption (RFC 8291 / RFC 8188). No dependencies.

export type Bytes = Uint8Array<ArrayBuffer>;

const enc = new TextEncoder();

export function b64urlEncode(bytes: Uint8Array): string {
  let bin = "";
  for (const b of bytes) bin += String.fromCharCode(b);
  return btoa(bin).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function b64urlDecode(text: string): Bytes {
  if (!/^[A-Za-z0-9_-]*$/.test(text)) throw new Error("invalid base64url");
  const bin = atob(text.replace(/-/g, "+").replace(/_/g, "/"));
  const out = new Uint8Array(new ArrayBuffer(bin.length));
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

function concat(...parts: Uint8Array[]): Bytes {
  const out = new Uint8Array(new ArrayBuffer(parts.reduce((n, p) => n + p.length, 0)));
  let at = 0;
  for (const p of parts) {
    out.set(p, at);
    at += p.length;
  }
  return out;
}

async function hmac(key: Uint8Array, data: Uint8Array): Promise<Bytes> {
  const k = await crypto.subtle.importKey("raw", key as Bytes, { name: "HMAC", hash: "SHA-256" }, false, ["sign"]);
  return new Uint8Array(await crypto.subtle.sign("HMAC", k, data as Bytes));
}

/** Uncompressed P-256 point (65 bytes, 0x04 || X || Y) to a public JWK. */
export function p256PointToJwk(point: Uint8Array): JsonWebKey {
  if (point.length !== 65 || point[0] !== 4) throw new Error("invalid P-256 public key");
  return { kty: "EC", crv: "P-256", x: b64urlEncode(point.slice(1, 33)), y: b64urlEncode(point.slice(33)), ext: true };
}

export interface PushSubscription {
  endpoint: string;
  p256dh: string; // base64url, 65-byte uncompressed point
  auth: string; // base64url, 16 bytes
}

export interface EncryptOptions {
  /** Test hooks: fixed sender key pair and salt (RFC 8291 Appendix A). */
  senderPrivateJwk?: JsonWebKey;
  senderPublic?: Uint8Array;
  salt?: Uint8Array;
}

/** Encrypts one push message; the result is the request body for `Content-Encoding: aes128gcm`. */
export async function encryptPushPayload(
  plaintext: Uint8Array,
  sub: Pick<PushSubscription, "p256dh" | "auth">,
  opts: EncryptOptions = {},
): Promise<Bytes> {
  const uaPublic = b64urlDecode(sub.p256dh);
  const authSecret = b64urlDecode(sub.auth);
  if (authSecret.length !== 16) throw new Error("invalid auth secret");
  if (plaintext.length > 3000) throw new Error("push payload too large");

  let senderPrivate: CryptoKey;
  let asPublic: Uint8Array;
  if (opts.senderPrivateJwk && opts.senderPublic) {
    senderPrivate = await crypto.subtle.importKey("jwk", opts.senderPrivateJwk, { name: "ECDH", namedCurve: "P-256" }, false, ["deriveBits"]);
    asPublic = opts.senderPublic;
  } else {
    const pair = (await crypto.subtle.generateKey({ name: "ECDH", namedCurve: "P-256" }, true, ["deriveBits"])) as CryptoKeyPair;
    senderPrivate = pair.privateKey;
    asPublic = new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer);
  }
  const uaKey = await crypto.subtle.importKey("jwk", p256PointToJwk(uaPublic), { name: "ECDH", namedCurve: "P-256" }, false, []);
  const ecdhSecret = new Uint8Array(
    await crypto.subtle.deriveBits({ name: "ECDH", public: uaKey } as unknown as AlgorithmIdentifier, senderPrivate, 256),
  );

  const salt = opts.salt ?? crypto.getRandomValues(new Uint8Array(new ArrayBuffer(16)));
  // RFC 8291 §3.4
  const prkKey = await hmac(authSecret, ecdhSecret);
  const keyInfo = concat(enc.encode("WebPush: info\0"), uaPublic, asPublic);
  const ikm = await hmac(prkKey, concat(keyInfo, new Uint8Array([1])));
  // RFC 8188 §2.2, §2.3
  const prk = await hmac(salt, ikm);
  const cek = (await hmac(prk, concat(enc.encode("Content-Encoding: aes128gcm\0"), new Uint8Array([1])))).slice(0, 16);
  const nonce = (await hmac(prk, concat(enc.encode("Content-Encoding: nonce\0"), new Uint8Array([1])))).slice(0, 12);

  const key = await crypto.subtle.importKey("raw", cek, "AES-GCM", false, ["encrypt"]);
  // Single record: plaintext followed by the last-record delimiter 0x02.
  const ciphertext = new Uint8Array(
    await crypto.subtle.encrypt({ name: "AES-GCM", iv: nonce, tagLength: 128 }, key, concat(plaintext, new Uint8Array([2]))),
  );
  const header = concat(salt, new Uint8Array([0, 0, 0x10, 0]), new Uint8Array([asPublic.length]), asPublic);
  return concat(header, ciphertext);
}

export interface VapidKeys {
  /** base64url 65-byte uncompressed public key. */
  publicKey: string;
  /** base64url 32-byte private scalar. */
  privateKey: string;
}

/** `Authorization` header value for a push endpoint (RFC 8292). */
export async function vapidAuthorization(endpoint: string, subject: string, keys: VapidKeys, nowSec: number): Promise<string> {
  const pub = b64urlDecode(keys.publicKey);
  const jwk: JsonWebKey = { ...p256PointToJwk(pub), d: keys.privateKey };
  const key = await crypto.subtle.importKey("jwk", jwk, { name: "ECDSA", namedCurve: "P-256" }, false, ["sign"]);
  const head = b64urlEncode(enc.encode(JSON.stringify({ typ: "JWT", alg: "ES256" })));
  const claims = b64urlEncode(enc.encode(JSON.stringify({ aud: new URL(endpoint).origin, exp: nowSec + 12 * 60 * 60, sub: subject })));
  const sig = new Uint8Array(await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, key, enc.encode(`${head}.${claims}`)));
  return `vapid t=${head}.${claims}.${b64urlEncode(sig)}, k=${keys.publicKey}`;
}

// The Worker posts to whatever endpoint the browser or Android app hands us, so only the
// real push services are accepted (never an arbitrary or internal host).
const PUSH_HOST_SUFFIXES = [
  "fcm.googleapis.com",
  ".push.apple.com",
  "updates.push.services.mozilla.com",
  ".notify.windows.com",
  "ntfy.sh", // UnifiedPush on Android phones without Google services
];

export function isAllowedPushEndpoint(endpoint: string): boolean {
  let url: URL;
  try {
    url = new URL(endpoint);
  } catch {
    return false;
  }
  if (url.protocol !== "https:" || url.username || url.password || (url.port && url.port !== "443")) return false;
  const host = url.hostname.toLowerCase();
  return PUSH_HOST_SUFFIXES.some((s) => (s.startsWith(".") ? host.endsWith(s) : host === s));
}

export function isValidSubscription(sub: PushSubscription): boolean {
  try {
    return isAllowedPushEndpoint(sub.endpoint) && sub.endpoint.length <= 2048 &&
      b64urlDecode(sub.p256dh).length === 65 && b64urlDecode(sub.p256dh)[0] === 4 && b64urlDecode(sub.auth).length === 16;
  } catch {
    return false;
  }
}

export type PushResult = { ok: true; status: number } | { ok: false; status: number; gone: boolean; error: string };

export async function sendPush(
  sub: PushSubscription,
  payload: unknown,
  opts: { vapid: VapidKeys; subject: string; ttlSec: number; nowSec: number; topic?: string },
): Promise<PushResult> {
  if (!isValidSubscription(sub)) return { ok: false, status: 0, gone: true, error: "invalid_subscription" };
  try {
    const body = await encryptPushPayload(enc.encode(JSON.stringify(payload)), sub);
    const headers: Record<string, string> = {
      authorization: await vapidAuthorization(sub.endpoint, opts.subject, opts.vapid, opts.nowSec),
      "content-encoding": "aes128gcm",
      "content-type": "application/octet-stream",
      ttl: String(opts.ttlSec),
      urgency: "high",
    };
    if (opts.topic) headers.topic = opts.topic;
    const res = await fetch(sub.endpoint, { method: "POST", headers, body, redirect: "manual" });
    if (res.status >= 200 && res.status < 300) return { ok: true, status: res.status };
    return { ok: false, status: res.status, gone: res.status === 404 || res.status === 410, error: `push_http_${res.status}` };
  } catch {
    return { ok: false, status: 0, gone: false, error: "push_network_error" };
  }
}
