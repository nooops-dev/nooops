// Minimal WebAuthn verification for passkeys, using Web Crypto. ES256 (P-256) everywhere; RS256 only where
// the caller allows it, because many Windows Hello computers make nothing else.
// Registration takes the authenticator data and client data directly ("none"
// attestation carries no signature, so the attestation object adds nothing).
import { b64urlDecode, b64urlEncode, type Bytes } from "./webpush.js";

const FLAG_UP = 0x01;
const FLAG_UV = 0x04;
const FLAG_BE = 0x08;
const FLAG_BS = 0x10;
const FLAG_AT = 0x40;

type Cbor = number | Uint8Array | string | Cbor[] | Map<Cbor, Cbor> | boolean | null;

/** Decodes the small CBOR subset used by COSE keys. Returns the value and the next offset. */
export function decodeCbor(data: Uint8Array, start = 0, depth = 0): [Cbor, number] {
  if (depth > 8) throw new Error("cbor: too deep");
  if (start >= data.length) throw new Error("cbor: truncated");
  const first = data[start]!;
  const major = first >> 5;
  const info = first & 0x1f;
  let at = start + 1;
  let len: number;
  if (info < 24) len = info;
  else if (info === 24) { len = data[at]!; at += 1; }
  else if (info === 25) { len = (data[at]! << 8) | data[at + 1]!; at += 2; }
  else if (info === 26) { len = ((data[at]! << 24) >>> 0) + (data[at + 1]! << 16) + (data[at + 2]! << 8) + data[at + 3]!; at += 4; }
  else if (major === 7 && (info === 20 || info === 21 || info === 22)) return [info === 22 ? null : info === 21, at];
  else throw new Error("cbor: unsupported length");
  if (at > data.length) throw new Error("cbor: truncated");
  switch (major) {
    case 0: return [len, at];
    case 1: return [-1 - len, at];
    case 2:
    case 3: {
      if (at + len > data.length) throw new Error("cbor: truncated");
      const slice = data.slice(at, at + len);
      return [major === 2 ? slice : new TextDecoder().decode(slice), at + len];
    }
    case 4: {
      if (len > 64) throw new Error("cbor: too large");
      const arr: Cbor[] = [];
      for (let i = 0; i < len; i++) { const [v, next] = decodeCbor(data, at, depth + 1); arr.push(v); at = next; }
      return [arr, at];
    }
    case 5: {
      if (len > 64) throw new Error("cbor: too large");
      const map = new Map<Cbor, Cbor>();
      for (let i = 0; i < len; i++) {
        const [k, afterKey] = decodeCbor(data, at, depth + 1);
        const [v, afterVal] = decodeCbor(data, afterKey, depth + 1);
        map.set(k, v);
        at = afterVal;
      }
      return [map, at];
    }
    default: throw new Error("cbor: unsupported type");
  }
}

export interface AuthData {
  rpIdHash: Uint8Array;
  flags: number;
  signCount: number;
  backupEligible: boolean;
  backupState: boolean;
  credentialId?: Uint8Array;
  publicKeyJwk?: JsonWebKey;
}

export function parseAuthData(data: Uint8Array): AuthData {
  if (data.length < 37) throw new Error("authenticator data too short");
  const flags = data[32]!;
  const signCount = ((data[33]! << 24) >>> 0) + (data[34]! << 16) + (data[35]! << 8) + data[36]!;
  const out: AuthData = {
    rpIdHash: data.slice(0, 32),
    flags,
    signCount,
    backupEligible: (flags & FLAG_BE) !== 0,
    backupState: (flags & FLAG_BS) !== 0,
  };
  if (flags & FLAG_AT) {
    if (data.length < 55) throw new Error("attested credential data too short");
    const idLen = (data[53]! << 8) | data[54]!;
    if (idLen === 0 || idLen > 1023 || data.length < 55 + idLen) throw new Error("invalid credential id length");
    out.credentialId = data.slice(55, 55 + idLen);
    const [key] = decodeCbor(data, 55 + idLen);
    if (!(key instanceof Map)) throw new Error("invalid credential public key");
    // COSE: kty 3 (RSA), alg -257 (RS256), 2048 to 4096 bits, exponent 65537
    const n = key.get(-1);
    const e = key.get(-2);
    if (key.get(1) === 3 && key.get(3) === -257 && n instanceof Uint8Array && e instanceof Uint8Array) {
      if (n.length < 256 || n.length > 512 || n[0] === 0 || b64urlEncode(e) !== "AQAB") throw new Error("unsupported passkey type");
      out.publicKeyJwk = { kty: "RSA", alg: "RS256", n: b64urlEncode(n), e: "AQAB", ext: true };
      return out;
    }
    const x = key.get(-2);
    const y = key.get(-3);
    // COSE: kty 2 (EC2), alg -7 (ES256), crv 1 (P-256)
    if (key.get(1) !== 2 || key.get(3) !== -7 || key.get(-1) !== 1 || !(x instanceof Uint8Array) || !(y instanceof Uint8Array) || x.length !== 32 || y.length !== 32) {
      throw new Error("unsupported passkey type");
    }
    out.publicKeyJwk = { kty: "EC", crv: "P-256", x: b64urlEncode(x), y: b64urlEncode(y), ext: true };
  }
  return out;
}

async function sha256(data: Uint8Array): Promise<Bytes> {
  return new Uint8Array(await crypto.subtle.digest("SHA-256", data as Bytes));
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i]! ^ b[i]!;
  return diff === 0;
}

interface Expect {
  /** base64url challenge the server issued. */
  challenge: string;
  origin: string;
  rpId: string;
}

async function checkClientAndAuthData(
  type: "webauthn.create" | "webauthn.get",
  clientDataJSON: Uint8Array,
  authData: AuthData,
  expect: Expect,
): Promise<void> {
  let client: { type?: unknown; challenge?: unknown; origin?: unknown; crossOrigin?: unknown };
  try {
    client = JSON.parse(new TextDecoder("utf-8", { fatal: true }).decode(clientDataJSON));
  } catch {
    throw new Error("invalid client data");
  }
  if (client.type !== type) throw new Error("wrong ceremony type");
  if (typeof client.challenge !== "string" || !equal(new TextEncoder().encode(client.challenge), new TextEncoder().encode(expect.challenge))) {
    throw new Error("challenge mismatch");
  }
  if (client.origin !== expect.origin) throw new Error("origin mismatch");
  if (client.crossOrigin === true) throw new Error("cross-origin use is not allowed");
  if (!equal(authData.rpIdHash, await sha256(new TextEncoder().encode(expect.rpId)))) throw new Error("relying party mismatch");
  if (!(authData.flags & FLAG_UP)) throw new Error("user presence missing");
  if (!(authData.flags & FLAG_UV)) throw new Error("user verification missing");
}

export async function verifyRegistration(input: {
  clientDataJSON: Uint8Array;
  authenticatorData: Uint8Array;
  allowRsa?: boolean;
  expect: Expect;
}): Promise<{
  credentialId: string;
  publicKeyJwk: JsonWebKey;
  signCount: number;
  backupEligible: boolean;
  backupState: boolean;
}> {
  const authData = parseAuthData(input.authenticatorData);
  await checkClientAndAuthData("webauthn.create", input.clientDataJSON, authData, input.expect);
  if (!authData.credentialId || !authData.publicKeyJwk) throw new Error("no credential in registration");
  if (authData.publicKeyJwk.kty === "RSA" && !input.allowRsa) throw new Error("unsupported passkey type");
  return {
    credentialId: b64urlEncode(authData.credentialId),
    publicKeyJwk: authData.publicKeyJwk,
    signCount: authData.signCount,
    backupEligible: authData.backupEligible,
    backupState: authData.backupState,
  };
}

/** ASN.1 DER ECDSA signature to the raw r||s form Web Crypto expects. */
export function derToRawSignature(der: Uint8Array): Bytes {
  const fail = () => new Error("invalid signature encoding");
  if (der.length < 8 || der[0] !== 0x30) throw fail();
  let at = 2;
  if (der[1]! & 0x80) throw fail(); // P-256 signatures always fit the short form
  if (der[1] !== der.length - 2) throw fail();
  const out = new Uint8Array(new ArrayBuffer(64));
  for (const offset of [0, 32]) {
    if (der[at] !== 0x02) throw fail();
    const len = der[at + 1]!;
    at += 2;
    if (len === 0 || len > 33 || at + len > der.length) throw fail();
    let int = der.slice(at, at + len);
    at += len;
    if (int.length === 33) {
      if (int[0] !== 0) throw fail();
      int = int.slice(1);
    }
    out.set(int, offset + 32 - int.length);
  }
  if (at !== der.length) throw fail();
  return out;
}

export async function verifyAssertion(input: {
  clientDataJSON: Uint8Array;
  authenticatorData: Uint8Array;
  signature: Uint8Array;
  publicKeyJwk: JsonWebKey;
  storedSignCount: number;
  expect: Expect;
}): Promise<{ signCount: number; backupEligible: boolean; backupState: boolean }> {
  const authData = parseAuthData(input.authenticatorData);
  await checkClientAndAuthData("webauthn.get", input.clientDataJSON, authData, input.expect);
  const rsa = input.publicKeyJwk.kty === "RSA";
  const key = await crypto.subtle.importKey(
    "jwk", input.publicKeyJwk, rsa ? { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" } : { name: "ECDSA", namedCurve: "P-256" }, false, ["verify"],
  );
  const clientHash = await sha256(input.clientDataJSON);
  const signed = new Uint8Array(new ArrayBuffer(input.authenticatorData.length + 32));
  signed.set(input.authenticatorData, 0);
  signed.set(clientHash, input.authenticatorData.length);
  const ok = rsa
    ? await crypto.subtle.verify("RSASSA-PKCS1-v1_5", key, input.signature as Bytes, signed)
    : await crypto.subtle.verify({ name: "ECDSA", hash: "SHA-256" }, key, derToRawSignature(input.signature), signed);
  if (!ok) throw new Error("signature invalid");
  // Synced passkeys report 0 forever. A counter that is in use must only go up.
  if ((authData.signCount !== 0 || input.storedSignCount !== 0) && authData.signCount <= input.storedSignCount) {
    throw new Error("sign counter did not increase");
  }
  return {
    signCount: authData.signCount,
    backupEligible: authData.backupEligible,
    backupState: authData.backupState,
  };
}

/** challenge = base64url(SHA-256(approval id || request hash || nonce [|| pattern grant])) - spec §9.4. */
export async function approvalChallenge(
  approvalId: string,
  requestHash: string,
  nonce: string,
  allowPatternMinutes?: number | null,
): Promise<string> {
  const base = `${approvalId}\n${requestHash}\n${nonce}`;
  const payload = allowPatternMinutes ? `${base}\npattern:${allowPatternMinutes}` : base;
  return b64urlEncode(await sha256(new TextEncoder().encode(payload)));
}

export { b64urlDecode, b64urlEncode };
