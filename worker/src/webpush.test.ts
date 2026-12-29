import { describe, expect, it } from "vitest";
import {
  b64urlDecode,
  b64urlEncode,
  encryptPushPayload,
  isAllowedPushEndpoint,
  isValidSubscription,
  p256PointToJwk,
  vapidAuthorization,
} from "./webpush.js";

// RFC 8291 Appendix A - the official worked example.
const RFC = {
  plaintext: "V2hlbiBJIGdyb3cgdXAsIEkgd2FudCB0byBiZSBhIHdhdGVybWVsb24",
  asPublic: "BP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
  asPrivate: "yfWPiYE-n46HLnH0KqZOF1fJJU3MYrct3AELtAQ-oRw",
  uaPublic: "BCVxsr7N_eNgVRqvHtD0zTZsEc6-VV-JvLexhqUzORcxaOzi6-AYWXvTBHm4bjyPjs7Vd8pZGH6SRpkNtoIAiw4",
  salt: "DGv6ra1nlYgDCS1FRnbzlw",
  auth: "BTBZMqHH6r4Tts7J_aSIgg",
  header: "DGv6ra1nlYgDCS1FRnbzlwAAEABBBP4z9KsN6nGRTbVYI_c7VJSPQTBtkgcy27mlmlMoZIIgDll6e3vCYLocInmYWAmS6TlzAC8wEqKK6PBru3jl7A8",
  ciphertext: "8pfeW0KbunFT06SuDKoJH9Ql87S1QUrdirN6GcG7sFz1y1sqLgVi1VhjVkHsUoEsbI_0LpXMuGvnzQ",
};

describe("web push encryption", () => {
  it("reproduces the RFC 8291 example byte for byte", async () => {
    const asPublic = b64urlDecode(RFC.asPublic);
    const body = await encryptPushPayload(b64urlDecode(RFC.plaintext), { p256dh: RFC.uaPublic, auth: RFC.auth }, {
      senderPrivateJwk: { ...p256PointToJwk(asPublic), d: RFC.asPrivate },
      senderPublic: asPublic,
      salt: b64urlDecode(RFC.salt),
    });
    expect(b64urlEncode(body.slice(0, 86))).toBe(RFC.header);
    expect(b64urlEncode(body.slice(86))).toBe(RFC.ciphertext);
    expect(body.length).toBe(144);
  });

  it("uses a fresh key and salt for every message", async () => {
    const sub = { p256dh: RFC.uaPublic, auth: RFC.auth };
    const a = await encryptPushPayload(new TextEncoder().encode("{}"), sub);
    const b = await encryptPushPayload(new TextEncoder().encode("{}"), sub);
    expect(b64urlEncode(a)).not.toBe(b64urlEncode(b));
    expect(a.length).toBe(86 + 2 + 1 + 16);
  });

  it("rejects malformed subscriptions", async () => {
    await expect(encryptPushPayload(new Uint8Array(1), { p256dh: RFC.uaPublic, auth: "AAAA" })).rejects.toThrow();
    await expect(encryptPushPayload(new Uint8Array(1), { p256dh: "AAAA", auth: RFC.auth })).rejects.toThrow();
    await expect(encryptPushPayload(new Uint8Array(4000), { p256dh: RFC.uaPublic, auth: RFC.auth })).rejects.toThrow();
  });
});

describe("VAPID", () => {
  it("signs a token the public key verifies, scoped to the push service origin", async () => {
    const pair = (await crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, true, ["sign", "verify"])) as CryptoKeyPair;
    const publicKey = b64urlEncode(new Uint8Array((await crypto.subtle.exportKey("raw", pair.publicKey)) as ArrayBuffer));
    const privateKey = ((await crypto.subtle.exportKey("jwk", pair.privateKey)) as JsonWebKey).d!;
    const header = await vapidAuthorization("https://fcm.googleapis.com/fcm/send/abc", "https://nooops.dev", { publicKey, privateKey }, 1_800_000_000);
    const match = /^vapid t=([\w-]+)\.([\w-]+)\.([\w-]+), k=([\w-]+)$/.exec(header)!;
    expect(match).not.toBeNull();
    expect(match[4]).toBe(publicKey);
    expect(JSON.parse(new TextDecoder().decode(b64urlDecode(match[1]!)))).toEqual({ typ: "JWT", alg: "ES256" });
    expect(JSON.parse(new TextDecoder().decode(b64urlDecode(match[2]!)))).toEqual({
      aud: "https://fcm.googleapis.com", exp: 1_800_000_000 + 43_200, sub: "https://nooops.dev",
    });
    const ok = await crypto.subtle.verify(
      { name: "ECDSA", hash: "SHA-256" }, pair.publicKey, b64urlDecode(match[3]!), new TextEncoder().encode(`${match[1]}.${match[2]}`),
    );
    expect(ok).toBe(true);
    expect(header).not.toContain(privateKey);
  });
});

describe("push endpoint allow-list", () => {
  it("accepts only real push services over https", () => {
    for (const ok of [
      "https://fcm.googleapis.com/fcm/send/x", "https://web.push.apple.com/abc", "https://updates.push.services.mozilla.com/wpush/v2/x",
      "https://db5p.notify.windows.com/w/?token=x",
    ]) expect(isAllowedPushEndpoint(ok), ok).toBe(true);
    for (const bad of [
      "http://fcm.googleapis.com/x", "https://nooops.dev/api/approvals", "https://evil.example/x", "https://fcm.googleapis.com.evil.example/x",
      "https://push.apple.com.evil.example/x", "https://user:pw@fcm.googleapis.com/x", "https://fcm.googleapis.com:8443/x",
      "https://169.254.169.254/latest", "https://localhost/x", "not a url", "",
    ]) expect(isAllowedPushEndpoint(bad), bad).toBe(false);
    expect(isValidSubscription({ endpoint: "https://web.push.apple.com/abc", p256dh: RFC.uaPublic, auth: RFC.auth })).toBe(true);
    expect(isValidSubscription({ endpoint: "https://web.push.apple.com/abc", p256dh: RFC.uaPublic, auth: "!!" })).toBe(false);
  });
});
