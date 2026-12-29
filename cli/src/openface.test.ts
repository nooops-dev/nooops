import { generateKeyPairSync, sign } from "node:crypto";
import { expect, it } from "vitest";
import { verifyWitnessResponse } from "./openface.js";

it("verifies both witness signatures before returning an attestation", () => {
  const { privateKey, publicKey } = generateKeyPairSync("ed25519");
  const digest = "12".repeat(32);
  const time = "2026-12-29T15:00:00Z";
  const result = {
    preset: "openface-witness", witness_id: "lab", key_id: "key", digest_hex: digest, signed_at: time,
    public_key_hex: Buffer.from(publicKey.export({ format: "jwk" }).x!, "base64url").toString("hex"),
    signature_hex: sign(null, Buffer.from(digest, "hex"), privateKey).toString("hex"),
    signature_v2_hex: sign(null, Buffer.from(["openface-witness-v2", "lab", time, digest].join("\n")), privateKey).toString("hex"),
  };
  const check = (change: Record<string, unknown>) => verifyWitnessResponse({ ...result, ...change }, "key", "lab", digest);
  expect(check({}).public_key_hex).toBe(result.public_key_hex);
  for (const field of ["signature_hex", "signature_v2_hex"]) {
    expect(() => check({ [field]: null })).toThrow(/requires v1 and v2/);
    expect(() => check({ [field]: "00".repeat(64) })).toThrow(/verification failed/);
  }
  expect(() => check({ signed_at: "2026-12-29T15:00:01Z" })).toThrow(/verification failed/);
  expect(() => check({ witness_id: "other" })).toThrow(/Unexpected/);
});
