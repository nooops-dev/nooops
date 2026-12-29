import { createPublicKey, verify } from "node:crypto";

export function verifyWitnessResponse(result: Record<string, unknown>, keyId: string, witness: string, digest: string) {
  if (result?.preset !== "openface-witness" || result.key_id !== keyId ||
      result.digest_hex !== digest || result.witness_id !== witness) {
    throw new Error("Unexpected OpenFace signing response.");
  }
  const { public_key_hex, signed_at, signature_hex, signature_v2_hex } = result;
  if (!signature_hex || !signature_v2_hex) {
    throw new Error("OpenFace requires v1 and v2 signatures. Use a dedicated key created with OpenFace compatibility enabled.");
  }
  if (typeof public_key_hex !== "string" || !/^[a-f0-9]{64}$/.test(public_key_hex) ||
      typeof signed_at !== "string" || !/^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$/.test(signed_at) ||
      !Number.isFinite(Date.parse(signed_at)) || new Date(signed_at).toISOString() !== signed_at.replace("Z", ".000Z") ||
      typeof signature_hex !== "string" || !/^[a-f0-9]{128}$/.test(signature_hex) ||
      typeof signature_v2_hex !== "string" || !/^[a-f0-9]{128}$/.test(signature_v2_hex)) {
    throw new Error("Malformed OpenFace signing response.");
  }
  const key = createPublicKey({ format: "jwk", key: {
    kty: "OKP", crv: "Ed25519", x: Buffer.from(public_key_hex, "hex").toString("base64url"),
  } });
  const message = ["openface-witness-v2", witness, signed_at, digest].join("\n");
  if (!verify(null, Buffer.from(digest, "hex"), key, Buffer.from(signature_hex, "hex")) ||
      !verify(null, Buffer.from(message), key, Buffer.from(signature_v2_hex, "hex"))) {
    throw new Error("OpenFace signature verification failed.");
  }
  return { witness_id: witness, public_key_hex, signed_at, signature_hex, signature_v2_hex };
}
