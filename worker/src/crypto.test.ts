import { createRequire } from "node:module";
import { describe, expect, it } from "vitest";
import {
  activeKekVersion,
  buildOtpAuthUri,
  buildSecretAad,
  buildSecretAadV2,
  decryptBackup,
  decryptTenantSecret,
  decryptWithAad,
  encryptBackup,
  encryptTenantSecret,
  encryptWithAad,
  fromBase32,
  generateTotpAtStep,
  hashPassword,
  hmacSha256Hex,
  importKek,
  importKekForVersion,
  randomBytes,
  toBase64,
  verifyPassword,
  verifyTotpCode,
} from "./crypto.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");

function makeDekD1() {
  const sqlite = new DatabaseSync(":memory:");
  sqlite.exec(`
    CREATE TABLE admin_deks (
      admin_id TEXT PRIMARY KEY,
      wrapped_dek_b64 TEXT NOT NULL,
      dek_iv_b64 TEXT NOT NULL,
      kek_version INTEGER NOT NULL,
      created_at INTEGER NOT NULL,
      rotated_at INTEGER NOT NULL
    );
  `);
  const d1 = {
    prepare(sql: string) {
      let args: unknown[] = [];
      const stmt = sqlite.prepare(sql);
      return {
        bind(...values: unknown[]) {
          args = values;
          return this;
        },
        async first<T>() {
          return (stmt.get(...(args as never[])) as T | undefined) ?? null;
        },
        async run() {
          const r = stmt.run(...(args as never[]));
          return { meta: { changes: Number(r.changes) } };
        },
      };
    },
  } as unknown as D1Database;
  return { sqlite, d1 };
}

describe("crypto: AES-256-GCM with scope-bound AAD", () => {
  it("encrypts and decrypts with matching AAD, and rejects cross-scope AAD tampering", async () => {
    const kek = await importKek(toBase64(randomBytes(32)));
    const aadProd = buildSecretAad({
      secretId: "sec_1",
      orgId: "org_acme",
      repoId: "repo_api",
      envId: "env_prod",
      service: "stripe",
    });

    const { ciphertextB64, ivB64 } = await encryptWithAad(kek, "sk_live_secret_123", aadProd);
    const decrypted = await decryptWithAad(kek, ciphertextB64, ivB64, aadProd);
    expect(decrypted).toBe("sk_live_secret_123");

    // Simulate attacker moving ciphertext row to a throwaway test repo
    const aadTest = buildSecretAad({
      secretId: "sec_1",
      orgId: "org_acme",
      repoId: "repo_throwaway",
      envId: "env_prod",
      service: "stripe",
    });
    await expect(decryptWithAad(kek, ciphertextB64, ivB64, aadTest)).rejects.toThrow();
  });
});

describe("crypto: PBKDF2 password hashing", () => {
  it("verifies matching password and rejects wrong password", async () => {
    const { hashB64, saltB64, kdf, iterations } = await hashPassword("correct-horse-battery-staple", 10_000);
    expect(await verifyPassword("correct-horse-battery-staple", hashB64, saltB64, iterations, kdf)).toBe(true);
    expect(await verifyPassword("wrong-password", hashB64, saltB64, iterations, kdf)).toBe(false);

    const strong = await hashPassword("correct-horse-battery-staple");
    expect(strong.kdf).toBe("pbkdf2-sha256-chained-600k");
    expect(strong.iterations).toBe(600_000);
    expect(await verifyPassword("correct-horse-battery-staple", strong.hashB64, strong.saltB64, strong.iterations, strong.kdf)).toBe(true);
    expect(await verifyPassword("wrong-password", strong.hashB64, strong.saltB64, strong.iterations, strong.kdf)).toBe(false);
  });
});

describe("crypto: RFC 6238 TOTP", () => {
  it("generates valid 6-digit codes, accepts +/-1 step, and rejects >1 step", async () => {
    const secret = "JBSWY3DPEHPK3PXPJBSWY3DPEHPK3PXP";
    const uri = buildOtpAuthUri("alex", secret);
    expect(uri).toContain("otpauth://totp/NoOops%3Aalex");

    const nowMs = 1_760_000_000_000;
    const step = Math.floor(nowMs / 1000 / 30);
    const codeNow = await generateTotpAtStep(fromBase32(secret), step);
    const codePrev = await generateTotpAtStep(fromBase32(secret), step - 1);
    const codeStale = await generateTotpAtStep(fromBase32(secret), step - 3);

    expect(await verifyTotpCode(secret, codeNow, nowMs)).toEqual({ valid: true, step });
    expect(await verifyTotpCode(secret, codePrev, nowMs)).toEqual({ valid: true, step: step - 1 });
    expect(await verifyTotpCode(secret, codeStale, nowMs)).toEqual({ valid: false });
    expect(await verifyTotpCode(secret, "abcdef", nowMs)).toEqual({ valid: false });
  });
});

describe("crypto: encrypted .nooops-backup", () => {
  it("round-trips with the right passphrase and fails with a wrong passphrase", async () => {
    const payload = JSON.stringify({ orgs: ["AcmeOrg"], keys: ["tvly-123"] });
    const bundle = await encryptBackup("my-backup-passphrase", payload, 100_000);
    expect(bundle.format).toBe("nooops-backup-v1");
    expect(bundle.kdf).toBe("PBKDF2-SHA256");

    const restored = await decryptBackup("my-backup-passphrase", bundle);
    expect(restored).toBe(payload);

    await expect(decryptBackup("wrong-passphrase", bundle)).rejects.toThrow();

    const strongBundle = await encryptBackup("my-backup-passphrase", payload);
    expect(strongBundle.kdf).toBe("PBKDF2-SHA256-CHAINED");
    expect(strongBundle.iterations).toBe(600_000);
    expect(await decryptBackup("my-backup-passphrase", strongBundle)).toBe(payload);
  });

  it("rejects out-of-range iterations, short salts, and invalid IV lengths in decryptBackup", async () => {
    const payload = JSON.stringify({ ok: true });
    const valid = await encryptBackup("my-backup-passphrase", payload, 100_000);

    await expect(decryptBackup("my-backup-passphrase", { ...valid, iterations: 10_000 })).rejects.toThrow(
      /Invalid backup KDF iterations/,
    );
    await expect(decryptBackup("my-backup-passphrase", { ...valid, iterations: 10_000_000 })).rejects.toThrow(
      /Invalid backup KDF iterations/,
    );
    await expect(decryptBackup("my-backup-passphrase", { ...valid, iterations: Number.NaN })).rejects.toThrow(
      /Invalid backup KDF iterations/,
    );
    await expect(decryptBackup("my-backup-passphrase", { ...valid, iterations: 100_000.5 })).rejects.toThrow(
      /Invalid backup KDF iterations/,
    );
    await expect(
      decryptBackup("my-backup-passphrase", { ...valid, salt_b64: toBase64(randomBytes(8)) }),
    ).rejects.toThrow(/Invalid backup cryptographic parameters/);
    await expect(
      decryptBackup("my-backup-passphrase", { ...valid, iv_b64: toBase64(randomBytes(8)) }),
    ).rejects.toThrow(/Invalid backup cryptographic parameters/);
    await expect(
      decryptBackup("my-backup-passphrase", { ...valid, iv_b64: toBase64(randomBytes(16)) }),
    ).rejects.toThrow(/Invalid backup cryptographic parameters/);
  });
});

describe("crypto: M8 envelope per-account DEKs, crypto-shredding, KEK keyring rotation, and keyed HMAC", () => {
  it("seamlessly decrypts legacy enc_scheme=1 secrets while isolating enc_scheme=2 per-tenant DEKs and crypto-shredding on DEK deletion", async () => {
    const { sqlite, d1 } = makeDekD1();
    try {
      const kekV1B64 = toBase64(randomBytes(32));
      const env = { KEK_B64: kekV1B64, KEK_VERSION: "1" };

      // 1) Legacy enc_scheme = 1 secret still decrypts via decryptTenantSecret
      const kekV1 = await importKek(kekV1B64);
      const legacyAad = buildSecretAad({
        secretId: "sec-legacy",
        orgId: "org-1",
        repoId: "repo-1",
        envId: null,
        service: "openai",
      });
      const legacyEnc = await encryptWithAad(kekV1, "sk-legacy-v1", legacyAad);
      const legacyPlain = await decryptTenantSecret(d1, env, "admin-a", {
        id: "sec-legacy",
        org_id: "org-1",
        repo_id: "repo-1",
        env_id: null,
        service: "openai",
        ciphertext_b64: legacyEnc.ciphertextB64,
        iv_b64: legacyEnc.ivB64,
        kek_version: 1,
        enc_scheme: 1,
      });
      expect(legacyPlain).toBe("sk-legacy-v1");

      // 2) enc_scheme = 2 per-account DEK encrypts with length-prefixed AAD and isolates tenants
      const encA = await encryptTenantSecret(
        d1,
        env,
        "admin-a",
        {
          secretId: "sec-shared-id",
          orgId: "org-shared",
          repoId: "repo-1",
          envId: "env-prod",
          service: "stripe",
        },
        "sk_live_tenant_a_only",
      );
      expect(encA.encScheme).toBe(2);
      expect(encA.kekVersion).toBe(1);

      const rowA = {
        id: "sec-shared-id",
        org_id: "org-shared",
        repo_id: "repo-1",
        env_id: "env-prod",
        service: "stripe",
        ciphertext_b64: encA.ciphertextB64,
        iv_b64: encA.ivB64,
        kek_version: encA.kekVersion,
        enc_scheme: encA.encScheme,
      };
      expect(await decryptTenantSecret(d1, env, "admin-a", rowA)).toBe("sk_live_tenant_a_only");

      // Another tenant ("admin-b") gets a completely distinct DEK + adminId-bound V2 AAD and cannot decrypt
      await expect(decryptTenantSecret(d1, env, "admin-b", rowA)).rejects.toThrow();

      // Length-prefixed AAD v2 prevents delimiter boundary collisions
      expect(
        buildSecretAadV2({
          adminId: "a|b",
          secretId: "c",
          orgId: "o",
          service: "s",
        }),
      ).not.toBe(
        buildSecretAadV2({
          adminId: "a",
          secretId: "b|c",
          orgId: "o",
          service: "s",
        }),
      );

      // 3) Crypto-shredding: deleting admin-a's admin_deks row makes rowA permanently undecryptable
      sqlite.prepare("DELETE FROM admin_deks WHERE admin_id = ?").run("admin-a");
      await expect(decryptTenantSecret(d1, env, "admin-a", rowA)).rejects.toThrow();
    } finally {
      sqlite.close();
    }
  });

  it("supports multi-version KEK rotation via KEK_KEYRING_JSON across v1 and v2", async () => {
    const { sqlite, d1 } = makeDekD1();
    try {
      const kekV1B64 = toBase64(randomBytes(32));
      const kekV2B64 = toBase64(randomBytes(32));

      // Encrypt tenant-1 secret while KEK v1 is active
      const envV1 = { KEK_B64: kekV1B64, KEK_VERSION: "1" };
      const encUnderV1 = await encryptTenantSecret(
        d1,
        envV1,
        "tenant-v1",
        { secretId: "s1", orgId: "o1", service: "anthropic" },
        "sk-ant-v1-secret",
      );
      expect(encUnderV1.kekVersion).toBe(1);

      // Also encrypt a legacy v1 secret directly under KEK v1
      const legacyV1 = await encryptWithAad(
        await importKekForVersion(envV1, 1),
        "legacy-under-v1",
        buildSecretAad({ secretId: "s-leg", orgId: "o1", service: "openai" }),
      );

      // Rotate active KEK to v2 while retaining v1 in KEK_KEYRING_JSON
      const envRotated = {
        KEK_B64: kekV2B64,
        KEK_VERSION: "2",
        KEK_KEYRING_JSON: JSON.stringify({ "1": kekV1B64, "2": kekV2B64 }),
      };
      expect(activeKekVersion(envRotated)).toBe(2);

      // Tenant-1's DEK (wrapped under v1) and legacy v1 secret both decrypt seamlessly
      expect(
        await decryptTenantSecret(d1, envRotated, "tenant-v1", {
          id: "s1",
          org_id: "o1",
          service: "anthropic",
          ciphertext_b64: encUnderV1.ciphertextB64,
          iv_b64: encUnderV1.ivB64,
          kek_version: 1,
          enc_scheme: 2,
        }),
      ).toBe("sk-ant-v1-secret");

      expect(
        await decryptTenantSecret(d1, envRotated, "tenant-v1", {
          id: "s-leg",
          org_id: "o1",
          service: "openai",
          ciphertext_b64: legacyV1.ciphertextB64,
          iv_b64: legacyV1.ivB64,
          kek_version: 1,
          enc_scheme: 1,
        }),
      ).toBe("legacy-under-v1");

      // Newly provisioned tenant DEKs wrap under active KEK v2
      const encUnderV2 = await encryptTenantSecret(
        d1,
        envRotated,
        "tenant-v2",
        { secretId: "s2", orgId: "o2", service: "github" },
        "ghp_v2_secret",
      );
      expect(encUnderV2.kekVersion).toBe(2);

      // Missing version in keyring fails closed
      await expect(importKekForVersion(envRotated, 99)).rejects.toThrow(/not available/);
    } finally {
      sqlite.close();
    }
  });

  it("computes domain-separated keyed HMAC-SHA256 digests", async () => {
    const kekA = toBase64(randomBytes(32));
    const kekB = toBase64(randomBytes(32));
    const d1 = await hmacSha256Hex(kekA, "email-verify", "123456");
    const d1Repeat = await hmacSha256Hex(kekA, "email-verify", "123456");
    const dOtherDomain = await hmacSha256Hex(kekA, "email-change", "123456");
    const dOtherKey = await hmacSha256Hex(kekB, "email-verify", "123456");

    expect(d1).toMatch(/^[a-f0-9]{64}$/);
    expect(d1).toBe(d1Repeat);
    expect(d1).not.toBe(dOtherDomain);
    expect(d1).not.toBe(dOtherKey);
  });
});
