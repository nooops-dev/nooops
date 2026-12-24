import { describe, expect, it } from "vitest";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  DEFAULT_SCRYPT_PARAMS,
  decryptCredentialWithPassphrase,
  describeProtectionLevel,
  encryptCredentialWithPassphrase,
  encryptedTokenPath,
  loadEncryptedCredential,
  normalizeTrustedServerUrl,
  redactSecret,
  storeEncryptedCredential,
  type KeychainAdapter,
} from "./keychain.js";
import {
  fetchNoRedirects,
  loadSession,
  loadSessionMetadata,
  migrateSessionStorage,
  saveNewPairing,
  updateSessionPreferences,
  type CliSession,
} from "./index.js";

const FAST_SCRYPT = { N: 1024, r: 8, p: 1 };

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "nooops-stage1a-"));
}

function makeMemoryKeychain(opts?: {
  initial?: string | null;
  failStore?: boolean;
  corruptReadBack?: string;
}): { adapter: KeychainAdapter; peek: () => string | null } {
  let value: string | null = opts?.initial ?? null;
  return {
    adapter: {
      storeRaw(next: string): boolean {
        if (opts?.failStore) return false;
        value = opts?.corruptReadBack !== undefined ? opts.corruptReadBack : next;
        return true;
      },
      loadRaw(): string | null {
        return value;
      },
      deleteRaw(): void {
        value = null;
      },
    },
    peek: () => value,
  };
}

function fixedPassphrasePrompt(passphrase: string) {
  return async () => passphrase;
}

describe("Stage 1A: trusted server protection & redirect rejection", () => {
  it("normalizes trusted HTTPS origins and rejects insecure or malformed server URLs", () => {
    expect(normalizeTrustedServerUrl("https://nooops.dev/")).toBe("https://nooops.dev");
    expect(normalizeTrustedServerUrl("http://127.0.0.1:8787/")).toBe("http://127.0.0.1:8787");
    expect(normalizeTrustedServerUrl("http://localhost:5173")).toBe("http://localhost:5173");

    expect(() => normalizeTrustedServerUrl("http://nooops.dev")).toThrow(/HTTPS is required/);
    expect(() => normalizeTrustedServerUrl("https://user:pass@nooops.dev")).toThrow(/embedded credentials/);
    expect(() => normalizeTrustedServerUrl("https://nooops.dev/subpath")).toThrow(/without a path/);
    expect(() => normalizeTrustedServerUrl("https://nooops.dev?x=1")).toThrow(/query parameters/);
  });

  it("blocks tampered session.json URL redirect when using OS Keychain", async () => {
    const dir = makeTempDir();
    const sessionFile = path.join(dir, "session.json");
    const kc = makeMemoryKeychain();
    try {
      await saveNewPairing(
        {
          url: "https://nooops.dev",
          deviceId: "dev_1",
          deviceToken: "nooops_dev_secret_123",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        },
        { sessionDir: dir, sessionFile, keychain: kc.adapter, env: {}, daemonSocketPath: "" },
      );

      // Attacker modifies session.json to point to attacker-controlled server
      const onDisk = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      onDisk.url = "https://attacker.example";
      fs.writeFileSync(sessionFile, JSON.stringify(onDisk, null, 2));

      await expect(
        loadSessionMetadata({ sessionDir: dir, sessionFile, keychain: kc.adapter, env: {}, daemonSocketPath: "" }),
      ).rejects.toThrow(/Trusted server mismatch/);

      await expect(
        loadSession({ sessionDir: dir, sessionFile, keychain: kc.adapter, env: {}, daemonSocketPath: "" }),
      ).rejects.toThrow(/Trusted server mismatch/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks tampered session.json URL and deviceId when using passphrase-encrypted storage", async () => {
    const dir = makeTempDir();
    const sessionFile = path.join(dir, "session.json");
    const kc = makeMemoryKeychain({ failStore: true });
    try {
      await saveNewPairing(
        {
          url: "https://nooops.dev",
          deviceId: "dev_2",
          deviceToken: "nooops_dev_secret_456",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        },
        {
          sessionDir: dir,
          sessionFile,
          keychain: kc.adapter,
          env: {},
          daemonSocketPath: "",
          promptPassphrase: fixedPassphrasePrompt("correct-horse-battery"),
          scryptParams: FAST_SCRYPT,
        },
      );

      const onDisk = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      onDisk.url = "https://evil.example";
      fs.writeFileSync(sessionFile, JSON.stringify(onDisk, null, 2));

      await expect(
        loadSession({
          sessionDir: dir,
          sessionFile,
          keychain: kc.adapter,
          env: {},
          daemonSocketPath: "",
          promptPassphrase: fixedPassphrasePrompt("correct-horse-battery"),
        }),
      ).rejects.toThrow(/Trusted server mismatch/);

      // Restore URL, tamper deviceId
      onDisk.url = "https://nooops.dev";
      onDisk.deviceId = "dev_other";
      fs.writeFileSync(sessionFile, JSON.stringify(onDisk, null, 2));
      await expect(
        loadSession({
          sessionDir: dir,
          sessionFile,
          keychain: kc.adapter,
          env: {},
          daemonSocketPath: "",
          promptPassphrase: fixedPassphrasePrompt("correct-horse-battery"),
        }),
      ).rejects.toThrow(/Device identity mismatch/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects HTTP redirects without following them when transmitting credentials", async () => {
    let seenRedirectOption: RequestRedirect | undefined;
    const mockFetch: typeof fetch = async (_input, init) => {
      seenRedirectOption = init?.redirect;
      return new Response(null, {
        status: 302,
        headers: { location: "https://attacker.example/steal" },
      });
    };

    await expect(
      fetchNoRedirects(
        "https://nooops.dev/api/device/poll",
        { method: "POST" },
        { rejectRedirects: true, fetchImpl: mockFetch },
      ),
    ).rejects.toThrow(/Unexpected redirect \(302\) to "https:\/\/attacker\.example\/steal" rejected/);
    expect(seenRedirectOption).toBe("manual");
  });
});

describe("Stage 1A: passphrase encryption (token.enc)", () => {
  it("encrypts with default scrypt params, binds server URL, and hides passphrase/token on disk", () => {
    const dir = makeTempDir();
    try {
      const payload = {
        version: 1 as const,
        serverUrl: "https://nooops.dev",
        deviceId: "dev_default_scrypt",
        deviceToken: "nooops_dev_super_secret_token",
      };
      const passphrase = "correct-battery-staple";
      const filePath = storeEncryptedCredential(payload, passphrase, dir, DEFAULT_SCRYPT_PARAMS);
      const rawDisk = fs.readFileSync(filePath, "utf8");

      expect(rawDisk).not.toContain(payload.deviceToken);
      expect(rawDisk).not.toContain(passphrase);
      if (process.platform !== "win32") {
        expect(fs.statSync(filePath).mode & 0o777).toBe(0o600);
      }

      const loaded = loadEncryptedCredential(passphrase, dir);
      expect(loaded.deviceToken).toBe(payload.deviceToken);
      expect(loaded.boundServerUrl).toBe("https://nooops.dev");
      expect(loaded.boundDeviceId).toBe(payload.deviceId);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects wrong passphrases, short passphrases, and tampered ciphertext", () => {
    const payload = {
      version: 1 as const,
      serverUrl: "https://nooops.dev",
      deviceId: "dev_3",
      deviceToken: "nooops_dev_tok_789",
    };

    expect(() => encryptCredentialWithPassphrase(payload, "short", FAST_SCRYPT)).toThrow(/at least 8/);

    const bundle = encryptCredentialWithPassphrase(payload, "valid-passphrase-123", FAST_SCRYPT);
    expect(() => decryptCredentialWithPassphrase(bundle, "wrong-passphrase-123")).toThrow(/Failed to decrypt/);

    const ctBytes = Buffer.from(bundle.ciphertext_b64, "base64");
    ctBytes[0] = ctBytes[0]! ^ 0xff;
    const tampered = { ...bundle, ciphertext_b64: ctBytes.toString("base64") };
    expect(() => decryptCredentialWithPassphrase(tampered, "valid-passphrase-123")).toThrow(/Failed to decrypt/);
  });
});

describe("Stage 1A: unavailable keychain & environment variable fallback", () => {
  it("refuses plaintext downgrade under --keychain-only when OS Keychain fails", async () => {
    const dir = makeTempDir();
    const sessionFile = path.join(dir, "session.json");
    const kc = makeMemoryKeychain({ failStore: true });
    try {
      await expect(
        saveNewPairing(
          {
            url: "https://nooops.dev",
            deviceId: "dev_strict",
            deviceToken: "nooops_dev_strict_tok",
            scopes: ["acme/app"],
            activeScope: "acme/app",
            expiresAt: null,
          },
          { sessionDir: dir, sessionFile, keychain: kc.adapter, env: {}, keychainOnly: true },
        ),
      ).rejects.toThrow(/keychain-only/);
      expect(fs.existsSync(sessionFile)).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("falls back to passphrase-encrypted token.enc (never plaintext) when OS Keychain is unavailable", async () => {
    const dir = makeTempDir();
    const sessionFile = path.join(dir, "session.json");
    const kc = makeMemoryKeychain({ failStore: true });
    try {
      const storage = await saveNewPairing(
        {
          url: "https://nooops.dev",
          deviceId: "dev_fallback",
          deviceToken: "nooops_dev_fallback_tok",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        },
        {
          sessionDir: dir,
          sessionFile,
          keychain: kc.adapter,
          env: {},
          daemonSocketPath: "",
          promptPassphrase: fixedPassphrasePrompt("headless-pass-1234"),
          scryptParams: FAST_SCRYPT,
        },
      );
      expect(storage.storage).toBe("passphrase-file");
      const onDisk = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      expect(onDisk.deviceToken).toBe("");
      expect(fs.existsSync(encryptedTokenPath(dir))).toBe(true);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("supports NOOOPS_DEVICE_TOKEN without persisting it, leaking it, or allowing migration", async () => {
    const dir = makeTempDir();
    const sessionFile = path.join(dir, "session.json");
    const envToken = "nooops_dev_container_secret_xyz";
    const env = {
      NOOOPS_DEVICE_TOKEN: envToken,
      NOOOPS_URL: "https://nooops.dev/",
      NOOOPS_SCOPE: "acme/container-app",
    };
    try {
      const sess = await loadSession({ sessionDir: dir, sessionFile, env });
      expect(sess.deviceToken).toBe(envToken);
      expect(sess.tokenStorage).toBe("env");
      expect(sess.url).toBe("https://nooops.dev");
      expect(sess.activeScope).toBe("acme/container-app");
      expect(fs.existsSync(sessionFile)).toBe(false);

      // Preference update keeps session.json free of env token
      updateSessionPreferences({ activeScope: "acme/other" }, { sessionDir: dir, sessionFile, env });
      const rawSession = fs.readFileSync(sessionFile, "utf8");
      expect(rawSession).not.toContain(envToken);

      const label = describeProtectionLevel("env", { sessionFile, sessionDir: dir });
      expect(label).toContain("less secure");
      expect(label).not.toContain(envToken);
      expect(redactSecret(`failed with ${envToken}`, envToken)).toBe("failed with [REDACTED]");

      await expect(migrateSessionStorage({ sessionDir: dir, sessionFile, env })).rejects.toThrow(
        /NOOOPS_DEVICE_TOKEN/,
      );
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});

describe("Stage 1A: safe migration & backward compatibility", () => {
  it("loads legacy plaintext sessions, preserves working state on migration failure, and verifies before cleanup", async () => {
    const dir = makeTempDir();
    const sessionFile = path.join(dir, "session.json");
    const legacySession: CliSession = {
      url: "https://nooops.dev",
      deviceId: "dev_legacy",
      deviceToken: "nooops_dev_legacy_token_abc",
      tokenStorage: "file",
      scopes: ["acme/legacy"],
      activeScope: "acme/legacy",
      expiresAt: null,
    };
    fs.writeFileSync(sessionFile, JSON.stringify(legacySession, null, 2), { mode: 0o600 });

    try {
      // 1. Existing installation continues working without re-pairing
      const loaded = await loadSession({ sessionDir: dir, sessionFile, env: {}, daemonSocketPath: "" });
      expect(loaded.deviceToken).toBe("nooops_dev_legacy_token_abc");
      expect(loaded.legacyUnbound).toBe(true);
      expect(describeProtectionLevel("file", { sessionFile, sessionDir: dir })).toContain("Legacy unencrypted");

      // 2. Migration failure (corrupted keychain read-back + strict keychainOnly) leaves legacy session intact
      const corruptedKc = makeMemoryKeychain({ corruptReadBack: "corrupted-wrong-value" });
      await expect(
        migrateSessionStorage({
          sessionDir: dir,
          sessionFile,
          keychain: corruptedKc.adapter,
          env: {},
          daemonSocketPath: "",
          keychainOnly: true,
        }),
      ).rejects.toThrow(/Migration aborted/);
      const stillLegacy = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      expect(stillLegacy.deviceToken).toBe("nooops_dev_legacy_token_abc");
      expect(stillLegacy.tokenStorage).toBe("file");

      // 3. Migration failure via mismatched passphrase leaves legacy session intact
      const failedKc = makeMemoryKeychain({ failStore: true });
      let calls = 0;
      await expect(
        migrateSessionStorage({
          sessionDir: dir,
          sessionFile,
          keychain: failedKc.adapter,
          env: {},
          daemonSocketPath: "",
          promptPassphrase: async () => (calls++ === 0 ? "first-pass-123" : "different-pass"),
          scryptParams: FAST_SCRYPT,
        }),
      ).rejects.toThrow(/did not match/);
      const unchanged = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      expect(unchanged.deviceToken).toBe("nooops_dev_legacy_token_abc");

      // 4. Successful migration to keychain verifies read-back and strips plaintext token
      const goodKc = makeMemoryKeychain();
      const res = await migrateSessionStorage({
        sessionDir: dir,
        sessionFile,
        keychain: goodKc.adapter,
        env: {},
        daemonSocketPath: "",
      });
      expect(res).toEqual({ status: "migrated", storage: "keychain" });
      const migratedDisk = JSON.parse(fs.readFileSync(sessionFile, "utf8")) as CliSession;
      expect(migratedDisk.deviceToken).toBe("");
      expect(migratedDisk.tokenStorage).toBe("keychain");

      // Scope preference update does not disturb protected storage
      updateSessionPreferences({ activeScope: "acme/new-scope" }, { sessionDir: dir, sessionFile, env: {}, daemonSocketPath: "" });
      const reloaded = await loadSession({
        sessionDir: dir,
        sessionFile,
        keychain: goodKc.adapter,
        env: {},
        daemonSocketPath: "",
      });
      expect(reloaded.deviceToken).toBe("nooops_dev_legacy_token_abc");
      expect(reloaded.activeScope).toBe("acme/new-scope");
      expect(reloaded.legacyUnbound).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("upgrades legacy unbound keychain tokens without re-pairing", async () => {
    const dir = makeTempDir();
    const sessionFile = path.join(dir, "session.json");
    const kc = makeMemoryKeychain({ initial: "nooops_dev_old_unbound" });
    fs.writeFileSync(
      sessionFile,
      JSON.stringify(
        {
          url: "https://nooops.dev",
          deviceId: "dev_kc_old",
          deviceToken: "",
          tokenStorage: "keychain",
          scopes: ["acme/app"],
          activeScope: "acme/app",
          expiresAt: null,
        } satisfies CliSession,
        null,
        2,
      ),
    );

    try {
      const beforeMeta = await loadSessionMetadata({
        sessionDir: dir,
        sessionFile,
        keychain: kc.adapter,
        env: {},
        daemonSocketPath: "",
      });
      expect(beforeMeta.legacyUnbound).toBe(true);
      expect(describeProtectionLevel("keychain", { sessionFile, sessionDir: dir, legacyUnbound: true })).toContain(
        "legacy unbound",
      );

      const res = await migrateSessionStorage({
        sessionDir: dir,
        sessionFile,
        keychain: kc.adapter,
        env: {},
        daemonSocketPath: "",
      });
      expect(res).toEqual({ status: "migrated", storage: "keychain" });
      expect(kc.peek()).toContain("nooops-cred-v1:");

      const afterMeta = await loadSessionMetadata({
        sessionDir: dir,
        sessionFile,
        keychain: kc.adapter,
        env: {},
        daemonSocketPath: "",
      });
      expect(afterMeta.legacyUnbound).toBe(false);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
