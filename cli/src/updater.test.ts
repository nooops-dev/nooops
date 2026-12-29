import { describe, expect, it } from "vitest";
import { execFileSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as http from "node:http";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath, pathToFileURL } from "node:url";
import {
  canonicalJson,
  compareSemver,
  computeKeyId,
  generateEd25519Keypair,
  hashMetadataEnvelope,
  sha256Hex,
  signMetadata,
  verifyReleaseBundle,
  verifyRootRotation,
  verifyThresholdSignatures,
  type Ed25519Keypair,
  type RootMetadata,
  type SignedEnvelope,
  type TargetsMetadata,
  type TimestampMetadata,
} from "./tuf.js";
import {
  applyUpdate,
  checkForUpdate,
  loadTrustedRoot,
  reexecUpdatedCli,
} from "./updater.js";

const REPO_ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "../..");
const SIGN_RELEASE_SCRIPT = path.join(REPO_ROOT, "cli/scripts/sign-release.mjs");
const LAUNCHER_MODULE_URL = pathToFileURL(path.join(REPO_ROOT, "daemon/launcher.mjs")).href;
const DAEMON_UPDATER_MODULE_URL = pathToFileURL(path.join(REPO_ROOT, "daemon/updater.mjs")).href;
const DAEMON_MODULE_URL = pathToFileURL(path.join(REPO_ROOT, "daemon/nooopsd.mjs")).href;

function makeTempDir(prefix = "nooops-updater-test-"): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function futureIso(days = 30): string {
  return new Date(Date.now() + days * 24 * 60 * 60 * 1000).toISOString();
}

function pastIso(hours = 2): string {
  return new Date(Date.now() - hours * 60 * 60 * 1000).toISOString();
}

interface TufAuthority {
  rootKeys: [Ed25519Keypair, Ed25519Keypair, Ed25519Keypair];
  targetsKeys: [Ed25519Keypair, Ed25519Keypair, Ed25519Keypair];
  timestampKey: Ed25519Keypair;
  rootEnvelope: SignedEnvelope<RootMetadata>;
}

function createAuthority(): TufAuthority {
  const rootKeys: [Ed25519Keypair, Ed25519Keypair, Ed25519Keypair] = [
    generateEd25519Keypair(),
    generateEd25519Keypair(),
    generateEd25519Keypair(),
  ];
  const targetsKeys: [Ed25519Keypair, Ed25519Keypair, Ed25519Keypair] = [
    generateEd25519Keypair(),
    generateEd25519Keypair(),
    generateEd25519Keypair(),
  ];
  const timestampKey = generateEd25519Keypair();

  const keys: Record<string, string> = {};
  for (const k of [...rootKeys, ...targetsKeys, timestampKey]) {
    keys[k.keyid] = k.publicKeyPem;
  }

  const rootMeta: RootMetadata = {
    type: "root",
    version: 1,
    expires: futureIso(365),
    keys,
    roles: {
      root: { keyids: rootKeys.map((k) => k.keyid), threshold: 2 },
      targets: { keyids: targetsKeys.map((k) => k.keyid), threshold: 2 },
      timestamp: { keyids: [timestampKey.keyid], threshold: 1 },
    },
  };
  const rootEnvelope = signMetadata(rootMeta, rootKeys);
  return { rootKeys, targetsKeys, timestampKey, rootEnvelope };
}

function buildSignedRelease(opts: {
  authority: TufAuthority;
  version: string;
  binaryText: string;
  targetName?: string;
  targetsSigners?: Ed25519Keypair[];
  targetsVersion?: number;
  timestampVersion?: number;
  targetsExpires?: string;
  timestampExpires?: string;
  overrideSize?: number;
  overrideSha256?: string;
}) {
  const targetName = opts.targetName ?? "cli.mjs";
  const binaryBytes = Buffer.from(opts.binaryText, "utf8");
  const targetsMeta: TargetsMetadata = {
    type: "targets",
    version: opts.targetsVersion ?? 1,
    expires: opts.targetsExpires ?? futureIso(30),
    targets: {
      [targetName]: {
        version: opts.version,
        sha256: opts.overrideSha256 ?? sha256Hex(binaryBytes),
        size: opts.overrideSize ?? binaryBytes.byteLength,
        path: targetName,
      },
    },
  };
  const targets = signMetadata(
    targetsMeta,
    opts.targetsSigners ?? [opts.authority.targetsKeys[0], opts.authority.targetsKeys[1]],
  );
  const timestampMeta: TimestampMetadata = {
    type: "timestamp",
    version: opts.timestampVersion ?? 1,
    expires: opts.timestampExpires ?? futureIso(7),
    targetsVersion: targetsMeta.version,
    targetsSha256: hashMetadataEnvelope(targets),
  };
  const timestamp = signMetadata(timestampMeta, [opts.authority.timestampKey]);
  return {
    root: opts.authority.rootEnvelope,
    targets,
    timestamp,
    binaryBytes,
    targetName,
  };
}

async function startReleaseServer(files: Record<string, Buffer | string | { redirectTo: string }>): Promise<{
  baseUrl: string;
  close: () => Promise<void>;
}> {
  const server = http.createServer((req, res) => {
    const key = (req.url ?? "/").replace(/^\/+/, "");
    const entry = files[key];
    if (!entry) {
      res.writeHead(404);
      res.end("Not Found");
      return;
    }
    if (typeof entry === "object" && !Buffer.isBuffer(entry) && "redirectTo" in entry) {
      res.writeHead(302, { location: entry.redirectTo });
      res.end();
      return;
    }
    const contentType = key.endsWith(".json") ? "application/json" : "application/javascript";
    res.writeHead(200, { "content-type": contentType });
    res.end(typeof entry === "string" ? entry : entry);
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  const addr = server.address() as { port: number };
  return {
    baseUrl: `http://127.0.0.1:${addr.port}`,
    close: () => new Promise<void>((resolve) => server.close(() => resolve())),
  };
}

describe("Phase 3 & 4: TUF 2-of-3 release signing, safe CLI auto-updater & protected launcher", () => {
  it("1. swaps valid 2-of-3 signed update through symlink, preserves executable mode, and leaves session.json untouched", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();

    const realBinDir = path.join(dir, "lib");
    const linkDir = path.join(dir, "bin");
    const sessionDir = path.join(dir, "config");
    fs.mkdirSync(realBinDir, { recursive: true });
    fs.mkdirSync(linkDir, { recursive: true });
    fs.mkdirSync(sessionDir, { recursive: true });

    const realTargetPath = path.join(realBinDir, "cli.mjs");
    const symlinkTargetPath = path.join(linkDir, "nooops");
    fs.writeFileSync(realTargetPath, '#!/usr/bin/env node\nconsole.log("0.1.0");\n', { mode: 0o755 });
    fs.chmodSync(realTargetPath, 0o755);
    fs.symlinkSync(realTargetPath, symlinkTargetPath);

    const sessionPath = path.join(sessionDir, "session.json");
    const originalSession = JSON.stringify({
      url: "https://nooops.dev",
      deviceId: "dev_123",
      deviceToken: "nooops_dev_keep_untouched",
      scopes: ["acme/app"],
    });
    fs.writeFileSync(sessionPath, originalSession, { mode: 0o600 });

    const trustPath = path.join(sessionDir, "trusted-root.json");
    const newCode = '#!/usr/bin/env node\nconsole.log("0.2.0");\n';
    const release = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: newCode,
    });

    const server = await startReleaseServer({
      "root.json": JSON.stringify(release.root),
      "timestamp.json": JSON.stringify(release.timestamp),
      "targets.json": JSON.stringify(release.targets),
      "cli.mjs": release.binaryBytes,
    });

    const stderrLines: string[] = [];
    const stdoutSpy = [] as string[];
    const origWrite = process.stdout.write.bind(process.stdout);
    process.stdout.write = ((chunk: string | Uint8Array) => {
      stdoutSpy.push(String(chunk));
      return true;
    }) as typeof process.stdout.write;

    try {
      const checkRes = await checkForUpdate({
        releaseOrigin: server.baseUrl,
        allowHttpLoopback: true,
        trustPath,
        initialRoot: authority.rootEnvelope,
        currentVersion: "0.1.0",
        stderr: (line) => stderrLines.push(line),
      });
      expect(checkRes.status).toBe("update_available");
      expect(stderrLines.some((l) => l.includes("0.2.0"))).toBe(true);
      expect(stdoutSpy).toHaveLength(0);

      const applyRes = await applyUpdate({
        releaseOrigin: server.baseUrl,
        allowHttpLoopback: true,
        trustPath,
        targetPath: symlinkTargetPath,
        currentVersion: "0.1.0",
        stderr: (line) => stderrLines.push(line),
      });
      expect(applyRes.status).toBe("updated");
      expect(applyRes.targetPath).toBe(fs.realpathSync(realTargetPath));
      expect(fs.readFileSync(realTargetPath, "utf8")).toBe(newCode);
      expect(fs.readFileSync(`${realTargetPath}.prev`, "utf8")).toContain("0.1.0");
      expect(fs.lstatSync(symlinkTargetPath).isSymbolicLink()).toBe(true);
      if (process.platform !== "win32") {
        expect(fs.statSync(realTargetPath).mode & 0o777).toBe(0o755);
      }
      expect(fs.readFileSync(sessionPath, "utf8")).toBe(originalSession);
      expect(fs.existsSync(trustPath)).toBe(true);
      expect(stdoutSpy).toHaveLength(0);
    } finally {
      process.stdout.write = origWrite;
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("2. rejects update signed by only a single stolen key (1-of-3)", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const targetPath = path.join(dir, "cli.mjs");
    const trustPath = path.join(dir, "trusted-root.json");
    const original = '#!/usr/bin/env node\nconsole.log("0.1.0");\n';
    fs.writeFileSync(targetPath, original, { mode: 0o755 });

    const malicious = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: '#!/usr/bin/env node\nconsole.log("pwned");\n',
      targetsSigners: [authority.targetsKeys[0]],
    });

    const server = await startReleaseServer({
      "root.json": JSON.stringify(malicious.root),
      "timestamp.json": JSON.stringify(malicious.timestamp),
      "targets.json": JSON.stringify(malicious.targets),
      "cli.mjs": malicious.binaryBytes,
    });

    try {
      await expect(
        applyUpdate({
          releaseOrigin: server.baseUrl,
          allowHttpLoopback: true,
          trustPath,
          initialRoot: authority.rootEnvelope,
          targetPath,
          currentVersion: "0.1.0",
          stderr: () => {},
        }),
      ).rejects.toThrow(/Insufficient valid signatures for targets: got 1, required 2/);

      expect(fs.readFileSync(targetPath, "utf8")).toBe(original);
    } finally {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("3. rejects tampered binary (wrong SHA-256 or byte size) leaving original untouched", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const targetPath = path.join(dir, "cli.mjs");
    const trustPath = path.join(dir, "trusted-root.json");
    const original = '#!/usr/bin/env node\nconsole.log("0.1.0");\n';
    fs.writeFileSync(targetPath, original, { mode: 0o755 });

    const validText = '#!/usr/bin/env node\nconsole.log("0.2.0");\n';
    const release = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: validText,
    });

    // Same length, different byte (SHA-256 mismatch)
    const tamperedSameSize = Buffer.from(validText.replace("0.2.0", "9.9.9"), "utf8");
    const serverHashMismatch = await startReleaseServer({
      "root.json": JSON.stringify(release.root),
      "timestamp.json": JSON.stringify(release.timestamp),
      "targets.json": JSON.stringify(release.targets),
      "cli.mjs": tamperedSameSize,
    });

    try {
      await expect(
        applyUpdate({
          releaseOrigin: serverHashMismatch.baseUrl,
          allowHttpLoopback: true,
          trustPath,
          initialRoot: authority.rootEnvelope,
          targetPath,
          currentVersion: "0.1.0",
          stderr: () => {},
        }),
      ).rejects.toThrow(/SHA-256 mismatch/);
      expect(fs.readFileSync(targetPath, "utf8")).toBe(original);
    } finally {
      await serverHashMismatch.close();
    }

    // Wrong size
    const serverSizeMismatch = await startReleaseServer({
      "root.json": JSON.stringify(release.root),
      "timestamp.json": JSON.stringify(release.timestamp),
      "targets.json": JSON.stringify(release.targets),
      "cli.mjs": Buffer.from(`${validText}extra`, "utf8"),
    });

    try {
      await expect(
        applyUpdate({
          releaseOrigin: serverSizeMismatch.baseUrl,
          allowHttpLoopback: true,
          trustPath,
          initialRoot: authority.rootEnvelope,
          targetPath,
          currentVersion: "0.1.0",
          stderr: () => {},
        }),
      ).rejects.toThrow(/byte size mismatch/);
      expect(fs.readFileSync(targetPath, "utf8")).toBe(original);
    } finally {
      await serverSizeMismatch.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("4. rejects expired timestamp and expired targets metadata", async () => {
    const authority = createAuthority();

    const expiredTs = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: "console.log('0.2.0');",
      timestampExpires: pastIso(1),
    });
    expect(() =>
      verifyReleaseBundle({
        trustedRoot: authority.rootEnvelope,
        timestamp: expiredTs.timestamp,
        targets: expiredTs.targets,
        targetName: "cli.mjs",
        binaryBytes: expiredTs.binaryBytes,
        currentVersion: "0.1.0",
      }),
    ).toThrow(/timestamp metadata expired/);

    const expiredTargets = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: "console.log('0.2.0');",
      targetsExpires: pastIso(1),
    });
    expect(() =>
      verifyReleaseBundle({
        trustedRoot: authority.rootEnvelope,
        timestamp: expiredTargets.timestamp,
        targets: expiredTargets.targets,
        targetName: "cli.mjs",
        binaryBytes: expiredTargets.binaryBytes,
        currentVersion: "0.1.0",
      }),
    ).toThrow(/targets metadata expired/);
  });

  it("5. rejects version downgrades (including numeric semver 0.10.0 vs 0.2.0)", async () => {
    expect(compareSemver("0.10.0", "0.2.0")).toBe(1);
    expect(compareSemver("0.2.0", "0.10.0")).toBe(-1);
    expect(compareSemver("1.0.0", "1.0.0")).toBe(0);

    const authority = createAuthority();
    const downgrade = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: "console.log('0.2.0');",
    });

    expect(() =>
      verifyReleaseBundle({
        trustedRoot: authority.rootEnvelope,
        timestamp: downgrade.timestamp,
        targets: downgrade.targets,
        targetName: "cli.mjs",
        binaryBytes: downgrade.binaryBytes,
        currentVersion: "0.10.0",
      }),
    ).toThrow(/Version downgrade rejected/);
  });

  it("6. supports multi-step root key rotation (v1 -> v2 -> v3), persists trust, and rejects revoked old keys", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const trustPath = path.join(dir, "trusted-root.json");
    const targetPath = path.join(dir, "cli.mjs");
    fs.writeFileSync(targetPath, "console.log('0.1.0');\n", { mode: 0o755 });

    // v2: rotate out rootKeys[0] and targetsKeys[0] (compromised), replace with fresh keys
    const newRootKey = generateEd25519Keypair();
    const newTargetsKey = generateEd25519Keypair();
    const v2RootKeys = [authority.rootKeys[1], authority.rootKeys[2], newRootKey];
    const v2TargetsKeys = [authority.targetsKeys[1], authority.targetsKeys[2], newTargetsKey];

    const v2KeysMap: Record<string, string> = {};
    for (const k of [...v2RootKeys, ...v2TargetsKeys, authority.timestampKey]) {
      v2KeysMap[k.keyid] = k.publicKeyPem;
    }
    const v2RootMeta: RootMetadata = {
      type: "root",
      version: 2,
      expires: futureIso(365),
      keys: v2KeysMap,
      roles: {
        root: { keyids: v2RootKeys.map((k) => k.keyid), threshold: 2 },
        targets: { keyids: v2TargetsKeys.map((k) => k.keyid), threshold: 2 },
        timestamp: { keyids: [authority.timestampKey.keyid], threshold: 1 },
      },
    };
    // Signed by v1 threshold (rootKeys[1], rootKeys[2]) AND v2 threshold (rootKeys[1], newRootKey)
    const v2Root = signMetadata(v2RootMeta, [
      authority.rootKeys[0],
      authority.rootKeys[1],
      authority.rootKeys[2],
      newRootKey,
    ]);

    // v3: rotate out rootKeys[1] as well, replacing with another fresh root key
    const v3ExtraRootKey = generateEd25519Keypair();
    const v3RootKeys = [authority.rootKeys[2], newRootKey, v3ExtraRootKey];
    const v3KeysMap: Record<string, string> = {};
    for (const k of [...v3RootKeys, ...v2TargetsKeys, authority.timestampKey]) {
      v3KeysMap[k.keyid] = k.publicKeyPem;
    }
    const v3RootMeta: RootMetadata = {
      type: "root",
      version: 3,
      expires: futureIso(365),
      keys: v3KeysMap,
      roles: {
        root: { keyids: v3RootKeys.map((k) => k.keyid), threshold: 2 },
        targets: { keyids: v2TargetsKeys.map((k) => k.keyid), threshold: 2 },
        timestamp: { keyids: [authority.timestampKey.keyid], threshold: 1 },
      },
    };
    const v3Root = signMetadata(v3RootMeta, [authority.rootKeys[1], authority.rootKeys[2], newRootKey, v3ExtraRootKey]);

    // Reject gap v1 -> v3 without v2
    expect(() => verifyRootRotation(authority.rootEnvelope, [v3Root])).toThrow(/Root version gap rejected/);

    // Release signed with v2/v3 targets keys (targetsKeys[1], newTargetsKey)
    const releaseText = "console.log('0.3.0');\n";
    const binaryBytes = Buffer.from(releaseText, "utf8");
    const targetsMeta: TargetsMetadata = {
      type: "targets",
      version: 2,
      expires: futureIso(30),
      targets: {
        "cli.mjs": {
          version: "0.3.0",
          sha256: sha256Hex(binaryBytes),
          size: binaryBytes.byteLength,
          path: "cli.mjs",
        },
      },
    };
    const targets = signMetadata(targetsMeta, [authority.targetsKeys[1], newTargetsKey]);
    const timestamp = signMetadata(
      {
        type: "timestamp",
        version: 2,
        expires: futureIso(7),
        targetsVersion: 2,
        targetsSha256: hashMetadataEnvelope(targets),
      } satisfies TimestampMetadata,
      [authority.timestampKey],
    );

    const server = await startReleaseServer({
      "root.json": JSON.stringify(v3Root),
      "2.root.json": JSON.stringify(v2Root),
      "timestamp.json": JSON.stringify(timestamp),
      "targets.json": JSON.stringify(targets),
      "cli.mjs": binaryBytes,
    });

    try {
      const res = await applyUpdate({
        releaseOrigin: server.baseUrl,
        allowHttpLoopback: true,
        trustPath,
        initialRoot: authority.rootEnvelope,
        targetPath,
        currentVersion: "0.1.0",
        stderr: () => {},
      });
      expect(res.status).toBe("updated");
      expect(res.verifiedRoot.signed.version).toBe(3);

      const persistedTrust = JSON.parse(fs.readFileSync(trustPath, "utf8")) as SignedEnvelope<RootMetadata>;
      expect(persistedTrust.signed.version).toBe(3);

      // Now revoked key targetsKeys[0] + targetsKeys[1] only yields 1 valid key -> rejected!
      const badTargets = signMetadata(
        { ...targetsMeta, version: 3 },
        [authority.targetsKeys[0], authority.targetsKeys[1]],
      );
      const badTs = signMetadata(
        {
          type: "timestamp",
          version: 3,
          expires: futureIso(7),
          targetsVersion: 3,
          targetsSha256: hashMetadataEnvelope(badTargets),
        } satisfies TimestampMetadata,
        [authority.timestampKey],
      );
      expect(() =>
        verifyReleaseBundle({
          trustedRoot: persistedTrust,
          timestamp: badTs,
          targets: badTargets,
          targetName: "cli.mjs",
          binaryBytes,
          currentVersion: "0.3.0",
        }),
      ).toThrow(/Insufficient valid signatures for targets: got 1, required 2/);

      // Rollback to v1 root is also rejected
      expect(() => verifyRootRotation(persistedTrust, [authority.rootEnvelope])).toThrow(
        /Root version rollback rejected/,
      );
    } finally {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("7. launcher.mjs verifyAndPromoteFromStaging promotes valid 2-of-3 staged release, rejects 1-of-3/tampered, and rolls back on health check failure", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const { verifyAndPromoteFromStaging } = (await import(LAUNCHER_MODULE_URL)) as {
      verifyAndPromoteFromStaging: (opts: Record<string, unknown>) => Promise<{
        status: string;
        version?: string;
        restoredVersion?: string;
        failedVersion?: string;
      }>;
    };
    const { stageReleaseFromOrigin } = (await import(DAEMON_UPDATER_MODULE_URL)) as {
      stageReleaseFromOrigin: (opts: Record<string, unknown>) => Promise<{ stagingDir: string }>;
    };

    const stagingDir = path.join(dir, "staging");
    const launcherStateDir = path.join(dir, "launcher-state");
    const pinnedTrustPath = path.join(dir, "trusted-root.json");
    const activePath = path.join(dir, "lib", "nooopsd.mjs");
    fs.mkdirSync(path.dirname(activePath), { recursive: true });
    fs.writeFileSync(pinnedTrustPath, JSON.stringify(authority.rootEnvelope, null, 2), { mode: 0o644 });

    const v1Code = 'export const VERSION = "0.1.0";\n';
    fs.writeFileSync(activePath, v1Code, { mode: 0o755 });

    // Step A: valid 2-of-3 staged release via daemon/updater.mjs -> promoted by launcher.mjs
    const v2Code = 'export const VERSION = "0.2.0";\n';
    const rel2 = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: v2Code,
      targetName: "nooopsd.mjs",
    });
    const server = await startReleaseServer({
      "root.json": JSON.stringify(rel2.root),
      "timestamp.json": JSON.stringify(rel2.timestamp),
      "targets.json": JSON.stringify(rel2.targets),
      "nooopsd.mjs": rel2.binaryBytes,
    });

    try {
      await stageReleaseFromOrigin({
        releaseOrigin: server.baseUrl,
        allowHttpLoopback: true,
        stagingDir,
        targetName: "nooopsd.mjs",
      });

      const promoted = await verifyAndPromoteFromStaging({
        stagingDir,
        launcherStateDir,
        pinnedTrustPath,
        activePath,
        targetName: "nooopsd.mjs",
        currentVersion: "0.1.0",
        stderr: () => {},
      });
      expect(promoted.status).toBe("promoted");
      expect(promoted.version).toBe("0.2.0");
      expect(fs.readFileSync(activePath, "utf8")).toBe(v2Code);
      expect(fs.readFileSync(`${activePath}.prev`, "utf8")).toBe(v1Code);

      // Step B: 1-of-3 staged release rejected without clobbering active 0.2.0
      const rel1of3 = buildSignedRelease({
        authority,
        version: "0.3.0",
        binaryText: 'export const VERSION = "0.3.0";\n',
        targetName: "nooopsd.mjs",
        targetsSigners: [authority.targetsKeys[0]],
        targetsVersion: 2,
        timestampVersion: 2,
      });
      fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(rel1of3.targets));
      fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(rel1of3.timestamp));
      fs.writeFileSync(path.join(stagingDir, "nooopsd.mjs"), rel1of3.binaryBytes);

      await expect(
        verifyAndPromoteFromStaging({
          stagingDir,
          launcherStateDir,
          pinnedTrustPath,
          activePath,
          targetName: "nooopsd.mjs",
          stderr: () => {},
        }),
      ).rejects.toThrow(/Insufficient valid signatures/);
      expect(fs.readFileSync(activePath, "utf8")).toBe(v2Code);

      // Step C: tampered binary in staging rejected without clobbering active 0.2.0
      const rel3 = buildSignedRelease({
        authority,
        version: "0.3.0",
        binaryText: 'export const VERSION = "0.3.0";\n',
        targetName: "nooopsd.mjs",
        targetsVersion: 3,
        timestampVersion: 3,
      });
      fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(rel3.targets));
      fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(rel3.timestamp));
      fs.writeFileSync(path.join(stagingDir, "nooopsd.mjs"), 'export const VERSION = "9.9.9";\n');

      await expect(
        verifyAndPromoteFromStaging({
          stagingDir,
          launcherStateDir,
          pinnedTrustPath,
          activePath,
          targetName: "nooopsd.mjs",
          stderr: () => {},
        }),
      ).rejects.toThrow(/SHA-256 mismatch/);
      expect(fs.readFileSync(activePath, "utf8")).toBe(v2Code);

      // Step D: symlink in staging rejected (TOCTOU protection)
      const secretFile = path.join(dir, "secret.txt");
      fs.writeFileSync(secretFile, "secret");
      fs.rmSync(path.join(stagingDir, "nooopsd.mjs"));
      fs.symlinkSync(secretFile, path.join(stagingDir, "nooopsd.mjs"));
      await expect(
        verifyAndPromoteFromStaging({
          stagingDir,
          launcherStateDir,
          pinnedTrustPath,
          activePath,
          targetName: "nooopsd.mjs",
          stderr: () => {},
        }),
      ).rejects.toThrow(/non-regular or symlinked/);
      expect(fs.readFileSync(activePath, "utf8")).toBe(v2Code);

      // Step E: valid 2-of-3 release fails startup health check -> rolls back cleanly to 0.2.0
      fs.rmSync(path.join(stagingDir, "nooopsd.mjs"), { force: true });
      fs.writeFileSync(path.join(stagingDir, "nooopsd.mjs"), rel3.binaryBytes);
      const rolledBack = await verifyAndPromoteFromStaging({
        stagingDir,
        launcherStateDir,
        pinnedTrustPath,
        activePath,
        targetName: "nooopsd.mjs",
        healthCheck: () => false,
        stderr: () => {},
      });
      expect(rolledBack.status).toBe("rolled_back");
      expect(rolledBack.restoredVersion).toBe("0.2.0");
      expect(rolledBack.failedVersion).toBe("0.3.0");
      expect(fs.readFileSync(activePath, "utf8")).toBe(v2Code);
    } finally {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("handles offline fail-open cleanly, rejects redirects, guards re-exec loops, and works end-to-end with sign-release.mjs", async () => {
    const dir = makeTempDir();
    const keyDir = path.join(dir, "keys");
    const releaseDir = path.join(dir, "release");
    const artifactSrc = path.join(dir, "cli.mjs");
    const targetPath = path.join(dir, "installed-cli.mjs");
    const trustPath = path.join(dir, "trust.json");

    fs.writeFileSync(artifactSrc, '#!/usr/bin/env node\nconsole.log("0.4.0");\n', { mode: 0o755 });
    fs.writeFileSync(targetPath, '#!/usr/bin/env node\nconsole.log("0.1.0");\n', { mode: 0o755 });

    // Generate keys + sign release via cli/scripts/sign-release.mjs
    execFileSync(process.execPath, [SIGN_RELEASE_SCRIPT, "--keygen", keyDir], { stdio: "pipe" });
    execFileSync(
      process.execPath,
      [SIGN_RELEASE_SCRIPT, "--sign", keyDir, "--version", "0.4.0", "--file", artifactSrc, "--out", releaseDir],
      { stdio: "pipe" },
    );

    const rootEnvelope = JSON.parse(fs.readFileSync(path.join(keyDir, "root.json"), "utf8")) as SignedEnvelope<RootMetadata>;

    // Offline fail-open on unreachable port
    const offline = await checkForUpdate({
      releaseOrigin: "http://127.0.0.1:1",
      allowHttpLoopback: true,
      trustPath,
      initialRoot: rootEnvelope,
      timeoutMs: 300,
      stderr: () => {},
    });
    expect(offline.status).toBe("offline_skipped");

    // Redirect trap rejected
    const redirServer = await startReleaseServer({
      "root.json": { redirectTo: "https://evil.example/root.json" },
      "timestamp.json": { redirectTo: "https://evil.example/ts.json" },
      "targets.json": { redirectTo: "https://evil.example/targets.json" },
    });
    try {
      await expect(
        applyUpdate({
          releaseOrigin: redirServer.baseUrl,
          allowHttpLoopback: true,
          trustPath,
          initialRoot: rootEnvelope,
          targetPath,
          stderr: () => {},
        }),
      ).rejects.toThrow(/redirect/i);
    } finally {
      await redirServer.close();
    }

    // Serve signed release from sign-release.mjs and apply update
    const server = await startReleaseServer({
      "root.json": fs.readFileSync(path.join(releaseDir, "root.json")),
      "timestamp.json": fs.readFileSync(path.join(releaseDir, "timestamp.json")),
      "targets.json": fs.readFileSync(path.join(releaseDir, "targets.json")),
      "cli.mjs": fs.readFileSync(path.join(releaseDir, "cli.mjs")),
    });
    try {
      const updated = await applyUpdate({
        releaseOrigin: server.baseUrl,
        allowHttpLoopback: true,
        trustPath,
        initialRoot: rootEnvelope,
        targetPath,
        currentVersion: "0.1.0",
        stderr: () => {},
      });
      expect(updated.status).toBe("updated");
      expect(fs.readFileSync(targetPath, "utf8")).toContain("0.4.0");
    } finally {
      await server.close();
    }

    // reexecUpdatedCli runs once and refuses to loop when NOOOPS_UPDATED=1
    let spawnCalls = 0;
    const first = reexecUpdatedCli(
      targetPath,
      ["status"],
      {},
      (() => {
        spawnCalls += 1;
        return { status: 0, signal: null };
      }) as never,
    );
    expect(first.reexeced).toBe(true);
    expect(spawnCalls).toBe(1);

    const second = reexecUpdatedCli(
      targetPath,
      ["status"],
      { NOOOPS_UPDATED: "1" },
      (() => {
        spawnCalls += 1;
        return { status: 0, signal: null };
      }) as never,
    );
    expect(second.reexeced).toBe(false);
    expect(second.reason).toBe("already_reexeced");
    expect(spawnCalls).toBe(1);

    // Ensure canonicalJson produces deterministic ordering
    expect(canonicalJson({ b: 1, a: { d: 4, c: 3 } })).toBe('{"a":{"c":3,"d":4},"b":1}');

    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("signs and verifies both cli.mjs and nooopsd.mjs in a single multi-target release", async () => {
    const dir = makeTempDir();
    const keyDir = path.join(dir, "keys");
    const releaseDir = path.join(dir, "release");
    const cliSrc = path.join(dir, "cli.mjs");
    const daemonSrc = path.join(dir, "nooopsd.mjs");
    const trustPath = path.join(dir, "trusted-root.json");
    const stagingDir = path.join(dir, "staging");
    const launcherStateDir = path.join(dir, "launcher-state");
    const activeDaemonPath = path.join(dir, "active-nooopsd.mjs");

    fs.writeFileSync(cliSrc, '#!/usr/bin/env node\nconsole.log("cli 0.5.0");\n', { mode: 0o755 });
    fs.writeFileSync(daemonSrc, '#!/usr/bin/env node\nconsole.log("daemon 0.5.0");\n', { mode: 0o755 });

    execFileSync(process.execPath, [SIGN_RELEASE_SCRIPT, "--keygen", keyDir], { stdio: "pipe" });
    execFileSync(
      process.execPath,
      [
        SIGN_RELEASE_SCRIPT,
        "--sign",
        keyDir,
        "--version",
        "0.5.0",
        "--file",
        cliSrc,
        "--file",
        daemonSrc,
        "--out",
        releaseDir,
      ],
      { stdio: "pipe" },
    );

    const root = JSON.parse(fs.readFileSync(path.join(releaseDir, "root.json"), "utf8")) as SignedEnvelope<RootMetadata>;
    const targets = JSON.parse(fs.readFileSync(path.join(releaseDir, "targets.json"), "utf8"));
    const timestamp = JSON.parse(fs.readFileSync(path.join(releaseDir, "timestamp.json"), "utf8"));

    expect(Object.keys(targets.signed.targets).sort()).toEqual(["cli.mjs", "nooopsd.mjs"]);

    for (const targetName of ["cli.mjs", "nooopsd.mjs"]) {
      const res = verifyReleaseBundle({
        trustedRoot: root,
        timestamp,
        targets,
        targetName,
        binaryBytes: fs.readFileSync(path.join(releaseDir, targetName)),
        currentVersion: "0.4.0",
      });
      expect(res.targetInfo.version).toBe("0.5.0");
    }

    fs.copyFileSync(path.join(releaseDir, "root.json"), trustPath);
    const { stageReleaseFromOrigin } = await import(DAEMON_UPDATER_MODULE_URL);
    const { verifyAndPromoteFromStaging } = await import(LAUNCHER_MODULE_URL);
    const server = await startReleaseServer({
      "root.json": fs.readFileSync(path.join(releaseDir, "root.json")),
      "timestamp.json": fs.readFileSync(path.join(releaseDir, "timestamp.json")),
      "targets.json": fs.readFileSync(path.join(releaseDir, "targets.json")),
      "nooopsd.mjs": fs.readFileSync(path.join(releaseDir, "nooopsd.mjs")),
    });
    try {
      await stageReleaseFromOrigin({
        releaseOrigin: server.baseUrl,
        allowHttpLoopback: true,
        stagingDir,
        targetName: "nooopsd.mjs",
      });
      const promoted = await verifyAndPromoteFromStaging({
        stagingDir,
        launcherStateDir,
        pinnedTrustPath: trustPath,
        activePath: activeDaemonPath,
        targetName: "nooopsd.mjs",
        stderr: () => {},
      });
      expect(promoted.status).toBe("promoted");
      expect(promoted.version).toBe("0.5.0");
      expect(fs.readFileSync(activeDaemonPath, "utf8")).toContain("daemon 0.5.0");
    } finally {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("runPromotion validates --restart-service units, restarts only on promoted, and skips restart on up_to_date or rolled_back", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const { runPromotion, validateServiceUnitName } = (await import(LAUNCHER_MODULE_URL)) as {
      runPromotion: (opts: Record<string, unknown>) => Promise<{
        status: string;
        version?: string;
        restoredVersion?: string;
      }>;
      validateServiceUnitName: (unit: string) => string;
    };
    const { stageReleaseFromOrigin } = (await import(DAEMON_UPDATER_MODULE_URL)) as {
      stageReleaseFromOrigin: (opts: Record<string, unknown>) => Promise<{ stagingDir: string }>;
    };

    expect(validateServiceUnitName("nooopsd.service")).toBe("nooopsd.service");
    expect(validateServiceUnitName("nooops@prod-1.service")).toBe("nooops@prod-1.service");
    for (const badUnit of [
      "",
      "nooopsd",
      "nooopsd.timer",
      "../evil.service",
      "nooopsd.service; id",
      "nooopsd.service\n",
      "bad unit.service",
    ]) {
      expect(() => validateServiceUnitName(badUnit)).toThrow(/Invalid --restart-service unit name/);
    }

    const stagingDir = path.join(dir, "staging");
    const launcherStateDir = path.join(dir, "launcher-state");
    const pinnedTrustPath = path.join(dir, "trusted-root.json");
    const activePath = path.join(dir, "lib", "nooopsd.mjs");
    fs.mkdirSync(path.dirname(activePath), { recursive: true });
    fs.writeFileSync(pinnedTrustPath, JSON.stringify(authority.rootEnvelope, null, 2), { mode: 0o644 });
    fs.writeFileSync(activePath, 'export const VERSION = "0.1.0";\n', { mode: 0o755 });

    const rel2 = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: 'export const VERSION = "0.2.0";\n',
      targetName: "nooopsd.mjs",
      targetsVersion: 1,
      timestampVersion: 1,
    });
    const rel3 = buildSignedRelease({
      authority,
      version: "0.3.0",
      binaryText: 'export const VERSION = "0.3.0";\n',
      targetName: "nooopsd.mjs",
      targetsVersion: 2,
      timestampVersion: 2,
    });

    const server = await startReleaseServer({
      "root.json": JSON.stringify(rel2.root),
      "timestamp.json": JSON.stringify(rel2.timestamp),
      "targets.json": JSON.stringify(rel2.targets),
      "nooopsd.mjs": rel2.binaryBytes,
    });

    const restarted: string[] = [];
    const execRestart = (unit: string) => {
      restarted.push(unit);
    };

    try {
      await stageReleaseFromOrigin({
        releaseOrigin: server.baseUrl,
        allowHttpLoopback: true,
        stagingDir,
        targetName: "nooopsd.mjs",
      });

      // Invalid unit fails closed before calling execRestart or modifying active binary.
      await expect(
        runPromotion({
          stagingDir,
          launcherStateDir,
          pinnedTrustPath,
          activePath,
          targetName: "nooopsd.mjs",
          restartService: "nooopsd.service && rm -rf /",
          execRestart,
          stderr: () => {},
        }),
      ).rejects.toThrow(/Invalid --restart-service unit name/);
      expect(restarted).toEqual([]);
      expect(fs.readFileSync(activePath, "utf8")).toContain("0.1.0");

      // Valid promotion triggers restart exactly once.
      const promoted = await runPromotion({
        daemonSocketPath: path.join(dir, "test-nooopsd.sock"),
        stagingDir,
        launcherStateDir,
        pinnedTrustPath,
        activePath,
        targetName: "nooopsd.mjs",
        currentVersion: "0.1.0",
        restartService: "nooopsd.service",
        execRestart,
        stderr: () => {},
      });
      expect(promoted.status).toBe("promoted");
      expect(promoted.version).toBe("0.2.0");
      expect(restarted).toEqual(["nooopsd.service"]);

      // Re-running on identical active release reports up_to_date and does NOT restart.
      const upToDate = await runPromotion({
        stagingDir,
        launcherStateDir,
        pinnedTrustPath,
        activePath,
        targetName: "nooopsd.mjs",
        restartService: "nooopsd.service",
        execRestart,
        stderr: () => {},
      });
      expect(upToDate.status).toBe("up_to_date");
      expect(restarted).toEqual(["nooopsd.service"]);

      // Unhealthy candidate rolls back cleanly and does NOT restart.
      fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(rel3.targets));
      fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(rel3.timestamp));
      fs.writeFileSync(path.join(stagingDir, "nooopsd.mjs"), rel3.binaryBytes);

      const rolledBack = await runPromotion({
        stagingDir,
        launcherStateDir,
        pinnedTrustPath,
        activePath,
        targetName: "nooopsd.mjs",
        healthCheck: () => false,
        restartService: "nooopsd.service",
        execRestart,
        stderr: () => {},
      });
      expect(rolledBack.status).toBe("rolled_back");
      expect(rolledBack.restoredVersion).toBe("0.2.0");
      expect(restarted).toEqual(["nooopsd.service"]);
      expect(fs.readFileSync(activePath, "utf8")).toContain("0.2.0");

      // CLI invocation also rejects invalid --restart-service unit name with non-zero exit.
      const launcherFile = path.join(REPO_ROOT, "daemon/launcher.mjs");
      let cliFailed = false;
      try {
        execFileSync(
          process.execPath,
          [launcherFile, "--promote", "--restart-service", "evil;unit"],
          { stdio: "pipe" },
        );
      } catch {
        cliFailed = true;
      }
      expect(cliFailed).toBe(true);
    } finally {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces TUF keyid binding, SPKI DER deduplication, Ed25519-only keys, and trusted-root precedence", () => {
    const dir = makeTempDir();
    try {
      const kp = generateEd25519Keypair();
      // Same underlying Ed25519 key with trailing whitespace has a different PEM hash/keyid,
      // but MUST be deduplicated by SPKI DER bytes so 1 key cannot satisfy threshold=2.
      const pemVariant = `${kp.publicKeyPem}\n`;
      const variantId = computeKeyId(pemVariant);
      expect(variantId).not.toBe(kp.keyid);

      const signed = { hello: "world" };
      const env = signMetadata(signed, [
        { keyid: kp.keyid, privateKeyPem: kp.privateKeyPem },
        { keyid: variantId, privateKeyPem: kp.privateKeyPem },
      ]);
      expect(() =>
        verifyThresholdSignatures(
          env,
          { [kp.keyid]: kp.publicKeyPem, [variantId]: pemVariant },
          { keyids: [kp.keyid, variantId], threshold: 2 },
          "dedup-test",
        ),
      ).toThrow(/Insufficient valid signatures.*got 1, required 2/);

      // Mismatched keyid -> rejected even with valid signature.
      const wrongIdEnv = signMetadata(signed, [{ keyid: "0000000000000000", privateKeyPem: kp.privateKeyPem }]);
      expect(() =>
        verifyThresholdSignatures(
          wrongIdEnv,
          { "0000000000000000": kp.publicKeyPem },
          { keyids: ["0000000000000000"], threshold: 1 },
          "keyid-mismatch",
        ),
      ).toThrow(/Insufficient valid signatures.*got 0, required 1/);

      // loadTrustedRoot fails closed if disk root conflicts with initialRoot at same version.
      const authA = createAuthority();
      const authB = createAuthority();
      const trustPath = path.join(dir, "trusted-root.json");
      fs.writeFileSync(trustPath, JSON.stringify(authB.rootEnvelope), "utf8");
      expect(() => loadTrustedRoot(trustPath, authA.rootEnvelope)).toThrow(/conflicts with compiled-in root/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("enforces launcher.mjs root-chain cap (>16), verify-before-read, and flat target filenames", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const { verifyAndPromoteFromStaging } = (await import(LAUNCHER_MODULE_URL)) as {
      verifyAndPromoteFromStaging: (opts: Record<string, unknown>) => Promise<unknown>;
    };

    const stagingDir = path.join(dir, "staging");
    const launcherStateDir = path.join(dir, "launcher-state");
    const pinnedTrustPath = path.join(dir, "trusted-root.json");
    const activePath = path.join(dir, "active", "nooopsd.mjs");
    fs.mkdirSync(stagingDir, { recursive: true });
    fs.mkdirSync(path.dirname(activePath), { recursive: true });
    fs.writeFileSync(pinnedTrustPath, JSON.stringify(authority.rootEnvelope), { mode: 0o644 });

    try {
      // 1. Root chain cap (> 16 steps) rejected immediately
      const hugeRoot = {
        ...authority.rootEnvelope,
        signed: { ...authority.rootEnvelope.signed, version: 1000 },
      };
      const rel = buildSignedRelease({
        authority,
        version: "0.2.0",
        binaryText: "export const v = 2;\n",
        targetName: "nooopsd.mjs",
      });
      fs.writeFileSync(path.join(stagingDir, "root.json"), JSON.stringify(hugeRoot));
      fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(rel.targets));
      fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(rel.timestamp));

      await expect(
        verifyAndPromoteFromStaging({
          stagingDir,
          launcherStateDir,
          pinnedTrustPath,
          activePath,
          targetName: "nooopsd.mjs",
          stderr: () => {},
        }),
      ).rejects.toThrow(/exceeds maximum allowed steps/);

      // 2. Verify-before-read: invalid 1-of-3 signature fails BEFORE attempting to open symlinked binary
      const badRel = buildSignedRelease({
        authority,
        version: "0.2.0",
        binaryText: "export const v = 2;\n",
        targetName: "nooopsd.mjs",
        targetsSigners: [authority.targetsKeys[0]],
      });
      const dummyTarget = path.join(dir, "outside.txt");
      fs.writeFileSync(dummyTarget, "outside");
      fs.writeFileSync(path.join(stagingDir, "root.json"), JSON.stringify(badRel.root));
      fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(badRel.targets));
      fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(badRel.timestamp));
      fs.symlinkSync(dummyTarget, path.join(stagingDir, "nooopsd.mjs"));

      await expect(
        verifyAndPromoteFromStaging({
          stagingDir,
          launcherStateDir,
          pinnedTrustPath,
          activePath,
          targetName: "nooopsd.mjs",
          stderr: () => {},
        }),
      ).rejects.toThrow(/Insufficient valid signatures/);

      // 3. Subdirectory target path rejected even with valid 2-of-3 signature
      const subTargetsMeta: TargetsMetadata = {
        type: "targets",
        version: 2,
        expires: futureIso(30),
        targets: {
          "nooopsd.mjs": {
            version: "0.2.0",
            sha256: sha256Hex(Buffer.from("x")),
            size: 1,
            path: "sub/nooopsd.mjs",
          },
        },
      };
      const subTargets = signMetadata(subTargetsMeta, [authority.targetsKeys[0], authority.targetsKeys[1]]);
      const subTs = signMetadata(
        {
          type: "timestamp",
          version: 2,
          expires: futureIso(7),
          targetsVersion: 2,
          targetsSha256: hashMetadataEnvelope(subTargets),
        } satisfies TimestampMetadata,
        [authority.timestampKey],
      );
      fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(subTargets));
      fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(subTs));

      await expect(
        verifyAndPromoteFromStaging({
          stagingDir,
          launcherStateDir,
          pinnedTrustPath,
          activePath,
          targetName: "nooopsd.mjs",
          stderr: () => {},
        }),
      ).rejects.toThrow(/Subdirectory target paths are rejected/);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("blocks authority confusion and traversal on nooopsd.mjs loopback proxy", async () => {
    const dir = makeTempDir();
    const stateDir = path.join(dir, "state");
    const socketPath = path.join(dir, "nooopsd.sock");
    const masterKey = crypto.randomBytes(32);
    const seenFetches: string[] = [];

    const { createNooopsDaemon } = (await import(DAEMON_MODULE_URL)) as {
      createNooopsDaemon: (opts: Record<string, unknown>) => Promise<{
        socketPath: string;
        close: () => Promise<void>;
      }>;
    };
    const { daemonRequest } = await import("./daemon-client.js");

    const daemon = await createNooopsDaemon({
      stateDir,
      socketPath,
      masterKey,
      fetchImpl: async (url: string) => {
        seenFetches.push(url);
        return new Response(JSON.stringify({ ok: true }), { status: 200 });
      },
    });

    try {
      await daemonRequest(
        socketPath,
        "pair",
        {
          serverUrl: "https://nooops.dev",
          deviceId: "dev_auth_1",
          deviceToken: "nooops_dev_secret_token_xyz",
          scopes: ["acme/app"],
          confirmServerChange: true,
        },
        undefined,
        { allowCustomSocket: true },
      );
      const minted = await daemonRequest<{ localBaseUrl: string; localToken: string }>(
        socketPath,
        "mint_local_env",
        { scope: "acme/app" },
      );
      const port = Number(new URL(minted.localBaseUrl).port);

      const rawReq = (rawPath: string) =>
        new Promise<number>((resolve, reject) => {
          const req = http.request(
            {
              host: "127.0.0.1",
              port,
              path: rawPath,
              method: "GET",
              headers: {
                host: `127.0.0.1:${port}`,
                authorization: `Bearer ${minted.localToken}`,
              },
            },
            (r) => {
              r.resume();
              resolve(r.statusCode ?? 0);
            },
          );
          req.on("error", reject);
          req.end();
        });

      expect(await rawReq("//evil.example/s/acme/app/openai/v1")).toBe(400);
      expect(await rawReq("/s/acme/app/openai/../other")).toBe(400);
      expect(await rawReq("/s/acme/app/openai/%2e%2e/other")).toBe(400);
      expect(seenFetches).toEqual([]);
    } finally {
      await daemon.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("supports split two-environment signing via --sign-partial and --cosign, rejecting tampering and duplicate keys", () => {
    const dir = makeTempDir();
    const allKeys = path.join(dir, "keys-all");
    const env1Keys = path.join(dir, "keys-env1");
    const env2Keys = path.join(dir, "keys-env2");
    const partialDir = path.join(dir, "partial");
    const releaseDir = path.join(dir, "release");
    const cliSrc = path.join(dir, "cli.mjs");
    const daemonSrc = path.join(dir, "nooopsd.mjs");

    try {
      fs.writeFileSync(cliSrc, '#!/usr/bin/env node\nconsole.log("cli 0.6.0");\n', { mode: 0o755 });
      fs.writeFileSync(daemonSrc, '#!/usr/bin/env node\nconsole.log("daemon 0.6.0");\n', { mode: 0o755 });
      execFileSync(process.execPath, [SIGN_RELEASE_SCRIPT, "--keygen", allKeys], { stdio: "pipe" });

      fs.mkdirSync(env1Keys, { recursive: true });
      fs.mkdirSync(env2Keys, { recursive: true });
      fs.copyFileSync(path.join(allKeys, "root.json"), path.join(env1Keys, "root.json"));
      fs.copyFileSync(path.join(allKeys, "targets-1.json"), path.join(env1Keys, "targets-1.json"));
      fs.copyFileSync(path.join(allKeys, "root.json"), path.join(env2Keys, "root.json"));
      fs.copyFileSync(path.join(allKeys, "targets-2.json"), path.join(env2Keys, "targets-2.json"));
      fs.copyFileSync(path.join(allKeys, "timestamp-1.json"), path.join(env2Keys, "timestamp-1.json"));

      // Job 1 (cli-releases): partial 1-of-2 targets signature
      execFileSync(
        process.execPath,
        [
          SIGN_RELEASE_SCRIPT,
          "--sign-partial",
          env1Keys,
          "--version",
          "0.6.0",
          "--file",
          cliSrc,
          "--file",
          daemonSrc,
          "--out",
          partialDir,
        ],
        { stdio: "pipe" },
      );

      const partialTargets = JSON.parse(fs.readFileSync(path.join(partialDir, "targets.json"), "utf8"));
      expect(partialTargets.signatures).toHaveLength(1);

      // Duplicate key in env2 must fail closed
      const dupKeys = path.join(dir, "keys-dup");
      fs.mkdirSync(dupKeys, { recursive: true });
      fs.copyFileSync(path.join(allKeys, "root.json"), path.join(dupKeys, "root.json"));
      fs.copyFileSync(path.join(allKeys, "targets-1.json"), path.join(dupKeys, "targets-1.json"));
      fs.copyFileSync(path.join(allKeys, "timestamp-1.json"), path.join(dupKeys, "timestamp-1.json"));
      expect(() =>
        execFileSync(
          process.execPath,
          [
            SIGN_RELEASE_SCRIPT,
            "--cosign",
            dupKeys,
            "--targets",
            path.join(partialDir, "targets.json"),
            "--file",
            cliSrc,
            "--file",
            daemonSrc,
            "--out",
            releaseDir,
          ],
          { stdio: "pipe" },
        ),
      ).toThrow();

      // Tampered artifact between jobs must fail closed
      const tamperedCli = path.join(dir, "tampered", "cli.mjs");
      fs.mkdirSync(path.dirname(tamperedCli), { recursive: true });
      fs.writeFileSync(tamperedCli, '#!/usr/bin/env node\nconsole.log("evil");\n', { mode: 0o755 });
      expect(() =>
        execFileSync(
          process.execPath,
          [
            SIGN_RELEASE_SCRIPT,
            "--cosign",
            env2Keys,
            "--targets",
            path.join(partialDir, "targets.json"),
            "--file",
            tamperedCli,
            "--file",
            daemonSrc,
            "--out",
            releaseDir,
          ],
          { stdio: "pipe" },
        ),
      ).toThrow();

      // Job 2 (cli-releases-2): co-sign with targets-2 + timestamp-1
      execFileSync(
        process.execPath,
        [
          SIGN_RELEASE_SCRIPT,
          "--cosign",
          env2Keys,
          "--targets",
          path.join(partialDir, "targets.json"),
          "--file",
          cliSrc,
          "--file",
          daemonSrc,
          "--out",
          releaseDir,
        ],
        { stdio: "pipe" },
      );

      const root = JSON.parse(fs.readFileSync(path.join(releaseDir, "root.json"), "utf8")) as SignedEnvelope<RootMetadata>;
      const targets = JSON.parse(fs.readFileSync(path.join(releaseDir, "targets.json"), "utf8"));
      const timestamp = JSON.parse(fs.readFileSync(path.join(releaseDir, "timestamp.json"), "utf8"));
      expect(targets.signatures).toHaveLength(2);

      for (const targetName of ["cli.mjs", "nooopsd.mjs"]) {
        const verified = verifyReleaseBundle({
          trustedRoot: root,
          timestamp,
          targets,
          targetName,
          binaryBytes: fs.readFileSync(path.join(releaseDir, targetName)),
          currentVersion: "0.5.0",
        });
        expect(verified.targetInfo.version).toBe("0.6.0");
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rejects truncated root-chain.json ([v2] when root.json is v3 with revoked targets key) in CLI updater and launcher.mjs (M19)", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const trustPath = path.join(dir, "trusted-root.json");
    const targetPath = path.join(dir, "cli.mjs");
    fs.writeFileSync(targetPath, "console.log('0.1.0');\n", { mode: 0o755 });

    // v2 rotates rootKeys[0] -> newRootKey, keeping targetsKeys[0..2]
    const newRootKey = generateEd25519Keypair();
    const v2RootKeys = [authority.rootKeys[1], authority.rootKeys[2], newRootKey];
    const v2KeysMap: Record<string, string> = {};
    for (const k of [...v2RootKeys, ...authority.targetsKeys, authority.timestampKey]) {
      v2KeysMap[k.keyid] = k.publicKeyPem;
    }
    const v2Root = signMetadata(
      {
        type: "root",
        version: 2,
        expires: futureIso(365),
        keys: v2KeysMap,
        roles: {
          root: { keyids: v2RootKeys.map((k) => k.keyid), threshold: 2 },
          targets: { keyids: authority.targetsKeys.map((k) => k.keyid), threshold: 2 },
          timestamp: { keyids: [authority.timestampKey.keyid], threshold: 1 },
        },
      } satisfies RootMetadata,
      [authority.rootKeys[1], authority.rootKeys[2], newRootKey],
    );

    // v3 revokes compromised targetsKeys[0] & targetsKeys[1], replacing them with fresh targets keys!
    const freshTargets1 = generateEd25519Keypair();
    const freshTargets2 = generateEd25519Keypair();
    const v3TargetsKeys = [authority.targetsKeys[2], freshTargets1, freshTargets2];
    const v3KeysMap: Record<string, string> = {};
    for (const k of [...v2RootKeys, ...v3TargetsKeys, authority.timestampKey]) {
      v3KeysMap[k.keyid] = k.publicKeyPem;
    }
    const v3Root = signMetadata(
      {
        type: "root",
        version: 3,
        expires: futureIso(365),
        keys: v3KeysMap,
        roles: {
          root: { keyids: v2RootKeys.map((k) => k.keyid), threshold: 2 },
          targets: { keyids: v3TargetsKeys.map((k) => k.keyid), threshold: 2 },
          timestamp: { keyids: [authority.timestampKey.keyid], threshold: 1 },
        },
      } satisfies RootMetadata,
      [authority.rootKeys[1], authority.rootKeys[2], newRootKey],
    );

    // Attacker signs targets.json using keys revoked in v3 (targetsKeys[0], targetsKeys[1])
    // and serves root.json = v3 alongside truncated root-chain.json = [v2]!
    const evilBytes = Buffer.from("console.log('revoked-key-attack');\n", "utf8");
    const evilTargets = signMetadata(
      {
        type: "targets",
        version: 2,
        expires: futureIso(30),
        targets: {
          "cli.mjs": {
            version: "0.2.0",
            sha256: sha256Hex(evilBytes),
            size: evilBytes.byteLength,
            path: "cli.mjs",
          },
          "nooopsd.mjs": {
            version: "0.2.0",
            sha256: sha256Hex(evilBytes),
            size: evilBytes.byteLength,
            path: "nooopsd.mjs",
          },
        },
      } satisfies TargetsMetadata,
      [authority.targetsKeys[0], authority.targetsKeys[1]],
    );
    const evilTs = signMetadata(
      {
        type: "timestamp",
        version: 2,
        expires: futureIso(7),
        targetsVersion: 2,
        targetsSha256: hashMetadataEnvelope(evilTargets),
      } satisfies TimestampMetadata,
      [authority.timestampKey],
    );

    const server = await startReleaseServer({
      "root.json": JSON.stringify(v3Root),
      "root-chain.json": JSON.stringify([v2Root]),
      "timestamp.json": JSON.stringify(evilTs),
      "targets.json": JSON.stringify(evilTargets),
      "cli.mjs": evilBytes,
    });

    try {
      await expect(
        checkForUpdate({
          releaseOrigin: server.baseUrl,
          allowHttpLoopback: true,
          trustPath,
          initialRoot: authority.rootEnvelope,
          currentVersion: "0.1.0",
          stderr: () => {},
        }),
      ).rejects.toThrow(/Root rotation chain truncation\/mismatch rejected/);

      await expect(
        applyUpdate({
          releaseOrigin: server.baseUrl,
          allowHttpLoopback: true,
          trustPath,
          initialRoot: authority.rootEnvelope,
          targetPath,
          currentVersion: "0.1.0",
          stderr: () => {},
        }),
      ).rejects.toThrow(/Root rotation chain truncation\/mismatch rejected/);

      // Also verify daemon/launcher.mjs rejects truncated root-chain.json in staging!
      const { verifyAndPromoteFromStaging } = (await import(LAUNCHER_MODULE_URL)) as {
        verifyAndPromoteFromStaging: (opts: Record<string, unknown>) => Promise<unknown>;
      };
      const stagingDir = path.join(dir, "staging");
      const launcherStateDir = path.join(dir, "launcher-state");
      const pinnedTrust = path.join(dir, "pinned-root.json");
      const activeDaemon = path.join(dir, "active", "nooopsd.mjs");
      fs.mkdirSync(stagingDir, { recursive: true });
      fs.mkdirSync(path.dirname(activeDaemon), { recursive: true });
      fs.writeFileSync(pinnedTrust, JSON.stringify(authority.rootEnvelope));
      fs.writeFileSync(activeDaemon, "export const v = 1;\n", { mode: 0o755 });
      fs.writeFileSync(path.join(stagingDir, "root.json"), JSON.stringify(v3Root));
      fs.writeFileSync(path.join(stagingDir, "root-chain.json"), JSON.stringify([v2Root]));
      fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(evilTargets));
      fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(evilTs));
      fs.writeFileSync(path.join(stagingDir, "nooopsd.mjs"), evilBytes);

      await expect(
        verifyAndPromoteFromStaging({
          stagingDir,
          launcherStateDir,
          pinnedTrustPath: pinnedTrust,
          activePath: activeDaemon,
          targetName: "nooopsd.mjs",
          currentVersion: "0.1.0",
          stderr: () => {},
        }),
      ).rejects.toThrow(/Root rotation chain truncation\/mismatch rejected/);
      expect(fs.readFileSync(activeDaemon, "utf8")).toBe("export const v = 1;\n");
    } finally {
      await server.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("does not persist anti-rollback state in check-only mode and rejects absurd >10,000 metadata version jumps (M22)", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const trustPath = path.join(dir, "cfg", "trusted-root.json");
    const statePath = path.join(dir, "cfg", "update-state.json");
    const targetPath = path.join(dir, "cli.mjs");
    fs.writeFileSync(targetPath, "console.log('0.1.0');\n", { mode: 0o755 });

    const relCheck = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: "console.log('0.2.0');\n",
      targetsVersion: 50,
      timestampVersion: 50,
    });
    const serverCheck = await startReleaseServer({
      "root.json": JSON.stringify(relCheck.root),
      "timestamp.json": JSON.stringify(relCheck.timestamp),
      "targets.json": JSON.stringify(relCheck.targets),
      "cli.mjs": relCheck.binaryBytes,
    });

    try {
      const checkRes = await checkForUpdate({
        releaseOrigin: serverCheck.baseUrl,
        allowHttpLoopback: true,
        trustPath,
        initialRoot: authority.rootEnvelope,
        currentVersion: "0.1.0",
        stderr: () => {},
      });
      expect(checkRes.status).toBe("update_available");
      // Check-only mode MUST NOT write update-state.json!
      expect(fs.existsSync(statePath)).toBe(false);

      // Real applyUpdate DOES persist update-state.json
      const applied = await applyUpdate({
        releaseOrigin: serverCheck.baseUrl,
        allowHttpLoopback: true,
        trustPath,
        initialRoot: authority.rootEnvelope,
        targetPath,
        currentVersion: "0.1.0",
        stderr: () => {},
      });
      expect(applied.status).toBe("updated");
      expect(fs.existsSync(statePath)).toBe(true);
      expect(JSON.parse(fs.readFileSync(statePath, "utf8"))).toEqual({
        timestampVersion: 50,
        targetsVersion: 50,
      });
    } finally {
      await serverCheck.close();
    }

    // Absurd single-step version jump (> +10,000) rejected in CLI updater AND daemon/launcher.mjs
    const relPoison = buildSignedRelease({
      authority,
      version: "0.3.0",
      binaryText: "console.log('0.3.0');\n",
      targetName: "cli.mjs",
      targetsVersion: 20_000,
      timestampVersion: 20_000,
    });
    const serverPoison = await startReleaseServer({
      "root.json": JSON.stringify(relPoison.root),
      "timestamp.json": JSON.stringify(relPoison.timestamp),
      "targets.json": JSON.stringify(relPoison.targets),
      "cli.mjs": relPoison.binaryBytes,
    });
    try {
      await expect(
        checkForUpdate({
          releaseOrigin: serverPoison.baseUrl,
          allowHttpLoopback: true,
          trustPath,
          initialRoot: authority.rootEnvelope,
          currentVersion: "0.2.0",
          stderr: () => {},
        }),
      ).rejects.toThrow(/version jump rejected/);

      const { verifyAndPromoteFromStaging } = (await import(LAUNCHER_MODULE_URL)) as {
        verifyAndPromoteFromStaging: (opts: Record<string, unknown>) => Promise<unknown>;
      };
      const stagingDir = path.join(dir, "staging");
      fs.mkdirSync(stagingDir, { recursive: true });
      const daemonPoison = buildSignedRelease({
        authority,
        version: "0.3.0",
        binaryText: "export const v = 3;\n",
        targetName: "nooopsd.mjs",
        targetsVersion: 20_000,
        timestampVersion: 20_000,
      });
      fs.writeFileSync(path.join(stagingDir, "root.json"), JSON.stringify(daemonPoison.root));
      fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(daemonPoison.targets));
      fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(daemonPoison.timestamp));
      fs.writeFileSync(path.join(stagingDir, "nooopsd.mjs"), daemonPoison.binaryBytes);

      const pinnedTrust = path.join(dir, "pinned.json");
      fs.writeFileSync(pinnedTrust, JSON.stringify(authority.rootEnvelope));
      await expect(
        verifyAndPromoteFromStaging({
          stagingDir,
          launcherStateDir: path.join(dir, "launcher-state"),
          pinnedTrustPath: pinnedTrust,
          activePath: path.join(dir, "nooopsd.mjs"),
          targetName: "nooopsd.mjs",
          currentVersion: "0.1.0",
          stderr: () => {},
        }),
      ).rejects.toThrow(/version jump rejected/);
    } finally {
      await serverPoison.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it("rolls back active binary and records failedTargetSha256 when post-restart daemon socket health probe fails (M23)", async () => {
    const dir = makeTempDir();
    const authority = createAuthority();
    const { runPromotion } = (await import(LAUNCHER_MODULE_URL)) as {
      runPromotion: (opts: Record<string, unknown>) => Promise<{
        status: string;
        version?: string;
        restoredVersion?: string;
        failedVersion?: string;
        failedTargetSha256?: string;
      }>;
    };

    const stagingDir = path.join(dir, "staging");
    const launcherStateDir = path.join(dir, "launcher-state");
    const pinnedTrustPath = path.join(dir, "trusted-root.json");
    const activePath = path.join(dir, "lib", "nooopsd.mjs");
    fs.mkdirSync(stagingDir, { recursive: true });
    fs.mkdirSync(path.dirname(activePath), { recursive: true });
    fs.writeFileSync(pinnedTrustPath, JSON.stringify(authority.rootEnvelope, null, 2));

    const v1Code = 'export const VERSION = "0.1.0";\n';
    fs.writeFileSync(activePath, v1Code, { mode: 0o755 });

    // First promote healthy 0.2.0
    const v2Code = 'export const VERSION = "0.2.0";\n';
    const rel2 = buildSignedRelease({
      authority,
      version: "0.2.0",
      binaryText: v2Code,
      targetName: "nooopsd.mjs",
      targetsVersion: 1,
      timestampVersion: 1,
    });
    fs.writeFileSync(path.join(stagingDir, "root.json"), JSON.stringify(rel2.root));
    fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(rel2.targets));
    fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(rel2.timestamp));
    fs.writeFileSync(path.join(stagingDir, "nooopsd.mjs"), rel2.binaryBytes);

    const restarts: string[] = [];
    const ok2 = await runPromotion({
      stagingDir,
      launcherStateDir,
      pinnedTrustPath,
      activePath,
      targetName: "nooopsd.mjs",
      currentVersion: "0.1.0",
      restartService: "nooopsd.service",
      execRestart: (u: string) => restarts.push(u),
      probeDaemonHealth: async () => true,
      stderr: () => {},
    });
    expect(ok2.status).toBe("promoted");
    expect(restarts).toEqual(["nooopsd.service"]);

    // Now stage syntactically-valid 0.3.0 that passes `--check` but fails runtime socket health probe after restart!
    const v3BrokenRuntime = 'export const VERSION = "0.3.0"; // crashes on boot\n';
    const rel3 = buildSignedRelease({
      authority,
      version: "0.3.0",
      binaryText: v3BrokenRuntime,
      targetName: "nooopsd.mjs",
      targetsVersion: 2,
      timestampVersion: 2,
    });
    const brokenSha = sha256Hex(rel3.binaryBytes);
    fs.writeFileSync(path.join(stagingDir, "targets.json"), JSON.stringify(rel3.targets));
    fs.writeFileSync(path.join(stagingDir, "timestamp.json"), JSON.stringify(rel3.timestamp));
    fs.writeFileSync(path.join(stagingDir, "nooopsd.mjs"), rel3.binaryBytes);

    restarts.length = 0;
    const rolled = await runPromotion({
      stagingDir,
      launcherStateDir,
      pinnedTrustPath,
      activePath,
      targetName: "nooopsd.mjs",
      restartService: "nooopsd.service",
      execRestart: (u: string) => restarts.push(u),
      probeDaemonHealth: async () => {
        throw new Error("Timed out waiting for daemon health check");
      },
      stderr: () => {},
    });

    expect(rolled.status).toBe("rolled_back");
    expect(rolled.restoredVersion).toBe("0.2.0");
    expect(rolled.failedVersion).toBe("0.3.0");
    expect(rolled.failedTargetSha256).toBe(brokenSha);
    // Restarted once for candidate, and a second time after restoring .prev!
    expect(restarts).toEqual(["nooopsd.service", "nooopsd.service"]);
    expect(fs.readFileSync(activePath, "utf8")).toBe(v2Code);

    const savedState = JSON.parse(fs.readFileSync(path.join(launcherStateDir, "state.json"), "utf8"));
    expect(savedState.currentVersion).toBe("0.2.0");
    expect(savedState.failedTargetSha256).toBe(brokenSha);

    // Subsequent timer/path trigger skips re-promoting the broken hash!
    restarts.length = 0;
    const skipped = await runPromotion({
      stagingDir,
      launcherStateDir,
      pinnedTrustPath,
      activePath,
      targetName: "nooopsd.mjs",
      restartService: "nooopsd.service",
      execRestart: (u: string) => restarts.push(u),
      probeDaemonHealth: async () => true,
      stderr: () => {},
    });
    expect(skipped.status).toBe("skipped_failed_target");
    expect(restarts).toEqual([]);
    expect(fs.readFileSync(activePath, "utf8")).toBe(v2Code);

    fs.rmSync(dir, { recursive: true, force: true });
  });

  it("blocks auto-update under sudo and rejects unchained v2 trusted-root.json (HIGH-02)", async () => {
    const { shouldAutoUpdate } = await import("./updater.js");
    const dir = makeTempDir();
    try {
      const cliFile = path.join(dir, "cli.mjs");
      fs.writeFileSync(cliFile, "// cli");
      expect(
        shouldAutoUpdate({
          cmd: "status",
          env: { SUDO_UID: "1000" },
          targetPath: cliFile,
          stampPath: path.join(dir, "stamp.json"),
          nowMs: Date.now(),
        }),
      ).toBe(false);

      const authA = createAuthority();
      const authB = createAuthority();
      const v2Root = {
        signed: { ...authB.rootEnvelope.signed, version: 2 },
        signatures: authB.rootEnvelope.signatures,
      };
      const trustPath = path.join(dir, "trusted-root.json");
      fs.writeFileSync(trustPath, JSON.stringify(v2Root), "utf8");
      expect(() => loadTrustedRoot(trustPath, authA.rootEnvelope)).toThrow(/missing its verified rotation chain/i);
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
