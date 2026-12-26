import { spawnSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";
import app from "./index.js";
import {
  INLINE_TUF_VERIFIER_JS,
  PINNED_TUF_ROOT,
  installPs1Script,
  installShScript,
  normalizeOrigin,
} from "./install-scripts.js";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..", "..");
const PUBLIC_DIR = path.join(REPO_ROOT, "ui", "public");

const REQUIRED_KEYIDS = [
  "ee6c2c62a143c51f",
  "cbcdb9a89e2e40e7",
  "876e2f6cee8fcd92",
  "d00326381980b990",
  "18f2d2b3acccbbcb",
  "c492fc34b24ce3eb",
  "929cfc99e8504559",
];

function canonicalJson(value: unknown): string {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new Error("Non-finite number");
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",")}]`;
  }
  if (typeof value === "object") {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj).sort();
    const parts: string[] = [];
    for (const key of keys) {
      if (obj[key] === undefined) continue;
      parts.push(`${JSON.stringify(key)}:${canonicalJson(obj[key])}`);
    }
    return `{${parts.join(",")}}`;
  }
  throw new Error(`Unsupported type: ${typeof value}`);
}

function sha256Hex(data: Buffer | string): string {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function genEd25519Keypair() {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const publicKeyPem = publicKey.export({ type: "spki", format: "pem" }).toString();
  const keyid = sha256Hex(publicKeyPem).slice(0, 16);
  return { keyid, publicKeyPem, privateKey };
}

function signEnvelope<T extends Record<string, unknown>>(
  signed: T,
  signers: Array<{ keyid: string; privateKey: crypto.KeyObject }>,
) {
  const payload = Buffer.from(canonicalJson(signed), "utf8");
  const signatures = signers.map((signer) => ({
    keyid: signer.keyid,
    sig: crypto.sign(null, payload, signer.privateKey).toString("base64"),
  }));
  return { signed, signatures };
}

function makeTempDir(): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), "nooops-install-test-"));
}

function runVerifier(
  tempDir: string,
  files: {
    root: unknown;
    timestamp: unknown;
    targets: unknown;
    artifact: Buffer;
    verifierSource?: string;
    targetName?: string;
  },
) {
  const verifyPath = path.join(tempDir, "verify.mjs");
  const rootPath = path.join(tempDir, "root.json");
  const timestampPath = path.join(tempDir, "timestamp.json");
  const targetsPath = path.join(tempDir, "targets.json");
  const artifactPath = path.join(tempDir, "cli.mjs");

  fs.writeFileSync(verifyPath, files.verifierSource ?? INLINE_TUF_VERIFIER_JS, "utf8");
  fs.writeFileSync(rootPath, JSON.stringify(files.root, null, 2), "utf8");
  fs.writeFileSync(timestampPath, JSON.stringify(files.timestamp, null, 2), "utf8");
  fs.writeFileSync(targetsPath, JSON.stringify(files.targets, null, 2), "utf8");
  fs.writeFileSync(artifactPath, files.artifact);

  return spawnSync(
    process.execPath,
    [verifyPath, rootPath, timestampPath, targetsPath, artifactPath, files.targetName ?? "cli.mjs"],
    { encoding: "utf8" },
  );
}

function createSyntheticBundle(opts?: {
  timestampExpires?: string;
  targetsExpires?: string;
  rootExpires?: string;
  artifactBytes?: Buffer;
}) {
  const rootKeys = [genEd25519Keypair(), genEd25519Keypair(), genEd25519Keypair()];
  const targetsKeys = [genEd25519Keypair(), genEd25519Keypair(), genEd25519Keypair()];
  const timestampKey = genEd25519Keypair();

  const keys: Record<string, string> = {};
  for (const k of [...rootKeys, ...targetsKeys, timestampKey]) {
    keys[k.keyid] = k.publicKeyPem;
  }

  const future = new Date(Date.now() + 7 * 24 * 60 * 60 * 1000).toISOString();
  const root = signEnvelope(
    {
      type: "root",
      version: 1,
      expires: opts?.rootExpires ?? future,
      keys,
      roles: {
        root: { keyids: rootKeys.map((k) => k.keyid), threshold: 2 },
        targets: { keyids: targetsKeys.map((k) => k.keyid), threshold: 2 },
        timestamp: { keyids: [timestampKey.keyid], threshold: 1 },
      },
    },
    rootKeys,
  );

  const artifact = opts?.artifactBytes ?? Buffer.from("#!/usr/bin/env node\nconsole.log('ok');\n", "utf8");
  const targets = signEnvelope(
    {
      type: "targets",
      version: 3,
      expires: opts?.targetsExpires ?? future,
      targets: {
        "cli.mjs": {
          version: "0.1.6",
          sha256: sha256Hex(artifact),
          size: artifact.byteLength,
          path: "cli.mjs",
        },
      },
    },
    targetsKeys.slice(0, 2),
  );

  const targetsSha256 = sha256Hex(Buffer.from(canonicalJson(targets), "utf8"));
  const timestamp = signEnvelope(
    {
      type: "timestamp",
      version: 3,
      expires: opts?.timestampExpires ?? future,
      targetsVersion: 3,
      targetsSha256,
    },
    [timestampKey],
  );

  return { root, timestamp, targets, artifact, targetsKeys, timestampKey };
}

describe("verified install scripts", () => {
  const tempDirs: string[] = [];
  afterEach(() => {
    while (tempDirs.length > 0) {
      fs.rmSync(tempDirs.pop()!, { recursive: true, force: true });
    }
  });

  it("matches ui/public/root.json verbatim", () => {
    const onDiskRoot = JSON.parse(fs.readFileSync(path.join(PUBLIC_DIR, "root.json"), "utf8"));
    expect(PINNED_TUF_ROOT).toEqual(onDiskRoot);
  });

  it("generates POSIX install.sh with pinned keys, fail-closed curl, temp verification, and valid syntax", () => {
    const sh = installShScript("https://nooops.dev");
    for (const keyid of REQUIRED_KEYIDS) {
      expect(sh).toContain(keyid);
    }
    expect(sh).toContain("https://nooops.dev/timestamp.json");
    expect(sh).toContain("https://nooops.dev/targets.json");
    expect(sh).toContain("https://nooops.dev/cli.mjs");
    expect(sh).toContain("--proto '=https'");
    expect(sh).toContain("--max-redirs 0");
    expect(sh).toContain('trap \'rm -rf "$TMP_DIR" ${STAGED_CLI:+"$STAGED_CLI"} ${STAGED_BIN:+"$STAGED_BIN"}\' EXIT INT TERM');
    expect(sh).toContain('mktemp "$SHARE_DIR/.cli.mjs.XXXXXX"');
    expect(sh).toContain('mktemp "$BIN_DIR/.nooops.XXXXXX"');
    expect(sh).not.toContain(".tmp.$$");
    expect(sh).toContain("Node.js 20+ is required");
    expect(sh).toContain("verify.mjs");

    // Verify fetch & verify occur before installing to $SHARE_DIR or $BIN_DIR.
    const verifyIdx = sh.indexOf('node "$TMP_DIR/verify.mjs"');
    const installIdx = sh.indexOf('mv -f "$STAGED_CLI" "$SHARE_DIR/cli.mjs"');
    expect(verifyIdx).toBeGreaterThan(0);
    expect(installIdx).toBeGreaterThan(verifyIdx);

    // Check POSIX sh syntax.
    const check = spawnSync("sh", ["-n"], { input: sh, encoding: "utf8" });
    expect(check.status, check.stderr).toBe(0);
  });

  it("generates PowerShell install.ps1 with pinned keys, redirect rejection, temp cleanup, and verify-before-install", () => {
    const ps1 = installPs1Script("https://nooops.dev");
    for (const keyid of REQUIRED_KEYIDS) {
      expect(ps1).toContain(keyid);
    }
    expect(ps1).toContain("[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12");
    expect(ps1).toContain("$Origin/timestamp.json");
    expect(ps1).toContain("$Origin/targets.json");
    expect(ps1).toContain("$Origin/cli.mjs");
    expect(ps1).toContain("-MaximumRedirection 0");
    expect(ps1).toContain("Node.js 20+ is required");
    expect(ps1).toContain("finally {");
    expect(ps1).toContain("Remove-Item -Recurse -Force $TmpDir");
    expect(ps1).toContain("UTF8Encoding]::new($false)");
    expect(ps1).toContain('$EscapedCliPath = $CliPath -replace "%", "%%"');
    expect(ps1).not.toContain("-Encoding ASCII");

    const verifyIdx = ps1.indexOf("& node $TmpVerify");
    const stageIdx = ps1.indexOf("Copy-Item -Force -Path $TmpCli -Destination $StagedCli");
    const moveIdx = ps1.indexOf("Move-Item -Force -Path $StagedCli -Destination $CliPath");
    expect(verifyIdx).toBeGreaterThan(0);
    expect(stageIdx).toBeGreaterThan(verifyIdx);
    expect(moveIdx).toBeGreaterThan(stageIdx);
  });

  it("extracts exact heredoc root.json and verify.mjs from install.sh and verifies real ui/public bundle", () => {
    const sh = installShScript("https://nooops.dev");
    const rootMatch = sh.match(/<<'NOOOPS_ROOT_EOF'\n([\s\S]*?)\nNOOOPS_ROOT_EOF/);
    const verifyMatch = sh.match(/<<'NOOOPS_VERIFY_EOF'\n([\s\S]*?)\nNOOOPS_VERIFY_EOF/);
    expect(rootMatch).not.toBeNull();
    expect(verifyMatch).not.toBeNull();

    const embeddedRoot = JSON.parse(rootMatch![1]!);
    const embeddedVerifier = verifyMatch![1]!;
    expect(embeddedRoot).toEqual(PINNED_TUF_ROOT);

    const timestamp = JSON.parse(fs.readFileSync(path.join(PUBLIC_DIR, "timestamp.json"), "utf8"));
    const targets = JSON.parse(fs.readFileSync(path.join(PUBLIC_DIR, "targets.json"), "utf8"));
    const cliBytes = fs.readFileSync(path.join(PUBLIC_DIR, "cli.mjs"));

    const tmp = makeTempDir();
    tempDirs.push(tmp);
    const res = runVerifier(tmp, {
      root: embeddedRoot,
      timestamp,
      targets,
      artifact: cliBytes,
      verifierSource: embeddedVerifier,
    });

    const isExpired = Date.parse(timestamp.signed.expires) <= Date.now();
    if (!isExpired) {
      expect(res.status, res.stderr).toBe(0);
      expect(res.stdout).toContain("Verified cli.mjs");
    } else {
      // If the committed snapshot has expired by wall-clock time, verifier must fail closed.
      expect(res.status).not.toBe(0);
      expect(res.stderr).toMatch(/expired/i);
    }
  });

  it("accepts a valid synthetic 2-of-3 TUF bundle", () => {
    const tmp = makeTempDir();
    tempDirs.push(tmp);
    const bundle = createSyntheticBundle();
    const res = runVerifier(tmp, bundle);
    expect(res.status, res.stderr).toBe(0);
    expect(res.stdout).toContain("Verified cli.mjs v0.1.6");
  });

  it("rejects a single tampered byte in cli.mjs", () => {
    const tmp = makeTempDir();
    tempDirs.push(tmp);
    const bundle = createSyntheticBundle();
    const tampered = Buffer.from(bundle.artifact);
    tampered[0] = (tampered[0] ?? 0) ^ 0x01;
    const res = runVerifier(tmp, { ...bundle, artifact: tampered });
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/SHA-256 mismatch/i);
  });

  it("rejects a forged signature in targets.json", () => {
    const tmp = makeTempDir();
    tempDirs.push(tmp);
    const bundle = createSyntheticBundle();
    const forgedTargets = {
      ...bundle.targets,
      signatures: [
        bundle.targets.signatures[0],
        {
          keyid: bundle.targets.signatures[1]!.keyid,
          sig: Buffer.alloc(64, 0xaa).toString("base64"),
        },
      ],
    };
    const res = runVerifier(tmp, { ...bundle, targets: forgedTargets });
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/Insufficient valid signatures for targets/i);
  });

  it("rejects a hash mismatch between timestamp.json and targets.json", () => {
    const tmp = makeTempDir();
    tempDirs.push(tmp);
    const bundle = createSyntheticBundle();
    const mismatchedTimestamp = signEnvelope(
      {
        ...bundle.timestamp.signed,
        targetsSha256: "0".repeat(64),
      },
      [bundle.timestampKey],
    );
    const res = runVerifier(tmp, { ...bundle, timestamp: mismatchedTimestamp });
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/SHA-256 does not match signed timestamp/i);
  });

  describe("install script of a self-hosted server", () => {
    const DAY = 86_400_000;
    const cli = (name: string) => Buffer.from(`console.log(${JSON.stringify(name)});\n`);
    const hasPwsh = spawnSync("pwsh", ["-v"]).status === 0;

    /** Runs the real script. A fake downloader serves the files of both servers from folders. */
    function install(shell: "sh" | "pwsh", opts: { ownAgeDays: number; tamper?: "own" | "official"; offline?: boolean; origin?: string }) {
      const dir = makeTempDir();
      tempDirs.push(dir);
      const origin = opts.origin ?? "https://vault.example.org";
      const current = createSyntheticBundle({ artifactBytes: cli("official") });
      // The same keys sign both releases.
      const ownTargets = signEnvelope(
        { ...current.targets.signed, version: 2, targets: { "cli.mjs": { version: "0.1.5", path: "cli.mjs", size: cli("own").byteLength, sha256: sha256Hex(cli("own")) } } },
        current.targetsKeys.slice(0, 2),
      );
      const ownTimestamp = signEnvelope(
        { type: "timestamp", version: 2, expires: new Date(Date.now() + (7 - opts.ownAgeDays) * DAY).toISOString(), targetsVersion: 2, targetsSha256: sha256Hex(canonicalJson(ownTargets)) },
        [current.timestampKey],
      );
      const put = (host: string, files: Record<string, Buffer | string>) => {
        fs.mkdirSync(path.join(dir, "web", host), { recursive: true });
        for (const [name, body] of Object.entries(files)) fs.writeFileSync(path.join(dir, "web", host, name), body);
      };
      put(new URL(origin).hostname, { "timestamp.json": JSON.stringify(ownTimestamp), "targets.json": JSON.stringify(ownTargets), "cli.mjs": opts.tamper === "own" ? cli("evil") : cli("own") });
      if (!opts.offline && origin !== "https://nooops.dev") {
        put("nooops.dev", { "timestamp.json": JSON.stringify(current.timestamp), "targets.json": JSON.stringify(current.targets), "cli.mjs": opts.tamper === "official" ? cli("evil") : cli("official") });
      }
      const swapRoot = (script: string) => script.replace(JSON.stringify(PINNED_TUF_ROOT, null, 2), () => JSON.stringify(current.root, null, 2));
      const env = { PATH: `${path.join(dir, "bin")}:${process.env.PATH}`, HOME: dir, LOCALAPPDATA: dir, WEB: path.join(dir, "web"), LOG: path.join(dir, "log"), TMPDIR: dir };
      fs.mkdirSync(path.join(dir, "bin"));
      fs.writeFileSync(env.LOG, "");
      let run;
      if (shell === "sh") {
        const fake = '#!/bin/sh\nfor a; do case "$prev" in -o) out=$a ;; esac; case "$a" in https://*) url=$a ;; esac; prev=$a; done\necho "$url" >> "$LOG"\nf="$WEB/${url#https://}"\n[ -f "$f" ] || exit 6\ncp "$f" "$out"; printf 200\n';
        fs.writeFileSync(path.join(dir, "bin", "curl"), fake, { mode: 0o755 });
        run = spawnSync("sh", [], { input: swapRoot(installShScript(origin)), encoding: "utf8", env });
      } else {
        const fake = 'function Invoke-WebRequest { param([switch]$UseBasicParsing, $MaximumRedirection, $Uri, $OutFile)\n Add-Content $env:LOG $Uri\n Copy-Item -ErrorAction Stop ($env:WEB + "/" + $Uri.Substring(8)) $OutFile }\n';
        fs.writeFileSync(path.join(dir, "install.ps1"), fake + swapRoot(installPs1Script(origin)));
        run = spawnSync("pwsh", ["-NoProfile", "-File", path.join(dir, "install.ps1")], { encoding: "utf8", env });
      }
      const file = path.join(dir, ...(shell === "sh" ? [".local", "share", "nooops"] : ["NoOops"]), "cli.mjs");
      return {
        ok: run.status === 0,
        output: run.stdout + run.stderr,
        installed: fs.existsSync(file) ? /"(\w+)"/.exec(fs.readFileSync(file, "utf8"))?.[1] : null,
        askedOfficial: fs.readFileSync(env.LOG, "utf8").includes("https://nooops.dev/"),
      };
    }

    for (const shell of ["sh", "pwsh"] as const) {
      describe.skipIf(shell === "pwsh" && !hasPwsh)(shell, () => {
        it("installs its own copy while that is fresh, without contacting nooops.dev", () => {
          expect(install(shell, { ownAgeDays: 1 })).toMatchObject({ ok: true, installed: "own", askedOfficial: false });
        });

        it("installs the current version from nooops.dev once its own copy is too old", () => {
          const res = install(shell, { ownAgeDays: 30 });
          expect(res, res.output).toMatchObject({ ok: true, installed: "official", askedOfficial: true });
        });

        it("stops when a file was changed, on either server", () => {
          expect(install(shell, { ownAgeDays: 1, tamper: "own" })).toMatchObject({ ok: false, installed: null, askedOfficial: false });
          expect(install(shell, { ownAgeDays: 30, tamper: "official" })).toMatchObject({ ok: false, installed: null });
        });

        it("explains what to do without internet, and changes nothing", () => {
          const res = install(shell, { ownAgeDays: 30, offline: true });
          expect(res).toMatchObject({ ok: false, installed: null });
          expect(res.output).toMatch(/Update this NoOops server/);
        });

        it("has no second source on nooops.dev itself", () => {
          expect(install(shell, { ownAgeDays: 30, origin: "https://nooops.dev" })).toMatchObject({ ok: false, installed: null });
        });
      });
    }
  });

  it("rejects an expired timestamp.json", () => {
    const tmp = makeTempDir();
    tempDirs.push(tmp);
    const past = new Date(Date.now() - 60_000).toISOString();
    const bundle = createSyntheticBundle({ timestampExpires: past });
    const res = runVerifier(tmp, bundle);
    expect(res.status).not.toBe(0);
    expect(res.stderr).toMatch(/timestamp metadata expired/i);
  });

  it("rejects downgraded or non-integer timestamp/targets versions", () => {
    const tmp = makeTempDir();
    tempDirs.push(tmp);
    const bundle = createSyntheticBundle();

    const zeroTimestamp = signEnvelope(
      { ...bundle.timestamp.signed, version: 0 },
      [bundle.timestampKey],
    );
    const resTs = runVerifier(tmp, { ...bundle, timestamp: zeroTimestamp });
    expect(resTs.status).not.toBe(0);
    expect(resTs.stderr).toMatch(/Invalid timestamp version/i);

    const zeroTargets = signEnvelope(
      { ...bundle.targets.signed, version: 0 },
      bundle.targetsKeys.slice(0, 2),
    );
    const tsForZeroTargets = signEnvelope(
      {
        ...bundle.timestamp.signed,
        targetsVersion: 0,
        targetsSha256: sha256Hex(Buffer.from(canonicalJson(zeroTargets), "utf8")),
      },
      [bundle.timestampKey],
    );
    const resTgt = runVerifier(tmp, {
      ...bundle,
      targets: zeroTargets,
      timestamp: tsForZeroTargets,
    });
    expect(resTgt.status).not.toBe(0);
    expect(resTgt.stderr).toMatch(/Invalid or downgraded targets version/i);
  });

  it("falls back safely on invalid/non-http(s) APP_ORIGIN, enforces curl time/size caps, refuses plain HTTP in install.sh unless opted in, and sandboxes SVGs in index.ts", async () => {
    expect(normalizeOrigin("not a valid url")).toBe("https://nooops.dev");
    expect(normalizeOrigin("javascript:alert(1)")).toBe("https://nooops.dev");
    expect(installShScript("javascript:alert(1)")).toContain('ORIGIN="https://nooops.dev"');
    expect(installShScript("not a valid url")).toContain('ORIGIN="https://nooops.dev"');
    expect(installPs1Script("file:///etc/passwd")).toContain("$Origin = 'https://nooops.dev'");
    expect(() => installPs1Script("http://nooops.dev")).toThrow(/Unsupported installer origin protocol/);

    const httpsSh = installShScript("https://nooops.dev");
    expect(httpsSh).toContain("--max-time 60 --max-filesize 16777216");

    // Plain HTTP install.sh must fail closed when executed without NOOOPS_ALLOW_INSECURE_HTTP=1
    const httpSh = installShScript("http://127.0.0.1:8787");
    const syntaxCheck = spawnSync("sh", ["-n"], { input: httpSh, encoding: "utf8" });
    expect(syntaxCheck.status, syntaxCheck.stderr).toBe(0);

    const runDenied = spawnSync("sh", ["-s"], {
      input: httpSh,
      encoding: "utf8",
      env: { PATH: process.env.PATH ?? "/usr/bin:/bin" },
    });
    expect(runDenied.status).not.toBe(0);
    expect(runDenied.stderr).toContain("NOOOPS_ALLOW_INSECURE_HTTP=1");

    // Worker routes never throw 500 on malformed APP_ORIGIN or HTTP install.ps1, and sandbox .svg assets
    const badOriginEnv = { APP_ORIGIN: ":::invalid-origin:::" } as never;
    expect((await app.request("https://nooops.dev/install.sh", {}, badOriginEnv)).status).toBe(200);
    expect((await app.request("https://nooops.dev/install.ps1", {}, badOriginEnv)).status).toBe(200);
    expect((await app.request("http://localhost:8787/install.ps1", {}, { APP_ORIGIN: "http://localhost:8787" } as never)).status).toBe(400);

    const svgEnv = {
      APP_ORIGIN: "https://nooops.dev",
      ASSETS: {
        fetch: async () =>
          new Response('<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>', {
            status: 200,
            headers: { "content-type": "image/svg+xml" },
          }),
      },
    } as never;
    const svgRes = await app.request("https://nooops.dev/icon.svg", {}, svgEnv);
    expect(svgRes.status).toBe(200);
    expect(svgRes.headers.get("content-security-policy")).toBe("sandbox");
    expect(svgRes.headers.get("x-content-type-options")).toBe("nosniff");
  });
});
