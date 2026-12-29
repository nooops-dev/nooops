/**
 * Verified install scripts (install.sh / install.ps1) with pinned TUF root v1
 * metadata and inline Ed25519 + SHA-256 verification before moving cli.mjs
 * into place.
 *
 * The embedded root metadata mirrors ui/public/root.json verbatim.
 */

export interface TufRootRole {
  keyids: string[];
  threshold: number;
}

export interface TufRootMetadata {
  signed: {
    type: "root";
    version: number;
    expires: string;
    keys: Record<string, string>;
    roles: {
      root: TufRootRole;
      targets: TufRootRole;
      timestamp: TufRootRole;
    };
  };
  signatures: Array<{ keyid: string; sig: string }>;
}

export const PINNED_TUF_ROOT: TufRootMetadata = {
  signed: {
    type: "root",
    version: 1,
    expires: "2027-12-15T19:21:20.962Z",
    keys: {
      ee6c2c62a143c51f:
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEARnvMgsZUZ4OS2qqOEMcez5i9Z/fP1YXsUeNpAKZS2xw=\n-----END PUBLIC KEY-----\n",
      cbcdb9a89e2e40e7:
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAFOdkoaN+yjgiMudfHEsHTeM3EBL/L82wcgf5bqR700k=\n-----END PUBLIC KEY-----\n",
      "876e2f6cee8fcd92":
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAIhEwJRexu+xJ61FyQ5G8A7SKrqT4RFFRv5H/jj3fTRM=\n-----END PUBLIC KEY-----\n",
      d00326381980b990:
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAXwPTZSC0SKNFvyfAY+PBJqeMEQMVzV/StqEXPJpVa3A=\n-----END PUBLIC KEY-----\n",
      "18f2d2b3acccbbcb":
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAgqCY1NmwKeKegHgo+riVp6CmdJDoEQrJCozjeGdSx7w=\n-----END PUBLIC KEY-----\n",
      c492fc34b24ce3eb:
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAHW8rBTcRtcqWQzob3pLLMGT3RECBduidbzSrsRNABDg=\n-----END PUBLIC KEY-----\n",
      "929cfc99e8504559":
        "-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAKOUsFYicaL8Z9AJl8g/YQaGfUxdH9YRquUvBN3qdo9U=\n-----END PUBLIC KEY-----\n",
    },
    roles: {
      root: {
        keyids: ["ee6c2c62a143c51f", "cbcdb9a89e2e40e7", "876e2f6cee8fcd92"],
        threshold: 2,
      },
      targets: {
        keyids: ["d00326381980b990", "18f2d2b3acccbbcb", "c492fc34b24ce3eb"],
        threshold: 2,
      },
      timestamp: {
        keyids: ["929cfc99e8504559"],
        threshold: 1,
      },
    },
  },
  signatures: [
    {
      keyid: "ee6c2c62a143c51f",
      sig: "Gc6BKGBM2X2w1oNDZNId1vMBflv/NjPVKiyc12Cd1uD7NS63NEyMhj8J+MASTVCHrqFtQeW1FVnG+AWr9+R3Aw==",
    },
    {
      keyid: "cbcdb9a89e2e40e7",
      sig: "jHs96FwKzGKO0PZghgwDthwvb1KzKX2q8jm+x+Ll8WQB5B0IWPsD+JI5BAY8XiHgss4+Z/n9PxtV+Tqw3HEUDQ==",
    },
    {
      keyid: "876e2f6cee8fcd92",
      sig: "pgPMhiTKV8Bkj0DyaGZRd86ce1/Eblm8NxHpjhqWWnBApqMm6rVLNl9W76UUQVfJKe2g83ybEt6PGcRPD5XfCw==",
    },
  ],
};

export const PINNED_TUF_ROOT_JSON = JSON.stringify(PINNED_TUF_ROOT, null, 2);

/**
 * Self-contained ESM verifier executed by `node` inside install.sh and install.ps1.
 * Mirrors canonicalJson and TUF verification rules from daemon/launcher.mjs.
 *
 * Usage: node verify.mjs <root.json> <timestamp.json> <targets.json> <artifact-path> [target-name]
 */
export const INLINE_TUF_VERIFIER_JS = `import * as crypto from "node:crypto";
import * as fs from "node:fs";

function canonicalJson(value) {
  if (value === null || typeof value === "boolean" || typeof value === "string") {
    return JSON.stringify(value);
  }
  if (typeof value === "number") {
    if (!Number.isFinite(value)) {
      throw new Error("Cannot canonicalize non-finite number.");
    }
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return "[" + value.map((item) => (item === undefined ? "null" : canonicalJson(item))).join(",") + "]";
  }
  if (typeof value === "object") {
    const keys = Object.keys(value).sort();
    const parts = [];
    for (const key of keys) {
      if (value[key] === undefined) continue;
      parts.push(JSON.stringify(key) + ":" + canonicalJson(value[key]));
    }
    return "{" + parts.join(",") + "}";
  }
  throw new Error("Unsupported value type in canonicalJson: " + typeof value);
}

function sha256Hex(data) {
  return crypto.createHash("sha256").update(data).digest("hex");
}

function assertNotExpired(expires, now, label) {
  const expiresMs = Date.parse(expires);
  if (!Number.isFinite(expiresMs)) {
    throw new Error('Invalid expiration timestamp for ' + label + ': "' + String(expires) + '".');
  }
  if (expiresMs <= now.getTime()) {
    throw new Error("TUF " + label + " metadata expired at " + expires + ".");
  }
}

function verifyThresholdSignatures(envelope, keys, role, roleName) {
  if (!envelope || typeof envelope !== "object" || !envelope.signed || !Array.isArray(envelope.signatures)) {
    throw new Error("Malformed signed envelope for " + roleName + ".");
  }
  if (!role || !Number.isInteger(role.threshold) || role.threshold < 1 || !Array.isArray(role.keyids)) {
    throw new Error("Invalid role policy for " + roleName + ".");
  }
  const canonicalPayload = Buffer.from(canonicalJson(envelope.signed), "utf8");
  const allowedKeyIds = new Set(role.keyids);
  const validKeyIds = new Set();

  for (const entry of envelope.signatures) {
    if (!entry || typeof entry.keyid !== "string" || typeof entry.sig !== "string") continue;
    if (!allowedKeyIds.has(entry.keyid) || validKeyIds.has(entry.keyid)) continue;
    const publicKeyPem = keys && keys[entry.keyid];
    if (typeof publicKeyPem !== "string" || !publicKeyPem.trim()) continue;
    try {
      const sigBytes = Buffer.from(entry.sig, "base64");
      if (sigBytes.length > 0 && crypto.verify(null, canonicalPayload, publicKeyPem, sigBytes)) {
        validKeyIds.add(entry.keyid);
      }
    } catch {
      // Ignore malformed signature and continue checking remaining signers.
    }
  }

  if (validKeyIds.size < role.threshold) {
    throw new Error(
      "Insufficient valid signatures for " + roleName + ": got " + validKeyIds.size + ", required " + role.threshold + "."
    );
  }
  return [...validKeyIds];
}

function assertValidRootShape(root) {
  if (!root || typeof root !== "object" || !root.signed || root.signed.type !== "root") {
    throw new Error('Invalid pinned root metadata: expected type "root".');
  }
  if (!Number.isInteger(root.signed.version) || root.signed.version < 1) {
    throw new Error("Invalid pinned root version: " + String(root.signed.version) + ".");
  }
  if (!root.signed.keys || !root.signed.roles || !root.signed.roles.root || !root.signed.roles.targets || !root.signed.roles.timestamp) {
    throw new Error("Incomplete pinned root metadata keys or roles.");
  }
}

const MIN_TARGETS_VERSION = 1;

export function verifyTufCliBundle({ root, timestamp, targets, binaryBytes, targetName = "cli.mjs", now = new Date() }) {
  assertValidRootShape(root);
  assertNotExpired(root.signed.expires, now, "root v" + root.signed.version);
  verifyThresholdSignatures(root, root.signed.keys, root.signed.roles.root, "root v" + root.signed.version);

  if (!timestamp || !timestamp.signed || timestamp.signed.type !== "timestamp") {
    throw new Error('Invalid timestamp metadata: expected type "timestamp".');
  }
  if (!Number.isInteger(timestamp.signed.version) || timestamp.signed.version < 1) {
    throw new Error("Invalid timestamp version: " + String(timestamp.signed.version) + ".");
  }
  verifyThresholdSignatures(timestamp, root.signed.keys, root.signed.roles.timestamp, "timestamp");
  assertNotExpired(timestamp.signed.expires, now, "timestamp");

  if (!targets || !targets.signed || targets.signed.type !== "targets") {
    throw new Error('Invalid targets metadata: expected type "targets".');
  }
  if (!Number.isInteger(targets.signed.version) || targets.signed.version < MIN_TARGETS_VERSION) {
    throw new Error(
      "Invalid or downgraded targets version: got v" +
        String(targets.signed.version) +
        ", minimum required is v" +
        String(MIN_TARGETS_VERSION) +
        "."
    );
  }
  verifyThresholdSignatures(targets, root.signed.keys, root.signed.roles.targets, "targets");
  assertNotExpired(targets.signed.expires, now, "targets");

  if (targets.signed.version !== timestamp.signed.targetsVersion) {
    throw new Error(
      "Targets version mismatch: timestamp expects v" +
        String(timestamp.signed.targetsVersion) +
        ", got v" +
        String(targets.signed.version) +
        "."
    );
  }

  if (typeof timestamp.signed.targetsSha256 !== "string") {
    throw new Error("Timestamp metadata missing targetsSha256.");
  }
  const actualTargetsSha256 = sha256Hex(Buffer.from(canonicalJson(targets), "utf8"));
  if (actualTargetsSha256 !== timestamp.signed.targetsSha256.toLowerCase()) {
    throw new Error("Targets metadata SHA-256 does not match signed timestamp.");
  }

  const targetInfo = targets.signed.targets && targets.signed.targets[targetName];
  if (!targetInfo || typeof targetInfo !== "object") {
    throw new Error('Target "' + targetName + '" not found in targets metadata.');
  }
  if (!Number.isInteger(targetInfo.size) || targetInfo.size < 0 || binaryBytes.byteLength !== targetInfo.size) {
    throw new Error(
      'Target byte size mismatch for "' +
        targetName +
        '": expected ' +
        String(targetInfo.size) +
        ", got " +
        binaryBytes.byteLength +
        "."
    );
  }
  if (typeof targetInfo.sha256 !== "string") {
    throw new Error('Target "' + targetName + '" missing sha256 digest.');
  }
  const actualBinarySha256 = sha256Hex(binaryBytes);
  if (actualBinarySha256 !== targetInfo.sha256.toLowerCase()) {
    throw new Error(
      'Target SHA-256 mismatch for "' +
        targetName +
        '": expected ' +
        targetInfo.sha256 +
        ", got " +
        actualBinarySha256 +
        "."
    );
  }
  return { targetInfo, actualBinarySha256, actualTargetsSha256 };
}

try {
  const [rootPath, timestampPath, targetsPath, artifactPath, targetNameArg] = process.argv.slice(2);
  if (!rootPath || !timestampPath || !targetsPath || !artifactPath) {
    throw new Error("Usage: verify.mjs <root.json> <timestamp.json> <targets.json> <artifact> [target-name]");
  }
  const root = JSON.parse(fs.readFileSync(rootPath, "utf8"));
  const timestamp = JSON.parse(fs.readFileSync(timestampPath, "utf8"));
  const targets = JSON.parse(fs.readFileSync(targetsPath, "utf8"));
  const binaryBytes = fs.readFileSync(artifactPath);
  const targetName = targetNameArg || "cli.mjs";
  const result = verifyTufCliBundle({ root, timestamp, targets, binaryBytes, targetName, now: new Date() });
  console.log(
    "Verified " +
      targetName +
      (result.targetInfo.version ? " v" + result.targetInfo.version : "") +
      " (sha256: " +
      result.actualBinarySha256 +
      ")"
  );
} catch (err) {
  const message = err && err.message ? err.message : String(err);
  // 3 = the files are only too old, so the installer may fetch newer ones. Everything else stops it.
  if (/^TUF (timestamp|targets) metadata expired/.test(message)) {
    console.error("These release files are too old: " + message);
    process.exit(3);
  }
  console.error("Verification failed: " + message);
  process.exit(1);
}
`;

const OFFICIAL_ORIGIN = "https://nooops.dev";

/**
 * A self-hosted server carries the release it was built with, and that release's label is only valid
 * for a week. After that its install script gets the current release from nooops.dev, with the same checks.
 */
function hasFallback(origin: string): boolean {
  return !["https://nooops.dev", "https://app.nooops.dev"].includes(origin);
}

const STRICT_URL_HOST_RE = /^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)*|\[[0-9a-f:]+\])$/i;

export function normalizeOrigin(origin: string | undefined, fallback = "https://nooops.dev"): string {
  if (typeof origin === "string" && origin.trim()) {
    try {
      const parsed = new URL(origin.trim());
      if (
        (parsed.protocol === "https:" || parsed.protocol === "http:") &&
        parsed.hostname &&
        STRICT_URL_HOST_RE.test(parsed.hostname)
      ) {
        return parsed.origin;
      }
    } catch {
      // fall through to safe HTTPS fallback
    }
  }
  return fallback;
}

export function installShScript(origin: string): string {
  const safeOrigin = normalizeOrigin(origin);
  const shOrigin = safeOrigin.replace(/'/g, "'\\''");
  const curlProtoFlags = safeOrigin.startsWith("https://") ? "--proto '=https' --tlsv1.2 " : "";
  return [
    "#!/usr/bin/env sh",
    "set -eu",
    "",
    `ORIGIN='${shOrigin}'`,
    'case "$ORIGIN" in',
    "  https://*) ;;",
    "  http://*)",
    '    if [ "${NOOOPS_ALLOW_INSECURE_HTTP:-0}" != "1" ]; then',
    '      echo "Error: Refusing non-HTTPS installer origin ($ORIGIN). Use HTTPS or set NOOOPS_ALLOW_INSECURE_HTTP=1 for trusted local tunnels." >&2',
    "      exit 1",
    "    fi",
    "    ;;",
    "  *)",
    '    echo "Error: Unsupported installer origin: $ORIGIN" >&2',
    "    exit 1",
    "    ;;",
    "esac",
    "",
    "if ! command -v node >/dev/null 2>&1; then",
    '  echo "Node.js 20+ is required. Install it from https://nodejs.org and re-run." >&2',
    "  exit 1",
    "fi",
    `NODE_MAJOR="$(node -p 'process.versions.node.split(".")[0]' 2>/dev/null || echo 0)"`,
    'case "$NODE_MAJOR" in',
    "  ''|*[!0-9]*) NODE_MAJOR=0 ;;",
    "esac",
    'if [ "$NODE_MAJOR" -lt 20 ]; then',
    '  echo "Node.js 20+ is required (found $(node -v 2>/dev/null || echo unknown)). Install it from https://nodejs.org and re-run." >&2',
    "  exit 1",
    "fi",
    "",
    "if ! command -v curl >/dev/null 2>&1; then",
    '  echo "curl is required to download NoOops. Install curl and re-run." >&2',
    "  exit 1",
    "fi",
    "",
    'BIN_DIR="${NOOOPS_BIN_DIR:-$HOME/.local/bin}"',
    'SHARE_DIR="${XDG_DATA_HOME:-$HOME/.local/share}/nooops"',
    'TMP_DIR="$(mktemp -d "${TMPDIR:-/tmp}/nooops-install.XXXXXX")"',
    'STAGED_CLI=""',
    'STAGED_BIN=""',
    'trap \'rm -rf "$TMP_DIR" ${STAGED_CLI:+"$STAGED_CLI"} ${STAGED_BIN:+"$STAGED_BIN"}\' EXIT INT TERM',
    "",
    'download_checked() {',
    `  _http_code="$(curl -sS ${curlProtoFlags}--max-redirs 0 --max-time 60 --max-filesize 16777216 -w '%{http_code}' "$1" -o "$2")" || return 1`,
    '  case "$_http_code" in',
    '    2??) return 0 ;;',
    '    *) echo "Error: Unexpected HTTP $_http_code downloading $1 (redirects and errors are rejected)." >&2; return 1 ;;',
    '  esac',
    '}',
    'echo "Downloading NoOops CLI and TUF metadata..."',
    `download_checked "${safeOrigin}/timestamp.json" "$TMP_DIR/timestamp.json" || {`,
    '  echo "Error: Failed to download timestamp.json (redirects and HTTP errors are rejected)." >&2',
    "  exit 1",
    "}",
    `download_checked "${safeOrigin}/targets.json" "$TMP_DIR/targets.json" || {`,
    '  echo "Error: Failed to download targets.json (redirects and HTTP errors are rejected)." >&2',
    "  exit 1",
    "}",
    `download_checked "${safeOrigin}/cli.mjs" "$TMP_DIR/cli.mjs" || {`,
    '  echo "Error: Failed to download cli.mjs (redirects and HTTP errors are rejected)." >&2',
    "  exit 1",
    "}",
    "",
    `cat > "$TMP_DIR/root.json" <<'NOOOPS_ROOT_EOF'`,
    PINNED_TUF_ROOT_JSON,
    "NOOOPS_ROOT_EOF",
    "",
    `cat > "$TMP_DIR/verify.mjs" <<'NOOOPS_VERIFY_EOF'`,
    INLINE_TUF_VERIFIER_JS.trimEnd(),
    "NOOOPS_VERIFY_EOF",
    "",
    "verify_release() {",
    '  node "$TMP_DIR/verify.mjs" "$TMP_DIR/root.json" "$TMP_DIR/timestamp.json" "$TMP_DIR/targets.json" "$TMP_DIR/cli.mjs" "cli.mjs"',
    "}",
    "VERIFY_STATUS=0",
    "verify_release || VERIFY_STATUS=$?",
    ...(hasFallback(safeOrigin)
      ? [
          'if [ "$VERIFY_STATUS" -eq 3 ]; then',
          `  echo "Getting the current version from ${OFFICIAL_ORIGIN} instead..."`,
          "  for _file in timestamp.json targets.json cli.mjs; do",
          `    download_checked "${OFFICIAL_ORIGIN}/$_file" "$TMP_DIR/$_file" || {`,
          `      echo "Error: Could not reach ${OFFICIAL_ORIGIN}. Update this NoOops server, or connect to the internet, and try again. Nothing was changed." >&2`,
          "      exit 1",
          "    }",
          "  done",
          "  VERIFY_STATUS=0",
          "  verify_release || VERIFY_STATUS=$?",
          "fi",
        ]
      : []),
    'if [ "$VERIFY_STATUS" -ne 0 ]; then',
    '  echo "Aborting installation: signature or SHA-256 verification failed. No existing installation was modified." >&2',
    "  exit 1",
    "fi",
    "",
    'mkdir -p "$BIN_DIR" "$SHARE_DIR"',
    'chmod 755 "$TMP_DIR/cli.mjs"',
    'STAGED_CLI="$(mktemp "$SHARE_DIR/.cli.mjs.XXXXXX")"',
    'cp "$TMP_DIR/cli.mjs" "$STAGED_CLI"',
    'chmod 755 "$STAGED_CLI"',
    'mv -f "$STAGED_CLI" "$SHARE_DIR/cli.mjs"',
    'STAGED_CLI=""',
    "",
    'STAGED_BIN="$(mktemp "$BIN_DIR/.nooops.XXXXXX")"',
    `ESCAPED_CLI_PATH="$(printf '%s' "$SHARE_DIR/cli.mjs" | sed "s/'/'\\\\\\\\''/g")"`,
    `printf '#!/usr/bin/env sh\\nexec node '\''%s'\'' "$@"\\n' "$ESCAPED_CLI_PATH" > "$STAGED_BIN"`,
    'chmod 755 "$STAGED_BIN"',
    'mv -f "$STAGED_BIN" "$BIN_DIR/nooops"',
    'STAGED_BIN=""',
    "",
    'node "$SHARE_DIR/cli.mjs" setup || true',
    'echo "Installed nooops to $BIN_DIR/nooops"',
    'case ":$PATH:" in',
    '  *":$BIN_DIR:"*) ;;',
    '  *) echo "Add to PATH: export PATH=\\"$BIN_DIR:\\$PATH\\"" ;;',
    "esac",
    'echo "Next: run: nooops connect"',
    "",
  ].join("\n");
}

export function installPs1Script(origin: string): string {
  const safeOrigin = normalizeOrigin(origin);
  if (!safeOrigin.startsWith("https://")) {
    throw new Error(`Unsupported installer origin protocol: ${new URL(safeOrigin).protocol} (HTTPS required)`);
  }
  const psOrigin = safeOrigin.replace(/'/g, "''");
  return [
    '$ErrorActionPreference = "Stop"',
    "[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12",
    "",
    "if (-not (Get-Command node -ErrorAction SilentlyContinue)) {",
    '  Write-Error "Node.js 20+ is required. Install it from https://nodejs.org and re-run."',
    "  exit 1",
    "}",
    `$NodeMajorRaw = (& node -p "process.versions.node.split('.')[0]" 2>$null)`,
    "$NodeMajor = 0",
    'if (-not [int]::TryParse("$NodeMajorRaw".Trim(), [ref]$NodeMajor) -or $NodeMajor -lt 20) {',
    '  Write-Error "Node.js 20+ is required (found $(& node -v 2>$null)). Install it from https://nodejs.org and re-run."',
    "  exit 1",
    "}",
    "",
    `$Origin = '${psOrigin}'`,
    'if (-not $Origin.StartsWith("https://")) {',
    '  throw "Refusing non-HTTPS installer origin: $Origin"',
    "}",
    '$BaseDir = Join-Path $env:LOCALAPPDATA "NoOops"',
    '$BinDir = Join-Path $BaseDir "bin"',
    '$TmpDir = Join-Path ([System.IO.Path]::GetTempPath()) ("nooops-install-" + [guid]::NewGuid().ToString("N"))',
    '$StagedCli = $null',
    '$StagedCmd = $null',
    "New-Item -ItemType Directory -Force -Path $TmpDir | Out-Null",
    "",
    "function Get-NoOopsArtifact {",
    "  param([string]$Url, [string]$OutFile, [int64]$MaxBytes = 16777216)",
    '  if (-not $Origin.StartsWith("https://") -or -not $Url.StartsWith("https://")) {',
    '    throw "Refusing non-HTTPS download URL: $Url"',
    "  }",
    "  try {",
    "    $Resp = Invoke-WebRequest -UseBasicParsing -MaximumRedirection 0 -Uri $Url -OutFile $OutFile -PassThru",
    "    $Len = (Get-Item -LiteralPath $OutFile).Length",
    "    if ($Len -gt $MaxBytes) {",
    "      Remove-Item -Force -LiteralPath $OutFile -ErrorAction SilentlyContinue",
    '      throw "Downloaded file $Url exceeded maximum allowed size ($MaxBytes bytes)."',
    "    }",
    "  } catch {",
    '    throw "Failed to download $Url (redirects and HTTP errors are rejected): $($_.Exception.Message)"',
    "  }",
    "}",
    "",
    "try {",
    '  Write-Host "Downloading NoOops CLI and TUF metadata..."',
    '  $TmpTimestamp = Join-Path $TmpDir "timestamp.json"',
    '  $TmpTargets = Join-Path $TmpDir "targets.json"',
    '  $TmpCli = Join-Path $TmpDir "cli.mjs"',
    '  $TmpRoot = Join-Path $TmpDir "root.json"',
    '  $TmpVerify = Join-Path $TmpDir "verify.mjs"',
    "",
    '  Get-NoOopsArtifact -Url "$Origin/timestamp.json" -OutFile $TmpTimestamp -MaxBytes 262144',
    '  Get-NoOopsArtifact -Url "$Origin/targets.json" -OutFile $TmpTargets -MaxBytes 262144',
    '  Get-NoOopsArtifact -Url "$Origin/cli.mjs" -OutFile $TmpCli -MaxBytes 16777216',
    "",
    "  $Utf8NoBom = [System.Text.UTF8Encoding]::new($false)",
    "  $PinnedRootJson = @'",
    PINNED_TUF_ROOT_JSON,
    "'@",
    "  [System.IO.File]::WriteAllText($TmpRoot, $PinnedRootJson, $Utf8NoBom)",
    "",
    "  $VerifierJs = @'",
    INLINE_TUF_VERIFIER_JS.trimEnd(),
    "'@",
    "  [System.IO.File]::WriteAllText($TmpVerify, $VerifierJs, $Utf8NoBom)",
    "",
    '  & node $TmpVerify $TmpRoot $TmpTimestamp $TmpTargets $TmpCli "cli.mjs"',
    ...(hasFallback(safeOrigin)
      ? [
          "  if ($LASTEXITCODE -eq 3) {",
          `    Write-Host "Getting the current version from ${OFFICIAL_ORIGIN} instead..."`,
          "    try {",
          `      Get-NoOopsArtifact -Url "${OFFICIAL_ORIGIN}/timestamp.json" -OutFile $TmpTimestamp -MaxBytes 262144`,
          `      Get-NoOopsArtifact -Url "${OFFICIAL_ORIGIN}/targets.json" -OutFile $TmpTargets -MaxBytes 262144`,
          `      Get-NoOopsArtifact -Url "${OFFICIAL_ORIGIN}/cli.mjs" -OutFile $TmpCli -MaxBytes 16777216`,
          "    } catch {",
          `      throw "Could not reach ${OFFICIAL_ORIGIN}. Update this NoOops server, or connect to the internet, and try again. Nothing was changed. $($_.Exception.Message)"`,
          "    }",
          '    & node $TmpVerify $TmpRoot $TmpTimestamp $TmpTargets $TmpCli "cli.mjs"',
          "  }",
        ]
      : []),
    "  if ($LASTEXITCODE -ne 0) {",
    '    throw "Aborting installation: signature or SHA-256 verification failed. No existing installation was modified."',
    "  }",
    "",
    "  New-Item -ItemType Directory -Force -Path $BaseDir, $BinDir | Out-Null",
    '  $CliPath = Join-Path $BaseDir "cli.mjs"',
    '  $StagedCli = Join-Path $BaseDir (".cli.mjs." + [guid]::NewGuid().ToString("N"))',
    "  Copy-Item -Force -Path $TmpCli -Destination $StagedCli",
    "  Move-Item -Force -Path $StagedCli -Destination $CliPath",
    "  $StagedCli = $null",
    "",
    '  $CmdPath = Join-Path $BinDir "nooops.cmd"',
    '  $StagedCmd = Join-Path $BinDir (".nooops.cmd." + [guid]::NewGuid().ToString("N"))',
    '  $EscapedCliPath = $CliPath -replace "%", "%%"',
    '  $CmdContent = "@echo off`r`nnode `"$EscapedCliPath`" %*`r`n"',
    "  [System.IO.File]::WriteAllText($StagedCmd, $CmdContent, $Utf8NoBom)",
    "  Move-Item -Force -Path $StagedCmd -Destination $CmdPath",
    "  $StagedCmd = $null",
    "",
    '  $UserPath = [Environment]::GetEnvironmentVariable("Path", "User")',
    '  if (-not $UserPath -or ($UserPath -split ";" | Where-Object { $_ -eq $BinDir }).Count -eq 0) {',
    '    $NewPath = if ($UserPath) { "$UserPath;$BinDir" } else { $BinDir }',
    '    [Environment]::SetEnvironmentVariable("Path", $NewPath, "User")',
    "  }",
    '  if (($env:Path -split ";" | Where-Object { $_ -eq $BinDir }).Count -eq 0) {',
    '    $env:Path = "$BinDir;$env:Path"',
    "  }",
    "",
    '  Write-Host "Installed nooops to $CmdPath" -ForegroundColor Green',
    "  & node $CliPath setup",
    '  Write-Host "Next: run: nooops connect"',
    "} finally {",
    "  if ($StagedCli -and (Test-Path $StagedCli)) {",
    "    Remove-Item -Force $StagedCli -ErrorAction SilentlyContinue",
    "  }",
    "  if ($StagedCmd -and (Test-Path $StagedCmd)) {",
    "    Remove-Item -Force $StagedCmd -ErrorAction SilentlyContinue",
    "  }",
    "  if (Test-Path $TmpDir) {",
    "    Remove-Item -Recurse -Force $TmpDir -ErrorAction SilentlyContinue",
    "  }",
    "}",
    "",
  ].join("\n");
}
