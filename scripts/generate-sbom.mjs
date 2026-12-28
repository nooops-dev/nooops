#!/usr/bin/env node
/**
 * Zero-dependency deterministic CycloneDX 1.5 SBOM generator.
 * Includes first-party workspace components (@nooops/cli, @nooops/worker,
 * @nooops/ui, @nooops/shared, nooopsd) and runtime dependencies with SPDX
 * licenses populated from workspace package.json files and package-lock.json.
 *
 * Usage:
 *   node scripts/generate-sbom.mjs [--out <path>]
 */

import { execFileSync } from "node:child_process";
import * as crypto from "node:crypto";
import * as fs from "node:fs";
import * as path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const REPO_ROOT = path.resolve(__dirname, "..");

const HASH_ALG_MAP = new Map([
  ["sha512", "SHA-512"],
  ["sha384", "SHA-384"],
  ["sha256", "SHA-256"],
  ["sha1", "SHA-1"],
]);

const WORKSPACE_DIRS = ["cli", "worker", "ui", "shared"];

function compareCodeUnits(a, b) {
  if (a < b) return -1;
  if (a > b) return 1;
  return 0;
}

function resolveTimestampIso() {
  const envEpoch = process.env.SOURCE_DATE_EPOCH;
  if (envEpoch !== undefined && envEpoch !== "") {
    const seconds = Number(envEpoch);
    if (!Number.isInteger(seconds) || seconds < 0) {
      throw new Error(`Invalid SOURCE_DATE_EPOCH value: "${envEpoch}". Expected non-negative integer seconds.`);
    }
    return new Date(seconds * 1000).toISOString();
  }
  try {
    const out = execFileSync("git", ["log", "-1", "--format=%ct"], {
      cwd: REPO_ROOT,
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
    }).trim();
    const seconds = Number(out);
    if (Number.isInteger(seconds) && seconds >= 0) {
      return new Date(seconds * 1000).toISOString();
    }
  } catch {
    // Fall back to Unix epoch when git history is unavailable.
  }
  return new Date(0).toISOString();
}

function buildNpmPurl(name, version) {
  if (name.startsWith("@")) {
    const slash = name.indexOf("/");
    if (slash > 1) {
      const scope = name.slice(1, slash);
      const pkg = name.slice(slash + 1);
      return `pkg:npm/%40${encodeURIComponent(scope)}/${encodeURIComponent(pkg)}@${encodeURIComponent(version)}`;
    }
  }
  return `pkg:npm/${encodeURIComponent(name)}@${encodeURIComponent(version)}`;
}

function normalizeLicenseField(raw) {
  if (!raw) return "";
  if (typeof raw === "string") return raw.trim();
  if (Array.isArray(raw)) {
    const parts = raw.map(normalizeLicenseField).filter(Boolean);
    return parts.join(" AND ");
  }
  if (typeof raw === "object" && typeof raw.type === "string") {
    return raw.type.trim();
  }
  return "";
}

function buildCycloneDxLicenses(rawLicense) {
  const text = normalizeLicenseField(rawLicense);
  if (!text || text.toUpperCase() === "UNLICENSED") return [];
  if (/^(?:SEE LICENSE|Custom)/i.test(text)) {
    return [{ license: { name: text } }];
  }
  if (/\s+(?:AND|OR|WITH)\s+|\(|\)/i.test(text)) {
    return [{ expression: text }];
  }
  if (/^[A-Za-z0-9.-]+\+?$/.test(text)) {
    return [{ license: { id: text } }];
  }
  return [{ license: { name: text } }];
}

function parseIntegrityHashes(integrity) {
  if (typeof integrity !== "string" || !integrity.trim()) {
    return [];
  }
  const seen = new Set();
  const hashes = [];
  for (const token of integrity.trim().split(/\s+/)) {
    const dash = token.indexOf("-");
    if (dash <= 0) continue;
    const rawAlg = token.slice(0, dash).toLowerCase();
    const alg = HASH_ALG_MAP.get(rawAlg);
    if (!alg) continue;
    const b64 = token.slice(dash + 1);
    if (!b64) continue;
    const content = Buffer.from(b64, "base64").toString("hex");
    if (!content) continue;
    const dedupeKey = `${alg}:${content}`;
    if (seen.has(dedupeKey)) continue;
    seen.add(dedupeKey);
    hashes.push({ alg, content });
  }
  hashes.sort((a, b) => compareCodeUnits(a.alg, b.alg) || compareCodeUnits(a.content, b.content));
  return hashes;
}

function derivePackageName(lockKey, entry) {
  if (typeof entry.name === "string" && entry.name.trim()) {
    return entry.name.trim();
  }
  const marker = "node_modules/";
  const idx = lockKey.lastIndexOf(marker);
  if (idx === -1) return null;
  const inferred = lockKey.slice(idx + marker.length).trim();
  return inferred || null;
}

function resolveDepLockKey(packages, ownerKey, depName) {
  let prefix = ownerKey;
  while (true) {
    const candidate = prefix ? `${prefix}/node_modules/${depName}` : `node_modules/${depName}`;
    if (Object.prototype.hasOwnProperty.call(packages, candidate)) {
      return candidate;
    }
    if (!prefix) break;
    const nmIdx = prefix.lastIndexOf("/node_modules/");
    if (nmIdx !== -1) {
      prefix = prefix.slice(0, nmIdx);
    } else if (prefix.startsWith("node_modules/")) {
      prefix = "";
    } else {
      prefix = "";
    }
  }
  return null;
}

function readDaemonComponent(fallbackVersion) {
  const daemonPath = path.join(REPO_ROOT, "daemon", "nooopsd.mjs");
  const bytes = fs.readFileSync(daemonPath);
  const src = bytes.toString("utf8");
  const m = /version:\s*"([0-9]+\.[0-9]+\.[0-9]+)"/.exec(src);
  const version = m && m[1] ? m[1] : fallbackVersion;
  const sha256 = crypto.createHash("sha256").update(bytes).digest("hex");
  return {
    type: "application",
    name: "nooopsd",
    version,
    purl: `pkg:generic/nooops/nooopsd@${encodeURIComponent(version)}`,
    scope: "required",
    licenses: buildCycloneDxLicenses("MIT"),
    hashes: [{ alg: "SHA-256", content: sha256 }],
  };
}

function extractComponents(workspaceManifests, lockData, defaultVersion) {
  const packages = lockData?.packages;
  if (!packages || typeof packages !== "object") {
    throw new Error("Unsupported package-lock.json format: missing lockfileVersion 3 'packages' map.");
  }

  const byPurl = new Map();
  const visitedKeys = new Set();
  const queue = [];

  // 1. First-party workspace packages (@nooops/cli, @nooops/worker, @nooops/ui, @nooops/shared)
  for (const wsDir of WORKSPACE_DIRS) {
    const manifest = workspaceManifests.get(wsDir);
    if (!manifest) continue;
    const name = typeof manifest.name === "string" ? manifest.name.trim() : "";
    const version = typeof manifest.version === "string" && manifest.version.trim() ? manifest.version.trim() : defaultVersion;
    if (!name) continue;
    const lockEntry = packages[wsDir] ?? {};
    const licenses = buildCycloneDxLicenses(manifest.license ?? lockEntry.license);
    const purl = buildNpmPurl(name, version);
    byPurl.set(purl, {
      type: wsDir === "shared" ? "library" : "application",
      name,
      version,
      purl,
      scope: "required",
      licenses,
      hashes: [],
    });
    visitedKeys.add(wsDir);

    const wsDeps = {
      ...(lockEntry.dependencies ?? manifest.dependencies ?? {}),
      ...(lockEntry.optionalDependencies ?? manifest.optionalDependencies ?? {}),
    };
    for (const depName of Object.keys(wsDeps).sort(compareCodeUnits)) {
      queue.push({ ownerKey: wsDir, depName });
    }
  }

  // 2. Privilege-separated Linux daemon (nooopsd)
  const daemonComp = readDaemonComponent(defaultVersion);
  byPurl.set(daemonComp.purl, daemonComp);

  // 3. Transitive runtime dependencies across all workspaces
  while (queue.length > 0) {
    const { ownerKey, depName } = queue.shift();
    const lockKey = resolveDepLockKey(packages, ownerKey, depName);
    if (!lockKey) continue;

    let resolvedKey = lockKey;
    let entry = packages[resolvedKey];
    if (entry && entry.link === true && typeof entry.resolved === "string" && packages[entry.resolved]) {
      resolvedKey = entry.resolved;
      entry = packages[resolvedKey];
    }
    if (!entry || typeof entry !== "object") continue;
    if (visitedKeys.has(resolvedKey)) continue;
    visitedKeys.add(resolvedKey);

    const name = derivePackageName(resolvedKey, entry) ?? depName;
    const version = typeof entry.version === "string" ? entry.version.trim() : "";
    if (!name || !version) continue;

    const purl = buildNpmPurl(name, version);
    const hashes = parseIntegrityHashes(entry.integrity);
    const licenses = buildCycloneDxLicenses(entry.license);

    const existing = byPurl.get(purl);
    if (!existing) {
      byPurl.set(purl, {
        type: "library",
        name,
        version,
        purl,
        scope: "required",
        licenses,
        hashes,
      });
    } else {
      if (existing.licenses.length === 0 && licenses.length > 0) {
        existing.licenses = licenses;
      }
      if (hashes.length > 0) {
        const seen = new Set(existing.hashes.map((h) => `${h.alg}:${h.content}`));
        for (const h of hashes) {
          const key = `${h.alg}:${h.content}`;
          if (!seen.has(key)) {
            seen.add(key);
            existing.hashes.push(h);
          }
        }
        existing.hashes.sort((a, b) => compareCodeUnits(a.alg, b.alg) || compareCodeUnits(a.content, b.content));
      }
    }

    const childDeps = {
      ...(entry.dependencies ?? {}),
      ...(entry.optionalDependencies ?? {}),
    };
    for (const childName of Object.keys(childDeps).sort(compareCodeUnits)) {
      queue.push({ ownerKey: resolvedKey, depName: childName });
    }
  }

  const components = [...byPurl.values()].map((comp) => {
    const out = {
      type: comp.type,
      name: comp.name,
      version: comp.version,
      purl: comp.purl,
      scope: comp.scope,
    };
    if (comp.licenses && comp.licenses.length > 0) {
      out.licenses = comp.licenses;
    }
    if (comp.hashes && comp.hashes.length > 0) {
      out.hashes = comp.hashes;
    }
    return out;
  });

  components.sort(
    (a, b) =>
      compareCodeUnits(a.name, b.name) ||
      compareCodeUnits(a.version, b.version) ||
      compareCodeUnits(a.purl, b.purl),
  );
  return components;
}

function parseArgs(argv) {
  let outPath = null;
  for (let i = 0; i < argv.length; i += 1) {
    const arg = argv[i];
    if (arg === "--out") {
      if (i + 1 >= argv.length) {
        throw new Error("Missing path argument after --out.");
      }
      outPath = argv[i + 1];
      i += 1;
    } else if (arg.startsWith("--out=")) {
      outPath = arg.slice("--out=".length);
      if (!outPath) throw new Error("Empty path in --out=.");
    } else {
      throw new Error(`Unknown argument: ${arg}`);
    }
  }
  return { outPath };
}

function main() {
  const { outPath } = parseArgs(process.argv.slice(2));
  const rootPkg = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package.json"), "utf8"));
  const workspaceManifests = new Map();
  for (const wsDir of WORKSPACE_DIRS) {
    const pkgPath = path.join(REPO_ROOT, wsDir, "package.json");
    if (fs.existsSync(pkgPath)) {
      workspaceManifests.set(wsDir, JSON.parse(fs.readFileSync(pkgPath, "utf8")));
    }
  }
  const cliPkg = workspaceManifests.get("cli") ?? {};
  const lockData = JSON.parse(fs.readFileSync(path.join(REPO_ROOT, "package-lock.json"), "utf8"));
  const appVersion = typeof cliPkg.version === "string" && cliPkg.version.trim() ? cliPkg.version.trim() : "0.0.0";
  const rootLicenses = buildCycloneDxLicenses(rootPkg.license || "AGPL-3.0-only");

  const sbom = {
    bomFormat: "CycloneDX",
    specVersion: "1.5",
    version: 1,
    metadata: {
      timestamp: resolveTimestampIso(),
      tools: [
        {
          vendor: "NoOops",
          name: "generate-sbom.mjs",
          version: "1.1.0",
        },
      ],
      component: {
        type: "application",
        name: "nooops",
        version: appVersion,
        purl: buildNpmPurl("nooops", appVersion),
        ...(rootLicenses.length > 0 ? { licenses: rootLicenses } : {}),
      },
    },
    components: extractComponents(workspaceManifests, lockData, appVersion),
  };

  const json = `${JSON.stringify(sbom, null, 2)}\n`;
  if (outPath) {
    const resolved = path.resolve(outPath);
    fs.mkdirSync(path.dirname(resolved), { recursive: true });
    fs.writeFileSync(resolved, json, "utf8");
  } else {
    process.stdout.write(json);
  }
}

main();
