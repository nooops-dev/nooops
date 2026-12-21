#!/usr/bin/env node
// Scans tracked files (default), staged changes (--staged) or all history (--history)
// for strings shaped like real provider keys, JWTs, Cloudflare tokens, or private keys.
// Prints file and line only, never the matched value.
import { execFileSync } from "node:child_process";
import fs from "node:fs";

const PATTERNS = [
  ["anthropic", /\bsk-ant-[A-Za-z0-9_-]{24,}\b/g],
  ["openai", /\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b/g],
  ["stripe", /\b[sr]k_live_[A-Za-z0-9]{16,}\b/g],
  ["github", /\b(?:gh[pousr]_[A-Za-z0-9_]{30,}|github_pat_[A-Za-z0-9_]{30,})\b/g],
  ["resend", /\bre_[A-Za-z0-9]{8,}_[A-Za-z0-9]{16,}\b/g],
  ["tavily", /\btvly-[A-Za-z0-9_-]{24,}\b/g],
  ["slack", /\bxox[abpers]-[A-Za-z0-9-]{20,}\b/g],
  ["google", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["aws", /\bAKIA[0-9A-Z]{16}\b/g],
  ["cloudflare-token", /\bcfut_[A-Za-z0-9_-]{32,}\b/g],
  [
    "cloudflare-token",
    /\b(?:CLOUDFLARE_API_TOKEN|CF_API_TOKEN|CLOUDFLARE_TOKEN)\s*[:=]\s*["'`]?([A-Za-z0-9_-]{38,45})["'`]?/g,
  ],
  ["jwt", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{20,}\b/g],
  ["nooops-token", /\bnooops_(?:dev|host|apv)_[A-Za-z0-9_-]{40,}\b/g],
  // Key material starts a line (PEM file), assignment/literal delimiter, or JSON-escaped newline;
  // regex literals like /-----BEGIN PRIVATE KEY-----/ in code do not match.
  [
    "private-key",
    /(?:^\s*|["'`=:,(\[]\s*|\\n)-----BEGIN (?:(?:RSA|EC|DSA|ED25519|X25519|OPENSSH|PGP|ENCRYPTED|PKCS8) )?PRIVATE KEY(?: BLOCK)?-----/g,
  ],
];

// Strict fixture detector: only ignores obvious repeated-character filler, long sequential
// alphabet/digit runs, or short prefix+placeholder tokens (so embedding "example" inside
// a high-entropy key does NOT bypass scanning).
function isFixtureToken(candidate) {
  if (/(.)\1{7,}/.test(candidate)) return true;
  if (/(?:0123456789|1234567890|abcdefghij)/i.test(candidate)) return true;
  if (
    /^(?:[a-z]{2,10}[_-]){1,3}(?:synthetic|example|placeholder|dummy|replace(?:_me|_with)?)(?:[_-][a-z0-9]{1,8})*$/i.test(
      candidate,
    )
  ) {
    return true;
  }
  if (/^REPLACE_(?:WITH|ME)[A-Z0-9_]*$/.test(candidate)) return true;
  return false;
}

const SKIP_FILE = /(^|\/)(package-lock\.json|node_modules\/|dist\/)|\.(png|jpe?g|ico|gif|webp|woff2?|pdf|deb)$/;
const ALLOW = fs.existsSync(".key-scan-allow")
  ? fs.readFileSync(".key-scan-allow", "utf8").split(/\r?\n/).map((l) => l.trim()).filter((l) => l && !l.startsWith("#"))
  : [];

const git = (args) => execFileSync("git", ["-c", "core.quotepath=false", ...args], { encoding: "utf8", maxBuffer: 1 << 30 });
const findings = [];

function isTinyInlinePemStub(line, matchIndex) {
  const after = line.slice(matchIndex);
  const inline = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----([\s\S]*?)-----END [A-Z0-9 ]*PRIVATE KEY(?: BLOCK)?-----/.exec(after);
  if (!inline) return false;
  const body = inline[1].replace(/\\n|\\r|\s+/g, "");
  return body.length < 24;
}

function checkLine(where, line) {
  for (const [name, re] of PATTERNS) {
    for (const m of line.matchAll(re)) {
      const candidate = m[1] ?? m[0];
      if (isFixtureToken(candidate)) continue;
      if (name === "private-key" && isTinyInlinePemStub(line, m.index ?? 0)) continue;
      if (ALLOW.some((a) => where.startsWith(a))) continue;
      findings.push(`${where} (${name})`);
      return;
    }
  }
}

const mode = process.argv[2] ?? "--tracked";
if (mode === "--tracked") {
  for (const file of git(["ls-files", "-z"]).split("\0").filter(Boolean)) {
    if (SKIP_FILE.test(file) || !fs.existsSync(file)) continue;
    fs.readFileSync(file, "utf8").split(/\r?\n/).forEach((line, i) => checkLine(`${file}:${i + 1}`, line));
  }
} else if (mode === "--staged" || mode === "--history") {
  const args = mode === "--staged"
    ? ["diff", "--cached", "-U0", "--no-color"]
    : ["log", "--all", "-p", "-U0", "--no-color", "--format=commit %h"];
  let commit = "staged";
  let file = "";
  for (const line of git(args).split("\n")) {
    if (line.startsWith("commit ")) commit = line.slice(7);
    else if (line.startsWith("+++ ")) file = line.slice(6);
    else if (line.startsWith("+") && !SKIP_FILE.test(file)) checkLine(`${file}@${commit}`, line.slice(1));
  }
} else {
  console.error("usage: scan-keys.mjs [--tracked|--staged|--history]");
  process.exit(2);
}

if (findings.length) {
  console.error(`Possible secrets (${findings.length}). Values are not printed:`);
  for (const f of [...new Set(findings)]) console.error(`  ${f}`);
  console.error("If one is a fixture, make it obviously fake (e.g. repeated/sequential filler) or add its path prefix to .key-scan-allow.");
  process.exit(1);
}
console.log(`key scan ${mode}: clean`);
