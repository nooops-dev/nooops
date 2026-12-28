#!/usr/bin/env node
// Fails if public assets carry identifying metadata. Needs exiftool on PATH.
// Usage: node scripts/check-metadata.mjs [dir...]   (default: ui/public docs)
import { execFileSync } from "node:child_process";
import fs from "node:fs";

const dirs = (process.argv.length > 2 ? process.argv.slice(2) : ["ui/public", "docs"]).filter((d) => fs.existsSync(d));
const exts = ["png", "jpg", "jpeg", "gif", "webp", "svg", "ico", "pdf", "mp4", "mov", "webm", "mp3", "docx", "xlsx", "pptx"];
let raw;
try {
  raw = execFileSync(
    "exiftool",
    ["-j", "-r", "-G1", "-a", ...exts.flatMap((e) => ["-ext", e]), "--", ...dirs],
    { encoding: "utf8", maxBuffer: 1 << 28, stdio: ["ignore", "pipe", "ignore"] },
  );
} catch (err) {
  if (err.code === "ENOENT") {
    console.error("metadata check: exiftool not found (install libimage-exiftool-perl)");
    process.exit(2);
  }
  const stdout = typeof err.stdout === "string" ? err.stdout.trim() : "";
  if (!stdout) {
    console.error(`metadata check: exiftool failed with exit ${err.status ?? "unknown"} and empty output`);
    process.exit(2);
  }
  raw = stdout; // exiftool may exit non-zero on minor warnings while still emitting JSON
}

const PERSON = /^(Author|Creator|Artist|OwnerName|By-line|LastModifiedBy|Publisher|Rights|Copyright|CopyrightNotice|XPAuthor|CameraOwnerName)$/i;
const TOOL = /^(CreatorTool|Software|Producer|HistorySoftwareAgent|DocumentID|DerivedFromDocumentID)$/i;
const USER_PATH = /(\/home\/|\/Users\/|[A-Za-z]:\\+Users\\+)[^/\\<>\s]+/;
const OK_OWNER = /^(NoOops|nooops\.dev)\b/i;
const problems = [];

for (const item of JSON.parse(raw || "[]")) {
  const file = item.SourceFile;
  for (const [key, value] of Object.entries(item)) {
    if (key === "SourceFile") continue;
    const [group, tag] = key.includes(":") ? key.split(":") : ["", key];
    if (/^(System|File|ExifTool)$/.test(group)) continue; // filesystem facts, not embedded
    const text = String(value);
    if (/^GPS/i.test(group) || /^GPS/i.test(tag)) problems.push(`${file}: location tag ${key}`);
    else if (PERSON.test(tag) && text.trim() && !OK_OWNER.test(text.trim())) problems.push(`${file}: identity tag ${key}`);
    else if ((TOOL.test(tag) || PERSON.test(tag)) && USER_PATH.test(text)) problems.push(`${file}: user path in ${key}`);
    else if (USER_PATH.test(text)) problems.push(`${file}: user path in ${key}`);
  }
}

if (problems.length) {
  console.error(`metadata check: ${problems.length} problem(s). Values are not printed:`);
  for (const p of problems) console.error(`  ${p}`);
  console.error("Fix with scripts/strip-metadata.sh <file>.");
  process.exit(1);
}
console.log(`metadata check: clean (${dirs.join(", ")})`);
