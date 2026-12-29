// Run on the maintainer machine. The signing workflow never gets the App key.
import { execFileSync } from "node:child_process";
import { pathToFileURL, fileURLToPath } from "node:url";
import { setTimeout as sleep } from "node:timers/promises";

const repo = "nooops-dev/nooops";
const assets = new Set(["cli.mjs", "nooopsd.mjs", "root.json", "targets.json",
  "timestamp.json", "SHA256SUMS", "sbom.cdx.json"].map(name => "ui/public/" + name));

let token;
let renewAt = 0;

async function github(path, body) {
  const bot = fileURLToPath(new URL("../../bot/bot.mjs", import.meta.url));
  if (Date.now() >= renewAt) {
    token = execFileSync(process.execPath, [bot, "token"], { encoding: "utf8", stdio: ["ignore", "pipe", "ignore"] }).trim();
    renewAt = Date.now() + 45 * 60 * 1000;
  }
  const response = await fetch("https://api.github.com/repos/" + repo + path, {
    method: body ? "POST" : "GET",
    headers: { authorization: "Bearer " + token, "content-type": "application/json" },
    body: body && JSON.stringify(body), redirect: "error", signal: AbortSignal.timeout(20000),
  });
  if (!response.ok) throw new Error("GitHub returned HTTP " + response.status + " for " + path);
  return response.json();
}

export async function releasePR(args, api = github, wait = sleep) {
  const [mode, version, id] = args;
  if (args.length !== 3 || !["--check", "--open"].includes(mode) ||
      !/^\d+\.\d+\.\d+$/.test(version) || !/^\d+$/.test(id)) {
    throw new Error("Usage: node scripts/release-pr.mjs --check|--open VERSION RUN_ID");
  }
  const branch = "release/cli-v" + version;
  const deadline = Date.now() + 60 * 60 * 1000;
  let run;
  for (;;) {
    run = await api("/actions/runs/" + id);
    if (run.path !== ".github/workflows/release-cli.yml" || run.event !== "workflow_dispatch" ||
        run.head_branch !== "main" || run.head_repository?.full_name !== repo) {
      throw new Error("Expected a main-branch CLI release run.");
    }
    if (run.status === "completed") break;
    if (mode === "--check" || Date.now() >= deadline) throw new Error("Release still pending. Retry with the same run ID.");
    await wait(30000);
  }
  if (run.conclusion !== "success") throw new Error("Release did not succeed.");
  const head = await api("/commits/" + encodeURIComponent(branch));
  if (head.parents.length !== 1 || head.parents[0].sha !== run.head_sha ||
      !head.commit.message.trimEnd().endsWith("\nRelease-Run: " + id) ||
      !head.files?.length || head.files.some(f => !assets.has(f.filename) || !["modified", "added"].includes(f.status))) {
    throw new Error("Unexpected release commit. Check the branch, files and run ID.");
  }
  const pulls = await api("/pulls?state=open&base=main&head=" + encodeURIComponent("nooops-dev:" + branch));
  if (pulls.length) {
    if (pulls[0].head.sha !== head.sha) throw new Error("Release branch changed. Check the existing PR.");
    return pulls[0].html_url;
  }
  if (mode === "--check") return "Ready to open " + branch + " at " + head.sha;
  const pr = await api("/pulls", {
    head: branch, base: "main", title: "Release signed cli.mjs & nooopsd.mjs v" + version,
    body: "Signed artifacts from https://github.com/" + repo + "/actions/runs/" + id,
  });
  if (pr.head.sha !== head.sha) throw new Error("PR head changed. Inspect the PR before merging.");
  return pr.html_url;
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  releasePR(process.argv.slice(2)).then(console.log).catch(error => {
    console.error(error.message);
    process.exitCode = 1;
  });
}
