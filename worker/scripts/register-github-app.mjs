// Run from the worktree root with an authenticated Wrangler session.
import { createServer } from "node:http";
import { randomUUID } from "node:crypto";
import { spawnSync } from "node:child_process";

const host = "127.0.0.1:8473";
const state = randomUUID();
const manifest = {
  name: "NoOops Repository Sync",
  url: "https://nooops.dev",
  public: true,
  hook_attributes: { active: false },
  redirect_url: `http://${host}/complete`,
  callback_urls: ["https://nooops.dev/api/github/oauth/callback"],
  default_permissions: { metadata: "read" },
  default_events: [],
};
let processing = false;
const server = createServer(async (req, res) => {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  if (req.headers.host !== host || req.method !== "GET" || !req.url.startsWith("/")) {
    return res.writeHead(403).end();
  }
  const url = new URL(req.url, `http://${host}`);
  if (req.url === "/") {
    return res.writeHead(200, { "Content-Type": "text/html" }).end(`<!doctype html>
      <title>NoOops GitHub App registration</title>
      <form method="post" action="https://github.com/organizations/nooops-dev/settings/apps/new?state=${state}">
        <p>Create a public GitHub App owned by nooops-dev with read-only repository metadata.
        Confirmation on GitHub will configure the production NoOops Worker.</p>
        <input type="hidden" name="manifest" value='${JSON.stringify(manifest)}'>
        <button>Review registration on GitHub</button>
      </form>`);
  }
  const code = url.searchParams.get("code");
  if (processing || url.pathname !== "/complete" || !code || url.searchParams.get("state") !== state) {
    return res.writeHead(403).end();
  }
  processing = true;
  try {
    const result = await fetch(`https://api.github.com/app-manifests/${encodeURIComponent(code)}/conversions`,
      { method: "POST", redirect: "error", headers: { "User-Agent": "NoOops-Registration" } });
    if (!result.ok) throw new Error();
    const app = await result.json();
    if (app.owner?.login !== "nooops-dev" || !app.client_id || !app.client_secret ||
        !/^[a-z0-9-]+$/.test(app.slug) || app.permissions?.metadata !== "read" ||
        Object.keys(app.permissions).some(p => p !== "metadata")) throw new Error();
    const put = spawnSync("node_modules/.bin/wrangler", ["secret", "bulk", "-c", "worker/wrangler.toml"], {
      input: JSON.stringify({ GITHUB_APP_SLUG: app.slug, GITHUB_APP_CLIENT_ID: app.client_id,
        GITHUB_APP_CLIENT_SECRET: app.client_secret }), stdio: ["pipe", "ignore", "ignore"],
    });
    if (put.status !== 0) throw new Error();
    res.writeHead(303, { Location: `https://github.com/apps/${app.slug}/installations/new` }).end();
    console.log("Worker configured. Select repositories, then connect GitHub in NoOops.");
  } catch {
    res.writeHead(500).end("Setup failed. Check GitHub App settings and Wrangler access before retrying.");
    process.exitCode = 1;
  } finally {
    server.close();
  }
});
server.listen(8473, "127.0.0.1", () => console.log(`Open http://${host}/ in your authenticated GitHub browser.`));
setTimeout(() => server.close(), 15 * 60_000).unref();
