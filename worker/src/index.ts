import { newsletterRoutes } from "./newsletter.js";
import { Hono } from "hono";
import { DEFAULT_CATALOGUE } from "@nooops/shared";
import type { Env } from "./env.js";
import { deviceRoutes } from "./device.js";
import { proxyRoutes } from "./proxy.js";
import { authRoutes } from "./auth.js";
import { adminRoutes, handleGitHubOAuthCallback } from "./admin.js";
import { handleGitHubMarketplaceWebhook } from "./github-marketplace.js";
import { approverRoutes } from "./approvers.js";
import { decoyRoutes } from "./decoy.js";
import { sshRoutes, sshHostInstallScript, sshHostWindowsInstallScript } from "./ssh.js";
import { installPs1Script, installShScript } from "./install-scripts.js";

const app = new Hono<{ Bindings: Env }>();

const DEFAULT_CSP =
  "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'";

app.use("*", async (c, next) => {
  await next();
  const isSvg =
    c.res.headers.get("Content-Security-Policy") === "sandbox" ||
    (c.res.headers.get("Content-Type") ?? "").toLowerCase().includes("image/svg+xml");
  c.header("Content-Security-Policy", isSvg ? "sandbox" : DEFAULT_CSP);
  c.header("X-Content-Type-Options", "nosniff");
  c.header("X-Frame-Options", "DENY");
  c.header("Referrer-Policy", "no-referrer");
  c.header("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  if (c.req.url.startsWith("https://")) {
    c.header("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  }
});

app.get("/api/health", (c) => {
  return c.json({
    ok: true,
    service: "nooops",
    catalogueCount: DEFAULT_CATALOGUE.length,
  });
});

app.get("/i", (c) => c.text(installShScript(c.env.APP_ORIGIN || "https://nooops.dev")));
app.get("/install.sh", (c) => c.text(installShScript(c.env.APP_ORIGIN || "https://nooops.dev")));
app.get("/i.ps1", (c) => {
  try {
    return c.text(installPs1Script(c.env.APP_ORIGIN || "https://nooops.dev"));
  } catch {
    return c.text("HTTPS APP_ORIGIN is required to serve the PowerShell installer.", 400);
  }
});
app.get("/install.ps1", (c) => {
  try {
    return c.text(installPs1Script(c.env.APP_ORIGIN || "https://nooops.dev"));
  } catch {
    return c.text("HTTPS APP_ORIGIN is required to serve the PowerShell installer.", 400);
  }
});
app.get("/ssh-host.sh", (c) => c.text(sshHostInstallScript(c.env.APP_ORIGIN || "https://app.nooops.dev")));
app.get("/ssh-host.ps1", (c) => c.text(sshHostWindowsInstallScript(c.env.APP_ORIGIN || "https://app.nooops.dev")));

// RFC 9116 security contact (PGP-clearsigned). Renew SECURITY_TXT_EXPIRES and re-sign before it lapses
// (a test fails 30 days ahead as a reminder; see docs/DEPLOY.md §7).
export const SECURITY_TXT_EXPIRES = "2027-06-30T23:59:59Z";
export const SECURITY_PGP_FINGERPRINT = "ECE28FB3EFC256D23E219BEB6EED9032A434FF38";
export const SECURITY_PGP_PUBLIC_KEY = [
  "-----BEGIN PGP PUBLIC KEY BLOCK-----",
  "",
  "mDMEayhBOBYJKwYBBAHaRw8BAQdAEcFwuncHXxL4YhLkbhWlIW6+VYKipp7e2VUO",
  "TH4DWjK0JU5vT29wcyBTZWN1cml0eSA8c2VjdXJpdHlAbm9vb3BzLmRldj6IlgQT",
  "FgoAPhYhBOzij7PvwlbSPiGb627tkDKkNP84BQJrKEE4AhsDBQkDwmcABQsJCAcC",
  "BhUKCQgLAgQWAgMBAh4BAheAAAoJEG7tkDKkNP84ULYA/1AoGN9m6sSgLSBML8u6",
  "ReTQcMYNudIb16gdowp7Deg/AQCg9v7zySfQfLjxkHaCLYbwVr2ZmKgXKn3qFEVz",
  "6NiWCbg4BGsoQToSCisGAQQBl1UBBQEBB0CqkUvvOGwBrs8CJ9Fr85VAuiS0yjlh",
  "6rGXrSUKg/t7fAMBCAeIfgQYFgoAJhYhBOzij7PvwlbSPiGb627tkDKkNP84BQJr",
  "KEE6AhsMBQkDwmcAAAoJEG7tkDKkNP84iroA/RhxyryCj7vK22nafO8wAvpF/3Ky",
  "JU0KS0j9A1SCxs4UAQDNc0BGe+ZEHPRrhIfxs57BokcejdOcZK5aop44/t/SDA==",
  "=2eXv",
  "-----END PGP PUBLIC KEY BLOCK-----",
  "",
].join("\n");

export function securityTxt(origin: string): string {
  if (origin === "https://nooops.dev") {
    return [
      "-----BEGIN PGP SIGNED MESSAGE-----",
      "Hash: SHA256",
      "",
      "Contact: https://github.com/nooops-dev/nooops/security/advisories/new",
      "Contact: mailto:security@nooops.dev",
      "Encryption: https://nooops.dev/pgp-key.txt",
      `Expires: ${SECURITY_TXT_EXPIRES}`,
      "Policy: https://nooops.dev/security",
      "Preferred-Languages: en",
      "Canonical: https://nooops.dev/.well-known/security.txt",
      "-----BEGIN PGP SIGNATURE-----",
      "",
      "iHUEARYIAB0WIQTs4o+z78JW0j4hm+tu7ZAypDT/OAUCayhBOwAKCRBu7ZAypDT/",
      "OOJ7AP925sTQ7nK4K+oVOtNTsPX2pbih0mM+CfWj8jyNuamk2gD+N+6HxdfmILWw",
      "SSjT1X/yJXDx2NNiPoqmfev381FP0AA=",
      "=c3IZ",
      "-----END PGP SIGNATURE-----",
      "",
    ].join("\n");
  }
  return [
    "Contact: https://github.com/nooops-dev/nooops/security/advisories/new",
    "Contact: mailto:security@nooops.dev",
    `Encryption: ${origin}/pgp-key.txt`,
    `Expires: ${SECURITY_TXT_EXPIRES}`,
    `Policy: ${origin}/security`,
    "Preferred-Languages: en",
    `Canonical: ${origin}/.well-known/security.txt`,
    "",
  ].join("\n");
}
app.get("/.well-known/security.txt", (c) => {
  c.header("Cache-Control", "public, max-age=3600");
  return c.text(securityTxt("https://nooops.dev"));
});
app.get("/security.txt", (c) => c.redirect("/.well-known/security.txt", 301));
app.get("/pgp-key.txt", (c) => {
  c.header("Cache-Control", "public, max-age=3600");
  return c.text(SECURITY_PGP_PUBLIC_KEY);
});

app.use("/api/auth/register*", async (c, next) => {
  const mode = (c.env?.REGISTRATION_MODE ?? "closed").trim().toLowerCase();
  if (mode === "open") {
    return next();
  }
  if (mode === "single") {
    const row = await c.env.DB.prepare(
      "SELECT COUNT(*) AS cnt FROM admins WHERE email_verified = 1",
    ).first<{ cnt: number }>();
    if ((row?.cnt ?? 0) === 0) {
      return next();
    }
    return c.json({ error: "Registrations are closed (single-owner instance)." }, 403);
  }
  return c.json({ error: "Registrations are currently closed." }, 403);
});
app.route("/api/newsletter", newsletterRoutes);
app.route("/api/auth", authRoutes);
app.route("/api/device", deviceRoutes);
app.route("/api/ssh", sshRoutes);
app.get("/api/github/oauth/callback", handleGitHubOAuthCallback);
app.post("/api/github/marketplace/webhook", handleGitHubMarketplaceWebhook);
app.route("/api/approver", approverRoutes);
app.route("/api", adminRoutes);
app.route("/d", decoyRoutes);
app.route("/s", proxyRoutes);

const appPaths = new Set([
  "/",
  "/login",
  "/register",
  "/signup",
  "/app",
  "/approve",
  "/forgot-password",
  "/reset-password",
]);

app.all("*", async (c) => {
  const assets = c.env.ASSETS;
  if (!assets || !["GET", "HEAD"].includes(c.req.method)) return c.notFound();
  const url = new URL(c.req.url);
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(url.pathname);
  } catch {
    return c.text("Bad request", 400);
  }
  const normalizedPath = decodedPath.replace(/\/{2,}/g, "/");
  const pathSegments = normalizedPath.split("/");
  if (pathSegments.includes("..") || pathSegments.includes(".")) {
    c.header("X-Robots-Tag", "noindex");
    return c.html('<!doctype html><html lang="en"><title>Page not found | NoOops</title><main><h1>Page not found</h1><a href="/">Return to NoOops</a></main></html>', 404);
  }
  const path = url.pathname;
  if (path === "/index.html") {
    return c.redirect("/", 301);
  }
  // Phone approval screens: /phone and /approve/<approval id> (opened from a notification).
  const isPhonePath = path === "/phone" || /^\/approve\/apr_[A-Za-z0-9_-]{1,64}$/.test(path);
  const lowerNormalized = normalizedPath.toLowerCase();
  if (!appPaths.has(path) && !isPhonePath) {
    if (
      !lowerNormalized.startsWith("/_pages/") &&
      !lowerNormalized.includes("/_pages/") &&
      (path.includes(".") || path === "/SHA256SUMS")
    ) {
      const file = await assets.fetch(c.req.raw);
      const fileContentType = (file.headers.get("content-type") ?? "").toLowerCase();
      if (!fileContentType.includes("text/html")) {
        const fileHeaders = new Headers(file.headers);
        if (lowerNormalized.endsWith(".svg") || fileContentType.includes("image/svg+xml")) {
          if (!fileHeaders.has("Content-Type")) {
            fileHeaders.set("Content-Type", "image/svg+xml");
          }
          fileHeaders.set("Content-Security-Policy", "sandbox");
          fileHeaders.set("X-Content-Type-Options", "nosniff");
        }
        return new Response(file.body, {
          status: file.status,
          statusText: file.statusText,
          headers: fileHeaders,
        });
      }
    }
    c.header("X-Robots-Tag", "noindex");
    return c.html('<!doctype html><html lang="en"><title>Page not found | NoOops</title><main><h1>Page not found</h1><a href="/">Return to NoOops</a></main></html>', 404);
  }

  const shell = await assets.fetch(new URL("/", url));
  const headers = new Headers(shell.headers);
  headers.set("X-Robots-Tag", "noindex, nofollow");
  return new Response(shell.body, {
    status: shell.status,
    statusText: shell.statusText,
    headers,
  });
});

export default app;
