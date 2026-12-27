import { expect, it } from "vitest";
import app, { SECURITY_TXT_EXPIRES } from "./index.js";

const DAY = 24 * 60 * 60 * 1000;

it("serves a PGP-clearsigned RFC 9116 security.txt with the required fields", async () => {
  const res = await app.request("/.well-known/security.txt");
  expect(res.status).toBe(200);
  expect(res.headers.get("content-type")).toContain("text/plain");
  const body = await res.text();
  expect(body).toContain("-----BEGIN PGP SIGNED MESSAGE-----");
  expect(body).toContain("-----BEGIN PGP SIGNATURE-----");
  expect(body).toContain("-----END PGP SIGNATURE-----");
  const contacts: string[] = [];
  const fields: Record<string, string> = {};
  for (const line of body.trim().split("\n")) {
    const i = line.indexOf(": ");
    if (i === -1) continue;
    const key = line.slice(0, i);
    const val = line.slice(i + 2);
    if (key === "Contact") contacts.push(val);
    fields[key] = val;
  }
  expect(contacts).toEqual([
    "https://github.com/nooops-dev/nooops/security/advisories/new",
    "mailto:security@nooops.dev",
  ]);
  expect(fields.Encryption).toBe("https://nooops.dev/pgp-key.txt");
  expect(fields.Expires).toBe(SECURITY_TXT_EXPIRES);
  expect(fields.Canonical).toBe("https://nooops.dev/.well-known/security.txt");
  expect(fields.Policy).toBe("https://nooops.dev/security");
  // Expires must appear exactly once (RFC 9116 §2.5.5); Contact may appear multiple times in preference order (§2.5.3).
  expect(body.match(/^Expires:/gm)).toHaveLength(1);
});

it("serves the ASCII-armored NoOops Security PGP public key at /pgp-key.txt", async () => {
  const res = await app.request("/pgp-key.txt");
  expect(res.status).toBe(200);
  expect(res.headers.get("content-type")).toContain("text/plain");
  const body = await res.text();
  expect(body).toContain("-----BEGIN PGP PUBLIC KEY BLOCK-----");
  expect(body).toContain("-----END PGP PUBLIC KEY BLOCK-----");
});

it("security.txt expiry is a valid date less than a year away, renewed at least 30 days ahead", () => {
  const expires = Date.parse(SECURITY_TXT_EXPIRES);
  expect(Number.isNaN(expires)).toBe(false);
  // If this fails, move SECURITY_TXT_EXPIRES in worker/src/index.ts forward and deploy.
  expect(expires - Date.now()).toBeGreaterThan(30 * DAY);
  expect(expires - Date.now()).toBeLessThan(366 * DAY);
});

it("redirects the legacy /security.txt location", async () => {
  const res = await app.request("/security.txt");
  expect(res.status).toBe(301);
  expect(res.headers.get("location")).toBe("/.well-known/security.txt");
});
