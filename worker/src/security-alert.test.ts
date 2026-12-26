import { beforeEach, expect, it, vi } from "vitest";
import { openSqliteVault } from "./node-d1.js";
import app from "./index.js";
import { encryptWithAad, fromBase32, generateTotpAtStep, generateTotpSecretBase32, hashPassword, importKek, sha256Hex } from "./crypto.js";
import { sendNoOopsEmail } from "./email.js";
import { browserName } from "./security-alert.js";

const MIGRATIONS = new URL("../migrations/", import.meta.url).pathname;
const KEK = Buffer.alloc(32, 9).toString("base64");
const OLD = "Correct-Horse-Battery-Staple-99!", NEW = "Another-Horse-Battery-Staple-77!";
const UA = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/143.0.0.0 Safari/537.36";
let env: any, mails: any[], secret: string, service: () => Promise<Response>;
const run = (sql: string, ...a: any[]) => env.DB.prepare(sql).bind(...a).run();
const now = () => Math.floor(Date.now() / 1000);

beforeEach(async () => {
  mails = [];
  service = async () => Response.json({ id: "mail" });
  env = { DB: openSqliteVault(":memory:", MIGRATIONS).d1, KEK_B64: KEK, KEK_VERSION: "1", APP_ORIGIN: "https://app.nooops.dev", RESEND_API_KEY: "re_test", REGISTRATION_MODE: "invite" };
  vi.spyOn(globalThis, "fetch").mockImplementation(async (_u, init) => { mails.push(JSON.parse(String(init?.body))); return service(); });
  vi.spyOn(console, "error").mockImplementation(() => {});
  secret = generateTotpSecretBase32();
  const enc = await encryptWithAad(await importKek(KEK), secret, "totp|ann"), pw = await hashPassword(OLD);
  await run("INSERT INTO admins(id, username, recovery_email, password_hash, password_salt, password_kdf, password_iterations, totp_secret_enc, totp_iv, totp_enabled, email_verified, created_at) VALUES ('ann','ann@example.org','backup@example.org',?,?,?,?,?,?,1,1,0)", pw.hashB64, pw.saltB64, pw.kdf, pw.iterations, enc.ciphertextB64, enc.ivB64);
  await run("INSERT INTO sessions(id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at) VALUES ('s','ann',?,'csrf',?,?,?)", await sha256Hex("ns_ann"), now() + 9000, now(), now());
});
const call = async (path: string, body: unknown) => {
  const res = await app.request("https://app.nooops.dev/api" + path, {
    method: "POST", headers: { "content-type": "application/json", cookie: "nooops_session=ns_ann", "x-csrf-token": "csrf", "user-agent": UA }, body: JSON.stringify(body),
  }, env);
  return { status: res.status, body: (await res.json()) as any };
};
const code = async () => { await run("UPDATE admins SET last_totp_step = 0"); return generateTotpAtStep(fromBase32(secret), Math.floor(Date.now() / 30000)); };
const alerts = async () => (await env.DB.prepare("SELECT kind, severity, title FROM notifications").all()).results;
async function resetLink() {
  await call("/auth/password/forgot", { email: "ann@example.org" });
  return decodeURIComponent(/#token=(\S+)/.exec(mails.pop().text)![1]!);
}

const CHANGES: [string, string, string, () => Promise<{ status: number; body: any }>][] = [
  ["password", "Your password was changed", "/forgot-password", async () => call("/account/password", { current_password: OLD, new_password: NEW, totp_code: await code() })],
  ["password by link", "Your password was changed", "/forgot-password", async () => call("/auth/password/reset", { reset_token: await resetLink(), new_password: NEW })],
  ["authenticator", "Your authenticator app was replaced", "/forgot-password", async () => call("/account/totp/reset", { password: OLD, totp_code: await code() })],
  ["recovery codes", "New recovery codes were made", "/app", async () => call("/account/recovery-codes/regenerate", { password: OLD, totp_code: await code() })],
];

it.each(CHANGES)("tells the owner once when the %s changes", async (_name, title, link, change) => {
  const res = await change();
  expect(res.status, JSON.stringify(res.body)).toBe(200);
  expect(mails).toHaveLength(1);
  expect(mails[0].to).toEqual(["ann@example.org"]);
  expect(mails[0].subject).toMatch(/^Security notice: /);
  for (const words of [title, "Chrome on Windows", "UTC", "https://app.nooops.dev" + link]) {
    expect(mails[0].text).toContain(words);
    expect(mails[0].html).toContain(words);
  }
  expect(await alerts()).toEqual([{ kind: "security", severity: "warn", title }]);
  // Nothing secret in the email.
  for (const value of [OLD, NEW, res.body.totp_secret, ...(res.body.recovery_codes ?? [])].filter(Boolean)) expect(JSON.stringify(mails)).not.toContain(value);
});

it.each(CHANGES)("saves the change to the %s even when the email service is down", async (name, title, _link, change) => {
  const token = name === "password by link" ? await resetLink() : "";
  service = async () => { throw new Error("offline"); };
  const res = token ? await call("/auth/password/reset", { reset_token: token, new_password: NEW }) : await change();
  expect(res.status).toBe(200);
  if (name === "authenticator") expect(res.body.totp_secret).toBeTruthy();
  if (name === "recovery codes") expect(res.body.recovery_codes.length).toBeGreaterThan(5);
  expect(await alerts()).toMatchObject([{ title }]);
});

it("says nothing when a change is refused", async () => {
  await call("/account/password", { current_password: "wrong", new_password: NEW, totp_code: await code() });
  await call("/account/password", { current_password: OLD, new_password: NEW, totp_code: "000000" });
  await call("/auth/password/reset", { reset_token: "nr_wrong", new_password: NEW });
  await call("/account/totp/reset", { password: OLD, totp_code: "000000" });
  await call("/account/recovery-codes/regenerate", { password: "wrong", totp_code: await code() });
  expect(mails).toEqual([]);
  expect(await alerts()).toEqual([]);
});

it("works without email set up", async () => {
  env.RESEND_API_KEY = undefined;
  expect((await call("/account/recovery-codes/regenerate", { password: OLD, totp_code: await code() })).status).toBe(200);
  expect(mails).toEqual([]);
  expect(await alerts()).toHaveLength(1);
});

it("gives up on a silent email service", async () => {
  await sendNoOopsEmail(env, { to: "a@example.org", subject: "s", html: "h", text: "t" });
  expect((vi.mocked(fetch).mock.calls[0]![1] as RequestInit).signal).toBeInstanceOf(AbortSignal);
});

it("names browsers with fixed words only", () => {
  expect(browserName(UA)).toBe("Chrome on Windows");
  expect(browserName("Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) AppleWebKit/605 Version/18.0 Mobile/15E148 Safari/604.1")).toBe("Safari on iPhone");
  expect(browserName("Mozilla/5.0 (Linux; Android 15) Chrome/143.0 Mobile Safari/537.36")).toBe("Chrome on Android");
  expect(browserName("Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0")).toBe("Firefox on Linux");
  for (const odd of [undefined, "", "Call +1 555 now evil.example"]) expect(browserName(odd)).toBe("Unknown browser");
});
