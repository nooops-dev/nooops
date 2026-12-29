import { afterEach, describe, expect, it, vi } from "vitest";
import { mkdirSync, mkdtempSync, rmSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startNodeServer, type RunningNodeServer } from "./node-server.js";
import { fromBase32, generateTotpAtStep } from "./crypto.js";

const PASSWORD = "Correct-Horse-Battery-Staple-99!";
const cleanup: (() => unknown)[] = [];
afterEach(async () => {
  vi.restoreAllMocks();
  for (const fn of cleanup.splice(0).reverse()) await fn();
});

/** A real self-hosted server; sign-up codes are read from its log, as an owner would. */
async function start(registrationMode: string) {
  const root = mkdtempSync(join(tmpdir(), "nooops-reg-"));
  mkdirSync(join(root, "public"));
  let code = "";
  vi.spyOn(console, "log").mockImplementation((line) => {
    code = /Verification code for \S+ (\d{6})/.exec(String(line))?.[1] ?? code;
  });
  const srv: RunningNodeServer = await startNodeServer({
    host: "127.0.0.1", port: 0, dataDir: join(root, "data"), publicDir: join(root, "public"),
    migrationsDir: join(process.cwd(), "migrations"), registrationMode,
  });
  cleanup.push(() => rmSync(root, { recursive: true, force: true }), () => srv.close());
  const send = async (method: string, path: string, body?: unknown, session?: Session) => {
    const res = await fetch(srv.url + path, {
      method,
      headers: { "content-type": "application/json", ...(session ? { cookie: session.cookie, "x-csrf-token": session.csrf } : {}) },
      ...(body === undefined ? {} : { body: JSON.stringify(body) }),
    });
    return { status: res.status, body: (await res.json()) as any, cookies: res.headers.getSetCookie() };
  };
  const register = (email: string) => send("POST", "/api/auth/register", { email, password: PASSWORD, acceptedTerms: true });
  const totp = async (secret: string) => {
    await srv.vault.d1.prepare("UPDATE admins SET last_totp_step = 0").run();
    return generateTotpAtStep(fromBase32(secret), Math.floor(Date.now() / 30_000));
  };
  const verify = (email: string) => send("POST", "/api/auth/register/verify-email", { email, password: PASSWORD, code });
  const confirm = async (email: string, secret: string) =>
    send("POST", "/api/auth/register/confirm", { username: email, password: PASSWORD, code: await totp(secret) });
  const signUp = async (email: string): Promise<Session> => {
    expect((await register(email)).status).toBe(200);
    const verified = await verify(email);
    expect(verified.status).toBe(200);
    const done = await confirm(email, verified.body.totp_secret);
    expect(done.status, JSON.stringify(done.body)).toBe(200);
    return {
      cookie: done.cookies.find((c) => c.startsWith("nooops_session="))!.split(";")[0]!,
      csrf: done.body.csrfToken, secret: verified.body.totp_secret,
    };
  };
  return { srv, send, register, verify, confirm, signUp, totp };
}
interface Session { cookie: string; csrf: string; secret: string }

describe("self-hosted registration", () => {
  it("lets the first owner finish every sign-up step, then closes", async () => {
    const s = await start("single");
    await s.signUp("owner@example.org");
    expect((await s.register("stranger@example.org")).status).toBe(403);
  });

  it("lets someone who left before setting up the authenticator continue, with password and a new code", async () => {
    const s = await start("open");
    expect((await s.register("late@example.org")).status).toBe(200);
    const first = await s.verify("late@example.org");
    expect(first.status).toBe(200);
    const again = await s.register("late@example.org");
    expect([again.status, again.body.pending]).toEqual([409, true]);
    expect((await s.send("POST", "/api/auth/register/resend-email", { email: "late@example.org" })).status).toBe(200);
    const second = await s.verify("late@example.org");
    expect(second.status).toBe(200);
    expect(second.body.totp_secret).not.toBe(first.body.totp_secret);
    expect((await s.confirm("late@example.org", second.body.totp_secret)).status).toBe(200);
    // A finished account returns uniform non-enumerating responses (including cooldown) and never replaces its authenticator.
    expect((await s.verify("late@example.org")).status).toBe(401);
    expect((await s.send("POST", "/api/auth/register/resend-email", { email: "late@example.org" })).status).toBe(429);
    await s.srv.vault.d1.prepare("DELETE FROM rate_limits WHERE bucket_key LIKE 'auth:register-resend-cd:%'").run();
    expect((await s.send("POST", "/api/auth/register/resend-email", { email: "late@example.org" })).status).toBe(200);
  });

  it("gives only the first owner a switch, asks for a code to open, and closes at once", async () => {
    const s = await start("single");
    const state = async () => (await s.send("GET", "/api/auth/registration")).body.state;
    expect(await state()).toBe("open");
    const owner = await s.signUp("owner@example.org");
    expect(await state()).toBe("closed");
    expect((await s.send("GET", "/api/registration", undefined, owner)).body).toEqual({ state: "closed", server: { locked: false, codes_in_log: true }, invites: null });

    expect((await s.send("PUT", "/api/registration", { open: true })).status).toBe(401);
    expect((await s.send("PUT", "/api/registration", { open: true }, { ...owner, csrf: "wrong" })).status).toBe(403);
    expect((await s.send("PUT", "/api/registration", { open: true, totp_code: "000000" }, owner)).status).toBe(401);
    expect(await state()).toBe("closed");
    expect((await s.send("PUT", "/api/registration", { open: true, totp_code: await s.totp(owner.secret) }, owner)).status).toBe(200);
    expect(await state()).toBe("open");

    const second = await s.signUp("second@example.org");
    expect((await s.send("GET", "/api/registration", undefined, second)).body.server).toBeNull();
    expect((await s.send("PUT", "/api/registration", { open: false }, second)).status).toBe(403);

    expect((await s.send("PUT", "/api/registration", { open: false }, owner)).status).toBe(200);
    expect((await s.register("third@example.org")).status).toBe(403);
    // Invites belong to app.nooops.dev only.
    expect((await s.send("POST", "/api/invites", {}, owner)).status).toBe(404);
  });

  it("keeps REGISTRATION_MODE=closed final", async () => {
    const s = await start("closed");
    expect((await s.send("GET", "/api/auth/registration")).body.state).toBe("closed");
    expect((await s.register("owner@example.org")).status).toBe(403);
  });
});
