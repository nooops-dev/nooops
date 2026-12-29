import { afterEach, describe, expect, it } from "vitest";
import { mkdtempSync, readFileSync, rmSync, mkdirSync, writeFileSync, existsSync, statSync } from "node:fs";
import { spawnSync } from "node:child_process";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { startNodeServer, type RunningNodeServer } from "./node-server.js";
import {
  encryptWithAad,
  fromBase32,
  generateToken,
  generateTotpAtStep,
  generateTotpSecretBase32,
  importKek,
  sha256Hex,
} from "./crypto.js";
import { sshHostInstallScript, sshHostWindowsInstallScript } from "./ssh.js";
import { accountErasure } from "./erasure.js";

const SAMPLE_HOST_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl";
const SAMPLE_CLIENT_KEY =
  "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIN0z9k8sQ2mW1rT7uV4xY6zB3cD5eF8gH1jK2lM4nP6q";

const tempDirs: string[] = [];
const servers: RunningNodeServer[] = [];

function makeTempDir(): string {
  const dir = mkdtempSync(join(tmpdir(), "nooops-ssh-test-"));
  tempDirs.push(dir);
  return dir;
}

afterEach(async () => {
  while (servers.length > 0) {
    await servers.pop()!.close();
  }
  while (tempDirs.length > 0) {
    rmSync(tempDirs.pop()!, { recursive: true, force: true });
  }
});

async function seedAdminSession(
  srv: RunningNodeServer,
  dataDir: string,
  opts?: { adminId?: string; email?: string; sessionId?: string },
) {
  const adminId = opts?.adminId ?? "admin-ssh-1";
  const email = opts?.email ?? "ssh-owner@example.org";
  const sessionId = opts?.sessionId ?? `sess-${adminId}`;
  const totpSecret = generateTotpSecretBase32();
  const kekB64 = readFileSync(join(dataDir, "kek.key"), "utf8").trim();
  const kek = await importKek(kekB64);
  const encTotp = await encryptWithAad(kek, totpSecret, `totp|${adminId}`);
  const nowSec = Math.floor(Date.now() / 1000);
  await srv.vault.d1
    .prepare(
      `INSERT INTO admins (id, username, password_hash, password_salt, totp_secret_enc, totp_iv, email_verified, totp_enabled, created_at)
       VALUES (?, ?, 'h', 's', ?, ?, 1, 1, ?)`,
    )
    .bind(adminId, email, encTotp.ciphertextB64, encTotp.ivB64, nowSec)
    .run();

  const sessionToken = generateToken("sess_", 24);
  const csrfToken = generateToken("csrf_", 24);
  const sessionHash = await sha256Hex(sessionToken);
  await srv.vault.d1
    .prepare(
      `INSERT INTO sessions (id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
    )
    .bind(sessionId, adminId, sessionHash, csrfToken, nowSec + 3600, nowSec, nowSec)
    .run();

  return {
    adminId,
    totpSecret,
    headers: {
      "content-type": "application/json",
      cookie: `nooops_session=${sessionToken}`,
      "x-csrf-token": csrfToken,
      origin: srv.url,
    },
    async totp(offset = 0) {
      const step = Math.floor(Date.now() / 30_000) + offset;
      return generateTotpAtStep(fromBase32(totpSecret), step);
    },
  };
}

async function createTestServer(registrationMode: "single" | "open" = "single") {
  const root = makeTempDir();
  const publicDir = join(root, "public");
  mkdirSync(publicDir, { recursive: true });
  writeFileSync(join(publicDir, "index.html"), "<!doctype html><title>Test</title>");

  const dataDir = join(root, "data");
  const srv = await startNodeServer({
    host: "127.0.0.1",
    port: 0,
    dataDir,
    migrationsDir: join(process.cwd(), "migrations"),
    publicDir,
    registrationMode,
  });
  servers.push(srv);
  return { srv, dataDir };
}

describe("NoOops SSH Knock end-to-end", () => {
  it("supports register -> knock -> approve -> poll -> authorized-keys sync -> revoke, and blocks root", async () => {
    const { srv, dataDir } = await createTestServer("single");
    const admin = await seedAdminSession(srv, dataDir);

    // 1. Registering a host with "root" in allowed_users is rejected
    const rootHostRes = await fetch(`${srv.url}/api/ssh-hosts`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        slug: "devbox",
        hostname: "devbox.example.ts.net",
        port: 22,
        allowed_users: ["root"],
        host_pubkey: SAMPLE_HOST_KEY,
        totp_code: await admin.totp(),
      }),
    });
    expect(rootHostRes.status).toBe(400);

    // 2. Registering a valid host returns a one-time nooops_host_ token
    const regRes = await fetch(`${srv.url}/api/ssh-hosts`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        slug: "devbox",
        hostname: "devbox.example.ts.net",
        port: 2222,
        allowed_users: ["deploy"],
        host_pubkey: SAMPLE_HOST_KEY,
        totp_code: await admin.totp(),
      }),
    });
    expect(regRes.status).toBe(201);
    const regJson = (await regRes.json()) as {
      host: { id: string; slug: string; port: number; allowed_users: string[] };
      host_token: string;
    };
    expect(regJson.host.slug).toBe("devbox");
    expect(regJson.host.port).toBe(2222);
    expect(regJson.host_token.startsWith("nooops_host_")).toBe(true);

    // 3. Host token cannot access vault secrets API
    const secretProbe = await fetch(`${srv.url}/api/secrets`, {
      headers: { authorization: `Bearer ${regJson.host_token}` },
    });
    expect(secretProbe.status).toBe(401);

    // 4. Knock requesting root is rejected
    const rootKnock = await fetch(`${srv.url}/api/ssh/knock/start`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        public_key: SAMPLE_CLIENT_KEY,
        device_name: "laptop-win",
        host_hint: "devbox",
        linux_user: "root",
      }),
    });
    expect(rootKnock.status).toBe(400);

    // 5. Valid SSH knock starts pending request with SHA256 fingerprint
    const startRes = await fetch(`${srv.url}/api/ssh/knock/start`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        public_key: SAMPLE_CLIENT_KEY,
        device_name: "laptop-win",
        host_hint: "devbox",
        linux_user: "deploy",
      }),
    });
    expect(startRes.status).toBe(200);
    const startJson = (await startRes.json()) as {
      user_code: string;
      device_code: string;
      confirmation_phrase: string;
      fingerprint: string;
    };
    expect(startJson.fingerprint.startsWith("SHA256:")).toBe(true);

    // 6. Admin looks up pending knock via /api/device/pending
    const pendRes = await fetch(
      `${srv.url}/api/device/pending?code=${encodeURIComponent(startJson.user_code)}`,
      { headers: admin.headers },
    );
    expect(pendRes.status).toBe(200);
    const pendJson = (await pendRes.json()) as {
      request: { kind: string; ssh_fingerprint: string; ssh_host_hint: string };
    };
    expect(pendJson.request.kind).toBe("ssh");
    expect(pendJson.request.ssh_fingerprint).toBe(startJson.fingerprint);
    expect(pendJson.request.ssh_host_hint).toBe("devbox");

    // 7. Admin approves SSH knock with TOTP
    const approveRes = await fetch(`${srv.url}/api/device/approve`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        user_code: startJson.user_code,
        ssh_host_id: regJson.host.id,
        ssh_linux_user: "deploy",
        ttl_seconds: 3600,
        totp_code: await admin.totp(),
      }),
    });
    expect(approveRes.status).toBe(200);

    // 8. Client polls and receives host details + host_pubkey
    const pollRes = await fetch(`${srv.url}/api/ssh/knock/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: startJson.device_code }),
    });
    expect(pollRes.status).toBe(200);
    const pollJson = (await pollRes.json()) as {
      status: string;
      linux_user: string;
      host: { slug: string; hostname: string; port: number; host_pubkey: string };
    };
    expect(pollJson.status).toBe("approved");
    expect(pollJson.linux_user).toBe("deploy");
    expect(pollJson.host.slug).toBe("devbox");
    expect(pollJson.host.port).toBe(2222);

    // 9. Host sync endpoint returns the approved key (plain text & JSON) and blocks root
    const syncTextRes = await fetch(`${srv.url}/api/ssh/host/authorized-keys?user=deploy`, {
      headers: { authorization: `Bearer ${regJson.host_token}` },
    });
    expect(syncTextRes.status).toBe(200);
    const syncText = await syncTextRes.text();
    expect(syncText).toContain(SAMPLE_CLIENT_KEY);
    expect(syncText).toContain("nooops:laptop-win");

    const syncJsonRes = await fetch(`${srv.url}/api/ssh/host/authorized-keys`, {
      headers: { authorization: `Bearer ${regJson.host_token}` },
    });
    expect(syncJsonRes.status).toBe(200);
    const syncJson = (await syncJsonRes.json()) as { users: Record<string, string[]> };
    expect(syncJson.users.deploy?.length).toBe(1);

    const syncRootRes = await fetch(`${srv.url}/api/ssh/host/authorized-keys?user=root`, {
      headers: { authorization: `Bearer ${regJson.host_token}` },
    });
    expect(syncRootRes.status).toBe(403);

    // 9b. 1-tap Lock Host immediately blanks authorized-keys and sets locked: true; Unlock (with TOTP) restores
    const lockRes = await fetch(`${srv.url}/api/ssh-hosts/${regJson.host.id}/lock`, {
      method: "POST",
      headers: admin.headers,
    });
    expect(lockRes.status).toBe(200);

    const lockedSyncJson = (await (
      await fetch(`${srv.url}/api/ssh/host/authorized-keys`, {
        headers: { authorization: `Bearer ${regJson.host_token}` },
      })
    ).json()) as { locked: boolean; users: Record<string, string[]> };
    expect(lockedSyncJson.locked).toBe(true);
    expect(lockedSyncJson.users.deploy).toEqual([]);

    const unlockNoTotp = await fetch(`${srv.url}/api/ssh-hosts/${regJson.host.id}/unlock`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({}),
    });
    expect(unlockNoTotp.status).toBe(400);

    const unlockRes = await fetch(`${srv.url}/api/ssh-hosts/${regJson.host.id}/unlock`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({ totp_code: await admin.totp() }),
    });
    expect(unlockRes.status).toBe(200);

    const unlockedSyncJson = (await (
      await fetch(`${srv.url}/api/ssh/host/authorized-keys`, {
        headers: { authorization: `Bearer ${regJson.host_token}` },
      })
    ).json()) as { locked: boolean; users: Record<string, string[]> };
    expect(unlockedSyncJson.locked).toBe(false);
    expect(unlockedSyncJson.users.deploy?.length).toBe(1);

    // 10. Revoking the key immediately removes it from authorized-keys sync
    const keysRes = await fetch(`${srv.url}/api/ssh-keys`, { headers: admin.headers });
    const keysJson = (await keysRes.json()) as { keys: Array<{ id: string }> };
    expect(keysJson.keys.length).toBe(1);

    const revRes = await fetch(`${srv.url}/api/ssh-keys/${keysJson.keys[0]!.id}`, {
      method: "DELETE",
      headers: admin.headers,
    });
    expect(revRes.status).toBe(200);

    const syncAfterRevoke = await fetch(`${srv.url}/api/ssh/host/authorized-keys?user=deploy`, {
      headers: { authorization: `Bearer ${regJson.host_token}` },
    });
    expect(syncAfterRevoke.status).toBe(200);
    expect((await syncAfterRevoke.text()).trim()).toBe("");

    // 11. /ssh-host.sh and /ssh-host.ps1 installer scripts are served cleanly
    const scriptRes = await fetch(`${srv.url}/ssh-host.sh`);
    expect(scriptRes.status).toBe(200);
    const scriptBody = await scriptRes.text();
    expect(scriptBody).toContain("nooops-ssh-sync");
    expect(scriptBody).toContain("/api/ssh/host/enroll/start");

    const psRes = await fetch(`${srv.url}/ssh-host.ps1`);
    expect(psRes.status).toBe(200);
    const psBody = await psRes.text();
    expect(psBody).toContain("NoOopsSshSync");
    expect(psBody).toContain("/api/ssh/host/enroll/start");

    // 12. 1-command host auto-enrollment: enroll/start -> pending -> approve (with edits) -> enroll/poll -> PATCH edit
    const enrollStart = await fetch(`${srv.url}/api/ssh/host/enroll/start`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({
        slug: "win-box",
        hostname: "win-box.example.ts.net",
        port: 22,
        host_pubkey: SAMPLE_HOST_KEY,
        allowed_users: ["alice"],
        os: "windows/10.0",
      }),
    });
    expect(enrollStart.status).toBe(200);
    const enrollStartJson = (await enrollStart.json()) as {
      user_code: string;
      device_code: string;
      fingerprint: string;
    };
    expect(enrollStartJson.fingerprint.startsWith("SHA256:")).toBe(true);

    const enrollPend = await fetch(
      `${srv.url}/api/device/pending?code=${encodeURIComponent(enrollStartJson.user_code)}`,
      { headers: admin.headers },
    );
    expect(enrollPend.status).toBe(200);
    const enrollPendJson = (await enrollPend.json()) as {
      request: { kind: string; ssh_hostname: string; ssh_port: number };
    };
    expect(enrollPendJson.request.kind).toBe("ssh_host");
    expect(enrollPendJson.request.ssh_hostname).toBe("win-box.example.ts.net");

    const enrollApprove = await fetch(`${srv.url}/api/device/approve`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        user_code: enrollStartJson.user_code,
        ssh_slug: "work-win",
        ssh_hostname: "work-win.example.ts.net",
        ssh_port: 2200,
        ssh_allowed_users: ["alice", "builder"],
        totp_code: await admin.totp(),
      }),
    });
    expect(enrollApprove.status).toBe(200);

    const enrollPoll = await fetch(`${srv.url}/api/ssh/host/enroll/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: enrollStartJson.device_code }),
    });
    expect(enrollPoll.status).toBe(200);
    const enrollPollJson = (await enrollPoll.json()) as {
      status: string;
      host_token: string;
      slug: string;
      port: number;
    };
    expect(enrollPollJson.status).toBe("approved");
    expect(enrollPollJson.host_token.startsWith("nooops_host_")).toBe(true);
    expect(enrollPollJson.slug).toBe("work-win");
    expect(enrollPollJson.port).toBe(2200);

    // 13. PATCH /api/ssh-hosts/:id edits host details with TOTP
    const patchRes = await fetch(`${srv.url}/api/ssh-hosts/${regJson.host.id}`, {
      method: "PATCH",
      headers: admin.headers,
      body: JSON.stringify({
        slug: "home-devbox",
        hostname: "home-devbox.example.ts.net",
        port: 2222,
        allowed_users: ["deploy", "ops"],
        totp_code: await admin.totp(),
      }),
    });
    expect(patchRes.status).toBe(200);
  });

  it("enforces multi-tenant isolation on target_admin_id and blocks cross-kind /api/device/poll", async () => {
    const { srv, dataDir } = await createTestServer("open");
    const tenantA = await seedAdminSession(srv, dataDir, {
      adminId: "admin-tenant-a",
      email: "tenant-a@example.org",
    });
    const tenantB = await seedAdminSession(srv, dataDir, {
      adminId: "admin-tenant-b",
      email: "tenant-b@example.org",
    });

    // Seed an active API device token belonging to Tenant A
    const nowSec = Math.floor(Date.now() / 1000);
    const devTokenA = generateToken("nooops_dev_", 32);
    const devHashA = await sha256Hex(devTokenA);
    await srv.vault.d1
      .prepare(
        `INSERT INTO devices (id, owner_admin_id, name, os, token_hash, scopes_json, ip_created, last_ip, last_seen_at, created_at)
         VALUES ('dev-a-1', ?, 'laptop-a', 'linux', ?, '["org/repo"]', '127.0.0.1', '127.0.0.1', ?, ?)`,
      )
      .bind(tenantA.adminId, devHashA, nowSec, nowSec)
      .run();

    // Register an SSH host on Tenant A and one on Tenant B
    const hostARes = await fetch(`${srv.url}/api/ssh-hosts`, {
      method: "POST",
      headers: tenantA.headers,
      body: JSON.stringify({
        slug: "prod",
        hostname: "prod-a.example.org",
        port: 22,
        allowed_users: ["deploy"],
        host_pubkey: SAMPLE_HOST_KEY,
        totp_code: await tenantA.totp(),
      }),
    });
    expect(hostARes.status).toBe(201);
    const hostA = ((await hostARes.json()) as { host: { id: string } }).host;

    const hostBRes = await fetch(`${srv.url}/api/ssh-hosts`, {
      method: "POST",
      headers: tenantB.headers,
      body: JSON.stringify({
        slug: "prod",
        hostname: "prod-b.example.org",
        port: 22,
        allowed_users: ["deploy"],
        host_pubkey: SAMPLE_HOST_KEY,
        totp_code: await tenantB.totp(),
      }),
    });
    expect(hostBRes.status).toBe(201);
    const hostB = ((await hostBRes.json()) as { host: { id: string } }).host;

    // Tenant A's client initiates an SSH knock authenticated with Tenant A's device token
    const knockRes = await fetch(`${srv.url}/api/ssh/knock/start`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${devTokenA}`,
      },
      body: JSON.stringify({
        public_key: SAMPLE_CLIENT_KEY,
        device_name: "laptop-a",
        host_hint: "prod",
        linux_user: "deploy",
      }),
    });
    expect(knockRes.status).toBe(200);
    const knock = (await knockRes.json()) as { user_code: string; device_code: string };

    // Tenant B CANNOT view, deny, or approve Tenant A's tenant-bound request
    const pendB = await fetch(
      `${srv.url}/api/device/pending?code=${encodeURIComponent(knock.user_code)}`,
      { headers: tenantB.headers },
    );
    expect(pendB.status).toBe(404);

    const denyB = await fetch(`${srv.url}/api/device/deny`, {
      method: "POST",
      headers: tenantB.headers,
      body: JSON.stringify({ user_code: knock.user_code }),
    });
    expect(denyB.status).toBe(404);

    const approveB = await fetch(`${srv.url}/api/device/approve`, {
      method: "POST",
      headers: tenantB.headers,
      body: JSON.stringify({
        user_code: knock.user_code,
        ssh_host_id: hostB.id,
        ssh_linux_user: "deploy",
        totp_code: await tenantB.totp(),
      }),
    });
    expect(approveB.status).toBe(404);

    // Tenant A CAN view and approve it
    const pendA = await fetch(
      `${srv.url}/api/device/pending?code=${encodeURIComponent(knock.user_code)}`,
      { headers: tenantA.headers },
    );
    expect(pendA.status).toBe(200);

    const approveA = await fetch(`${srv.url}/api/device/approve`, {
      method: "POST",
      headers: tenantA.headers,
      body: JSON.stringify({
        user_code: knock.user_code,
        ssh_host_id: hostA.id,
        ssh_linux_user: "deploy",
        totp_code: await tenantA.totp(),
      }),
    });
    expect(approveA.status).toBe(200);

    // Cross-kind check (H-3): POST /api/device/poll MUST reject nsk_ and nsh_ codes
    const crossDevicePoll = await fetch(`${srv.url}/api/device/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: knock.device_code }),
    });
    expect(crossDevicePoll.status).toBe(400);
    expect(await crossDevicePoll.json()).toEqual({ error: "invalid_grant" });

    // And the legitimate SSH knock poll still succeeds for Tenant A
    const sshPoll = await fetch(`${srv.url}/api/ssh/knock/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: knock.device_code }),
    });
    expect(sshPoll.status).toBe(200);

    // Also verify nsh_ host enrollment code is rejected by /api/device/poll and bound to Tenant A
    const enrollRes = await fetch(`${srv.url}/api/ssh/host/enroll/start`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        authorization: `Bearer ${devTokenA}`,
      },
      body: JSON.stringify({
        slug: "box-a",
        hostname: "box-a.example.org",
        port: 22,
        host_pubkey: SAMPLE_HOST_KEY,
        allowed_users: ["deploy"],
      }),
    });
    expect(enrollRes.status).toBe(200);
    const enroll = (await enrollRes.json()) as { user_code: string; device_code: string };

    const enrollPendB = await fetch(
      `${srv.url}/api/device/pending?code=${encodeURIComponent(enroll.user_code)}`,
      { headers: tenantB.headers },
    );
    expect(enrollPendB.status).toBe(404);

    const enrollApproveA = await fetch(`${srv.url}/api/device/approve`, {
      method: "POST",
      headers: tenantA.headers,
      body: JSON.stringify({
        user_code: enroll.user_code,
        ssh_slug: "box-a",
        ssh_hostname: "box-a.example.org",
        ssh_port: 22,
        ssh_allowed_users: ["deploy"],
        totp_code: await tenantA.totp(),
      }),
    });
    expect(enrollApproveA.status).toBe(200);

    const crossEnrollPoll = await fetch(`${srv.url}/api/device/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: enroll.device_code }),
    });
    expect(crossEnrollPoll.status).toBe(400);
    expect(await crossEnrollPoll.json()).toEqual({ error: "invalid_grant" });
  });

  it("revokes removed users' SSH keys on PATCH, enforces locked_at on approve & poll, and fails closed on invalid ttl_seconds / port", async () => {
    const { srv, dataDir } = await createTestServer("single");
    const admin = await seedAdminSession(srv, dataDir);

    const regRes = await fetch(`${srv.url}/api/ssh-hosts`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        slug: "bastion",
        hostname: "bastion.example.org",
        port: 2222,
        allowed_users: ["deploy", "ops"],
        host_pubkey: SAMPLE_HOST_KEY,
        totp_code: await admin.totp(),
      }),
    });
    expect(regRes.status).toBe(201);
    const { host, host_token: hostToken } = (await regRes.json()) as {
      host: { id: string; port: number };
      host_token: string;
    };

    // Mint active SSH keys for both "deploy" and "ops"
    for (const linuxUser of ["deploy", "ops"]) {
      const start = (await (
        await fetch(`${srv.url}/api/ssh/knock/start`, {
          method: "POST",
          headers: { "content-type": "application/json" },
          body: JSON.stringify({
            public_key: SAMPLE_CLIENT_KEY,
            device_name: `dev-${linuxUser}`,
            host_hint: "bastion",
            linux_user: linuxUser,
          }),
        })
      ).json()) as { user_code: string; device_code: string };

      const appRes = await fetch(`${srv.url}/api/device/approve`, {
        method: "POST",
        headers: admin.headers,
        body: JSON.stringify({
          user_code: start.user_code,
          ssh_host_id: host.id,
          ssh_linux_user: linuxUser,
          ttl_seconds: 3600,
          totp_code: await admin.totp(),
        }),
      });
      expect(appRes.status).toBe(200);

      const pollRes = await fetch(`${srv.url}/api/ssh/knock/poll`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ device_code: start.device_code }),
      });
      expect(pollRes.status).toBe(200);
    }

    // Fail closed on invalid port in PATCH
    const badPortPatch = await fetch(`${srv.url}/api/ssh-hosts/${host.id}`, {
      method: "PATCH",
      headers: admin.headers,
      body: JSON.stringify({
        slug: "bastion",
        hostname: "bastion.example.org",
        port: 70000,
        allowed_users: ["deploy"],
        totp_code: await admin.totp(),
      }),
    });
    expect(badPortPatch.status).toBe(400);

    // PATCH omitting port preserves port 2222, deduplicates allowed_users case-insensitively, and revokes removed user "ops"
    const patchRes = await fetch(`${srv.url}/api/ssh-hosts/${host.id}`, {
      method: "PATCH",
      headers: admin.headers,
      body: JSON.stringify({
        slug: "bastion",
        hostname: "bastion.example.org",
        allowed_users: ["deploy", "Deploy"],
        totp_code: await admin.totp(),
      }),
    });
    expect(patchRes.status).toBe(200);

    const hostsAfterPatch = (await (
      await fetch(`${srv.url}/api/ssh-hosts`, { headers: admin.headers })
    ).json()) as { hosts: Array<{ id: string; port: number; allowed_users: string[] }> };
    expect(hostsAfterPatch.hosts[0]?.port).toBe(2222);
    expect(hostsAfterPatch.hosts[0]?.allowed_users).toEqual(["deploy"]);

    const keysAfterPatch = (await (
      await fetch(`${srv.url}/api/ssh-keys`, { headers: admin.headers })
    ).json()) as { keys: Array<{ linux_user: string; revoked_at: number | null }> };
    const opsKey = keysAfterPatch.keys.find((k) => k.linux_user === "ops");
    const deployKey = keysAfterPatch.keys.find((k) => k.linux_user === "deploy");
    expect(opsKey?.revoked_at).not.toBeNull();
    expect(deployKey?.revoked_at).toBeNull();

    const syncAfterPatch = (await (
      await fetch(`${srv.url}/api/ssh/host/authorized-keys`, {
        headers: { authorization: `Bearer ${hostToken}` },
      })
    ).json()) as { users: Record<string, string[]> };
    expect(Object.keys(syncAfterPatch.users)).toEqual(["deploy"]);
    expect(syncAfterPatch.users.deploy?.length).toBe(1);

    // Fail closed (400) on ttl_seconds = 0 and ttl_seconds = -5
    const ttlKnock = (await (
      await fetch(`${srv.url}/api/ssh/knock/start`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({
          public_key: SAMPLE_CLIENT_KEY,
          device_name: "ttl-check",
          host_hint: "bastion",
          linux_user: "deploy",
        }),
      })
    ).json()) as { user_code: string; device_code: string };

    for (const badTtl of [0, -5, 999_999_999]) {
      const badTtlRes = await fetch(`${srv.url}/api/device/approve`, {
        method: "POST",
        headers: admin.headers,
        body: JSON.stringify({
          user_code: ttlKnock.user_code,
          ssh_host_id: host.id,
          ssh_linux_user: "deploy",
          ttl_seconds: badTtl,
          totp_code: await admin.totp(),
        }),
      });
      expect(badTtlRes.status).toBe(400);
    }

    // Lock host -> /api/device/approve rejects with 409
    await fetch(`${srv.url}/api/ssh-hosts/${host.id}/lock`, {
      method: "POST",
      headers: admin.headers,
    });

    const approveWhileLocked = await fetch(`${srv.url}/api/device/approve`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        user_code: ttlKnock.user_code,
        ssh_host_id: host.id,
        ssh_linux_user: "deploy",
        ttl_seconds: 600,
        totp_code: await admin.totp(),
      }),
    });
    expect(approveWhileLocked.status).toBe(409);

    // Unlock -> approve -> lock before client polls -> /api/ssh/knock/poll rejects with 403
    await fetch(`${srv.url}/api/ssh-hosts/${host.id}/unlock`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({ totp_code: await admin.totp() }),
    });

    const approveAfterUnlock = await fetch(`${srv.url}/api/device/approve`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        user_code: ttlKnock.user_code,
        ssh_host_id: host.id,
        ssh_linux_user: "deploy",
        ttl_seconds: 600,
        totp_code: await admin.totp(),
      }),
    });
    expect(approveAfterUnlock.status).toBe(200);

    await fetch(`${srv.url}/api/ssh-hosts/${host.id}/lock`, {
      method: "POST",
      headers: admin.headers,
    });

    const pollWhileLocked = await fetch(`${srv.url}/api/ssh/knock/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: ttlKnock.device_code }),
    });
    expect(pollWhileLocked.status).toBe(403);
    const pollLockedBody = (await pollWhileLocked.json()) as { status: string };
    expect(pollLockedBody.status).toBe("denied");
  });

  it("generates hardened Linux (/ssh-host.sh) and Windows (/ssh-host.ps1) host scripts and cleans push rate limits on erasure", () => {
    // Origin normalization blocks non-http(s) and strips paths/queries/quotes
    const fallbackLinux = sshHostInstallScript("javascript:alert(1)");
    expect(fallbackLinux).toContain("https://app.nooops.dev");
    expect(fallbackLinux).not.toContain("javascript:");

    const linux = sshHostInstallScript("https://vault.example.org/some/path?foo='bar'");
    expect(linux).toContain("DEFAULT_NOOOPS_ORIGIN='https://vault.example.org'");
    expect(linux).toContain('NOOOPS_URL="${NOOOPS_URL:-$DEFAULT_NOOOPS_ORIGIN}"');
    expect(linux).not.toContain("some/path");

    // /etc/nooops kept at 0755 (never 0700), ssh-host.env created at 0600, no `source /etc/nooops/ssh-host.env`
    expect(linux).toContain("install -d -m 0755 -o root -g root /etc/nooops");
    expect(linux).not.toContain("0700 /etc/nooops");
    expect(linux).toContain("install -m 0600 -o root -g root /dev/null /etc/nooops/ssh-host.env");
    expect(linux).not.toContain("source /etc/nooops/ssh-host.env");

    // OpenSSH 9.8+/10.0+ sshd-session kick support, 05-nooops-keys.conf drop-in, initial sync before sshd_config, chmod 0644
    expect(linux).toContain('pkill -TERM -u "$u" -f "^sshd(-session)?:"');
    expect(linux).toContain("--max-redirs 0");
    expect(linux).toContain("/usr/local/bin/nooops-ssh-sync --initial");
    expect(linux).toContain("/etc/ssh/sshd_config.d/05-nooops-keys.conf");
    expect(linux).toContain("Wants=network-online.target");
    expect(linux).toContain("TimeoutStartSec=20s");
    expect(linux).toContain("os.chmod(tmp, 0o644)");
    expect(linux).toContain("fs.chmodSync(tmp, 0o644)");

    // Validate bash syntax on both outer /ssh-host.sh and inner /usr/local/bin/nooops-ssh-sync
    const outerCheck = spawnSync("bash", ["-n"], { input: linux, encoding: "utf8" });
    expect(outerCheck.status, outerCheck.stderr).toBe(0);

    const syncMatch = /cat > \/usr\/local\/bin\/nooops-ssh-sync <<'SYNCEOF'\n([\s\S]*?)\nSYNCEOF/.exec(linux);
    expect(syncMatch?.[1]).toBeTruthy();
    const innerCheck = spawnSync("bash", ["-n"], { input: syncMatch![1]!, encoding: "utf8" });
    expect(innerCheck.status, innerCheck.stderr).toBe(0);

    // Windows /ssh-host.ps1 checks: UTF-8 without BOM, well-known SIDs, global top + Match Group administrators, safe kick
    const win = sshHostWindowsInstallScript("https://vault.example.org/extra");
    expect(win).toContain("[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12");
    expect(win).toContain("-MaximumRedirection 0");
    expect(win).toContain("[System.Text.UTF8Encoding]::new($false)");
    expect(win).not.toContain("Set-Content");
    expect(win).not.toContain("-Encoding UTF8");
    expect(win).toContain("*S-1-5-18");
    expect(win).toContain("*S-1-5-32-544");
    expect(win).toContain("*S-1-5-11:(RX)");
    expect(win).toContain("# nooops-admin:start");
    expect(win).toContain("__PROGRAMDATA__/ssh/administrators_authorized_keys __PROGRAMDATA__/ssh/nooops_keys/%u");
    expect(win).toContain("Get-CimInstance Win32_Process -Filter \"Name='sshd.exe' OR Name='sshd-session.exe'\"");
    expect(win).toContain("GetOwner");
    expect(win).toContain("$svc -and $svc.ProcessId -gt 0");

    // Erasure includes approver_test and ssh_push rate limit cleanup
    expect(accountErasure.some((sql) => sql.includes("approver_test:"))).toBe(true);
    expect(accountErasure.some((sql) => sql.includes("ssh-push:") || sql.includes("ssh_push:"))).toBe(true);

    // Execute both embedded python3 and node sync engines in a temp sandbox (with umask 077)
    const pyMatch = /KICK_USERS="\$\(python3 -c '([\s\S]*?)' "\$TMP_JSON" "\$INITIAL_SYNC"\)"/.exec(syncMatch![1]!);
    const nodeMatch = /KICK_USERS="\$\("\$SYNC_NODE" -e '([\s\S]*?)' "\$TMP_JSON" "\$INITIAL_SYNC"\)"/.exec(syncMatch![1]!);
    expect(pyMatch?.[1]).toBeTruthy();
    expect(nodeMatch?.[1]).toBeTruthy();

    for (const [runtime, bin, rawCode] of [
      ["python3", "python3", pyMatch![1]!],
      ["node", process.execPath, nodeMatch![1]!],
    ] as const) {
      const box = makeTempDir();
      const keysDir = join(box, "nooops_keys");
      mkdirSync(keysDir, { recursive: true });
      const code = rawCode.replaceAll("/etc/ssh/nooops_keys", keysDir);
      const jsonPath = join(box, "sync.json");

      const runEngine = (payload: unknown, initial = "0") => {
        writeFileSync(jsonPath, typeof payload === "string" ? payload : JSON.stringify(payload));
        const flag = runtime === "python3" ? "-c" : "-e";
        return spawnSync(
          "bash",
          ["-c", 'umask 077; exec "$0" "$1" "$2" "$3" "$4"', bin, flag, code, jsonPath, initial],
          { encoding: "utf8" },
        );
      };

      // Initial sync fails non-zero on invalid JSON
      const badInit = runEngine("{not-json", "1");
      expect(badInit.status, `${runtime} --initial invalid json`).not.toBe(0);

      // Sync writes valid key with 0644 (despite umask 077), drops AuthorizedKeys options injection, and supports uppercase/dots
      const r1 = runEngine({
        locked: false,
        users: {
          "Deploy.User": [
            `${SAMPLE_CLIENT_KEY} nooops:laptop`,
            `command="/bin/sh" ${SAMPLE_CLIENT_KEY}`,
          ],
          ops: [`${SAMPLE_CLIENT_KEY} nooops:ops-box`],
        },
      });
      expect(r1.status, `${runtime} r1: ${r1.stderr}`).toBe(0);
      expect(r1.stdout).toBe("");
      const deployFile = join(keysDir, "Deploy.User");
      expect(readFileSync(deployFile, "utf8")).toBe(`${SAMPLE_CLIENT_KEY} nooops:laptop\n`);
      expect(statSync(deployFile).mode & 0o777).toBe(0o644);

      // Lock host (empty key arrays) kicks active users ONCE, then subsequent sync while still locked does NOT re-kick
      const r2 = runEngine({ locked: true, users: { "Deploy.User": [], ops: [] } });
      expect(r2.status, `${runtime} r2: ${r2.stderr}`).toBe(0);
      expect(r2.stdout.split(" ").sort()).toEqual(["Deploy.User", "ops"]);

      const r3 = runEngine({ locked: true, users: { "Deploy.User": [], ops: [] } });
      expect(r3.status).toBe(0);
      expect(r3.stdout).toBe("");

      // Removing "ops" from allowed_users deletes stale file on disk and kicks "ops"
      const r4 = runEngine({ locked: false, users: { "Deploy.User": [`${SAMPLE_CLIENT_KEY} nooops:laptop`] } });
      expect(r4.status).toBe(0);
      expect(existsSync(join(keysDir, "ops"))).toBe(false);
      expect(r4.stdout).toBe("ops");
    }
  });

  it("does not burn approved SSH knock or host-enroll requests when host is locked or slug conflicts, and sanitizes bidi/ANSI text", async () => {
    const { srv, dataDir } = await createTestServer("single");
    const admin = await seedAdminSession(srv, dataDir);

    const regRes = await fetch(`${srv.url}/api/ssh-hosts`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        slug: "prod-box",
        hostname: "prod.example.ts.net",
        port: 22,
        allowed_users: ["deploy"],
        host_pubkey: SAMPLE_HOST_KEY,
        totp_code: await admin.totp(),
      }),
    });
    expect(regRes.status).toBe(201);
    const hostId = ((await regRes.json()) as { host: { id: string } }).host.id;

    // Start knock with bidi/ANSI spoofing in device_name and user-agent
    const knockRes = await fetch(`${srv.url}/api/ssh/knock/start`, {
      method: "POST",
      headers: {
        "content-type": "application/json",
        "user-agent": "ssh-cli\u00ad\x9b/1.0",
      },
      body: JSON.stringify({
        public_key: SAMPLE_CLIENT_KEY,
        device_name: "dev\u202e\x1b[32mlaptop",
        host_hint: "prod-box",
        linux_user: "deploy",
      }),
    });
    expect(knockRes.status).toBe(200);
    const knock = (await knockRes.json()) as { user_code: string; device_code: string };

    const storedReq = await srv.vault.d1
      .prepare("SELECT user_agent, ssh_device_name FROM device_requests WHERE user_code = ?")
      .bind(knock.user_code)
      .first<{ user_agent: string; ssh_device_name: string }>();
    expect(storedReq?.user_agent).toBe("ssh-cli/1.0");
    expect(storedReq?.ssh_device_name).toBe("devlaptop");

    // Approve knock, then lock host BEFORE client polls
    const approveRes = await fetch(`${srv.url}/api/device/approve`, {
      method: "POST",
      headers: admin.headers,
      body: JSON.stringify({
        user_code: knock.user_code,
        ssh_host_id: hostId,
        ssh_linux_user: "deploy",
        ttl_seconds: 3600,
        totp_code: await admin.totp(),
      }),
    });
    expect(approveRes.status).toBe(200);

    expect((await fetch(`${srv.url}/api/ssh-hosts/${hostId}/lock`, { method: "POST", headers: admin.headers })).status).toBe(
      200,
    );

    // Poll while host is locked returns 403 WITHOUT burning status to 'consumed'
    const lockedPoll = await fetch(`${srv.url}/api/ssh/knock/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: knock.device_code }),
    });
    expect(lockedPoll.status).toBe(403);

    const statusWhileLocked = await srv.vault.d1
      .prepare("SELECT status FROM device_requests WHERE user_code = ?")
      .bind(knock.user_code)
      .first<{ status: string }>();
    expect(statusWhileLocked?.status).toBe("approved");

    // Unlock host -> same approved knock now succeeds cleanly!
    expect(
      (
        await fetch(`${srv.url}/api/ssh-hosts/${hostId}/unlock`, {
          method: "POST",
          headers: admin.headers,
          body: JSON.stringify({ totp_code: await admin.totp() }),
        })
      ).status,
    ).toBe(200);

    const unlockedPoll = await fetch(`${srv.url}/api/ssh/knock/poll`, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify({ device_code: knock.device_code }),
    });
    expect(unlockedPoll.status).toBe(200);
    expect(((await unlockedPoll.json()) as { status: string }).status).toBe("approved");
  });
});
