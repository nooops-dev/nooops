import { readFileSync, readdirSync } from "node:fs";
import { createRequire } from "node:module";
import { expect, it } from "vitest";
import { accountErasure } from "./erasure.js";
import { recordAudit } from "./audit.js";
import { checkAndIncrementRateLimit } from "./ratelimit.js";

const { DatabaseSync } = createRequire(import.meta.url)("node:sqlite") as typeof import("node:sqlite");

it("erases only the selected account, including legacy references, and permits fresh signup", async () => {
  const db = new DatabaseSync(":memory:");
  const migrations = new URL("../migrations/", import.meta.url);
  db.exec("PRAGMA foreign_keys = ON");
  for (const file of readdirSync(migrations).filter(f => f.endsWith(".sql")).sort()) {
    db.exec(readFileSync(new URL(file, migrations), "utf8"));
  }

  // Synthetic data only. The second account shares the same IP and a device ID prefix.
  for (const key of ["a", "ab"]) {
    db.exec(`
      INSERT INTO admins(id, username, recovery_email, password_hash, password_salt, totp_secret_enc, totp_iv, created_at)
        VALUES ('${key}', '${key}@example.org', '${key}-recovery@example.org', '', '', '', '', 0);
      INSERT INTO admin_deks(admin_id, wrapped_dek_b64, dek_iv_b64, kek_version, created_at, rotated_at)
        VALUES ('${key}', 'wrapped-${key}', 'iv-${key}', 1, 0, 0);
      INSERT INTO pending_approvers(id, owner_admin_id, label, token_hash, push_endpoint, push_p256dh, push_auth, passkey_credential_id, passkey_public_key, created_at, expires_at)
        VALUES ('${key}', '${key}', 'Pending Phone', 'pth-${key}', '', '', '', 'cred-${key}', '{}', 0, 900);
      INSERT INTO pending_email_changes(id, admin_id, kind, new_email, token_hash, failed_attempts, expires_at, created_at)
        VALUES ('${key}', '${key}', 'primary', 'next-${key}@example.org', 'eth-${key}', 0, 900, 0);
      INSERT INTO custom_services VALUES ('${key}', '${key}', '{}', 0);
      INSERT INTO github_sync_scope VALUES ('${key}', 'repo', 1, 0);
      INSERT INTO orgs (id, slug, display_name, is_personal, created_at, owner_admin_id) VALUES ('${key}', '${key}', '', 1, 0, '${key}');
      INSERT INTO repos(id, org_id, name, created_at) VALUES ('${key}', '${key}', 'repo', 0);
      INSERT INTO environments VALUES ('${key}', '${key}', 'test', 0);
      INSERT INTO secrets(id, org_id, repo_id, env_id, service, ciphertext_b64, iv_b64, key_length, updated_at)
        VALUES ('${key}', '${key}', '${key}', '${key}', 'test', '', '', 0, 0);
      INSERT INTO vault_items(id, org_id, repo_id, env_id, kind, name_enc, name_iv, size, created_at, updated_at, content_iv, content_enc)
        VALUES ('${key}', '${key}', '${key}', '${key}', 'note', '', '', 0, 0, 0, '', '');
      INSERT INTO inference_budgets(secret_id,policy) VALUES ('${key}', '{}');
      INSERT INTO gtoken_cache VALUES ('${key}', '', '', 1, 0);
      INSERT INTO sessions(id, admin_id, token_hash, csrf_token, expires_at, last_seen_at, created_at) VALUES ('${key}', '${key}', '${key}', '', 0, 0, 0);
      INSERT INTO github_connections (id, admin_id, github_login, token_enc, token_iv, kek_version, aad_version, updated_at)
        VALUES ('${key}', '${key}', 'login-${key}', '', '', 1, 1, 0);
      INSERT INTO recovery_codes VALUES ('${key}', '${key}', '', NULL);
      INSERT INTO email_verification_codes(id, admin_id, code_hash, expires_at, used_at, created_at, failed_attempts)
        VALUES ('${key}', '${key}', '', 0, NULL, 0, 0);
      INSERT INTO password_reset_tokens VALUES ('${key}', '${key}', '${key}', 0, NULL, 0);
      INSERT INTO devices(id, name, token_hash, scopes_json, ip_created, last_ip, last_seen_at, expires_at, revoked_at, created_at, owner_admin_id)
        VALUES ('d${key}', '', '${key}', '[]', '', '', 0, NULL, NULL, 0, '${key}');
      INSERT INTO device_requests(id,user_code,device_code_hash,confirmation_phrase,ip,user_agent,expires_at,created_at,approved_by_admin_id)
        VALUES ('${key}', '${key}', '${key}', '', '', '', 0, 0, '${key}');
      INSERT INTO rate_limits VALUES ('d${key}:${key}', 0, 1);
      INSERT INTO approvals(id, owner_admin_id, device_id, device_name, agent_label, request_hash, scope, service, method, host, path, rule_ids_json, summary, severity, created_at, expires_at)
        VALUES ('${key}', '${key}', 'd${key}', '', '', '', '', '', 'DELETE', '', '/', '[]', '', 'high', 0, 0);
      INSERT INTO approval_rules VALUES ('${key}', 'generic.delete', 0, 0);
      INSERT INTO approvers(id, owner_admin_id, token_hash, push_endpoint, push_p256dh, push_auth, passkey_credential_id, passkey_public_key, created_at)
        VALUES ('${key}', '${key}', '${key}', '', '', '', '', '{}', 0);
      INSERT INTO login_passkeys(id, admin_id, credential_id, public_key, name, created_at)
        VALUES ('${key}', '${key}', 'login-${key}', '{}', 'Laptop', 0);
      INSERT INTO login_passkey_challenges VALUES ('${key}', '${key}', '', 0);
      INSERT INTO approver_challenges VALUES ('${key}', 'enroll', '', 0);
      INSERT INTO approver_pair_codes(code_hash, owner_admin_id, label, expires_at, created_at)
        VALUES ('${key}', '${key}', 'Phone', 0, 0);
      INSERT INTO decoy_keys(id, owner_admin_id, device_id, token_hash, label, created_at)
        VALUES ('${key}', '${key}', 'd${key}', '${key}', 'Decoy', 0);
      INSERT INTO approval_pattern_grants(id, owner_admin_id, device_id, scope, service, method, host, path_prefix, created_at, expires_at)
        VALUES ('${key}', '${key}', 'd${key}', '${key}/repo', 'github', 'POST', 'api.github.com', '/repos/', 0, 900);
      INSERT INTO custom_approval_rules(id, owner_admin_id, service, method, path_prefix, summary, severity, enabled, created_at, updated_at)
        VALUES ('${key}', '${key}', 'github', 'DELETE', '/repos/', 'Custom delete rule', 'high', 1, 0, 0);
      INSERT INTO notifications(id, admin_id, kind, severity, title, body, repo_id, read_at, created_at)
        VALUES ('${key}', '${key}', 'repo_missing', 'warn', 'Repo removed', 'Move keys', '${key}', NULL, 0);
      INSERT INTO ssh_hosts(id, owner_admin_id, slug, hostname, port, host_pubkey, allowed_users_json, host_token_hash, last_synced_at, created_at)
        VALUES ('${key}', '${key}', 'host-${key}', 'host-${key}.example.org', 22, 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockHostKeyForTestingOnly1234567890ABCD', '["deploy"]', '${key}', NULL, 0);
      INSERT INTO invites(id, owner_admin_id, code_hash, created_at, expires_at, claimed_by, used_at)
        VALUES ('${key}', '${key}', '${key}', 0, 0, 'a', 0);
      INSERT INTO ssh_keys(id, owner_admin_id, host_id, device_id, device_name, linux_user, public_key, fingerprint, expires_at, revoked_at, created_at)
        VALUES ('${key}', '${key}', '${key}', 'd${key}', 'laptop', 'deploy', 'ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIMockClientKeyForTestingOnly1234567890AB', 'SHA256:mock', NULL, NULL, 0);
      INSERT INTO signing_keys(id, org_id, repo_id, env_id, name, preset, algorithm, public_key_hex, config_json, rate_per_minute, enabled, version, private_key_enc, private_key_iv, created_at, updated_at)
        VALUES ('${key}', '${key}', '${key}', NULL, 'Witness', 'openface-witness', 'ed25519', '0000000000000000000000000000000000000000000000000000000000000000', '{}', 60, 1, 1, 'enc', 'iv', 0, 0);
    `);
    for (const [type, id] of [["admin", key], ["admin", key+"@example.org"], ["device", "d"+key], ["system", "d"+key]]) {
      db.prepare("INSERT INTO audit_log VALUES (?,0,?,?,'192.0.2.1','','','','',401,0,0,'login_failed',NULL)")
        .run(type+":"+id, type!, id!);
    }
    // Unlinked SSH host sync / key audit rows (owner_admin_id IS NULL)
    db.prepare("INSERT INTO audit_log VALUES (?,0,'system',?,'192.0.2.1',?,'ssh','GET','/api/ssh/authorized-keys',200,0,0,'ssh_host_synced',NULL)")
      .run(`ssh-host:${key}`, key, `ssh:host-${key}`);
  }

  // Exercise the actual Worker SQL for writes that could arrive after deletion.
  const d1 = {
    prepare: (sql: string) => ({
      bind: (...args: (string | number)[]) => ({
        run: () => ({ meta: db.prepare(sql).run(...args) }),
        first: () => db.prepare(sql).get(...args),
      }),
    }),
  } as unknown as D1Database;
  const log = (ownerAdminId: string | null) => recordAudit({
    db: d1, ownerAdminId, actorType: "admin", actorId: "a", ip: "192.0.2.1",
    scope: "", service: "", method: "POST", path: "/", status: 401,
    durationMs: 0, outcome: "login_failed",
  });
  await log("a");
  expect(db.prepare("SELECT count(*) AS n FROM audit_log").get()?.n).toBe(11);
  db.exec("BEGIN");
  for (const sql of accountErasure) db.prepare(sql).run("a");
  db.exec("COMMIT");
  await log("a");
  await log(null);
  expect((await checkAndIncrementRateLimit(d1, "da:a", 10)).allowed).toBe(false);
  expect((await checkAndIncrementRateLimit(d1, "dab:ab", 10)).allowed).toBe(true);
  expect(db.prepare("PRAGMA foreign_key_check").all()).toEqual([]);
  for (const table of db.prepare("SELECT name FROM sqlite_schema WHERE type='table'").all()) {
    if (table.name === "audit_log" || table.name === "server_settings") continue; // the second is about the server, not a person
    const rows = db.prepare(`SELECT * FROM ${table.name}`).all();
    expect(rows, String(table.name)).toHaveLength(1);
    expect(Object.values(rows[0]!)[0]).toMatch(/^(ab|dab|dab:ab)$/);
  }
  expect(db.prepare("SELECT actor_id FROM audit_log ORDER BY actor_id").all().map(r => r.actor_id))
    .toEqual(["ab", "ab", "ab@example.org", "dab", "dab"]);
  db.exec(`
    INSERT INTO admins(id, username, password_hash, password_salt, totp_secret_enc, totp_iv, created_at)
      VALUES ('fresh', 'a@example.org', '', '', '', '', 1);
    INSERT INTO orgs (id, slug, display_name, is_personal, created_at, owner_admin_id) VALUES ('fresh', 'a', '', 1, 1, 'fresh');
  `);
  db.close();
});
