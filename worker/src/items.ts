import type { Hono } from "hono";
import { sanitizeSingleLineText } from "@nooops/shared";
import type { Env } from "./env.js";
import { verifyAdminTotpStepUp, type AdminContext } from "./auth.js";
import { recordAudit, type RecordAuditParams } from "./audit.js";
import {
  constantTimeEqual,
  decryptBytesWithAad,
  decryptWithAad,
  encryptBytesWithAad,
  encryptWithAad,
  fromBase64,
  getOrCreateAdminDek,
  hmacSha256Hex,
  importKekForVersion,
  toBase64,
  type Bytes,
} from "./crypto.js";
import { clientIp } from "./device.js";
import { pruneEmptyMissingRepos } from "./notifications.js";

/**
 * Notes and files in the vault. Only a signed-in person reaches these routes. Nothing here may be used from
 * proxy.ts, device.ts or any other route that takes a device token: tools must not even learn the names.
 */
export type ItemKind = "note" | "file";
export const NOTE_MAX_BYTES = 64 * 1024;
export const FILE_MAX_BYTES = 1_000_000;
export const ITEMS_MAX = 100;
/** Files grow about 1.8 times inside an encrypted backup, and a restore accepts 10 MiB in total. */
export const ITEMS_MAX_BYTES = 5_000_000;
const NAME_MAX = 100;
/** How long a note may stay open in the editor after its code was accepted. */
const EDIT_TTL_SECS = 30 * 60;

const te = new TextEncoder();
const OWNED = "org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)";
const nowSecs = () => Math.floor(Date.now() / 1000);
const aad = (adminId: string, itemId: string, field: "name" | "note" | "file") =>
  ["nooops-item-v1", field, adminId, itemId].map((part) => `${part.length}:${part}`).join("|");

export function cleanItemName(raw: unknown): string | null {
  if (typeof raw !== "string") return null;
  const name = sanitizeSingleLineText(raw).trim();
  return name && [...name].length <= NAME_MAX ? name : null;
}

/** The stored bytes, or the reason they cannot be stored. */
export function itemBytes(kind: ItemKind, content: unknown): Bytes | string {
  if (typeof content !== "string" || !content) return kind === "note" ? "Write something in the note" : "Choose a file that is not empty";
  if (kind === "note") {
    const bytes = te.encode(content) as Bytes;
    return bytes.length <= NOTE_MAX_BYTES ? bytes : "A note can hold up to 64 KB of text";
  }
  const tooBig = "A file can be up to 1 MB";
  if (content.length > Math.ceil(FILE_MAX_BYTES / 3) * 4) return tooBig;
  try {
    const bytes = fromBase64(content);
    return !bytes.length ? "Choose a file that is not empty" : bytes.length <= FILE_MAX_BYTES ? bytes : tooBig;
  } catch {
    return "The file did not arrive complete. Try again.";
  }
}

export async function encryptItem(dek: CryptoKey, adminId: string, id: string, kind: ItemKind, name: string, bytes: Bytes) {
  const [n, c] = await Promise.all([encryptWithAad(dek, name, aad(adminId, id, "name")), encryptBytesWithAad(dek, bytes, aad(adminId, id, kind))]);
  return { name: n, content: c };
}

interface StoredItem { id: string; org_id: string; repo_id: string | null; env_id: string | null; kind: ItemKind; size: number; version: number; name_enc: string; name_iv: string; content_enc: string; content_iv: string; created_at: number; updated_at: number }

/** Everything, decrypted, for an encrypted backup. Content is base64 so its size in the backup is predictable. */
export async function exportItems(env: Env, adminId: string) {
  const rows = (await env.DB.prepare(`SELECT * FROM vault_items WHERE ${OWNED}`).bind(adminId).all<StoredItem>()).results ?? [];
  if (!rows.length) return [];
  const { dek } = await getOrCreateAdminDek(env.DB, env, adminId);
  const out = [];
  for (const r of rows) {
    out.push({
      id: r.id, org_id: r.org_id, repo_id: r.repo_id, env_id: r.env_id, kind: r.kind, created_at: r.created_at, updated_at: r.updated_at,
      name: await decryptWithAad(dek, r.name_enc, r.name_iv, aad(adminId, r.id, "name")),
      content_b64: toBase64(await decryptBytesWithAad(dek, r.content_enc, r.content_iv, aad(adminId, r.id, r.kind))),
    });
  }
  return out;
}

/** For "Empty the vault". */
export const purgeItems = (db: D1Database, adminId: string) => db.prepare(`DELETE FROM vault_items WHERE ${OWNED}`).bind(adminId);

export interface BackupItem { id: string; org_id: string; repo_id: string | null; env_id: string | null; kind: ItemKind; name: string; content_b64: string; created_at?: number; updated_at?: number }

/** Checks every item in a backup and returns the statements that put them back. A string is the reason to refuse. */
export async function restoreItems(
  env: Env,
  adminId: string,
  raw: unknown,
  place: (item: BackupItem) => { orgId: string; repoId: string | null; envId: string | null } | null,
): Promise<D1PreparedStatement[] | string> {
  if (raw === undefined) return [];
  const invalid = "Backup contains an invalid note or file";
  if (!Array.isArray(raw)) return invalid;
  if (!raw.length) return [];
  const mine = new Map(((await env.DB.prepare(`SELECT id, size FROM vault_items WHERE ${OWNED}`).bind(adminId).all<{ id: string; size: number }>()).results ?? []).map((r) => [r.id, r.size]));
  const { dek } = await getOrCreateAdminDek(env.DB, env, adminId);
  const seen = new Set<string>();
  const now = nowSecs();
  const time = (t: unknown) => (typeof t === "number" && Number.isSafeInteger(t) && t > 0 && t <= now ? t : now);
  const stmts: D1PreparedStatement[] = [];
  for (const item of raw as BackupItem[]) {
    if (!item || typeof item.id !== "string" || !/^[A-Za-z0-9._-]{1,128}$/.test(item.id) || seen.has(item.id) || (item.kind !== "note" && item.kind !== "file")) return invalid;
    seen.add(item.id);
    const name = cleanItemName(item.name);
    const bytes = itemBytes("file", item.content_b64);
    if (!name || typeof bytes === "string" || (item.kind === "note" && bytes.length > NOTE_MAX_BYTES)) return invalid;
    const at = place(item);
    if (!at) return "Backup contains a note or file without its folder";
    let id = item.id;
    if (!mine.has(id) && (await env.DB.prepare("SELECT 1 FROM vault_items WHERE id = ?").bind(id).first())) id = crypto.randomUUID();
    mine.set(id, bytes.length);
    const enc = await encryptItem(dek, adminId, id, item.kind, name, bytes);
    stmts.push(env.DB.prepare(
      `INSERT INTO vault_items (id, org_id, repo_id, env_id, kind, name_enc, name_iv, size, created_at, updated_at, content_iv, content_enc)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
       ON CONFLICT(id) DO UPDATE SET org_id = excluded.org_id, repo_id = excluded.repo_id, env_id = excluded.env_id, kind = excluded.kind,
         name_enc = excluded.name_enc, name_iv = excluded.name_iv, size = excluded.size, version = vault_items.version + 1,
         updated_at = excluded.updated_at, content_iv = excluded.content_iv, content_enc = excluded.content_enc
       WHERE vault_items.org_id IN (SELECT id FROM orgs WHERE owner_admin_id = ?)`,
    ).bind(id, at.orgId, at.repoId, at.envId, item.kind, enc.name.ciphertextB64, enc.name.ivB64, bytes.length, time(item.created_at), time(item.updated_at), enc.content.ivB64, enc.content.ciphertextB64, adminId));
  }
  if (mine.size > ITEMS_MAX || [...mine.values()].reduce((a, b) => a + b, 0) > ITEMS_MAX_BYTES) {
    return `This backup would take you over the limit of ${ITEMS_MAX} notes and files, 5 MB in total. Delete some first.`;
  }
  return stmts;
}

export function registerItemRoutes(routes: Hono<{ Bindings: Env; Variables: { admin: AdminContext } }>): void {
  const audit = (env: Env, admin: AdminContext, req: Request, scope: string, method: string, path: string, outcome: RecordAuditParams["outcome"], status = 200) =>
    recordAudit({ db: env.DB, ownerAdminId: admin.adminId, actorType: "admin", actorId: admin.adminId, ip: clientIp(req), scope, service: "vault", method, path, status, durationMs: 0, outcome });

  /** The place exists, fits together and belongs to this person. */
  const placeError = async (db: D1Database, adminId: string, org: unknown, repo: unknown, env: unknown): Promise<string | null> => {
    if (typeof org !== "string" || (repo !== null && typeof repo !== "string") || (env !== null && typeof env !== "string")) return "Choose a folder or repository";
    if (!(await db.prepare("SELECT 1 FROM orgs WHERE id = ? AND owner_admin_id = ?").bind(org, adminId).first())) return "Account not found";
    if (repo && !(await db.prepare("SELECT 1 FROM repos WHERE id = ? AND org_id = ?").bind(repo, org).first())) return "Choose a folder or repository in this account";
    if (env && !(repo && (await db.prepare("SELECT 1 FROM environments WHERE id = ? AND repo_id = ?").bind(env, repo).first()))) return "Choose an environment in this repository";
    return null;
  };

  const editToken = async (env: Env, admin: AdminContext, id: string, version: number, exp: number) =>
    `${exp}.${await hmacSha256Hex(env.KEK_B64, "item-edit", `${admin.sessionId}|${id}|${version}|${exp}`)}`;

  routes.get("/items", async (c) => {
    const { adminId } = c.get("admin");
    const rows = (await c.env.DB.prepare(
      `SELECT id, org_id, repo_id, env_id, kind, size, version, name_enc, name_iv, created_at, updated_at FROM vault_items WHERE ${OWNED}`,
    ).bind(adminId).all<StoredItem>()).results ?? [];
    if (!rows.length) return c.json({ items: [] });
    const { dek } = await getOrCreateAdminDek(c.env.DB, c.env, adminId);
    const items = await Promise.all(rows.map(async ({ name_enc, name_iv, ...facts }) => ({
      ...facts,
      // One unreadable name must not hide the rest of the vault.
      name: await decryptWithAad(dek, name_enc, name_iv, aad(adminId, facts.id, "name")).catch(() => "Unreadable name"),
    })));
    return c.json({ items: items.sort((a, b) => a.name.localeCompare(b.name)) });
  });

  routes.post("/items", async (c) => {
    const admin = c.get("admin");
    const body = (await c.req.json().catch(() => null)) as { org_id?: unknown; repo_id?: unknown; env_id?: unknown; kind?: unknown; name?: unknown; content?: unknown } | null;
    const kind = body?.kind;
    if (kind !== "note" && kind !== "file") return c.json({ error: "Choose a note or a file" }, 400);
    const name = cleanItemName(body?.name);
    if (!name) return c.json({ error: `Give it a name of up to ${NAME_MAX} characters` }, 400);
    const bytes = itemBytes(kind, body?.content);
    if (typeof bytes === "string") return c.json({ error: bytes }, 400);
    const org = body?.org_id as string, repo = (body?.repo_id ?? null) as string | null, env = (body?.env_id ?? null) as string | null;
    const wrong = await placeError(c.env.DB, admin.adminId, org, repo, env);
    if (wrong) return c.json({ error: wrong }, 400);

    const id = crypto.randomUUID();
    const { dek } = await getOrCreateAdminDek(c.env.DB, c.env, admin.adminId);
    const enc = await encryptItem(dek, admin.adminId, id, kind, name, bytes);
    const now = nowSecs();
    // The limits are part of the insert, so two uploads at once cannot both slip under them.
    const added = await c.env.DB.prepare(
      `INSERT INTO vault_items (id, org_id, repo_id, env_id, kind, name_enc, name_iv, size, created_at, updated_at, content_iv, content_enc)
       SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?
       WHERE (SELECT COUNT(*) < ? AND COALESCE(SUM(size), 0) + ? <= ? FROM vault_items WHERE ${OWNED})`,
    ).bind(id, org, repo, env, kind, enc.name.ciphertextB64, enc.name.ivB64, bytes.length, now, now, enc.content.ivB64, enc.content.ciphertextB64, ITEMS_MAX, bytes.length, ITEMS_MAX_BYTES, admin.adminId).run();
    if ((added.meta?.changes ?? 0) !== 1) return c.json({ error: `You can keep up to ${ITEMS_MAX} notes and files, 5 MB in total. Delete some first.` }, 409);
    await audit(c.env, admin, c.req.raw, repo ?? org, "POST", "/api/items", "item_added", 201);
    return c.json({ id }, 201);
  });

  routes.post("/items/:id/open", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
    const row = await c.env.DB.prepare(`SELECT * FROM vault_items WHERE id = ? AND ${OWNED}`).bind(id, admin.adminId).first<StoredItem>();
    if (!row) return c.json({ error: "Note or file not found" }, 404);
    const step = await verifyAdminTotpStepUp(c.env.DB, await importKekForVersion(c.env), admin.adminId, typeof body?.totp_code === "string" ? body.totp_code : "", { env: c.env });
    if (!step.ok) return c.json({ error: step.error }, step.status);
    const { dek } = await getOrCreateAdminDek(c.env.DB, c.env, admin.adminId);
    const bytes = await decryptBytesWithAad(dek, row.content_enc, row.content_iv, aad(admin.adminId, id, row.kind));
    await audit(c.env, admin, c.req.raw, row.repo_id ?? row.org_id, "POST", `/api/items/${id}/open`, "item_opened");
    if (row.kind === "note") {
      return c.json({ content: new TextDecoder().decode(bytes), edit_token: await editToken(c.env, admin, id, row.version, nowSecs() + EDIT_TTL_SECS) });
    }
    // Always a plain download, whatever the file claims to be. The page names it from the list.
    return c.body(bytes, 200, { "Content-Type": "application/octet-stream", "Content-Disposition": "attachment" });
  });

  routes.patch("/items/:id", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => null)) as { name?: unknown; org_id?: unknown; repo_id?: unknown; env_id?: unknown; content?: unknown; edit_token?: unknown } | null;
    if (!body) return c.json({ error: "Nothing to change" }, 400);
    const row = await c.env.DB.prepare(`SELECT id, org_id, repo_id, env_id, kind, size, version, name_enc, name_iv FROM vault_items WHERE id = ? AND ${OWNED}`).bind(id, admin.adminId).first<StoredItem>();
    if (!row) return c.json({ error: "Note or file not found" }, 404);
    const name = body.name === undefined ? undefined : cleanItemName(body.name);
    if (name === null) return c.json({ error: `Give it a name of up to ${NAME_MAX} characters` }, 400);
    const moving = body.org_id !== undefined;
    const org = (moving ? body.org_id : row.org_id) as string, repo = (moving ? body.repo_id ?? null : row.repo_id) as string | null, env = (moving ? body.env_id ?? null : row.env_id) as string | null;
    if (moving) {
      const wrong = await placeError(c.env.DB, admin.adminId, org, repo, env);
      if (wrong) return c.json({ error: wrong }, 400);
    }
    let bytes: Bytes | null = null;
    if (body.content !== undefined) {
      if (row.kind !== "note") return c.json({ error: "A file cannot be changed. Add the new one and delete this one." }, 400);
      // Overwriting destroys what was there, so it needs proof that this session opened this very text with a code.
      const token = typeof body.edit_token === "string" ? body.edit_token : "";
      const exp = Number(token.split(".")[0]);
      const real = Number.isSafeInteger(exp) && exp >= nowSecs() ? await editToken(c.env, admin, id, row.version, exp) : "";
      if (!real || !constantTimeEqual(te.encode(real), te.encode(token))) {
        return c.json({ error: "Open the note again before you save. It was changed elsewhere, or it was open for too long." }, 409);
      }
      const checked = itemBytes("note", body.content);
      if (typeof checked === "string") return c.json({ error: checked }, 400);
      bytes = checked;
    }
    const { dek } = await getOrCreateAdminDek(c.env.DB, c.env, admin.adminId);
    const newName = name === undefined ? null : await encryptWithAad(dek, name, aad(admin.adminId, id, "name"));
    const newContent = bytes && (await encryptBytesWithAad(dek, bytes, aad(admin.adminId, id, "note")));
    const size = bytes?.length ?? row.size;
    const saved = await c.env.DB.prepare(
      `UPDATE vault_items SET org_id = ?, repo_id = ?, env_id = ?, name_enc = COALESCE(?, name_enc), name_iv = COALESCE(?, name_iv),
         content_enc = COALESCE(?, content_enc), content_iv = COALESCE(?, content_iv), size = ?, version = version + 1, updated_at = ?
       WHERE id = ? AND version = ? AND (? <= size OR (SELECT SUM(size) - ? + ? <= ? FROM vault_items WHERE ${OWNED}))`,
    ).bind(org, repo, env, newName?.ciphertextB64 ?? null, newName?.ivB64 ?? null, newContent?.ciphertextB64 ?? null, newContent?.ivB64 ?? null, size, nowSecs(),
      id, row.version, size, row.size, size, ITEMS_MAX_BYTES, admin.adminId).run();
    if ((saved.meta?.changes ?? 0) !== 1) {
      return c.json({ error: size > row.size ? "This does not fit: notes and files can take 5 MB in total. Delete some first." : "It was changed elsewhere. Reload and try again." }, 409);
    }
    const pruned = moving ? await pruneEmptyMissingRepos(c.env.DB, admin.adminId) : [];
    await audit(c.env, admin, c.req.raw, repo ?? org, "PATCH", `/api/items/${id}`, "item_changed");
    return c.json({ ok: true, pruned_repos: pruned });
  });

  routes.delete("/items/:id", async (c) => {
    const admin = c.get("admin");
    const id = c.req.param("id");
    const body = (await c.req.json().catch(() => null)) as { totp_code?: string } | null;
    const row = await c.env.DB.prepare(`SELECT org_id, repo_id FROM vault_items WHERE id = ? AND ${OWNED}`).bind(id, admin.adminId).first<{ org_id: string; repo_id: string | null }>();
    if (!row) return c.json({ error: "Note or file not found" }, 404);
    const step = await verifyAdminTotpStepUp(c.env.DB, await importKekForVersion(c.env), admin.adminId, typeof body?.totp_code === "string" ? body.totp_code : "", { env: c.env });
    if (!step.ok) return c.json({ error: step.error }, step.status);
    await c.env.DB.prepare(`DELETE FROM vault_items WHERE id = ? AND ${OWNED}`).bind(id, admin.adminId).run();
    const pruned = await pruneEmptyMissingRepos(c.env.DB, admin.adminId);
    await audit(c.env, admin, c.req.raw, row.repo_id ?? row.org_id, "DELETE", `/api/items/${id}`, "item_deleted");
    return c.json({ ok: true, pruned_repos: pruned });
  });
}
