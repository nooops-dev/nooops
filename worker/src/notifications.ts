export type NotificationSeverity = "info" | "warn" | "critical";

export interface NotificationRow {
  id: string;
  kind: string;
  severity: NotificationSeverity;
  title: string;
  body: string;
  repo_id: string | null;
  read_at: number | null;
  created_at: number;
}

export async function createNotification(
  db: D1Database,
  params: {
    adminId: string;
    kind: string;
    severity?: NotificationSeverity;
    title: string;
    body: string;
    repoId?: string | null;
  },
): Promise<void> {
  try {
    const nowSec = Math.floor(Date.now() / 1000);
    await db
      .prepare(
        `INSERT INTO notifications (id, admin_id, kind, severity, title, body, repo_id, read_at, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, NULL, ?)`,
      )
      .bind(
        crypto.randomUUID(),
        params.adminId,
        params.kind,
        params.severity ?? "info",
        params.title.slice(0, 120),
        params.body.slice(0, 400),
        params.repoId ?? null,
        nowSec,
      )
      .run();
  } catch {
    // Non-fatal: never break a core vault operation if notification insert fails
  }
}

export async function countSecretsAssignedToRepo(
  db: D1Database,
  adminId: string,
  repoId: string,
): Promise<number> {
  const rows = await db
    .prepare(
      `SELECT s.id, s.repo_id, s.selected_repo_ids_json
       FROM secrets s
       JOIN orgs o ON o.id = s.org_id
       WHERE o.owner_admin_id = ?`,
    )
    .bind(adminId)
    .all<{ id: string; repo_id: string | null; selected_repo_ids_json: string | null }>();

  let count = 0;
  for (const row of rows.results ?? []) {
    if (row.repo_id === repoId) {
      count++;
      continue;
    }
    if (row.selected_repo_ids_json) {
      try {
        const parsed = JSON.parse(row.selected_repo_ids_json) as unknown;
        if (Array.isArray(parsed) && parsed.includes(repoId)) {
          count++;
        }
      } catch {
        // ignore malformed JSON
      }
    }
  }
  return count;
}

/** What still sits in a repository or folder, in words: "2 keys, 1 note or file and 1 signing key". Empty when nothing does. */
export async function repoContents(db: D1Database, adminId: string, repoId: string): Promise<string> {
  const keys = await countSecretsAssignedToRepo(db, adminId, repoId);
  const items = (await db.prepare("SELECT COUNT(*) AS n FROM vault_items WHERE repo_id = ?").bind(repoId).first<{ n: number }>())?.n ?? 0;
  const signingKeys = (await db.prepare("SELECT COUNT(*) AS n FROM signing_keys WHERE repo_id = ?").bind(repoId).first<{ n: number }>())?.n ?? 0;
  const parts = [
    keys && `${keys} ${keys === 1 ? "key" : "keys"}`,
    items && `${items} ${items === 1 ? "note or file" : "notes or files"}`,
    signingKeys && `${signingKeys} ${signingKeys === 1 ? "signing key" : "signing keys"}`,
  ].filter(Boolean) as string[];
  if (parts.length <= 1) return parts[0] ?? "";
  return `${parts.slice(0, -1).join(", ")} and ${parts[parts.length - 1]}`;
}

/**
 * Deletes any GitHub-missing repository that holds no keys, notes, files or signing keys anymore.
 * Also cascades any linked `repo_missing` notifications via ON DELETE CASCADE.
 */
export async function pruneEmptyMissingRepos(
  db: D1Database,
  adminId: string,
): Promise<string[]> {
  const missing = await db
    .prepare(
      `SELECT r.id, r.name
       FROM repos r
       JOIN orgs o ON o.id = r.org_id
       WHERE o.owner_admin_id = ? AND r.github_missing_at IS NOT NULL`,
    )
    .bind(adminId)
    .all<{ id: string; name: string }>();

  const pruned: string[] = [];
  for (const repo of missing.results ?? []) {
    if (!(await repoContents(db, adminId, repo.id))) {
      await db.prepare("DELETE FROM repos WHERE id = ?").bind(repo.id).run();
      pruned.push(repo.name);
    }
  }
  return pruned;
}
