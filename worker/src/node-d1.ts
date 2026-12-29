import { createRequire } from "node:module";
import { chmodSync, existsSync, mkdirSync, readdirSync, readFileSync } from "node:fs";
import { dirname, join } from "node:path";

type SQLiteDatabase = InstanceType<typeof import("node:sqlite").DatabaseSync>;
type SQLInputValue = string | number | bigint | Uint8Array | null;

function loadDatabaseSync(): typeof import("node:sqlite").DatabaseSync {
  const req = createRequire(import.meta.url);
  const mod = req("node:sqlite") as typeof import("node:sqlite");
  return mod.DatabaseSync;
}

function normalizeParam(value: unknown): SQLInputValue {
  if (value === undefined || value === null) return null;
  if (typeof value === "boolean") return value ? 1 : 0;
  if (
    typeof value === "string" ||
    typeof value === "number" ||
    typeof value === "bigint" ||
    value instanceof Uint8Array
  ) {
    return value;
  }
  return String(value);
}

interface InternalPreparedStatement {
  readonly __sql: string;
  readonly __args: SQLInputValue[];
  __firstSync<T = Record<string, unknown>>(colName?: string): T | null;
  __allSync<T = Record<string, unknown>>(): D1Result<T>;
  __runSync<T = Record<string, unknown>>(): D1Result<T>;
  __rawSync<T = unknown[]>(options?: { columnNames?: boolean }): T[];
  bind(...values: unknown[]): D1PreparedStatement;
  first<T = Record<string, unknown>>(colName?: string): Promise<T | null>;
  all<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  run<T = Record<string, unknown>>(): Promise<D1Result<T>>;
  raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[]>;
}

function isMutatingSql(sql: string): boolean {
  const clean = sql.trimStart().toUpperCase();
  return (
    clean.startsWith("INSERT") ||
    clean.startsWith("UPDATE") ||
    clean.startsWith("DELETE") ||
    clean.startsWith("REPLACE") ||
    (clean.startsWith("WITH") && /\b(INSERT|UPDATE|DELETE|REPLACE)\b/.test(clean))
  );
}

function isQueryReturningRows(sql: string): boolean {
  const trimmed = sql.trimStart().toUpperCase();
  return (
    trimmed.startsWith("SELECT") ||
    trimmed.startsWith("WITH") ||
    trimmed.startsWith("PRAGMA") ||
    /\bRETURNING\b/.test(trimmed)
  );
}

/**
 * Production D1Database-compatible adapter backed by Node 22's built-in `node:sqlite`.
 * Enables self-hosting NoOops without Cloudflare Workers or Cloudflare D1.
 */
export function createSqliteD1(sqlite: SQLiteDatabase): D1Database {
  const makeStatement = (sql: string, initialArgs: SQLInputValue[] = []): InternalPreparedStatement => {
    const stmt: InternalPreparedStatement = {
      __sql: sql,
      __args: initialArgs,
      __firstSync<T = Record<string, unknown>>(colName?: string): T | null {
        const prepared = sqlite.prepare(sql);
        const row = prepared.get(...stmt.__args) as Record<string, unknown> | undefined;
        if (!row) return null;
        if (colName !== undefined) {
          return colName in row ? (row[colName] as T) : null;
        }
        return row as T;
      },
      __allSync<T = Record<string, unknown>>(): D1Result<T> {
        const prepared = sqlite.prepare(sql);
        const results = prepared.all(...stmt.__args) as T[];
        let changes = 0;
        if (isMutatingSql(sql)) {
          const ch = sqlite.prepare("SELECT changes() AS c").get() as { c?: number } | undefined;
          changes = Number(ch?.c ?? 0);
        }
        return {
          results,
          success: true,
          meta: {
            duration: 0,
            size_after: 0,
            rows_read: results.length,
            rows_written: changes,
            last_row_id: 0,
            changed_db: changes > 0,
            changes,
          },
        };
      },
      __runSync<T = Record<string, unknown>>(): D1Result<T> {
        const prepared = sqlite.prepare(sql);
        const info = prepared.run(...stmt.__args);
        const changes = Number(info.changes ?? 0);
        const lastRowId = Number(info.lastInsertRowid ?? 0);
        return {
          results: [],
          success: true,
          meta: {
            duration: 0,
            size_after: 0,
            rows_read: 0,
            rows_written: changes,
            last_row_id: lastRowId,
            changed_db: changes > 0,
            changes,
          },
        };
      },
      __rawSync<T = unknown[]>(options?: { columnNames?: boolean }): T[] {
        const prepared = sqlite.prepare(sql);
        const rows = prepared.all(...stmt.__args) as Record<string, unknown>[];
        if (rows.length === 0) return [];
        const keys = Object.keys(rows[0]!);
        const out: unknown[][] = options?.columnNames ? [keys] : [];
        for (const r of rows) {
          out.push(keys.map((k) => r[k]));
        }
        return out as T[];
      },
      bind(...values: unknown[]) {
        return makeStatement(sql, values.map(normalizeParam)) as unknown as D1PreparedStatement;
      },
      async first<T = Record<string, unknown>>(colName?: string): Promise<T | null> {
        return stmt.__firstSync<T>(colName);
      },
      async all<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        return stmt.__allSync<T>();
      },
      async run<T = Record<string, unknown>>(): Promise<D1Result<T>> {
        return stmt.__runSync<T>();
      },
      async raw<T = unknown[]>(options?: { columnNames?: boolean }): Promise<T[]> {
        return stmt.__rawSync<T>(options);
      },
    };
    return stmt;
  };

  const batchSync = <T = unknown>(statements: D1PreparedStatement[]): D1Result<T>[] => {
    if (statements.length === 0) return [];
    const results: D1Result<T>[] = [];
    sqlite.exec("BEGIN IMMEDIATE");
    try {
      for (const s of statements) {
        const internal = s as unknown as InternalPreparedStatement;
        if (isQueryReturningRows(internal.__sql)) {
          results.push(internal.__allSync<T>());
        } else {
          results.push(internal.__runSync<T>());
        }
      }
      sqlite.exec("COMMIT");
    } catch (err) {
      try {
        sqlite.exec("ROLLBACK");
      } catch {
        // ignore rollback error if transaction already aborted
      }
      throw err;
    }
    return results;
  };

  return {
    prepare(sql: string) {
      return makeStatement(sql) as unknown as D1PreparedStatement;
    },
    async batch<T = unknown>(statements: D1PreparedStatement[]): Promise<D1Result<T>[]> {
      // Execute the entire BEGIN IMMEDIATE ... COMMIT block synchronously without yielding
      // the event loop so concurrent Promise.all([db.batch(...), db.batch(...)]) calls never interleave.
      return batchSync<T>(statements);
    },
    async exec(sql: string) {
      sqlite.exec(sql);
      return { count: 1, duration: 0 };
    },
    async dump() {
      throw new Error("D1 dump() is not supported in SQLite self-hosted mode; copy the SQLite file instead.");
    },
  } as unknown as D1Database;
}

export interface OpenedSqliteVault {
  sqlite: SQLiteDatabase;
  d1: D1Database;
  appliedMigrations: string[];
  close(): void;
}

function tightenSqliteFilePermissions(sqlitePath: string): void {
  for (const suffix of ["", "-wal", "-shm"]) {
    const target = `${sqlitePath}${suffix}`;
    if (existsSync(target)) {
      chmodSync(target, 0o600);
    }
  }
}

/**
 * Opens (or creates) a persistent SQLite database, configures WAL mode,
 * tightens file permissions to 0600, and applies any pending SQL migrations from `migrationsDir`.
 */
export function openSqliteVault(sqlitePath: string, migrationsDir: string): OpenedSqliteVault {
  if (sqlitePath !== ":memory:") {
    const parentDir = dirname(sqlitePath);
    mkdirSync(parentDir, { recursive: true, mode: 0o700 });
  }
  const DatabaseSync = loadDatabaseSync();
  const sqlite = new DatabaseSync(sqlitePath);

  sqlite.exec("PRAGMA foreign_keys = ON;");
  sqlite.exec("PRAGMA busy_timeout = 5000;");
  if (sqlitePath !== ":memory:") {
    sqlite.exec("PRAGMA journal_mode = WAL;");
    sqlite.exec("PRAGMA synchronous = NORMAL;");
    tightenSqliteFilePermissions(sqlitePath);
  }

  sqlite.exec(`
    CREATE TABLE IF NOT EXISTS _nooops_migrations (
      name TEXT PRIMARY KEY,
      applied_at INTEGER NOT NULL
    );
  `);

  const appliedSet = new Set(
    (sqlite.prepare("SELECT name FROM _nooops_migrations").all() as Array<{ name: string }>).map(
      (r) => r.name,
    ),
  );

  const files = readdirSync(migrationsDir)
    .filter((f) => f.endsWith(".sql"))
    .sort();

  const appliedMigrations: string[] = [];
  const insertMigration = sqlite.prepare(
    "INSERT INTO _nooops_migrations (name, applied_at) VALUES (?, ?)",
  );

  for (const file of files) {
    if (appliedSet.has(file)) continue;
    const sql = readFileSync(join(migrationsDir, file), "utf8");
    sqlite.exec("BEGIN");
    try {
      sqlite.exec(sql);
      insertMigration.run(file, Math.floor(Date.now() / 1000));
      sqlite.exec("COMMIT");
      appliedMigrations.push(file);
    } catch (err) {
      try {
        sqlite.exec("ROLLBACK");
      } catch {
        // ignore
      }
      throw new Error(`Migration ${file} failed: ${err instanceof Error ? err.message : String(err)}`);
    }
  }

  if (sqlitePath !== ":memory:") {
    tightenSqliteFilePermissions(sqlitePath);
  }

  return {
    sqlite,
    d1: createSqliteD1(sqlite),
    appliedMigrations,
    close() {
      sqlite.close();
    },
  };
}
