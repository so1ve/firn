import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import { unixNow } from "../../shared/nix-format.ts";
import type {
  CloseableSqlDatabase,
  SqlDatabase,
  SqlParam,
  SqlRunResult,
  SqlStatement,
} from "../db.ts";

export interface Migration {
  name: string;
  statements: readonly string[];
}

const SQLITE_BIND_CHUNK = 500;

export const DEFAULT_MIGRATIONS_DIR = path.resolve(
  import.meta.dirname,
  "../../../migrations",
);

const stripCommentLines = (raw: string): string =>
  raw
    .split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith("--"))
    .join("\n")
    .trim();

export function splitSqlStatements(sql: string): string[] {
  const statements: string[] = [];
  let start = 0;
  let inSingleQuote = false;
  let blockDepth = 0;

  for (let i = 0; i < sql.length; i += 1) {
    const ch = sql[i];

    if (inSingleQuote) {
      if (ch === "'" && sql[i + 1] === "'") {
        i += 1;
      } else if (ch === "'") {
        inSingleQuote = false;
      }

      continue;
    }

    if (ch === "-" && sql[i + 1] === "-") {
      const nl = sql.indexOf("\n", i + 2);
      if (nl === -1) {
        break;
      }
      i = nl;

      continue;
    }

    if (ch === "'") {
      inSingleQuote = true;

      continue;
    }

    if (/[a-z_]/i.test(ch)) {
      let end = i + 1;
      while (end < sql.length && /\w/.test(sql[end])) {
        end += 1;
      }
      const word = sql.slice(i, end).toUpperCase();
      if (word === "BEGIN" || word === "CASE") {
        blockDepth += 1;
      } else if (word === "END" && blockDepth > 0) {
        blockDepth -= 1;
      }
      i = end - 1;

      continue;
    }

    if (ch === ";" && blockDepth === 0) {
      const stmt = stripCommentLines(sql.slice(start, i));
      if (stmt) {
        statements.push(stmt);
      }
      start = i + 1;
    }
  }

  const tail = stripCommentLines(sql.slice(start));
  if (tail) {
    statements.push(tail);
  }

  return statements;
}

export const loadMigrations = (
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR,
): Migration[] =>
  fs
    .readdirSync(migrationsDir)
    .filter((name) => name.endsWith(".sql"))
    .sort()
    .map((name) => ({
      name,
      statements: splitSqlStatements(
        fs.readFileSync(path.join(migrationsDir, name), "utf8"),
      ),
    }));

const MIGRATION_LOCK_TTL_SECONDS = 60;
const MIGRATION_LOCK_RETRY_MS = 100;
const MIGRATION_LOCK_TIMEOUT_MS = 30_000;

export async function applyMigrations(
  db: SqlDatabase,
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR,
): Promise<string[]> {
  await db.batch([
    {
      sql: `CREATE TABLE IF NOT EXISTS _firn_migrations (
              name TEXT PRIMARY KEY,
              applied_at INTEGER NOT NULL
            )`,
    },
    {
      sql: `CREATE TABLE IF NOT EXISTS _firn_migration_lock (
              id INTEGER PRIMARY KEY CHECK (id = 1),
              owner TEXT NOT NULL,
              expires_at INTEGER NOT NULL
            )`,
    },
  ]);

  const lockOwner = crypto.randomUUID();
  const deadline = Date.now() + MIGRATION_LOCK_TIMEOUT_MS;
  for (;;) {
    const now = unixNow();
    const lockRes = await db.run(
      `INSERT INTO _firn_migration_lock (id, owner, expires_at) VALUES (1, ?1, ?2)
       ON CONFLICT(id) DO UPDATE SET
         owner = excluded.owner,
         expires_at = excluded.expires_at
       WHERE expires_at < ?3`,
      [lockOwner, now + MIGRATION_LOCK_TTL_SECONDS, now],
    );
    if (lockRes.changes > 0) {
      break;
    }
    if (Date.now() >= deadline) {
      throw new Error("timed out waiting for migration lock");
    }
    await new Promise((resolve) =>
      setTimeout(resolve, MIGRATION_LOCK_RETRY_MS),
    );
  }

  try {
    const existing = await db.all<{ name: string }>(
      "SELECT name FROM _firn_migrations",
    );
    const applied = new Set(existing.map((row) => row.name));
    const newlyApplied: string[] = [];

    for (const migration of loadMigrations(migrationsDir)) {
      if (applied.has(migration.name)) {
        continue;
      }
      const renewRes = await db.run(
        `UPDATE _firn_migration_lock
         SET expires_at = ?1
         WHERE id = 1 AND owner = ?2`,
        [unixNow() + MIGRATION_LOCK_TTL_SECONDS, lockOwner],
      );
      if (renewRes.changes === 0) {
        throw new Error(
          `lost migration lock before applying ${migration.name}`,
        );
      }
      await db.batch([
        ...migration.statements.map((sql) => ({ sql })),
        {
          sql: "INSERT INTO _firn_migrations (name, applied_at) VALUES (?1, ?2)",
          params: [migration.name, unixNow()],
        },
      ]);
      newlyApplied.push(migration.name);
    }

    return newlyApplied;
  } finally {
    await db
      .run("DELETE FROM _firn_migration_lock WHERE id = 1 AND owner = ?1", [
        lockOwner,
      ])
      .catch(() => {});
  }
}

export function openNodeSqlite(dbPath: string): CloseableSqlDatabase {
  if (dbPath !== ":memory:") {
    fs.mkdirSync(path.dirname(path.resolve(dbPath)), { recursive: true });
  }

  const db = new DatabaseSync(dbPath);
  db.exec("PRAGMA foreign_keys = ON; PRAGMA busy_timeout = 5000;");
  if (dbPath !== ":memory:") {
    db.exec("PRAGMA journal_mode = WAL;");
  }

  return {
    maxBindParams: SQLITE_BIND_CHUNK,
    first: async <T>(sql: string, params: readonly SqlParam[] = []) =>
      (db.prepare(sql).get(...params) as T | undefined) ?? null,

    all: async <T>(sql: string, params: readonly SqlParam[] = []) =>
      db.prepare(sql).all(...params) as T[],

    run: async (sql: string, params: readonly SqlParam[] = []) => ({
      changes: Number(db.prepare(sql).run(...params).changes),
    }),

    async batch(
      statements: readonly SqlStatement[],
    ): Promise<readonly SqlRunResult[]> {
      if (statements.length === 0) {
        return [];
      }
      const prepared = new Map<string, ReturnType<typeof db.prepare>>();
      function getStmt(sql: string) {
        let stmt = prepared.get(sql);
        if (!stmt) {
          stmt = db.prepare(sql);
          prepared.set(sql, stmt);
        }

        return stmt;
      }
      db.exec("BEGIN IMMEDIATE;");
      try {
        const results = statements.map((s) => {
          const stmt = getStmt(s.sql);
          if (s.wantRows) {
            const rows = stmt.all(...(s.params ?? [])) as Record<
              string,
              unknown
            >[];

            return { changes: rows.length, rows };
          }

          return { changes: Number(stmt.run(...(s.params ?? [])).changes) };
        });
        db.exec("COMMIT;");

        return results;
      } catch (error) {
        // Guard rollback because SQLite auto-rolls back on fatal or ROLLBACK-conflict errors
        try {
          db.exec("ROLLBACK;");
        } catch {}

        throw error;
      }
    },

    close: () => db.close(),
  };
}
