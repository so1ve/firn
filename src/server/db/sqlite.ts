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

export const SQLITE_BIND_CHUNK = 500;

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

export async function applyMigrations(
  db: SqlDatabase,
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR,
): Promise<string[]> {
  await db.run(
    `CREATE TABLE IF NOT EXISTS _firn_migrations (
       name TEXT PRIMARY KEY,
       applied_at INTEGER NOT NULL
     )`,
  );

  const existing = await db.all<{ name: string }>(
    "SELECT name FROM _firn_migrations",
  );
  const applied = new Set(existing.map((row) => row.name));
  const newlyApplied: string[] = [];

  for (const migration of loadMigrations(migrationsDir)) {
    if (applied.has(migration.name)) {
      continue;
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
      db.exec("BEGIN IMMEDIATE;");
      try {
        const results = statements.map((s) => ({
          changes: Number(db.prepare(s.sql).run(...(s.params ?? [])).changes),
        }));
        db.exec("COMMIT;");

        return results;
      } catch (error) {
        db.exec("ROLLBACK;");

        throw error;
      }
    },

    close: () => db.close(),
  };
}
