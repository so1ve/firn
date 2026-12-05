import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";

import type {
  CloseableSqlDatabase,
  SqlParam,
  SqlRunResult,
  SqlStatement,
} from "../db.ts";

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
    dialect: "sqlite",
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
