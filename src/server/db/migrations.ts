import fs from "node:fs";
import path from "node:path";

import { unixNow } from "../../shared/nix-format.ts";
import type { SqlDatabase } from "../db.ts";

export interface Migration {
  name: string;
  statements: readonly string[];
}

export const DEFAULT_MIGRATIONS_DIR = path.resolve(
  import.meta.dirname,
  "../../../migrations",
);

export const splitSqlStatements = (sql: string): string[] =>
  sql
    .split(/\r?\n/)
    .filter((line) => !line.trimStart().startsWith("--"))
    .join("\n")
    .split(";")
    .map((statement) => statement.trim())
    .filter(Boolean);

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
  migrationsDir: string = db.dialect === "postgres"
    ? path.join(DEFAULT_MIGRATIONS_DIR, "postgres")
    : DEFAULT_MIGRATIONS_DIR,
): Promise<string[]> {
  await db.run(
    `CREATE TABLE IF NOT EXISTS _firn_migrations (
       name TEXT PRIMARY KEY,
       applied_at BIGINT NOT NULL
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
