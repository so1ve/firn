import postgres from "postgres";

import type { CloseableSqlDatabase, SqlParam, SqlStatement } from "./sql.ts";

const postgresSql = (sql: string): string => sql.replace(/\?(\d+)/g, "$$$1");

export function openPostgres(url: string): CloseableSqlDatabase {
  const sql = postgres(url, {
    types: {
      number: { from: [20, 1700], parse: Number },
    },
  });

  return {
    dialect: "postgres",
    first: async <T>(text: string, params: readonly SqlParam[] = []) =>
      (await sql.unsafe<T[]>(postgresSql(text), [...params]))[0] ?? null,
    all: async <T>(text: string, params: readonly SqlParam[] = []) =>
      sql.unsafe<T[]>(postgresSql(text), [...params]),
    run: async (text: string, params: readonly SqlParam[] = []) => ({
      changes: (await sql.unsafe(postgresSql(text), [...params])).count,
    }),
    batch: async (statements: readonly SqlStatement[]) =>
      sql.begin(async (transaction) => {
        const results = [];
        for (const statement of statements) {
          const result = await transaction.unsafe(postgresSql(statement.sql), [
            ...(statement.params ?? []),
          ]);
          results.push({ changes: result.count });
        }

        return results;
      }),
    close: () => sql.end(),
  };
}
