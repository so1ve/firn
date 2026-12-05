import type { SqlDatabase, SqlParam, SqlStatement } from "./sql.ts";

export type D1Queryable = Pick<D1Database, "prepare" | "batch">;

export function d1Adapter(db: D1Queryable): SqlDatabase {
  const prepare = (sql: string, params: readonly SqlParam[] = []) =>
    params.length > 0 ? db.prepare(sql).bind(...params) : db.prepare(sql);

  return {
    dialect: "sqlite",
    first: <T>(sql: string, params?: readonly SqlParam[]) =>
      prepare(sql, params).first<T>(),
    all: async <T>(sql: string, params?: readonly SqlParam[]): Promise<T[]> =>
      (await prepare(sql, params).all<T>()).results,
    run: async (sql: string, params?: readonly SqlParam[]) => ({
      changes: (await prepare(sql, params).run()).meta.changes ?? 0,
    }),
    async batch(statements: readonly SqlStatement[]) {
      if (statements.length === 0) {
        return [];
      }
      const results = await db.batch(
        statements.map((s) => prepare(s.sql, s.params)),
      );

      return results.map((res) => ({ changes: res.meta.changes ?? 0 }));
    },
  };
}
