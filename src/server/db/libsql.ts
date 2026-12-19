import type { Row, StmtResult } from "@libsql/hrana-client";
import { BatchCond, openHttp } from "@libsql/hrana-client";

import type {
  CloseableSqlDatabase,
  SqlParam,
  SqlRunResult,
  SqlStatement,
} from "../db.ts";

export const LIBSQL_BIND_CHUNK = 500;

export interface ResolvedLibsqlEndpoint {
  url: string;
  authToken: string | undefined;
}

const LIBSQL_SCHEME_MAP = new Map<string, "http" | "https">([
  ["http", "http"],
  ["https", "https"],
  ["libsql", "https"],
  ["ws", "http"],
  ["wss", "https"],
]);

export function resolveLibsqlEndpoint(
  rawUrl: string,
  authToken?: string,
): ResolvedLibsqlEndpoint {
  const trimmed = rawUrl.trim();
  const schemeMatch = /^([a-z][a-z0-9+.-]*):\/\//i.exec(trimmed);
  if (!schemeMatch) {
    throw new Error(
      `invalid libSQL URL '${rawUrl}': expected a scheme (libsql://, https://, http://, wss://, or ws://)`,
    );
  }

  const scheme = schemeMatch[1].toLowerCase();
  const httpScheme = LIBSQL_SCHEME_MAP.get(scheme);
  if (!httpScheme) {
    throw new Error(
      `unsupported libSQL URL scheme '${schemeMatch[1]}://': expected libsql://, https://, http://, wss://, or ws://`,
    );
  }

  // Map custom schemes before URL parsing because WHATWG URL ignores protocol mutations from non-special schemes
  const afterScheme = trimmed.slice(schemeMatch[0].length);
  const firstDelimiter = afterScheme.search(/[/?#]/);
  const hasPathSlash =
    firstDelimiter !== -1 && afterScheme[firstDelimiter] === "/";
  const parsed = new URL(`${httpScheme}://${afterScheme}`);

  const urlToken =
    parsed.searchParams.get("authToken")?.trim() ||
    parsed.searchParams.get("jwt")?.trim() ||
    undefined;
  parsed.searchParams.delete("authToken");
  parsed.searchParams.delete("jwt");

  if (scheme === "libsql") {
    const tls = parsed.searchParams.get("tls");
    if (tls === "0" || tls === "false") {
      parsed.protocol = "http:";
    } else if (tls !== null && tls !== "1" && tls !== "true") {
      throw new Error(`unsupported libsql tls parameter '${tls}'`);
    }
    parsed.searchParams.delete("tls");
  }

  const serialized = parsed.toString();
  const url =
    parsed.pathname === "/" &&
    !parsed.search &&
    !parsed.hash &&
    !hasPathSlash &&
    serialized.endsWith("/")
      ? serialized.slice(0, -1)
      : serialized;

  return {
    url,
    authToken: authToken?.trim() || urlToken || undefined,
  };
}

export const normalizeLibsqlHttpUrl = (rawUrl: string): string =>
  resolveLibsqlEndpoint(rawUrl).url;

function rowToObject<T>(
  columnNames: readonly (string | undefined)[],
  row: Row,
): T {
  const record: Record<string, unknown> = {};
  for (const [index, colName] of columnNames.entries()) {
    if (colName !== undefined) {
      record[colName] = row[index];
    }
  }

  return record as T;
}

export function openLibsql(
  url: string,
  authToken?: string,
  customFetch?: typeof globalThis.fetch,
): CloseableSqlDatabase {
  const { url: httpUrl, authToken: resolvedToken } = resolveLibsqlEndpoint(
    url,
    authToken,
  );
  // Wrap globalThis.fetch so Hrana's detached call preserves Workers binding and honors stubbed globals
  const fetchImpl: typeof globalThis.fetch =
    customFetch ?? ((input, init) => globalThis.fetch(input, init));
  const client = openHttp(httpUrl, resolvedToken, fetchImpl);
  client.intMode = "number";

  async function withStream<T>(
    fn: (stream: ReturnType<typeof client.openStream>) => Promise<T>,
  ): Promise<T> {
    const stream = client.openStream();
    try {
      return await fn(stream);
    } finally {
      stream.closeGracefully();
    }
  }

  return {
    maxBindParams: LIBSQL_BIND_CHUNK,
    first: <T>(sql: string, params: readonly SqlParam[] = []) =>
      withStream(async (stream) => {
        const result = await stream.queryRow([sql, [...params]]);

        return result.row
          ? rowToObject<T>(result.columnNames, result.row)
          : null;
      }),

    all: <T>(sql: string, params: readonly SqlParam[] = []) =>
      withStream(async (stream) => {
        const result = await stream.query([sql, [...params]]);

        return result.rows.map((row) =>
          rowToObject<T>(result.columnNames, row),
        );
      }),

    run: (sql: string, params: readonly SqlParam[] = []) =>
      withStream(async (stream) => ({
        changes: (await stream.run([sql, [...params]])).affectedRowCount,
      })),

    async batch(
      statements: readonly SqlStatement[],
    ): Promise<readonly SqlRunResult[]> {
      if (statements.length === 0) {
        return [];
      }

      return withStream(async (stream) => {
        const batch = stream.batch();
        const beginStep = batch.step();
        const beginPromise = beginStep.run("BEGIN IMMEDIATE");

        let prevStep = beginStep;
        const resultPromises: Promise<StmtResult | undefined>[] = [];
        for (const statement of statements) {
          const step = batch.step().condition(BatchCond.ok(prevStep));
          resultPromises.push(
            step.run([statement.sql, [...(statement.params ?? [])]]),
          );
          prevStep = step;
        }

        const commitStep = batch.step().condition(BatchCond.ok(prevStep));
        const commitPromise = commitStep.run("COMMIT");
        const rollbackPromise = batch
          .step()
          .condition(BatchCond.not(BatchCond.ok(commitStep)))
          .run("ROLLBACK")
          .catch(() => {});

        // Suppress secondary step rejections if BEGIN or an earlier statement rejects.
        void beginPromise.catch(() => {});
        void commitPromise.catch(() => {});
        for (const p of resultPromises) {
          void p.catch(() => {});
        }

        await batch.execute();
        await beginPromise;
        const settled = await Promise.all(resultPromises);
        await commitPromise;
        await rollbackPromise;

        return settled.map((res) => ({
          changes: res?.affectedRowCount ?? 0,
        }));
      });
    },

    close: () => client.close(),
  };
}
