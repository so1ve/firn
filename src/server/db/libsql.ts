import type { Row, RowsResult, StmtResult } from "@libsql/hrana-client";
import { BatchCond, openHttp } from "@libsql/hrana-client";

import type {
  CloseableSqlDatabase,
  SqlParam,
  SqlRunResult,
  SqlStatement,
} from "../db.ts";

const LIBSQL_BIND_CHUNK = 500;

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
      "invalid LIBSQL_URL: expected a scheme (libsql://, https://, http://, wss://, or ws://)",
    );
  }

  const scheme = schemeMatch[1].toLowerCase();
  const httpScheme = LIBSQL_SCHEME_MAP.get(scheme);
  if (!httpScheme) {
    throw new Error(
      `unsupported LIBSQL_URL scheme '${schemeMatch[1]}://': expected libsql://, https://, http://, wss://, or ws://`,
    );
  }

  // Map custom schemes before URL parsing because WHATWG URL ignores protocol mutations from non-special schemes
  let parsed: URL;
  try {
    parsed = new URL(`${httpScheme}://${trimmed.slice(schemeMatch[0].length)}`);
  } catch {
    throw new Error(
      "invalid LIBSQL_URL: expected a valid libsql://, https://, http://, wss://, or ws:// URL",
    );
  }

  if (parsed.username || parsed.password) {
    throw new Error(
      "invalid LIBSQL_URL: HTTP Basic credentials in URL are not supported; pass LIBSQL_AUTH_TOKEN instead",
    );
  }

  let authTokenParam: string | undefined;
  let jwtParam: string | undefined;
  let tlsParam: string | undefined;
  const removedKeys: string[] = [];
  for (const [key, value] of parsed.searchParams.entries()) {
    const lower = key.toLowerCase();
    if (lower === "authtoken") {
      authTokenParam ||= value.trim() || undefined;
      removedKeys.push(key);
    } else if (lower === "jwt") {
      jwtParam ||= value.trim() || undefined;
      removedKeys.push(key);
    } else if (scheme === "libsql" && lower === "tls") {
      tlsParam ??= value;
      removedKeys.push(key);
    }
  }
  for (const key of removedKeys) {
    parsed.searchParams.delete(key);
  }
  const urlToken = authTokenParam ?? jwtParam;

  if (tlsParam !== undefined) {
    const lowerTls = tlsParam.toLowerCase();
    if (lowerTls === "0" || lowerTls === "false") {
      parsed.protocol = "http:";
    } else if (lowerTls !== "1" && lowerTls !== "true") {
      throw new Error(`unsupported libsql tls parameter '${tlsParam}'`);
    }
  }

  // Hrana resolves "v2/pipeline" relative to baseUrl; non-root paths need a trailing slash to preserve prefixes.
  if (parsed.pathname !== "/" && !parsed.pathname.endsWith("/")) {
    parsed.pathname += "/";
  }

  const serialized = parsed.toString();
  const url =
    parsed.pathname === "/" && !parsed.search && !parsed.hash
      ? serialized.slice(0, -1)
      : serialized;

  return {
    url,
    authToken: authToken?.trim() || urlToken || undefined,
  };
}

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

  // Close synchronously (non-async finally) right after queueing the single request so Hrana
  // pipelines [execute/batch, close] into one HTTP roundtrip instead of a detached second fetch.
  function withStream<T>(
    fn: (stream: ReturnType<typeof client.openStream>) => Promise<T>,
  ): Promise<T> {
    const stream = client.openStream();
    try {
      return fn(stream);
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
        const resultPromises: Promise<StmtResult | RowsResult | undefined>[] =
          [];
        for (const statement of statements) {
          const step = batch.step().condition(BatchCond.ok(prevStep));
          resultPromises.push(
            statement.wantRows
              ? step.query([statement.sql, [...(statement.params ?? [])]])
              : step.run([statement.sql, [...(statement.params ?? [])]]),
          );
          prevStep = step;
        }

        const commitStep = batch.step().condition(BatchCond.ok(prevStep));
        const commitPromise = commitStep.run("COMMIT");
        const rollbackPromise = batch
          .step()
          .condition(
            BatchCond.and(batch, [
              BatchCond.ok(beginStep),
              BatchCond.not(BatchCond.ok(commitStep)),
            ]),
          )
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

        return settled.map((res, i) => {
          if (statements[i]?.wantRows && res && "rows" in res) {
            const rows = res.rows.map((row) =>
              rowToObject<Record<string, unknown>>(res.columnNames, row),
            );

            return { changes: rows.length, rows };
          }

          return {
            changes:
              res && "affectedRowCount" in res ? res.affectedRowCount : 0,
          };
        });
      });
    },

    close: () => client.close(),
  };
}
