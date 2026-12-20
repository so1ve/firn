import type { SqlDatabase } from "./db.ts";

export interface HranaPipelineRequestBody {
  requests: (
    | {
        type: "execute";
        stmt: {
          sql: string;
          args?: { type: string; value?: string }[];
          want_rows?: boolean;
        };
      }
    | {
        type: "batch";
        batch: {
          steps: {
            stmt: {
              sql: string;
              args?: { type: string; value?: string }[];
              want_rows?: boolean;
            };
          }[];
        };
      }
    | { type: "close" }
  )[];
}

const decodeArg = (arg: { type: string; value?: string }) =>
  arg.type === "null"
    ? null
    : arg.type === "integer" || arg.type === "float"
      ? Number(arg.value)
      : (arg.value ?? "");

function encodeVal(val: unknown) {
  if (val === null || val === undefined) {
    return { type: "null" };
  }
  if (typeof val === "number") {
    return Number.isInteger(val)
      ? { type: "integer", value: String(val) }
      : { type: "float", value: val };
  }

  return { type: "text", value: String(val) };
}

async function queryAllRows(
  backing: SqlDatabase,
  sql: string,
  params: (string | number | null)[],
  maxInParams?: number,
): Promise<Record<string, unknown>[]> {
  if (!maxInParams || params.length <= maxInParams) {
    return backing.all<Record<string, unknown>>(sql, params);
  }

  // D1 caps bound variables at 100 per query; split large IN (...) lists when backing on D1.
  const inMatch = /^(.*\bIN\s*\()(\?\d+(?:\s*,\s*\?\d+)*)(\).*)$/is.exec(sql);
  if (!inMatch) {
    return backing.all<Record<string, unknown>>(sql, params);
  }

  const [, prefix, placeholderList, suffix] = inMatch;
  const indices = placeholderList
    .split(",")
    .map((part) => Number(part.trim().slice(1)));
  const firstIdx = indices[0];
  const headParams = params.slice(0, firstIdx - 1);
  const inParams = params.slice(firstIdx - 1, firstIdx - 1 + indices.length);
  const tailParams = params.slice(firstIdx - 1 + indices.length);
  const rows: Record<string, unknown>[] = [];

  for (let i = 0; i < inParams.length; i += maxInParams) {
    const sub = inParams.slice(i, i + maxInParams);
    const subPlaceholders = sub
      .map((_, idx) => `?${firstIdx + idx}`)
      .join(", ");
    const delta = inParams.length - sub.length;
    const shiftedSuffix = suffix.replace(
      /\?(\d+)/g,
      (_, n: string) => `?${Number(n) - delta}`,
    );
    rows.push(
      ...(await backing.all<Record<string, unknown>>(
        `${prefix}${subPlaceholders}${shiftedSuffix}`,
        [...headParams, ...sub, ...tailParams],
      )),
    );
  }

  return rows;
}

export function createMockHranaServer(
  backing: SqlDatabase,
  options: { maxInParams?: number } = {},
) {
  let pipelineCalls = 0;
  const authHeaders: (string | null)[] = [];
  const requestPaths: string[] = [];
  const executeParamCounts: number[] = [];

  async function execSql(
    sql: string,
    args: { type: string; value?: string }[] = [],
    wantRows = false,
  ) {
    const params = args.map(decodeArg);
    const trimmed = sql.trim().toUpperCase();
    if (
      trimmed === "BEGIN IMMEDIATE" ||
      trimmed === "COMMIT" ||
      trimmed === "ROLLBACK"
    ) {
      return {
        cols: [],
        rows: [],
        affected_row_count: 0,
        last_insert_rowid: null,
      };
    }
    if (wantRows || trimmed.startsWith("SELECT")) {
      const rows = await queryAllRows(
        backing,
        sql,
        params,
        options.maxInParams,
      );
      const cols =
        rows.length > 0
          ? Object.keys(rows[0]).map((name) => ({ name, decltype: null }))
          : [];

      return {
        cols,
        rows: rows.map((row) => cols.map((c) => encodeVal(row[c.name]))),
        affected_row_count: 0,
        last_insert_rowid: null,
      };
    }
    const res = await backing.run(sql, params);

    return {
      cols: [],
      rows: [],
      affected_row_count: res.changes,
      last_insert_rowid: null,
    };
  }

  async function handleRequest(req: Request): Promise<Response> {
    pipelineCalls += 1;
    authHeaders.push(req.headers.get("authorization"));
    requestPaths.push(new URL(req.url).pathname);

    const body = await req.json<HranaPipelineRequestBody>();
    const results = [];
    let closed = false;

    for (const item of body.requests) {
      if (item.type === "close") {
        closed = true;
        results.push({ type: "ok", response: { type: "close" } });
      } else if (item.type === "execute") {
        executeParamCounts.push(item.stmt.args?.length ?? 0);
        results.push({
          type: "ok",
          response: {
            type: "execute",
            result: await execSql(
              item.stmt.sql,
              item.stmt.args,
              item.stmt.want_rows,
            ),
          },
        });
      } else {
        const stepResults = [];
        for (const step of item.batch.steps) {
          stepResults.push(
            step.stmt.sql.trim().toUpperCase() === "ROLLBACK"
              ? null
              : await execSql(
                  step.stmt.sql,
                  step.stmt.args,
                  step.stmt.want_rows,
                ),
          );
        }
        results.push({
          type: "ok",
          response: {
            type: "batch",
            result: {
              step_results: stepResults,
              step_errors: stepResults.map(() => null),
            },
          },
        });
      }
    }

    // Mimic real Turso / sqld: return a live baton if the client did not pipeline a close request.
    return Response.json({
      baton: closed ? null : "mock-open-baton",
      base_url: null,
      results,
    });
  }

  return {
    handleRequest,
    getPipelineCalls: () => pipelineCalls,
    resetCounters: () => {
      pipelineCalls = 0;
      executeParamCounts.length = 0;
      requestPaths.length = 0;
    },
    authHeaders,
    requestPaths,
    executeParamCounts,
  };
}
