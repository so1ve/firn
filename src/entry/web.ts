import { createApp } from "../server/app.ts";
import type { LoadedConfig, ServerRuntimeEnv } from "../server/config.ts";
import { loadConfig } from "../server/config.ts";
import { openLibsql } from "../server/db/libsql.ts";
import { openRemoteStore } from "../server/db/remote.ts";
import { openSqlStore } from "../server/db/sql.ts";
import type { CloseableFirnStore } from "../server/db.ts";
import { runGc } from "../server/gc.ts";
import type { GcReport } from "../shared/protocol.ts";

export interface WebRuntimeEnv extends ServerRuntimeEnv {
  DATABASE_URL?: string;
  LIBSQL_URL?: string;
  LIBSQL_AUTH_TOKEN?: string;
}

export interface WebAppHandler {
  fetch: (request: Request) => Promise<Response>;
  runScheduledGc: () => Promise<GcReport>;
  close: () => Promise<void>;
}

function readProcessEnv(): WebRuntimeEnv {
  const globalObj = globalThis as {
    process?: { env?: Record<string, string | undefined> };
    Deno?: { env?: { toObject: () => Record<string, string | undefined> } };
  };

  return globalObj.Deno?.env
    ? globalObj.Deno.env.toObject()
    : (globalObj.process?.env ?? {});
}

async function openWebStore(
  env: WebRuntimeEnv,
  customFetch?: typeof globalThis.fetch,
): Promise<CloseableFirnStore> {
  const databaseUrl = env.DATABASE_URL?.trim();
  if (databaseUrl) {
    return openRemoteStore(databaseUrl);
  }
  const libsqlUrl = env.LIBSQL_URL?.trim();
  if (!libsqlUrl) {
    throw new Error(
      "DATABASE_URL or LIBSQL_URL is required for the Web/serverless entry",
    );
  }

  return openSqlStore(
    openLibsql(libsqlUrl, env.LIBSQL_AUTH_TOKEN?.trim(), customFetch),
  );
}

export function createWebApp(
  env: WebRuntimeEnv = readProcessEnv(),
  customFetch?: typeof globalThis.fetch,
): WebAppHandler {
  let dbInstance: CloseableFirnStore | null = null;
  let initialized: Promise<{
    db: CloseableFirnStore;
    config: LoadedConfig;
  }> | null = null;

  function ensureInitialized() {
    if (!initialized) {
      const pending = (async () => {
        dbInstance = await openWebStore(env, customFetch);
        const config = await loadConfig(env, { defaultMaxGcSubrequests: 200 });

        return { db: dbInstance, config };
      })().catch((error: unknown) => {
        if (initialized === pending) {
          initialized = null;
        }

        throw error;
      });
      initialized = pending;
    }

    return initialized;
  }

  const app = createApp(() => ensureInitialized());

  return {
    fetch: async (request: Request) => app.fetch(request),
    runScheduledGc: async () => {
      const { db, config } = await ensureInitialized();

      return runGc(db, config, false);
    },
    async close(): Promise<void> {
      await dbInstance?.close();
      dbInstance = null;
      initialized = null;
    },
  };
}

let defaultHandler: WebAppHandler | null = null;

export default {
  fetch(request: Request): Promise<Response> {
    defaultHandler ??= createWebApp();

    return defaultHandler.fetch(request);
  },
};
