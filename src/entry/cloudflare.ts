import { createApp } from "../server/app.ts";
import type { ServerRuntimeEnv } from "../server/config.ts";
import { loadConfig } from "../server/config.ts";
import { openLibsql } from "../server/db/libsql.ts";
import { d1Adapter } from "../server/db.ts";
import { SCHEDULED_MAINTENANCE_INTERVAL_SECONDS, runGc } from "../server/gc.ts";
import { invalidateNarInfoKeys } from "../server/routes/cache.ts";

export interface CloudflareWorkerEnv extends ServerRuntimeEnv {
  DB?: D1Database;
  LIBSQL_URL?: string;
  LIBSQL_AUTH_TOKEN?: string;
}

let cachedLibsql: {
  url: string;
  authToken: string | undefined;
  db: ReturnType<typeof openLibsql>;
} | null = null;

function openWorkerDatabase(env: CloudflareWorkerEnv) {
  const libsqlUrl = env.LIBSQL_URL?.trim();
  if (libsqlUrl) {
    const authToken = env.LIBSQL_AUTH_TOKEN?.trim() || undefined;
    if (
      cachedLibsql?.url !== libsqlUrl ||
      cachedLibsql.authToken !== authToken
    ) {
      cachedLibsql = {
        url: libsqlUrl,
        authToken,
        db: openLibsql(libsqlUrl, authToken),
      };
    }

    return {
      db: cachedLibsql.db,
      readDb: cachedLibsql.db,
      defaultMaxGcSubrequests: 20,
    };
  }
  if (!env.DB) {
    throw new Error(
      "Cloudflare Worker requires either a D1 database binding (DB) or LIBSQL_URL",
    );
  }
  const db = d1Adapter(env.DB);
  const readDb =
    typeof env.DB.withSession === "function"
      ? d1Adapter(env.DB.withSession("first-unconstrained"))
      : db;

  return { db, readDb, defaultMaxGcSubrequests: 40 };
}

const app = createApp<CloudflareWorkerEnv>(async (c) => {
  const { db, readDb, defaultMaxGcSubrequests } = openWorkerDatabase(c.env);

  return {
    db,
    readDb,
    edgeCache: caches.default,
    config: await loadConfig(c.env, { defaultMaxGcSubrequests }),
    waitUntil: (promise) => {
      c.executionCtx.waitUntil(promise);
    },
  };
});

export default {
  fetch: (request: Request, env: CloudflareWorkerEnv, ctx: ExecutionContext) =>
    app.fetch(request, env, ctx),

  scheduled(
    _controller: ScheduledController,
    env: CloudflareWorkerEnv,
    ctx: ExecutionContext,
  ): void {
    ctx.waitUntil(
      (async () => {
        const { db, defaultMaxGcSubrequests } = openWorkerDatabase(env);
        const config = await loadConfig(env, { defaultMaxGcSubrequests });
        await runGc(db, config, false, {
          maintenanceIntervalSeconds: SCHEDULED_MAINTENANCE_INTERVAL_SECONDS,
          onPathsEvicted: (keys) =>
            invalidateNarInfoKeys(caches.default, config.publicBaseUrl, keys) ??
            undefined,
        });
      })(),
    );
  },
} satisfies ExportedHandler<CloudflareWorkerEnv>;
