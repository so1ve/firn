import { createApp } from "../server/app.ts";
import type { ServerRuntimeEnv } from "../server/config.ts";
import { loadConfig } from "../server/config.ts";
import { d1Adapter } from "../server/db/d1.ts";
import { openRemoteStore } from "../server/db/remote.ts";
import { createSqlStore } from "../server/db/sql.ts";
import { runGc } from "../server/gc.ts";

export interface CloudflareWorkerEnv extends ServerRuntimeEnv {
  DB: D1Database;
  DATABASE_URL?: string;
}

const app = createApp<CloudflareWorkerEnv>(async (c) => {
  const db = c.env.DATABASE_URL
    ? await openRemoteStore(c.env.DATABASE_URL)
    : createSqlStore(d1Adapter(c.env.DB));
  const readDb = c.env.DATABASE_URL
    ? db
    : createSqlStore(
        d1Adapter(
          typeof c.env.DB.withSession === "function"
            ? c.env.DB.withSession("first-unconstrained")
            : c.env.DB,
        ),
      );

  return {
    db,
    readDb,
    edgeCache: caches.default,
    config: await loadConfig(c.env, { defaultMaxGcSubrequests: 40 }),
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
        const config = await loadConfig(env, { defaultMaxGcSubrequests: 40 });
        if (env.DATABASE_URL) {
          const db = await openRemoteStore(env.DATABASE_URL);
          try {
            await runGc(db, config, false);
          } finally {
            await db.close();
          }
        } else {
          await runGc(createSqlStore(d1Adapter(env.DB)), config, false);
        }
      })(),
    );
  },
} satisfies ExportedHandler<CloudflareWorkerEnv>;
