import { createApp } from "../server/app.ts";
import type { ServerRuntimeEnv } from "../server/config.ts";
import { loadConfig } from "../server/config.ts";
import { createLazyRemoteStore, openRemoteStore } from "../server/db/remote.ts";
import { d1Store } from "../server/db.ts";
import { runGc } from "../server/gc.ts";

export interface CloudflareWorkerEnv extends ServerRuntimeEnv {
  DB?: D1Database;
  DATABASE_URL?: string;
}

function requireD1(env: CloudflareWorkerEnv): D1Database {
  if (!env.DB) {
    throw new Error("DB binding or DATABASE_URL is required");
  }

  return env.DB;
}

const app = createApp<CloudflareWorkerEnv>(async (c) => {
  const config = await loadConfig(c.env, { defaultMaxGcSubrequests: 40 });
  const databaseUrl = c.env.DATABASE_URL?.trim();

  if (databaseUrl) {
    const remote = createLazyRemoteStore(databaseUrl, 1);
    const pending: Promise<unknown>[] = [];

    return {
      db: remote.store,
      readDb: remote.store,
      edgeCache: caches.default,
      config,
      waitUntil: (promise) => {
        const tracked = Promise.resolve(promise);
        pending.push(tracked);
        c.executionCtx.waitUntil(tracked);
      },
      onFinish: () => {
        if (pending.length > 0 || remote.isOpen()) {
          c.executionCtx.waitUntil(
            Promise.allSettled(pending).finally(() => remote.close()),
          );
        }
      },
    };
  }

  const d1 = requireD1(c.env);

  return {
    db: d1Store(d1),
    readDb: d1Store(
      typeof d1.withSession === "function"
        ? d1.withSession("first-unconstrained")
        : d1,
    ),
    edgeCache: caches.default,
    config,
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
        const databaseUrl = env.DATABASE_URL?.trim();
        if (databaseUrl) {
          const db = await openRemoteStore(databaseUrl, 1);
          try {
            await runGc(db, config, false);
          } finally {
            await db.close();
          }
        } else {
          await runGc(d1Store(requireD1(env)), config, false);
        }
      })(),
    );
  },
} satisfies ExportedHandler<CloudflareWorkerEnv>;
