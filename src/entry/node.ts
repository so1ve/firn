import fs from "node:fs";
import path from "node:path";
import process from "node:process";

import { serve } from "@hono/node-server";
import { serveStatic } from "@hono/node-server/serve-static";
import { Hono } from "hono";

import { createApp } from "../server/app.ts";
import { loadConfig } from "../server/config.ts";
import { openLibsql } from "../server/db/libsql.ts";
import { openRemoteStore, remoteStorageLabel } from "../server/db/remote.ts";
import { openNodeSqlite } from "../server/db/sqlite.ts";
import type { CloseableFirnStore } from "../server/db.ts";
import { openSqlStore } from "../server/db.ts";
import { runGc } from "../server/gc.ts";
import { log } from "../server/log.ts";
import { errorMessage } from "../shared/format.ts";

const DEFAULT_PUBLIC_DIR = path.resolve(import.meta.dirname, "../../public");
const STATIC_ASSET_PATHS = ["/styles.css", "/app.js", "/favicon.svg"] as const;

const FILE_BACKED_ENV_KEYS = [
  "OWNERS_JSON",
  "MAIN_SIGNING_KEY",
  "PR_SIGNING_KEY",
  "GITHUB_APP_PRIVATE_KEY",
  "GITHUB_PACKAGES_TOKEN",
  "GITHUB_WEBHOOK_SECRET",
  "MANUAL_TOKENS_JSON",
  "ADMIN_TOKEN",
  "DATABASE_URL",
  "LIBSQL_AUTH_TOKEN",
] as const;

export interface DatabaseOptions {
  dbPath?: string | undefined;
  databaseUrl?: string | undefined;
  libsqlUrl?: string | undefined;
  libsqlAuthToken?: string | undefined;
  env?: Record<string, string | undefined>;
}

export interface NodeServerOptions extends DatabaseOptions {
  host?: string | undefined;
  port?: number | undefined;
  gcIntervalMinutes?: number | undefined;
}

export interface RunningNodeServer {
  host: string;
  port: number;
  close: () => Promise<void>;
}

export function resolveEnvWithFiles(
  rawEnv: Record<string, string | undefined>,
): Record<string, string | undefined> {
  const resolved = { ...rawEnv };
  for (const key of FILE_BACKED_ENV_KEYS) {
    if (!resolved[key]?.trim()) {
      const filePath = resolved[`${key}_FILE`]?.trim();
      if (filePath) {
        resolved[key] = fs.readFileSync(filePath, "utf8").trim();
      }
    }
  }

  return resolved;
}

async function openDatabaseFromResolvedEnv(
  options: DatabaseOptions,
  env: Record<string, string | undefined>,
): Promise<{ db: CloseableFirnStore; storage: string }> {
  const databaseUrl = options.databaseUrl?.trim() || env.DATABASE_URL?.trim();
  if (databaseUrl) {
    return {
      db: await openRemoteStore(databaseUrl),
      storage: remoteStorageLabel(databaseUrl),
    };
  }
  const libsqlUrl = options.libsqlUrl?.trim() || env.LIBSQL_URL?.trim();
  if (libsqlUrl) {
    return {
      db: openSqlStore(
        openLibsql(
          libsqlUrl,
          options.libsqlAuthToken?.trim() || env.LIBSQL_AUTH_TOKEN?.trim(),
        ),
      ),
      storage: "libsql",
    };
  }
  const dbPath =
    options.dbPath?.trim() || env.FIRN_DB_PATH?.trim() || "./firn.db";

  return {
    db: openSqlStore(openNodeSqlite(dbPath)),
    storage: `sqlite:${dbPath}`,
  };
}

export async function runDatabaseMigrations(
  options: DatabaseOptions,
): Promise<{ applied: string[]; storage: string }> {
  const { db, storage } = await openDatabaseFromResolvedEnv(
    options,
    resolveEnvWithFiles(options.env ?? process.env),
  );
  try {
    return { applied: await db.migrate(), storage };
  } finally {
    await db.close();
  }
}

export async function startNodeServer(
  options: NodeServerOptions = {},
): Promise<RunningNodeServer> {
  const env = resolveEnvWithFiles(options.env ?? process.env);
  const host = options.host ?? env.HOST?.trim() ?? "127.0.0.1";
  const port = options.port ?? Number.parseInt(env.PORT ?? "8787", 10);
  const gcIntervalMinutes =
    options.gcIntervalMinutes ??
    Number.parseInt(env.GC_INTERVAL_MINUTES ?? "30", 10);

  const config = await loadConfig(env, { defaultMaxGcSubrequests: 10_000 });
  const { db, storage } = await openDatabaseFromResolvedEnv(options, env);

  let gcTimer: ReturnType<typeof setInterval> | undefined;
  let server: ReturnType<typeof serve>;
  try {
    const applied = await db.migrate();
    if (applied.length > 0) {
      log.info("applied database migrations", { applied });
    }

    const app = new Hono();
    const staticHandler = serveStatic({ root: DEFAULT_PUBLIC_DIR });
    for (const assetPath of STATIC_ASSET_PATHS) {
      app.use(assetPath, staticHandler);
    }
    app.route(
      "/",
      createApp(() => ({ db, config })),
    );

    let gcInFlight = false;
    if (gcIntervalMinutes > 0) {
      gcTimer = setInterval(() => {
        if (gcInFlight) {
          return;
        }
        gcInFlight = true;
        void runGc(db, config, false)
          .catch((error: unknown) => {
            log.error("scheduled GC failed", {
              error: errorMessage(error),
            });
          })
          .finally(() => {
            gcInFlight = false;
          });
      }, gcIntervalMinutes * 60_000);
      gcTimer.unref();
    }

    server = await new Promise<ReturnType<typeof serve>>((resolve, reject) => {
      const instance = serve({ fetch: app.fetch, hostname: host, port }, () =>
        resolve(instance),
      );
      instance.once("error", reject);
    });
  } catch (error) {
    clearInterval(gcTimer);
    await db.close();

    throw error;
  }

  const address = server.address();
  const actualPort =
    typeof address === "object" && address ? address.port : port;

  log.info("firn server listening", {
    host,
    port: actualPort,
    storage,
    gc_interval_minutes: gcIntervalMinutes,
    public_base_url: config.publicBaseUrl,
  });

  return {
    host,
    port: actualPort,
    close: async () => {
      clearInterval(gcTimer);

      try {
        const { promise, resolve, reject } = Promise.withResolvers<void>();
        server.close((error) => {
          if (error) {
            reject(error);
          } else {
            resolve();
          }
        });
        if ("closeAllConnections" in server) {
          server.closeAllConnections();
        }
        await promise;
      } finally {
        await db.close();
      }
    },
  };
}
