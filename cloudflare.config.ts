import fs from "node:fs";
import path from "node:path";
import process from "node:process";
import { parseEnv } from "node:util";

import type { CloudflareConfig } from "cf/config";
import { bindings, defineConfig, triggers } from "cf/config";

import { resolveLibsqlEndpoint } from "./src/server/db/libsql.ts";

export interface FirnDeployEnv {
  FIRN_WORKER_NAME?: string;
  FIRN_D1_DATABASE_NAME?: string;
  FIRN_D1_DATABASE_ID?: string;
  FIRN_LIBSQL_URL?: string;
  LIBSQL_URL?: string;
  FIRN_CUSTOM_DOMAIN?: string;
  FIRN_PUBLIC_BASE_URL?: string;
  FIRN_OWNERS_JSON?: string;
  FIRN_GITHUB_APP_ID?: string;
  FIRN_GC_PR_TTL_DAYS?: string;
  FIRN_GC_MAIN_LRU_DAYS?: string;
  FIRN_GC_MAX_SUBREQUESTS?: string;
  FIRN_GC_CRON?: string;
  FIRN_TOUCH_THROTTLE_SECONDS?: string;
  FIRN_MAIN_NARINFO_MAX_AGE?: string;
}

export const LOCAL_D1_DATABASE_ID = "00000000-0000-4000-8000-000000000001";

const DEFAULT_GC_CRON = "*/30 * * * *";

const normalizeDomain = (raw: string): string =>
  raw
    .trim()
    .replace(/^https?:\/\//, "")
    .replace(/\/+$/, "")
    .replace(/\/.*$/, "");

function readLocalEnvFiles(dir: string): Record<string, string | undefined> {
  const merged: Record<string, string | undefined> = {};
  for (const filename of [".env", ".env.local"]) {
    const filePath = path.join(dir, filename);
    if (!fs.existsSync(filePath)) {
      continue;
    }
    Object.assign(merged, parseEnv(fs.readFileSync(filePath, "utf8")));
  }

  return merged;
}

export function buildFirnConfig(env: FirnDeployEnv, mode?: string) {
  const workerName = env.FIRN_WORKER_NAME?.trim() || "firn";
  const d1Name = env.FIRN_D1_DATABASE_NAME?.trim();
  const d1Id = env.FIRN_D1_DATABASE_ID?.trim();
  const explicitD1 = Boolean(d1Name || d1Id);
  const firnLibsqlUrl = env.FIRN_LIBSQL_URL?.trim();
  const secretLibsqlUrl = env.LIBSQL_URL?.trim();

  if (firnLibsqlUrl) {
    if (resolveLibsqlEndpoint(firnLibsqlUrl).authToken !== undefined) {
      throw new Error(
        "FIRN_LIBSQL_URL must not embed credentials; pass tokens via LIBSQL_AUTH_TOKEN or secret LIBSQL_URL instead of plaintext Worker vars",
      );
    }
    if (explicitD1) {
      throw new Error(
        "Configure either D1 (FIRN_D1_DATABASE_ID / FIRN_D1_DATABASE_NAME) or libSQL (FIRN_LIBSQL_URL), not both",
      );
    }
  }

  const useLibsql = Boolean(firnLibsqlUrl || (secretLibsqlUrl && !explicitD1));
  const databaseName = d1Name || "firn";
  const databaseId = mode === "development" ? LOCAL_D1_DATABASE_ID : d1Id;
  const domains = (env.FIRN_CUSTOM_DOMAIN ?? "")
    .split(",")
    .map(normalizeDomain)
    .filter(Boolean);
  const publicBaseUrl =
    env.FIRN_PUBLIC_BASE_URL?.trim().replace(/\/+$/, "") ||
    (domains.length > 0 ? `https://${domains[0]}` : undefined);
  const ownersJson = env.FIRN_OWNERS_JSON?.trim();
  const githubAppId = env.FIRN_GITHUB_APP_ID?.trim();
  const gcPrTtlDays = env.FIRN_GC_PR_TTL_DAYS?.trim();
  const gcMainLruDays = env.FIRN_GC_MAIN_LRU_DAYS?.trim();
  const gcMaxSubrequests = env.FIRN_GC_MAX_SUBREQUESTS?.trim();
  const touchThrottleSeconds = env.FIRN_TOUCH_THROTTLE_SECONDS?.trim();
  const mainNarinfoMaxAge = env.FIRN_MAIN_NARINFO_MAX_AGE?.trim();
  const gcCron = env.FIRN_GC_CRON?.trim() || DEFAULT_GC_CRON;

  return {
    worker: {
      name: workerName,
      entrypoint: "src/entry/cloudflare.ts",
      compatibilityDate: "2026-11-22",
      compatibilityFlags: ["nodejs_compat"],
      ...(domains.length > 0 ? { domains } : {}),
      observability: {
        enabled: true,
        logs: {
          enabled: true,
          headSamplingRate: 1,
        },
        traces: {
          enabled: true,
          headSamplingRate: 0.05,
        },
      },
      triggers: [triggers.scheduled({ schedule: gcCron })],
      env: {
        ...(useLibsql
          ? {}
          : {
              DB: bindings.d1(
                databaseId
                  ? { name: databaseName, id: databaseId }
                  : { name: databaseName },
              ),
            }),
        ...(firnLibsqlUrl ? { LIBSQL_URL: bindings.text(firnLibsqlUrl) } : {}),
        ...(publicBaseUrl
          ? { PUBLIC_BASE_URL: bindings.text(publicBaseUrl) }
          : {}),
        ...(ownersJson ? { OWNERS_JSON: bindings.text(ownersJson) } : {}),
        ...(githubAppId ? { GITHUB_APP_ID: bindings.text(githubAppId) } : {}),
        ...(gcPrTtlDays ? { GC_PR_TTL_DAYS: bindings.text(gcPrTtlDays) } : {}),
        ...(gcMainLruDays
          ? { GC_MAIN_LRU_DAYS: bindings.text(gcMainLruDays) }
          : {}),
        ...(gcMaxSubrequests
          ? { GC_MAX_SUBREQUESTS: bindings.text(gcMaxSubrequests) }
          : {}),
        ...(touchThrottleSeconds
          ? { TOUCH_THROTTLE_SECONDS: bindings.text(touchThrottleSeconds) }
          : {}),
        ...(mainNarinfoMaxAge
          ? { MAIN_NARINFO_MAX_AGE: bindings.text(mainNarinfoMaxAge) }
          : {}),
      },
    },
  } satisfies CloudflareConfig;
}

export default defineConfig((ctx) => {
  const env: FirnDeployEnv =
    ctx.mode === "test"
      ? {}
      : { ...readLocalEnvFiles(import.meta.dirname), ...process.env };

  return buildFirnConfig(env, ctx.mode);
});
