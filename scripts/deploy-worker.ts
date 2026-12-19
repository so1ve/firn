import { spawnSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { parseArgs } from "node:util";

import type { Unstable_RawConfig as RawConfig } from "wrangler";
import { experimental_readRawConfig } from "wrangler";

import { runDatabaseMigrations } from "../src/entry/node.ts";

const DEPLOY_ENV_KEYS = [
  "FIRN_WORKER_NAME",
  "FIRN_D1_DATABASE_NAME",
  "FIRN_D1_DATABASE_ID",
  "FIRN_LIBSQL_URL",
  "LIBSQL_URL",
  "FIRN_CUSTOM_DOMAIN",
  "FIRN_PUBLIC_BASE_URL",
  "FIRN_OWNERS_JSON",
  "FIRN_GITHUB_APP_ID",
  "FIRN_GC_PR_TTL_DAYS",
  "FIRN_GC_MAIN_LRU_DAYS",
  "FIRN_GC_MAX_SUBREQUESTS",
  "FIRN_GC_CRON",
  "FIRN_TOUCH_THROTTLE_SECONDS",
  "FIRN_MAIN_NARINFO_MAX_AGE",
] as const;

export type DeployEnvOverrides = Partial<
  Record<(typeof DEPLOY_ENV_KEYS)[number], string>
>;

const DEFAULT_OVERRIDE_FILES = [
  "wrangler.local.jsonc",
  "wrangler.local.json",
  "wrangler.local.toml",
] as const;

const PASSTHROUGH_VARS: readonly (readonly [
  envKey: keyof DeployEnvOverrides,
  varKey: string,
])[] = [
  ["FIRN_OWNERS_JSON", "OWNERS_JSON"],
  ["FIRN_GITHUB_APP_ID", "GITHUB_APP_ID"],
  ["FIRN_GC_PR_TTL_DAYS", "GC_PR_TTL_DAYS"],
  ["FIRN_GC_MAIN_LRU_DAYS", "GC_MAIN_LRU_DAYS"],
  ["FIRN_GC_MAX_SUBREQUESTS", "GC_MAX_SUBREQUESTS"],
  ["FIRN_TOUCH_THROTTLE_SECONDS", "TOUCH_THROTTLE_SECONDS"],
  ["FIRN_MAIN_NARINFO_MAX_AGE", "MAIN_NARINFO_MAX_AGE"],
];

function validatePlaintextLibsqlUrl(rawUrl: string): void {
  const normalized = rawUrl
    .replace(/^libsql:\/\//i, "https://")
    .replace(/^ws(s?):\/\//i, "http$1://");
  let parsed: URL;
  try {
    parsed = new URL(normalized);
  } catch {
    throw new Error(
      "Invalid FIRN_LIBSQL_URL; expected a valid libsql://, https://, http://, wss://, or ws:// URL",
    );
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(
      `Unsupported FIRN_LIBSQL_URL scheme "${parsed.protocol}"; expected libsql://, https://, http://, wss://, or ws://`,
    );
  }
  const hasQueryToken = [...parsed.searchParams.keys()].some((key) => {
    const lower = key.toLowerCase();

    return lower === "authtoken" || lower === "jwt";
  });
  if (parsed.username || parsed.password || hasQueryToken) {
    throw new Error(
      "FIRN_LIBSQL_URL must not embed credentials; pass tokens via LIBSQL_AUTH_TOKEN or secret LIBSQL_URL instead of plaintext Wrangler vars",
    );
  }
}

const normalizeDomain = (raw: string): string =>
  raw
    .trim()
    .replace(/^https?:\/\//i, "")
    .replace(/\/.*$/, "");

export function mergeWranglerConfig(
  base: RawConfig,
  override: RawConfig | null,
  env: DeployEnvOverrides,
): RawConfig {
  const result: RawConfig = {
    ...base,
    ...(override ?? {}),
    ...(base.assets || override?.assets
      ? { assets: { ...base.assets, ...override?.assets } }
      : {}),
    ...(base.vars || override?.vars
      ? { vars: { ...base.vars, ...override?.vars } }
      : {}),
  };

  const workerName = env.FIRN_WORKER_NAME?.trim();
  if (workerName) {
    result.name = workerName;
  }

  const firnLibsqlUrl = env.FIRN_LIBSQL_URL?.trim();
  const secretLibsqlUrl = env.LIBSQL_URL?.trim();
  const overrideLibsqlUrl =
    typeof override?.vars?.LIBSQL_URL === "string"
      ? override.vars.LIBSQL_URL.trim()
      : "";
  if (firnLibsqlUrl) {
    validatePlaintextLibsqlUrl(firnLibsqlUrl);
    result.vars = { ...result.vars, LIBSQL_URL: firnLibsqlUrl };
  }

  const dbName = env.FIRN_D1_DATABASE_NAME?.trim();
  const dbId = env.FIRN_D1_DATABASE_ID?.trim();
  const hasOverrideD1 = Boolean(override?.d1_databases?.length);
  const clearedOverrideD1 = override?.d1_databases?.length === 0;
  const hasLibsql = Boolean(
    firnLibsqlUrl || secretLibsqlUrl || overrideLibsqlUrl,
  );

  if (
    !dbName &&
    !dbId &&
    (clearedOverrideD1 || (hasLibsql && !hasOverrideD1))
  ) {
    delete result.d1_databases;
  } else {
    const d1Overrides = [
      ...(override?.d1_databases ?? []),
      ...(dbName || dbId
        ? [
            {
              binding: "DB",
              ...(dbName ? { database_name: dbName } : {}),
              ...(dbId ? { database_id: dbId } : {}),
            },
          ]
        : []),
    ];
    if (base.d1_databases || d1Overrides.length > 0) {
      const merged = (base.d1_databases ?? []).map((db) => ({ ...db }));
      for (const item of d1Overrides) {
        const idx = merged.findIndex((db) => db.binding === item.binding);
        if (idx === -1) {
          merged.push({ ...item });
        } else {
          merged[idx] = { ...merged[idx], ...item };
        }
      }
      result.d1_databases = merged;
    }
  }

  const domains = (env.FIRN_CUSTOM_DOMAIN ?? "")
    .split(",")
    .map(normalizeDomain)
    .filter(Boolean);
  if (domains.length > 0) {
    result.routes = domains.map((pattern) => ({
      pattern,
      custom_domain: true,
    }));
  }

  const publicBaseUrl = env.FIRN_PUBLIC_BASE_URL?.trim().replace(/\/+$/, "");
  if (publicBaseUrl) {
    result.vars = { ...result.vars, PUBLIC_BASE_URL: publicBaseUrl };
  } else if (domains.length > 0 && !result.vars?.PUBLIC_BASE_URL) {
    result.vars = { ...result.vars, PUBLIC_BASE_URL: `https://${domains[0]}` };
  }

  const gcCron = env.FIRN_GC_CRON?.trim();
  if (gcCron) {
    result.triggers = { ...result.triggers, crons: [gcCron] };
  }

  for (const [envKey, varKey] of PASSTHROUGH_VARS) {
    const value = env[envKey]?.trim();
    if (value) {
      result.vars = { ...result.vars, [varKey]: value };
    }
  }

  return result;
}

export function rebaseWranglerPaths(
  config: RawConfig,
  rootDir: string,
  outDir: string,
): RawConfig {
  const rebase = (rel: string): string =>
    path.relative(outDir, path.resolve(rootDir, rel)).replaceAll("\\", "/");

  const next: RawConfig = { ...config };
  delete next.$schema;
  if (next.main) {
    next.main = rebase(next.main);
  }
  if (next.assets?.directory) {
    next.assets = {
      ...next.assets,
      directory: rebase(next.assets.directory),
    };
  }
  if (next.d1_databases) {
    next.d1_databases = next.d1_databases.map((db) =>
      db.migrations_dir
        ? { ...db, migrations_dir: rebase(db.migrations_dir) }
        : { ...db },
    );
  }

  return next;
}

function runCommand(cmd: string, args: string[], cwd: string): void {
  const res = spawnSync(cmd, args, {
    cwd,
    stdio: "inherit",
    shell: process.platform === "win32",
  });
  if (res.error) {
    throw res.error;
  }
  if (res.status !== 0) {
    process.exit(res.status ?? 1);
  }
}

async function main(): Promise<void> {
  const rootDir = path.resolve(
    path.dirname(fileURLToPath(import.meta.url)),
    "..",
  );
  const rawArgs = process.argv.slice(2);
  const { values } = parseArgs({
    args: rawArgs[0] === "--" ? rawArgs.slice(1) : rawArgs,
    options: {
      "override": { type: "string", short: "o" },
      "dry-run": { type: "boolean", default: false },
      "migrate-only": { type: "boolean", default: false },
      "skip-migrate": { type: "boolean", default: false },
      "config-only": { type: "boolean", default: false },
    },
  });

  const overrideArg =
    values.override?.trim() ||
    process.env.FIRN_WRANGLER_OVERRIDE?.trim() ||
    null;
  const overridePath = overrideArg
    ? path.resolve(rootDir, overrideArg)
    : (DEFAULT_OVERRIDE_FILES.map((f) => path.join(rootDir, f)).find((p) =>
        fs.existsSync(p),
      ) ?? null);
  if (overrideArg && (!overridePath || !fs.existsSync(overridePath))) {
    throw new Error(`Override config not found: ${overrideArg}`);
  }

  const envOverrides: DeployEnvOverrides = {};
  let hasEnv = false;
  for (const key of DEPLOY_ENV_KEYS) {
    const value = process.env[key];
    if (value?.trim()) {
      envOverrides[key] = value;
      hasEnv = true;
    }
  }

  let configPath = path.join(rootDir, "wrangler.jsonc");
  let merged: RawConfig | null = null;
  if (overridePath || hasEnv) {
    const base = experimental_readRawConfig({ config: configPath }).rawConfig;
    const override = overridePath
      ? experimental_readRawConfig({ config: overridePath }).rawConfig
      : null;
    merged = mergeWranglerConfig(base, override, envOverrides);
    const outDir = path.join(rootDir, ".wrangler");
    fs.mkdirSync(outDir, { recursive: true });
    configPath = path.join(outDir, "deploy.json");
    fs.writeFileSync(
      configPath,
      `${JSON.stringify(rebaseWranglerPaths(merged, rootDir, outDir), null, 2)}\n`,
    );
    const sources = [
      "wrangler.jsonc",
      ...(overridePath ? [path.relative(rootDir, overridePath)] : []),
      ...(hasEnv ? ["env"] : []),
    ];
    console.log(
      `Generated ${path.relative(rootDir, configPath)} from ${sources.join(" + ")}`,
    );
  }

  if (values["config-only"]) {
    return;
  }

  const relConfig = path.relative(rootDir, configPath);
  const hasD1Binding = !merged || Boolean(merged.d1_databases?.length);
  const libsqlUrl =
    envOverrides.LIBSQL_URL?.trim() ||
    envOverrides.FIRN_LIBSQL_URL?.trim() ||
    (typeof merged?.vars?.LIBSQL_URL === "string"
      ? merged.vars.LIBSQL_URL.trim()
      : "");

  if (!values["dry-run"] && !values["skip-migrate"]) {
    if (libsqlUrl) {
      const { applied, storage } = await runDatabaseMigrations({
        libsqlUrl,
        libsqlAuthToken:
          process.env.LIBSQL_AUTH_TOKEN?.trim() ||
          process.env.FIRN_LIBSQL_AUTH_TOKEN?.trim() ||
          undefined,
      });
      if (applied.length === 0) {
        console.log(`Database (${storage}) is already up to date.`);
      } else {
        console.log(
          `Applied ${applied.length} migration(s) to ${storage}: ${applied.join(", ")}`,
        );
      }
    } else if (hasD1Binding) {
      runCommand(
        "pnpm",
        [
          "exec",
          "wrangler",
          "d1",
          "migrations",
          "apply",
          "DB",
          "--remote",
          "-c",
          relConfig,
        ],
        rootDir,
      );
    } else {
      console.log(
        "Skipping D1 migrations: no D1 binding is configured (apply remote libSQL migrations with `firn migrate` if needed).",
      );
    }
  }
  if (!values["migrate-only"]) {
    runCommand(
      "pnpm",
      [
        "exec",
        "wrangler",
        "deploy",
        "-c",
        relConfig,
        ...(values["dry-run"] ? ["--dry-run"] : []),
      ],
      rootDir,
    );
  }
}

if (
  process.argv[1] &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)
) {
  await main();
}
