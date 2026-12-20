import { stripTrailingSlash } from "../shared/format.ts";
import { SigningKeyPair } from "../shared/nix-format.ts";
import { TOUCH_THROTTLE_SECONDS } from "./db.ts";

const DEFAULT_MAIN_NARINFO_MAX_AGE = 3600;

export type OwnerType = "user" | "org";

export interface RawOwnerConfig {
  name: string;
  owner_type?: OwnerType;
  github_owner_id: number;
  github_installation_id?: number | null;
  package_template?: string;
  repo_packages?: Record<string, string>;
  manual_push_package?: string;
  main_refs?: string[];
  allowed_repos?: string[];
}

export interface LoadedOwner {
  name: string;
  ownerType: OwnerType;
  githubOwnerId: number;
  githubInstallationId: number | null;
  packageTemplate: string;
  repoPackages: Map<string, string>;
  manualPushPackage: string;
  mainRefs: string[];
  allowedRepos: Set<string>;
  manualTokens: string[];
}

export interface LoadedGitHubApp {
  appId: number;
  privateKeyPem: string;
}

export interface LoadedConfig {
  publicBaseUrl: string;
  registryUrl: string;
  githubApiUrl: string;
  oidcIssuer: string;
  mainKey: SigningKeyPair;
  prKey: SigningKeyPair;
  githubApp: LoadedGitHubApp | null;
  githubPackagesToken: string | null;
  webhookSecret: string | null;
  gc: {
    prTtlDays: number;
    mainLruDays: number;
    maxSubrequests: number;
  };
  cache: {
    mainNarinfoMaxAge: number;
    touchThrottleSeconds: number;
  };
  adminToken: string | null;
  ownersByName: Map<string, LoadedOwner>;
  ownersByGithubId: Map<number, LoadedOwner>;
}

const CONFIG_ENV_KEYS = [
  "PUBLIC_BASE_URL",
  "OWNERS_JSON",
  "GC_PR_TTL_DAYS",
  "GC_MAIN_LRU_DAYS",
  "GC_MAX_SUBREQUESTS",
  "TOUCH_THROTTLE_SECONDS",
  "MAIN_NARINFO_MAX_AGE",
  "GITHUB_APP_ID",
  "MAIN_SIGNING_KEY",
  "PR_SIGNING_KEY",
  "GITHUB_APP_PRIVATE_KEY",
  "GITHUB_PACKAGES_TOKEN",
  "GITHUB_WEBHOOK_SECRET",
  "MANUAL_TOKENS_JSON",
  "ADMIN_TOKEN",
  "GHCR_REGISTRY_URL",
  "GITHUB_API_URL",
  "GITHUB_OIDC_ISSUER",
] as const;

export type ServerRuntimeEnv = Partial<
  Record<(typeof CONFIG_ENV_KEYS)[number], string>
>;

export interface LoadConfigOptions {
  defaultMaxGcSubrequests?: number;
}

const OWNER_NAME_RE = /^[\w-]+$/;
const GHCR_PACKAGE_RE =
  /^[a-z0-9]+(?:[._-][a-z0-9]+)*(?:\/[a-z0-9]+(?:[._-][a-z0-9]+)*)*$/;
const isPositiveSafeInt = (value: unknown): value is number =>
  Number.isSafeInteger(value) && (value as number) > 0;

function parseIntAtLeast(raw: string, min: 0 | 1): number {
  const trimmed = raw.trim();
  const value = /^\d+$/.test(trimmed) ? Number(trimmed) : Number.NaN;
  if (!Number.isSafeInteger(value) || value < min) {
    throw new Error(
      `expected ${min === 0 ? "non-negative" : "positive"} integer, got '${raw}'`,
    );
  }

  return value;
}

const parseOptionalInt = (
  raw: string | undefined,
  fallback: number,
  min: 0 | 1,
): number => (raw?.trim() ? parseIntAtLeast(raw, min) : fallback);

function parseRepoPackages(
  ownerName: string,
  raw: Record<string, string> | undefined,
  allowedRepos: ReadonlySet<string>,
): Map<string, string> {
  const result = new Map<string, string>();
  if (raw === undefined) {
    return result;
  }
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new TypeError(
      `repo_packages for owner '${ownerName}' must be an object`,
    );
  }

  for (const [repo, pkg] of Object.entries(raw)) {
    const repoName = repo.trim();
    if (!repoName) {
      throw new Error(
        `repo_packages for owner '${ownerName}' contains an empty repository name`,
      );
    }
    if (allowedRepos.size > 0 && !allowedRepos.has(repoName)) {
      throw new Error(
        `repo_packages['${repoName}'] for owner '${ownerName}' is not listed in allowed_repos`,
      );
    }
    if (typeof pkg !== "string") {
      throw new TypeError(
        `repo_packages['${repoName}'] for owner '${ownerName}' must be a string`,
      );
    }
    const normalized = pkg.trim().toLowerCase();
    if (!GHCR_PACKAGE_RE.test(normalized)) {
      throw new Error(
        `invalid GHCR package name '${pkg}' in repo_packages['${repoName}'] for owner '${ownerName}'`,
      );
    }
    result.set(repoName, normalized);
  }

  return result;
}

function parseManualTokens(raw: string | undefined): Map<string, string[]> {
  const result = new Map<string, string[]>();
  const trimmed = raw?.trim();
  if (!trimmed) {
    return result;
  }
  const parsed: unknown = JSON.parse(trimmed);
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new TypeError("MANUAL_TOKENS_JSON must be an object");
  }
  for (const [owner, tokens] of Object.entries(parsed)) {
    if (!Array.isArray(tokens)) {
      throw new TypeError(`MANUAL_TOKENS_JSON['${owner}'] must be an array`);
    }
    const normalized: string[] = [];
    for (const item of tokens) {
      if (typeof item !== "string") {
        throw new TypeError(
          `MANUAL_TOKENS_JSON['${owner}'] entries must be strings`,
        );
      }
      const token = item.trim();
      if (token) {
        normalized.push(token);
      }
    }
    result.set(owner, normalized);
  }

  return result;
}

export const ghcrPackageForRepo = (owner: LoadedOwner, repo: string): string =>
  owner.repoPackages.get(repo) ??
  owner.packageTemplate.replaceAll("{repo}", repo).toLowerCase();

export const ghcrRepository = (ownerName: string, pkg: string): string =>
  `${ownerName.toLowerCase()}/${pkg.toLowerCase()}`;

export const isRepoAllowed = (owner: LoadedOwner, repo: string): boolean =>
  owner.allowedRepos.size === 0 || owner.allowedRepos.has(repo);

export const isMainRef = (owner: LoadedOwner, refName: string): boolean =>
  owner.mainRefs.includes(refName);

let cachedConfig: {
  values: (string | number | undefined)[];
  promise: Promise<LoadedConfig>;
} | null = null;

async function buildConfig(
  env: ServerRuntimeEnv,
  defaultMaxGcSubrequests: number,
): Promise<LoadedConfig> {
  const publicBaseUrl = stripTrailingSlash(env.PUBLIC_BASE_URL ?? "");
  if (!publicBaseUrl) {
    throw new Error("PUBLIC_BASE_URL must not be empty");
  }
  if (!env.MAIN_SIGNING_KEY?.trim()) {
    throw new Error("MAIN_SIGNING_KEY secret is required");
  }
  if (!env.PR_SIGNING_KEY?.trim()) {
    throw new Error("PR_SIGNING_KEY secret is required");
  }

  const [mainKey, prKey] = await Promise.all([
    SigningKeyPair.parseSecret(env.MAIN_SIGNING_KEY),
    SigningKeyPair.parseSecret(env.PR_SIGNING_KEY),
  ]);
  const keyMaterial = (pub: string): string => pub.slice(pub.indexOf(":") + 1);
  if (
    keyMaterial(mainKey.publicString()) === keyMaterial(prKey.publicString())
  ) {
    throw new Error(
      "MAIN_SIGNING_KEY and PR_SIGNING_KEY must use distinct signing keys",
    );
  }

  const rawOwners = JSON.parse(
    env.OWNERS_JSON?.trim() || "[]",
  ) as RawOwnerConfig[];
  if (!Array.isArray(rawOwners) || rawOwners.length === 0) {
    throw new Error("OWNERS_JSON must define at least one owner entry");
  }

  const manualTokensByOwner = parseManualTokens(env.MANUAL_TOKENS_JSON);
  const ownersByName = new Map<string, LoadedOwner>();
  const ownersByGithubId = new Map<number, LoadedOwner>();

  for (const raw of rawOwners) {
    if (!raw.name || !OWNER_NAME_RE.test(raw.name)) {
      throw new Error(
        `invalid owner name '${raw.name}': only ASCII alphanumerics, '-', and '_' are allowed`,
      );
    }
    const ownerType = raw.owner_type ?? "user";
    if (ownerType !== "user" && ownerType !== "org") {
      throw new Error(
        `invalid owner_type '${String(ownerType)}' for owner '${raw.name}'`,
      );
    }
    if (!isPositiveSafeInt(raw.github_owner_id)) {
      throw new Error(
        `invalid github_owner_id '${String(raw.github_owner_id)}' for owner '${raw.name}'`,
      );
    }
    if (
      raw.github_installation_id !== undefined &&
      raw.github_installation_id !== null &&
      !isPositiveSafeInt(raw.github_installation_id)
    ) {
      throw new Error(
        `invalid github_installation_id '${String(raw.github_installation_id)}' for owner '${raw.name}'`,
      );
    }
    if (ownersByName.has(raw.name)) {
      throw new Error(`duplicate owner name '${raw.name}'`);
    }
    if (ownersByGithubId.has(raw.github_owner_id)) {
      throw new Error(`duplicate github_owner_id ${raw.github_owner_id}`);
    }

    const packageTemplate = raw.package_template ?? "{repo}-cache";
    if (
      !GHCR_PACKAGE_RE.test(
        packageTemplate.replaceAll("{repo}", "repo").toLowerCase(),
      )
    ) {
      throw new Error(
        `invalid package_template '${packageTemplate}' for owner '${raw.name}'`,
      );
    }
    const manualPushPackage = (
      raw.manual_push_package ?? "manual-cache"
    ).toLowerCase();
    if (!GHCR_PACKAGE_RE.test(manualPushPackage)) {
      throw new Error(
        `invalid manual_push_package '${manualPushPackage}' for owner '${raw.name}'`,
      );
    }

    const allowedRepos = new Set(raw.allowed_repos);
    const loaded: LoadedOwner = {
      name: raw.name,
      ownerType,
      githubOwnerId: raw.github_owner_id,
      githubInstallationId: raw.github_installation_id ?? null,
      packageTemplate,
      repoPackages: parseRepoPackages(
        raw.name,
        raw.repo_packages,
        allowedRepos,
      ),
      manualPushPackage,
      mainRefs: raw.main_refs ?? ["refs/heads/main"],
      allowedRepos,
      manualTokens: manualTokensByOwner.get(raw.name) ?? [],
    };
    ownersByName.set(loaded.name, loaded);
    ownersByGithubId.set(loaded.githubOwnerId, loaded);
  }

  const appIdRaw = env.GITHUB_APP_ID?.trim();
  const privateKeyPem = env.GITHUB_APP_PRIVATE_KEY?.trim();

  return {
    publicBaseUrl,
    registryUrl: stripTrailingSlash(
      env.GHCR_REGISTRY_URL?.trim() || "https://ghcr.io",
    ),
    githubApiUrl: stripTrailingSlash(
      env.GITHUB_API_URL?.trim() || "https://api.github.com",
    ),
    oidcIssuer: stripTrailingSlash(
      env.GITHUB_OIDC_ISSUER?.trim() ||
        "https://token.actions.githubusercontent.com",
    ),
    mainKey,
    prKey,
    githubApp:
      appIdRaw && privateKeyPem
        ? { appId: parseIntAtLeast(appIdRaw, 1), privateKeyPem }
        : null,
    githubPackagesToken: env.GITHUB_PACKAGES_TOKEN?.trim() || null,
    webhookSecret: env.GITHUB_WEBHOOK_SECRET?.trim() || null,
    gc: {
      prTtlDays: parseOptionalInt(env.GC_PR_TTL_DAYS, 3, 1),
      mainLruDays: parseOptionalInt(env.GC_MAIN_LRU_DAYS, 15, 1),
      maxSubrequests: parseOptionalInt(
        env.GC_MAX_SUBREQUESTS,
        defaultMaxGcSubrequests,
        1,
      ),
    },
    cache: {
      mainNarinfoMaxAge: parseOptionalInt(
        env.MAIN_NARINFO_MAX_AGE,
        DEFAULT_MAIN_NARINFO_MAX_AGE,
        0,
      ),
      touchThrottleSeconds: parseOptionalInt(
        env.TOUCH_THROTTLE_SECONDS,
        TOUCH_THROTTLE_SECONDS,
        0,
      ),
    },
    adminToken: env.ADMIN_TOKEN?.trim() || null,
    ownersByName,
    ownersByGithubId,
  };
}

function cachedConfigMatches(
  values: readonly (string | number | undefined)[],
  defaultMax: number,
  env: ServerRuntimeEnv,
): boolean {
  if (values[0] !== defaultMax) {
    return false;
  }
  for (const [i, CONFIG_ENV_KEY] of CONFIG_ENV_KEYS.entries()) {
    if (values[i + 1] !== env[CONFIG_ENV_KEY]) {
      return false;
    }
  }

  return true;
}

export function loadConfig(
  env: ServerRuntimeEnv,
  options: LoadConfigOptions = {},
): Promise<LoadedConfig> {
  const defaultMax = options.defaultMaxGcSubrequests ?? 40;
  if (
    cachedConfig &&
    cachedConfigMatches(cachedConfig.values, defaultMax, env)
  ) {
    return cachedConfig.promise;
  }
  const values: (string | number | undefined)[] = [
    defaultMax,
    ...CONFIG_ENV_KEYS.map((name) => env[name]),
  ];
  const promise = buildConfig(env, defaultMax).catch((error: unknown) => {
    if (cachedConfig?.promise === promise) {
      cachedConfig = null;
    }

    throw error;
  });
  cachedConfig = { values, promise };

  return promise;
}
