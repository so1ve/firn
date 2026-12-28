import { timingSafeEqual } from "node:crypto";

import {
  parseRetryAfterMs,
  readBody,
  stripTrailingSlash,
} from "../shared/format.ts";
import {
  base64ToBytes,
  bytesToBase64,
  encodeHex,
  unixNow,
} from "../shared/nix-format.ts";
import type { OciClient } from "../shared/oci.ts";
import { OciHttpError } from "../shared/oci.ts";
import { HttpError } from "./app.ts";
import type {
  LoadedConfig,
  LoadedGitHubApp,
  LoadedOwner,
  OwnerType,
} from "./config.ts";
import { log } from "./log.ts";

const encoder = new TextEncoder();
const decoder = new TextDecoder();
const appSigningKeys = new WeakMap<LoadedGitHubApp, Promise<CryptoKey>>();

const JWKS_CACHE_TTL_MS = 5 * 60_000;
const JWKS_FORCE_REFRESH_COOLDOWN_MS = 30_000;
const JWKS_CACHE_MAX_SIZE = 64;
const TOKEN_EXPIRY_SAFETY_MS = 60_000;
const INSTALLATION_TOKEN_FALLBACK_TTL_MS = 5 * 60_000;
const INSTALLATION_TOKEN_CACHE_MAX_SIZE = 128;
const PULL_TOKEN_FALLBACK_TTL_MS = 4 * 60_000;
const PULL_TOKEN_CACHE_MAX_SIZE = 512;
const PRIVATE_REPOS_MAX_SIZE = 512;
const MAX_GHCR_GET_RETRIES = 2;
const BASE_GHCR_RETRY_DELAY_MS = 250;
const MAX_GHCR_RETRY_DELAY_MS = 5000;
const RETRYABLE_GHCR_STATUSES = new Set([429, 500, 502, 503, 504]);

interface ExpiringEntry {
  expiresAtMs: number;
}

interface CachedJwks extends ExpiringEntry {
  rawKeys: Map<string, JsonWebKey>;
  importedKeys: Map<string, Promise<CryptoKey>>;
}

interface CachedToken extends ExpiringEntry {
  token: string;
}

function createExpiringCache<V extends ExpiringEntry>(maxSize: number) {
  const entries = new Map<string, V>();
  const inFlight = new Map<string, Promise<V>>();

  return {
    get: (key: string): V | undefined => entries.get(key),
    getOrLoad(
      key: string,
      forceRefresh: boolean,
      loader: () => Promise<V>,
    ): Promise<V> {
      if (!forceRefresh) {
        const cached = entries.get(key);
        if (cached && cached.expiresAtMs > Date.now()) {
          return Promise.resolve(cached);
        }
      }
      const existing = inFlight.get(key);
      if (existing) {
        return existing;
      }

      const pending = loader()
        .then((entry) => {
          if (entry.expiresAtMs > Date.now()) {
            entries.delete(key);
            entries.set(key, entry);
            while (entries.size > maxSize) {
              entries.delete(entries.keys().next().value!);
            }
          } else {
            entries.delete(key);
          }

          return entry;
        })
        .finally(() => {
          if (inFlight.get(key) === pending) {
            inFlight.delete(key);
          }
        });
      inFlight.set(key, pending);

      return pending;
    },
  };
}

const jwksCache = createExpiringCache<CachedJwks>(JWKS_CACHE_MAX_SIZE);
const jwksLastForcedRefreshMs = new Map<string, number>();
const installationTokenCache = createExpiringCache<CachedToken>(
  INSTALLATION_TOKEN_CACHE_MAX_SIZE,
);
const pullTokenCache = createExpiringCache<CachedToken>(
  PULL_TOKEN_CACHE_MAX_SIZE,
);
const privateRepos = new Set<string>();
const patTokenIds = new Map<string, number>();
let nextPatTokenId = 1;

function getPatTokenId(token: string): number {
  let id = patTokenIds.get(token);
  if (id === undefined) {
    id = nextPatTokenId;
    nextPatTokenId += 1;
    patTokenIds.set(token, id);
  }

  return id;
}

function rememberPrivateRepo(key: string): void {
  privateRepos.delete(key);
  privateRepos.add(key);
  while (privateRepos.size > PRIVATE_REPOS_MAX_SIZE) {
    privateRepos.delete(privateRepos.values().next().value!);
  }
}

const isFreshCacheEntry = (entry: ExpiringEntry | undefined): boolean =>
  entry !== undefined && entry.expiresAtMs > Date.now();

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

const installationTokenKey = (
  app: LoadedGitHubApp,
  apiUrl: string,
  installationId: number,
): string => `${stripTrailingSlash(apiUrl)}\0${app.appId}\0${installationId}`;

export function hasCachedInstallationToken(
  app: LoadedGitHubApp,
  apiUrl: string,
  installationId: number,
): boolean {
  const cached = installationTokenCache.get(
    installationTokenKey(app, apiUrl, installationId),
  );

  return cached !== undefined && cached.expiresAtMs > Date.now();
}

export interface MintInstallationTokenOptions {
  refresh?: boolean;
  onRequest?: () => void;
}

export interface PullTokenSession {
  run: <T>(
    operation: (pullToken: string) => Promise<T>,
    onOperationError?: (error: unknown) => never,
  ) => Promise<T>;
}

export interface VerifiedOidcIdentity {
  ownerId: number;
  repoName: string;
  ref: string;
  eventName: string;
  prNumber: number | null;
}

export type DeleteOutcome =
  | { kind: "deleted" }
  | { kind: "not_found"; reason: string }
  | { kind: "blocked"; reason: string }
  | { kind: "denied"; message: string };

export interface GhcrPackageVersion {
  id: number;
  name: string;
  updatedAt: number | null;
  tags: string[];
}

export type GhcrPackageClient = ReturnType<typeof openGhcrPackage>;

export const extractBearerToken = (
  header: string | undefined | null,
): string | null =>
  header?.startsWith("Bearer ") ? header.slice(7).trim() || null : null;

const base64UrlEncode = (bytes: Uint8Array): string =>
  bytesToBase64(bytes)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

const base64UrlDecode = (segment: string): Uint8Array =>
  base64ToBytes(
    segment
      .replaceAll("-", "+")
      .replaceAll("_", "/")
      .padEnd(Math.ceil(segment.length / 4) * 4, "="),
  );

function encodeDerLength(len: number): Uint8Array {
  if (len < 0x80) {
    return new Uint8Array([len]);
  }
  const bytes: number[] = [];
  for (let rem = len; rem > 0; rem >>= 8) {
    bytes.unshift(rem & 0xff);
  }

  return new Uint8Array([0x80 | bytes.length, ...bytes]);
}

function concatBytes(...parts: Uint8Array[]): Uint8Array {
  const out = new Uint8Array(parts.reduce((sum, p) => sum + p.length, 0));
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }

  return out;
}

// Wraps a PKCS#1 RSAPrivateKey DER payload in a PKCS#8 PrivateKeyInfo envelope
// so Web Crypto `importKey("pkcs8", ...)` accepts GitHub App PEM keys directly.
function pemToPkcs8Der(pem: string): Uint8Array {
  const trimmed = pem.trim();
  const der = base64ToBytes(
    trimmed.replace(/-----[^-]+-----/g, "").replaceAll(/\s+/g, ""),
  );
  if (!trimmed.includes("BEGIN RSA PRIVATE KEY")) {
    return der;
  }

  const body = concatBytes(
    new Uint8Array([
      0x02, 0x01, 0x00, 0x30, 0x0d, 0x06, 0x09, 0x2a, 0x86, 0x48, 0x86, 0xf7,
      0x0d, 0x01, 0x01, 0x01, 0x05, 0x00, 0x04,
    ]),
    encodeDerLength(der.length),
    der,
  );

  return concatBytes(
    new Uint8Array([0x30]),
    encodeDerLength(body.length),
    body,
  );
}

export async function timingSafeEqualString(
  a: string,
  b: string,
): Promise<boolean> {
  const [hashA, hashB] = await Promise.all([
    crypto.subtle.digest("SHA-256", encoder.encode(a)),
    crypto.subtle.digest("SHA-256", encoder.encode(b)),
  ]);

  return timingSafeEqual(new Uint8Array(hashA), new Uint8Array(hashB));
}

export async function constantTimeTokenMatches(
  tokens: readonly string[],
  candidate: string,
): Promise<boolean> {
  let matched = false;
  for (const token of tokens) {
    if (await timingSafeEqualString(token, candidate)) {
      matched = true;
    }
  }

  return matched;
}

export async function verifyWebhookSignature(
  secret: string,
  headerValue: string,
  body: ArrayBuffer,
): Promise<boolean> {
  if (!headerValue.startsWith("sha256=")) {
    return false;
  }
  const providedHex = headerValue.slice(7).toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(providedHex)) {
    return false;
  }

  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(await crypto.subtle.sign("HMAC", key, body));

  return timingSafeEqualString(encodeHex(mac), providedHex);
}

const fetchJwks = (
  jwksUrl: string,
  forceRefresh: boolean,
): Promise<CachedJwks> =>
  jwksCache.getOrLoad(jwksUrl, forceRefresh, async () => {
    const jwksRes = await fetch(jwksUrl);
    if (!jwksRes.ok) {
      await jwksRes.body?.cancel();

      throw new Error(
        `OIDC JWKS request to ${jwksUrl} failed with status ${jwksRes.status}`,
      );
    }
    const { keys } = await jwksRes.json<{
      keys: (JsonWebKey & { kid?: string })[];
    }>();
    const rawKeys = new Map<string, JsonWebKey>();
    for (const key of keys) {
      if (key.kid) {
        rawKeys.set(key.kid, key);
      }
    }

    return {
      expiresAtMs: Date.now() + JWKS_CACHE_TTL_MS,
      rawKeys,
      importedKeys: new Map(),
    };
  });

async function getOidcVerifyKey(
  jwksUrl: string,
  kid: string,
): Promise<CryptoKey> {
  const fromCache = jwksCache.get(jwksUrl)?.expiresAtMs ?? 0;
  let entry = await fetchJwks(jwksUrl, false);
  const nowMs = Date.now();
  const lastForced = jwksLastForcedRefreshMs.get(jwksUrl) ?? 0;
  if (
    !entry.rawKeys.has(kid) &&
    fromCache > nowMs &&
    nowMs - lastForced >= JWKS_FORCE_REFRESH_COOLDOWN_MS
  ) {
    jwksLastForcedRefreshMs.set(jwksUrl, nowMs);
    if (jwksLastForcedRefreshMs.size > JWKS_CACHE_MAX_SIZE) {
      jwksLastForcedRefreshMs.delete(
        jwksLastForcedRefreshMs.keys().next().value!,
      );
    }
    entry = await fetchJwks(jwksUrl, true);
  }
  const jwk = entry.rawKeys.get(kid);
  if (!jwk) {
    throw new Error(`no OIDC JWK found for kid '${kid}'`);
  }

  let keyPromise = entry.importedKeys.get(kid);
  if (!keyPromise) {
    keyPromise = crypto.subtle
      .importKey(
        "jwk",
        jwk,
        { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
        false,
        ["verify"],
      )
      .catch((error: unknown) => {
        entry.importedKeys.delete(kid);

        throw error;
      });
    entry.importedKeys.set(kid, keyPromise);
  }

  return keyPromise;
}

export async function verifyOidcToken(
  issuer: string,
  audience: string,
  token: string,
): Promise<VerifiedOidcIdentity> {
  const parts = token.split(".");
  if (parts.length !== 3) {
    throw new Error("malformed OIDC JWT");
  }
  const [headerSeg, payloadSeg, sigSeg] = parts as [string, string, string];
  const header = JSON.parse(decoder.decode(base64UrlDecode(headerSeg))) as {
    alg?: string;
    kid?: string;
  };
  if (header.alg !== "RS256" || !header.kid) {
    throw new Error(`unsupported OIDC JWT header (alg=${header.alg ?? ""})`);
  }

  const verifyKey = await getOidcVerifyKey(
    `${issuer}/.well-known/jwks`,
    header.kid,
  );
  const valid = await crypto.subtle.verify(
    "RSASSA-PKCS1-v1_5",
    verifyKey,
    base64UrlDecode(sigSeg),
    encoder.encode(`${headerSeg}.${payloadSeg}`),
  );
  if (!valid) {
    throw new Error("OIDC JWT signature validation failed");
  }

  const claims = JSON.parse(decoder.decode(base64UrlDecode(payloadSeg))) as {
    iss: string;
    aud: string | string[];
    exp: number;
    repository_owner_id: string;
    repository: string;
    ref: string;
    event_name: string;
  };

  if (claims.iss !== issuer) {
    throw new Error(`unexpected OIDC issuer '${claims.iss}'`);
  }
  const audMatches = Array.isArray(claims.aud)
    ? claims.aud.includes(audience)
    : claims.aud === audience;
  if (!audMatches) {
    throw new Error("OIDC JWT audience mismatch");
  }
  const now = unixNow();
  if (
    typeof claims.exp !== "number" ||
    !Number.isFinite(claims.exp) ||
    claims.exp <= now - 60
  ) {
    throw new Error("OIDC JWT has expired");
  }
  const nbf = (claims as { nbf?: unknown }).nbf;
  if (
    nbf !== undefined &&
    (typeof nbf !== "number" || !Number.isFinite(nbf) || nbf > now + 60)
  ) {
    throw new Error("OIDC JWT is not yet valid");
  }

  const ownerId = Number.parseInt(claims.repository_owner_id, 10);
  if (
    !Number.isSafeInteger(ownerId) ||
    ownerId <= 0 ||
    String(ownerId) !== claims.repository_owner_id
  ) {
    throw new Error(
      `invalid repository_owner_id '${claims.repository_owner_id}'`,
    );
  }
  const repoParts = claims.repository.split("/");
  if (repoParts.length !== 2 || !repoParts[0] || !repoParts[1]) {
    throw new Error(`invalid OIDC repository claim '${claims.repository}'`);
  }
  const prMatch = /^refs\/pull\/(\d+)\/merge$/.exec(claims.ref);
  let prNumber: number | null = null;
  if (prMatch?.[1]) {
    const parsed = Number.parseInt(prMatch[1], 10);
    if (
      !Number.isSafeInteger(parsed) ||
      parsed <= 0 ||
      String(parsed) !== prMatch[1]
    ) {
      throw new Error(`invalid pull request ref '${claims.ref}'`);
    }
    prNumber = parsed;
  }

  return {
    ownerId,
    repoName: repoParts[1],
    ref: claims.ref,
    eventName: claims.event_name,
    prNumber,
  };
}

const isDownloadThresholdRejection = (status: number, body: string): boolean =>
  (status === 400 || status === 403 || status === 422) &&
  /5,?000|cannot delete.*public package/i.test(body);

const githubApiRequest = (
  method: string,
  url: string,
  bearer: string,
): Promise<Response> =>
  fetch(url, {
    method,
    headers: {
      "Authorization": `Bearer ${bearer}`,
      "Accept": "application/vnd.github+json",
      "X-GitHub-Api-Version": "2022-11-28",
      "User-Agent": "firn",
    },
  });

function getAppSigningKey(app: LoadedGitHubApp): Promise<CryptoKey> {
  let key = appSigningKeys.get(app);
  if (!key) {
    key = crypto.subtle.importKey(
      "pkcs8",
      pemToPkcs8Der(app.privateKeyPem),
      { name: "RSASSA-PKCS1-v1_5", hash: "SHA-256" },
      false,
      ["sign"],
    );
    appSigningKeys.set(app, key);
  }

  return key;
}

function computePullTokenExpiryMs(token: string, nowMs: number): number {
  const parts = token.split(".");
  if (parts.length === 3) {
    try {
      const payload = JSON.parse(decoder.decode(base64UrlDecode(parts[1]))) as {
        exp?: unknown;
      };
      if (typeof payload.exp === "number" && Number.isFinite(payload.exp)) {
        return payload.exp * 1000 - TOKEN_EXPIRY_SAFETY_MS;
      }
    } catch {
      // Opaque or non-JSON token; use fallback TTL
    }
  }

  return nowMs + PULL_TOKEN_FALLBACK_TTL_MS;
}

export async function mintInstallationToken(
  app: LoadedGitHubApp,
  apiUrl: string,
  installationId: number,
  options: MintInstallationTokenOptions = {},
): Promise<string> {
  const key = installationTokenKey(app, apiUrl, installationId);
  const entry = await installationTokenCache.getOrLoad(
    key,
    Boolean(options.refresh),
    async () => {
      const now = unixNow();
      const signingInput = [
        { alg: "RS256", typ: "JWT" },
        { iat: now - 60, exp: now + 540, iss: String(app.appId) },
      ]
        .map((part) => base64UrlEncode(encoder.encode(JSON.stringify(part))))
        .join(".");
      const sig = new Uint8Array(
        await crypto.subtle.sign(
          "RSASSA-PKCS1-v1_5",
          await getAppSigningKey(app),
          encoder.encode(signingInput),
        ),
      );

      const url = `${stripTrailingSlash(apiUrl)}/app/installations/${installationId}/access_tokens`;
      options.onRequest?.();
      const response = await githubApiRequest(
        "POST",
        url,
        `${signingInput}.${base64UrlEncode(sig)}`,
      );
      if (!response.ok) {
        throw new Error(
          `GitHub installation token request for installation ${installationId} failed (${response.status}): ${await readBody(response)}`,
        );
      }

      const data = await response.json<{
        token: string;
        expires_at?: string;
      }>();
      const nowMs = Date.now();
      const parsedExpiryMs = Date.parse(data.expires_at ?? "");
      const expiresAtMs = Number.isFinite(parsedExpiryMs)
        ? parsedExpiryMs - TOKEN_EXPIRY_SAFETY_MS
        : nowMs + INSTALLATION_TOKEN_FALLBACK_TTL_MS;

      return { token: data.token, expiresAtMs };
    },
  );

  return entry.token;
}

export async function exchangeInstallationGhcrToken(
  config: LoadedConfig,
  owner: LoadedOwner,
  oci: OciClient,
  repository: string,
  scopeAction: "pull" | "pull,push",
  options: { refresh?: boolean } = {},
): Promise<string> {
  if (!config.githubApp) {
    throw new HttpError(
      503,
      "GitHub App is not configured for GHCR token exchange",
    );
  }
  if (owner.githubInstallationId === null) {
    throw new HttpError(
      503,
      `owner '${owner.name}' has no github_installation_id configured`,
    );
  }

  const installToken = await mintInstallationToken(
    config.githubApp,
    config.githubApiUrl,
    owner.githubInstallationId,
    { refresh: options.refresh },
  );

  return oci.exchangeToken(repository, scopeAction, [
    "x-access-token",
    installToken,
  ]);
}

async function fetchCachedPullToken(
  key: string,
  forceRefresh: boolean,
  fetcher: () => Promise<string>,
): Promise<string> {
  const entry = await pullTokenCache.getOrLoad(key, forceRefresh, async () => {
    const token = await fetcher();

    return {
      token,
      expiresAtMs: computePullTokenExpiryMs(token, Date.now()),
    };
  });

  return entry.token;
}

type PullTokenMode = "anonymous" | "installation" | "pat";

interface PullToken {
  token: string;
  mode: PullTokenMode;
  cached: boolean;
}

interface PullTokenProvider {
  mode: PullTokenMode;
  key: string;
  get: () => Promise<PullToken>;
  getRefreshed: () => Promise<PullToken>;
}

const isOciAuthStatus = (status: number): boolean =>
  status === 401 || status === 403;

// GHCR returns 200 for anonymous /token requests on private packages and then
// hides them behind 404 MANIFEST_UNKNOWN/NAME_UNKNOWN (or 401/403) on /v2/*.
// Unlinked private org packages also return 404 to GitHub App installation
// tokens, so callers escalate through anonymous -> installation -> PAT.
const isOciPrivateFallbackStatus = (status: number): boolean =>
  isOciAuthStatus(status) || status === 404;

function failOperation(
  error: unknown,
  onOperationError?: (error: unknown) => never,
): never {
  if (onOperationError) {
    onOperationError(error);
  }

  throw error;
}

function makePullTokenProvider(
  mode: PullTokenMode,
  key: string,
  fetcher: (forceRefresh: boolean) => Promise<string>,
): PullTokenProvider {
  let initial: Promise<PullToken> | null = null;
  let refreshed: Promise<PullToken> | null = null;

  function load(forceRefresh: boolean): Promise<PullToken> {
    const cached = !forceRefresh && isFreshCacheEntry(pullTokenCache.get(key));

    return fetchCachedPullToken(key, forceRefresh, () =>
      fetcher(forceRefresh),
    ).then((token) => ({ token, mode, cached }));
  }

  return {
    mode,
    key,
    get() {
      initial ??= load(false);

      return initial;
    },
    getRefreshed() {
      refreshed ??= load(true);

      return refreshed;
    },
  };
}

export function createPullTokenSession(
  config: LoadedConfig,
  owner: LoadedOwner | undefined,
  oci: OciClient,
  repository: string,
): PullTokenSession {
  const prefix = `${stripTrailingSlash(config.registryUrl)}\0${repository}`;
  const providers: PullTokenProvider[] = [
    makePullTokenProvider("anonymous", `${prefix}\0anon`, () =>
      oci.exchangeToken(repository, "pull"),
    ),
  ];

  if (owner && config.githubApp && owner.githubInstallationId !== null) {
    const installKey = `${prefix}\0install:${config.githubApp.appId}:${owner.githubInstallationId}:${stripTrailingSlash(config.githubApiUrl)}`;
    providers.push(
      makePullTokenProvider("installation", installKey, (forceRefresh) =>
        exchangeInstallationGhcrToken(config, owner, oci, repository, "pull", {
          refresh: forceRefresh,
        }),
      ),
    );
  }

  if (config.githubPackagesToken) {
    const pat = config.githubPackagesToken;
    const patKey = `${prefix}\0pat:${getPatTokenId(pat)}`;
    providers.push(
      makePullTokenProvider("pat", patKey, () =>
        oci.exchangeToken(repository, "pull", ["x-access-token", pat]),
      ),
    );
  }

  // Start at the highest-privilege mode previously confirmed for this repo.
  let startIndex = 0;
  for (let i = providers.length - 1; i >= 1; i -= 1) {
    if (privateRepos.has(providers[i].key)) {
      startIndex = i;

      break;
    }
  }

  return {
    async run<T>(
      operation: (pullToken: string) => Promise<T>,
      onOperationError?: (error: unknown) => never,
    ): Promise<T> {
      for (let i = startIndex; i < providers.length; i += 1) {
        const provider = providers[i];
        const hasNext = i + 1 < providers.length;

        let token: PullToken;
        try {
          token = await provider.get();
        } catch (tokenError) {
          if (
            hasNext &&
            tokenError instanceof OciHttpError &&
            isOciAuthStatus(tokenError.status)
          ) {
            continue;
          }
          failOperation(tokenError, onOperationError);
        }

        try {
          const result = await operation(token.token);
          if (provider.mode !== "anonymous") {
            rememberPrivateRepo(provider.key);
          }

          return result;
        } catch (error) {
          if (!(error instanceof OciHttpError)) {
            failOperation(error, onOperationError);
          }

          // Refresh a cached (or installation) token on 401/403 before
          // escalating so an expired token does not needlessly fall back.
          const shouldRefresh =
            isOciAuthStatus(error.status) &&
            (token.cached ||
              provider.mode === "installation" ||
              (provider.mode === "anonymous" && !hasNext));

          if (shouldRefresh) {
            let fresh: PullToken;
            try {
              fresh = await provider.getRefreshed();
            } catch (refreshError) {
              if (
                hasNext &&
                refreshError instanceof OciHttpError &&
                isOciAuthStatus(refreshError.status)
              ) {
                continue;
              }
              failOperation(refreshError, onOperationError);
            }

            try {
              const result = await operation(fresh.token);
              if (provider.mode !== "anonymous") {
                rememberPrivateRepo(provider.key);
              }

              return result;
            } catch (retryError) {
              if (
                hasNext &&
                retryError instanceof OciHttpError &&
                isOciPrivateFallbackStatus(retryError.status)
              ) {
                continue;
              }
              failOperation(retryError, onOperationError);
            }
          }

          if (hasNext && isOciPrivateFallbackStatus(error.status)) {
            continue;
          }

          failOperation(error, onOperationError);
        }
      }

      throw new Error("unreachable: pull token provider list is empty");
    },
  };
}

function classifyDeleteError(
  status: number,
  body: string,
  targetLabel: string,
): DeleteOutcome {
  if (status === 404) {
    return { kind: "not_found", reason: body };
  }
  if (isDownloadThresholdRejection(status, body)) {
    return { kind: "blocked", reason: body };
  }
  if (status === 401 || status === 403 || status === 429) {
    return {
      kind: "denied",
      message: `failed to delete ${targetLabel} (${status}): ${body}`,
    };
  }

  throw new Error(`failed to delete ${targetLabel} (${status}): ${body}`);
}

function parseGhcrRetryDelayMs(response: Response, attempt: number): number {
  const retryAfterMs = parseRetryAfterMs(
    response.headers.get("retry-after"),
    MAX_GHCR_RETRY_DELAY_MS,
  );
  if (retryAfterMs !== null) {
    return retryAfterMs;
  }

  const reset = response.headers.get("x-ratelimit-reset")?.trim();
  if (reset) {
    const resetSec = Number(reset);
    if (Number.isFinite(resetSec)) {
      const delayMs = resetSec * 1000 - Date.now();
      if (delayMs > 0) {
        return Math.min(Math.ceil(delayMs), MAX_GHCR_RETRY_DELAY_MS);
      }
    }
  }

  return Math.min(
    BASE_GHCR_RETRY_DELAY_MS * 2 ** attempt,
    MAX_GHCR_RETRY_DELAY_MS,
  );
}

async function githubGetWithRetry(
  url: string,
  token: string,
  notifyRequest: (() => void) | undefined,
  canRetry: () => boolean,
): Promise<{ response: Response; body: string | null }> {
  for (let attempt = 0; ; attempt += 1) {
    notifyRequest?.();
    const response = await githubApiRequest("GET", url, token);
    if (response.ok || response.status === 404) {
      return { response, body: null };
    }

    let body: string | null = null;
    let retryable = RETRYABLE_GHCR_STATUSES.has(response.status);
    if (response.status === 403) {
      if (response.headers.get("x-ratelimit-remaining") === "0") {
        retryable = true;
      } else {
        body = await readBody(response);
        retryable = /rate limit/i.test(body);
      }
    }

    if (!retryable || attempt >= MAX_GHCR_GET_RETRIES || !canRetry()) {
      return { response, body };
    }

    if (body === null) {
      await response.body?.cancel();
    }
    await sleep(parseGhcrRetryDelayMs(response, attempt));
  }
}

export function openGhcrPackage(
  apiUrl: string,
  owner: string,
  ownerType: OwnerType,
  token: string,
  pkg: string,
  onRequest?: () => void,
  canRetry: () => boolean = () => true,
) {
  const packageUrl = `${stripTrailingSlash(apiUrl)}/${ownerType === "org" ? "orgs" : "users"}/${owner}/packages/container/${encodeURIComponent(pkg)}`;

  async function fetchPage(page: number, listOnRequest?: () => void) {
    const url = `${packageUrl}/versions?per_page=100&page=${page}`;
    const { response, body } = await githubGetWithRetry(
      url,
      token,
      listOnRequest ?? onRequest,
      canRetry,
    );
    if (response.status === 404) {
      await response.body?.cancel();

      return { versions: [], notFound: true };
    }
    if (!response.ok) {
      throw new Error(
        `failed to list GHCR versions at ${url} (${response.status}): ${body ?? (await readBody(response))}`,
      );
    }

    const items = await response.json<
      {
        id: number;
        name: string;
        created_at?: string;
        updated_at?: string;
        metadata?: { container?: { tags?: string[] } };
      }[]
    >();

    return {
      notFound: false,
      versions: items.map((item) => {
        const parsedMs = Date.parse(item.updated_at ?? item.created_at ?? "");

        return {
          id: item.id,
          name: item.name,
          updatedAt: Number.isFinite(parsedMs)
            ? Math.floor(parsedMs / 1000)
            : null,
          tags: item.metadata?.container?.tags ?? [],
        };
      }),
    };
  }

  return {
    listPage: (page: number) => fetchPage(page),

    async listVersions(
      maxPages: number,
      targetDigests?: ReadonlySet<string>,
      listOnRequest?: () => void,
      startPage = 1,
    ) {
      const versions = new Map<string, number>();
      const remaining = targetDigests ? new Set(targetDigests) : null;
      if (remaining?.size === 0) {
        return {
          versions,
          requestsUsed: 0,
          complete: false,
          nextOffset: (startPage - 1) * 100,
        };
      }
      let requestsUsed = 0;
      const endPage = startPage + maxPages - 1;

      for (let page = startPage; page <= endPage; page++) {
        requestsUsed += 1;
        const result = await fetchPage(page, listOnRequest);
        if (result.notFound) {
          return { versions, requestsUsed, complete: true, nextOffset: 0 };
        }
        for (const item of result.versions) {
          versions.set(item.name, item.id);
          remaining?.delete(item.name);
        }
        if (result.versions.length < 100) {
          return { versions, requestsUsed, complete: true, nextOffset: 0 };
        }
        if (remaining?.size === 0) {
          return {
            versions,
            requestsUsed,
            complete: false,
            nextOffset: page * 100,
          };
        }
      }

      return {
        versions,
        requestsUsed,
        complete: false,
        nextOffset: endPage * 100,
      };
    },

    async exists(versionId: number): Promise<boolean> {
      const { response, body } = await githubGetWithRetry(
        `${packageUrl}/versions/${versionId}`,
        token,
        onRequest,
        canRetry,
      );
      if (response.status === 404) {
        await response.body?.cancel();

        return false;
      }
      if (response.ok) {
        await response.body?.cancel();

        return true;
      }

      throw new Error(
        `failed to check GHCR version ${versionId} for ${owner}/${pkg} (${response.status}): ${body ?? (await readBody(response))}`,
      );
    },

    async deleteVersion(
      versionId: number,
      manifestDigest: string,
    ): Promise<{ outcome: DeleteOutcome; requestsUsed: number }> {
      onRequest?.();
      const first = await githubApiRequest(
        "DELETE",
        `${packageUrl}/versions/${versionId}`,
        token,
      );
      if (first.ok) {
        await first.body?.cancel();

        return { outcome: { kind: "deleted" }, requestsUsed: 1 };
      }

      const firstBody = await readBody(first);
      if (
        first.status !== 400 ||
        !firstBody.toLowerCase().includes("last version")
      ) {
        return {
          outcome: classifyDeleteError(
            first.status,
            firstBody,
            `GHCR version ${versionId} (${manifestDigest}) for ${owner}/${pkg}`,
          ),
          requestsUsed: 1,
        };
      }

      log.info(
        "last GHCR version cannot be deleted individually; deleting empty package",
        { owner, package: pkg, manifest: manifestDigest },
      );

      onRequest?.();
      const pkgDelete = await githubApiRequest("DELETE", packageUrl, token);
      if (pkgDelete.ok) {
        await pkgDelete.body?.cancel();

        return { outcome: { kind: "deleted" }, requestsUsed: 2 };
      }

      return {
        outcome: classifyDeleteError(
          pkgDelete.status,
          await readBody(pkgDelete),
          `GHCR package ${packageUrl}`,
        ),
        requestsUsed: 2,
      };
    },
  };
}
