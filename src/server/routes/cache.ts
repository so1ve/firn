import type { Context } from "hono";

import {
  MAIN_SCOPE,
  errorMessage,
  parsePrScope,
  prScope,
} from "../../shared/format.ts";
import {
  CACHE_PRIORITY,
  renderNarInfo,
  renderNixCacheInfo,
  unixNow,
  validateSha256Hex,
  validateStoreHash,
} from "../../shared/nix-format.ts";
import { OciClient, OciHttpError } from "../../shared/oci.ts";
import type { PublicKeysResponse } from "../../shared/protocol.ts";
import type { AppBindings, EdgeCache } from "../app.ts";
import { isDatabaseOverloadedError, parsePrParams } from "../app.ts";
import { ghcrRepository } from "../config.ts";
import {
  getBlobForDownload,
  getNarInfo,
  touchAccessedThrottled,
} from "../db.ts";
import { acquirePullToken } from "../github.ts";
import { log } from "../log.ts";

const CACHE_INFO_MAX_AGE = 3600;
const PR_NARINFO_MAX_AGE = 300;
const MAX_EDGE_CACHE_PURGES = 32;
const accessMetaHeader = "x-firn-access";

const textResponse = (body: string, contentType: string, maxAge: number) =>
  new Response(body, {
    status: 200,
    headers: {
      "Content-Type": contentType,
      "Cache-Control": `public, max-age=${maxAge}`,
    },
  });

function narInfoPathname(scope: string, storeHash: string): string | null {
  if (scope === MAIN_SCOPE) {
    return `/${storeHash}.narinfo`;
  }
  const pr = parsePrScope(scope);
  if (!pr) {
    return null;
  }

  return `/pr/${pr.owner}/${pr.repo}/${pr.number}/${storeHash}.narinfo`;
}

export function narInfoCacheKey(
  baseUrl: string,
  scope: string,
  storeHash: string,
): Request {
  const pathname = narInfoPathname(scope, storeHash);
  if (!pathname) {
    throw new Error(`invalid narinfo cache scope '${scope}'`);
  }

  return new Request(`${new URL(baseUrl).origin}${pathname}`, {
    method: "GET",
  });
}

export function invalidateNarInfoKeys(
  edgeCache: EdgeCache | undefined,
  baseUrl: string,
  entries: readonly { scope: string; storeHash: string }[],
  maxPurges: number = MAX_EDGE_CACHE_PURGES,
): Promise<void> | null {
  if (!edgeCache?.delete || entries.length === 0 || maxPurges <= 0) {
    return null;
  }
  const deleteEntry = edgeCache.delete.bind(edgeCache);
  const origin = new URL(baseUrl).origin;
  const seen = new Set<string>();
  const tasks: Promise<void>[] = [];
  for (const { scope, storeHash } of entries) {
    if (tasks.length >= maxPurges) {
      break;
    }
    const pathname = narInfoPathname(scope, storeHash);
    if (!pathname) {
      continue;
    }
    const dedupeKey = `${scope}\0${storeHash}`;
    if (seen.has(dedupeKey)) {
      continue;
    }
    seen.add(dedupeKey);
    tasks.push(
      deleteEntry(new Request(`${origin}${pathname}`, { method: "GET" })).then(
        () => {},
        (error: unknown) => {
          log.warn("failed to invalidate narinfo edge cache", {
            hash: storeHash,
            scope,
            error: errorMessage(error),
          });
        },
      ),
    );
  }

  return tasks.length > 0 ? Promise.all(tasks).then(() => {}) : null;
}

export function invalidateNarInfoCache(
  c: Context<AppBindings>,
  entries: readonly { scope: string; storeHash: string }[],
): void {
  const pending = invalidateNarInfoKeys(
    c.get("edgeCache"),
    c.get("config").publicBaseUrl,
    entries,
  );
  if (pending) {
    c.get("waitUntil")(pending);
  }
}

function parseAccessMeta(
  header: string,
): { storePathId: number; lastAccessedAt: number; expiresAt: number } | null {
  const match = /^(\d+):(\d+):(\d+)$/.exec(header);
  if (!match) {
    return null;
  }
  const storePathId = Number(match[1]);
  const lastAccessedAt = Number(match[2]);
  const expiresAt = Number(match[3]);
  if (
    !Number.isSafeInteger(storePathId) ||
    !Number.isSafeInteger(lastAccessedAt) ||
    !Number.isSafeInteger(expiresAt)
  ) {
    return null;
  }

  return { storePathId, lastAccessedAt, expiresAt };
}

function withAccessMeta(
  response: Response,
  storePathId: number,
  lastAccessedAt: number,
  expiresAt: number,
  maxAge?: number,
): Response {
  const headers = new Headers(response.headers);
  headers.set(
    accessMetaHeader,
    `${storePathId}:${lastAccessedAt}:${expiresAt}`,
  );
  if (maxAge !== undefined) {
    headers.delete("Age");
    headers.delete("Date");
    headers.delete("CF-Cache-Status");
    headers.set("Cache-Control", `public, max-age=${maxAge}`);
  }

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

function stripInternalCacheHeaders(response: Response): Response {
  const headers = new Headers(response.headers);
  headers.delete(accessMetaHeader);

  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers,
  });
}

const shouldTouchAccess = (
  now: number,
  lastAccessedAt: number,
  touchThrottleSeconds: number,
): boolean =>
  now > lastAccessedAt && now - lastAccessedAt > touchThrottleSeconds;

const touchAccess = (
  c: Context<AppBindings>,
  storePathId: number,
  now: number,
  touchThrottleSeconds: number,
): Promise<boolean> =>
  touchAccessedThrottled(
    c.get("db"),
    storePathId,
    now,
    touchThrottleSeconds,
  ).catch((error: unknown) => {
    if (!isDatabaseOverloadedError(error)) {
      log.warn("failed to update last_accessed_at", {
        id: storePathId,
        error: errorMessage(error),
      });
    }

    return false;
  });

function scheduleAccessTouch(
  c: Context<AppBindings>,
  storePathId: number,
  lastAccessedAt: number,
): void {
  const now = unixNow();
  const { touchThrottleSeconds } = c.get("config").cache;
  if (!shouldTouchAccess(now, lastAccessedAt, touchThrottleSeconds)) {
    return;
  }
  c.get("waitUntil")(touchAccess(c, storePathId, now, touchThrottleSeconds));
}

function prScopeFromParams(c: Context<AppBindings>): string {
  const { owner, repo, prNumber } = parsePrParams(c, 404);

  return prScope(owner, repo, prNumber);
}

async function serveNarInfo(
  c: Context<AppBindings>,
  scope: string,
  narinfoFile: string,
): Promise<Response> {
  if (!narinfoFile.endsWith(".narinfo")) {
    return c.text("not found", 404);
  }
  const storeHash = narinfoFile.slice(0, -".narinfo".length);
  try {
    validateStoreHash(storeHash);
  } catch {
    return c.text("invalid store hash", 404);
  }

  const config = c.get("config");
  const { touchThrottleSeconds } = config.cache;
  const maxAge =
    scope === MAIN_SCOPE ? config.cache.mainNarinfoMaxAge : PR_NARINFO_MAX_AGE;
  const edgeCache = maxAge > 0 ? c.get("edgeCache") : undefined;
  const cacheKey = edgeCache
    ? narInfoCacheKey(config.publicBaseUrl, scope, storeHash)
    : null;
  if (edgeCache && cacheKey) {
    const cached = await edgeCache.match(cacheKey);
    if (cached) {
      const accessHeader = cached.headers.get(accessMetaHeader);
      if (!accessHeader) {
        return cached;
      }
      const meta = parseAccessMeta(accessHeader);
      if (meta) {
        const now = unixNow();
        if (shouldTouchAccess(now, meta.lastAccessedAt, touchThrottleSeconds)) {
          const remainingMaxAge = meta.expiresAt - now;
          const refreshed = remainingMaxAge > 0 ? cached.clone() : null;
          c.get("waitUntil")(
            touchAccess(c, meta.storePathId, now, touchThrottleSeconds).then(
              (touched) => {
                if (!touched || !refreshed) {
                  void refreshed?.body?.cancel();

                  return;
                }

                return edgeCache
                  .put(
                    cacheKey,
                    withAccessMeta(
                      refreshed,
                      meta.storePathId,
                      now,
                      meta.expiresAt,
                      remainingMaxAge,
                    ),
                  )
                  .catch((error: unknown) => {
                    log.warn("failed to refresh edge cache access metadata", {
                      path: c.req.path,
                      error: errorMessage(error),
                    });
                  });
              },
            ),
          );
        }
      }

      return stripInternalCacheHeaders(cached);
    }
  }

  const stored = await getNarInfo(c.get("readDb"), scope, storeHash);
  if (!stored) {
    return c.text("narinfo not found", 404, { "Cache-Control": "no-store" });
  }

  const now = unixNow();
  const needsTouch = shouldTouchAccess(
    now,
    stored.lastAccessedAt,
    touchThrottleSeconds,
  );
  const response = textResponse(
    renderNarInfo({
      ...stored,
      url: `nar/${stored.blobDigest}.nar.zst`,
      sig: stored.signature,
    }),
    "text/x-nix-narinfo",
    maxAge,
  );
  if (edgeCache && cacheKey) {
    const expiresAt = now + maxAge;
    const cachedResponse = response.clone();
    const putCache = (recordedAccessedAt: number) =>
      edgeCache
        .put(
          cacheKey,
          withAccessMeta(
            cachedResponse,
            stored.id,
            recordedAccessedAt,
            expiresAt,
          ),
        )
        .catch((error: unknown) => {
          log.warn("failed to populate edge cache", {
            path: c.req.path,
            error: errorMessage(error),
          });
        });
    c.get("waitUntil")(
      needsTouch
        ? touchAccess(c, stored.id, now, touchThrottleSeconds).then((touched) =>
            putCache(touched ? now : stored.lastAccessedAt),
          )
        : putCache(stored.lastAccessedAt),
    );
  } else if (needsTouch) {
    c.get("waitUntil")(touchAccess(c, stored.id, now, touchThrottleSeconds));
  }

  return response;
}

async function serveNar(
  c: Context<AppBindings>,
  scope: string,
  fileName: string,
): Promise<Response> {
  if (!fileName.endsWith(".nar.zst")) {
    return c.text("invalid nar filename", 404);
  }
  const digestHex = fileName.slice(0, -".nar.zst".length).toLowerCase();
  try {
    validateSha256Hex(digestHex);
  } catch {
    return c.text("invalid nar digest", 404);
  }

  const blob = await getBlobForDownload(c.get("readDb"), scope, digestHex);
  if (!blob) {
    return c.text("nar blob not found", 404, { "Cache-Control": "no-store" });
  }

  const config = c.get("config");
  const oci = new OciClient(config.registryUrl);
  const repo = ghcrRepository(blob.ownerId, blob.ghcrPackage);
  const owner = config.ownersByName.get(blob.ownerId);
  let pullToken = await acquirePullToken(config, owner, oci, repo);
  let redirectUrl: string;
  try {
    redirectUrl = await oci.resolveBlobRedirect(
      repo,
      blob.blobDigest,
      pullToken,
    );
  } catch (error) {
    if (
      !(error instanceof OciHttpError) ||
      (error.status !== 401 && error.status !== 403)
    ) {
      throw error;
    }
    pullToken = await acquirePullToken(config, owner, oci, repo, {
      forceRefresh: true,
    });
    redirectUrl = await oci.resolveBlobRedirect(
      repo,
      blob.blobDigest,
      pullToken,
    );
  }
  scheduleAccessTouch(c, blob.storePathId, blob.lastAccessedAt);
  c.header("Cache-Control", "no-store");

  return c.redirect(redirectUrl, 302);
}

export function handlePublicKeys(c: Context<AppBindings>): Response {
  const config = c.get("config");

  return c.json({
    main_public_key: config.mainKey.publicString(),
    pr_public_key: config.prKey.publicString(),
  } satisfies PublicKeysResponse);
}

export const handleMainCacheInfo = (): Response =>
  textResponse(
    renderNixCacheInfo(CACHE_PRIORITY),
    "text/x-nix-cache-info",
    CACHE_INFO_MAX_AGE,
  );

export function handlePrCacheInfo(c: Context<AppBindings>): Response {
  parsePrParams(c, 404);

  return handleMainCacheInfo();
}

export const handleMainNarInfo = (c: Context<AppBindings>) =>
  serveNarInfo(c, MAIN_SCOPE, c.req.param("narinfo") ?? "");

export const handlePrNarInfo = (c: Context<AppBindings>) =>
  serveNarInfo(c, prScopeFromParams(c), c.req.param("narinfo") ?? "");

export const handleMainNar = (c: Context<AppBindings>) =>
  serveNar(c, MAIN_SCOPE, c.req.param("file") ?? "");

export const handlePrNar = (c: Context<AppBindings>) =>
  serveNar(c, prScopeFromParams(c), c.req.param("file") ?? "");
