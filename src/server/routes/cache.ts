import type { Context } from "hono";

import {
  MAIN_SCOPE,
  errorMessage,
  parsePrScope,
  prScope,
} from "../../shared/format.ts";
import {
  CACHE_PRIORITY,
  drvPathBasename,
  renderBuildTraceDoi,
  renderNarInfo,
  renderNixCacheInfo,
  unixNow,
  validateOutputName,
  validateSha256Hex,
  validateStoreHash,
} from "../../shared/nix-format.ts";
import { OciClient } from "../../shared/oci.ts";
import type { PublicKeysResponse } from "../../shared/protocol.ts";
import type { AppBindings, EdgeCache } from "../app.ts";
import { isDatabaseOverloadedError, parsePrParams } from "../app.ts";
import { ghcrRepository } from "../config.ts";
import type { ScopedBuildTraceKey, StorePathKey } from "../db.ts";
import {
  getBlobForDownload,
  getBuildTrace,
  getNarInfo,
  touchAccessedThrottled,
  touchBuildTraceAccessedThrottled,
} from "../db.ts";
import { createPullTokenSession } from "../github.ts";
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

export type MetadataCacheKey = StorePathKey | ScopedBuildTraceKey;

const escapePathSegment = (segment: string): string =>
  segment.includes("?") ? segment.replaceAll("?", "%3F") : segment;

function scopedPathname(scope: string, suffix: string): string | null {
  if (scope === MAIN_SCOPE) {
    return `/${suffix}`;
  }
  const pr = parsePrScope(scope);
  if (!pr) {
    return null;
  }

  return `/pr/${pr.owner}/${pr.repo}/${pr.number}/${suffix}`;
}

function metadataCachePathname(key: MetadataCacheKey): string | null {
  if ("storeHash" in key) {
    return scopedPathname(key.scope, `${key.storeHash}.narinfo`);
  }

  return scopedPathname(
    key.scope,
    `build-trace-v2/${escapePathSegment(key.drvPath)}/${escapePathSegment(key.outputName)}.doi`,
  );
}

export function narInfoCacheKey(
  baseUrl: string,
  scope: string,
  storeHash: string,
): Request {
  const pathname = scopedPathname(scope, `${storeHash}.narinfo`);
  if (!pathname) {
    throw new Error(`invalid narinfo cache scope '${scope}'`);
  }

  return new Request(`${new URL(baseUrl).origin}${pathname}`, {
    method: "GET",
  });
}

function metadataCacheKey(baseUrl: string, key: MetadataCacheKey): Request {
  const pathname = metadataCachePathname(key);
  if (!pathname) {
    throw new Error(`invalid cache scope '${key.scope}'`);
  }

  return new Request(`${new URL(baseUrl).origin}${pathname}`, {
    method: "GET",
  });
}

export function invalidateNarInfoKeys(
  edgeCache: EdgeCache | undefined,
  baseUrl: string,
  entries: readonly MetadataCacheKey[],
  maxPurges: number = MAX_EDGE_CACHE_PURGES,
): Promise<void> | null {
  if (!edgeCache?.delete || entries.length === 0 || maxPurges <= 0) {
    return null;
  }
  const deleteEntry = edgeCache.delete.bind(edgeCache);
  const origin = new URL(baseUrl).origin;
  const seen = new Set<string>();
  const tasks: Promise<void>[] = [];
  for (const entry of entries) {
    if (tasks.length >= maxPurges) {
      break;
    }
    const pathname = metadataCachePathname(entry);
    if (!pathname || seen.has(pathname)) {
      continue;
    }
    seen.add(pathname);
    tasks.push(
      deleteEntry(new Request(`${origin}${pathname}`, { method: "GET" })).then(
        () => {},
        (error: unknown) => {
          log.warn("failed to invalidate edge cache entry", {
            path: pathname,
            scope: entry.scope,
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
  entries: readonly MetadataCacheKey[],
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
): { rowId: number; lastAccessedAt: number; expiresAt: number } | null {
  const match = /^(\d+):(\d+):(\d+)$/.exec(header);
  if (!match) {
    return null;
  }
  const rowId = Number(match[1]);
  const lastAccessedAt = Number(match[2]);
  const expiresAt = Number(match[3]);
  if (
    !Number.isSafeInteger(rowId) ||
    !Number.isSafeInteger(lastAccessedAt) ||
    !Number.isSafeInteger(expiresAt)
  ) {
    return null;
  }

  return { rowId, lastAccessedAt, expiresAt };
}

function withAccessMeta(
  response: Response,
  rowId: number,
  lastAccessedAt: number,
  expiresAt: number,
  maxAge?: number,
): Response {
  const headers = new Headers(response.headers);
  headers.set(accessMetaHeader, `${rowId}:${lastAccessedAt}:${expiresAt}`);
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
  id: number,
  now: number,
  touchThrottleSeconds: number,
  touch: typeof touchAccessedThrottled = touchAccessedThrottled,
): Promise<boolean> =>
  touch(c.get("db"), id, now, touchThrottleSeconds).catch((error: unknown) => {
    if (!isDatabaseOverloadedError(error)) {
      log.warn("failed to update last_accessed_at", {
        id,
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

interface CacheableEntry {
  id: number;
  lastAccessedAt: number;
  response: Response;
}

async function serveWithEdgeCache(
  c: Context<AppBindings>,
  key: MetadataCacheKey,
  notFoundMessage: string,
  touch: typeof touchAccessedThrottled,
  load: (maxAge: number) => Promise<CacheableEntry | null>,
): Promise<Response> {
  const config = c.get("config");
  const { touchThrottleSeconds } = config.cache;
  const maxAge =
    key.scope === MAIN_SCOPE
      ? config.cache.mainNarinfoMaxAge
      : PR_NARINFO_MAX_AGE;
  const edgeCache = maxAge > 0 ? c.get("edgeCache") : undefined;
  const cacheKey = edgeCache
    ? metadataCacheKey(config.publicBaseUrl, key)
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
            touchAccess(c, meta.rowId, now, touchThrottleSeconds, touch).then(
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
                      meta.rowId,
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

  const loaded = await load(maxAge);
  if (!loaded) {
    return c.text(notFoundMessage, 404, { "Cache-Control": "no-store" });
  }

  const now = unixNow();
  const needsTouch = shouldTouchAccess(
    now,
    loaded.lastAccessedAt,
    touchThrottleSeconds,
  );
  if (edgeCache && cacheKey) {
    const expiresAt = now + maxAge;
    const cachedResponse = loaded.response.clone();
    const putCache = (recordedAccessedAt: number) =>
      edgeCache
        .put(
          cacheKey,
          withAccessMeta(
            cachedResponse,
            loaded.id,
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
        ? touchAccess(c, loaded.id, now, touchThrottleSeconds, touch).then(
            (touched) => putCache(touched ? now : loaded.lastAccessedAt),
          )
        : putCache(loaded.lastAccessedAt),
    );
  } else if (needsTouch) {
    c.get("waitUntil")(
      touchAccess(c, loaded.id, now, touchThrottleSeconds, touch),
    );
  }

  return loaded.response;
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

  return serveWithEdgeCache(
    c,
    { scope, storeHash },
    "narinfo not found",
    touchAccessedThrottled,
    async (maxAge) => {
      const stored = await getNarInfo(c.get("readDb"), scope, storeHash);
      if (!stored) {
        return null;
      }

      return {
        id: stored.id,
        lastAccessedAt: stored.lastAccessedAt,
        response: textResponse(
          renderNarInfo({
            ...stored,
            url: `nar/${stored.blobDigest}.nar.zst`,
            sig: stored.signature,
          }),
          "text/x-nix-narinfo",
          maxAge,
        ),
      };
    },
  );
}

async function serveBuildTrace(
  c: Context<AppBindings>,
  scope: string,
): Promise<Response> {
  const rawDrv = c.req.param("drv") ?? "";
  const outputFile = c.req.param("output") ?? "";
  if (!outputFile.endsWith(".doi")) {
    return c.text("not found", 404);
  }
  const outputName = outputFile.slice(0, -".doi".length);
  let drvPath: string;
  try {
    drvPath = drvPathBasename(rawDrv);
    validateOutputName(outputName);
  } catch {
    return c.text("invalid build trace key", 404);
  }

  return serveWithEdgeCache(
    c,
    { scope, drvPath, outputName },
    "build trace not found",
    touchBuildTraceAccessedThrottled,
    async (maxAge) => {
      const stored = await getBuildTrace(
        c.get("readDb"),
        scope,
        drvPath,
        outputName,
      );
      if (!stored) {
        return null;
      }

      return {
        id: stored.id,
        lastAccessedAt: stored.lastAccessedAt,
        response: textResponse(
          renderBuildTraceDoi(stored.outPath, stored.signature),
          "application/json",
          maxAge,
        ),
      };
    },
  );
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
  const pullAuth = createPullTokenSession(config, owner, oci, repo);
  const redirectUrl = await pullAuth.run((token) =>
    oci.resolveBlobRedirect(repo, blob.blobDigest, token),
  );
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

export const handleMainBuildTrace = (c: Context<AppBindings>) =>
  serveBuildTrace(c, MAIN_SCOPE);

export const handlePrBuildTrace = (c: Context<AppBindings>) =>
  serveBuildTrace(c, prScopeFromParams(c));

export const handleMainNar = (c: Context<AppBindings>) =>
  serveNar(c, MAIN_SCOPE, c.req.param("file") ?? "");

export const handlePrNar = (c: Context<AppBindings>) =>
  serveNar(c, prScopeFromParams(c), c.req.param("file") ?? "");
