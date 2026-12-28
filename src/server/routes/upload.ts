import type { Context } from "hono";

import { MAIN_SCOPE, errorMessage, prScope } from "../../shared/format.ts";
import {
  buildTraceFingerprint,
  buildTraceKeyString,
  drvPathBasename,
  fingerprint,
  normalizeReferences,
  normalizeStorePathBasename,
  storeHashFromPath,
  unixNow,
  validateContentAddress,
  validateOutputName,
  validateSha256Hex,
  validateSha256NixBase32,
} from "../../shared/nix-format.ts";
import { OciClient } from "../../shared/oci.ts";
import type {
  BuildTraceKey,
  CommitBuildTraceEntry,
  CommitEntry,
  CommitResponse,
  PlanResponse,
} from "../../shared/protocol.ts";
import type { AppBindings, HttpErrorStatus } from "../app.ts";
import { HttpError } from "../app.ts";
import type { LoadedConfig, LoadedOwner } from "../config.ts";
import {
  ghcrPackageForRepo,
  ghcrRepository,
  isMainRef,
  isRepoAllowed,
} from "../config.ts";
import type { BuildTraceCommitRecord, CommitRecord } from "../db.ts";
import {
  commitEntries,
  existingBuildTraces,
  existingStoreHashes,
} from "../db.ts";
import type { PullTokenSession } from "../github.ts";
import {
  constantTimeTokenMatches,
  createPullTokenSession,
  exchangeInstallationGhcrToken,
  extractBearerToken,
  verifyOidcToken,
} from "../github.ts";
import { log } from "../log.ts";
import { invalidateNarInfoCache } from "./cache.ts";

interface AuthenticatedUpload {
  owner: LoadedOwner;
  ghcrPackage: string;
  scope: string;
  prInfo: { repo: string; number: number } | null;
  needsGhcrToken: boolean;
}

function tryHttp<T>(status: HttpErrorStatus, fn: () => T): T {
  try {
    return fn();
  } catch (error) {
    throw new HttpError(status, errorMessage(error));
  }
}

async function matchManualOwner(
  config: LoadedConfig,
  requestedOwner: string | undefined,
  token: string,
): Promise<LoadedOwner | null> {
  if (requestedOwner) {
    const owner = config.ownersByName.get(requestedOwner);

    return owner && (await constantTimeTokenMatches(owner.manualTokens, token))
      ? owner
      : null;
  }

  let matched: LoadedOwner | null = null;
  for (const owner of config.ownersByName.values()) {
    if (await constantTimeTokenMatches(owner.manualTokens, token)) {
      if (matched) {
        throw new HttpError(
          400,
          "manual token matches multiple owners; specify --owner",
        );
      }
      matched = owner;
    }
  }

  return matched;
}

async function parseJsonObject(
  c: Context<AppBindings>,
): Promise<Record<string, unknown>> {
  let body: unknown;
  try {
    body = await c.req.json();
  } catch (error) {
    throw new HttpError(400, `invalid JSON body: ${errorMessage(error)}`);
  }
  if (typeof body !== "object" || body === null || Array.isArray(body)) {
    throw new HttpError(400, "request body must be a JSON object");
  }

  return body as Record<string, unknown>;
}

function parseOptionalOwner(body: Record<string, unknown>): string | undefined {
  if (body.owner === undefined) {
    return undefined;
  }
  if (typeof body.owner !== "string") {
    throw new HttpError(400, "owner must be a string");
  }

  return body.owner;
}

function normalizeDeriver(raw: unknown): string | null {
  if (raw === undefined || raw === null || raw === "") {
    return null;
  }
  if (typeof raw !== "string") {
    throw new TypeError("deriver must be a string");
  }
  if (raw === "unknown-deriver") {
    return raw;
  }

  return normalizeStorePathBasename(raw);
}

function requireString(value: unknown, field: string): string {
  if (typeof value !== "string") {
    throw new TypeError(`${field} must be a string`);
  }

  return value;
}

function requireNonNegativeSafeInt(value: unknown, field: string): number {
  if (typeof value !== "number" || !Number.isSafeInteger(value) || value < 0) {
    throw new Error(`${field} must be a non-negative integer`);
  }

  return value;
}

interface ParsedCommitEntry {
  storeHash: string;
  storePath: string;
  narHash: string;
  narSize: number;
  fileHash: string;
  fileSize: number;
  manifestDigest: string;
  blobDigest: string;
  deriver: string | null;
  ca: string | null;
  references: string[];
}

function parseCommitEntry(raw: unknown): ParsedCommitEntry {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("entry must be an object");
  }
  const entry = raw as Partial<CommitEntry>;
  const manifestRaw = requireString(entry.manifest_digest, "manifest_digest");
  if (!manifestRaw.startsWith("sha256:")) {
    throw new Error("manifest_digest must start with 'sha256:'");
  }
  const blobDigestRaw = requireString(entry.blob_digest, "blob_digest");
  const narHash = requireString(entry.nar_hash, "nar_hash");
  const fileHash = requireString(entry.file_hash, "file_hash");
  const storePath = requireString(entry.store_path, "store_path");
  if (entry.references !== undefined && !Array.isArray(entry.references)) {
    throw new Error("references must be an array");
  }

  const manifestHex = manifestRaw.slice(7);
  validateSha256Hex(blobDigestRaw);
  validateSha256Hex(manifestHex);
  validateSha256NixBase32(narHash);
  validateSha256NixBase32(fileHash);
  let ca: string | null = null;
  if (entry.ca !== undefined && entry.ca !== null && entry.ca !== "") {
    ca = requireString(entry.ca, "ca");
    validateContentAddress(ca);
  }

  const refs = entry.references ?? [];
  for (const ref of refs) {
    requireString(ref, "references entries");
  }

  return {
    storeHash: storeHashFromPath(storePath),
    storePath,
    narHash,
    narSize: requireNonNegativeSafeInt(entry.nar_size, "nar_size"),
    fileHash,
    fileSize: requireNonNegativeSafeInt(entry.file_size, "file_size"),
    blobDigest: blobDigestRaw.toLowerCase(),
    manifestDigest: `sha256:${manifestHex.toLowerCase()}`,
    deriver: normalizeDeriver(entry.deriver),
    ca,
    references: normalizeReferences(refs),
  };
}

interface ParsedBuildTraceEntry {
  drvPath: string;
  outputName: string;
  outPath: string;
  outStoreHash: string;
}

function parseBuildTraceKey(raw: unknown): BuildTraceKey {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new Error("build trace entry must be an object");
  }
  const entry = raw as Partial<BuildTraceKey>;
  const drvPath = drvPathBasename(requireString(entry.drv_path, "drv_path"));
  const outputName = requireString(entry.output_name, "output_name");
  validateOutputName(outputName);

  return { drv_path: drvPath, output_name: outputName };
}

function parseBuildTraceEntry(raw: unknown): ParsedBuildTraceEntry {
  const key = parseBuildTraceKey(raw);
  const rawOutPath = requireString(
    (raw as Partial<CommitBuildTraceEntry>).out_path,
    "out_path",
  );
  const outBase = normalizeStorePathBasename(rawOutPath);

  return {
    drvPath: key.drv_path,
    outputName: key.output_name,
    outPath: `/nix/store/${outBase}`,
    outStoreHash: outBase.slice(0, 32),
  };
}

async function authenticate(
  config: LoadedConfig,
  token: string,
  requestedOwner: string | undefined,
): Promise<AuthenticatedUpload> {
  const manualOwner = await matchManualOwner(config, requestedOwner, token);
  if (manualOwner) {
    return {
      owner: manualOwner,
      ghcrPackage: manualOwner.manualPushPackage,
      scope: MAIN_SCOPE,
      prInfo: null,
      needsGhcrToken: true,
    };
  }

  const oidc = await verifyOidcToken(
    config.oidcIssuer,
    config.publicBaseUrl,
    token,
  ).catch((error: unknown) => {
    const message = errorMessage(error);
    log.warn("OIDC authentication failed", { error: message });

    throw new HttpError(401, `invalid credentials: ${message}`);
  });

  const owner = config.ownersByGithubId.get(oidc.ownerId);
  if (!owner) {
    throw new HttpError(403, "GitHub owner is not configured");
  }
  if (requestedOwner && requestedOwner !== owner.name) {
    throw new HttpError(403, "requested owner does not match OIDC identity");
  }
  if (!isRepoAllowed(owner, oidc.repoName)) {
    throw new HttpError(
      403,
      `repository '${oidc.repoName}' is not allowed for owner '${owner.name}'`,
    );
  }
  if (oidc.eventName === "pull_request_target") {
    throw new HttpError(
      403,
      "pull_request_target is rejected to prevent fork PR cache poisoning",
    );
  }

  let scope = MAIN_SCOPE;
  let prInfo: { repo: string; number: number } | null = null;
  if (oidc.eventName === "pull_request") {
    if (oidc.prNumber === null) {
      throw new HttpError(
        403,
        "pull_request event did not carry a refs/pull/<n>/merge ref",
      );
    }
    scope = prScope(owner.name, oidc.repoName, oidc.prNumber);
    prInfo = { repo: oidc.repoName, number: oidc.prNumber };
  } else if (!isMainRef(owner, oidc.ref)) {
    throw new HttpError(
      403,
      `ref '${oidc.ref}' is not in main_refs for owner '${owner.name}'`,
      "non-main-ref",
    );
  }

  return {
    owner,
    ghcrPackage: ghcrPackageForRepo(owner, oidc.repoName),
    scope,
    prInfo,
    needsGhcrToken: false,
  };
}

async function verifyAndSign(
  oci: OciClient,
  repository: string,
  pullAuth: PullTokenSession,
  config: LoadedConfig,
  auth: AuthenticatedUpload,
  entry: ParsedCommitEntry,
  now: number,
  manifestChecks: Map<string, Promise<void>>,
): Promise<CommitRecord> {
  const verifyKey = `${entry.manifestDigest}\0${entry.blobDigest}\0${entry.fileSize}`;
  let pendingVerify = manifestChecks.get(verifyKey);
  if (!pendingVerify) {
    pendingVerify = pullAuth.run(
      (token) =>
        oci.verifyManifestAndBlob(
          repository,
          entry.manifestDigest,
          entry.blobDigest,
          entry.fileSize,
          token,
        ),
      (error) => {
        throw new HttpError(
          400,
          `GHCR verification failed: ${errorMessage(error)}`,
        );
      },
    );
    manifestChecks.set(verifyKey, pendingVerify);
  }
  await pendingVerify;

  const signingKey = auth.prInfo ? config.prKey : config.mainKey;
  const signature = await signingKey.signFingerprint(
    fingerprint(
      entry.storePath,
      entry.narHash,
      entry.narSize,
      entry.references,
    ),
  );

  return {
    ownerId: auth.owner.name,
    scope: auth.scope,
    prInfo: auth.prInfo,
    ghcrPackage: auth.ghcrPackage,
    manifestDigest: entry.manifestDigest,
    blobDigest: entry.blobDigest,
    fileSize: entry.fileSize,
    storeHash: entry.storeHash,
    storePath: entry.storePath,
    narHash: entry.narHash,
    narSize: entry.narSize,
    fileHash: entry.fileHash,
    deriver: entry.deriver,
    references: entry.references,
    ca: entry.ca,
    signature,
    now,
  };
}

async function signBuildTrace(
  config: LoadedConfig,
  auth: AuthenticatedUpload,
  entry: ParsedBuildTraceEntry,
  now: number,
): Promise<BuildTraceCommitRecord> {
  const signingKey = auth.prInfo ? config.prKey : config.mainKey;
  const signature = await signingKey.signFingerprint(
    buildTraceFingerprint(entry.drvPath, entry.outputName, entry.outPath),
  );

  return {
    ownerId: auth.owner.name,
    scope: auth.scope,
    prInfo: auth.prInfo,
    drvPath: entry.drvPath,
    outputName: entry.outputName,
    outPath: entry.outPath,
    outStoreHash: entry.outStoreHash,
    signature,
    now,
  };
}

function requireBearerToken(request: Request): string {
  const token = extractBearerToken(request.headers.get("authorization"));
  if (!token) {
    throw new HttpError(401, "missing or invalid Bearer Authorization header");
  }

  return token;
}

export async function handleUploadPlan(
  c: Context<AppBindings>,
): Promise<Response> {
  const token = requireBearerToken(c.req.raw);
  const config = c.get("config");
  const body = await parseJsonObject(c);
  const auth = await authenticate(config, token, parseOptionalOwner(body));
  const rawPaths = body.store_paths ?? [];
  if (!Array.isArray(rawPaths)) {
    throw new HttpError(400, "store_paths must be an array");
  }
  const rawTraces = body.build_traces;
  if (rawTraces !== undefined && !Array.isArray(rawTraces)) {
    throw new HttpError(400, "build_traces must be an array");
  }
  const { hashes, traceKeys } = tryHttp(400, () => {
    const seenPaths = new Set<string>();
    for (const p of rawPaths) {
      seenPaths.add(storeHashFromPath(requireString(p, "store_paths entries")));
    }
    let uniqueTraces: BuildTraceKey[] | undefined;
    if (rawTraces !== undefined) {
      const seenTraces = new Set<string>();
      uniqueTraces = [];
      for (const raw of rawTraces) {
        const key = parseBuildTraceKey(raw);
        const id = buildTraceKeyString(key.drv_path, key.output_name);
        if (!seenTraces.has(id)) {
          seenTraces.add(id);
          uniqueTraces.push(key);
        }
      }
    }

    return { hashes: [...seenPaths], traceKeys: uniqueTraces };
  });

  const [existing, presentTraces] = await Promise.all([
    existingStoreHashes(c.get("db"), auth.scope, hashes),
    traceKeys
      ? existingBuildTraces(c.get("db"), auth.scope, traceKeys)
      : Promise.resolve(undefined),
  ]);
  const missing = hashes.filter((hash) => !existing.has(hash));
  const missingTraces =
    traceKeys && presentTraces
      ? traceKeys.filter(
          (key) =>
            !presentTraces.has(
              buildTraceKeyString(key.drv_path, key.output_name),
            ),
        )
      : undefined;
  const repo = ghcrRepository(auth.owner.name, auth.ghcrPackage);

  let ghcrToken: string | undefined;
  if (auth.needsGhcrToken) {
    ghcrToken = await exchangeInstallationGhcrToken(
      config,
      auth.owner,
      new OciClient(config.registryUrl),
      repo,
      "pull,push",
    );
  }

  log.info("planned cache upload", {
    owner: auth.owner.name,
    scope: auth.scope,
    repository: repo,
    total: hashes.length,
    missing: missing.length,
    ...(traceKeys && missingTraces
      ? {
          total_traces: traceKeys.length,
          missing_traces: missingTraces.length,
        }
      : {}),
    manual: auth.needsGhcrToken,
  });

  return c.json({
    owner: auth.owner.name,
    scope: auth.scope,
    registry: config.registryUrl,
    ghcr_repository: repo,
    ...(ghcrToken ? { ghcr_token: ghcrToken } : {}),
    missing,
    ...(missingTraces ? { missing_build_traces: missingTraces } : {}),
  } satisfies PlanResponse);
}

export async function handleUploadCommit(
  c: Context<AppBindings>,
): Promise<Response> {
  const token = requireBearerToken(c.req.raw);
  const config = c.get("config");
  const body = await parseJsonObject(c);
  const auth = await authenticate(config, token, parseOptionalOwner(body));
  const rawEntries = body.entries ?? [];
  if (!Array.isArray(rawEntries)) {
    throw new HttpError(400, "entries must be an array");
  }
  const rawTraces = body.build_traces;
  if (rawTraces !== undefined && !Array.isArray(rawTraces)) {
    throw new HttpError(400, "build_traces must be an array");
  }
  const { entries, traceEntries } = tryHttp(400, () => ({
    entries: rawEntries.map((entry) => parseCommitEntry(entry)),
    traceEntries: (rawTraces ?? []).map((trace) => parseBuildTraceEntry(trace)),
  }));
  const repo = ghcrRepository(auth.owner.name, auth.ghcrPackage);
  const oci = new OciClient(config.registryUrl);
  const now = unixNow();
  const pullAuth = createPullTokenSession(config, auth.owner, oci, repo);
  const manifestChecks = new Map<string, Promise<void>>();

  const [records, buildTraces] = await Promise.all([
    Promise.all(
      entries.map((entry) =>
        verifyAndSign(
          oci,
          repo,
          pullAuth,
          config,
          auth,
          entry,
          now,
          manifestChecks,
        ),
      ),
    ),
    Promise.all(
      traceEntries.map((trace) => signBuildTrace(config, auth, trace, now)),
    ),
  ]);
  const { committed, overwritten, overwrittenBuildTraces } =
    await commitEntries(
      c.get("db"),
      records,
      config.cache.touchThrottleSeconds,
      buildTraces,
    );
  invalidateNarInfoCache(c, [...overwritten, ...overwrittenBuildTraces]);
  const traceSummary =
    rawTraces === undefined
      ? {}
      : { committed_build_traces: buildTraces.length };

  log.info("committed cache entries", {
    owner: auth.owner.name,
    scope: auth.scope,
    repository: repo,
    committed,
    ...traceSummary,
  });

  return c.json({
    owner: auth.owner.name,
    scope: auth.scope,
    committed,
    ...traceSummary,
  } satisfies CommitResponse);
}
