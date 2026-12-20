import { spawn } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { Transform } from "node:stream";
import { constants as zlibConstants, createZstdCompress } from "node:zlib";

import type { Logger } from "clerc";
import { ClercError, createLogger } from "clerc";

import { readBody, stripTrailingSlash } from "../shared/format.ts";
import {
  encodeHex,
  formatSha256NixBase32,
  normalizeReferences,
  storeHashFromPath,
} from "../shared/nix-format.ts";
import { OciClient } from "../shared/oci.ts";
import type {
  CommitEntry,
  CommitRequest,
  CommitResponse,
  PlanRequest,
  PlanResponse,
} from "../shared/protocol.ts";
import { formatBytes, formatDurationMs, formatStorePath } from "./format.ts";

const COMMIT_BATCH_SIZE = 15;
const PLAN_BATCH_SIZE = 2000;
const TOKEN_REFRESH_MS = 180_000;
const pathInfoBatchSize = 500;
const maxHttpRetries = 5;
const baseRetryDelayMs = 200;
const maxRetryDelayMs = 15_000;
const maxRetryAfterMs = 120_000;
const maxStderrBytes = 8192;
const killEscalationMs = 5000;
const retryableStatuses = new Set([408, 429, 500, 502, 503, 504]);
const storePrefix = "/nix/store/";

const sleep = (ms: number): Promise<void> =>
  new Promise((resolve) => setTimeout(resolve, ms));

const isAbortError = (error: unknown): boolean =>
  error instanceof Error && error.name === "AbortError";

function appendBoundedStderr(current: string, chunk: Buffer): string {
  const next = current + chunk.toString("utf8");

  return next.length > maxStderrBytes ? next.slice(-maxStderrBytes) : next;
}

function parseRetryDelayMs(response: Response, attempt: number): number {
  const header = response.headers.get("retry-after");
  if (header) {
    const seconds = Number(header);
    if (Number.isFinite(seconds) && seconds >= 0) {
      return Math.min(Math.ceil(seconds * 1000), maxRetryAfterMs);
    }
    const dateMs = Date.parse(header) - Date.now();
    if (Number.isFinite(dateMs) && dateMs > 0) {
      return Math.min(dateMs, maxRetryAfterMs);
    }
  }

  return backoffDelayMs(attempt);
}

function backoffDelayMs(attempt: number): number {
  const exp = Math.min(baseRetryDelayMs * 2 ** attempt, maxRetryDelayMs);

  return Math.min(
    exp + Math.floor(Math.random() * Math.min(exp, 500)),
    maxRetryDelayMs,
  );
}

export async function fetchWithRetry(
  url: string,
  init: RequestInit | (() => Promise<RequestInit> | RequestInit),
): Promise<Response> {
  for (let attempt = 0; ; attempt += 1) {
    const requestInit = typeof init === "function" ? await init() : init;
    let response: Response;
    try {
      response = await fetch(url, requestInit);
    } catch (error) {
      if (
        requestInit.signal?.aborted ||
        isAbortError(error) ||
        attempt >= maxHttpRetries
      ) {
        throw error;
      }
      await sleep(backoffDelayMs(attempt));

      continue;
    }
    if (!retryableStatuses.has(response.status) || attempt >= maxHttpRetries) {
      return response;
    }
    await response.body?.cancel();
    await sleep(parseRetryDelayMs(response, attempt));
  }
}

export interface PushOptions {
  server: string;
  owner?: string;
  token?: string;
  excludeUnreferencedFods?: boolean;
  skipSignedBy: string[];
  jobs: number;
  zstdLevel: number;
  paths: string[];
  readStdin?: () => Promise<string>;
  log?: Logger;
}

export interface NixPathInfo {
  path: string;
  storeHash: string;
  narSize: number;
  deriver: string | null;
  ca: string | null;
  references: string[];
  signatures: string[];
}

interface RawPathInfo {
  path?: string;
  narSize: number;
  deriver?: string | null;
  ca?: string | null;
  references?: string[];
  signatures?: string[];
}

type AuthMode =
  | { kind: "manual"; getBearer: () => Promise<string> }
  | { kind: "oidc"; getBearer: () => Promise<string>; githubToken: string };

export class PushHttpError extends Error {
  public readonly status: number;
  public readonly body: string;
  public readonly code: string | null;

  constructor(url: string, status: number, body: string, code: string | null) {
    super(`request to ${url} failed (${status}): ${body}`);
    this.status = status;
    this.body = body;
    this.code = code;
  }
}

export function parseNixPathInfoJson(raw: string): NixPathInfo[] {
  const parsed = JSON.parse(raw) as
    Record<string, RawPathInfo | null> | RawPathInfo[];
  const entries: [string, RawPathInfo][] = Array.isArray(parsed)
    ? parsed.map((item) => {
        if (!item.path) {
          throw new Error("path-info array item missing `path` field");
        }

        return [item.path, item];
      })
    : Object.entries(parsed).filter(
        (pair): pair is [string, RawPathInfo] => pair[1] !== null,
      );

  return entries
    .map(([storePath, item]) => ({
      path: storePath,
      storeHash: storeHashFromPath(storePath),
      narSize: item.narSize,
      deriver: item.deriver ?? null,
      ca: item.ca ?? null,
      references: normalizeReferences(item.references ?? []),
      signatures: item.signatures ?? [],
    }))
    .sort((a, b) => a.path.localeCompare(b.path));
}

function isDirectStorePath(filePath: string): boolean {
  if (!filePath.startsWith(storePrefix)) {
    return false;
  }
  const rest = filePath.slice(storePrefix.length);

  return rest.length > 0 && !rest.includes("/");
}

function resolveInputPath(input: string): string {
  const normalized = input.replace(/\/+$/, "") || "/";
  if (isDirectStorePath(normalized)) {
    return normalized;
  }

  let current = normalized;
  for (let hops = 0; hops < 40; hops += 1) {
    if (isDirectStorePath(current)) {
      return current;
    }
    if (!fs.lstatSync(current).isSymbolicLink()) {
      return fs.realpathSync(current);
    }
    current = path.resolve(path.dirname(current), fs.readlinkSync(current));
  }

  return fs.realpathSync(current);
}

async function collectInputPaths(options: PushOptions): Promise<string[]> {
  const raw = [...options.paths];
  if (options.readStdin) {
    const input = await options.readStdin();
    for (const line of input.split(/\r?\n/)) {
      const trimmed = line.trim();
      if (trimmed) {
        raw.push(trimmed);
      }
    }
  }

  return [...new Set(raw.map(resolveInputPath))].sort();
}

function createCachedToken(
  fetchToken: () => Promise<string>,
  initial?: string,
): () => Promise<string> {
  let cached = initial ?? "";
  let issuedAt = initial ? Date.now() : 0;
  let pending: Promise<string> | null = null;

  return () => {
    if (cached && Date.now() - issuedAt < TOKEN_REFRESH_MS) {
      return Promise.resolve(cached);
    }
    pending ??= fetchToken()
      .then((token) => {
        cached = token;
        issuedAt = Date.now();

        return token;
      })
      .finally(() => {
        pending = null;
      });

    return pending;
  };
}

function resolveAuth(serverUrl: string, options: PushOptions): AuthMode {
  if (options.token) {
    const bearer = options.token;

    return { kind: "manual", getBearer: async () => bearer };
  }

  const requestUrl = process.env.ACTIONS_ID_TOKEN_REQUEST_URL;
  const requestToken = process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN;
  if (!requestUrl || !requestToken) {
    throw new ClercError("No authentication credentials found", {
      code: "ERR_MISSING_AUTH",
      hints: [
        "Pass --token / FIRN_TOKEN for manual pushes",
        "Or run in GitHub Actions with `permissions: { id-token: write, packages: write }`",
      ],
    });
  }
  const githubToken = process.env.GITHUB_TOKEN;
  if (!githubToken) {
    throw new ClercError(
      "GITHUB_TOKEN is required for GitHub Actions OIDC push",
      {
        code: "ERR_MISSING_AUTH",
        hints: [
          "Expose GITHUB_TOKEN with `packages: write` permission in the workflow step",
        ],
      },
    );
  }

  return {
    kind: "oidc",
    getBearer: createCachedToken(async () => {
      const sep = requestUrl.includes("?") ? "&" : "?";
      const res = await fetchWithRetry(
        `${requestUrl}${sep}audience=${encodeURIComponent(serverUrl)}`,
        { headers: { Authorization: `Bearer ${requestToken}` } },
      );
      if (!res.ok) {
        throw new Error(
          `GitHub Actions OIDC token request failed (${res.status}): ${await readBody(res)}`,
        );
      }

      return (await res.json<{ value: string }>()).value;
    }),
    githubToken,
  };
}

async function postJson<TResp>(
  url: string,
  getBearer: () => Promise<string>,
  body: unknown,
): Promise<TResp> {
  const payload = JSON.stringify(body);
  const response = await fetchWithRetry(url, async () => ({
    method: "POST",
    headers: {
      "Authorization": `Bearer ${await getBearer()}`,
      "Content-Type": "application/json",
    },
    body: payload,
  }));
  if (!response.ok) {
    throw new PushHttpError(
      url,
      response.status,
      await readBody(response),
      response.headers.get("x-firn-error"),
    );
  }

  return await response.json();
}

export function groupByDependencyOrder(
  items: readonly NixPathInfo[],
  batchSize: number = COMMIT_BATCH_SIZE,
): NixPathInfo[][] {
  if (items.length === 0) {
    return [];
  }

  const ordered = [...items].sort((a, b) => a.path.localeCompare(b.path));
  const byHash = new Map<string, number>();
  for (const [idx, item] of ordered.entries()) {
    byHash.set(item.storeHash, idx);
  }

  // Edges point dependent -> dependency so Tarjan emits dependencies first.
  const deps: number[][] = ordered.map((item, idx) => {
    const edges: number[] = [];
    for (const ref of item.references) {
      const depIdx = byHash.get(ref.slice(0, 32));
      if (depIdx !== undefined && depIdx !== idx) {
        edges.push(depIdx);
      }
    }
    edges.sort((a, b) => a - b);

    return edges;
  });

  const n = ordered.length;
  const index = new Int32Array(n).fill(-1);
  const lowlink = new Int32Array(n);
  const onStack = new Uint8Array(n);
  const tarjanStack: number[] = [];
  const sccs: NixPathInfo[][] = [];
  let nextIndex = 0;

  for (let start = 0; start < n; start += 1) {
    if (index[start] !== -1) {
      continue;
    }

    const frames: [number, number][] = [[start, 0]];
    index[start] = nextIndex;
    lowlink[start] = nextIndex;
    nextIndex += 1;
    tarjanStack.push(start);
    onStack[start] = 1;

    while (frames.length > 0) {
      const frame = frames.at(-1)!;
      const v = frame[0];
      const edges = deps[v];

      if (frame[1] < edges.length) {
        const w = edges[frame[1]];
        frame[1] += 1;

        if (index[w] === -1) {
          index[w] = nextIndex;
          lowlink[w] = nextIndex;
          nextIndex += 1;
          tarjanStack.push(w);
          onStack[w] = 1;
          frames.push([w, 0]);
        } else if (onStack[w] === 1 && index[w] < lowlink[v]) {
          lowlink[v] = index[w];
        }
      } else {
        frames.pop();
        if (frames.length > 0) {
          const parent = frames.at(-1)![0];
          if (lowlink[v] < lowlink[parent]) {
            lowlink[parent] = lowlink[v];
          }
        }

        if (lowlink[v] === index[v]) {
          const component: NixPathInfo[] = [];
          while (true) {
            const w = tarjanStack.pop()!;
            onStack[w] = 0;
            component.push(ordered[w]);
            if (w === v) {
              break;
            }
          }
          component.sort((a, b) => a.path.localeCompare(b.path));
          sccs.push(component);
        }
      }
    }
  }

  // Pack SCCs into commit batches without splitting any cyclic component.
  const batches: NixPathInfo[][] = [];
  let current: NixPathInfo[] = [];
  for (const scc of sccs) {
    if (current.length > 0 && current.length + scc.length > batchSize) {
      batches.push(current);
      current = [];
    }
    current.push(...scc);
    if (current.length >= batchSize) {
      batches.push(current);
      current = [];
    }
  }
  if (current.length > 0) {
    batches.push(current);
  }

  return batches;
}

async function uploadCompressedNar(
  oci: OciClient,
  repository: string,
  getPushToken: () => Promise<string>,
  info: NixPathInfo,
  zstdLevel: number,
  signal?: AbortSignal,
) {
  if (signal?.aborted) {
    throw signal.reason ?? new Error("upload aborted");
  }

  const child = spawn("nix-store", ["--dump", info.path], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  const compressor = createZstdCompress({
    params: { [zlibConstants.ZSTD_c_compressionLevel]: zstdLevel },
  });

  const narHasher = createHash("sha256");
  const fileHasher = createHash("sha256");
  let narSize = 0;
  let stderr = "";
  let childExited = false;
  let killTimer: ReturnType<typeof setTimeout> | undefined;

  const narMeter = new Transform({
    transform(chunk: Buffer, _encoding, callback) {
      narHasher.update(chunk);
      narSize += chunk.length;
      callback(null, chunk);
    },
  });

  child.stderr.on("data", (chunk: Buffer) => {
    stderr = appendBoundedStderr(stderr, chunk);
  });
  child.stdout.on("error", (err) => narMeter.destroy(err));
  narMeter.on("error", (err) => compressor.destroy(err));

  const childDone = new Promise<void>((resolve, reject) => {
    child.on("error", (err) => {
      childExited = true;
      clearTimeout(killTimer);
      narMeter.destroy(err);
      compressor.destroy(err);
      reject(err);
    });
    child.on("close", (code, exitSignal) => {
      childExited = true;
      clearTimeout(killTimer);
      if (code === 0) {
        resolve();
      } else {
        const detail =
          code === null ? `killed by ${exitSignal}` : `exited with ${code}`;
        reject(
          new Error(
            `nix-store --dump ${info.path} ${detail}: ${stderr.trim()}`,
          ),
        );
      }
    });
  });
  childDone.catch(() => {});

  function cleanup() {
    narMeter.destroy();
    compressor.destroy();
    child.stdout.destroy();
    if (!childExited) {
      child.kill();
      if (!killTimer) {
        killTimer = setTimeout(() => {
          if (!childExited) {
            child.kill("SIGKILL");
          }
        }, killEscalationMs);
        killTimer.unref();
      }
    }
  }
  const onAbort = () => cleanup();
  signal?.addEventListener("abort", onAbort, { once: true });

  child.stdout.pipe(narMeter).pipe(compressor);

  let fileSha256: Buffer | null = null;
  async function* compressedChunks(): AsyncGenerator<Uint8Array> {
    for await (const chunk of compressor as AsyncIterable<Buffer>) {
      if (signal?.aborted) {
        throw signal.reason ?? new Error("upload aborted");
      }
      fileHasher.update(chunk);
      yield chunk;
    }
    if (signal?.aborted) {
      throw signal.reason ?? new Error("upload aborted");
    }
    await childDone;
    if (narSize !== info.narSize) {
      throw new Error(
        `NAR size mismatch for ${info.path}: nix path-info reported ${info.narSize}, dump produced ${narSize}`,
      );
    }
    fileSha256 = fileHasher.digest();
  }

  try {
    const { manifestDigest, fileSize } = await oci.uploadNarStream(
      repository,
      getPushToken,
      compressedChunks(),
      () => encodeHex(fileSha256!),
    );

    return {
      narSha256: narHasher.digest(),
      narSize,
      fileSha256: fileSha256!,
      fileSize,
      manifestDigest,
    };
  } catch (error) {
    cleanup();
    await childDone.catch(() => {});

    throw error;
  } finally {
    signal?.removeEventListener("abort", onAbort);
  }
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T, signal: AbortSignal) => Promise<R>,
): Promise<R[]> {
  const results: R[] = Array.from({ length: items.length });
  const controller = new AbortController();
  let nextIndex = 0;
  let hasError = false;
  let firstError: unknown;

  await Promise.all(
    Array.from(
      { length: Math.min(Math.max(1, concurrency), items.length) },
      async () => {
        while (!hasError && nextIndex < items.length) {
          const idx = nextIndex++;
          try {
            results[idx] = await fn(items[idx], controller.signal);
          } catch (error) {
            if (!hasError) {
              hasError = true;
              firstError = error;
              controller.abort(error);
            }
          }
        }
      },
    ),
  );
  if (hasError) {
    throw firstError;
  }

  return results;
}

export function filterReachableFromBuiltOutputs(
  closure: readonly NixPathInfo[],
  rootPaths: ReadonlySet<string>,
): NixPathInfo[] {
  const byBasename = new Map(
    closure.map((item) => [item.path.slice(11), item]),
  );
  const keep = new Set<string>();
  const queue: NixPathInfo[] = [];

  for (const item of closure) {
    if (
      rootPaths.has(item.path) &&
      item.deriver !== null &&
      !item.ca?.startsWith("fixed:")
    ) {
      keep.add(item.path);
      queue.push(item);
    }
  }
  for (const current of queue) {
    for (const ref of current.references) {
      const dep = byBasename.get(ref);
      if (dep && !keep.has(dep.path)) {
        keep.add(dep.path);
        queue.push(dep);
      }
    }
  }

  return closure.filter((item) => keep.has(item.path));
}

const rawToNixPathInfo = (
  storePath: string,
  item: RawPathInfo,
): NixPathInfo => ({
  path: storePath,
  storeHash: storeHashFromPath(storePath),
  narSize: item.narSize,
  deriver: item.deriver ?? null,
  ca: item.ca ?? null,
  references: normalizeReferences(item.references ?? []),
  signatures: item.signatures ?? [],
});

async function readPathInfoBatch(
  paths: readonly string[],
  onEntry: (info: NixPathInfo) => void,
): Promise<void> {
  const child = spawn("nix", ["path-info", "--json", "--recursive", ...paths], {
    stdio: ["ignore", "pipe", "pipe"],
  });
  child.stdout.setEncoding("utf8");

  let childExited = false;
  let stderr = "";
  child.stderr.on("data", (chunk: Buffer) => {
    stderr = appendBoundedStderr(stderr, chunk);
  });

  const childDone = new Promise<void>((resolve, reject) => {
    child.on("error", (err) => {
      childExited = true;
      reject(err);
    });
    child.on("close", (code, exitSignal) => {
      childExited = true;
      if (code === 0) {
        resolve();
      } else {
        const detail =
          code === null ? `killed by ${exitSignal}` : `exited with ${code}`;
        reject(new Error(`nix path-info ${detail}: ${stderr.trim()}`));
      }
    });
  });
  childDone.catch(() => {});

  // Stream top-level JSON entries one at a time so huge closures never hit execFile maxBuffer
  let container: "object" | "array" | null = null;
  let depth = 0;
  let inString = false;
  let escaped = false;
  let keyBuf = "";
  let readingKey = false;
  let readingValue = false;
  let valueBuf = "";
  let itemBuf = "";

  function flushObjectEntry(): void {
    const rawValue = valueBuf.trim();
    if (keyBuf && rawValue && rawValue !== "null") {
      const parsed = JSON.parse(rawValue) as RawPathInfo;
      onEntry(rawToNixPathInfo(JSON.parse(keyBuf) as string, parsed));
    }
    keyBuf = "";
    valueBuf = "";
    readingValue = false;
  }

  function flushArrayItem(): void {
    const parsed = JSON.parse(itemBuf) as RawPathInfo;
    if (!parsed.path) {
      throw new Error("path-info array item missing `path` field");
    }
    onEntry(rawToNixPathInfo(parsed.path, parsed));
    itemBuf = "";
  }

  function feed(chunk: string): void {
    for (const ch of chunk) {
      if (container === null) {
        if (ch === "{") {
          container = "object";
          depth = 1;
        } else if (ch === "[") {
          container = "array";
          depth = 1;
        } else if (!/\s/.test(ch)) {
          throw new Error(`unexpected token '${ch}' in nix path-info output`);
        }

        continue;
      }

      if (container === "object") {
        if (readingValue) {
          if (!inString && depth === 1 && (ch === "," || ch === "}")) {
            flushObjectEntry();
            if (ch === "}") {
              depth = 0;
            }

            continue;
          }
          valueBuf += ch;
        } else if (readingKey) {
          keyBuf += ch;
        } else if (depth === 1 && !inString) {
          if (ch === '"') {
            readingKey = true;
            keyBuf = '"';
          } else if (ch === ":") {
            readingValue = true;
            valueBuf = "";
          } else if (ch === "}") {
            depth = 0;
          }
        }
      } else if (depth >= 2) {
        itemBuf += ch;
      } else if (!inString && ch === "{") {
        itemBuf = "{";
      }

      if (inString) {
        if (escaped) {
          escaped = false;
        } else if (ch === "\\") {
          escaped = true;
        } else if (ch === '"') {
          inString = false;
          readingKey = false;
        }

        continue;
      }

      if (ch === '"') {
        inString = true;
      } else if (ch === "{" || ch === "[") {
        depth += 1;
      } else if (ch === "}" || ch === "]") {
        depth -= 1;
        if (container === "array" && depth === 1 && itemBuf) {
          flushArrayItem();
        }
      }
    }
  }

  try {
    for await (const chunk of child.stdout as AsyncIterable<string>) {
      feed(chunk);
    }
    await childDone;
  } catch (error) {
    child.stdout.destroy();
    if (!childExited) {
      child.kill();
    }
    await childDone.catch(() => {});

    throw error;
  }
  if (container === null || depth !== 0) {
    throw new Error("truncated JSON in nix path-info output");
  }
}

export async function runPush(options: PushOptions): Promise<void> {
  const log = options.log ?? createLogger();
  const { theme } = log;
  const startedAt = Date.now();
  const rawPaths = await collectInputPaths(options);
  if (rawPaths.length === 0) {
    log.info("No store paths provided; nothing to push.");

    return;
  }

  // Batch path-info calls to stay under OS ARG_MAX limits on large closures
  const closureByPath = new Map<string, NixPathInfo>();
  for (let i = 0; i < rawPaths.length; i += pathInfoBatchSize) {
    await readPathInfoBatch(
      rawPaths.slice(i, i + pathInfoBatchSize),
      (item) => {
        closureByPath.set(item.path, item);
      },
    );
  }
  const rawClosure = [...closureByPath.values()].sort((a, b) =>
    a.path.localeCompare(b.path),
  );
  const closure = options.excludeUnreferencedFods
    ? filterReachableFromBuiltOutputs(rawClosure, new Set(rawPaths))
    : rawClosure;
  const skippedFods = rawClosure.length - closure.length;

  const candidates =
    options.skipSignedBy.length === 0
      ? closure
      : closure.filter(
          (item) =>
            !item.signatures.some((sig) =>
              options.skipSignedBy.some((prefix) => sig.startsWith(prefix)),
            ),
        );
  const skippedUpstream = closure.length - candidates.length;
  const skipSummary = [
    skippedFods > 0 ? `fod-skipped=${skippedFods}` : "",
    skippedUpstream > 0 ? `upstream-skipped=${skippedUpstream}` : "",
  ].filter(Boolean);

  if (candidates.length === 0) {
    log.info(
      `Nothing to upload: 0 candidate paths ${theme.muted(`(${[...skipSummary, `closure=${rawClosure.length}`].join(", ")})`)}`,
    );

    return;
  }

  const serverUrl = stripTrailingSlash(options.server);
  const auth = resolveAuth(serverUrl, options);

  let plan!: PlanResponse;
  const missingHashes = new Set<string>();
  for (let i = 0; i < candidates.length; i += PLAN_BATCH_SIZE) {
    const slice = candidates.slice(i, i + PLAN_BATCH_SIZE);
    const pagePlan = await postJson<PlanResponse>(
      `${serverUrl}/api/v1/uploads/plan`,
      auth.getBearer,
      {
        owner: options.owner,
        store_paths: slice.map((item) => item.path),
      } satisfies PlanRequest,
    );
    plan = pagePlan;
    for (const hash of pagePlan.missing) {
      missingHashes.add(hash);
    }
  }
  plan = { ...plan, missing: [...missingHashes] };

  const alreadyCached = candidates.length - plan.missing.length;
  const planMeta = [
    ...skipSummary,
    `closure=${closure.length}`,
    `scope=${plan.scope}`,
    `repo=${plan.ghcr_repository}`,
  ];

  if (plan.missing.length === 0) {
    log.info(
      `Nothing to upload: ${alreadyCached} already cached ${theme.muted(`(${planMeta.join(", ")})`)}`,
    );

    return;
  }

  const uploadEntry = log.step(
    `Uploading ${theme.bold(String(plan.missing.length))} store paths to ${theme.bold(plan.ghcr_repository)} ${theme.muted(`(cached=${alreadyCached}, ${planMeta.slice(0, -1).join(", ")}, jobs=${options.jobs})`)}`,
  );

  const oci = new OciClient(plan.registry);
  const getPushToken =
    auth.kind === "oidc"
      ? createCachedToken(() =>
          oci.exchangeToken(plan.ghcr_repository, "pull,push", [
            "x-access-token",
            auth.githubToken,
          ]),
        )
      : createCachedToken(async () => {
          const refreshed = await postJson<PlanResponse>(
            `${serverUrl}/api/v1/uploads/plan`,
            auth.getBearer,
            { owner: options.owner, store_paths: [] } satisfies PlanRequest,
          );
          if (!refreshed.ghcr_token) {
            throw new Error("upload plan response did not include ghcr_token");
          }

          return refreshed.ghcr_token;
        }, plan.ghcr_token);

  const byHash = new Map(candidates.map((item) => [item.storeHash, item]));
  const missingInfos = plan.missing.map((hash) => {
    const info = byHash.get(hash);
    if (!info) {
      throw new Error(`upload plan returned unknown store hash '${hash}'`);
    }

    return info;
  });
  const batches = groupByDependencyOrder(missingInfos, COMMIT_BATCH_SIZE);

  let uploadedCount = 0;
  let uploadedBytes = 0;
  let uploadedNarBytes = 0;
  let totalCommitted = 0;

  for (const [batchIdx, chunk] of batches.entries()) {
    const batchIndex = batchIdx + 1;
    const entries = await mapWithConcurrency(
      chunk,
      options.jobs,
      async (info, signal): Promise<CommitEntry> => {
        const uploaded = await uploadCompressedNar(
          oci,
          plan.ghcr_repository,
          getPushToken,
          info,
          options.zstdLevel,
          signal,
        );
        const blobDigest = encodeHex(uploaded.fileSha256);

        uploadedCount += 1;
        uploadedBytes += uploaded.fileSize;
        uploadedNarBytes += uploaded.narSize;
        uploadEntry.line(
          `[${uploadedCount}/${missingInfos.length}] ${formatStorePath(theme, info.path)} (${formatBytes(uploaded.fileSize)} / ${formatBytes(uploaded.narSize)} NAR)`,
        );

        return {
          store_path: info.path,
          nar_hash: formatSha256NixBase32(uploaded.narSha256),
          nar_size: uploaded.narSize,
          file_hash: formatSha256NixBase32(uploaded.fileSha256),
          file_size: uploaded.fileSize,
          manifest_digest: uploaded.manifestDigest,
          blob_digest: blobDigest,
          deriver: info.deriver,
          references: info.references,
        };
      },
    );

    const committed = await postJson<CommitResponse>(
      `${serverUrl}/api/v1/uploads/commit`,
      auth.getBearer,
      { owner: options.owner, entries } satisfies CommitRequest,
    );
    totalCommitted += committed.committed;
    if (batches.length > 1) {
      uploadEntry.line(
        `Committed batch ${batchIndex}/${batches.length} (${committed.committed} paths)`,
      );
    }
  }

  log.success(
    `Committed ${theme.bold(String(totalCommitted))} store paths ${theme.muted(`(${formatBytes(uploadedBytes)} / ${formatBytes(uploadedNarBytes)} NAR in ${formatDurationMs(Date.now() - startedAt)})`)} to ${theme.accent(serverUrl)} ${theme.muted(`(scope=${plan.scope}, owner=${plan.owner}, repo=${plan.ghcr_repository})`)}`,
  );
}
