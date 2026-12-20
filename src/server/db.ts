import { MAIN_SCOPE, prScope } from "../shared/format.ts";
import { storePathBasename } from "../shared/nix-format.ts";
import type {
  BlockedBlob,
  OwnerStatusSummary,
  PrScopeSummary,
  StorePathSummary,
} from "../shared/protocol.ts";
import type { LoadedOwner } from "./config.ts";

export const TOUCH_THROTTLE_SECONDS = 86_400;

const SQL_BIND_CHUNK = 80;
const COMMIT_BATCH_SIZE = 40;
const EVICT_PAGE_SIZE = 1000;
const JSON_EACH_CHUNK = 5000;
const prScopeExpr = (prefix = "") =>
  `'pr:' || ${prefix}owner_id || ':' || ${prefix}repo || ':' || ${prefix}pr_number`;
const PR_SCOPE_EXPR = prScopeExpr();
const UNREFERENCED_MANIFESTS_SELECT = `SELECT id, manifest_digest AS manifestDigest
  FROM blobs
  WHERE owner_id = ?1
    AND ghcr_package = ?2
    AND ref_count = 0
    AND gc_blocked = 0
    AND ghcr_version_id IS NULL`;
const BLOB_SELECT =
  "b.id, b.owner_id AS ownerId, b.ghcr_package AS ghcrPackage, b.manifest_digest AS manifestDigest, b.blob_digest AS blobDigest, b.ghcr_version_id AS ghcrVersionId";

export type SqlParam = string | number | null;
export interface SqlStatement {
  sql: string;
  params?: readonly SqlParam[];
  wantRows?: boolean;
}
export interface SqlRunResult {
  changes: number;
  rows?: Record<string, unknown>[];
}
export interface StorePathKey {
  scope: string;
  storeHash: string;
}
export interface CommitResult {
  committed: number;
  overwritten: StorePathKey[];
}

export interface SqlDatabase {
  readonly maxBindParams?: number;
  first: <T>(sql: string, params?: readonly SqlParam[]) => Promise<T | null>;
  all: <T>(sql: string, params?: readonly SqlParam[]) => Promise<T[]>;
  run: (sql: string, params?: readonly SqlParam[]) => Promise<SqlRunResult>;
  batch: (
    statements: readonly SqlStatement[],
  ) => Promise<readonly SqlRunResult[]>;
}

export interface CloseableSqlDatabase extends SqlDatabase {
  close: () => void;
}

export type D1Queryable = Pick<D1Database, "prepare" | "batch">;

export function d1Adapter(db: D1Queryable): SqlDatabase {
  const prepare = (sql: string, params: readonly SqlParam[] = []) =>
    params.length > 0 ? db.prepare(sql).bind(...params) : db.prepare(sql);

  return {
    first: <T>(sql: string, params?: readonly SqlParam[]) =>
      prepare(sql, params).first<T>(),
    all: async <T>(sql: string, params?: readonly SqlParam[]): Promise<T[]> =>
      (await prepare(sql, params).all<T>()).results,
    run: async (sql: string, params?: readonly SqlParam[]) => {
      const res = await prepare(sql, params).run();

      return {
        changes:
          res.results.length > 0 ? res.results.length : (res.meta.changes ?? 0),
      };
    },
    async batch(statements: readonly SqlStatement[]) {
      if (statements.length === 0) {
        return [];
      }
      const results = await db.batch(
        statements.map((s) => prepare(s.sql, s.params)),
      );

      return results.map((res, i) => ({
        changes:
          res.results.length > 0 ? res.results.length : (res.meta.changes ?? 0),
        ...(statements[i]?.wantRows
          ? { rows: res.results as Record<string, unknown>[] }
          : {}),
      }));
    },
  };
}

export interface BlobRecord {
  id: number;
  ownerId: string;
  ghcrPackage: string;
  manifestDigest: string;
  blobDigest: string;
  ghcrVersionId: number | null;
}

export interface UnreferencedBlobRecord extends BlobRecord {
  createdAt: number;
}

export interface StoredNarInfo {
  id: number;
  storePath: string;
  narHash: string;
  narSize: number;
  fileHash: string;
  fileSize: number;
  blobDigest: string;
  deriver: string | null;
  references: string[];
  signature: string;
  lastAccessedAt: number;
}

export interface CommitRecord {
  ownerId: string;
  scope: string;
  prInfo: { repo: string; number: number } | null;
  ghcrPackage: string;
  manifestDigest: string;
  blobDigest: string;
  fileSize: number;
  storeHash: string;
  storePath: string;
  narHash: string;
  narSize: number;
  fileHash: string;
  deriver: string | null;
  references: string[];
  signature: string;
  now: number;
}

export interface CacheStats {
  mainPaths: number;
  prPaths: number;
  activePrs: number;
}

export interface GcScheduleState {
  lastMainLruAt: number;
  lastOrphanSweepAt: number;
}

export interface GcPackageCursor {
  nextOffset: number;
  scanStartedAt: number;
}

const bindChunk = (db: SqlDatabase): number =>
  db.maxBindParams ?? SQL_BIND_CHUNK;

function chunks<T>(items: readonly T[], size = SQL_BIND_CHUNK): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(items.slice(i, i + size));
  }

  return out;
}

const placeholders = (count: number, offset = 1): string =>
  Array.from({ length: count }, (_, i) => `?${i + offset}`).join(", ");

export async function existingStoreHashes(
  db: SqlDatabase,
  scope: string,
  hashes: readonly string[],
): Promise<Set<string>> {
  const present = new Set<string>();
  const isMain = scope === MAIN_SCOPE;
  for (const chunk of chunks(hashes, bindChunk(db))) {
    const rows = await db.all<{ store_hash: string }>(
      isMain
        ? `SELECT store_hash FROM store_paths
           WHERE scope = 'main' AND store_hash IN (${placeholders(chunk.length)})`
        : `SELECT DISTINCT store_hash FROM store_paths
           WHERE scope IN (?1, 'main') AND store_hash IN (${placeholders(chunk.length, 2)})`,
      isMain ? chunk : [scope, ...chunk],
    );
    for (const row of rows) {
      present.add(row.store_hash);
    }
  }

  return present;
}

export async function commitEntries(
  db: SqlDatabase,
  records: readonly CommitRecord[],
  touchThrottleSeconds: number = TOUCH_THROTTLE_SECONDS,
): Promise<CommitResult> {
  if (records.length === 0) {
    return { committed: 0, overwritten: [] };
  }

  const overwritten: StorePathKey[] = [];
  const seenOverwritten = new Set<string>();
  for (const recordChunk of chunks(records, COMMIT_BATCH_SIZE)) {
    const hashesByScope = new Map<string, Set<string>>();
    for (const r of recordChunk) {
      let hashes = hashesByScope.get(r.scope);
      if (!hashes) {
        hashes = new Set();
        hashesByScope.set(r.scope, hashes);
      }
      hashes.add(r.storeHash);
    }

    for (const [scope, hashSet] of hashesByScope) {
      for (const hashChunk of chunks([...hashSet], bindChunk(db))) {
        const existingRows = await db.all<{ storeHash: string }>(
          `SELECT store_hash AS storeHash FROM store_paths
           WHERE scope = ?1 AND store_hash IN (${placeholders(hashChunk.length, 2)})`,
          [scope, ...hashChunk],
        );
        for (const row of existingRows) {
          const key = `${scope}\0${row.storeHash}`;
          if (!seenOverwritten.has(key)) {
            seenOverwritten.add(key);
            overwritten.push({ scope, storeHash: row.storeHash });
          }
        }
      }
    }

    const blobUpserts = new Map<string, SqlStatement>();
    const pathUpserts: SqlStatement[] = [];
    const prUpserts = new Map<string, SqlStatement>();

    for (const r of recordChunk) {
      blobUpserts.set(`${r.ownerId}\0${r.ghcrPackage}\0${r.blobDigest}`, {
        sql: `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, created_at)
              VALUES (?1, ?2, ?3, ?4, ?5, ?6)
              ON CONFLICT(owner_id, ghcr_package, blob_digest) DO UPDATE SET
                manifest_digest = excluded.manifest_digest,
                file_size = excluded.file_size,
                ghcr_version_id = CASE
                  WHEN manifest_digest != excluded.manifest_digest THEN NULL
                  ELSE ghcr_version_id
                END,
                gc_blocked = 0,
                gc_block_reason = NULL
              WHERE manifest_digest != excluded.manifest_digest
                 OR file_size != excluded.file_size
                 OR gc_blocked != 0
                 OR gc_block_reason IS NOT NULL`,
        params: [
          r.ownerId,
          r.ghcrPackage,
          r.manifestDigest,
          r.blobDigest,
          r.fileSize,
          r.now,
        ],
      });
      pathUpserts.push({
        sql: `INSERT INTO store_paths (
                scope, store_hash, store_path, nar_hash, nar_size,
                file_hash, blob_id, deriver, references_json, signature,
                created_at, last_accessed_at
              ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                (SELECT id FROM blobs WHERE owner_id = ?7 AND ghcr_package = ?8 AND blob_digest = ?9),
                ?10, ?11, ?12, ?13, ?13
              )
              ON CONFLICT(scope, store_hash) DO UPDATE SET
                store_path = excluded.store_path,
                nar_hash = excluded.nar_hash,
                nar_size = excluded.nar_size,
                file_hash = excluded.file_hash,
                blob_id = excluded.blob_id,
                deriver = excluded.deriver,
                references_json = excluded.references_json,
                signature = excluded.signature,
                last_accessed_at = excluded.last_accessed_at
              WHERE store_path != excluded.store_path
                 OR nar_hash != excluded.nar_hash
                 OR nar_size != excluded.nar_size
                 OR file_hash != excluded.file_hash
                 OR blob_id != excluded.blob_id
                 OR deriver IS NOT excluded.deriver
                 OR references_json != excluded.references_json
                 OR signature != excluded.signature
                 OR last_accessed_at <= excluded.last_accessed_at - MAX(1, ?14)`,
        params: [
          r.scope,
          r.storeHash,
          r.storePath,
          r.narHash,
          r.narSize,
          r.fileHash,
          r.ownerId,
          r.ghcrPackage,
          r.blobDigest,
          r.deriver,
          JSON.stringify(r.references),
          r.signature,
          r.now,
          touchThrottleSeconds,
        ],
      });

      if (r.prInfo) {
        prUpserts.set(r.scope, {
          sql: `INSERT INTO pr_scopes (owner_id, repo, pr_number, updated_at)
                VALUES (?1, ?2, ?3, ?4)
                ON CONFLICT(owner_id, repo, pr_number) DO UPDATE SET
                  updated_at = excluded.updated_at
                WHERE updated_at < excluded.updated_at`,
          params: [r.ownerId, r.prInfo.repo, r.prInfo.number, r.now],
        });
      }
    }

    await db.batch([
      ...blobUpserts.values(),
      ...pathUpserts,
      ...prUpserts.values(),
    ]);
  }

  return { committed: records.length, overwritten };
}

export async function getNarInfo(
  db: SqlDatabase,
  scope: string,
  storeHash: string,
): Promise<StoredNarInfo | null> {
  const isMain = scope === MAIN_SCOPE;
  const row = await db.first<
    Omit<StoredNarInfo, "references"> & { references_json: string }
  >(
    `SELECT sp.id, sp.store_path AS storePath, sp.nar_hash AS narHash,
            sp.nar_size AS narSize, sp.file_hash AS fileHash,
            b.file_size AS fileSize, b.blob_digest AS blobDigest,
            sp.deriver, sp.references_json, sp.signature,
            sp.last_accessed_at AS lastAccessedAt
     FROM store_paths sp
     JOIN blobs b ON b.id = sp.blob_id
     WHERE ${
       isMain
         ? "sp.scope = 'main' AND sp.store_hash = ?1"
         : "sp.scope IN (?1, 'main') AND sp.store_hash = ?2 ORDER BY CASE WHEN sp.scope = ?1 THEN 0 ELSE 1 END"
     }
     LIMIT 1`,
    isMain ? [storeHash] : [scope, storeHash],
  );
  if (!row) {
    return null;
  }

  const { references_json, ...rest } = row;

  return { ...rest, references: JSON.parse(references_json) as string[] };
}

export interface DownloadBlobRecord extends BlobRecord {
  storePathId: number;
  lastAccessedAt: number;
}

export function getBlobForDownload(
  db: SqlDatabase,
  scope: string,
  blobDigest: string,
): Promise<DownloadBlobRecord | null> {
  const isMain = scope === MAIN_SCOPE;

  return db.first<DownloadBlobRecord>(
    `SELECT ${BLOB_SELECT}, sp.id AS storePathId, sp.last_accessed_at AS lastAccessedAt
     FROM blobs b
     JOIN store_paths sp ON sp.blob_id = b.id
     -- Unary + disqualifies scope indexes so SQLite always probes idx_store_paths_blob_id(blob_id)
     WHERE b.blob_digest = ?1 AND ${
       isMain
         ? "+sp.scope = 'main'"
         : "+sp.scope IN (?2, 'main') ORDER BY CASE WHEN sp.scope = ?2 THEN 0 ELSE 1 END"
     }
     LIMIT 1`,
    isMain ? [blobDigest] : [blobDigest, scope],
  );
}

export async function touchAccessedThrottled(
  db: SqlDatabase,
  id: number,
  now: number,
  touchThrottleSeconds: number = TOUCH_THROTTLE_SECONDS,
): Promise<void> {
  await db.run(
    `UPDATE store_paths SET last_accessed_at = ?1
     WHERE id = ?2 AND last_accessed_at < ?3`,
    [now, id, now - touchThrottleSeconds],
  );
}

export async function deletePrScope(
  db: SqlDatabase,
  ownerId: string,
  repo: string,
  prNumber: number,
): Promise<StorePathKey[]> {
  const [pathsRes] = await db.batch([
    {
      sql: "DELETE FROM store_paths WHERE scope = ?1 RETURNING scope, store_hash AS storeHash",
      params: [prScope(ownerId, repo, prNumber)],
      wantRows: true,
    },
    {
      sql: "DELETE FROM pr_scopes WHERE owner_id = ?1 AND repo = ?2 AND pr_number = ?3",
      params: [ownerId, repo, prNumber],
    },
  ]);

  return (pathsRes?.rows as StorePathKey[] | undefined) ?? [];
}

export async function evictExpiredPrScopes(
  db: SqlDatabase,
  cutoffTs: number,
  dryRun: boolean,
  onEvicted?: (keys: StorePathKey[]) => void | Promise<void>,
): Promise<number> {
  const hasExpired = await db.first<{ found: number }>(
    "SELECT 1 AS found FROM pr_scopes WHERE updated_at < ?1 LIMIT 1",
    [cutoffTs],
  );
  if (!hasExpired) {
    return 0;
  }

  const expiredSubquery = `SELECT ${PR_SCOPE_EXPR} FROM pr_scopes WHERE updated_at < ?1`;
  if (dryRun) {
    const row = await db.first<{ count: number }>(
      `SELECT COUNT(*) AS count FROM store_paths WHERE scope IN (${expiredSubquery})`,
      [cutoffTs],
    );

    return row?.count ?? 0;
  }

  const wantRows = Boolean(onEvicted);
  const [pathsRes] = await db.batch([
    {
      sql: `DELETE FROM store_paths WHERE scope IN (${expiredSubquery}) RETURNING ${wantRows ? "scope, store_hash AS storeHash" : "1"}`,
      params: [cutoffTs],
      wantRows,
    },
    {
      sql: "DELETE FROM pr_scopes WHERE updated_at < ?1",
      params: [cutoffTs],
    },
  ]);
  if (onEvicted && pathsRes?.rows?.length) {
    await onEvicted(pathsRes.rows as unknown as StorePathKey[]);
  }

  return pathsRes?.changes ?? 0;
}

export async function evictStaleMainPaths(
  db: SqlDatabase,
  cutoffTs: number,
  dryRun: boolean,
  onEvicted?: (keys: StorePathKey[]) => void | Promise<void>,
): Promise<number> {
  const hasStale = await db.first<{ found: number }>(
    "SELECT 1 AS found FROM store_paths WHERE scope = 'main' AND last_accessed_at < ?1 LIMIT 1",
    [cutoffTs],
  );
  if (!hasStale) {
    return 0;
  }

  const epochRow = await db.first<{ commitEpoch: number }>(
    "SELECT commit_epoch AS commitEpoch FROM cache_stats WHERE id = 1",
  );
  const commitEpoch = epochRow?.commitEpoch ?? 0;

  const nodes: {
    id: number;
    basename: string;
    lastAccessedAt: number;
    references: string[];
  }[] = [];
  interface MainPathRow {
    id: number;
    store_path: string;
    last_accessed_at: number;
    references_json: string;
  }
  let lastAccessedCursor: number | null = null;
  let lastIdCursor = 0;
  for (;;) {
    const page: MainPathRow[] = await db.all<MainPathRow>(
      lastAccessedCursor === null
        ? `SELECT id, store_path, last_accessed_at, references_json
           FROM store_paths
           WHERE scope = 'main'
           ORDER BY last_accessed_at DESC, id DESC
           LIMIT ?1`
        : `SELECT id, store_path, last_accessed_at, references_json
           FROM store_paths
           WHERE scope = 'main'
             AND (last_accessed_at < ?1 OR (last_accessed_at = ?1 AND id < ?2))
           ORDER BY last_accessed_at DESC, id DESC
           LIMIT ?3`,
      lastAccessedCursor === null
        ? [EVICT_PAGE_SIZE]
        : [lastAccessedCursor, lastIdCursor, EVICT_PAGE_SIZE],
    );
    for (const row of page) {
      nodes.push({
        id: row.id,
        basename: storePathBasename(row.store_path),
        lastAccessedAt: row.last_accessed_at,
        references: JSON.parse(row.references_json) as string[],
      });
    }
    if (page.length < EVICT_PAGE_SIZE) {
      break;
    }
    const tail = page.at(-1)!;
    lastAccessedCursor = tail.last_accessed_at;
    lastIdCursor = tail.id;
  }

  const byBasename = new Map(nodes.map((node, i) => [node.basename, i]));
  const liveRoots: { idx: number; ts: number }[] = [];
  for (const [i, node] of nodes.entries()) {
    if (node.lastAccessedAt >= cutoffTs) {
      liveRoots.push({ idx: i, ts: node.lastAccessedAt });
    }
  }

  // Active PR overlays depend on main paths without duplicating them; pin their transitive main deps
  const pinnedPrRoots = new Set<number>();
  let lastPrId = 0;
  const joinedPrScopeExpr = prScopeExpr("ps.");
  for (;;) {
    const prRows = await db.all<{ id: number; references_json: string }>(
      `SELECT sp.id, sp.references_json
       FROM pr_scopes ps
       JOIN store_paths sp ON sp.scope = ${joinedPrScopeExpr}
       WHERE sp.id > ?1
       ORDER BY sp.id
       LIMIT ?2`,
      [lastPrId, EVICT_PAGE_SIZE],
    );
    for (const prRow of prRows) {
      for (const ref of JSON.parse(prRow.references_json) as string[]) {
        const depIdx = byBasename.get(ref);
        if (
          depIdx !== undefined &&
          nodes[depIdx].lastAccessedAt < cutoffTs &&
          !pinnedPrRoots.has(depIdx)
        ) {
          pinnedPrRoots.add(depIdx);
          liveRoots.push({ idx: depIdx, ts: cutoffTs });
        }
      }
    }
    if (prRows.length < EVICT_PAGE_SIZE) {
      break;
    }
    lastPrId = prRows.at(-1)!.id;
  }

  liveRoots.sort((a, b) => b.ts - a.ts);

  const effectiveTs = new Float64Array(nodes.length);
  const visited = new Uint8Array(nodes.length);
  const queue: number[] = [];

  for (const root of liveRoots) {
    if (visited[root.idx] === 1) {
      continue;
    }
    visited[root.idx] = 1;
    effectiveTs[root.idx] = root.ts;
    queue.length = 0;
    queue.push(root.idx);

    for (const idx of queue) {
      for (const ref of nodes[idx].references) {
        const depIdx = byBasename.get(ref);
        if (depIdx !== undefined && visited[depIdx] === 0) {
          visited[depIdx] = 1;
          effectiveTs[depIdx] = root.ts;
          queue.push(depIdx);
        }
      }
    }
  }

  const victimIds: number[] = [];
  const refreshedByTs = new Map<number, number[]>();
  for (const [i, node] of nodes.entries()) {
    if (visited[i] === 0) {
      victimIds.push(node.id);
    } else if (
      node.lastAccessedAt < cutoffTs &&
      effectiveTs[i] > node.lastAccessedAt
    ) {
      let ids = refreshedByTs.get(effectiveTs[i]);
      if (!ids) {
        ids = [];
        refreshedByTs.set(effectiveTs[i], ids);
      }
      ids.push(node.id);
    }
  }

  if (dryRun || (victimIds.length === 0 && refreshedByTs.size === 0)) {
    return victimIds.length;
  }

  const wantRows = Boolean(onEvicted);
  const deleteStatements: SqlStatement[] = chunks(victimIds, bindChunk(db)).map(
    (chunk) => ({
      sql: `DELETE FROM store_paths
            WHERE id IN (${placeholders(chunk.length)})
              AND last_accessed_at < ?${chunk.length + 1}
              AND (SELECT commit_epoch FROM cache_stats WHERE id = 1) = ?${chunk.length + 2}
            RETURNING ${wantRows ? "scope, store_hash AS storeHash" : "1"}`,
      params: [...chunk, cutoffTs, commitEpoch],
      wantRows,
    }),
  );
  const refreshStatements: SqlStatement[] = [];
  for (const [ts, ids] of refreshedByTs) {
    for (const chunk of chunks(ids, bindChunk(db))) {
      refreshStatements.push({
        sql: `UPDATE store_paths SET last_accessed_at = ?1 WHERE id IN (${placeholders(chunk.length, 2)}) AND last_accessed_at < ?1`,
        params: [ts, ...chunk],
      });
    }
  }

  let removed = 0;
  const evictedKeys: StorePathKey[] = [];
  for (const batch of chunks(deleteStatements)) {
    const results = await db.batch(batch);
    for (const res of results) {
      removed += res.changes;
      if (onEvicted && res.rows?.length) {
        evictedKeys.push(...(res.rows as unknown as StorePathKey[]));
      }
    }
  }
  for (const batch of chunks(refreshStatements)) {
    await db.batch(batch);
  }
  if (onEvicted && evictedKeys.length > 0) {
    await onEvicted(evictedKeys);
  }

  return removed;
}

export async function countUnreferencedBlobs(
  db: SqlDatabase,
  ownerId: string,
): Promise<number> {
  const row = await db.first<{ count: number }>(
    `SELECT COUNT(*) AS count
     FROM blobs
     WHERE owner_id = ?1
       AND ref_count = 0
       AND gc_blocked = 0`,
    [ownerId],
  );

  return row?.count ?? 0;
}

export const listUnreferencedBlobs = (
  db: SqlDatabase,
  ownerId: string,
  limit?: number,
): Promise<UnreferencedBlobRecord[]> =>
  db.all<UnreferencedBlobRecord>(
    `SELECT ${BLOB_SELECT}, b.created_at AS createdAt
     FROM blobs b
     WHERE b.owner_id = ?1
       AND b.ref_count = 0
       AND b.gc_blocked = 0
     ORDER BY (b.ghcr_version_id IS NULL) ASC, b.id DESC${limit === undefined ? "" : "\n     LIMIT ?2"}`,
    limit === undefined ? [ownerId] : [ownerId, limit],
  );

export async function listUnreferencedBlobsByManifests(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
  digests: readonly string[],
): Promise<{ id: number; manifestDigest: string }[]> {
  if (digests.length === 0) {
    return [];
  }
  if (digests.length <= bindChunk(db)) {
    return db.all<{ id: number; manifestDigest: string }>(
      `${UNREFERENCED_MANIFESTS_SELECT}
         AND manifest_digest IN (${placeholders(digests.length, 3)})`,
      [ownerId, ghcrPackage, ...digests],
    );
  }

  // Use json_each for large digest sets to avoid hitting D1's per-invocation query cap
  const matches: { id: number; manifestDigest: string }[] = [];
  for (const chunk of chunks(digests, JSON_EACH_CHUNK)) {
    const rows = await db.all<{ id: number; manifestDigest: string }>(
      `${UNREFERENCED_MANIFESTS_SELECT}
         AND manifest_digest IN (SELECT value FROM json_each(?3))`,
      [ownerId, ghcrPackage, JSON.stringify(chunk)],
    );
    matches.push(...rows);
  }

  return matches;
}

export async function getOwnerGcPackageCursors(
  db: SqlDatabase,
  ownerId: string,
): Promise<Map<string, GcPackageCursor>> {
  const rows = await db.all<{
    ghcrPackage: string;
    nextOffset: number;
    scanStartedAt: number;
  }>(
    `SELECT ghcr_package AS ghcrPackage,
            next_offset AS nextOffset,
            scan_started_at AS scanStartedAt
     FROM gc_package_cursors
     WHERE owner_id = ?1`,
    [ownerId],
  );

  return new Map(
    rows.map(({ ghcrPackage, nextOffset, scanStartedAt }) => [
      ghcrPackage,
      { nextOffset, scanStartedAt },
    ]),
  );
}

export async function saveGcPackageCursor(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
  nextOffset: number,
  scanStartedAt: number,
): Promise<void> {
  await db.run(
    `INSERT INTO gc_package_cursors (owner_id, ghcr_package, next_offset, scan_started_at)
     VALUES (?1, ?2, ?3, ?4)
     ON CONFLICT(owner_id, ghcr_package) DO UPDATE SET
       next_offset = excluded.next_offset,
       scan_started_at = excluded.scan_started_at
     WHERE excluded.scan_started_at > scan_started_at
        OR (excluded.scan_started_at = scan_started_at
            AND excluded.next_offset != next_offset)`,
    [ownerId, ghcrPackage, nextOffset, scanStartedAt],
  );
}

export async function shiftGcPackageCursor(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
  deletedCount: number,
  scanStartedAt: number,
): Promise<void> {
  await db.run(
    `UPDATE gc_package_cursors
     SET next_offset = MAX(0, next_offset - ?3)
     WHERE owner_id = ?1
       AND ghcr_package = ?2
       AND scan_started_at = ?4
       AND next_offset > 0`,
    [ownerId, ghcrPackage, deletedCount, scanStartedAt],
  );
}

export async function deleteGcPackageCursor(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
): Promise<void> {
  await db.run(
    "DELETE FROM gc_package_cursors WHERE owner_id = ?1 AND ghcr_package = ?2",
    [ownerId, ghcrPackage],
  );
}

export async function listOwnerPackages(
  db: SqlDatabase,
  ownerId: string,
): Promise<string[]> {
  const rows = await db.all<{ ghcr_package: string }>(
    `WITH RECURSIVE pkgs(pkg) AS (
       SELECT MIN(ghcr_package) FROM blobs WHERE owner_id = ?1
       UNION ALL
       SELECT (
         SELECT MIN(ghcr_package) FROM blobs
         WHERE owner_id = ?1 AND ghcr_package > pkgs.pkg
       )
       FROM pkgs
       WHERE pkgs.pkg IS NOT NULL
     )
     SELECT pkg AS ghcr_package FROM pkgs WHERE pkg IS NOT NULL`,
    [ownerId],
  );

  return rows.map((row) => row.ghcr_package);
}

export async function existingManifestDigests(
  db: SqlDatabase,
  ownerId: string,
  ghcrPackage: string,
  digests: readonly string[],
): Promise<Set<string>> {
  const present = new Set<string>();
  for (const chunk of chunks(digests, bindChunk(db))) {
    const rows = await db.all<{ manifest_digest: string }>(
      `SELECT manifest_digest FROM blobs
       WHERE owner_id = ?1 AND ghcr_package = ?2
         AND manifest_digest IN (${placeholders(chunk.length, 3)})`,
      [ownerId, ghcrPackage, ...chunk],
    );
    for (const row of rows) {
      present.add(row.manifest_digest);
    }
  }

  return present;
}

export async function getBlobsEpoch(db: SqlDatabase): Promise<number> {
  const row = await db.first<{ blobsEpoch: number }>(
    "SELECT blobs_epoch AS blobsEpoch FROM cache_stats WHERE id = 1",
  );

  return row?.blobsEpoch ?? 0;
}

export async function getGcScheduleState(
  db: SqlDatabase,
): Promise<GcScheduleState> {
  const row = await db.first<GcScheduleState>(
    `SELECT last_main_lru_at AS lastMainLruAt,
            last_orphan_sweep_at AS lastOrphanSweepAt
     FROM cache_stats
     WHERE id = 1`,
  );

  return row ?? { lastMainLruAt: 0, lastOrphanSweepAt: 0 };
}

export async function recordGcScheduleState(
  db: SqlDatabase,
  updates: Partial<GcScheduleState>,
): Promise<void> {
  const sets: string[] = [];
  const params: SqlParam[] = [];
  if (updates.lastMainLruAt !== undefined) {
    params.push(updates.lastMainLruAt);
    sets.push(`last_main_lru_at = ?${params.length}`);
  }
  if (updates.lastOrphanSweepAt !== undefined) {
    params.push(updates.lastOrphanSweepAt);
    sets.push(`last_orphan_sweep_at = ?${params.length}`);
  }
  if (sets.length === 0) {
    return;
  }

  await db.run(
    `UPDATE cache_stats SET ${sets.join(", ")} WHERE id = 1`,
    params,
  );
}

export async function cacheBlobVersionIds(
  db: SqlDatabase,
  entries: readonly { blobId: number; versionId: number }[],
): Promise<number> {
  if (entries.length === 0) {
    return 0;
  }

  const statements: SqlStatement[] = entries.map(({ blobId, versionId }) => ({
    sql: "UPDATE blobs SET ghcr_version_id = ?1 WHERE id = ?2 AND ghcr_version_id IS NOT ?1",
    params: [versionId, blobId],
  }));

  let updated = 0;
  for (const chunk of chunks(statements)) {
    const results = await db.batch(chunk);
    for (const res of results) {
      updated += res.changes;
    }
  }

  return updated;
}

export async function deleteBlobIfUnreferenced(
  db: SqlDatabase,
  blobId: number,
): Promise<boolean> {
  const result = await db.run(
    `DELETE FROM blobs
     WHERE id = ?1
       AND ref_count = 0
       AND NOT EXISTS (SELECT 1 FROM store_paths WHERE blob_id = ?1)`,
    [blobId],
  );

  return result.changes > 0;
}

export async function deleteBlobsIfUnreferenced(
  db: SqlDatabase,
  blobIds: readonly number[],
): Promise<number> {
  if (blobIds.length === 0) {
    return 0;
  }

  const statements: SqlStatement[] = chunks(blobIds, bindChunk(db)).map(
    (chunk) => ({
      sql: `DELETE FROM blobs
            WHERE id IN (${placeholders(chunk.length)})
              AND ref_count = 0
              AND NOT EXISTS (SELECT 1 FROM store_paths WHERE blob_id = blobs.id)
            RETURNING 1`,
      params: chunk,
    }),
  );

  let deleted = 0;
  for (const batch of chunks(statements)) {
    const results = await db.batch(batch);
    for (const res of results) {
      deleted += res.changes;
    }
  }

  return deleted;
}

export async function markBlobGcBlocked(
  db: SqlDatabase,
  blobId: number,
  reason: string,
): Promise<void> {
  await db.run(
    `UPDATE blobs SET gc_blocked = 1, gc_block_reason = ?2
     WHERE id = ?1 AND (gc_blocked != 1 OR gc_block_reason IS NOT ?2)`,
    [blobId, reason],
  );
}

export async function cacheStats(db: SqlDatabase): Promise<CacheStats> {
  const row = await db.first<CacheStats>(
    `SELECT
       cs.main_paths AS mainPaths,
       cs.pr_paths AS prPaths,
       (SELECT COUNT(*) FROM pr_scopes) AS activePrs
     FROM cache_stats cs
     WHERE cs.id = 1`,
  );

  return row ?? { mainPaths: 0, prPaths: 0, activePrs: 0 };
}

export async function listOwnerSummaries(
  db: SqlDatabase,
  owners: Iterable<LoadedOwner>,
): Promise<OwnerStatusSummary[]> {
  const sorted = [...owners].sort((a, b) => a.name.localeCompare(b.name));
  if (sorted.length === 0) {
    return [];
  }

  const [prRows, statRows, unrefRows, blockedRows] = await Promise.all([
    db.all<{ owner_id: string; count: number }>(
      "SELECT owner_id, COUNT(*) AS count FROM pr_scopes GROUP BY owner_id",
    ),
    db.all<{
      owner_id: string;
      total_blobs: number;
      total_bytes: number;
    }>("SELECT owner_id, total_blobs, total_bytes FROM owner_stats"),
    db.all<{ owner_id: string; count: number }>(
      `SELECT owner_id, COUNT(*) AS count
       FROM blobs
       WHERE ref_count = 0 AND gc_blocked = 0
       GROUP BY owner_id`,
    ),
    db.all<BlockedBlob & { owner_id: string }>(
      `SELECT owner_id, ghcr_package, manifest_digest, COALESCE(gc_block_reason, '') AS reason
       FROM blobs WHERE gc_blocked = 1
       ORDER BY ghcr_package, manifest_digest`,
    ),
  ]);

  const prsByOwner = new Map(prRows.map((r) => [r.owner_id, r.count]));
  const statsByOwner = new Map(statRows.map((r) => [r.owner_id, r]));
  const unrefByOwner = new Map(unrefRows.map((r) => [r.owner_id, r.count]));
  const blockedByOwner = Map.groupBy(blockedRows, (r) => r.owner_id);

  return sorted.map((owner) => {
    const totals = statsByOwner.get(owner.name);

    return {
      name: owner.name,
      owner_type: owner.ownerType,
      active_prs: prsByOwner.get(owner.name) ?? 0,
      total_blobs: totals?.total_blobs ?? 0,
      total_bytes: totals?.total_bytes ?? 0,
      unreferenced_blobs: unrefByOwner.get(owner.name) ?? 0,
      blocked_blobs: (blockedByOwner.get(owner.name) ?? []).map(
        ({ owner_id: _, ...blob }) => blob,
      ),
    };
  });
}

function buildWhere(clauses: readonly [sql: string, value: SqlParam][]): {
  where: string;
  params: SqlParam[];
} {
  const active: string[] = [];
  const params: SqlParam[] = [];
  for (const [sql, value] of clauses) {
    if (value !== null) {
      params.push(value);
      active.push(sql.replaceAll("?", `?${params.length}`));
    }
  }

  return {
    where: active.length > 0 ? `WHERE ${active.join(" AND ")}` : "",
    params,
  };
}

export type StorePathSort = "accessed" | "size";

export async function listStorePaths(
  db: SqlDatabase,
  ownerId: string | null,
  scope: string | null,
  limit: number,
  query: string | null = null,
  sort: StorePathSort = "accessed",
): Promise<StorePathSummary[]> {
  // When ordering by access time without narrower filters, disqualify blobs(owner_id) so SQLite scans idx_store_paths_accessed.
  const ownerClause =
    sort === "accessed" && scope === null && query === null
      ? "+b.owner_id = ?"
      : "b.owner_id = ?";
  const { where, params } = buildWhere([
    [ownerClause, ownerId],
    ["sp.scope = ?", scope],
    ["INSTR(LOWER(sp.store_path), LOWER(?)) > 0", query],
  ]);
  params.push(limit);

  return db.all<StorePathSummary>(
    `SELECT b.owner_id, sp.scope, sp.store_path, b.file_size, sp.last_accessed_at
     FROM store_paths sp
     JOIN blobs b ON b.id = sp.blob_id
     ${where}
     ORDER BY ${sort === "size" ? "b.file_size DESC" : "sp.last_accessed_at DESC"}, sp.id DESC
     LIMIT ?${params.length}`,
    params,
  );
}

export async function deleteStorePaths(
  db: SqlDatabase,
  filters: {
    ownerId: string | null;
    scope: string | null;
    storeHash: string | null;
    query: string | null;
  },
): Promise<StorePathKey[]> {
  const { where, params } = buildWhere([
    ["blob_id IN (SELECT id FROM blobs WHERE owner_id = ?)", filters.ownerId],
    ["scope = ?", filters.scope],
    ["store_hash = ?", filters.storeHash],
    ["INSTR(LOWER(store_path), LOWER(?)) > 0", filters.query],
  ]);

  return db.all<StorePathKey>(
    `DELETE FROM store_paths ${where} RETURNING scope, store_hash AS storeHash`,
    params,
  );
}

export async function listPrScopes(
  db: SqlDatabase,
  ownerId: string | null,
): Promise<PrScopeSummary[]> {
  const { where, params } = buildWhere([["owner_id = ?", ownerId]]);

  return db.all<PrScopeSummary>(
    `SELECT owner_id, repo, pr_number, updated_at,
            (SELECT COUNT(*) FROM store_paths sp
             WHERE sp.scope = ${PR_SCOPE_EXPR}) AS path_count
     FROM pr_scopes
     ${where}
     ORDER BY updated_at DESC`,
    params,
  );
}
