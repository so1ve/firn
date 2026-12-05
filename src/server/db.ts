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
const PR_SCOPE_EXPR = "'pr:' || owner_id || ':' || repo || ':' || pr_number";
const BLOB_SELECT =
  'b.id, b.owner_id AS "ownerId", b.ghcr_package AS "ghcrPackage", b.manifest_digest AS "manifestDigest", b.blob_digest AS "blobDigest", b.ghcr_version_id AS "ghcrVersionId"';

export type SqlParam = string | number | null;

export interface SqlStatement {
  sql: string;
  params?: readonly SqlParam[];
}

export interface SqlRunResult {
  changes: number;
}

export interface SqlDatabase {
  dialect: "sqlite" | "postgres";
  first: <T>(sql: string, params?: readonly SqlParam[]) => Promise<T | null>;
  all: <T>(sql: string, params?: readonly SqlParam[]) => Promise<T[]>;
  run: (sql: string, params?: readonly SqlParam[]) => Promise<SqlRunResult>;
  batch: (
    statements: readonly SqlStatement[],
  ) => Promise<readonly SqlRunResult[]>;
}

export interface CloseableSqlDatabase extends SqlDatabase {
  close: () => void | Promise<void>;
}

export type D1Queryable = Pick<D1Database, "prepare" | "batch">;

export function d1Adapter(db: D1Queryable): SqlDatabase {
  const prepare = (sql: string, params: readonly SqlParam[] = []) =>
    params.length > 0 ? db.prepare(sql).bind(...params) : db.prepare(sql);

  return {
    dialect: "sqlite",
    first: <T>(sql: string, params?: readonly SqlParam[]) =>
      prepare(sql, params).first<T>(),
    all: async <T>(sql: string, params?: readonly SqlParam[]): Promise<T[]> =>
      (await prepare(sql, params).all<T>()).results,
    run: async (sql: string, params?: readonly SqlParam[]) => ({
      changes: (await prepare(sql, params).run()).meta.changes ?? 0,
    }),
    async batch(statements: readonly SqlStatement[]) {
      if (statements.length === 0) {
        return [];
      }
      const results = await db.batch(
        statements.map((s) => prepare(s.sql, s.params)),
      );

      return results.map((res) => ({ changes: res.meta.changes ?? 0 }));
    },
  };
}

export interface BlobRecord {
  id: string;
  ownerId: string;
  ghcrPackage: string;
  manifestDigest: string;
  blobDigest: string;
  ghcrVersionId: number | null;
}

export interface StoredNarInfo {
  id: string;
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

export type StorePathSort = "accessed" | "size";

export interface FirnStore {
  existingStoreHashes: (
    scope: string,
    hashes: readonly string[],
  ) => Promise<Set<string>>;
  commitEntries: (records: readonly CommitRecord[]) => Promise<number>;
  getNarInfo: (
    scope: string,
    storeHash: string,
  ) => Promise<StoredNarInfo | null>;
  getBlobForDownload: (
    scope: string,
    blobDigest: string,
  ) => Promise<BlobRecord | null>;
  touchAccessedThrottled: (id: string, now: number) => Promise<void>;
  deletePrScope: (
    ownerId: string,
    repo: string,
    prNumber: number,
  ) => Promise<number>;
  evictExpiredPrScopes: (cutoffTs: number, dryRun: boolean) => Promise<number>;
  evictStaleMainPaths: (cutoffTs: number, dryRun: boolean) => Promise<number>;
  listUnreferencedBlobs: (ownerId: string) => Promise<BlobRecord[]>;
  listKnownManifestsByPackage: (
    ownerId: string,
  ) => Promise<Map<string, Set<string>>>;
  cacheBlobVersionIds: (
    entries: readonly { blobId: string; versionId: number }[],
  ) => Promise<number>;
  deleteBlobIfUnreferenced: (blobId: string) => Promise<boolean>;
  markBlobGcBlocked: (blobId: string, reason: string) => Promise<void>;
  cacheStats: () => Promise<CacheStats>;
  listOwnerSummaries: (
    owners: Iterable<LoadedOwner>,
  ) => Promise<OwnerStatusSummary[]>;
  listStorePaths: (
    ownerId: string | null,
    scope: string | null,
    limit: number,
    query?: string | null,
    sort?: StorePathSort,
  ) => Promise<StorePathSummary[]>;
  deleteStorePaths: (filters: {
    ownerId: string | null;
    scope: string | null;
    storeHash: string | null;
    query: string | null;
  }) => Promise<number>;
  listPrScopes: (ownerId: string | null) => Promise<PrScopeSummary[]>;
}

export interface CloseableFirnStore extends FirnStore {
  migrate: () => Promise<string[]>;
  close: () => Promise<void>;
}

export function staleMainPathIds(
  nodes: readonly {
    id: string;
    storePath: string;
    lastAccessedAt: number;
    references: string[];
  }[],
  cutoffTs: number,
): string[] {
  const byBasename = new Map(
    nodes.map((node, i) => [storePathBasename(node.storePath), i]),
  );
  const live = new Uint8Array(nodes.length);
  const queue: number[] = [];
  for (const [i, node] of nodes.entries()) {
    if (node.lastAccessedAt >= cutoffTs) {
      live[i] = 1;
      queue.push(i);
    }
  }
  for (const idx of queue) {
    for (const ref of nodes[idx].references) {
      const depIdx = byBasename.get(ref);
      if (depIdx !== undefined && live[depIdx] === 0) {
        live[depIdx] = 1;
        queue.push(depIdx);
      }
    }
  }

  return nodes.filter((_, i) => live[i] === 0).map((node) => node.id);
}

export function groupManifestsByPackage(
  rows: readonly { ghcr_package: string; manifest_digest: string }[],
): Map<string, Set<string>> {
  const byPackage = new Map<string, Set<string>>();
  for (const row of rows) {
    let digests = byPackage.get(row.ghcr_package);
    if (!digests) {
      digests = new Set();
      byPackage.set(row.ghcr_package, digests);
    }
    digests.add(row.manifest_digest);
  }

  return byPackage;
}

export function assembleOwnerSummaries(
  owners: Iterable<LoadedOwner>,
  prRows: readonly { owner_id: string; count: number }[],
  blobRows: readonly {
    owner_id: string;
    total_blobs: number;
    total_bytes: number;
    unreferenced_blobs: number;
  }[],
  blockedRows: readonly (BlockedBlob & { owner_id: string })[],
): OwnerStatusSummary[] {
  const prsByOwner = new Map(prRows.map((r) => [r.owner_id, r.count]));
  const blobsByOwner = new Map(blobRows.map((r) => [r.owner_id, r]));
  const blockedByOwner = Map.groupBy(blockedRows, (r) => r.owner_id);

  return [...owners]
    .sort((a, b) => a.name.localeCompare(b.name))
    .map((owner) => {
      const totals = blobsByOwner.get(owner.name);

      return {
        name: owner.name,
        owner_type: owner.ownerType,
        active_prs: prsByOwner.get(owner.name) ?? 0,
        total_blobs: totals?.total_blobs ?? 0,
        total_bytes: totals?.total_bytes ?? 0,
        unreferenced_blobs: totals?.unreferenced_blobs ?? 0,
        blocked_blobs: (blockedByOwner.get(owner.name) ?? []).map(
          ({ owner_id: _, ...blob }) => blob,
        ),
      };
    });
}

export function chunks<T>(items: readonly T[], size = SQL_BIND_CHUNK): T[][] {
  const out: T[][] = [];
  for (let i = 0; i < items.length; i += size) {
    out.push(items.slice(i, i + size));
  }

  return out;
}

const placeholders = (count: number, offset = 1): string =>
  Array.from({ length: count }, (_, i) => `?${i + offset}`).join(", ");

const escapeLikePattern = (query: string): string =>
  `%${query.toLowerCase().replace(/[\\%_]/g, "\\$&")}%`;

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

export const createSqlStore = (db: SqlDatabase): FirnStore => ({
  async existingStoreHashes(scope, hashes) {
    const present = new Set<string>();
    const isMain = scope === MAIN_SCOPE;
    for (const chunk of chunks(hashes)) {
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
  },

  async commitEntries(records) {
    if (records.length === 0) {
      return 0;
    }

    const blobUpserts = new Map<string, SqlStatement>();
    const pathUpserts: SqlStatement[] = [];
    const prUpserts = new Map<string, SqlStatement>();

    for (const r of records) {
      blobUpserts.set(`${r.ownerId}\0${r.ghcrPackage}\0${r.blobDigest}`, {
        sql: `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, created_at)
            VALUES (?1, ?2, ?3, ?4, ?5, ?6)
            ON CONFLICT(owner_id, ghcr_package, blob_digest) DO UPDATE SET
              manifest_digest = excluded.manifest_digest,
              file_size = excluded.file_size,
              gc_blocked = 0,
              gc_block_reason = NULL
            WHERE blobs.manifest_digest != excluded.manifest_digest
               OR blobs.file_size != excluded.file_size
               OR blobs.gc_blocked != 0
               OR blobs.gc_block_reason IS NOT NULL`,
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
            WHERE store_paths.store_path != excluded.store_path
               OR store_paths.nar_hash != excluded.nar_hash
               OR store_paths.nar_size != excluded.nar_size
               OR store_paths.file_hash != excluded.file_hash
               OR store_paths.blob_id != excluded.blob_id
               OR store_paths.deriver IS DISTINCT FROM excluded.deriver
               OR store_paths.references_json != excluded.references_json
               OR store_paths.signature != excluded.signature
               OR store_paths.last_accessed_at <= excluded.last_accessed_at - ?14`,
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
          TOUCH_THROTTLE_SECONDS,
        ],
      });

      if (r.prInfo) {
        prUpserts.set(r.scope, {
          sql: `INSERT INTO pr_scopes (owner_id, repo, pr_number, updated_at)
              VALUES (?1, ?2, ?3, ?4)
              ON CONFLICT(owner_id, repo, pr_number) DO UPDATE SET
                updated_at = excluded.updated_at
              WHERE pr_scopes.updated_at < excluded.updated_at`,
          params: [r.ownerId, r.prInfo.repo, r.prInfo.number, r.now],
        });
      }
    }

    await db.batch([
      ...blobUpserts.values(),
      ...pathUpserts,
      ...prUpserts.values(),
    ]);

    return records.length;
  },

  async getNarInfo(scope, storeHash) {
    const isMain = scope === MAIN_SCOPE;
    const row = await db.first<
      Omit<StoredNarInfo, "id" | "references"> & {
        id: number;
        references_json: string;
      }
    >(
      `SELECT sp.id, sp.store_path AS "storePath", sp.nar_hash AS "narHash",
            sp.nar_size AS "narSize", sp.file_hash AS "fileHash",
            b.file_size AS "fileSize", b.blob_digest AS "blobDigest",
            sp.deriver, sp.references_json, sp.signature,
            sp.last_accessed_at AS "lastAccessedAt"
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

    return {
      ...rest,
      id: String(rest.id),
      references: JSON.parse(references_json) as string[],
    };
  },

  async getBlobForDownload(scope, blobDigest) {
    const isMain = scope === MAIN_SCOPE;

    const row = await db.first<Omit<BlobRecord, "id"> & { id: number }>(
      `SELECT ${BLOB_SELECT}
     FROM blobs b
     WHERE b.blob_digest = ?1
       AND EXISTS (
         SELECT 1 FROM store_paths sp
         WHERE sp.blob_id = b.id AND ${isMain ? "sp.scope = 'main'" : "sp.scope IN (?2, 'main')"}
       )
     LIMIT 1`,
      isMain ? [blobDigest] : [blobDigest, scope],
    );

    return row ? { ...row, id: String(row.id) } : null;
  },

  async touchAccessedThrottled(id, now) {
    await db.run(
      `UPDATE store_paths SET last_accessed_at = ?1
     WHERE id = ?2 AND last_accessed_at < ?3`,
      [now, Number(id), now - TOUCH_THROTTLE_SECONDS],
    );
  },

  async deletePrScope(ownerId, repo, prNumber) {
    const [pathsRes] = await db.batch([
      {
        sql: "DELETE FROM store_paths WHERE scope = ?1",
        params: [prScope(ownerId, repo, prNumber)],
      },
      {
        sql: "DELETE FROM pr_scopes WHERE owner_id = ?1 AND repo = ?2 AND pr_number = ?3",
        params: [ownerId, repo, prNumber],
      },
    ]);

    return pathsRes?.changes ?? 0;
  },

  async evictExpiredPrScopes(cutoffTs, dryRun) {
    const expired = await db.all<{ scope: string }>(
      `SELECT ${PR_SCOPE_EXPR} AS scope FROM pr_scopes WHERE updated_at < ?1`,
      [cutoffTs],
    );
    if (expired.length === 0) {
      return 0;
    }

    const scopes = expired.map((row) => row.scope);
    if (dryRun) {
      let total = 0;
      for (const chunk of chunks(scopes)) {
        const row = await db.first<{ count: number }>(
          `SELECT COUNT(*) AS count FROM store_paths WHERE scope IN (${placeholders(chunk.length)})`,
          chunk,
        );
        total += row?.count ?? 0;
      }

      return total;
    }

    const statements: SqlStatement[] = chunks(scopes).map((chunk) => ({
      sql: `DELETE FROM store_paths WHERE scope IN (${placeholders(chunk.length)})`,
      params: chunk,
    }));
    statements.push({
      sql: "DELETE FROM pr_scopes WHERE updated_at < ?1",
      params: [cutoffTs],
    });

    const results = await db.batch(statements);

    return results
      .slice(0, -1)
      .reduce((sum, res) => sum + (res?.changes ?? 0), 0);
  },

  async evictStaleMainPaths(cutoffTs, dryRun) {
    const hasStale = await db.first<{ found: number }>(
      "SELECT 1 AS found FROM store_paths WHERE last_accessed_at < ?1 LIMIT 1",
      [cutoffTs],
    );
    if (!hasStale) {
      return 0;
    }

    const rows = await db.all<{
      id: number;
      store_path: string;
      last_accessed_at: number;
      references_json: string;
    }>(
      "SELECT id, store_path, last_accessed_at, references_json FROM store_paths WHERE scope = 'main'",
    );

    const victimIds = staleMainPathIds(
      rows.map((row) => ({
        id: String(row.id),
        storePath: row.store_path,
        lastAccessedAt: row.last_accessed_at,
        references: JSON.parse(row.references_json) as string[],
      })),
      cutoffTs,
    );
    if (dryRun || victimIds.length === 0) {
      return victimIds.length;
    }

    await db.batch(
      chunks(victimIds).map((chunk) => ({
        sql: `DELETE FROM store_paths WHERE id IN (${placeholders(chunk.length)})`,
        params: chunk.map(Number),
      })),
    );

    return victimIds.length;
  },

  listUnreferencedBlobs: async (ownerId) =>
    (
      await db.all<Omit<BlobRecord, "id"> & { id: number }>(
        `SELECT ${BLOB_SELECT}
     FROM blobs b
     WHERE b.owner_id = ?1
       AND b.gc_blocked = 0
       AND NOT EXISTS (SELECT 1 FROM store_paths sp WHERE sp.blob_id = b.id)`,
        [ownerId],
      )
    ).map((row) => ({ ...row, id: String(row.id) })),

  async listKnownManifestsByPackage(ownerId) {
    const rows = await db.all<{
      ghcr_package: string;
      manifest_digest: string;
    }>(
      "SELECT ghcr_package, manifest_digest FROM blobs WHERE owner_id = ?1 ORDER BY ghcr_package",
      [ownerId],
    );

    return groupManifestsByPackage(rows);
  },

  async cacheBlobVersionIds(entries) {
    if (entries.length === 0) {
      return 0;
    }

    const statements: SqlStatement[] = entries.map(({ blobId, versionId }) => ({
      sql: "UPDATE blobs SET ghcr_version_id = ?1 WHERE id = ?2 AND ghcr_version_id IS DISTINCT FROM ?1",
      params: [versionId, Number(blobId)],
    }));

    let updated = 0;
    for (const chunk of chunks(statements)) {
      const results = await db.batch(chunk);
      for (const res of results) {
        updated += res.changes;
      }
    }

    return updated;
  },

  async deleteBlobIfUnreferenced(blobId) {
    const result = await db.run(
      `DELETE FROM blobs
     WHERE id = ?1 AND NOT EXISTS (SELECT 1 FROM store_paths WHERE blob_id = ?1)`,
      [Number(blobId)],
    );

    return result.changes > 0;
  },

  async markBlobGcBlocked(blobId, reason) {
    await db.run(
      `UPDATE blobs SET gc_blocked = 1, gc_block_reason = ?2
     WHERE id = ?1 AND (gc_blocked != 1 OR gc_block_reason IS DISTINCT FROM ?2)`,
      [Number(blobId), reason],
    );
  },

  async cacheStats() {
    const row = await db.first<CacheStats>(
      `SELECT
       (SELECT COUNT(*) FROM store_paths WHERE scope = 'main') AS "mainPaths",
       (SELECT COUNT(*) FROM store_paths WHERE scope != 'main') AS "prPaths",
       (SELECT COUNT(*) FROM pr_scopes) AS "activePrs"`,
    );

    return row ?? { mainPaths: 0, prPaths: 0, activePrs: 0 };
  },

  async listOwnerSummaries(owners) {
    const ownerList = [...owners];
    if (ownerList.length === 0) {
      return [];
    }

    const [prRows, blobRows, blockedRows] = await Promise.all([
      db.all<{ owner_id: string; count: number }>(
        "SELECT owner_id, COUNT(*) AS count FROM pr_scopes GROUP BY owner_id",
      ),
      db.all<{
        owner_id: string;
        total_blobs: number;
        total_bytes: number;
        unreferenced_blobs: number;
      }>(
        `SELECT
         b.owner_id,
         COUNT(*) AS total_blobs,
         COALESCE(SUM(b.file_size), 0) AS total_bytes,
         COALESCE(SUM(CASE
           WHEN b.gc_blocked = 0
             AND NOT EXISTS (SELECT 1 FROM store_paths sp WHERE sp.blob_id = b.id)
           THEN 1 ELSE 0
         END), 0) AS unreferenced_blobs
       FROM blobs b
       GROUP BY b.owner_id`,
      ),
      db.all<BlockedBlob & { owner_id: string }>(
        `SELECT owner_id, ghcr_package, manifest_digest, COALESCE(gc_block_reason, '') AS reason
       FROM blobs WHERE gc_blocked = 1
       ORDER BY ghcr_package, manifest_digest`,
      ),
    ]);

    return assembleOwnerSummaries(ownerList, prRows, blobRows, blockedRows);
  },

  async listStorePaths(ownerId, scope, limit, query = null, sort = "accessed") {
    const { where, params } = buildWhere([
      ["b.owner_id = ?", ownerId],
      ["sp.scope = ?", scope],
      [
        "LOWER(sp.store_path) LIKE ? ESCAPE '\\'",
        query ? escapeLikePattern(query) : null,
      ],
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
  },

  async deleteStorePaths(filters) {
    const { where, params } = buildWhere([
      ["blob_id IN (SELECT id FROM blobs WHERE owner_id = ?)", filters.ownerId],
      ["scope = ?", filters.scope],
      ["store_hash = ?", filters.storeHash],
      [
        "LOWER(store_path) LIKE ? ESCAPE '\\'",
        filters.query ? escapeLikePattern(filters.query) : null,
      ],
    ]);

    return (await db.run(`DELETE FROM store_paths ${where}`, params)).changes;
  },

  async listPrScopes(ownerId) {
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
  },
});

export const d1Store = (db: D1Queryable): FirnStore =>
  createSqlStore(d1Adapter(db));

export const openSqlStore = (db: CloseableSqlDatabase): CloseableFirnStore => ({
  ...createSqlStore(db),
  migrate: async () => {
    // Migration files require filesystem access unavailable at Worker startup
    const { applyMigrations } = await import("./db/migrations.ts");

    return applyMigrations(db);
  },
  close: async () => db.close(),
});
