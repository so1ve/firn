import type { ClientSession, Document, Filter } from "mongodb";
import { MongoClient, ObjectId } from "mongodb";

import { MAIN_SCOPE, prScope } from "../../shared/format.ts";
import { unixNow } from "../../shared/nix-format.ts";
import type {
  BlockedBlob,
  PrScopeSummary,
  StorePathSummary,
} from "../../shared/protocol.ts";
import type { BlobRecord, CloseableFirnStore, CommitRecord } from "../db.ts";
import {
  TOUCH_THROTTLE_SECONDS,
  assembleOwnerSummaries,
  chunks,
  groupManifestsByPackage,
  staleMainPathIds,
} from "../db.ts";

const ID_BATCH_SIZE = 1000;

interface Blob {
  _id: ObjectId;
  owner_id: string;
  ghcr_package: string;
  manifest_digest: string;
  blob_digest: string;
  file_size: number;
  created_at: number;
  _rev?: number;
  ghcr_version_id: number | null;
  gc_blocked: number;
  gc_block_reason: string | null;
}

interface StorePath {
  _id: ObjectId;
  scope: string;
  store_hash: string;
  store_path: string;
  nar_hash: string;
  nar_size: number;
  file_hash: string;
  blob_id: ObjectId;
  deriver: string | null;
  references: string[];
  signature: string;
  created_at: number;
  last_accessed_at: number;
}

interface PrScope {
  _id: ObjectId;
  owner_id: string;
  repo: string;
  pr_number: number;
  updated_at: number;
}

const blobRecord = (blob: Blob): BlobRecord => ({
  id: blob._id.toHexString(),
  ownerId: blob.owner_id,
  ghcrPackage: blob.ghcr_package,
  manifestDigest: blob.manifest_digest,
  blobDigest: blob.blob_digest,
  ghcrVersionId: blob.ghcr_version_id,
});

const pathQuery = (query: string): RegExp =>
  new RegExp(query.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i");

const blobKey = (
  ownerId: string,
  ghcrPackage: string,
  blobDigest: string,
): string => `${ownerId}\0${ghcrPackage}\0${blobDigest}`;

const scopeFilter = (scope: string) =>
  scope === MAIN_SCOPE ? MAIN_SCOPE : { $in: [scope, MAIN_SCOPE] };

// Return "firn" only when the URI has no database path; otherwise let MongoClient use its parsed dbName.
function defaultMongoDbName(url: string): string | undefined {
  const authorityAndPath =
    url.slice(url.indexOf("://") + 3).split("?", 1)[0] ?? "";
  const slash = authorityAndPath.indexOf("/");
  const dbPath =
    slash === -1 ? "" : authorityAndPath.slice(slash + 1).replace(/\/+$/, "");

  return dbPath ? undefined : "firn";
}

const LOOKUP_ANY_PATH: Document = {
  $lookup: {
    from: "store_paths",
    let: { blobId: "$_id" },
    pipeline: [
      { $match: { $expr: { $eq: ["$blob_id", "$$blobId"] } } },
      { $limit: 1 },
      { $project: { _id: 1 } },
    ],
    as: "paths",
  },
};

export function openMongoStore(
  url: string,
  maxPoolSize?: number,
): CloseableFirnStore {
  const client = new MongoClient(
    url,
    maxPoolSize === undefined ? undefined : { maxPoolSize },
  );
  const db = client.db(defaultMongoDbName(url));
  const blobs = db.collection<Blob>("blobs");
  const paths = db.collection<StorePath>("store_paths");
  const scopes = db.collection<PrScope>("pr_scopes");
  const migrations = db.collection<{ name: string; applied_at: number }>(
    "_firn_migrations",
  );

  async function transaction<T>(
    action: (session: ClientSession) => Promise<T>,
  ): Promise<T> {
    const session = client.startSession();
    try {
      return await session.withTransaction(action);
    } finally {
      await session.endSession();
    }
  }

  return {
    async migrate() {
      await migrations.createIndex({ name: 1 }, { unique: true });
      if (await migrations.findOne({ name: "0001_init" })) {
        return [];
      }
      await blobs.createIndexes([
        { key: { owner_id: 1, ghcr_package: 1, blob_digest: 1 }, unique: true },
        { key: { blob_digest: 1 } },
        {
          key: { owner_id: 1, ghcr_package: 1, manifest_digest: 1 },
          partialFilterExpression: { gc_blocked: 1 },
        },
      ]);
      await paths.createIndexes([
        { key: { scope: 1, store_hash: 1 }, unique: true },
        { key: { blob_id: 1 } },
        { key: { last_accessed_at: -1, _id: -1 } },
      ]);
      await scopes.createIndex(
        { owner_id: 1, repo: 1, pr_number: 1 },
        { unique: true },
      );
      const res = await migrations.updateOne(
        { name: "0001_init" },
        { $setOnInsert: { name: "0001_init", applied_at: unixNow() } },
        { upsert: true },
      );

      return res.upsertedCount > 0 ? ["0001_init"] : [];
    },

    close: () => client.close(),

    async existingStoreHashes(scope, hashes) {
      if (hashes.length === 0) {
        return new Set();
      }
      const rows = await paths
        .find(
          { scope: scopeFilter(scope), store_hash: { $in: [...hashes] } },
          { projection: { _id: 0, store_hash: 1 } },
        )
        .toArray();

      return new Set(rows.map((row) => row.store_hash));
    },

    async commitEntries(records) {
      if (records.length === 0) {
        return 0;
      }
      const uniqueBlobs = new Map<string, CommitRecord>();
      const prs = new Map<
        string,
        { ownerId: string; repo: string; number: number; now: number }
      >();
      for (const r of records) {
        uniqueBlobs.set(blobKey(r.ownerId, r.ghcrPackage, r.blobDigest), r);
        if (r.prInfo) {
          prs.set(r.scope, {
            ownerId: r.ownerId,
            repo: r.prInfo.repo,
            number: r.prInfo.number,
            now: r.now,
          });
        }
      }
      const blobRecords = [...uniqueBlobs.values()];

      await transaction(async (session) => {
        await blobs.bulkWrite(
          blobRecords.map((r) => ({
            updateOne: {
              filter: {
                owner_id: r.ownerId,
                ghcr_package: r.ghcrPackage,
                blob_digest: r.blobDigest,
              },
              update: {
                $set: {
                  manifest_digest: r.manifestDigest,
                  file_size: r.fileSize,
                  gc_blocked: 0,
                  gc_block_reason: null,
                },
                // Always mutate the blob doc so snapshot isolation conflicts with deleteBlobIfUnreferenced.
                $inc: { _rev: 1 },
                $setOnInsert: { created_at: r.now, ghcr_version_id: null },
              },
              upsert: true,
            },
          })),
          { session },
        );
        const blobRows = await blobs
          .find(
            {
              $or: blobRecords.map((r) => ({
                owner_id: r.ownerId,
                ghcr_package: r.ghcrPackage,
                blob_digest: r.blobDigest,
              })),
            },
            {
              session,
              projection: { owner_id: 1, ghcr_package: 1, blob_digest: 1 },
            },
          )
          .toArray();
        const blobIds = new Map(
          blobRows.map((blob) => [
            blobKey(blob.owner_id, blob.ghcr_package, blob.blob_digest),
            blob._id,
          ]),
        );
        await paths.bulkWrite(
          records.map((r) => {
            const blobId = blobIds.get(
              blobKey(r.ownerId, r.ghcrPackage, r.blobDigest),
            );
            if (!blobId) {
              throw new Error(`committed blob missing: ${r.blobDigest}`);
            }

            return {
              updateOne: {
                filter: { scope: r.scope, store_hash: r.storeHash },
                update: {
                  $set: {
                    store_path: r.storePath,
                    nar_hash: r.narHash,
                    nar_size: r.narSize,
                    file_hash: r.fileHash,
                    blob_id: blobId,
                    deriver: r.deriver,
                    references: r.references,
                    signature: r.signature,
                    last_accessed_at: r.now,
                  },
                  $setOnInsert: { created_at: r.now },
                },
                upsert: true,
              },
            };
          }),
          { session },
        );
        if (prs.size > 0) {
          await scopes.bulkWrite(
            [...prs.values()].map((pr) => ({
              updateOne: {
                filter: {
                  owner_id: pr.ownerId,
                  repo: pr.repo,
                  pr_number: pr.number,
                },
                update: { $max: { updated_at: pr.now } },
                upsert: true,
              },
            })),
            { session },
          );
        }
      });

      return records.length;
    },

    async getNarInfo(scope, storeHash) {
      const path =
        (await paths.findOne({ scope, store_hash: storeHash })) ??
        (scope === MAIN_SCOPE
          ? null
          : await paths.findOne({ scope: MAIN_SCOPE, store_hash: storeHash }));
      if (!path) {
        return null;
      }
      const blob = await blobs.findOne({ _id: path.blob_id });
      if (!blob) {
        return null;
      }

      return {
        id: path._id.toHexString(),
        storePath: path.store_path,
        narHash: path.nar_hash,
        narSize: path.nar_size,
        fileHash: path.file_hash,
        fileSize: blob.file_size,
        blobDigest: blob.blob_digest,
        deriver: path.deriver,
        references: path.references,
        signature: path.signature,
        lastAccessedAt: path.last_accessed_at,
      };
    },

    async getBlobForDownload(scope, blobDigest) {
      const candidates = await blobs
        .find({ blob_digest: blobDigest })
        .toArray();
      const filter = scopeFilter(scope);
      for (const blob of candidates) {
        if (
          await paths.findOne(
            { blob_id: blob._id, scope: filter },
            { projection: { _id: 1 } },
          )
        ) {
          return blobRecord(blob);
        }
      }

      return null;
    },

    async touchAccessedThrottled(id, now) {
      await paths.updateOne(
        {
          _id: new ObjectId(id),
          last_accessed_at: { $lt: now - TOUCH_THROTTLE_SECONDS },
        },
        { $set: { last_accessed_at: now } },
      );
    },

    async deletePrScope(ownerId, repo, prNumber) {
      return transaction(async (session) => {
        const result = await paths.deleteMany(
          { scope: prScope(ownerId, repo, prNumber) },
          { session },
        );
        await scopes.deleteOne(
          { owner_id: ownerId, repo, pr_number: prNumber },
          { session },
        );

        return result.deletedCount;
      });
    },

    async evictExpiredPrScopes(cutoffTs, dryRun) {
      const findExpired = (session?: ClientSession) =>
        scopes
          .find(
            { updated_at: { $lt: cutoffTs } },
            {
              ...(session ? { session } : {}),
              projection: { owner_id: 1, repo: 1, pr_number: 1 },
            },
          )
          .toArray();

      if (dryRun) {
        const expired = await findExpired();
        if (expired.length === 0) {
          return 0;
        }

        return paths.countDocuments({
          scope: {
            $in: expired.map((row) =>
              prScope(row.owner_id, row.repo, row.pr_number),
            ),
          },
        });
      }

      if (
        !(await scopes.findOne(
          { updated_at: { $lt: cutoffTs } },
          { projection: { _id: 1 } },
        ))
      ) {
        return 0;
      }

      return transaction(async (session) => {
        const expired = await findExpired(session);
        if (expired.length === 0) {
          return 0;
        }
        const result = await paths.deleteMany(
          {
            scope: {
              $in: expired.map((row) =>
                prScope(row.owner_id, row.repo, row.pr_number),
              ),
            },
          },
          { session },
        );
        await scopes.deleteMany(
          { _id: { $in: expired.map((row) => row._id) } },
          { session },
        );

        return result.deletedCount;
      });
    },

    async evictStaleMainPaths(cutoffTs, dryRun) {
      if (
        !(await paths.findOne(
          { last_accessed_at: { $lt: cutoffTs } },
          { projection: { _id: 1 } },
        ))
      ) {
        return 0;
      }
      const rows = await paths
        .find(
          { scope: MAIN_SCOPE },
          { projection: { store_path: 1, last_accessed_at: 1, references: 1 } },
        )
        .toArray();
      const ids = staleMainPathIds(
        rows.map((row) => ({
          id: row._id.toHexString(),
          storePath: row.store_path,
          lastAccessedAt: row.last_accessed_at,
          references: row.references,
        })),
        cutoffTs,
      );
      if (!dryRun && ids.length > 0) {
        for (const batch of chunks(ids, ID_BATCH_SIZE)) {
          await paths.deleteMany({
            _id: { $in: batch.map((id) => new ObjectId(id)) },
          });
        }
      }

      return ids.length;
    },

    async listUnreferencedBlobs(ownerId) {
      const rows = await blobs
        .aggregate<Blob>([
          { $match: { owner_id: ownerId, gc_blocked: 0 } },
          LOOKUP_ANY_PATH,
          { $match: { paths: { $eq: [] } } },
        ])
        .toArray();

      return rows.map(blobRecord);
    },

    async listKnownManifestsByPackage(ownerId) {
      const rows = await blobs
        .find(
          { owner_id: ownerId },
          { projection: { _id: 0, ghcr_package: 1, manifest_digest: 1 } },
        )
        .sort({ ghcr_package: 1 })
        .toArray();

      return groupManifestsByPackage(rows);
    },

    async cacheBlobVersionIds(entries) {
      if (entries.length === 0) {
        return 0;
      }

      const result = await blobs.bulkWrite(
        entries.map((entry) => ({
          updateOne: {
            filter: {
              _id: new ObjectId(entry.blobId),
              ghcr_version_id: { $ne: entry.versionId },
            },
            update: { $set: { ghcr_version_id: entry.versionId } },
          },
        })),
      );

      return result.modifiedCount;
    },

    async deleteBlobIfUnreferenced(blobId) {
      return transaction(async (session) => {
        const id = new ObjectId(blobId);
        if (
          await paths.findOne(
            { blob_id: id },
            { session, projection: { _id: 1 } },
          )
        ) {
          return false;
        }

        return (
          (await blobs.deleteOne({ _id: id }, { session })).deletedCount > 0
        );
      });
    },

    async markBlobGcBlocked(blobId, reason) {
      await blobs.updateOne(
        {
          _id: new ObjectId(blobId),
          $or: [
            { gc_blocked: { $ne: 1 } },
            { gc_block_reason: { $ne: reason } },
          ],
        },
        { $set: { gc_blocked: 1, gc_block_reason: reason } },
      );
    },

    async cacheStats() {
      const [mainPaths, prPaths, activePrs] = await Promise.all([
        paths.countDocuments({ scope: MAIN_SCOPE }),
        paths.countDocuments({ scope: { $ne: MAIN_SCOPE } }),
        scopes.countDocuments(),
      ]);

      return { mainPaths, prPaths, activePrs };
    },

    async listOwnerSummaries(owners) {
      const ownerList = [...owners];
      if (ownerList.length === 0) {
        return [];
      }

      const [prRows, blobRows, blockedRows] = await Promise.all([
        scopes
          .aggregate<{ owner_id: string; count: number }>([
            { $group: { _id: "$owner_id", count: { $sum: 1 } } },
            { $project: { _id: 0, owner_id: "$_id", count: 1 } },
          ])
          .toArray(),
        blobs
          .aggregate<{
            owner_id: string;
            total_blobs: number;
            total_bytes: number;
            unreferenced_blobs: number;
          }>([
            LOOKUP_ANY_PATH,
            {
              $group: {
                _id: "$owner_id",
                total_blobs: { $sum: 1 },
                total_bytes: { $sum: "$file_size" },
                unreferenced_blobs: {
                  $sum: {
                    $cond: [
                      {
                        $and: [
                          { $eq: ["$gc_blocked", 0] },
                          { $eq: [{ $size: "$paths" }, 0] },
                        ],
                      },
                      1,
                      0,
                    ],
                  },
                },
              },
            },
            {
              $project: {
                _id: 0,
                owner_id: "$_id",
                total_blobs: 1,
                total_bytes: 1,
                unreferenced_blobs: 1,
              },
            },
          ])
          .toArray(),
        blobs
          .aggregate<BlockedBlob & { owner_id: string }>([
            { $match: { gc_blocked: 1 } },
            { $sort: { ghcr_package: 1, manifest_digest: 1 } },
            {
              $project: {
                _id: 0,
                owner_id: 1,
                ghcr_package: 1,
                manifest_digest: 1,
                reason: { $ifNull: ["$gc_block_reason", ""] },
              },
            },
          ])
          .toArray(),
      ]);

      return assembleOwnerSummaries(ownerList, prRows, blobRows, blockedRows);
    },

    async listStorePaths(
      ownerId,
      scope,
      limit,
      query = null,
      sort = "accessed",
    ) {
      const match: Filter<StorePath> = {};
      if (scope !== null) {
        match.scope = scope;
      }
      if (query) {
        match.store_path = pathQuery(query);
      }

      const pipeline: Document[] = [{ $match: match }];
      if (sort === "accessed") {
        pipeline.push({ $sort: { last_accessed_at: -1, _id: -1 } });
        if (ownerId === null) {
          pipeline.push({ $limit: limit });
        }
      }
      pipeline.push(
        {
          $lookup: {
            from: "blobs",
            localField: "blob_id",
            foreignField: "_id",
            as: "blob",
          },
        },
        { $unwind: "$blob" },
      );
      if (ownerId !== null) {
        pipeline.push({ $match: { "blob.owner_id": ownerId } });
      }
      if (sort === "size") {
        pipeline.push({ $sort: { "blob.file_size": -1, "_id": -1 } });
      }
      if (sort === "size" || ownerId !== null) {
        pipeline.push({ $limit: limit });
      }
      pipeline.push({
        $project: {
          _id: 0,
          owner_id: "$blob.owner_id",
          scope: 1,
          store_path: 1,
          file_size: "$blob.file_size",
          last_accessed_at: 1,
        },
      });

      return paths.aggregate<StorePathSummary>(pipeline).toArray();
    },

    async deleteStorePaths(filters) {
      const match: Filter<StorePath> = {};
      if (filters.scope !== null) {
        match.scope = filters.scope;
      }
      if (filters.storeHash !== null) {
        match.store_hash = filters.storeHash;
      }
      if (filters.query) {
        match.store_path = pathQuery(filters.query);
      }

      if (filters.ownerId === null) {
        return (await paths.deleteMany(match)).deletedCount;
      }

      const ownerBlobIds = (
        await blobs
          .find({ owner_id: filters.ownerId }, { projection: { _id: 1 } })
          .toArray()
      ).map((row) => row._id);
      if (ownerBlobIds.length === 0) {
        return 0;
      }

      let deleted = 0;
      for (const batch of chunks(ownerBlobIds, ID_BATCH_SIZE)) {
        const res = await paths.deleteMany({
          ...match,
          blob_id: { $in: batch },
        });
        deleted += res.deletedCount;
      }

      return deleted;
    },

    async listPrScopes(ownerId) {
      const rows = await scopes
        .find(ownerId === null ? {} : { owner_id: ownerId })
        .sort({ updated_at: -1 })
        .toArray();
      if (rows.length === 0) {
        return [];
      }

      const counts = await paths
        .aggregate<{ _id: string; count: number }>([
          {
            $match: {
              scope: {
                $in: rows.map((row) =>
                  prScope(row.owner_id, row.repo, row.pr_number),
                ),
              },
            },
          },
          { $group: { _id: "$scope", count: { $sum: 1 } } },
        ])
        .toArray();
      const countByScope = new Map(counts.map((row) => [row._id, row.count]));

      return rows.map((row): PrScopeSummary => ({
        owner_id: row.owner_id,
        repo: row.repo,
        pr_number: row.pr_number,
        updated_at: row.updated_at,
        path_count:
          countByScope.get(prScope(row.owner_id, row.repo, row.pr_number)) ?? 0,
      }));
    },
  };
}
