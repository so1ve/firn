import { storePathBasename } from "../shared/nix-format.ts";
import type {
  BlockedBlob,
  OwnerStatusSummary,
  PrScopeSummary,
  StorePathSummary,
} from "../shared/protocol.ts";
import type { LoadedOwner } from "./config.ts";

export const TOUCH_THROTTLE_SECONDS = 86_400;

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
