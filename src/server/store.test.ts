import { MongoClient, ObjectId } from "mongodb";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { MAIN_SCOPE, prScope } from "../shared/format.ts";
import type { LoadedOwner } from "./config.ts";
import { openMongoStore } from "./db/mongo.ts";
import { openPostgres } from "./db/postgres.ts";
import { openSqlStore } from "./db/sql.ts";
import { openNodeSqlite } from "./db/sqlite.ts";
import type { CloseableFirnStore, CommitRecord } from "./db.ts";
import { TOUCH_THROTTLE_SECONDS } from "./db.ts";

const backends: { name: string; open: () => Promise<CloseableFirnStore> }[] = [
  ...(process.env.FIRN_TEST_MONGODB_URL
    ? [
        {
          name: "mongodb",
          open: async () => {
            const url = new URL(process.env.FIRN_TEST_MONGODB_URL!);
            url.pathname = `/firn_test_${new ObjectId().toHexString()}`;
            const store = openMongoStore(url.toString());
            await store.migrate();

            return {
              ...store,
              close: async () => {
                const client = new MongoClient(url.toString());
                try {
                  await client.db(url.pathname.slice(1)).dropDatabase();
                } finally {
                  await client.close();
                  await store.close();
                }
              },
            };
          },
        },
      ]
    : []),
  {
    name: "node:sqlite",
    open: async () => {
      const store = openSqlStore(openNodeSqlite(":memory:"));
      await store.migrate();

      return store;
    },
  },
  ...(process.env.FIRN_TEST_POSTGRES_URL
    ? [
        {
          name: "postgres",
          open: async () => {
            const executor = openPostgres(process.env.FIRN_TEST_POSTGRES_URL!);
            await executor.run(
              "DROP TABLE IF EXISTS store_paths, blobs, pr_scopes, _firn_migrations CASCADE",
            );
            const store = openSqlStore(executor);
            await store.migrate();

            return store;
          },
        },
      ]
    : []),
];

const owner: LoadedOwner = {
  name: "alice",
  ownerType: "user",
  githubOwnerId: 1,
  githubInstallationId: null,
  packageTemplate: "cache",
  repoPackages: new Map(),
  manualPushPackage: "cache",
  mainRefs: [],
  allowedRepos: new Set(),
  manualTokens: [],
};

const record = (
  name: string,
  changes: Partial<CommitRecord> = {},
): CommitRecord => ({
  ownerId: "alice",
  scope: MAIN_SCOPE,
  prInfo: null,
  ghcrPackage: "cache",
  manifestDigest: `manifest-${name}`,
  blobDigest: `blob-${name}`,
  fileSize: 10,
  storeHash: name,
  storePath: `/nix/store/${name}-package`,
  narHash: "nar",
  narSize: 20,
  fileHash: "file",
  deriver: null,
  references: [],
  signature: "signature",
  now: 100,
  ...changes,
});

describe.each(backends)("$name store", ({ open }) => {
  let db: CloseableFirnStore;

  beforeEach(async () => {
    db = await open();
  });

  afterEach(async () => {
    await db.close();
  });

  it("resolves scopes and throttles access updates", async () => {
    const scope = prScope("alice", "repo", 7);

    await expect(
      db.commitEntries([
        record("main"),
        record("same"),
        record("same", {
          scope,
          prInfo: { repo: "repo", number: 7 },
          blobDigest: "overlay",
        }),
        record("only-pr", { scope, prInfo: { repo: "repo", number: 7 } }),
      ]),
    ).resolves.toBe(4);
    await expect(
      db.existingStoreHashes(MAIN_SCOPE, [
        "main",
        "same",
        "only-pr",
        "missing",
      ]),
    ).resolves.toEqual(new Set(["main", "same"]));
    await expect(
      db.existingStoreHashes(scope, ["main", "same", "only-pr", "missing"]),
    ).resolves.toEqual(new Set(["main", "only-pr", "same"]));

    const overlay = await db.getNarInfo(scope, "same");

    expect(overlay?.blobDigest).toBe("overlay");
    expect((await db.getNarInfo(MAIN_SCOPE, "same"))?.blobDigest).toBe(
      "blob-same",
    );
    await expect(
      db.getBlobForDownload(MAIN_SCOPE, "overlay"),
    ).resolves.toBeNull();
    expect((await db.getBlobForDownload(scope, "overlay"))?.blobDigest).toBe(
      "overlay",
    );
    expect((await db.getBlobForDownload(scope, "blob-main"))?.blobDigest).toBe(
      "blob-main",
    );

    await db.touchAccessedThrottled(overlay!.id, 100 + TOUCH_THROTTLE_SECONDS);

    expect((await db.getNarInfo(scope, "same"))?.lastAccessedAt).toBe(100);

    await db.touchAccessedThrottled(overlay!.id, 101 + TOUCH_THROTTLE_SECONDS);

    expect((await db.getNarInfo(scope, "same"))?.lastAccessedAt).toBe(
      101 + TOUCH_THROTTLE_SECONDS,
    );
    await expect(db.deletePrScope("alice", "repo", 7)).resolves.toBe(2);
    expect((await db.getNarInfo(scope, "same"))?.blobDigest).toBe("blob-same");
  });

  it("evicts expired PRs and stale paths while keeping live closures", async () => {
    const scope = prScope("alice", "repo", 7);
    const dep = "1".repeat(32);
    const middle = "2".repeat(32);
    const old = "3".repeat(32);
    const live = "4".repeat(32);
    const pr = "5".repeat(32);
    await db.commitEntries([
      record(dep),
      record(middle, { references: [`${dep}-package`] }),
      record(old),
      record(live, { now: 500, references: [`${middle}-package`] }),
      record(pr, { scope, prInfo: { repo: "repo", number: 7 } }),
    ]);

    await expect(db.listPrScopes("alice")).resolves.toMatchObject([
      { repo: "repo", pr_number: 7, path_count: 1 },
    ]);
    await expect(db.cacheStats()).resolves.toEqual({
      mainPaths: 4,
      prPaths: 1,
      activePrs: 1,
    });
    await expect(db.listOwnerSummaries([owner])).resolves.toMatchObject([
      { name: "alice", active_prs: 1, total_blobs: 5 },
    ]);
    await expect(db.evictExpiredPrScopes(200, true)).resolves.toBe(1);
    await expect(db.getNarInfo(scope, pr)).resolves.not.toBeNull();
    await expect(db.evictExpiredPrScopes(200, false)).resolves.toBe(1);
    await expect(db.listPrScopes(null)).resolves.toEqual([]);
    await expect(db.evictStaleMainPaths(200, true)).resolves.toBe(1);
    await expect(db.evictStaleMainPaths(200, false)).resolves.toBe(1);
    await expect(db.getNarInfo(MAIN_SCOPE, dep)).resolves.not.toBeNull();
    await expect(db.getNarInfo(MAIN_SCOPE, middle)).resolves.not.toBeNull();
    await expect(db.getNarInfo(MAIN_SCOPE, old)).resolves.toBeNull();
  });

  it("tracks unreferenced and blocked blobs, versions, and owner totals", async () => {
    await db.commitEntries([record("a"), record("b"), record("c")]);
    const live = await db.getBlobForDownload(MAIN_SCOPE, "blob-a");

    await expect(db.deleteBlobIfUnreferenced(live!.id)).resolves.toBeFalsy();
    await expect(
      db.cacheBlobVersionIds([{ blobId: live!.id, versionId: 42 }]),
    ).resolves.toBe(1);
    await expect(
      db.cacheBlobVersionIds([{ blobId: live!.id, versionId: 42 }]),
    ).resolves.toBe(0);
    expect(
      (await db.getBlobForDownload(MAIN_SCOPE, "blob-a"))?.ghcrVersionId,
    ).toBe(42);
    await expect(
      db.deleteStorePaths({
        ownerId: "alice",
        scope: MAIN_SCOPE,
        storeHash: "b",
        query: null,
      }),
    ).resolves.toBe(1);
    await expect(
      db.deleteStorePaths({
        ownerId: null,
        scope: null,
        storeHash: "c",
        query: null,
      }),
    ).resolves.toBe(1);

    const blobs = await db.listUnreferencedBlobs("alice");
    const blocked = blobs.find((blob) => blob.blobDigest === "blob-b")!;
    const removable = blobs.find((blob) => blob.blobDigest === "blob-c")!;
    await db.markBlobGcBlocked(blocked.id, "blocked");

    expect(
      (await db.listUnreferencedBlobs("alice")).map((blob) => blob.blobDigest),
    ).toEqual(["blob-c"]);
    await expect(
      db.deleteBlobIfUnreferenced(removable.id),
    ).resolves.toBeTruthy();
    await expect(db.listKnownManifestsByPackage("alice")).resolves.toEqual(
      new Map([["cache", new Set(["manifest-a", "manifest-b"])]]),
    );
    await expect(db.cacheStats()).resolves.toEqual({
      mainPaths: 1,
      prPaths: 0,
      activePrs: 0,
    });
    await expect(db.listOwnerSummaries([owner])).resolves.toMatchObject([
      {
        name: "alice",
        active_prs: 0,
        total_blobs: 2,
        total_bytes: 20,
        unreferenced_blobs: 0,
        blocked_blobs: [{ reason: "blocked" }],
      },
    ]);
  });

  it("filters, sorts, limits, and deletes store paths", async () => {
    const scope = prScope("alice", "repo", 1);
    await db.commitEntries([
      record("a", { storePath: "/nix/store/a-Alpha", fileSize: 20, now: 100 }),
      record("b", { storePath: "/nix/store/b-BETA", fileSize: 10, now: 200 }),
      record("c", { ownerId: "bob", fileSize: 30, now: 300 }),
      record("d", {
        scope,
        prInfo: { repo: "repo", number: 1 },
        fileSize: 40,
        now: 400,
      }),
    ]);

    expect(
      (await db.listStorePaths("alice", MAIN_SCOPE, 10, "ALP")).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/a-Alpha"]);
    expect(
      (await db.listStorePaths("alice", MAIN_SCOPE, 1, null, "accessed")).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/b-BETA"]);
    expect(
      (await db.listStorePaths("alice", MAIN_SCOPE, 10, null, "size")).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/a-Alpha", "/nix/store/b-BETA"]);
    expect(
      (await db.listStorePaths("alice", scope, 10)).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/d-package"]);
    await expect(
      db.deleteStorePaths({
        ownerId: "alice",
        scope: MAIN_SCOPE,
        storeHash: null,
        query: "beta",
      }),
    ).resolves.toBe(1);
    await expect(db.getNarInfo(MAIN_SCOPE, "b")).resolves.toBeNull();
    await expect(db.getNarInfo(MAIN_SCOPE, "c")).resolves.not.toBeNull();
  });

  it("applies migrations idempotently", async () => {
    await expect(db.migrate()).resolves.toEqual([]);
    await expect(db.migrate()).resolves.toEqual([]);
  });
});
