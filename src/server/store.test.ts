import { MongoClient, ObjectId } from "mongodb";
import { afterEach, beforeEach, describe, expect, it } from "vitest";

import { MAIN_SCOPE, prScope } from "../shared/format.ts";
import type { LoadedOwner } from "./config.ts";
import { openMongoStore } from "./db/mongo.ts";
import { openPostgres } from "./db/postgres.ts";
import { createLazyRemoteStore, remoteStorageLabel } from "./db/remote.ts";
import { openNodeSqlite } from "./db/sqlite.ts";
import type { CloseableFirnStore, CommitRecord } from "./db.ts";
import { TOUCH_THROTTLE_SECONDS, openSqlStore } from "./db.ts";

function withMongoDbName(rawUrl: string, dbName: string): string {
  const queryStart = rawUrl.indexOf("?");
  const base = queryStart === -1 ? rawUrl : rawUrl.slice(0, queryStart);
  const query = queryStart === -1 ? "" : rawUrl.slice(queryStart);
  const schemeEnd = base.indexOf("://");
  const slash = base.indexOf("/", schemeEnd + 3);
  const authority = slash === -1 ? base : base.slice(0, slash);

  return `${authority}/${dbName}${query}`;
}

const backends: { name: string; open: () => Promise<CloseableFirnStore> }[] = [
  ...(process.env.FIRN_TEST_MONGODB_URL
    ? [
        {
          name: "mongodb",
          open: async () => {
            const dbName = `firn_test_${new ObjectId().toHexString()}`;
            const testUrl = withMongoDbName(
              process.env.FIRN_TEST_MONGODB_URL!,
              dbName,
            );
            const store = openMongoStore(testUrl);
            try {
              await store.migrate();
            } catch (error) {
              await store.close();

              throw error;
            }

            return {
              ...store,
              close: async () => {
                const client = new MongoClient(testUrl);
                try {
                  await client.db(dbName).dropDatabase();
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
            const store = openSqlStore(executor);
            try {
              await executor.run(
                "DROP TABLE IF EXISTS store_paths, blobs, pr_scopes, _firn_migrations CASCADE",
              );
              await store.migrate();
            } catch (error) {
              await store.close();

              throw error;
            }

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

describe("remote store helpers", () => {
  it("recognizes supported DATABASE_URL schemes and rejects unknown ones", () => {
    expect(remoteStorageLabel("postgres://localhost/firn")).toBe("postgres");
    expect(remoteStorageLabel("POSTGRESQL://localhost/firn")).toBe("postgres");
    expect(remoteStorageLabel("mongodb://localhost:27017/firn")).toBe(
      "mongodb",
    );
    expect(remoteStorageLabel("mongodb+srv://cluster.example.net/firn")).toBe(
      "mongodb",
    );
    expect(() => remoteStorageLabel("mysql://localhost/firn")).toThrow(
      /DATABASE_URL must use/,
    );
    expect(() => remoteStorageLabel("not-a-url")).toThrow(
      /DATABASE_URL must use/,
    );
  });

  it("accepts multi-host MongoDB replica set URIs without failing URL parsing", async () => {
    const store = openMongoStore(
      "mongodb://host1:27017,host2:27017/firn?replicaSet=rs0",
      1,
    );
    await store.close();
  });

  it("lazy remote store validates scheme up front and closes cleanly when unused", async () => {
    expect(() => createLazyRemoteStore("sqlite://foo")).toThrow(
      /DATABASE_URL must use/,
    );

    const lazy = createLazyRemoteStore("postgres://127.0.0.1:1/firn", 1);

    await expect(lazy.close()).resolves.toBeUndefined();
  });
});

describe.each(backends)("$name store", ({ open }) => {
  let db: CloseableFirnStore | undefined;

  beforeEach(async () => {
    db = await open();
  });

  afterEach(async () => {
    await db?.close();
    db = undefined;
  });

  it("resolves scopes and throttles access updates", async () => {
    const store = db!;
    const scope = prScope("alice", "repo", 7);

    await expect(store.commitEntries([])).resolves.toBe(0);
    await expect(store.existingStoreHashes(MAIN_SCOPE, [])).resolves.toEqual(
      new Set(),
    );
    await expect(store.cacheBlobVersionIds([])).resolves.toBe(0);
    await expect(store.listOwnerSummaries([])).resolves.toEqual([]);
    await expect(store.evictExpiredPrScopes(200, false)).resolves.toBe(0);

    await expect(
      store.commitEntries([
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
      store.existingStoreHashes(MAIN_SCOPE, [
        "main",
        "same",
        "only-pr",
        "missing",
      ]),
    ).resolves.toEqual(new Set(["main", "same"]));
    await expect(
      store.existingStoreHashes(scope, ["main", "same", "only-pr", "missing"]),
    ).resolves.toEqual(new Set(["main", "only-pr", "same"]));

    const overlay = await store.getNarInfo(scope, "same");

    expect(overlay?.blobDigest).toBe("overlay");
    expect((await store.getNarInfo(MAIN_SCOPE, "same"))?.blobDigest).toBe(
      "blob-same",
    );
    await expect(
      store.getBlobForDownload(MAIN_SCOPE, "overlay"),
    ).resolves.toBeNull();
    expect((await store.getBlobForDownload(scope, "overlay"))?.blobDigest).toBe(
      "overlay",
    );
    expect(
      (await store.getBlobForDownload(scope, "blob-main"))?.blobDigest,
    ).toBe("blob-main");

    await store.touchAccessedThrottled(
      overlay!.id,
      100 + TOUCH_THROTTLE_SECONDS,
    );

    expect((await store.getNarInfo(scope, "same"))?.lastAccessedAt).toBe(100);

    await store.touchAccessedThrottled(
      overlay!.id,
      101 + TOUCH_THROTTLE_SECONDS,
    );

    expect((await store.getNarInfo(scope, "same"))?.lastAccessedAt).toBe(
      101 + TOUCH_THROTTLE_SECONDS,
    );
    await expect(store.deletePrScope("alice", "repo", 7)).resolves.toBe(2);
    expect((await store.getNarInfo(scope, "same"))?.blobDigest).toBe(
      "blob-same",
    );
  });

  it("updates nullable deriver and clears gc_blocked on re-commit", async () => {
    const store = db!;
    await store.commitEntries([record("a", { deriver: null })]);

    expect((await store.getNarInfo(MAIN_SCOPE, "a"))?.deriver).toBeNull();

    await store.commitEntries([record("a", { deriver: "a.drv" })]);

    expect((await store.getNarInfo(MAIN_SCOPE, "a"))?.deriver).toBe("a.drv");

    await store.commitEntries([record("a", { deriver: null })]);

    expect((await store.getNarInfo(MAIN_SCOPE, "a"))?.deriver).toBeNull();

    const blob = (await store.getBlobForDownload(MAIN_SCOPE, "blob-a"))!;
    await store.markBlobGcBlocked(blob.id, "blocked");
    await store.commitEntries([record("a")]);

    await expect(store.listOwnerSummaries([owner])).resolves.toMatchObject([
      { name: "alice", blocked_blobs: [] },
    ]);
  });

  it("evicts expired PRs and stale paths while keeping live closures", async () => {
    const store = db!;
    const scope = prScope("alice", "repo", 7);
    const dep = "1".repeat(32);
    const middle = "2".repeat(32);
    const old = "3".repeat(32);
    const live = "4".repeat(32);
    const pr = "5".repeat(32);
    await store.commitEntries([
      record(dep),
      record(middle, { references: [`${dep}-package`] }),
      record(old),
      record(live, { now: 500, references: [`${middle}-package`] }),
      record(pr, { scope, prInfo: { repo: "repo", number: 7 } }),
    ]);

    await expect(store.listPrScopes("alice")).resolves.toMatchObject([
      { repo: "repo", pr_number: 7, path_count: 1 },
    ]);
    await expect(store.cacheStats()).resolves.toEqual({
      mainPaths: 4,
      prPaths: 1,
      activePrs: 1,
    });
    await expect(store.listOwnerSummaries([owner])).resolves.toMatchObject([
      { name: "alice", active_prs: 1, total_blobs: 5 },
    ]);
    await expect(store.evictExpiredPrScopes(200, true)).resolves.toBe(1);
    await expect(store.getNarInfo(scope, pr)).resolves.not.toBeNull();
    await expect(store.evictExpiredPrScopes(200, false)).resolves.toBe(1);
    await expect(store.listPrScopes(null)).resolves.toEqual([]);
    await expect(store.evictStaleMainPaths(200, true)).resolves.toBe(1);
    await expect(store.evictStaleMainPaths(200, false)).resolves.toBe(1);
    await expect(store.getNarInfo(MAIN_SCOPE, dep)).resolves.not.toBeNull();
    await expect(store.getNarInfo(MAIN_SCOPE, middle)).resolves.not.toBeNull();
    await expect(store.getNarInfo(MAIN_SCOPE, old)).resolves.toBeNull();
  });

  it("tracks unreferenced and blocked blobs, versions, and owner totals", async () => {
    const store = db!;
    await store.commitEntries([record("a"), record("b"), record("c")]);
    const live = await store.getBlobForDownload(MAIN_SCOPE, "blob-a");

    await expect(store.deleteBlobIfUnreferenced(live!.id)).resolves.toBeFalsy();
    await expect(
      store.cacheBlobVersionIds([{ blobId: live!.id, versionId: 42 }]),
    ).resolves.toBe(1);
    await expect(
      store.cacheBlobVersionIds([{ blobId: live!.id, versionId: 42 }]),
    ).resolves.toBe(0);
    expect(
      (await store.getBlobForDownload(MAIN_SCOPE, "blob-a"))?.ghcrVersionId,
    ).toBe(42);
    await expect(
      store.deleteStorePaths({
        ownerId: "alice",
        scope: MAIN_SCOPE,
        storeHash: "b",
        query: null,
      }),
    ).resolves.toBe(1);
    await expect(
      store.deleteStorePaths({
        ownerId: null,
        scope: null,
        storeHash: "c",
        query: null,
      }),
    ).resolves.toBe(1);

    const blobs = await store.listUnreferencedBlobs("alice");
    const blocked = blobs.find((blob) => blob.blobDigest === "blob-b")!;
    const removable = blobs.find((blob) => blob.blobDigest === "blob-c")!;
    await store.markBlobGcBlocked(blocked.id, "blocked");

    expect(
      (await store.listUnreferencedBlobs("alice")).map(
        (blob) => blob.blobDigest,
      ),
    ).toEqual(["blob-c"]);
    await expect(
      store.deleteBlobIfUnreferenced(removable.id),
    ).resolves.toBeTruthy();
    await expect(store.listKnownManifestsByPackage("alice")).resolves.toEqual(
      new Map([["cache", new Set(["manifest-a", "manifest-b"])]]),
    );
    await expect(store.cacheStats()).resolves.toEqual({
      mainPaths: 1,
      prPaths: 0,
      activePrs: 0,
    });
    await expect(store.listOwnerSummaries([owner])).resolves.toMatchObject([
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

  it("filters, sorts, limits, and deletes store paths with literal query matching", async () => {
    const store = db!;
    const scope = prScope("alice", "repo", 1);
    await store.commitEntries([
      record("a", {
        storePath: "/nix/store/a-Alpha_100%",
        fileSize: 20,
        now: 100,
      }),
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
      (await store.listStorePaths(null, null, 2)).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/d-package", "/nix/store/c-package"]);
    expect(
      (await store.listStorePaths("alice", MAIN_SCOPE, 10, "ALP")).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/a-Alpha_100%"]);
    // Underscore and percent match literally across SQL and MongoDB backends.
    expect(
      (await store.listStorePaths("alice", MAIN_SCOPE, 10, "alpha_100%")).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/a-Alpha_100%"]);
    await expect(
      store.listStorePaths("alice", MAIN_SCOPE, 10, "_"),
    ).resolves.toHaveLength(1);
    await expect(
      store.listStorePaths("alice", MAIN_SCOPE, 10, "%"),
    ).resolves.toHaveLength(1);
    expect(
      (
        await store.listStorePaths("alice", MAIN_SCOPE, 1, null, "accessed")
      ).map((item) => item.store_path),
    ).toEqual(["/nix/store/b-BETA"]);
    expect(
      (await store.listStorePaths("alice", MAIN_SCOPE, 10, null, "size")).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/a-Alpha_100%", "/nix/store/b-BETA"]);
    expect(
      (await store.listStorePaths("alice", scope, 10)).map(
        (item) => item.store_path,
      ),
    ).toEqual(["/nix/store/d-package"]);
    await expect(
      store.deleteStorePaths({
        ownerId: "alice",
        scope: MAIN_SCOPE,
        storeHash: null,
        query: "beta",
      }),
    ).resolves.toBe(1);
    await expect(store.getNarInfo(MAIN_SCOPE, "b")).resolves.toBeNull();
    await expect(store.getNarInfo(MAIN_SCOPE, "c")).resolves.not.toBeNull();
  });

  it("applies migrations idempotently", async () => {
    const store = db!;

    await expect(store.migrate()).resolves.toEqual([]);
    await expect(store.migrate()).resolves.toEqual([]);
  });
});
