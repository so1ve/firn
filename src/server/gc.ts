import { errorMessage } from "../shared/format.ts";
import { unixNow } from "../shared/nix-format.ts";
import type { GcReport } from "../shared/protocol.ts";
import type { LoadedConfig, LoadedOwner } from "./config.ts";
import type { GcScheduleState, SqlDatabase, StorePathKey } from "./db.ts";
import {
  cacheBlobVersionIds,
  countUnreferencedBlobs,
  deleteBlobsIfUnreferenced,
  deleteGcPackageCursor,
  evictExpiredPrScopes,
  evictStaleMainPaths,
  existingManifestDigests,
  getBlobsEpoch,
  getGcScheduleState,
  getOwnerGcPackageCursors,
  listOwnerPackages,
  listUnreferencedBlobs,
  listUnreferencedBlobsByManifests,
  markBlobGcBlocked,
  recordGcScheduleState,
  saveGcPackageCursor,
  shiftGcPackageCursor,
} from "./db.ts";
import type { GhcrPackageClient, GhcrPackageVersion } from "./github.ts";
import {
  hasCachedInstallationToken,
  mintInstallationToken,
  openGhcrPackage,
} from "./github.ts";
import { log } from "./log.ts";

const SECONDS_PER_DAY = 86_400;
const ORPHAN_GRACE_SECONDS = 3600;
const DELETE_SUBREQUEST_RESERVE = 2;
const DELETE_CONCURRENCY = 4;
const UNREFERENCED_BLOB_BATCH_FLOOR = 100;

export const SCHEDULED_MAINTENANCE_INTERVAL_SECONDS = SECONDS_PER_DAY;

export interface RunGcOptions {
  /**
   * Minimum seconds between scheduled main-LRU eviction and GHCR orphan sweeps.
   * Omit (or pass 0) to run all maintenance phases immediately.
   */
  maintenanceIntervalSeconds?: number;
  onPathsEvicted?: (
    keys: StorePathKey[],
    maxPurges: number,
  ) => void | Promise<void>;
}

const isFirnNarVersion = (version: GhcrPackageVersion): boolean =>
  version.tags.length > 0 &&
  version.tags.every((tag) => tag.startsWith("nar-"));

interface GcState {
  db: SqlDatabase;
  config: LoadedConfig;
  report: GcReport;
  failedTokenOwners: Set<string>;
  abortedPackages: Set<string>;
  subrequests: number;
  orphansDeleted: number;
}

const packageKey = (ownerName: string, pkg: string): string =>
  `${ownerName}\0${pkg}`;

interface DeleteTarget {
  versionId: number;
  manifestDigest: string;
  blobId?: number;
}

const hasBudget = (state: GcState, needed: number): boolean =>
  state.subrequests + needed <= state.config.gc.maxSubrequests;

const canAccessOwner = (state: GcState, owner: LoadedOwner): boolean =>
  Boolean(
    state.config.githubPackagesToken ||
    (state.config.githubApp && owner.githubInstallationId !== null),
  );

function recordError(state: GcState, message: string, count = 1): void {
  state.report.blob_errors += count;
  state.report.last_error ??= message;
}

async function acquireOwnerToken(
  state: GcState,
  owner: LoadedOwner,
  extraBudget: number,
): Promise<
  { status: "ok"; token: string } | { status: "skip" } | { status: "error" }
> {
  const { githubPackagesToken, githubApp, githubApiUrl } = state.config;
  if (githubPackagesToken) {
    return hasBudget(state, extraBudget)
      ? { status: "ok", token: githubPackagesToken }
      : { status: "skip" };
  }
  if (state.failedTokenOwners.has(owner.name)) {
    return { status: "error" };
  }
  if (!githubApp || owner.githubInstallationId === null) {
    return { status: "skip" };
  }
  const hasCached = hasCachedInstallationToken(
    githubApp,
    githubApiUrl,
    owner.githubInstallationId,
  );
  if (!hasBudget(state, (hasCached ? 0 : 1) + extraBudget)) {
    return { status: "skip" };
  }

  try {
    const token = await mintInstallationToken(
      githubApp,
      githubApiUrl,
      owner.githubInstallationId,
      {
        onRequest: () => {
          state.subrequests += 1;
        },
      },
    );

    return { status: "ok", token };
  } catch (error) {
    state.failedTokenOwners.add(owner.name);
    const detail = errorMessage(error);
    state.report.last_error ??= detail;
    log.error("failed to mint GitHub App installation token for GC", {
      owner: owner.name,
      error: detail,
    });

    return { status: "error" };
  }
}

async function deleteVersion(
  state: GcState,
  pkgClient: GhcrPackageClient,
  ownerName: string,
  pkg: string,
  target: DeleteTarget,
  justListed: boolean,
  deletedBlobIds: number[],
): Promise<"deleted" | "blocked" | "error" | "abort_package"> {
  const { versionId, manifestDigest, blobId } = target;
  try {
    const { outcome } = await pkgClient.deleteVersion(
      versionId,
      manifestDigest,
    );

    if (outcome.kind === "deleted") {
      if (blobId === undefined) {
        state.report.blobs_deleted += 1;
        state.orphansDeleted += 1;
      } else {
        deletedBlobIds.push(blobId);
      }

      return "deleted";
    }

    if (outcome.kind === "not_found") {
      let confirmedAbsent = false;
      let stillExists = justListed;
      if (!justListed && hasBudget(state, 1)) {
        stillExists = await pkgClient.exists(versionId);
        confirmedAbsent = !stillExists;
      }
      if (confirmedAbsent && blobId !== undefined) {
        deletedBlobIds.push(blobId);

        return "deleted";
      }
      if (!justListed && !confirmedAbsent && !stillExists) {
        state.report.blobs_skipped += 1;

        return "error";
      }

      const detail = `GHCR returned 404 deleting existing version ${versionId} in ${ownerName}/${pkg} (${outcome.reason || "check GitHub App Packages write permission and repository access"})`;
      recordError(state, detail);
      log.error(detail, {
        owner: ownerName,
        package: pkg,
        version_id: versionId,
        manifest: manifestDigest,
      });

      return "abort_package";
    }

    if (outcome.kind === "denied") {
      recordError(state, outcome.message);
      log.error("failed to delete GHCR package version", {
        owner: ownerName,
        package: pkg,
        manifest: manifestDigest,
        error: outcome.message,
      });

      return "abort_package";
    }

    if (blobId !== undefined) {
      await markBlobGcBlocked(state.db, blobId, outcome.reason);
      state.report.blobs_blocked += 1;
    }
    log.warn("GHCR refused deletion permanently", {
      owner: ownerName,
      package: pkg,
      manifest: manifestDigest,
      reason: outcome.reason,
    });

    return "blocked";
  } catch (error) {
    const detail = errorMessage(error);
    recordError(state, detail);
    log.error("failed to delete GHCR package version", {
      owner: ownerName,
      package: pkg,
      manifest: manifestDigest,
      error: detail,
    });

    return "error";
  }
}

function pushRemaining(
  remaining: DeleteTarget[],
  targets: readonly DeleteTarget[],
  fromIndex: number,
): void {
  for (let i = fromIndex; i < targets.length; i += 1) {
    remaining.push(targets[i]);
  }
}

async function deleteBatch(
  state: GcState,
  pkgClient: GhcrPackageClient,
  ownerName: string,
  pkg: string,
  targets: readonly DeleteTarget[],
  justListed: boolean,
  shouldSkip?: (target: DeleteTarget) => Promise<boolean>,
): Promise<{
  deleted: number;
  aborted: boolean;
  budgetExhausted: boolean;
  remaining: DeleteTarget[];
}> {
  let deleted = 0;
  let aborted = false;
  let budgetExhausted = false;
  const remaining: DeleteTarget[] = [];
  const deletedBlobIds: number[] = [];

  let nextIdx = 0;
  while (nextIdx < targets.length) {
    const target = targets[nextIdx];
    if (!hasBudget(state, DELETE_SUBREQUEST_RESERVE)) {
      state.report.blobs_skipped += targets.length - nextIdx;
      pushRemaining(remaining, targets, nextIdx);
      budgetExhausted = true;

      return { deleted, aborted, budgetExhausted, remaining };
    }
    if (shouldSkip && (await shouldSkip(target))) {
      nextIdx += 1;

      continue;
    }

    const probeIdx = nextIdx;
    nextIdx += 1;
    const res = await deleteVersion(
      state,
      pkgClient,
      ownerName,
      pkg,
      target,
      justListed,
      deletedBlobIds,
    );
    if (res === "abort_package") {
      state.report.blobs_skipped += targets.length - nextIdx;
      pushRemaining(remaining, targets, probeIdx);
      aborted = true;

      break;
    }
    if (res === "deleted") {
      deleted += 1;
    } else if (res === "error") {
      remaining.push(target);
    }

    break;
  }

  if (!aborted && nextIdx < targets.length) {
    let inFlightReserve = 0;
    const inFlight = new Set<Promise<void>>();

    while (nextIdx < targets.length && !aborted) {
      if (
        inFlight.size < DELETE_CONCURRENCY &&
        state.subrequests + inFlightReserve + DELETE_SUBREQUEST_RESERVE <=
          state.config.gc.maxSubrequests
      ) {
        const idx = nextIdx;
        nextIdx += 1;
        inFlightReserve += DELETE_SUBREQUEST_RESERVE;
        const target = targets[idx];
        const task = (async () => {
          try {
            if (shouldSkip && (await shouldSkip(target))) {
              return;
            }
            const res = await deleteVersion(
              state,
              pkgClient,
              ownerName,
              pkg,
              target,
              justListed,
              deletedBlobIds,
            );
            if (res === "abort_package") {
              aborted = true;
              remaining.push(target);
            } else if (res === "deleted") {
              deleted += 1;
            } else if (res === "error") {
              remaining.push(target);
            }
          } finally {
            inFlightReserve -= DELETE_SUBREQUEST_RESERVE;
          }
        })();
        inFlight.add(task);
        void task.finally(() => {
          inFlight.delete(task);
        });

        continue;
      }

      if (inFlight.size === 0) {
        budgetExhausted = true;

        break;
      }
      await Promise.race(inFlight);
    }

    if (inFlight.size > 0) {
      await Promise.all(inFlight);
    }
    if (nextIdx < targets.length) {
      state.report.blobs_skipped += targets.length - nextIdx;
      pushRemaining(remaining, targets, nextIdx);
    }
  }

  if (deletedBlobIds.length > 0) {
    state.report.blobs_deleted += await deleteBlobsIfUnreferenced(
      state.db,
      deletedBlobIds,
    );
  }

  return { deleted, aborted, budgetExhausted, remaining };
}

async function gcUnreferencedBlobs(
  state: GcState,
  owners: readonly LoadedOwner[],
  now: number,
): Promise<void> {
  const batchLimit = Math.max(
    UNREFERENCED_BLOB_BATCH_FLOOR,
    state.config.gc.maxSubrequests,
  );

  for (const owner of owners) {
    const fetched = await listUnreferencedBlobs(
      state.db,
      owner.name,
      batchLimit + 1,
    );
    if (fetched.length === 0) {
      continue;
    }
    const hasMore = fetched.length > batchLimit;
    const unreferenced = hasMore ? fetched.slice(0, batchLimit) : fetched;
    if (hasMore) {
      state.report.blobs_skipped += 1;
    }

    const hasKnownTargets = unreferenced.some((b) => b.ghcrVersionId !== null);
    const auth = await acquireOwnerToken(
      state,
      owner,
      hasKnownTargets
        ? DELETE_SUBREQUEST_RESERVE
        : 1 + DELETE_SUBREQUEST_RESERVE,
    );
    if (auth.status !== "ok") {
      if (auth.status === "skip") {
        state.report.blobs_skipped += unreferenced.length;
      } else {
        state.report.blob_errors += unreferenced.length;
      }

      continue;
    }

    const cursors = await getOwnerGcPackageCursors(state.db, owner.name);
    const grouped = Map.groupBy(unreferenced, (b) => b.ghcrPackage);
    if (!hasMore) {
      for (const stalePkg of cursors.keys()) {
        if (!grouped.has(stalePkg)) {
          await deleteGcPackageCursor(state.db, owner.name, stalePkg);
        }
      }
    }
    const ghcrOwner = owner.name.toLowerCase();
    for (const [pkg, pkgBlobs] of grouped) {
      const existingCursor = cursors.get(pkg);
      const pkgClient = openGhcrPackage(
        state.config.githubApiUrl,
        ghcrOwner,
        owner.ownerType,
        auth.token,
        pkg,
        () => {
          state.subrequests += 1;
        },
        () => hasBudget(state, 1 + DELETE_SUBREQUEST_RESERVE),
      );
      const knownTargets: DeleteTarget[] = [];
      const unknownBlobs = [];
      for (const blob of pkgBlobs) {
        if (blob.ghcrVersionId === null) {
          unknownBlobs.push(blob);
        } else {
          knownTargets.push({
            versionId: blob.ghcrVersionId,
            manifestDigest: blob.manifestDigest,
            blobId: blob.id,
          });
        }
      }

      const knownResult = await deleteBatch(
        state,
        pkgClient,
        owner.name,
        pkg,
        knownTargets,
        false,
      );
      const baseOffset = existingCursor
        ? Math.max(0, existingCursor.nextOffset - knownResult.deleted)
        : 0;
      async function shiftCursorForKnownDeletes() {
        if (existingCursor && knownResult.deleted > 0) {
          await shiftGcPackageCursor(
            state.db,
            owner.name,
            pkg,
            knownResult.deleted,
            existingCursor.scanStartedAt,
          );
        }
      }

      if (knownResult.aborted || unknownBlobs.length === 0) {
        if (knownResult.aborted) {
          state.abortedPackages.add(packageKey(owner.name, pkg));
        }
        if (existingCursor) {
          if (
            !hasMore &&
            knownResult.remaining.length === 0 &&
            !knownResult.aborted
          ) {
            await deleteGcPackageCursor(state.db, owner.name, pkg);
          } else {
            await shiftCursorForKnownDeletes();
          }
        }

        continue;
      }

      const maxListPages =
        state.config.gc.maxSubrequests -
        state.subrequests -
        DELETE_SUBREQUEST_RESERVE;
      if (maxListPages < 1) {
        await shiftCursorForKnownDeletes();
        state.report.blobs_skipped += unknownBlobs.length;

        continue;
      }

      const startPage = Math.floor(baseOffset / 100) + 1;
      const scanStartedAt =
        startPage === 1 || !existingCursor ? now : existingCursor.scanStartedAt;

      let listed: Awaited<ReturnType<GhcrPackageClient["listVersions"]>>;
      try {
        listed = await pkgClient.listVersions(
          maxListPages,
          new Set(unknownBlobs.map((b) => b.manifestDigest)),
          undefined,
          startPage,
        );
      } catch (error) {
        await shiftCursorForKnownDeletes();
        const detail = errorMessage(error);
        recordError(state, detail, unknownBlobs.length);
        log.error("failed to list GHCR package versions for GC", {
          owner: owner.name,
          package: pkg,
          error: detail,
        });

        continue;
      }

      const resolvedTargets: DeleteTarget[] = [];
      const absentBlobIds: number[] = [];
      const unknownDigests = new Set<string>();
      let unresolvedSkipped = 0;

      for (const blob of unknownBlobs) {
        unknownDigests.add(blob.manifestDigest);
        const versionId = listed.versions.get(blob.manifestDigest);
        if (versionId !== undefined) {
          resolvedTargets.push({
            versionId,
            manifestDigest: blob.manifestDigest,
            blobId: blob.id,
          });
        } else if (listed.complete && startPage === 1) {
          absentBlobIds.push(blob.id);
        } else {
          state.report.blobs_skipped += 1;
          unresolvedSkipped += 1;
        }
      }

      if (hasMore && listed.versions.size > 0) {
        const extraDigests = [...listed.versions.keys()].filter(
          (digest) => !unknownDigests.has(digest),
        );
        if (extraDigests.length > 0) {
          const extraBlobs = await listUnreferencedBlobsByManifests(
            state.db,
            owner.name,
            pkg,
            extraDigests,
          );
          for (const extra of extraBlobs) {
            resolvedTargets.push({
              versionId: listed.versions.get(extra.manifestDigest)!,
              manifestDigest: extra.manifestDigest,
              blobId: extra.id,
            });
          }
        }
      }

      if (absentBlobIds.length > 0) {
        state.report.blobs_deleted += await deleteBlobsIfUnreferenced(
          state.db,
          absentBlobIds,
        );
      }

      const resolvedResult = await deleteBatch(
        state,
        pkgClient,
        owner.name,
        pkg,
        resolvedTargets,
        true,
      );
      if (resolvedResult.aborted) {
        state.abortedPackages.add(packageKey(owner.name, pkg));
      }
      const toCache = resolvedResult.remaining
        .filter(
          (t): t is DeleteTarget & { blobId: number } => t.blobId !== undefined,
        )
        .map(({ blobId, versionId }) => ({ blobId, versionId }));
      const newlyCached = await cacheBlobVersionIds(state.db, toCache);

      const pkgDrained =
        !hasMore &&
        unresolvedSkipped === 0 &&
        resolvedResult.remaining.length === 0 &&
        !resolvedResult.aborted;

      if (listed.complete || pkgDrained) {
        if (existingCursor) {
          await deleteGcPackageCursor(state.db, owner.name, pkg);
        }
        if (
          newlyCached > 0 ||
          (listed.complete && startPage > 1 && unresolvedSkipped > 0)
        ) {
          state.report.scan_progressed = true;
        }
      } else {
        const newNextOffset = Math.max(
          0,
          listed.nextOffset - resolvedResult.deleted,
        );
        await saveGcPackageCursor(
          state.db,
          owner.name,
          pkg,
          newNextOffset,
          scanStartedAt,
        );
        if (newlyCached > 0 || newNextOffset > baseOffset) {
          state.report.scan_progressed = true;
        }
      }
    }
  }
}

async function sweepOwnerOrphans(
  state: GcState,
  owner: LoadedOwner,
  orphanCutoff: number,
): Promise<boolean> {
  if (!canAccessOwner(state, owner)) {
    return false;
  }
  const packages = await listOwnerPackages(state.db, owner.name);
  if (packages.length === 0) {
    return false;
  }

  const auth = await acquireOwnerToken(
    state,
    owner,
    1 + DELETE_SUBREQUEST_RESERVE,
  );
  if (auth.status === "skip") {
    return true;
  }
  if (auth.status === "error") {
    state.report.blob_errors += 1;

    return false;
  }

  const ghcrOwner = owner.name.toLowerCase();
  for (const pkg of packages) {
    if (state.abortedPackages.has(packageKey(owner.name, pkg))) {
      continue;
    }
    const pkgClient = openGhcrPackage(
      state.config.githubApiUrl,
      ghcrOwner,
      owner.ownerType,
      auth.token,
      pkg,
      () => {
        state.subrequests += 1;
      },
      () => hasBudget(state, 1 + DELETE_SUBREQUEST_RESERVE),
    );
    for (let page = 1; ;) {
      if (!hasBudget(state, 1 + DELETE_SUBREQUEST_RESERVE)) {
        return true;
      }

      let pageResult: Awaited<ReturnType<GhcrPackageClient["listPage"]>>;
      try {
        pageResult = await pkgClient.listPage(page);
      } catch (error) {
        const detail = errorMessage(error);
        recordError(state, detail);
        log.error("failed to list GHCR versions during orphan sweep", {
          owner: owner.name,
          package: pkg,
          page,
          error: detail,
        });

        break;
      }

      if (pageResult.notFound || pageResult.versions.length === 0) {
        break;
      }

      const candidates = pageResult.versions.filter(
        (v) =>
          isFirnNarVersion(v) &&
          v.updatedAt !== null &&
          v.updatedAt <= orphanCutoff,
      );
      let orphans: DeleteTarget[] = [];
      let blobsEpochAtCheck = 0;
      if (candidates.length > 0) {
        blobsEpochAtCheck = await getBlobsEpoch(state.db);
        const known = await existingManifestDigests(
          state.db,
          owner.name,
          pkg,
          candidates.map((v) => v.name),
        );
        orphans = candidates
          .filter((v) => !known.has(v.name))
          .map((v) => ({ versionId: v.id, manifestDigest: v.name }));
      }

      const result = await deleteBatch(
        state,
        pkgClient,
        owner.name,
        pkg,
        orphans,
        true,
        orphans.length > 0
          ? async (target) => {
              if ((await getBlobsEpoch(state.db)) === blobsEpochAtCheck) {
                return false;
              }
              const nowKnown = await existingManifestDigests(
                state.db,
                owner.name,
                pkg,
                [target.manifestDigest],
              );

              return nowKnown.has(target.manifestDigest);
            }
          : undefined,
      );
      if (result.budgetExhausted) {
        return true;
      }
      if (result.aborted || pageResult.versions.length < 100) {
        break;
      }
      if (result.deleted === 0) {
        page += 1;
      }
    }
  }

  return false;
}

async function sweepOrphanManifests(
  state: GcState,
  owners: readonly LoadedOwner[],
  orphanCutoff: number,
): Promise<boolean> {
  for (const owner of owners) {
    if (await sweepOwnerOrphans(state, owner, orphanCutoff)) {
      if (state.report.blobs_skipped === 0) {
        state.report.blobs_skipped += 1;
      }

      return true;
    }
  }

  return false;
}

export async function runGc(
  db: SqlDatabase,
  config: LoadedConfig,
  dryRun: boolean,
  options: RunGcOptions = {},
): Promise<GcReport> {
  const now = unixNow();
  const maintenanceInterval = options.maintenanceIntervalSeconds ?? 0;
  const schedule =
    !dryRun && maintenanceInterval > 0
      ? await getGcScheduleState(db)
      : { lastMainLruAt: 0, lastOrphanSweepAt: 0 };
  const runMainLru =
    dryRun ||
    maintenanceInterval <= 0 ||
    now - schedule.lastMainLruAt >= maintenanceInterval;
  const runOrphanSweep =
    !dryRun &&
    (maintenanceInterval <= 0 ||
      now - schedule.lastOrphanSweepAt >= maintenanceInterval);

  const report: GcReport = {
    pr_paths_removed: 0,
    main_paths_removed: 0,
    blobs_deleted: 0,
    blobs_blocked: 0,
    blobs_skipped: 0,
    blob_errors: 0,
  };

  const state: GcState = {
    db,
    config,
    report,
    failedTokenOwners: new Set(),
    abortedPackages: new Set(),
    subrequests: 0,
    orphansDeleted: 0,
  };
  const owners = [...config.ownersByName.values()];
  const scheduleUpdates: Partial<GcScheduleState> = {};

  const onPathsEvicted = dryRun ? undefined : options.onPathsEvicted;
  const evictedKeys: StorePathKey[] | undefined = onPathsEvicted
    ? []
    : undefined;

  try {
    report.pr_paths_removed = await evictExpiredPrScopes(
      db,
      now - config.gc.prTtlDays * SECONDS_PER_DAY,
      dryRun,
      evictedKeys,
    );
  } catch (error) {
    if (dryRun) {
      throw error;
    }
    const detail = errorMessage(error);
    recordError(state, detail);
    log.error("expired PR scope eviction failed; continuing GC", {
      error: detail,
    });
  }

  if (runMainLru) {
    try {
      const lruResult = await evictStaleMainPaths(
        db,
        now - config.gc.mainLruDays * SECONDS_PER_DAY,
        dryRun,
        evictedKeys,
      );
      report.main_paths_removed = lruResult.removed;
      if (!dryRun && !lruResult.aborted) {
        scheduleUpdates.lastMainLruAt = now;
      }
    } catch (error) {
      if (dryRun) {
        throw error;
      }
      const detail = errorMessage(error);
      recordError(state, detail);
      log.error("stale main path eviction failed; continuing blob GC", {
        error: detail,
      });
    }
  }

  if (dryRun) {
    for (const owner of owners) {
      report.blobs_skipped += await countUnreferencedBlobs(db, owner.name);
    }
  } else {
    await gcUnreferencedBlobs(state, owners, now);
    if (runOrphanSweep && hasBudget(state, 1 + DELETE_SUBREQUEST_RESERVE)) {
      const errorsBeforeSweep = report.blob_errors;
      const sweepIncomplete = await sweepOrphanManifests(
        state,
        owners,
        now - ORPHAN_GRACE_SECONDS,
      );
      const sweepFailed = report.blob_errors > errorsBeforeSweep;
      // Sleep for the maintenance interval once no errors occurred and either the sweep finished
      // or hit the subrequest cap without finding orphans (prevents 30m re-scans on huge packages)
      if (!sweepFailed && (!sweepIncomplete || state.orphansDeleted === 0)) {
        scheduleUpdates.lastOrphanSweepAt = now;
      }
    }
    if (Object.keys(scheduleUpdates).length > 0) {
      await recordGcScheduleState(db, scheduleUpdates);
    }
    if (onPathsEvicted && evictedKeys && evictedKeys.length > 0) {
      const remainingBudget = Math.max(
        0,
        config.gc.maxSubrequests - state.subrequests,
      );
      if (remainingBudget > 0) {
        await onPathsEvicted(evictedKeys, remainingBudget);
      }
    }
  }

  log.info("garbage collection cycle complete", {
    dry_run: dryRun,
    subrequests: state.subrequests,
    orphans_deleted: state.orphansDeleted,
    ...report,
  });

  return report;
}
