import fs from "node:fs";

import { PushHttpError, resolveInputPath, runPush } from "../src/cli/push.ts";
import {
  errorMessage,
  getInput,
  getState,
  listStoreEntries,
  pathExists,
  readTrimmedLines,
  removeTempFiles,
} from "./common.ts";

function existsForPush(storePath: string): boolean {
  try {
    resolveInputPath(storePath);

    return true;
  } catch {
    return false;
  }
}

async function main(): Promise<void> {
  if (getState("should_push") !== "true") {
    return;
  }

  const snapshotFile = getState("snapshot_file");
  const ownedPathsFile =
    getState("owns_paths_file") === "true" ? getState("paths_file") : "";

  try {
    const server = getInput("server").replace(/\/+$/, "");
    const githubToken = getInput("github-token");
    if (githubToken) {
      process.env.GITHUB_TOKEN = githubToken;
    }

    const fromInput = getInput("paths").split(/\s+/).filter(Boolean);
    const explicitPaths = [
      ...new Set([...fromInput, ...readTrimmedLines(getState("paths_file"))]),
    ].filter(existsForPush);

    if (getInput("paths") && explicitPaths.length === 0) {
      console.log("No existing paths matched 'paths' input; nothing to push.");

      return;
    }

    let targetPaths: string[];
    let excludeUnreferencedFods = false;

    if (explicitPaths.length > 0) {
      targetPaths = explicitPaths;
      console.log(
        `Inspecting ${targetPaths.length} explicit Nix store paths for ${server}`,
      );
    } else {
      if (!snapshotFile || !fs.existsSync(snapshotFile)) {
        console.log("::warning::Firn store snapshot missing; skipping push");

        return;
      }
      const before = new Set(readTrimmedLines(snapshotFile));
      targetPaths = listStoreEntries()
        .filter((entry) => !before.has(entry))
        .map((entry) => `/nix/store/${entry}`)
        .filter((storePath) => pathExists(storePath));
      excludeUnreferencedFods = true;

      if (targetPaths.length === 0) {
        console.log("No new Nix store paths to push.");

        return;
      }
      console.log(
        `Inspecting ${targetPaths.length} new /nix/store entries for ${server}`,
      );
    }

    const jobsRaw = Number.parseInt(getInput("jobs"), 10);
    await runPush({
      server,
      owner: getInput("owner") || undefined,
      token: getInput("token") || undefined,
      excludeUnreferencedFods,
      skipSignedBy:
        getInput("include-upstream").toLowerCase() === "true"
          ? []
          : ["cache.nixos.org-1:"],
      jobs: Number.isFinite(jobsRaw) && jobsRaw > 0 ? jobsRaw : 4,
      zstdLevel: 3,
      paths: targetPaths,
    });
  } finally {
    removeTempFiles([snapshotFile, ownedPathsFile]);
  }
}

try {
  await main();
} catch (error) {
  if (
    error instanceof PushHttpError &&
    error.status === 403 &&
    error.code === "non-main-ref"
  ) {
    console.log(`::notice::Skipping Firn cache push: ${error.body}`);
    process.exit(0);
  }
  console.error(`::error::${errorMessage(error)}`);
  process.exit(1);
}
