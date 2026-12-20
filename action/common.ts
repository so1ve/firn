import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";

import { errorMessage } from "../src/shared/format.ts";

export { errorMessage };

const STORE_DIR = "/nix/store";
const STORE_ENTRY_RE = /^[0-9a-df-np-sv-z]{32}-/;

export interface PullRequestEventPayload {
  pull_request?: {
    number?: number;
    head?: {
      repo?: {
        full_name?: string;
      };
    };
  };
}

export const getInput = (name: string): string =>
  (process.env[`INPUT_${name.toUpperCase()}`] ?? "").trim();

export const getState = (name: string): string =>
  (process.env[`STATE_${name}`] ?? "").trim();

function appendEnvFile(
  filePath: string | undefined,
  name: string,
  value: string,
): void {
  if (!filePath) {
    return;
  }
  const delimiter = `FIRN_EOF_${randomBytes(16).toString("hex")}`;
  fs.appendFileSync(
    filePath,
    `${name}<<${delimiter}\n${value}\n${delimiter}\n`,
  );
}

export const saveState = (name: string, value: string): void =>
  appendEnvFile(process.env.GITHUB_STATE, name, value);

export const exportEnv = (name: string, value: string): void =>
  appendEnvFile(process.env.GITHUB_ENV, name, value);

export const tempDir = (): string => process.env.RUNNER_TEMP || os.tmpdir();

export function readTrimmedLines(filePath: string): string[] {
  if (!filePath || !fs.existsSync(filePath)) {
    return [];
  }

  return fs
    .readFileSync(filePath, "utf8")
    .split(/\r?\n/)
    .map((line) => line.trim())
    .filter(Boolean);
}

const errnoCode = (error: unknown): string | undefined =>
  typeof error === "object" && error !== null && "code" in error
    ? String((error as { code?: unknown }).code)
    : undefined;

export function pathExists(filePath: string, followSymlinks = false): boolean {
  try {
    if (followSymlinks) {
      fs.statSync(filePath);
    } else {
      fs.lstatSync(filePath);
    }

    return true;
  } catch (error) {
    const code = errnoCode(error);
    if (code === "ENOENT" || code === "ENOTDIR") {
      return false;
    }

    throw error;
  }
}

export function listStoreEntries(): string[] {
  if (!fs.existsSync(STORE_DIR)) {
    return [];
  }

  return fs
    .readdirSync(STORE_DIR)
    .filter(
      (name) =>
        STORE_ENTRY_RE.test(name) &&
        !/\.(?:drv(?:\.chroot)?|lock|check)$/.test(name),
    );
}

export function removeTempFiles(filePaths: readonly string[]): void {
  for (const filePath of filePaths) {
    if (!filePath) {
      continue;
    }
    try {
      fs.rmSync(filePath, { force: true });
    } catch (error) {
      console.log(
        `::warning::Failed to remove temp file '${filePath}': ${errorMessage(error)}`,
      );
    }
  }
}

export function readEventPayload(): PullRequestEventPayload {
  const eventPath = process.env.GITHUB_EVENT_PATH;
  if (!eventPath) {
    return {};
  }
  try {
    return JSON.parse(
      fs.readFileSync(eventPath, "utf8"),
    ) as PullRequestEventPayload;
  } catch (error) {
    console.log(
      `::warning::Failed to read GITHUB_EVENT_PATH '${eventPath}': ${errorMessage(error)}`,
    );

    return {};
  }
}
