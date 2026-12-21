import { randomBytes } from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

import {
  errorMessage,
  exportEnv,
  getInput,
  listStoreEntries,
  readEventPayload,
  removeTempFiles,
  saveState,
  tempDir,
} from "./common.ts";

const publicKeyRe = /^[^:\s#]+:[A-Z0-9+/]+={0,2}$/i;

function hasWhitespaceOrControl(value: string): boolean {
  if (/\s/.test(value)) {
    return true;
  }
  for (let i = 0; i < value.length; i += 1) {
    const code = value.charCodeAt(i);
    if (code < 0x20 || code === 0x7f) {
      return true;
    }
  }

  return false;
}

function assertHttpUrl(value: string, label: string): void {
  if (hasWhitespaceOrControl(value)) {
    throw new Error(
      `${label} must not contain whitespace or control characters`,
    );
  }
  const parsed = new URL(value);
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new Error(`${label} must use http:// or https://`);
  }
  if (parsed.hash) {
    throw new Error(`${label} must not contain a URL fragment`);
  }
}

function assertNixPublicKey(value: string, label: string): void {
  if (hasWhitespaceOrControl(value) || !publicKeyRe.test(value)) {
    throw new Error(`Invalid Nix public key for ${label}`);
  }
}

async function resolvePublicKeys(
  server: string,
  mainKeyInput: string,
  prKeyInput: string,
): Promise<{ mainKey: string; prKey: string }> {
  if (mainKeyInput && prKeyInput) {
    return { mainKey: mainKeyInput, prKey: prKeyInput };
  }
  const url = `${server}/api/v1/public-keys`;
  try {
    const response = await fetch(url, { signal: AbortSignal.timeout(15_000) });
    if (!response.ok) {
      console.log(
        `::warning::Failed to fetch public keys from ${url} (${response.status})`,
      );

      return { mainKey: mainKeyInput, prKey: prKeyInput };
    }
    const data = await response.json<{
      main_public_key?: string;
      pr_public_key?: string;
    }>();

    return {
      mainKey: mainKeyInput || (data.main_public_key ?? "").trim(),
      prKey: prKeyInput || (data.pr_public_key ?? "").trim(),
    };
  } catch (error) {
    console.log(
      `::warning::Failed to fetch public keys from ${url}: ${errorMessage(error)}`,
    );

    return { mainKey: mainKeyInput, prKey: prKeyInput };
  }
}

function configureNix(
  server: string,
  mainKey: string,
  prKey: string,
  options: { isPr: boolean; prNumber: number | null; isForkPr: boolean },
): void {
  const { isPr, prNumber, isForkPr } = options;
  const repository = process.env.GITHUB_REPOSITORY ?? "";
  const usePrOverlay =
    isPr &&
    prNumber !== null &&
    Boolean(prKey) &&
    !isForkPr &&
    Boolean(repository);
  if (usePrOverlay && hasWhitespaceOrControl(repository)) {
    throw new Error(
      "GITHUB_REPOSITORY must not contain whitespace or control characters",
    );
  }
  const substituter = usePrOverlay
    ? `${server}/pr/${repository}/${prNumber}`
    : server;
  if (mainKey) {
    assertNixPublicKey(mainKey, "main-public-key");
  }
  if (usePrOverlay) {
    assertNixPublicKey(prKey, "pr-public-key");
  }
  const keys = (usePrOverlay ? [mainKey, prKey] : [mainKey]).filter(Boolean);
  if (keys.length === 0) {
    return;
  }

  const configHome =
    process.env.XDG_CONFIG_HOME || path.join(os.homedir(), ".config");
  const nixConfPath = path.join(configHome, "nix", "nix.conf");
  fs.mkdirSync(path.dirname(nixConfPath), { recursive: true });
  fs.appendFileSync(
    nixConfPath,
    `\n# Configured by firn-action\nextra-substituters = ${substituter}\nextra-trusted-public-keys = ${keys.join(" ")}\n`,
  );
  console.log(`Configured Nix substituter: ${substituter}`);
}

function skipPush(message: string): void {
  console.log(message);
  exportEnv("FIRN_PATHS_FILE", os.devNull);
  saveState("should_push", "false");
}

async function main(): Promise<void> {
  const server = getInput("server").replace(/\/+$/, "");
  if (!server) {
    throw new Error("Input 'server' is required");
  }
  assertHttpUrl(server, "Input 'server'");

  const { mainKey, prKey } = await resolvePublicKeys(
    server,
    getInput("main-public-key"),
    getInput("pr-public-key"),
  );
  const eventName = process.env.GITHUB_EVENT_NAME || "";
  const event = readEventPayload();
  const isPr = eventName === "pull_request";
  const rawPrNumber = event.pull_request?.number;
  const prNumber =
    isPr &&
    typeof rawPrNumber === "number" &&
    Number.isSafeInteger(rawPrNumber) &&
    rawPrNumber > 0
      ? rawPrNumber
      : null;
  const headRepo = event.pull_request?.head?.repo?.full_name;
  // Treat missing or null head.repo (e.g. deleted fork) as a fork PR to fail closed
  const isForkPr =
    isPr && (!headRepo || headRepo !== process.env.GITHUB_REPOSITORY);

  configureNix(server, mainKey, prKey, { isPr, prNumber, isForkPr });

  if (getInput("push").toLowerCase() === "false") {
    skipPush("Cache push disabled by input 'push: false'");

    return;
  }
  if (eventName === "pull_request_target") {
    skipPush("::notice::Skipping Firn cache push on pull_request_target");

    return;
  }
  if (isForkPr) {
    skipPush("::notice::Skipping Firn cache push for fork pull request");

    return;
  }
  const hasOidc =
    Boolean(process.env.ACTIONS_ID_TOKEN_REQUEST_URL) &&
    Boolean(process.env.ACTIONS_ID_TOKEN_REQUEST_TOKEN);
  if (!getInput("token") && !hasOidc) {
    skipPush(
      "::warning::Skipping Firn cache push: neither 'token' nor GitHub Actions OIDC (permissions: id-token: write) is available",
    );

    return;
  }

  const pathsFileInput = getInput("paths-file");
  const runId = `${process.pid}-${randomBytes(6).toString("hex")}`;
  const pathsFile = path.resolve(
    pathsFileInput || path.join(tempDir(), `firn-paths-${runId}.txt`),
  );
  const createdTempFiles: string[] = [];
  try {
    fs.mkdirSync(path.dirname(pathsFile), { recursive: true });
    if (!fs.existsSync(pathsFile)) {
      if (!pathsFileInput) {
        createdTempFiles.push(pathsFile);
      }
      fs.writeFileSync(pathsFile, "");
    }
    exportEnv("FIRN_PATHS_FILE", pathsFile);
    saveState("paths_file", pathsFile);
    if (!pathsFileInput) {
      saveState("owns_paths_file", "true");
    }

    if (!getInput("paths")) {
      const snapshotFile = path.join(
        tempDir(),
        `firn-store-before-${runId}.txt`,
      );
      const before = listStoreEntries();
      createdTempFiles.push(snapshotFile);
      fs.writeFileSync(snapshotFile, `${before.join("\n")}\n`);
      console.log(`Snapshotted ${before.length} existing /nix/store entries`);
      saveState("snapshot_file", snapshotFile);
    }

    saveState("should_push", "true");
  } catch (error) {
    removeTempFiles(createdTempFiles);

    throw error;
  }
}

main().catch((error: unknown) => {
  console.error(`::error::${errorMessage(error)}`);
  process.exit(1);
});
