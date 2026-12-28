import {
  applyD1Migrations,
  createExecutionContext,
  reset,
  waitOnExecutionContext,
} from "cloudflare:test";
import { env } from "cloudflare:workers";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";

import type { CloudflareWorkerEnv } from "../entry/cloudflare.ts";
import worker from "../entry/cloudflare.ts";
import { MAIN_SCOPE } from "../shared/format.ts";
import {
  SigningKeyPair,
  base64ToBytes,
  buildTraceFingerprint,
  bytesToBase64,
  encodeHex,
  fingerprint,
  formatSha256NixBase32,
  unixNow,
} from "../shared/nix-format.ts";
import { OciClient } from "../shared/oci.ts";
import type {
  AdminStatusResponse,
  CommitRequest,
  CommitResponse,
  GcReport,
  PlanRequest,
  PlanResponse,
  PublicKeysResponse,
  StorePathSummary,
} from "../shared/protocol.ts";
import { loadConfig } from "./config.ts";
import {
  commitEntries,
  d1Adapter,
  evictStaleMainPaths,
  getNarInfo,
  listUnreferencedBlobs,
  listUnreferencedBlobsByManifests,
  saveGcPackageCursor,
} from "./db.ts";
import { runGc } from "./gc.ts";
import {
  mintInstallationToken,
  openGhcrPackage,
  verifyOidcToken,
} from "./github.ts";
import type { HranaPipelineRequestBody } from "./hrana-test-helper.ts";
import { createMockHranaServer } from "./hrana-test-helper.ts";

interface MockVersion {
  id: number;
  name: string;
  created_at?: string;
  updated_at?: string;
  metadata?: { container?: { tags?: string[] } };
}

interface MockStore {
  blobs: Map<string, Uint8Array>;
  manifests: Map<string, Uint8Array>;
  versions: Map<string, MockVersion[]>;
  blockedPackages: Set<string>;
  deletedVersions: number[];
  deletedPackages: string[];
  nextVersionId: number;
}

const encoder = new TextEncoder();

async function verifySignature(
  publicKey: string,
  fp: string,
  signature: string,
): Promise<boolean> {
  const [trimmedKey, trimmedSig] = [publicKey.trim(), signature.trim()];
  const [keySep, sigSep] = [trimmedKey.indexOf(":"), trimmedSig.indexOf(":")];
  if (keySep === -1 || sigSep === -1) {
    throw new Error("invalid Nix key or signature format");
  }
  if (trimmedKey.slice(0, keySep) !== trimmedSig.slice(0, sigSep)) {
    return false;
  }

  const keyBytes = base64ToBytes(trimmedKey.slice(keySep + 1));
  const sigBytes = base64ToBytes(trimmedSig.slice(sigSep + 1));
  if (keyBytes.length !== 32 || sigBytes.length !== 64) {
    return false;
  }

  const key = await crypto.subtle.importKey("raw", keyBytes, "Ed25519", false, [
    "verify",
  ]);

  return crypto.subtle.verify("Ed25519", key, sigBytes, encoder.encode(fp));
}

const base64UrlEncode = (bytes: Uint8Array): string =>
  bytesToBase64(bytes)
    .replaceAll("+", "-")
    .replaceAll("/", "_")
    .replace(/=+$/, "");

function toPem(der: Uint8Array, label: string): string {
  const lines = bytesToBase64(der).match(/.{1,64}/g) ?? [];

  return `-----BEGIN ${label}-----\n${lines.join("\n")}\n-----END ${label}-----`;
}

async function generateRsaPair() {
  const pair = (await crypto.subtle.generateKey(
    {
      name: "RSASSA-PKCS1-v1_5",
      modulusLength: 2048,
      publicExponent: new Uint8Array([1, 0, 1]),
      hash: "SHA-256",
    },
    true,
    ["sign", "verify"],
  )) as CryptoKeyPair;

  const pkcs8 = new Uint8Array(
    (await crypto.subtle.exportKey("pkcs8", pair.privateKey)) as ArrayBuffer,
  );
  const jwk = (await crypto.subtle.exportKey(
    "jwk",
    pair.publicKey,
  )) as JsonWebKey;

  return {
    privateKey: pair.privateKey,
    pkcs8Pem: toPem(pkcs8, "PRIVATE KEY"),
    jwk: { ...jwk, kid: "test-kid-1", alg: "RS256", use: "sig" },
  };
}

async function signJwt(
  privateKey: CryptoKey,
  claims: Record<string, unknown>,
): Promise<string> {
  const header = base64UrlEncode(
    encoder.encode(
      JSON.stringify({ alg: "RS256", typ: "JWT", kid: "test-kid-1" }),
    ),
  );
  const payload = base64UrlEncode(encoder.encode(JSON.stringify(claims)));
  const input = `${header}.${payload}`;
  const sig = new Uint8Array(
    await crypto.subtle.sign(
      "RSASSA-PKCS1-v1_5",
      privateKey,
      encoder.encode(input),
    ),
  );

  return `${input}.${base64UrlEncode(sig)}`;
}

async function signWebhook(secret: string, body: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    "raw",
    encoder.encode(secret),
    { name: "HMAC", hash: "SHA-256" },
    false,
    ["sign"],
  );
  const mac = new Uint8Array(
    await crypto.subtle.sign("HMAC", key, encoder.encode(body)),
  );

  return `sha256=${encodeHex(mac)}`;
}

const createMockFetch =
  (jwk: JsonWebKey, store: MockStore): typeof globalThis.fetch =>
  async (input: RequestInfo | URL, init?: RequestInit) => {
    const req = new Request(input, init);
    const method = req.method.toUpperCase();
    const url = new URL(req.url);

    if (url.pathname === "/.well-known/jwks") {
      return Response.json({ keys: [jwk] });
    }
    if (url.pathname === "/token") {
      return Response.json({ token: "mock-oci-token" });
    }

    const blobMatch =
      /^\/v2\/([^/]+)\/([^/]+)\/blobs\/(sha256:[0-9a-f]{64})$/.exec(
        url.pathname,
      );
    if (blobMatch) {
      const key = `${blobMatch[1]}/${blobMatch[2]}/${blobMatch[3]}`;
      if (!store.blobs.has(key)) {
        return new Response("not found", { status: 404 });
      }

      return method === "HEAD"
        ? new Response(null, { status: 200 })
        : new Response(null, {
            status: 307,
            headers: { Location: `https://cdn.example/cdn/${key}` },
          });
    }

    const manifestMatch = /^\/v2\/([^/]+)\/([^/]+)\/manifests\/(.+)$/.exec(
      url.pathname,
    );
    if (manifestMatch) {
      const found = store.manifests.get(
        `${manifestMatch[1]}/${manifestMatch[2]}/${manifestMatch[3]}`,
      );

      return found
        ? new Response(found as BodyInit, {
            status: 200,
            headers: {
              "Content-Type": "application/vnd.oci.image.manifest.v1+json",
            },
          })
        : new Response("not found", { status: 404 });
    }

    if (/^\/app\/installations\/\d+\/access_tokens$/.test(url.pathname)) {
      return Response.json(
        { token: "ghs_mock_install_token" },
        { status: 201 },
      );
    }

    const versionsListMatch =
      /^\/users\/([^/]+)\/packages\/container\/([^/]+)\/versions$/.exec(
        url.pathname,
      );
    if (versionsListMatch && method === "GET") {
      const all =
        store.versions.get(`${versionsListMatch[1]}/${versionsListMatch[2]}`) ??
        [];
      const perPage = Number.parseInt(
        url.searchParams.get("per_page") ?? "100",
        10,
      );
      const page = Number.parseInt(url.searchParams.get("page") ?? "1", 10);
      const start = (page - 1) * perPage;

      return Response.json(all.slice(start, start + perPage));
    }

    const versionItemMatch =
      /^\/users\/([^/]+)\/packages\/container\/([^/]+)\/versions\/(\d+)$/.exec(
        url.pathname,
      );
    if (versionItemMatch) {
      const key = `${versionItemMatch[1]}/${versionItemMatch[2]}`;
      const vid = Number.parseInt(versionItemMatch[3], 10);
      const list = store.versions.get(key) ?? [];

      if (method === "GET") {
        const found = list.find((item) => item.id === vid);

        return found
          ? Response.json(found)
          : Response.json({ message: "Not Found" }, { status: 404 });
      }
      if (method === "DELETE") {
        if (store.blockedPackages.has(key)) {
          return Response.json(
            {
              message:
                "You cannot delete a public package version that has more than 5000 downloads.",
            },
            { status: 400 },
          );
        }
        if (list.length === 1) {
          return Response.json(
            {
              message:
                "You cannot delete the last version of a package. You must delete the package instead.",
            },
            { status: 400 },
          );
        }
        store.versions.set(
          key,
          list.filter((item) => item.id !== vid),
        );
        store.deletedVersions.push(vid);

        return new Response(null, { status: 204 });
      }
    }

    const pkgDeleteMatch =
      /^\/users\/([^/]+)\/packages\/container\/([^/]+)$/.exec(url.pathname);
    if (pkgDeleteMatch && method === "DELETE") {
      const key = `${pkgDeleteMatch[1]}/${pkgDeleteMatch[2]}`;
      if (store.blockedPackages.has(key)) {
        return Response.json(
          {
            message:
              "You cannot delete a public package that has more than 5000 downloads.",
          },
          { status: 400 },
        );
      }
      store.versions.delete(key);
      store.deletedPackages.push(key);

      return new Response(null, { status: 204 });
    }

    throw new Error(`unhandled mock fetch ${method} ${req.url}`);
  };

describe("firn worker", () => {
  let mainKey: SigningKeyPair;
  let prKey: SigningKeyPair;
  let rsa: Awaited<ReturnType<typeof generateRsaPair>>;
  let store: MockStore;
  let testEnv: CloudflareWorkerEnv & { DB: D1Database };
  let testOriginId = 0;

  async function callWorker(
    input: Request | string,
    init?: RequestInit,
    workerEnv: CloudflareWorkerEnv = testEnv,
  ): Promise<Response> {
    const ctx = createExecutionContext();
    const req =
      typeof input === "string"
        ? new Request(`https://cache.so1ve.dev${input}`, init)
        : input;
    const response = await worker.fetch(req, workerEnv, ctx);
    await waitOnExecutionContext(ctx);

    return response;
  }

  const callAdmin = (path: string, method = "GET") =>
    callWorker(path, {
      method,
      headers: { Authorization: "Bearer admin-secret-token" },
    });

  const issueOidcJwt = (overrides: {
    repository?: string;
    ref?: string;
    event_name?: string;
  }) =>
    signJwt(rsa.privateKey, {
      iss: testEnv.GITHUB_OIDC_ISSUER,
      aud: "https://cache.so1ve.dev",
      exp: unixNow() + 300,
      repository_owner_id: "58381667",
      repository: "so1ve/latchshot",
      ref: "refs/heads/main",
      event_name: "push",
      ...overrides,
    });

  async function seedMockOciArtifact(repo: string, payload: Uint8Array) {
    const digestBytes = new Uint8Array(
      await crypto.subtle.digest("SHA-256", payload),
    );
    const blobHex = encodeHex(digestBytes);
    const blobDigest = `sha256:${blobHex}`;
    store.blobs.set(`${repo}/${blobDigest}`, payload);

    const manifestBytes = encoder.encode(
      JSON.stringify({
        schemaVersion: 2,
        layers: [{ digest: blobDigest, size: payload.length }],
      }),
    );
    const manifestHash = new Uint8Array(
      await crypto.subtle.digest("SHA-256", manifestBytes),
    );
    const manifestDigest = `sha256:${encodeHex(manifestHash)}`;
    store.manifests.set(`${repo}/${manifestDigest}`, manifestBytes);

    store.nextVersionId += 1;
    const versions = store.versions.get(repo) ?? [];
    versions.push({ id: store.nextVersionId, name: manifestDigest });
    store.versions.set(repo, versions);

    return {
      blobHex,
      manifestDigest,
      fileHash: formatSha256NixBase32(digestBytes),
    };
  }

  async function uploadAndCommit(
    bearer: string,
    repo: string,
    storePath: string,
    content: string,
    workerEnv: CloudflareWorkerEnv = testEnv,
  ) {
    const bytes = encoder.encode(content);
    const narDigest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", bytes),
    );
    const narHash = formatSha256NixBase32(narDigest);
    const { blobHex, manifestDigest, fileHash } = await seedMockOciArtifact(
      repo,
      bytes,
    );

    const commitRes = await callWorker(
      "/api/v1/uploads/commit",
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${bearer}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          entries: [
            {
              store_path: storePath,
              nar_hash: narHash,
              nar_size: bytes.length,
              file_hash: fileHash,
              file_size: bytes.length,
              manifest_digest: manifestDigest,
              blob_digest: blobHex,
              references: [],
            },
          ],
        } satisfies CommitRequest),
      },
      workerEnv,
    );

    expect(commitRes.status).toBe(200);

    return { narHash, blobHex };
  }

  beforeEach(async () => {
    const d1 = env.DB;
    if (!d1) {
      throw new Error("expected Miniflare test DB binding");
    }
    await applyD1Migrations(
      d1,
      (
        env as unknown as {
          TEST_MIGRATIONS: Parameters<typeof applyD1Migrations>[1];
        }
      ).TEST_MIGRATIONS,
    );
    mainKey = await SigningKeyPair.generate("cache.so1ve.dev-1");
    prKey = await SigningKeyPair.generate("cache.so1ve.dev-pr-1");
    rsa = await generateRsaPair();
    store = {
      blobs: new Map(),
      manifests: new Map(),
      versions: new Map(),
      blockedPackages: new Set(),
      deletedVersions: [],
      deletedPackages: [],
      nextVersionId: 0,
    };

    vi.stubGlobal("fetch", createMockFetch(rsa.jwk, store));

    testEnv = Object.assign({}, env, {
      DB: d1,
      PUBLIC_BASE_URL: "https://cache.so1ve.dev",
      GC_PR_TTL_DAYS: "3",
      GC_MAIN_LRU_DAYS: "15",
      GITHUB_APP_ID: "1",
      OWNERS_JSON: JSON.stringify([
        {
          name: "so1ve",
          owner_type: "user",
          github_owner_id: 58_381_667,
          github_installation_id: 99,
        },
      ]),
      MAIN_SIGNING_KEY: mainKey.secretString(),
      PR_SIGNING_KEY: prKey.secretString(),
      GITHUB_APP_PRIVATE_KEY: rsa.pkcs8Pem,
      GITHUB_WEBHOOK_SECRET: "whsec_test",
      MANUAL_TOKENS_JSON: JSON.stringify({ so1ve: ["manual-secret-token"] }),
      ADMIN_TOKEN: "admin-secret-token",
      GHCR_REGISTRY_URL: `https://ghcr-${++testOriginId}.mock`,
      GITHUB_API_URL: `https://api-${testOriginId}.github.mock`,
      GITHUB_OIDC_ISSUER: `https://oidc-${testOriginId}.mock`,
    });
  });

  afterEach(async () => {
    vi.unstubAllGlobals();
    await reset();
  });

  it("matches official NixBase32 empty SHA-256 vector and verifies Ed25519 signatures", async () => {
    const emptyDigest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", new Uint8Array()),
    );

    expect(formatSha256NixBase32(emptyDigest)).toBe(
      "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73",
    );

    const parsed = await SigningKeyPair.parseSecret(mainKey.secretString());

    expect(parsed.publicString()).toBe(mainKey.publicString());

    const fp = fingerprint(
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-test",
      "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73",
      0,
      [],
    );
    const sig = await parsed.signFingerprint(fp);

    await expect(
      verifySignature(mainKey.publicString(), fp, sig),
    ).resolves.toBeTruthy();
  });

  it("rejects pull_request_target and non-main branch pushes", async () => {
    const prTarget = await issueOidcJwt({ event_name: "pull_request_target" });
    const feature = await issueOidcJwt({ ref: "refs/heads/feature" });

    for (const [jwt, expectedCode] of [
      [prTarget, null],
      [feature, "non-main-ref"],
    ] as const) {
      const res = await callWorker("/api/v1/uploads/plan", {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${jwt}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ store_paths: [] } satisfies PlanRequest),
      });

      expect(res.status).toBe(403);
      expect(res.headers.get("x-firn-error")).toBe(expectedCode);
    }
  });

  it("serves public keys, main narinfo, and 302 CDN redirects after OIDC push", async () => {
    const keysRes = await callWorker("/api/v1/public-keys");

    expect(keysRes.status).toBe(200);
    await expect(keysRes.json()).resolves.toEqual({
      main_public_key: mainKey.publicString(),
      pr_public_key: prKey.publicString(),
    });

    const infoRes = await callWorker("/nix-cache-info");

    await expect(infoRes.text()).resolves.toContain("Priority: 41");

    const jwt = await issueOidcJwt({});
    const hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const storePath = `/nix/store/${hash}-hello`;

    const planRes = await callWorker("/api/v1/uploads/plan", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${jwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ store_paths: [storePath] } satisfies PlanRequest),
    });

    expect(planRes.status).toBe(200);

    const plan = await planRes.json<PlanResponse>();

    expect(plan.ghcr_repository).toBe("so1ve/latchshot-cache");
    expect(plan.missing).toEqual([hash]);

    const { narHash, blobHex } = await uploadAndCommit(
      jwt,
      plan.ghcr_repository,
      storePath,
      "fake-nar-content-main",
    );

    const narinfoRes = await callWorker(`/${hash}.narinfo`);

    expect(narinfoRes.status).toBe(200);

    const text = await narinfoRes.text();

    expect(text).toContain("\nReferences: \n");

    const sig = text
      .split("\n")
      .find((line) => line.startsWith("Sig: "))
      ?.slice(5);

    expect(sig).toBeDefined();

    const fp = fingerprint(
      storePath,
      narHash,
      "fake-nar-content-main".length,
      [],
    );

    await expect(
      verifySignature(mainKey.publicString(), fp, sig!),
    ).resolves.toBeTruthy();

    const narRes = await callWorker(`/nar/${blobHex}.nar.zst`);

    expect(narRes.status).toBe(302);
    expect(narRes.headers.get("location")).toContain(
      "/cdn/so1ve/latchshot-cache/sha256:",
    );
  });

  it("isolates PR overlays and signs them with PR key while falling back to main", async () => {
    const mainJwt = await issueOidcJwt({});
    const prJwt = await issueOidcJwt({
      ref: "refs/pull/7/merge",
      event_name: "pull_request",
    });

    const mainHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const prHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      `/nix/store/${mainHash}-base`,
      "main-nar",
    );
    const { narHash: prNarHash } = await uploadAndCommit(
      prJwt,
      "so1ve/latchshot-cache",
      `/nix/store/${prHash}-pr`,
      "pr-nar",
    );

    expect(
      (await callWorker(`/pr/so1ve/latchshot/7/${mainHash}.narinfo`)).status,
    ).toBe(200);
    expect((await callWorker(`/${prHash}.narinfo`)).status).toBe(404);

    const prRes = await callWorker(`/pr/so1ve/latchshot/7/${prHash}.narinfo`);
    const prText = await prRes.text();
    const prSig = prText
      .split("\n")
      .find((line) => line.startsWith("Sig: "))!
      .slice(5);
    const prFp = fingerprint(
      `/nix/store/${prHash}-pr`,
      prNarHash,
      "pr-nar".length,
      [],
    );

    await expect(
      verifySignature(prKey.publicString(), prFp, prSig),
    ).resolves.toBeTruthy();
    await expect(
      verifySignature(mainKey.publicString(), prFp, prSig),
    ).resolves.toBeFalsy();
  });

  it("handles manual token exchange, webhook PR cleanup, GC fallbacks, and admin API", async () => {
    const manualRes = await callWorker("/api/v1/uploads/plan", {
      method: "POST",
      headers: {
        "Authorization": "Bearer manual-secret-token",
        "Content-Type": "application/json",
      },
      body: JSON.stringify({ store_paths: [] } satisfies PlanRequest),
    });

    expect(manualRes.status).toBe(200);

    const manualPlan = await manualRes.json<PlanResponse>();

    expect(manualPlan.ghcr_repository).toBe("so1ve/manual-cache");
    expect(manualPlan.ghcr_token).toBe("mock-oci-token");

    const prJwt = await issueOidcJwt({
      ref: "refs/pull/9/merge",
      event_name: "pull_request",
    });
    await uploadAndCommit(
      prJwt,
      "so1ve/latchshot-cache",
      "/nix/store/cccccccccccccccccccccccccccccccc-ephemeral",
      "ephemeral-nar",
    );

    const webhookBody = JSON.stringify({
      action: "closed",
      repository: { name: "latchshot", owner: { id: 58_381_667 } },
      pull_request: { number: 9 },
    });
    const webhookRes = await callWorker("/api/v1/webhooks/github", {
      method: "POST",
      headers: {
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": await signWebhook("whsec_test", webhookBody),
      },
      body: webhookBody,
    });

    expect(webhookRes.status).toBe(204);

    const gcRes = await callAdmin("/api/v1/admin/gc", "POST");

    expect(gcRes.status).toBe(200);

    const report = await gcRes.json<GcReport>();

    expect(report.blobs_deleted).toBe(1);
    expect(store.deletedPackages).toEqual(["so1ve/latchshot-cache"]);

    const popJwt = await issueOidcJwt({
      repository: "so1ve/popular",
      ref: "refs/pull/10/merge",
      event_name: "pull_request",
    });
    await uploadAndCommit(
      popJwt,
      "so1ve/popular-cache",
      "/nix/store/dddddddddddddddddddddddddddddddd-popular",
      "popular-nar",
    );
    store.blockedPackages.add("so1ve/popular-cache");

    expect(
      (await callAdmin("/api/v1/admin/prs/so1ve/popular/10", "DELETE")).status,
    ).toBe(200);

    const firstGc = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(firstGc.blobs_blocked).toBe(1);
    expect(firstGc.blob_errors).toBe(0);

    const status = await (
      await callAdmin("/api/v1/admin/status")
    ).json<AdminStatusResponse>();

    expect(status.owners[0]?.blocked_blobs).toHaveLength(1);

    expect((await callAdmin("/api/v1/admin/paths", "DELETE")).status).toBe(400);

    const mainJwt = await issueOidcJwt({});
    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      "/nix/store/11111111111111111111111111111111-junk.patch",
      "junk-patch-nar",
    );
    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      "/nix/store/22222222222222222222222222222222-real-app",
      "real-app-nar",
    );

    const delMatching = await callAdmin(
      "/api/v1/admin/paths?q=.patch",
      "DELETE",
    );

    expect(delMatching.status).toBe(200);
    await expect(delMatching.json()).resolves.toEqual({ removed: 1 });
    await expect(
      getNarInfo(
        d1Adapter(testEnv.DB),
        MAIN_SCOPE,
        "11111111111111111111111111111111",
      ),
    ).resolves.toBeNull();
    await expect(
      getNarInfo(
        d1Adapter(testEnv.DB),
        MAIN_SCOPE,
        "22222222222222222222222222222222",
      ),
    ).resolves.not.toBeNull();
  });

  it("preserves transitive dependencies during closure-safe main LRU eviction", async () => {
    const depHash = "11111111111111111111111111111111";
    const liveHash = "22222222222222222222222222222222";
    const orphanHash = "33333333333333333333333333333333";
    const zeroNarHash =
      "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";

    const db = d1Adapter(testEnv.DB);
    await commitEntries(db, [
      {
        ownerId: "so1ve",
        scope: MAIN_SCOPE,
        prInfo: null,
        ghcrPackage: "pkg-cache",
        manifestDigest: `sha256:${"a".repeat(64)}`,
        blobDigest: "1".repeat(64),
        fileSize: 100,
        storeHash: depHash,
        storePath: `/nix/store/${depHash}-dep`,
        narHash: zeroNarHash,
        narSize: 200,
        fileHash: zeroNarHash,
        deriver: null,
        references: [],
        signature: "cache.so1ve.dev-1:sig",
        now: 100,
      },
      {
        ownerId: "so1ve",
        scope: MAIN_SCOPE,
        prInfo: null,
        ghcrPackage: "pkg-cache",
        manifestDigest: `sha256:${"b".repeat(64)}`,
        blobDigest: "2".repeat(64),
        fileSize: 100,
        storeHash: liveHash,
        storePath: `/nix/store/${liveHash}-app`,
        narHash: zeroNarHash,
        narSize: 200,
        fileHash: zeroNarHash,
        deriver: null,
        references: [`${depHash}-dep`],
        signature: "cache.so1ve.dev-1:sig",
        now: 500,
      },
      {
        ownerId: "so1ve",
        scope: MAIN_SCOPE,
        prInfo: null,
        ghcrPackage: "pkg-cache",
        manifestDigest: `sha256:${"c".repeat(64)}`,
        blobDigest: "3".repeat(64),
        fileSize: 100,
        storeHash: orphanHash,
        storePath: `/nix/store/${orphanHash}-old`,
        narHash: zeroNarHash,
        narSize: 200,
        fileHash: zeroNarHash,
        deriver: null,
        references: [],
        signature: "cache.so1ve.dev-1:sig",
        now: 100,
      },
    ]);

    await expect(evictStaleMainPaths(db, 300, false)).resolves.toEqual({
      removed: 1,
      aborted: false,
      removedHashes: [orphanHash],
    });
    await expect(getNarInfo(db, MAIN_SCOPE, depHash)).resolves.not.toBeNull();
    await expect(getNarInfo(db, MAIN_SCOPE, liveHash)).resolves.not.toBeNull();
    await expect(getNarInfo(db, MAIN_SCOPE, orphanHash)).resolves.toBeNull();

    const unref = await listUnreferencedBlobs(db, "so1ve");

    expect(unref).toHaveLength(1);
    expect(unref[0]?.blobDigest).toBe("3".repeat(64));
  });

  it("renders dashboard HTML and filters public store paths", async () => {
    const mainJwt = await issueOidcJwt({});
    const prJwt = await issueOidcJwt({
      ref: "refs/pull/42/merge",
      event_name: "pull_request",
    });

    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello-world",
      "hello-nar-larger-payload",
    );
    await uploadAndCommit(
      prJwt,
      "so1ve/latchshot-cache",
      "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pr-preview",
      "pr-nar",
    );

    const htmlRes = await callWorker("/");

    expect(htmlRes.status).toBe(200);
    expect(htmlRes.headers.get("content-type")).toContain("text/html");
    expect(htmlRes.headers.get("cache-control")).toBe("public, max-age=60");

    const body = await htmlRes.text();

    // Repeat dashboard hits serve from caches.default without hitting D1.
    const originalDb = testEnv.DB;
    const throwingDb = {
      prepare() {
        throw new Error("D1 should not be queried on dashboard edge cache hit");
      },
      batch() {
        throw new Error("D1 should not be queried on dashboard edge cache hit");
      },
      withSession() {
        return throwingDb;
      },
    } as unknown as D1Database;
    testEnv.DB = throwingDb;
    try {
      const cachedDash = await callWorker("/?ref=cache-check");

      expect(cachedDash.status).toBe(200);
      await expect(cachedDash.text()).resolves.toBe(body);
    } finally {
      testEnv.DB = originalDb;
    }

    expect(body).toContain("<!doctype html>");
    expect(body).toContain(mainKey.publicString());
    expect(body).toContain(prKey.publicString());
    expect(body).toContain("hello-world");
    expect(body).toContain("pr-preview");
    expect(body).toContain("so1ve/latchshot");
    expect(body).toContain("#42");

    const filteredRes = await callWorker(
      "/api/v1/public/paths?q=preview&scope=pr:so1ve:latchshot:42",
    );

    expect(filteredRes.status).toBe(200);

    const filtered = await filteredRes.json<StorePathSummary[]>();

    expect(filtered).toHaveLength(1);
    expect(filtered[0]?.store_path).toContain("pr-preview");

    const htmlRowsRes = await callWorker(
      "/api/v1/public/paths?q=preview&scope=pr:so1ve:latchshot:42",
      { headers: { Accept: "text/html" } },
    );

    expect(htmlRowsRes.status).toBe(200);
    expect(htmlRowsRes.headers.get("content-type")).toContain("text/html");
    expect(htmlRowsRes.headers.get("x-firn-count")).toBe("1");
    await expect(htmlRowsRes.text()).resolves.toContain("pr-preview");

    const bySize = await (
      await callWorker("/api/v1/public/paths?sort=size")
    ).json<StorePathSummary[]>();

    expect(bySize.map((item) => item.store_path)).toEqual([
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello-world",
      "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pr-preview",
    ]);

    const byAccessed = await (
      await callWorker("/api/v1/public/paths?sort=accessed")
    ).json<StorePathSummary[]>();

    expect(byAccessed.map((item) => item.store_path)).toEqual([
      "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pr-preview",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-hello-world",
    ]);

    expect((await callWorker("/api/v1/public/paths?sort=bogus")).status).toBe(
      400,
    );
    expect((await callWorker("/api/v1/public/paths?owner=nobody")).status).toBe(
      400,
    );

    // Admin UI refreshOverview sends Cache-Control: no-store to bypass & refresh edge cache.
    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      "/nix/store/cccccccccccccccccccccccccccccccc-after-cache",
      "after-cache-nar",
    );
    const refreshedDash = await callWorker("/", {
      headers: { "Cache-Control": "no-store" },
    });

    expect(refreshedDash.status).toBe(200);
    await expect(refreshedDash.text()).resolves.toContain("after-cache");
  });

  it("retries OCI manifest pushes on GHCR 429 rate limits", async () => {
    let manifestAttempts = 0;
    let emptyConfigHeads = 0;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        const method = req.method.toUpperCase();
        const url = new URL(req.url);

        if (method === "HEAD" && url.pathname.includes("/blobs/")) {
          if (
            url.pathname.endsWith(
              "sha256:44136fa355b3678a1146ad16f7e8649e94fb4fc21fe77e8310c060f61caaff8a",
            )
          ) {
            emptyConfigHeads += 1;
          }

          return new Response(null, { status: 200 });
        }
        if (method === "PUT" && url.pathname.includes("/manifests/")) {
          manifestAttempts += 1;
          if (manifestAttempts === 1) {
            return Response.json(
              {
                errors: [
                  {
                    code: "TOOMANYREQUESTS",
                    message: "retry-after: 2.565145ms, allowed: 2000/minute",
                  },
                ],
              },
              { status: 429 },
            );
          }

          return new Response(null, {
            status: 201,
            headers: {
              "docker-content-digest": `sha256:${"e".repeat(64)}`,
            },
          });
        }

        throw new Error(`unexpected ${method} ${req.url}`);
      },
    );

    async function* oneChunk(bytes: Uint8Array) {
      yield bytes;
    }
    const oci = new OciClient("https://ghcr.mock");
    const first = await oci.uploadNarStream(
      "so1ve/nur-packages-cache",
      "tok",
      oneChunk(new Uint8Array([1, 2, 3])),
      () => "a".repeat(64),
    );
    const second = await oci.uploadNarStream(
      "so1ve/nur-packages-cache",
      "tok",
      oneChunk(new Uint8Array([4, 5, 6])),
      () => "b".repeat(64),
    );

    expect(first.manifestDigest).toBe(`sha256:${"e".repeat(64)}`);
    expect(second.manifestDigest).toBe(`sha256:${"e".repeat(64)}`);
    expect(manifestAttempts).toBe(3);
    expect(emptyConfigHeads).toBe(1);
  });

  it("falls back to GitHub App pull token only on 401/403 for private GHCR packages", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let tokenStatus = 401;
    let installTokenCalls = 0;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        const url = new URL(req.url);
        if (url.pathname === "/token" && !req.headers.get("authorization")) {
          return Response.json(
            {
              errors: [
                { code: "UNAUTHORIZED", message: "authentication required" },
              ],
            },
            { status: tokenStatus },
          );
        }
        if (/^\/app\/installations\/\d+\/access_tokens$/.test(url.pathname)) {
          installTokenCalls += 1;
        }

        return baseFetch(input, init);
      },
    );

    const jwt = await issueOidcJwt({ repository: "so1ve/private-repo" });
    const { blobHex } = await uploadAndCommit(
      jwt,
      "so1ve/private-repo-cache",
      "/nix/store/ffffffffffffffffffffffffffffffff-priv",
      "private-nar-payload",
    );

    const narRes = await callWorker(`/nar/${blobHex}.nar.zst`);

    expect(narRes.status).toBe(302);
    expect(narRes.headers.get("location")).toContain(
      "/cdn/so1ve/private-repo-cache/sha256:",
    );
    expect(installTokenCalls).toBe(1);

    tokenStatus = 404;
    const missingHash = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee";
    const missingBlobHex = "e".repeat(64);
    const zeroNarHash =
      "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
    await commitEntries(d1Adapter(testEnv.DB), [
      {
        ownerId: "so1ve",
        scope: MAIN_SCOPE,
        prInfo: null,
        ghcrPackage: "missing-repo-cache",
        manifestDigest: `sha256:${"e".repeat(64)}`,
        blobDigest: missingBlobHex,
        fileSize: 19,
        storeHash: missingHash,
        storePath: `/nix/store/${missingHash}-miss`,
        narHash: zeroNarHash,
        narSize: 19,
        fileHash: zeroNarHash,
        deriver: null,
        references: [],
        signature: "cache.so1ve.dev-1:sig",
        now: unixNow(),
      },
    ]);
    const failedRes = await callWorker(`/nar/${missingBlobHex}.nar.zst`);

    expect(failedRes.status).toBe(500);
    expect(installTokenCalls).toBe(1);
  });

  it("escalates to GitHub App pull token when GHCR hides private packages behind 404 on anonymous pulls", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let anonPullTokenCalls = 0;
    let installPullTokenCalls = 0;
    let anonManifestRejects = 0;
    let expireFirstInstallBlob = false;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        const url = new URL(req.url);
        const scope = url.searchParams.get("scope") ?? "";

        if (url.pathname === "/token") {
          const hasBasicAuth = Boolean(req.headers.get("authorization"));
          if (scope.includes("so1ve/private-404-cache")) {
            if (hasBasicAuth) {
              installPullTokenCalls += 1;

              return Response.json({
                token: `install-pull-token-${installPullTokenCalls}`,
              });
            }
            anonPullTokenCalls += 1;

            return Response.json({ token: "anon-pull-token" });
          }
          if (scope.includes("so1ve/public-404-cache")) {
            if (hasBasicAuth) {
              installPullTokenCalls += 1;

              return Response.json({
                token: `public-install-token-${installPullTokenCalls}`,
              });
            }
            anonPullTokenCalls += 1;

            return Response.json({ token: "public-anon-token" });
          }
        }

        if (url.pathname.startsWith("/v2/so1ve/private-404-cache/")) {
          const authHeader = req.headers.get("authorization") ?? "";
          if (authHeader === "Bearer anon-pull-token") {
            anonManifestRejects += 1;

            return Response.json(
              {
                errors: [
                  { code: "MANIFEST_UNKNOWN", message: "manifest unknown" },
                ],
              },
              { status: 404 },
            );
          }
          if (
            url.pathname.includes("/blobs/") &&
            authHeader === "Bearer install-pull-token-1" &&
            expireFirstInstallBlob
          ) {
            expireFirstInstallBlob = false;

            return new Response("expired", { status: 401 });
          }
        }

        return baseFetch(input, init);
      },
    );

    const jwt = await issueOidcJwt({ repository: "so1ve/private-404" });
    const bytesA = encoder.encode("private-404-payload-a");
    const bytesB = encoder.encode("private-404-payload-b");
    const [artA, artB] = await Promise.all([
      seedMockOciArtifact("so1ve/private-404-cache", bytesA),
      seedMockOciArtifact("so1ve/private-404-cache", bytesB),
    ]);
    const [narHashA, narHashB] = await Promise.all([
      crypto.subtle
        .digest("SHA-256", bytesA)
        .then((buf) => formatSha256NixBase32(new Uint8Array(buf))),
      crypto.subtle
        .digest("SHA-256", bytesB)
        .then((buf) => formatSha256NixBase32(new Uint8Array(buf))),
    ]);

    const commitRes = await callWorker("/api/v1/uploads/commit", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${jwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        entries: [
          {
            store_path: "/nix/store/11111111111111111111111111111111-priv-a",
            nar_hash: narHashA,
            nar_size: bytesA.length,
            file_hash: artA.fileHash,
            file_size: bytesA.length,
            manifest_digest: artA.manifestDigest,
            blob_digest: artA.blobHex,
            references: [],
          },
          {
            store_path: "/nix/store/22222222222222222222222222222222-priv-b",
            nar_hash: narHashB,
            nar_size: bytesB.length,
            file_hash: artB.fileHash,
            file_size: bytesB.length,
            manifest_digest: artB.manifestDigest,
            blob_digest: artB.blobHex,
            references: [],
          },
        ],
      } satisfies CommitRequest),
    });

    expect(commitRes.status).toBe(200);
    // Both concurrent entries share one anonymous attempt and one installation escalation.
    expect(anonPullTokenCalls).toBe(1);
    expect(anonManifestRejects).toBe(2);
    expect(installPullTokenCalls).toBe(1);

    // Subsequent NAR download skips anonymous token completely and refreshes on 401.
    expireFirstInstallBlob = true;
    const narRes = await callWorker(`/nar/${artA.blobHex}.nar.zst`);

    expect(narRes.status).toBe(302);
    expect(narRes.headers.get("location")).toContain(
      "/cdn/so1ve/private-404-cache/sha256:",
    );
    expect(anonPullTokenCalls).toBe(1);
    expect(installPullTokenCalls).toBe(2);

    // A genuine 404 on a public repo must not mark the public repo as private.
    const publicJwt = await issueOidcJwt({ repository: "so1ve/public-404" });
    const { blobHex: publicBlobHex } = await uploadAndCommit(
      publicJwt,
      "so1ve/public-404-cache",
      "/nix/store/33333333333333333333333333333333-pub-ok",
      "public-payload",
    );
    const installBeforeMissing = installPullTokenCalls;
    const missingCommitRes = await callWorker("/api/v1/uploads/commit", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${publicJwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        entries: [
          {
            store_path: "/nix/store/44444444444444444444444444444444-pub-miss",
            nar_hash: narHashA,
            nar_size: bytesA.length,
            file_hash: artA.fileHash,
            file_size: bytesA.length,
            manifest_digest: `sha256:${"9".repeat(64)}`,
            blob_digest: "9".repeat(64),
            references: [],
          },
        ],
      } satisfies CommitRequest),
    });

    expect(missingCommitRes.status).toBe(400);
    expect(installPullTokenCalls).toBe(installBeforeMissing + 1);

    const publicNarRes = await callWorker(`/nar/${publicBlobHex}.nar.zst`);

    expect(publicNarRes.status).toBe(302);
    expect(installPullTokenCalls).toBe(installBeforeMissing + 1);
  });

  it("falls back to GITHUB_PACKAGES_TOKEN when GHCR rejects GitHub App pull tokens on unlinked private packages", async () => {
    testEnv.GITHUB_PACKAGES_TOKEN = "ghp_pull_fallback_pat";
    const expectedPatBasic = `Basic ${btoa("x-access-token:ghp_pull_fallback_pat")}`;
    const baseFetch = createMockFetch(rsa.jwk, store);

    let anonPullTokenCalls = 0;
    let installPullTokenCalls = 0;
    let patPullTokenCalls = 0;
    let expireFirstPatBlob = false;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        const url = new URL(req.url);
        const scope = url.searchParams.get("scope") ?? "";

        if (
          url.pathname === "/token" &&
          scope.includes("so1ve/unlinked-private-cache")
        ) {
          const authHeader = req.headers.get("authorization") ?? "";
          if (!authHeader) {
            anonPullTokenCalls += 1;

            return Response.json({ token: "anon-unlinked-token" });
          }
          if (authHeader === expectedPatBasic) {
            patPullTokenCalls += 1;

            return Response.json({
              token: `pat-pull-token-${patPullTokenCalls}`,
            });
          }
          installPullTokenCalls += 1;

          return Response.json({
            token: `install-unlinked-token-${installPullTokenCalls}`,
          });
        }

        if (url.pathname.startsWith("/v2/so1ve/unlinked-private-cache/")) {
          const authHeader = req.headers.get("authorization") ?? "";
          if (
            authHeader === "Bearer anon-unlinked-token" ||
            authHeader.startsWith("Bearer install-unlinked-token-")
          ) {
            return Response.json(
              {
                errors: [
                  { code: "MANIFEST_UNKNOWN", message: "manifest unknown" },
                ],
              },
              { status: 404 },
            );
          }
          if (
            url.pathname.includes("/blobs/") &&
            authHeader === "Bearer pat-pull-token-1" &&
            expireFirstPatBlob
          ) {
            expireFirstPatBlob = false;

            return new Response("expired", { status: 401 });
          }
        }

        return baseFetch(input, init);
      },
    );

    const jwt = await issueOidcJwt({ repository: "so1ve/unlinked-private" });
    const bytes = encoder.encode("unlinked-private-nar");
    const artifact = await seedMockOciArtifact(
      "so1ve/unlinked-private-cache",
      bytes,
    );
    const narHash = formatSha256NixBase32(
      new Uint8Array(await crypto.subtle.digest("SHA-256", bytes)),
    );

    const commitRes = await callWorker("/api/v1/uploads/commit", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${jwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        entries: [
          {
            store_path: "/nix/store/55555555555555555555555555555555-unlinked",
            nar_hash: narHash,
            nar_size: bytes.length,
            file_hash: artifact.fileHash,
            file_size: bytes.length,
            manifest_digest: artifact.manifestDigest,
            blob_digest: artifact.blobHex,
            references: [],
          },
        ],
      } satisfies CommitRequest),
    });

    expect(commitRes.status).toBe(200);
    expect(anonPullTokenCalls).toBe(1);
    expect(installPullTokenCalls).toBe(1);
    expect(patPullTokenCalls).toBe(1);

    // Subsequent NAR download starts directly at PAT mode and refreshes on 401.
    expireFirstPatBlob = true;
    const narRes = await callWorker(`/nar/${artifact.blobHex}.nar.zst`);

    expect(narRes.status).toBe(302);
    expect(narRes.headers.get("location")).toContain(
      "/cdn/so1ve/unlinked-private-cache/sha256:",
    );
    expect(anonPullTokenCalls).toBe(1);
    expect(installPullTokenCalls).toBe(1);
    expect(patPullTokenCalls).toBe(2);
  });

  it("stops GHCR version listing early and reuses cached ghcr_version_id across GC rounds", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let versionsListCalls = 0;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (
          new URL(new Request(input, init).url).pathname.endsWith("/versions")
        ) {
          versionsListCalls += 1;
        }

        return baseFetch(input, init);
      },
    );

    const mainJwt = await issueOidcJwt({ repository: "so1ve/paged" });
    const prJwt = await issueOidcJwt({
      repository: "so1ve/paged",
      ref: "refs/pull/12/merge",
      event_name: "pull_request",
    });

    const { blobHex: liveBlobHex } = await uploadAndCommit(
      mainJwt,
      "so1ve/paged-cache",
      "/nix/store/44444444444444444444444444444444-live",
      "live-nar",
    );
    await uploadAndCommit(
      prJwt,
      "so1ve/paged-cache",
      "/nix/store/11111111111111111111111111111111-first",
      "first-nar",
    );
    await uploadAndCommit(
      prJwt,
      "so1ve/paged-cache",
      "/nix/store/22222222222222222222222222222222-second",
      "second-nar",
    );
    await uploadAndCommit(
      prJwt,
      "so1ve/paged-cache",
      "/nix/store/33333333333333333333333333333333-third",
      "third-nar",
    );

    const existing = store.versions.get("so1ve/paged-cache") ?? [];
    for (let i = 0; i < 120; i += 1) {
      existing.push({
        id: 1000 + i,
        name: `sha256:${String(i).padStart(64, "0")}`,
      });
    }
    store.versions.set("so1ve/paged-cache", existing);

    expect(
      (await callAdmin("/api/v1/admin/prs/so1ve/paged/12", "DELETE")).status,
    ).toBe(200);

    testEnv.GC_MAX_SUBREQUESTS = "4";
    const round1 = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(versionsListCalls).toBe(1);
    expect(round1.blobs_deleted).toBe(1);
    expect(round1.blobs_skipped).toBe(2);

    testEnv.GC_MAX_SUBREQUESTS = "5";
    const round2 = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    // Round 2 reuses the cached installation token and runs 1 orphan sweep list page within budget
    expect(versionsListCalls).toBe(2);
    expect(round2.blobs_deleted).toBe(2);
    expect(round2.blobs_skipped).toBe(1);
    await expect(
      listUnreferencedBlobs(d1Adapter(testEnv.DB), "so1ve"),
    ).resolves.toEqual([]);

    const liveBlobRow = await d1Adapter(testEnv.DB).first<{
      ghcr_version_id: number | null;
    }>("SELECT ghcr_version_id FROM blobs WHERE blob_digest = ?1", [
      liveBlobHex,
    ]);

    expect(liveBlobRow?.ghcr_version_id).toBeNull();
  });

  it("sweeps aged untracked nar-* GHCR orphans while protecting live, recent, and non-Firn versions", async () => {
    const mainJwt = await issueOidcJwt({ repository: "so1ve/orphan-test" });
    await uploadAndCommit(
      mainJwt,
      "so1ve/orphan-test-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-live-pkg",
      "live-pkg-nar",
    );

    const oldIso = new Date((unixNow() - 7200) * 1000).toISOString();
    const recentIso = new Date((unixNow() - 300) * 1000).toISOString();
    const existing = store.versions.get("so1ve/orphan-test-cache") ?? [];
    existing[0].updated_at = oldIso;
    existing[0].metadata = { container: { tags: ["nar-live"] } };

    existing.push(
      {
        id: 2001,
        name: `sha256:${"1".repeat(64)}`,
        updated_at: oldIso,
        metadata: { container: { tags: ["nar-orphan-1"] } },
      },
      {
        id: 2002,
        name: `sha256:${"2".repeat(64)}`,
        updated_at: oldIso,
        metadata: { container: { tags: ["nar-orphan-2"] } },
      },
      {
        id: 2003,
        name: `sha256:${"3".repeat(64)}`,
        updated_at: oldIso,
        metadata: { container: { tags: ["nar-orphan-3"] } },
      },
      {
        id: 2004,
        name: `sha256:${"4".repeat(64)}`,
        updated_at: recentIso,
        metadata: { container: { tags: ["nar-inflight"] } },
      },
      {
        id: 2005,
        name: `sha256:${"5".repeat(64)}`,
        updated_at: oldIso,
        metadata: { container: { tags: ["latest"] } },
      },
    );
    store.versions.set("so1ve/orphan-test-cache", existing);

    testEnv.GC_MAX_SUBREQUESTS = "5";
    const round1 = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(round1.blobs_deleted).toBe(2);
    expect(round1.blobs_skipped).toBe(1);
    expect(round1.blob_errors).toBe(0);

    const round2 = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(round2.blobs_deleted).toBe(1);
    expect(round2.blobs_skipped).toBe(0);
    expect(round2.blob_errors).toBe(0);

    expect(store.deletedVersions).toEqual([2001, 2002, 2003]);
    expect(
      (store.versions.get("so1ve/orphan-test-cache") ?? []).map((v) => v.id),
    ).toEqual([1, 2004, 2005]);
  });

  it("reports an error instead of faking deletion when GHCR masks DELETE permission denial as 404", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let deleteCalls = 0;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        if (
          req.method.toUpperCase() === "DELETE" &&
          new URL(req.url).pathname.includes("/versions/")
        ) {
          deleteCalls += 1;

          return Response.json(
            { message: "Package not found." },
            { status: 404 },
          );
        }

        return baseFetch(input, init);
      },
    );

    const mainJwt = await issueOidcJwt({ repository: "so1ve/denied" });
    await uploadAndCommit(
      mainJwt,
      "so1ve/denied-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-live",
      "live-nar",
    );

    const oldIso = new Date((unixNow() - 7200) * 1000).toISOString();
    const existing = store.versions.get("so1ve/denied-cache") ?? [];
    existing.push(
      {
        id: 3001,
        name: `sha256:${"7".repeat(64)}`,
        updated_at: oldIso,
        metadata: { container: { tags: ["nar-orphan-a"] } },
      },
      {
        id: 3002,
        name: `sha256:${"8".repeat(64)}`,
        updated_at: oldIso,
        metadata: { container: { tags: ["nar-orphan-b"] } },
      },
    );
    store.versions.set("so1ve/denied-cache", existing);

    const report = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(report.blobs_deleted).toBe(0);
    expect(report.blob_errors).toBe(1);
    expect(report.last_error).toContain("404");
    expect(report.last_error).toContain("Package not found.");
    expect(deleteCalls).toBe(1);
  });

  it("advances a persistent cursor past live GHCR pages to drain >100 unreferenced blobs", async () => {
    const db = d1Adapter(testEnv.DB);
    const mainJwt = await issueOidcJwt({ repository: "so1ve/big" });
    const { blobHex: liveBlobHex } = await uploadAndCommit(
      mainJwt,
      "so1ve/big-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-live-big",
      "live-big-nar",
    );
    const liveVersion = store.versions.get("so1ve/big-cache")![0];
    const versions: MockVersion[] = [];
    for (let i = 0; i < 249; i += 1) {
      versions.push({
        id: 10_000 + i,
        name: `sha256:${String(i).padStart(64, "a")}`,
      });
    }
    // Place the live blob on page 3 alongside unreferenced entries to verify it stays uncached
    versions.push(liveVersion);

    const createdAt = unixNow() - 60;
    const unrefInserts = [];
    for (let i = 0; i < 110; i += 1) {
      const manifestDigest = `sha256:${String(i).padStart(64, "b")}`;
      const blobDigest = String(i).padStart(64, "c");
      versions.push({ id: 20_000 + i, name: manifestDigest });
      unrefInserts.push({
        sql: `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, created_at)
              VALUES ('so1ve', 'big-cache', ?1, ?2, 16, ?3)`,
        params: [manifestDigest, blobDigest, createdAt],
      });
    }
    await db.batch(unrefInserts);
    store.versions.set("so1ve/big-cache", versions);

    testEnv.GC_MAX_SUBREQUESTS = "5";
    const round1 = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(round1.blobs_deleted).toBe(0);
    expect(round1.blob_errors).toBe(0);
    expect(round1.scan_progressed).toBeTruthy();

    const cursorAfterRound1 = await db.first<{
      next_offset: number;
      scan_started_at: number;
    }>(
      "SELECT next_offset, scan_started_at FROM gc_package_cursors WHERE owner_id = 'so1ve' AND ghcr_package = 'big-cache'",
    );

    expect(cursorAfterRound1?.next_offset).toBe(200);

    let rounds = 1;
    let lastReport = round1;
    while (rounds < 100) {
      const madeProgress =
        lastReport.blobs_deleted > 0 ||
        lastReport.blobs_blocked > 0 ||
        lastReport.pr_paths_removed > 0 ||
        lastReport.main_paths_removed > 0 ||
        Boolean(lastReport.scan_progressed);
      if (lastReport.blobs_skipped === 0 || !madeProgress) {
        break;
      }
      rounds += 1;
      lastReport = await (
        await callAdmin("/api/v1/admin/gc", "POST")
      ).json<GcReport>();

      expect(lastReport.blob_errors).toBe(0);
    }

    expect(store.deletedVersions).toHaveLength(110);
    await expect(listUnreferencedBlobs(db, "so1ve")).resolves.toEqual([]);

    const cursorCount = await db.first<{ count: number }>(
      "SELECT COUNT(*) AS count FROM gc_package_cursors",
    );

    expect(cursorCount?.count).toBe(0);

    const liveBlobRow = await db.first<{ ghcr_version_id: number | null }>(
      "SELECT ghcr_version_id FROM blobs WHERE blob_digest = ?1",
      [liveBlobHex],
    );

    expect(liveBlobRow?.ghcr_version_id).toBeNull();
  });

  it("aborts a package on 403 scope denial and stops auto-drain after caching version IDs", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let deleteCalls = 0;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        if (
          req.method.toUpperCase() === "DELETE" &&
          new URL(req.url).pathname.includes("/versions/")
        ) {
          deleteCalls += 1;

          return Response.json(
            {
              message:
                "You need at least delete:packages and read:packages scopes to delete a package version.",
            },
            { status: 403 },
          );
        }

        return baseFetch(input, init);
      },
    );

    const db = d1Adapter(testEnv.DB);
    const mainJwt = await issueOidcJwt({ repository: "so1ve/scope-denied" });
    await uploadAndCommit(
      mainJwt,
      "so1ve/scope-denied-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-live",
      "live-nar",
    );
    const existing = store.versions.get("so1ve/scope-denied-cache") ?? [];
    const createdAt = unixNow() - 60;
    const inserts = [];
    for (let i = 0; i < 3; i += 1) {
      const manifestDigest = `sha256:${String(i).padStart(64, "d")}`;
      const blobDigest = String(i).padStart(64, "e");
      existing.push({ id: 5000 + i, name: manifestDigest });
      inserts.push({
        sql: `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, created_at)
              VALUES ('so1ve', 'scope-denied-cache', ?1, ?2, 16, ?3)`,
        params: [manifestDigest, blobDigest, createdAt],
      });
    }
    await db.batch(inserts);
    store.versions.set("so1ve/scope-denied-cache", existing);

    const round1 = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(deleteCalls).toBe(1);
    expect(round1.blobs_deleted).toBe(0);
    expect(round1.blob_errors).toBe(1);
    expect(round1.blobs_skipped).toBe(2);
    expect(round1.last_error).toContain("403");
    expect(round1.scan_progressed).toBeTruthy();

    const round2 = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(deleteCalls).toBe(2);
    expect(round2.blobs_deleted).toBe(0);
    expect(round2.blob_errors).toBe(1);
    expect(round2.blobs_skipped).toBe(2);
    expect(round2.scan_progressed).toBeUndefined();
  });

  it("uses GITHUB_PACKAGES_TOKEN directly for GC without a GitHub App installation", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let installTokenCalls = 0;
    const authHeaders: string[] = [];

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        const url = new URL(req.url);
        if (/^\/app\/installations\/\d+\/access_tokens$/.test(url.pathname)) {
          installTokenCalls += 1;
        }
        if (url.pathname.includes("/packages/container/")) {
          authHeaders.push(req.headers.get("authorization") ?? "");
        }

        return baseFetch(input, init);
      },
    );

    const mainJwt = await issueOidcJwt({ repository: "so1ve/pat-gc" });
    await uploadAndCommit(
      mainJwt,
      "so1ve/pat-gc-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-kept",
      "kept-nar",
    );

    const oldIso = new Date((unixNow() - 7200) * 1000).toISOString();
    const existing = store.versions.get("so1ve/pat-gc-cache") ?? [];
    existing.push({
      id: 4001,
      name: `sha256:${"9".repeat(64)}`,
      updated_at: oldIso,
      metadata: { container: { tags: ["nar-orphan-pat"] } },
    });
    store.versions.set("so1ve/pat-gc-cache", existing);

    testEnv.GITHUB_APP_ID = "";
    testEnv.GITHUB_APP_PRIVATE_KEY = "";
    testEnv.GITHUB_PACKAGES_TOKEN = "ghp_test_classic_pat";

    const report = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(report.blobs_deleted).toBe(1);
    expect(report.blob_errors).toBe(0);
    expect(installTokenCalls).toBe(0);
    expect(authHeaders).toEqual([
      "Bearer ghp_test_classic_pat",
      "Bearer ghp_test_classic_pat",
    ]);
    expect(store.deletedVersions).toEqual([4001]);
  });

  it("overrides GHCR package per repository via repo_packages and validates config", async () => {
    testEnv.OWNERS_JSON = JSON.stringify([
      {
        name: "so1ve",
        owner_type: "user",
        github_owner_id: 58_381_667,
        github_installation_id: 99,
        repo_packages: { latchshot: "Custom-Cache" },
      },
    ]);

    const overriddenJwt = await issueOidcJwt({ repository: "so1ve/latchshot" });
    const defaultJwt = await issueOidcJwt({ repository: "so1ve/other" });

    const overriddenPlan = await (
      await callWorker("/api/v1/uploads/plan", {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${overriddenJwt}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ store_paths: [] } satisfies PlanRequest),
      })
    ).json<PlanResponse>();
    const defaultPlan = await (
      await callWorker("/api/v1/uploads/plan", {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${defaultJwt}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ store_paths: [] } satisfies PlanRequest),
      })
    ).json<PlanResponse>();

    expect(overriddenPlan.ghcr_repository).toBe("so1ve/custom-cache");
    expect(defaultPlan.ghcr_repository).toBe("so1ve/other-cache");

    const { blobHex } = await uploadAndCommit(
      overriddenJwt,
      "so1ve/custom-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-custom",
      "custom-pkg-nar",
    );
    const narRes = await callWorker(`/nar/${blobHex}.nar.zst`);

    expect(narRes.status).toBe(302);
    expect(narRes.headers.get("location")).toContain(
      "/cdn/so1ve/custom-cache/sha256:",
    );

    const invalidPackageEnv = {
      ...testEnv,
      OWNERS_JSON: JSON.stringify([
        {
          name: "so1ve",
          owner_type: "user",
          github_owner_id: 58_381_667,
          repo_packages: { latchshot: "../escape" },
        },
      ]),
    };

    await expect(loadConfig(invalidPackageEnv)).rejects.toThrow(
      /invalid GHCR package name/,
    );

    const unlistedRepoEnv = {
      ...testEnv,
      OWNERS_JSON: JSON.stringify([
        {
          name: "so1ve",
          owner_type: "user",
          github_owner_id: 58_381_667,
          allowed_repos: ["other"],
          repo_packages: { latchshot: "custom-cache" },
        },
      ]),
    };

    await expect(loadConfig(unlistedRepoEnv)).rejects.toThrow(
      /not listed in allowed_repos/,
    );
  });

  it("caches 200 narinfo in edge cache without caching 404 misses", async () => {
    const infoRes = await callWorker("/nix-cache-info");

    expect(infoRes.status).toBe(200);
    expect(infoRes.headers.get("cache-control")).toBe("public, max-age=3600");

    const hash = "99999999999999999999999999999999";
    const missRes = await callWorker(`/${hash}.narinfo`);

    expect(missRes.status).toBe(404);
    expect(missRes.headers.get("cache-control")).toBe("no-store");

    const mainJwt = await issueOidcJwt({});
    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      `/nix/store/${hash}-cached`,
      "edge-cached-nar",
    );

    const firstHit = await callWorker(`/${hash}.narinfo`);

    expect(firstHit.status).toBe(200);
    expect(firstHit.headers.get("cache-control")).toBe("public, max-age=3600");

    const firstBody = await firstHit.text();

    // Subsequent hits (even with ignored query params) must serve from caches.default without touching D1.
    const originalDb = testEnv.DB;
    const throwingDb = {
      prepare() {
        throw new Error("D1 should not be queried on edge cache hit");
      },
      batch() {
        throw new Error("D1 should not be queried on edge cache hit");
      },
      withSession() {
        return throwingDb;
      },
    } as unknown as D1Database;
    testEnv.DB = throwingDb;
    try {
      const cachedHit = await callWorker(`/${hash}.narinfo?bust=1`);

      expect(cachedHit.status).toBe(200);
      await expect(cachedHit.text()).resolves.toBe(firstBody);
    } finally {
      testEnv.DB = originalDb;
    }

    // PR narinfo gets a shorter edge cache TTL.
    const prJwt = await issueOidcJwt({
      ref: "refs/pull/88/merge",
      event_name: "pull_request",
    });
    const prHash = "88888888888888888888888888888888";
    await uploadAndCommit(
      prJwt,
      "so1ve/latchshot-cache",
      `/nix/store/${prHash}-pr-cached`,
      "pr-cached-nar",
    );
    const prRes = await callWorker(`/pr/so1ve/latchshot/88/${prHash}.narinfo`);

    expect(prRes.status).toBe(200);
    expect(prRes.headers.get("cache-control")).toBe("public, max-age=300");
  });

  it("uses D1 read sessions for cache reads and returns 429 with Retry-After on D1 overload", async () => {
    const baseDb = testEnv.DB;
    const sessionConstraints: unknown[] = [];
    let sessionQueries = 0;

    testEnv.DB = {
      prepare: (sql: string) => baseDb.prepare(sql),
      batch: (stmts: D1PreparedStatement[]) => baseDb.batch(stmts),
      withSession(constraint?: D1SessionBookmark | D1SessionConstraint) {
        sessionConstraints.push(constraint);
        const session =
          typeof baseDb.withSession === "function"
            ? baseDb.withSession(constraint)
            : baseDb;

        return {
          prepare(sql: string) {
            sessionQueries += 1;

            return session.prepare(sql);
          },
          batch: (stmts: D1PreparedStatement[]) => session.batch(stmts),
          getBookmark: () => null,
        } as unknown as D1DatabaseSession;
      },
    } as unknown as D1Database;

    const missHash = "77777777777777777777777777777777";
    const missRes = await callWorker(`/${missHash}.narinfo`);

    expect(missRes.status).toBe(404);
    expect(sessionConstraints).toContain("first-unconstrained");
    expect(sessionQueries).toBeGreaterThan(0);

    const overloadedStatement = {
      bind() {
        return overloadedStatement;
      },
      first() {
        return Promise.reject(
          new Error(
            "D1_ERROR: D1 DB is overloaded. Too many resources consumed within a 10 second window.",
          ),
        );
      },
      all() {
        return Promise.reject(
          new Error(
            "D1_ERROR: D1 DB is overloaded. Too many resources consumed within a 10 second window.",
          ),
        );
      },
      run() {
        return Promise.reject(
          new Error(
            "D1_ERROR: D1 DB is overloaded. Too many resources consumed within a 10 second window.",
          ),
        );
      },
    };
    const overloadedDb = {
      prepare: () => overloadedStatement,
      batch: () =>
        Promise.reject(
          new Error(
            "D1_ERROR: D1 DB is overloaded. Too many resources consumed within a 10 second window.",
          ),
        ),
      withSession: () => overloadedDb,
    } as unknown as D1Database;

    testEnv.DB = overloadedDb;
    const throttledRes = await callWorker(`/${missHash}.narinfo`);

    expect(throttledRes.status).toBe(429);
    expect(throttledRes.headers.get("retry-after")).toBe("5");
    expect(throttledRes.headers.get("cache-control")).toBe("no-store");
  });

  it("throttles daily main-LRU and orphan sweeps on scheduled ticks while draining unreferenced blobs every tick", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let versionsListCalls = 0;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (
          new URL(new Request(input, init).url).pathname.endsWith("/versions")
        ) {
          versionsListCalls += 1;
        }

        return baseFetch(input, init);
      },
    );

    const mainJwt = await issueOidcJwt({ repository: "so1ve/sched" });
    await uploadAndCommit(
      mainJwt,
      "so1ve/sched-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-live",
      "live-nar",
    );

    async function runScheduled() {
      const ctx = createExecutionContext();
      worker.scheduled({} as ScheduledController, testEnv, ctx);
      await waitOnExecutionContext(ctx);
    }

    // First scheduled run executes daily orphan sweep (1 GHCR versions list call).
    await runScheduled();

    expect(versionsListCalls).toBe(1);

    // Second scheduled run shortly after skips the daily orphan sweep...
    await runScheduled();

    expect(versionsListCalls).toBe(1);

    // ...but still drains newly unreferenced blobs immediately!
    const prJwt = await issueOidcJwt({
      repository: "so1ve/sched",
      ref: "refs/pull/55/merge",
      event_name: "pull_request",
    });
    await uploadAndCommit(
      prJwt,
      "so1ve/sched-cache",
      "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-pr-drain",
      "pr-drain-nar",
    );

    expect(
      (await callAdmin("/api/v1/admin/prs/so1ve/sched/55", "DELETE")).status,
    ).toBe(200);

    await runScheduled();

    await expect(
      listUnreferencedBlobs(d1Adapter(testEnv.DB), "so1ve"),
    ).resolves.toEqual([]);
    expect(store.deletedVersions).toHaveLength(1);
    // 1 list call from the first daily orphan sweep + 1 to resolve the PR blob version ID.
    expect(versionsListCalls).toBe(2);
  });

  it("advances orphan sweep schedule on budget-capped large packages with zero orphans, but retries after errors", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let versionsListCalls = 0;
    let failListing = true;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (
          new URL(new Request(input, init).url).pathname.endsWith("/versions")
        ) {
          versionsListCalls += 1;
          if (failListing) {
            return new Response("upstream error", { status: 500 });
          }
        }

        return baseFetch(input, init);
      },
    );

    const mainJwt = await issueOidcJwt({ repository: "so1ve/huge" });
    await uploadAndCommit(
      mainJwt,
      "so1ve/huge-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-live",
      "live-nar",
    );

    // Populate >200 non-orphan versions so GC_MAX_SUBREQUESTS=5 hits budget on page 2 with 0 orphans.
    const existing = store.versions.get("so1ve/huge-cache") ?? [];
    for (let i = 0; i < 210; i += 1) {
      existing.push({
        id: 5000 + i,
        name: `sha256:${String(i).padStart(64, "0")}`,
        metadata: { container: { tags: ["latest"] } },
      });
    }
    store.versions.set("so1ve/huge-cache", existing);
    testEnv.GC_MAX_SUBREQUESTS = "5";

    async function runScheduled() {
      const ctx = createExecutionContext();
      worker.scheduled({} as ScheduledController, testEnv, ctx);
      await waitOnExecutionContext(ctx);
    }

    // Run 1 fails listing (1 attempt + 1 retry within subrequest reserve) and must not advance lastOrphanSweepAt
    await runScheduled();

    expect(versionsListCalls).toBe(2);

    // Run 2 reuses the cached token and scans 3 pages (211 versions) with 0 orphans, advancing lastOrphanSweepAt
    failListing = false;
    await runScheduled();

    expect(versionsListCalls).toBe(5);

    // Run 3 skips orphan sweep instead of re-scanning page 1 every 30 minutes
    await runScheduled();

    expect(versionsListCalls).toBe(5);
  });

  it("touches stale last_accessed_at on NAR download, rejects non-numeric PR params, and rejects identical signing key material", async () => {
    const mainJwt = await issueOidcJwt({});
    const hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const { blobHex } = await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      `/nix/store/${hash}-nar-touch`,
      "nar-touch-payload",
    );

    // Backdate last_accessed_at so a direct /nar/*.nar.zst download (without .narinfo lookup) triggers touch.
    await d1Adapter(testEnv.DB).run(
      "UPDATE store_paths SET last_accessed_at = 100 WHERE store_hash = ?1",
      [hash],
    );

    const narRes = await callWorker(`/nar/${blobHex}.nar.zst`);

    expect(narRes.status).toBe(302);

    const updated = await d1Adapter(testEnv.DB).first<{
      last_accessed_at: number;
    }>("SELECT last_accessed_at FROM store_paths WHERE store_hash = ?1", [
      hash,
    ]);

    expect(updated!.last_accessed_at).toBeGreaterThan(100);

    // Non-numeric PR suffixes must not coerce to a valid PR number.
    expect(
      (await callWorker("/pr/so1ve/latchshot/12a/nix-cache-info")).status,
    ).toBe(404);
    expect(
      (await callAdmin("/api/v1/admin/prs/so1ve/latchshot/12a", "DELETE"))
        .status,
    ).toBe(400);

    // Same Ed25519 key material with a different key name must still be rejected.
    const rawSecret = mainKey
      .secretString()
      .slice(mainKey.secretString().indexOf(":") + 1);

    await expect(
      loadConfig({
        ...testEnv,
        PR_SIGNING_KEY: `cache.so1ve.dev-pr-renamed:${rawSecret}`,
      }),
    ).rejects.toThrow(/distinct signing keys/);
  });

  it("runs Worker on LIBSQL_URL without D1, honoring cache overrides, edge cache, budget 20 GC, and 500-param chunks", async () => {
    const hrana = createMockHranaServer(d1Adapter(testEnv.DB), {
      maxInParams: 80,
    });
    const baseFetch = createMockFetch(rsa.jwk, store);
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        const url = new URL(req.url);
        if (
          url.hostname === "mock.turso.test" &&
          url.pathname === "/v2/pipeline"
        ) {
          return hrana.handleRequest(req);
        }

        return baseFetch(input, init);
      },
    );

    const libsqlEnv: CloudflareWorkerEnv = {
      ...testEnv,
      DB: undefined,
      LIBSQL_URL: "libsql://mock.turso.test",
      LIBSQL_AUTH_TOKEN: "libsql-secret-token",
      MAIN_NARINFO_MAX_AGE: "600",
      TOUCH_THROTTLE_SECONDS: "5",
    };

    const mainJwt = await issueOidcJwt({ repository: "so1ve/libsql-app" });
    const hash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const storePath = `/nix/store/${hash}-libsql-hello`;
    const { narHash, blobHex } = await uploadAndCommit(
      mainJwt,
      "so1ve/libsql-app-cache",
      storePath,
      "libsql-nar-payload",
      libsqlEnv,
    );

    expect(hrana.authHeaders.length).toBeGreaterThan(0);
    expect(
      hrana.authHeaders.every((h) => h === "Bearer libsql-secret-token"),
    ).toBeTruthy();

    const narinfoRes = await callWorker(
      `/${hash}.narinfo`,
      undefined,
      libsqlEnv,
    );

    expect(narinfoRes.status).toBe(200);
    expect(narinfoRes.headers.get("cache-control")).toBe("public, max-age=600");

    const narinfoText = await narinfoRes.text();
    const sig = narinfoText
      .split("\n")
      .find((line) => line.startsWith("Sig: "))
      ?.slice(5);

    expect(sig).toBeDefined();

    const fp = fingerprint(storePath, narHash, "libsql-nar-payload".length, []);

    await expect(
      verifySignature(mainKey.publicString(), fp, sig!),
    ).resolves.toBeTruthy();

    const callsBeforeCacheHit = hrana.getPipelineCalls();
    const cachedNarinfoRes = await callWorker(
      `/${hash}.narinfo?bust=1`,
      undefined,
      libsqlEnv,
    );

    expect(cachedNarinfoRes.status).toBe(200);
    await expect(cachedNarinfoRes.text()).resolves.toBe(narinfoText);
    expect(hrana.getPipelineCalls()).toBe(callsBeforeCacheHit);

    // Backdate last_accessed_at by 10s: skipped when throttle=60, updated when throttle=5
    const backdatedTs = unixNow() - 10;
    await d1Adapter(testEnv.DB).run(
      "UPDATE store_paths SET last_accessed_at = ?1 WHERE store_hash = ?2",
      [backdatedTs, hash],
    );

    const highThrottleNar = await callWorker(
      `/nar/${blobHex}.nar.zst`,
      undefined,
      { ...libsqlEnv, TOUCH_THROTTLE_SECONDS: "60" },
    );

    expect(highThrottleNar.status).toBe(302);

    const untouchedRow = await d1Adapter(testEnv.DB).first<{
      last_accessed_at: number;
    }>("SELECT last_accessed_at FROM store_paths WHERE store_hash = ?1", [
      hash,
    ]);

    expect(untouchedRow?.last_accessed_at).toBe(backdatedTs);

    const lowThrottleNar = await callWorker(
      `/nar/${blobHex}.nar.zst`,
      undefined,
      libsqlEnv,
    );

    expect(lowThrottleNar.status).toBe(302);

    const touchedRow = await d1Adapter(testEnv.DB).first<{
      last_accessed_at: number;
    }>("SELECT last_accessed_at FROM store_paths WHERE store_hash = ?1", [
      hash,
    ]);

    expect(touchedRow!.last_accessed_at).toBeGreaterThan(backdatedTs);

    // Same-second hit with TOUCH_THROTTLE_SECONDS=0 skips no-op DB write (only 1 Hrana lookup)
    hrana.resetCounters();
    const zeroThrottleNar = await callWorker(
      `/nar/${blobHex}.nar.zst`,
      undefined,
      { ...libsqlEnv, TOUCH_THROTTLE_SECONDS: "0" },
    );

    expect(zeroThrottleNar.status).toBe(302);
    expect(hrana.getPipelineCalls()).toBe(1);

    // 505 store paths -> ceil(505 / 500) = 2 Hrana queries instead of ceil(505 / 80) = 7
    const bulkPaths = [storePath];
    for (let i = 1; i < 505; i += 1) {
      bulkPaths.push(`/nix/store/${String(i).padStart(32, "0")}-bulk-${i}`);
    }
    hrana.resetCounters();

    const planRes = await callWorker(
      "/api/v1/uploads/plan",
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${mainJwt}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ store_paths: bulkPaths } satisfies PlanRequest),
      },
      libsqlEnv,
    );

    expect(planRes.status).toBe(200);
    expect(hrana.getPipelineCalls()).toBe(2);
    expect(hrana.executeParamCounts).toEqual([500, 5]);

    const plan = await planRes.json<PlanResponse>();

    expect(plan.missing).toHaveLength(504);
    expect(plan.missing).not.toContain(hash);

    // Seed 25 aged nar-* orphans; default LIBSQL_URL GC budget 20 (1 token + 1 list + 17 deletes) stops before deleting all 25
    const oldIso = new Date((unixNow() - 7200) * 1000).toISOString();
    const versions = store.versions.get("so1ve/libsql-app-cache") ?? [];
    versions[0].updated_at = oldIso;
    versions[0].metadata = { container: { tags: ["nar-live"] } };
    for (let i = 0; i < 25; i += 1) {
      versions.push({
        id: 9000 + i,
        name: `sha256:${String(i).padStart(64, "9")}`,
        updated_at: oldIso,
        metadata: { container: { tags: [`nar-orphan-${i}`] } },
      });
    }
    store.versions.set("so1ve/libsql-app-cache", versions);

    const schedCtx = createExecutionContext();
    worker.scheduled({} as ScheduledController, libsqlEnv, schedCtx);
    await waitOnExecutionContext(schedCtx);

    expect(store.deletedVersions).toHaveLength(17);
  });

  it("returns 429 on Hrana 429/SQLITE_BUSY and 500 without leaking secrets on invalid or missing DB config", async () => {
    const baseFetch = createMockFetch(rsa.jwk, store);
    let hranaMode: "http-429" | "sqlite-busy" = "http-429";

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = input instanceof Request ? input : new Request(input, init);
        const url = new URL(req.url);
        if (
          url.hostname === "overload.turso.test" &&
          url.pathname === "/v2/pipeline"
        ) {
          if (hranaMode === "http-429") {
            return new Response("Too Many Requests", { status: 429 });
          }

          const body = await req.json<HranaPipelineRequestBody>();

          return Response.json({
            baton: null,
            base_url: null,
            results: body.requests.map((item) =>
              item.type === "close"
                ? { type: "ok", response: { type: "close" } }
                : {
                    type: "error",
                    error: {
                      message: "busy",
                      code: "SQLITE_BUSY",
                    },
                  },
            ),
          });
        }

        return baseFetch(input, init);
      },
    );

    const overloadedLibsqlEnv: CloudflareWorkerEnv = {
      ...testEnv,
      DB: undefined,
      LIBSQL_URL: "libsql://overload.turso.test",
    };

    const http429Res = await callWorker(
      "/11111111111111111111111111111111.narinfo",
      undefined,
      overloadedLibsqlEnv,
    );

    expect(http429Res.status).toBe(429);
    expect(http429Res.headers.get("retry-after")).toBe("5");
    expect(http429Res.headers.get("cache-control")).toBe("no-store");

    hranaMode = "sqlite-busy";
    const busyRes = await callWorker(
      "/22222222222222222222222222222222.narinfo",
      undefined,
      overloadedLibsqlEnv,
    );

    expect(busyRes.status).toBe(429);
    expect(busyRes.headers.get("retry-after")).toBe("5");
    expect(busyRes.headers.get("cache-control")).toBe("no-store");

    const misconfiguredRes = await callWorker(
      "/33333333333333333333333333333333.narinfo",
      undefined,
      {
        ...testEnv,
        DB: undefined,
        LIBSQL_URL: undefined,
      },
    );

    expect(misconfiguredRes.status).toBe(500);
    await expect(misconfiguredRes.text()).resolves.toContain(
      "Cloudflare Worker requires either a D1 database binding (DB) or LIBSQL_URL",
    );

    const invalidUrlRes = await callWorker(
      "/44444444444444444444444444444444.narinfo",
      undefined,
      {
        ...testEnv,
        DB: undefined,
        LIBSQL_URL: "secret-token-without-scheme",
      },
    );

    expect(invalidUrlRes.status).toBe(500);

    const invalidUrlBody = await invalidUrlRes.text();

    expect(invalidUrlBody).toContain("invalid LIBSQL_URL");
    expect(invalidUrlBody).not.toContain("secret-token-without-scheme");
  });

  it("queries >bindChunk unreferenced manifests via json_each and tightens OIDC/GHCR boundaries", async () => {
    const db = d1Adapter(testEnv.DB);
    const createdAt = unixNow() - 60;
    const digests: string[] = [];
    const inserts = [];
    for (let i = 0; i < 120; i += 1) {
      const manifestDigest = `sha256:${String(i).padStart(64, "a")}`;
      digests.push(manifestDigest);
      inserts.push({
        sql: `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, created_at)
              VALUES ('so1ve', 'bulk-cache', ?1, ?2, 16, ?3)`,
        params: [manifestDigest, String(i).padStart(64, "b"), createdAt],
      });
    }
    await db.batch(inserts);

    let allCalls = 0;
    const sqlSeen: string[] = [];
    const trackedDb: typeof db = {
      ...db,
      async all(sql, params) {
        allCalls += 1;
        sqlSeen.push(sql);

        return db.all(sql, params);
      },
    };

    await expect(
      listUnreferencedBlobsByManifests(trackedDb, "so1ve", "bulk-cache", []),
    ).resolves.toEqual([]);
    expect(allCalls).toBe(0);

    const matched = await listUnreferencedBlobsByManifests(
      trackedDb,
      "so1ve",
      "bulk-cache",
      digests,
    );

    expect(matched).toHaveLength(120);
    expect(allCalls).toBe(1);
    expect(sqlSeen[0]).toContain("json_each");

    const now = unixNow();
    for (const [overrides, pattern] of [
      [{ nbf: now + 300 }, /not yet valid/],
      [{ exp: Number.NaN }, /expired/],
      [{ repository_owner_id: "0" }, /invalid repository_owner_id/],
      [{ repository: "/repo" }, /invalid OIDC repository claim/],
      [{ ref: "refs/pull/0/merge" }, /invalid pull request ref/],
      [{ ref: "refs/pull/01/merge" }, /invalid pull request ref/],
    ] as const) {
      const token = await signJwt(rsa.privateKey, {
        iss: testEnv.GITHUB_OIDC_ISSUER,
        aud: "https://cache.so1ve.dev",
        exp: now + 300,
        repository_owner_id: "58381667",
        repository: "so1ve/latchshot",
        ref: "refs/heads/main",
        event_name: "push",
        ...overrides,
      });

      await expect(
        verifyOidcToken(
          testEnv.GITHUB_OIDC_ISSUER!,
          "https://cache.so1ve.dev",
          token,
        ),
      ).rejects.toThrow(pattern);
    }

    const baseFetch = createMockFetch(rsa.jwk, store);
    let deleteStep = 0;
    let requestCount = 0;
    const pkg = openGhcrPackage(
      testEnv.GITHUB_API_URL!,
      "so1ve",
      "user",
      "tok",
      "edge-cache",
      () => {
        requestCount += 1;
      },
    );

    vi.stubGlobal("fetch", async () =>
      Response.json(
        { message: "Forbidden to delete public package version" },
        { status: 403 },
      ),
    );
    const publicPermDenied = await pkg.deleteVersion(
      1,
      `sha256:${"1".repeat(64)}`,
    );

    expect(publicPermDenied.outcome.kind).toBe("denied");

    vi.stubGlobal(
      "fetch",
      async () => new Response("rate limited", { status: 429 }),
    );
    const rateLimited = await pkg.deleteVersion(2, `sha256:${"2".repeat(64)}`);

    expect(rateLimited.outcome.kind).toBe("denied");

    requestCount = 0;
    vi.stubGlobal("fetch", async () => {
      deleteStep += 1;
      if (deleteStep === 1) {
        return Response.json(
          {
            message:
              "You cannot delete the last version of a package. You must delete the package instead.",
          },
          { status: 400 },
        );
      }

      throw new Error("socket closed on package delete");
    });

    await expect(
      pkg.deleteVersion(3, `sha256:${"3".repeat(64)}`),
    ).rejects.toThrow("socket closed on package delete");
    expect(requestCount).toBe(2);

    vi.stubGlobal("fetch", baseFetch);
  });

  it("handles GC cursor cleanup, same-second scan deferral, token budget guard, and aborted-package orphan skip", async () => {
    const db = d1Adapter(testEnv.DB);
    const baseFetch = createMockFetch(rsa.jwk, store);
    const now = unixNow();

    // Token budget guard skips minting installation token when only unknown-version blobs exist
    let installTokenCalls = 0;
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(new Request(input, init).url);
        if (/^\/app\/installations\/\d+\/access_tokens$/.test(url.pathname)) {
          installTokenCalls += 1;
        }

        return baseFetch(input, init);
      },
    );
    await db.run(
      `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, created_at)
       VALUES ('so1ve', 'cursor-pkg', ?1, ?2, 16, ?3)`,
      [`sha256:${"1".repeat(64)}`, "1".repeat(64), now],
    );
    await saveGcPackageCursor(db, "so1ve", "stale-pkg", 200, now - 60);
    await saveGcPackageCursor(db, "so1ve", "cursor-pkg", 100, now);

    testEnv.GC_MAX_SUBREQUESTS = "3";
    const skippedBudget = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(skippedBudget.blobs_skipped).toBe(1);
    expect(installTokenCalls).toBe(0);

    // Resumed scan defers same-second blobs and deletes stale cursor when !hasMore
    store.versions.set("so1ve/cursor-pkg", []);
    testEnv.GC_MAX_SUBREQUESTS = "10";
    const deferred = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(deferred.blobs_deleted).toBe(0);
    expect(deferred.blobs_skipped).toBe(1);
    await expect(
      db.first("SELECT * FROM gc_package_cursors WHERE ghcr_package = ?1", [
        "stale-pkg",
      ]),
    ).resolves.toBeNull();
    await expect(listUnreferencedBlobs(db, "so1ve")).resolves.toHaveLength(1);

    // Single-blob package aborted on 403 is skipped during orphan sweep even with blobs_skipped === 0
    await db.run("DELETE FROM blobs");
    await db.run("DELETE FROM gc_package_cursors");
    const mainJwt = await issueOidcJwt({ repository: "so1ve/single-abort" });
    await uploadAndCommit(
      mainJwt,
      "so1ve/single-abort-cache",
      "/nix/store/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-live",
      "live-nar",
    );
    const abortDigest = `sha256:${"9".repeat(64)}`;
    await db.run(
      `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, ghcr_version_id, created_at)
       VALUES ('so1ve', 'single-abort-cache', ?1, ?2, 16, 7777, ?3)`,
      [abortDigest, "9".repeat(64), now - 60],
    );
    const versionsListUrls: string[] = [];
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        const url = new URL(req.url);
        if (
          req.method.toUpperCase() === "DELETE" &&
          url.pathname.includes("/single-abort-cache/versions/7777")
        ) {
          return Response.json({ message: "forbidden" }, { status: 403 });
        }
        if (url.pathname.endsWith("/versions")) {
          versionsListUrls.push(url.pathname);
        }

        return baseFetch(input, init);
      },
    );

    const abortedReport = await (
      await callAdmin("/api/v1/admin/gc", "POST")
    ).json<GcReport>();

    expect(abortedReport.blob_errors).toBe(1);
    expect(abortedReport.blobs_skipped).toBe(0);
    expect(versionsListUrls).toEqual([]);
  });

  it("enforces Wave 1 route, cache, upload, webhook, UI header, and purge contracts", async () => {
    const db = d1Adapter(testEnv.DB);
    const baseFetch = createMockFetch(rsa.jwk, store);

    // PR params reject leading zeros and invalid repo segments
    for (const badPath of [
      "/pr/so1ve/latchshot/07/nix-cache-info",
      "/pr/so1ve/bad:repo/7/nix-cache-info",
      "/pr/so1ve/%2e%2e/7/nix-cache-info",
    ]) {
      expect((await callWorker(badPath)).status).toBe(404);
    }

    expect(
      (await callAdmin("/api/v1/admin/prs/so1ve/latchshot/07", "DELETE"))
        .status,
    ).toBe(400);

    // Dashboard security headers, Pragma bypass, and paths API headers
    const dashRes = await callWorker("/");

    expect(dashRes.headers.get("content-security-policy")).toContain(
      "default-src 'self'",
    );
    expect(dashRes.headers.get("x-frame-options")).toBe("DENY");
    expect(dashRes.headers.get("referrer-policy")).toBe("same-origin");
    expect(dashRes.headers.get("x-content-type-options")).toBe("nosniff");

    const mainJwt = await issueOidcJwt({});
    const mainHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const { blobHex } = await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      `/nix/store/${mainHash}-headers`,
      "headers-nar",
    );
    const pragmaRes = await callWorker("/", {
      headers: { Pragma: "no-cache" },
    });

    await expect(pragmaRes.text()).resolves.toContain("headers");

    for (const accept of ["application/json", "text/html"]) {
      const pathsRes = await callWorker("/api/v1/public/paths", {
        headers: { Accept: accept },
      });

      expect(pathsRes.status).toBe(200);
      expect(pathsRes.headers.get("cache-control")).toBe("no-store");
      expect(pathsRes.headers.get("vary")).toBe("Accept");
      expect(pathsRes.headers.get("x-content-type-options")).toBe("nosniff");
    }

    // Uppercase SHA-256 hex returns no-store; failed redirect leaves last_accessed_at unchanged
    await db.run(
      "UPDATE store_paths SET last_accessed_at = 100 WHERE store_hash = ?1",
      [mainHash],
    );
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        if (
          new URL(req.url).pathname.includes("/v2/so1ve/latchshot-cache/blobs/")
        ) {
          return new Response("missing upstream", { status: 404 });
        }

        return baseFetch(input, init);
      },
    );
    const failedNar = await callWorker(`/nar/${blobHex.toUpperCase()}.nar.zst`);

    expect(failedNar.status).toBe(500);
    await expect(
      db.first<{ last_accessed_at: number }>(
        "SELECT last_accessed_at FROM store_paths WHERE store_hash = ?1",
        [mainHash],
      ),
    ).resolves.toEqual({ last_accessed_at: 100 });

    vi.stubGlobal("fetch", baseFetch);
    const upperNar = await callWorker(`/nar/${blobHex.toUpperCase()}.nar.zst`);

    expect(upperNar.status).toBe(302);
    expect(upperNar.headers.get("cache-control")).toBe("no-store");

    // Exact throttle boundary skips DB touch
    const exactNow = unixNow();
    const nowSpy = vi.spyOn(Date, "now").mockReturnValue(exactNow * 1000);
    try {
      await db.run(
        "UPDATE store_paths SET last_accessed_at = ?1 WHERE store_hash = ?2",
        [exactNow - 60, mainHash],
      );
      const boundaryRes = await callWorker(`/${mainHash}.narinfo`, undefined, {
        ...testEnv,
        MAIN_NARINFO_MAX_AGE: "0",
        TOUCH_THROTTLE_SECONDS: "60",
      });

      expect(boundaryRes.status).toBe(200);
      expect(boundaryRes.headers.get("cache-control")).toBe(
        "public, max-age=0",
      );
      await expect(
        db.first<{ last_accessed_at: number }>(
          "SELECT last_accessed_at FROM store_paths WHERE store_hash = ?1",
          [mainHash],
        ),
      ).resolves.toEqual({ last_accessed_at: exactNow - 60 });
    } finally {
      nowSpy.mockRestore();
    }

    // Admin delete purges the canonical narinfo edge cache key
    expect((await callWorker(`/${mainHash}.narinfo`)).status).toBe(200);
    expect(
      (await callAdmin(`/api/v1/admin/paths?hash=${mainHash}`, "DELETE"))
        .status,
    ).toBe(200);
    expect((await callWorker(`/${mainHash}.narinfo`)).status).toBe(404);

    // Upload plan/commit auth order, JSON validation, deriver check, and manifest dedup
    const unauthBadJson = await callWorker("/api/v1/uploads/plan", {
      method: "POST",
      body: "{bad",
    });

    expect(unauthBadJson.status).toBe(401);

    const badRoot = await callWorker("/api/v1/uploads/plan", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${mainJwt}`,
        "Content-Type": "application/json",
      },
      body: "[]",
    });

    expect(badRoot.status).toBe(400);

    const dupHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const dupPlan = await (
      await callWorker("/api/v1/uploads/plan", {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${mainJwt}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({
          store_paths: [
            `/nix/store/${dupHash}-dup`,
            `/nix/store/${dupHash}-dup`,
          ],
        }),
      })
    ).json<PlanResponse>();

    expect(dupPlan.missing).toEqual([dupHash]);

    let manifestFetches = 0;
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        if (
          new URL(new Request(input, init).url).pathname.includes("/manifests/")
        ) {
          manifestFetches += 1;
        }

        return baseFetch(input, init);
      },
    );
    const sharedBytes = encoder.encode("shared-blob-nar");
    const sharedNarHash = formatSha256NixBase32(
      new Uint8Array(await crypto.subtle.digest("SHA-256", sharedBytes)),
    );
    const sharedArtifact = await seedMockOciArtifact(
      "so1ve/latchshot-cache",
      sharedBytes,
    );

    const validCommitEntry = {
      store_path: `/nix/store/${dupHash}-bad`,
      nar_hash: sharedNarHash,
      nar_size: sharedBytes.length,
      file_hash: sharedArtifact.fileHash,
      file_size: sharedBytes.length,
      manifest_digest: sharedArtifact.manifestDigest,
      blob_digest: sharedArtifact.blobHex,
      references: [] as string[],
    };
    for (const patch of [
      { nar_size: -1 },
      { file_size: 1.5 },
      { references: "not-an-array" },
      { deriver: "foo.drv\nSig: injected" },
    ]) {
      const badCommit = await callWorker("/api/v1/uploads/commit", {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${mainJwt}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ entries: [{ ...validCommitEntry, ...patch }] }),
      });

      expect(badCommit.status).toBe(400);
    }

    expect(manifestFetches).toBe(0);

    const dedupCommit = await callWorker("/api/v1/uploads/commit", {
      method: "POST",
      headers: {
        "Authorization": `Bearer ${mainJwt}`,
        "Content-Type": "application/json",
      },
      body: JSON.stringify({
        entries: [
          {
            ...validCommitEntry,
            store_path: `/nix/store/${dupHash}-one`,
            deriver: "unknown-deriver",
          },
          {
            ...validCommitEntry,
            store_path: "/nix/store/cccccccccccccccccccccccccccccccc-two",
          },
        ],
      }),
    });

    expect(dedupCommit.status).toBe(200);
    expect(manifestFetches).toBe(1);

    // Confirm MAIN_NARINFO_MAX_AGE=0 skips stale edge cache entries
    expect((await callWorker(`/${dupHash}.narinfo`)).status).toBe(200);

    await db.run("DELETE FROM store_paths WHERE store_hash = ?1", [dupHash]);

    expect(
      (
        await callWorker(`/${dupHash}.narinfo`, undefined, {
          ...testEnv,
          MAIN_NARINFO_MAX_AGE: "0",
        })
      ).status,
    ).toBe(404);

    // Webhook closed payload missing repository or pull_request returns 400
    const invalidWebhookBody = JSON.stringify({ action: "closed" });
    const badWebhook = await callWorker("/api/v1/webhooks/github", {
      method: "POST",
      headers: {
        "X-GitHub-Event": "pull_request",
        "X-Hub-Signature-256": await signWebhook(
          "whsec_test",
          invalidWebhookBody,
        ),
      },
      body: invalidWebhookBody,
    });

    expect(badWebhook.status).toBe(400);
  });

  it("covers Wave 2 JWKS/token caching, edge-cache access touches, canonical purges, overview route, and GC guards", async () => {
    const db = d1Adapter(testEnv.DB);
    const baseFetch = createMockFetch(rsa.jwk, store);
    const now = unixNow();

    // 1. JWKS caching, coalescing, unknown-kid refresh, and non-OK body cancel
    const altRsa = await generateRsaPair();
    const altJwk = { ...altRsa.jwk, kid: "test-kid-2" };
    let jwksCalls = 0;
    let returnAltKey = false;
    let failJwksOnce = false;
    let jwksBodyCancelled = false;
    const jwksIssuer = `https://oidc-cache-${testOriginId}.mock`;
    const jwt1 = await signJwt(rsa.privateKey, {
      iss: jwksIssuer,
      aud: "https://cache.so1ve.dev",
      exp: now + 300,
      repository_owner_id: "58381667",
      repository: "so1ve/latchshot",
      ref: "refs/heads/main",
      event_name: "push",
    });
    const header2 = base64UrlEncode(
      encoder.encode(
        JSON.stringify({ alg: "RS256", typ: "JWT", kid: "test-kid-2" }),
      ),
    );
    const payload2 = base64UrlEncode(
      encoder.encode(
        JSON.stringify({
          iss: jwksIssuer,
          aud: "https://cache.so1ve.dev",
          exp: now + 300,
          repository_owner_id: "58381667",
          repository: "so1ve/latchshot",
          ref: "refs/heads/main",
          event_name: "push",
        }),
      ),
    );
    const sig2 = new Uint8Array(
      await crypto.subtle.sign(
        "RSASSA-PKCS1-v1_5",
        altRsa.privateKey,
        encoder.encode(`${header2}.${payload2}`),
      ),
    );
    const jwt2 = `${header2}.${payload2}.${base64UrlEncode(sig2)}`;

    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        const url = new URL(req.url);
        if (url.origin === jwksIssuer && url.pathname === "/.well-known/jwks") {
          jwksCalls += 1;
          if (failJwksOnce) {
            failJwksOnce = false;
            const stream = new ReadableStream({
              cancel() {
                jwksBodyCancelled = true;
              },
            });

            return new Response(stream, { status: 500 });
          }

          return Response.json({
            keys: returnAltKey ? [rsa.jwk, altJwk] : [rsa.jwk],
          });
        }

        return baseFetch(input, init);
      },
    );

    await Promise.all([
      verifyOidcToken(jwksIssuer, "https://cache.so1ve.dev", jwt1),
      verifyOidcToken(jwksIssuer, "https://cache.so1ve.dev", jwt1),
    ]);
    await verifyOidcToken(jwksIssuer, "https://cache.so1ve.dev", jwt1);

    expect(jwksCalls).toBe(1);

    returnAltKey = true;
    await verifyOidcToken(jwksIssuer, "https://cache.so1ve.dev", jwt2);

    expect(jwksCalls).toBe(2);

    // Repeated unknown-kid requests within cooldown must not trigger outbound JWKS refreshes
    const badKidJwt = await (async () => {
      const hdr = btoa(
        JSON.stringify({ alg: "RS256", typ: "JWT", kid: "missing-kid" }),
      )
        .replaceAll("+", "-")
        .replaceAll("/", "_")
        .replace(/=+$/, "");
      const body = btoa(
        JSON.stringify({
          iss: jwksIssuer,
          aud: "https://cache.so1ve.dev",
          exp: now + 300,
          repository_owner_id: "58381667",
          repository: "so1ve/latchshot",
          ref: "refs/heads/main",
          event_name: "push",
        }),
      )
        .replaceAll("+", "-")
        .replaceAll("/", "_")
        .replace(/=+$/, "");

      return `${hdr}.${body}.sig`;
    })();

    await expect(
      verifyOidcToken(jwksIssuer, "https://cache.so1ve.dev", badKidJwt),
    ).rejects.toThrow(/missing-kid/);
    expect(jwksCalls).toBe(2);

    const failIssuer = `https://oidc-fail-${testOriginId}.mock`;
    const failJwt = await signJwt(rsa.privateKey, {
      iss: failIssuer,
      aud: "https://cache.so1ve.dev",
      exp: now + 300,
      repository_owner_id: "58381667",
      repository: "so1ve/latchshot",
      ref: "refs/heads/main",
      event_name: "push",
    });
    vi.stubGlobal("fetch", async () => {
      const stream = new ReadableStream({
        cancel() {
          jwksBodyCancelled = true;
        },
      });

      return new Response(stream, { status: 502 });
    });

    await expect(
      verifyOidcToken(failIssuer, "https://cache.so1ve.dev", failJwt),
    ).rejects.toThrow(/502/);
    expect(jwksBodyCancelled).toBeTruthy();

    // 2. mintInstallationToken caching & coalescing
    let installMints = 0;
    const loadedConfig = await loadConfig(testEnv);
    vi.stubGlobal("fetch", async () => {
      installMints += 1;

      return Response.json(
        {
          token: `ghs_tok_${installMints}`,
          expires_at: new Date((unixNow() + 3600) * 1000).toISOString(),
        },
        { status: 201 },
      );
    });
    const [tokA, tokB] = await Promise.all([
      mintInstallationToken(
        loadedConfig.githubApp!,
        testEnv.GITHUB_API_URL!,
        99,
      ),
      mintInstallationToken(
        loadedConfig.githubApp!,
        testEnv.GITHUB_API_URL!,
        99,
      ),
    ]);

    expect(tokA).toBe("ghs_tok_1");
    expect(tokB).toBe("ghs_tok_1");
    expect(installMints).toBe(1);

    // 3. openGhcrPackage empty targetDigests short-circuit & retry on 429
    let getAttempts = 0;
    vi.stubGlobal("fetch", async () => {
      getAttempts += 1;

      return getAttempts === 1
        ? new Response("slow down", {
            status: 429,
            headers: { "Retry-After": "0" },
          })
        : Response.json([]);
    });
    const ghcrPkg = openGhcrPackage(
      testEnv.GITHUB_API_URL!,
      "so1ve",
      "user",
      "tok",
      "empty-cache",
    );
    const shortCircuited = await ghcrPkg.listVersions(1, new Set());

    expect(shortCircuited.requestsUsed).toBe(0);
    expect(getAttempts).toBe(0);

    await ghcrPkg.listPage(1);

    expect(getAttempts).toBe(2);

    // 4. GET /api/v1/public/overview contract
    vi.stubGlobal("fetch", baseFetch);
    const overviewRes = await callWorker("/api/v1/public/overview");

    expect(overviewRes.status).toBe(200);
    expect(overviewRes.headers.get("cache-control")).toBe("no-store");
    expect(overviewRes.headers.get("x-content-type-options")).toBe("nosniff");

    const overview = await overviewRes.json<{
      summary_html: string;
      prs_html: string;
      owners_html: string;
      scopes_html: string;
    }>();

    expect(typeof overview.summary_html).toBe("string");
    expect(typeof overview.prs_html).toBe("string");
    expect(typeof overview.owners_html).toBe("string");
    expect(typeof overview.scopes_html).toBe("string");

    // 5. Edge-cache hit strips x-firn-access, triggers touch when stale, and keeps metadata if touch fails
    const mainJwt = await issueOidcJwt({});
    const touchHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const { blobHex } = await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      `/nix/store/${touchHash}-touch`,
      "touch-payload",
    );
    const freshHit = await callWorker(`/${touchHash}.narinfo`);

    expect(freshHit.status).toBe(200);
    expect(freshHit.headers.get("x-firn-access")).toBeNull();

    const cacheKey = new Request(
      `https://cache.so1ve.dev/${touchHash}.narinfo`,
    );
    const cachedCopy = await caches.default.match(cacheKey);
    const cachedMeta = cachedCopy?.headers.get("x-firn-access");

    expect(cachedMeta).toMatch(/^\d+:\d+:\d+$/);

    const [idStr, , expStr] = cachedMeta!.split(":");
    const staleNow = unixNow();
    await caches.default.put(
      cacheKey,
      new Response(await cachedCopy!.text(), {
        status: 200,
        headers: {
          "Content-Type": "text/x-nix-narinfo",
          "Cache-Control": "public, max-age=3600",
          "Age": "1200",
          "x-firn-access": `${idStr}:${staleNow - 600}:${expStr}`,
        },
      }),
    );
    const staleRes = await callWorker(`/${touchHash}.narinfo`, undefined, {
      ...testEnv,
      TOUCH_THROTTLE_SECONDS: "60",
    });

    expect(staleRes.status).toBe(200);
    expect(staleRes.headers.get("x-firn-access")).toBeNull();

    const refreshedCopy = await caches.default.match(cacheKey);
    const refreshedTs = Number(
      refreshedCopy?.headers.get("x-firn-access")?.split(":")[1],
    );

    expect(refreshedTs).toBeGreaterThanOrEqual(staleNow);
    expect(Number(refreshedCopy?.headers.get("Age") ?? "0")).toBeLessThan(60);

    // 6. Canonical PUBLIC_BASE_URL cache invalidation across alt host, and zero deletes on new insert
    const deletedKeys: string[] = [];
    const origDelete = caches.default.delete.bind(caches.default);
    const deleteSpy = vi
      .spyOn(caches.default, "delete")
      .mockImplementation((req) => {
        deletedKeys.push(req instanceof Request ? req.url : String(req));

        return origDelete(req);
      });
    try {
      await uploadAndCommit(
        mainJwt,
        "so1ve/latchshot-cache",
        "/nix/store/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb-fresh-insert",
        "fresh-insert-payload",
      );

      expect(deletedKeys).toEqual([]);

      const delRes = await callWorker(
        new Request(
          "https://alt.cache.local/api/v1/admin/paths?q=fresh-insert",
          {
            method: "DELETE",
            headers: { Authorization: "Bearer admin-secret-token" },
          },
        ),
      );

      expect(delRes.status).toBe(200);
      expect(deletedKeys).toEqual([
        "https://cache.so1ve.dev/bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb.narinfo",
      ]);

      deletedKeys.length = 0;
      const prJwt = await issueOidcJwt({
        ref: "refs/pull/44/merge",
        event_name: "pull_request",
      });
      await uploadAndCommit(
        prJwt,
        "so1ve/latchshot-cache",
        "/nix/store/cccccccccccccccccccccccccccccccc-pr-purge",
        "pr-purge-payload",
      );
      const whBody = JSON.stringify({
        action: "closed",
        repository: { name: "latchshot", owner: { id: 58_381_667 } },
        pull_request: { number: 44 },
      });
      const whRes = await callWorker(
        new Request("https://alt.cache.local/api/v1/webhooks/github", {
          method: "POST",
          headers: {
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": await signWebhook("whsec_test", whBody),
          },
          body: whBody,
        }),
      );

      expect(whRes.status).toBe(204);
      expect(deletedKeys).toEqual([
        "https://cache.so1ve.dev/pr/so1ve/latchshot/44/cccccccccccccccccccccccccccccccc.narinfo",
      ]);
    } finally {
      deleteSpy.mockRestore();
    }

    // 7. serveNar retries once with forceRefresh on 401 from resolveBlobRedirect
    let blobGetAttempts = 0;
    let authTokenRefreshes = 0;
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        const url = new URL(req.url);
        if (url.pathname.includes("/v2/so1ve/latchshot-cache/blobs/")) {
          blobGetAttempts += 1;

          return blobGetAttempts === 1
            ? new Response("expired", { status: 401 })
            : new Response(null, {
                status: 307,
                headers: { Location: "https://cdn.example/retried" },
              });
        }
        if (url.pathname === "/token") {
          authTokenRefreshes += 1;
        }

        return baseFetch(input, init);
      },
    );
    const retriedNar = await callWorker(`/nar/${blobHex}.nar.zst`);

    expect(retriedNar.status).toBe(302);
    expect(blobGetAttempts).toBe(2);
    expect(authTokenRefreshes).toBeGreaterThanOrEqual(1);

    // 8. runGc skips unconfirmed not_found deletion without budget for exists(), and survives evictExpiredPrScopes error
    await db.run("DELETE FROM store_paths");
    await db.run("DELETE FROM blobs");
    await db.run("DELETE FROM pr_scopes");
    await db.run(
      `INSERT INTO blobs (owner_id, ghcr_package, manifest_digest, blob_digest, file_size, ghcr_version_id, created_at)
       VALUES ('so1ve', 'nf-pkg', ?1, ?2, 16, 8888, ?3)`,
      [`sha256:${"7".repeat(64)}`, "7".repeat(64), now - 60],
    );
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const req = new Request(input, init);
        if (req.method.toUpperCase() === "DELETE") {
          return new URL(req.url).pathname.includes("/versions/")
            ? Response.json(
                {
                  message:
                    "You cannot delete the last version of a package. You must delete the package instead.",
                },
                { status: 400 },
              )
            : new Response("not found", { status: 404 });
        }

        return baseFetch(input, init);
      },
    );
    const nfConfig = await loadConfig({
      ...testEnv,
      GC_MAX_SUBREQUESTS: "2",
      GITHUB_PACKAGES_TOKEN: "ghp_direct",
    });
    const nfReport = await runGc(db, nfConfig, false);

    expect(nfReport.blobs_deleted).toBe(0);
    expect(nfReport.blobs_skipped).toBe(1);
    await expect(listUnreferencedBlobs(db, "so1ve")).resolves.toHaveLength(1);

    let throwPrEvict = true;
    const resilientDb: typeof db = {
      ...db,
      async batch(stmts) {
        if (throwPrEvict && stmts.some((s) => s.sql.includes("pr_scopes"))) {
          throwPrEvict = false;

          throw new Error("simulated pr eviction failure");
        }

        return db.batch(stmts);
      },
    };
    const errReport = await runGc(resilientDb, nfConfig, false);

    expect(errReport.blob_errors).toBe(0);
  });

  it("invalidates edge-cached narinfos on manual and scheduled GC evictions", async () => {
    const db = d1Adapter(testEnv.DB);
    const mainJwt = await issueOidcJwt({});
    const prJwt = await issueOidcJwt({
      ref: "refs/pull/77/merge",
      event_name: "pull_request",
    });
    const staleTs = unixNow() - 20 * 86_400;

    async function seedCachedPair(
      mainHash: string,
      prHash: string,
      label: string,
    ) {
      await uploadAndCommit(
        mainJwt,
        "so1ve/latchshot-cache",
        `/nix/store/${mainHash}-${label}-main`,
        `${label}-main-nar`,
      );
      await uploadAndCommit(
        prJwt,
        "so1ve/latchshot-cache",
        `/nix/store/${prHash}-${label}-pr`,
        `${label}-pr-nar`,
      );

      expect((await callWorker(`/${mainHash}.narinfo`)).status).toBe(200);
      expect(
        (await callWorker(`/pr/so1ve/latchshot/77/${prHash}.narinfo`)).status,
      ).toBe(200);

      await db.run(
        "UPDATE store_paths SET last_accessed_at = ?1 WHERE store_hash = ?2",
        [staleTs, mainHash],
      );
      await db.run("UPDATE pr_scopes SET updated_at = ?1", [staleTs]);
    }

    // Scheduled GC runs first so maintenanceIntervalSeconds does not skip main-LRU
    const schedMainHash = "11111111111111111111111111111111";
    const schedPrHash = "22222222222222222222222222222222";
    await seedCachedPair(schedMainHash, schedPrHash, "sched");

    const ctx = createExecutionContext();
    worker.scheduled({} as ScheduledController, testEnv, ctx);
    await waitOnExecutionContext(ctx);

    expect((await callWorker(`/${schedMainHash}.narinfo`)).status).toBe(404);
    expect(
      (await callWorker(`/pr/so1ve/latchshot/77/${schedPrHash}.narinfo`))
        .status,
    ).toBe(404);

    // Manual GC evicts and purges both main and PR narinfos immediately
    const manualMainHash = "33333333333333333333333333333333";
    const manualPrHash = "44444444444444444444444444444444";
    await seedCachedPair(manualMainHash, manualPrHash, "manual");

    const gcRes = await callAdmin("/api/v1/admin/gc", "POST");

    expect(gcRes.status).toBe(200);
    expect((await callWorker(`/${manualMainHash}.narinfo`)).status).toBe(404);
    expect(
      (await callWorker(`/pr/so1ve/latchshot/77/${manualPrHash}.narinfo`))
        .status,
    ).toBe(404);
  });

  const postUploadJson = (
    path: string,
    bearer: string,
    body: unknown,
    workerEnv: CloudflareWorkerEnv = testEnv,
  ) =>
    callWorker(
      path,
      {
        method: "POST",
        headers: {
          "Authorization": `Bearer ${bearer}`,
          "Content-Type": "application/json",
        },
        body: JSON.stringify(body),
      },
      workerEnv,
    );

  async function verifySignedDoi(
    res: Response,
    publicKey: string,
    drvPath: string,
    outputName: string,
    outPath: string,
  ): Promise<{ body: string; matchesKey: boolean }> {
    const body = await res.text();
    const doi = JSON.parse(body) as {
      outPath: string;
      signatures: { keyName: string; sig: string }[];
    };

    expect(doi.signatures).toHaveLength(1);

    const matchesKey = await verifySignature(
      publicKey,
      buildTraceFingerprint(drvPath, outputName, outPath),
      `${doi.signatures[0].keyName}:${doi.signatures[0].sig}`,
    );

    return { body, matchesKey };
  }

  it("uploads CA paths and build traces via OIDC, serves signed .doi with PR fallback, and hits edge cache + throttled touch", async () => {
    const keys = await (
      await callWorker("/api/v1/public-keys")
    ).json<PublicKeysResponse>();

    const mainJwt = await issueOidcJwt({});
    const prJwt = await issueOidcJwt({
      ref: "refs/pull/77/merge",
      event_name: "pull_request",
    });

    const zeroNarHash =
      "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73";
    const mainCa = `fixed:r:${zeroNarHash}`;
    const mainHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const mainStorePath = `/nix/store/${mainHash}-ca-app`;
    const mainDrv = `${"1".repeat(32)}-ca-app.drv`;
    const throttledDrv = `${"2".repeat(32)}-throttled.drv`;
    const prHash = "bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    const prStorePath = `/nix/store/${prHash}-ca-pr`;
    const prDrv = `${"3".repeat(32)}-ca-pr.drv`;

    const planRes = await postUploadJson("/api/v1/uploads/plan", mainJwt, {
      store_paths: [mainStorePath],
      build_traces: [{ drv_path: mainDrv, output_name: "out" }],
    } satisfies PlanRequest);

    expect(planRes.status).toBe(200);

    const plan = await planRes.json<PlanResponse>();

    expect(plan.missing).toEqual([mainHash]);
    expect(plan.missing_build_traces).toEqual([
      { drv_path: mainDrv, output_name: "out" },
    ]);

    const payload = encoder.encode("ca-nar-payload");
    const narDigest = new Uint8Array(
      await crypto.subtle.digest("SHA-256", payload),
    );
    const narHash = formatSha256NixBase32(narDigest);
    const { blobHex, manifestDigest, fileHash } = await seedMockOciArtifact(
      plan.ghcr_repository,
      payload,
    );

    const commitRes = await postUploadJson("/api/v1/uploads/commit", mainJwt, {
      entries: [
        {
          store_path: mainStorePath,
          nar_hash: narHash,
          nar_size: payload.length,
          file_hash: fileHash,
          file_size: payload.length,
          manifest_digest: manifestDigest,
          blob_digest: blobHex,
          deriver: mainDrv,
          ca: mainCa,
          references: [],
        },
      ],
      build_traces: [
        { drv_path: mainDrv, output_name: "out", out_path: mainStorePath },
      ],
    } satisfies CommitRequest);

    expect(commitRes.status).toBe(200);
    await expect(commitRes.json<CommitResponse>()).resolves.toEqual({
      owner: "so1ve",
      scope: "main",
      committed: 1,
      committed_build_traces: 1,
    });

    const narinfoRes = await callWorker(`/${mainHash}.narinfo`);

    expect(narinfoRes.status).toBe(200);
    await expect(narinfoRes.text()).resolves.toContain(`CA: ${mainCa}\n`);

    // Backdate last_accessed_at before the first .doi fetch so touch runs before edge caching
    await d1Adapter(testEnv.DB).run(
      "UPDATE build_traces SET last_accessed_at = 100 WHERE drv_path = ?1 AND output_name = 'out'",
      [mainDrv],
    );

    const doiRes = await callWorker(`/build-trace-v2/${mainDrv}/out.doi`);

    expect(doiRes.status).toBe(200);
    expect(doiRes.headers.get("content-type")).toContain("application/json");
    expect(doiRes.headers.get("cache-control")).toBe("public, max-age=3600");
    expect(doiRes.headers.get("x-firn-access")).toBeNull();

    const mainDoi = await verifySignedDoi(
      doiRes,
      keys.main_public_key,
      mainDrv,
      "out",
      mainStorePath,
    );

    expect(mainDoi.matchesKey).toBeTruthy();

    const touchedTrace = await d1Adapter(testEnv.DB).first<{
      last_accessed_at: number;
    }>(
      "SELECT last_accessed_at FROM build_traces WHERE drv_path = ?1 AND output_name = 'out'",
      [mainDrv],
    );

    expect(touchedTrace!.last_accessed_at).toBeGreaterThan(100);

    // Repeat fresh .doi hits must serve from caches.default without querying D1 and strip x-firn-access
    const originalDb = testEnv.DB;
    const throwingDb = {
      prepare() {
        throw new Error(
          "D1 should not be queried on build-trace edge cache hit",
        );
      },
      batch() {
        throw new Error(
          "D1 should not be queried on build-trace edge cache hit",
        );
      },
      withSession() {
        return throwingDb;
      },
    } as unknown as D1Database;
    testEnv.DB = throwingDb;
    try {
      const cachedDoi = await callWorker(
        `/build-trace-v2/${mainDrv}/out.doi?bust=1`,
      );

      expect(cachedDoi.status).toBe(200);
      expect(cachedDoi.headers.get("x-firn-access")).toBeNull();
      await expect(cachedDoi.text()).resolves.toBe(mainDoi.body);
    } finally {
      testEnv.DB = originalDb;
    }

    // Stale edge-cached .doi triggers throttled DB touch, keeps expiresAt intact, and strips x-firn-access
    const doiCacheKey = new Request(
      `https://cache.so1ve.dev/build-trace-v2/${mainDrv}/out.doi`,
    );
    const cachedDoiCopy = await caches.default.match(doiCacheKey);
    const cachedDoiMeta = cachedDoiCopy?.headers.get("x-firn-access");

    expect(cachedDoiMeta).toMatch(/^\d+:\d+:\d+$/);

    const [idStr, , expStr] = cachedDoiMeta!.split(":");
    const staleNow = unixNow();
    const backdatedAccess = staleNow - 600;
    await d1Adapter(testEnv.DB).run(
      "UPDATE build_traces SET last_accessed_at = ?1 WHERE id = ?2",
      [backdatedAccess, Number(idStr)],
    );
    await caches.default.put(
      doiCacheKey,
      new Response(await cachedDoiCopy!.text(), {
        status: 200,
        headers: {
          "Content-Type": "application/json",
          "Cache-Control": "public, max-age=3600",
          "Age": "1200",
          "x-firn-access": `${idStr}:${backdatedAccess}:${expStr}`,
        },
      }),
    );

    const staleDoiHit = await callWorker(
      `/build-trace-v2/${mainDrv}/out.doi`,
      undefined,
      { ...testEnv, TOUCH_THROTTLE_SECONDS: "60" },
    );

    expect(staleDoiHit.status).toBe(200);
    expect(staleDoiHit.headers.get("x-firn-access")).toBeNull();

    const refreshedTrace = await d1Adapter(testEnv.DB).first<{
      last_accessed_at: number;
    }>("SELECT last_accessed_at FROM build_traces WHERE id = ?1", [
      Number(idStr),
    ]);

    expect(refreshedTrace!.last_accessed_at).toBeGreaterThanOrEqual(staleNow);

    const refreshedDoiCopy = await caches.default.match(doiCacheKey);
    const refreshedMeta = refreshedDoiCopy?.headers.get("x-firn-access");

    expect(refreshedMeta).toMatch(/^\d+:\d+:\d+$/);

    const [refId, refTs, refExp] = refreshedMeta!.split(":");

    expect(refId).toBe(idStr);
    expect(Number(refTs)).toBeGreaterThanOrEqual(staleNow);
    expect(refExp).toBe(expStr);
    expect(Number(refreshedDoiCopy?.headers.get("Age") ?? "0")).toBeLessThan(
      60,
    );

    const refreshedMaxAge = /^public, max-age=(\d+)$/.exec(
      refreshedDoiCopy?.headers.get("Cache-Control") ?? "",
    );

    expect(Number(refreshedMaxAge?.[1])).toBeGreaterThan(0);
    expect(Number(refreshedMaxAge?.[1])).toBeLessThanOrEqual(
      Number(expStr) - staleNow,
    );

    // 404 misses return Cache-Control: no-store and are not cached in caches.default
    const missDoiRes = await callWorker(
      `/build-trace-v2/${throttledDrv}/out.doi`,
    );

    expect(missDoiRes.status).toBe(404);
    expect(missDoiRes.headers.get("cache-control")).toBe("no-store");

    const throttledCommit = await postUploadJson(
      "/api/v1/uploads/commit",
      mainJwt,
      {
        entries: [],
        build_traces: [
          {
            drv_path: throttledDrv,
            output_name: "out",
            out_path: mainStorePath,
          },
        ],
      } satisfies CommitRequest,
    );

    expect(throttledCommit.status).toBe(200);

    const recentTs = unixNow() - 5;
    await d1Adapter(testEnv.DB).run(
      "UPDATE build_traces SET last_accessed_at = ?1 WHERE drv_path = ?2 AND output_name = 'out'",
      [recentTs, throttledDrv],
    );

    const withinThrottleRes = await callWorker(
      `/build-trace-v2/${throttledDrv}/out.doi`,
      undefined,
      { ...testEnv, TOUCH_THROTTLE_SECONDS: "60" },
    );

    expect(withinThrottleRes.status).toBe(200);

    const untouchedTrace = await d1Adapter(testEnv.DB).first<{
      last_accessed_at: number;
    }>(
      "SELECT last_accessed_at FROM build_traces WHERE drv_path = ?1 AND output_name = 'out'",
      [throttledDrv],
    );

    expect(untouchedTrace?.last_accessed_at).toBe(recentTs);

    // PR overlay falls back to main while PR-only build traces sign with pr_public_key
    const fallbackPrRes = await callWorker(
      `/pr/so1ve/latchshot/77/build-trace-v2/${mainDrv}/out.doi`,
    );

    expect(fallbackPrRes.status).toBe(200);
    expect(fallbackPrRes.headers.get("cache-control")).toBe(
      "public, max-age=300",
    );
    expect(fallbackPrRes.headers.get("x-firn-access")).toBeNull();
    await expect(
      verifySignedDoi(
        fallbackPrRes,
        keys.main_public_key,
        mainDrv,
        "out",
        mainStorePath,
      ),
    ).resolves.toMatchObject({ matchesKey: true });

    const prCommitRes = await postUploadJson("/api/v1/uploads/commit", prJwt, {
      entries: [],
      build_traces: [
        { drv_path: prDrv, output_name: "out", out_path: prStorePath },
      ],
    } satisfies CommitRequest);

    expect(prCommitRes.status).toBe(200);
    expect((await callWorker(`/build-trace-v2/${prDrv}/out.doi`)).status).toBe(
      404,
    );

    const prOnlyRes = await callWorker(
      `/pr/so1ve/latchshot/77/build-trace-v2/${prDrv}/out.doi`,
    );

    expect(prOnlyRes.status).toBe(200);
    expect(prOnlyRes.headers.get("cache-control")).toBe("public, max-age=300");
    expect(prOnlyRes.headers.get("x-firn-access")).toBeNull();

    const prOnlyCheck = await verifySignedDoi(
      prOnlyRes,
      keys.pr_public_key,
      prDrv,
      "out",
      prStorePath,
    );

    expect(prOnlyCheck.matchesKey).toBeTruthy();

    const parsedPrDoi = JSON.parse(prOnlyCheck.body) as {
      signatures: { keyName: string; sig: string }[];
    };

    await expect(
      verifySignature(
        keys.main_public_key,
        buildTraceFingerprint(prDrv, "out", prStorePath),
        `${parsedPrDoi.signatures[0].keyName}:${parsedPrDoi.signatures[0].sig}`,
      ),
    ).resolves.toBeFalsy();

    const status = await (
      await callAdmin("/api/v1/admin/status")
    ).json<AdminStatusResponse>();

    expect(status.main_build_traces).toBe(2);
    expect(status.pr_build_traces).toBe(1);

    const overview = await (
      await callWorker("/api/v1/public/overview")
    ).json<{ summary_html: string }>();

    expect(overview.summary_html).toMatch(/<strong>3<\/strong>\s+traces/);
  });

  it("supports Early Cutoff metadata-only commits with zero GHCR calls and cleans build traces in GC", async () => {
    const keys = await (
      await callWorker("/api/v1/public-keys")
    ).json<PublicKeysResponse>();
    const mainJwt = await issueOidcJwt({});
    const outHash = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const outPath = `/nix/store/${outHash}-early-cutoff`;
    const initialDrv = `${"1".repeat(32)}-early-cutoff.drv`;
    const cutoffDrv = `${"2".repeat(32)}-early-cutoff-rebuilt.drv`;

    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      outPath,
      "early-cutoff-nar",
    );

    const planRes = await postUploadJson("/api/v1/uploads/plan", mainJwt, {
      store_paths: [outPath],
      build_traces: [
        { drv_path: initialDrv, output_name: "out" },
        { drv_path: cutoffDrv, output_name: "out" },
      ],
    } satisfies PlanRequest);

    expect(planRes.status).toBe(200);

    const plan = await planRes.json<PlanResponse>();

    expect(plan.missing).toEqual([]);
    expect(plan.missing_build_traces).toEqual([
      { drv_path: initialDrv, output_name: "out" },
      { drv_path: cutoffDrv, output_name: "out" },
    ]);

    const baseFetch = createMockFetch(rsa.jwk, store);
    const ghcrHost = new URL(testEnv.GHCR_REGISTRY_URL!).hostname;
    const githubApiHost = new URL(testEnv.GITHUB_API_URL!).hostname;
    let ghcrOrGitHubCalls = 0;
    vi.stubGlobal(
      "fetch",
      async (input: RequestInfo | URL, init?: RequestInit) => {
        const url = new URL(new Request(input, init).url);
        if (url.hostname === ghcrHost || url.hostname === githubApiHost) {
          ghcrOrGitHubCalls += 1;
        }

        return baseFetch(input, init);
      },
    );

    const commitRes = await postUploadJson("/api/v1/uploads/commit", mainJwt, {
      entries: [],
      build_traces: [
        { drv_path: cutoffDrv, output_name: "out", out_path: outPath },
      ],
    } satisfies CommitRequest);

    expect(commitRes.status).toBe(200);
    await expect(commitRes.json<CommitResponse>()).resolves.toEqual({
      owner: "so1ve",
      scope: "main",
      committed: 0,
      committed_build_traces: 1,
    });
    expect(ghcrOrGitHubCalls).toBe(0);

    const doiRes = await callWorker(`/build-trace-v2/${cutoffDrv}/out.doi`);

    expect(doiRes.status).toBe(200);
    await expect(
      verifySignedDoi(doiRes, keys.main_public_key, cutoffDrv, "out", outPath),
    ).resolves.toMatchObject({ matchesKey: true });

    // Seed an expired PR trace and a doubly-stale build-only main trace to verify GC trace reporting
    const prJwt = await issueOidcJwt({
      ref: "refs/pull/78/merge",
      event_name: "pull_request",
    });
    const prDrv = `${"4".repeat(32)}-pr-expired.drv`;
    const staleMainDrv = `${"5".repeat(32)}-stale-build-only.drv`;
    const staleBuildOnlyPath = `/nix/store/${"c".repeat(32)}-build-only`;

    await postUploadJson("/api/v1/uploads/commit", prJwt, {
      entries: [],
      build_traces: [
        { drv_path: prDrv, output_name: "out", out_path: outPath },
      ],
    } satisfies CommitRequest);
    await postUploadJson("/api/v1/uploads/commit", mainJwt, {
      entries: [],
      build_traces: [
        {
          drv_path: staleMainDrv,
          output_name: "out",
          out_path: staleBuildOnlyPath,
        },
      ],
    } satisfies CommitRequest);

    // Warm edge cache for both traces before GC evicts them
    expect(
      (
        await callWorker(
          `/pr/so1ve/latchshot/78/build-trace-v2/${prDrv}/out.doi`,
        )
      ).status,
    ).toBe(200);
    expect(
      (await callWorker(`/build-trace-v2/${staleMainDrv}/out.doi`)).status,
    ).toBe(200);

    await d1Adapter(testEnv.DB).run(
      "UPDATE pr_scopes SET updated_at = 100 WHERE pr_number = 78",
    );
    await d1Adapter(testEnv.DB).run(
      "UPDATE build_traces SET last_accessed_at = 100 WHERE drv_path IN (?1, ?2)",
      [cutoffDrv, staleMainDrv],
    );

    const gcRes = await callAdmin("/api/v1/admin/gc", "POST");

    expect(gcRes.status).toBe(200);

    const report = await gcRes.json<GcReport>();

    expect(report.pr_build_traces_removed).toBe(1);
    expect(report.main_build_traces_removed).toBe(1);
    expect(
      (
        await callWorker(
          `/pr/so1ve/latchshot/78/build-trace-v2/${prDrv}/out.doi`,
        )
      ).status,
    ).toBe(404);
    expect(
      (await callWorker(`/build-trace-v2/${staleMainDrv}/out.doi`)).status,
    ).toBe(404);
    expect(
      (await callWorker(`/build-trace-v2/${cutoffDrv}/out.doi`)).status,
    ).toBe(200);
  });

  it("invalidates edge-cached .doi entries on overwrite, PR delete, path delete, and GC, and skips PR TTL and main LRU when disabled", async () => {
    const db = d1Adapter(testEnv.DB);
    const mainJwt = await issueOidcJwt({});
    const hashA = "11111111111111111111111111111111";
    const pathA = `/nix/store/${hashA}-ca-ow-a`;
    const hashB = "22222222222222222222222222222222";
    const pathB = `/nix/store/${hashB}-ca-ow-b`;
    const overwriteDrv = `${"a".repeat(32)}-ow.drv`;
    const encodedOut = "out%3F1";
    const rawOut = "out?1";

    await uploadAndCommit(mainJwt, "so1ve/latchshot-cache", pathA, "ow-a");
    await uploadAndCommit(mainJwt, "so1ve/latchshot-cache", pathB, "ow-b");

    const deletedKeys: string[] = [];
    const origDelete = caches.default.delete.bind(caches.default);
    const deleteSpy = vi
      .spyOn(caches.default, "delete")
      .mockImplementation((req) => {
        deletedKeys.push(req instanceof Request ? req.url : String(req));

        return origDelete(req);
      });
    try {
      // 1. Overwrite invalidates canonical edge-cached .doi (with ? escaped as %3F)
      expect(
        (
          await postUploadJson("/api/v1/uploads/commit", mainJwt, {
            entries: [],
            build_traces: [
              { drv_path: overwriteDrv, output_name: rawOut, out_path: pathA },
            ],
          } satisfies CommitRequest)
        ).status,
      ).toBe(200);

      expect(deletedKeys).toEqual([]);

      const initialDoi = await callWorker(
        `/build-trace-v2/${overwriteDrv}/${encodedOut}.doi`,
      );

      expect(initialDoi.status).toBe(200);
      await expect(
        initialDoi.json<{ outPath: string }>(),
      ).resolves.toMatchObject({ outPath: `${hashA}-ca-ow-a` });

      expect(
        (
          await postUploadJson("/api/v1/uploads/commit", mainJwt, {
            entries: [],
            build_traces: [
              { drv_path: overwriteDrv, output_name: rawOut, out_path: pathB },
            ],
          } satisfies CommitRequest)
        ).status,
      ).toBe(200);

      expect(deletedKeys).toEqual([
        `https://cache.so1ve.dev/build-trace-v2/${overwriteDrv}/${encodedOut}.doi`,
      ]);

      const overwrittenDoi = await callWorker(
        `/build-trace-v2/${overwriteDrv}/${encodedOut}.doi`,
      );

      expect(overwrittenDoi.status).toBe(200);
      await expect(
        overwrittenDoi.json<{ outPath: string }>(),
      ).resolves.toMatchObject({ outPath: `${hashB}-ca-ow-b` });

      // 2. Path delete returns path-only removed count and invalidates .doi
      deletedKeys.length = 0;
      const delPathRes = await callAdmin(
        `/api/v1/admin/paths?hash=${hashB}`,
        "DELETE",
      );

      expect(delPathRes.status).toBe(200);
      await expect(delPathRes.json()).resolves.toEqual({ removed: 1 });
      expect(deletedKeys).toContain(
        `https://cache.so1ve.dev/build-trace-v2/${overwriteDrv}/${encodedOut}.doi`,
      );
      expect(
        (await callWorker(`/build-trace-v2/${overwriteDrv}/${encodedOut}.doi`))
          .status,
      ).toBe(404);

      const buildOnlyDrv = `${"b".repeat(32)}-bo.drv`;
      const buildOnlyPath = `/nix/store/${"3".repeat(32)}-build-only-del`;
      await postUploadJson("/api/v1/uploads/commit", mainJwt, {
        entries: [],
        build_traces: [
          {
            drv_path: buildOnlyDrv,
            output_name: "out",
            out_path: buildOnlyPath,
          },
        ],
      } satisfies CommitRequest);

      expect(
        (await callWorker(`/build-trace-v2/${buildOnlyDrv}/out.doi`)).status,
      ).toBe(200);

      deletedKeys.length = 0;
      const delBuildOnlyRes = await callAdmin(
        "/api/v1/admin/paths?q=build-only-del",
        "DELETE",
      );

      expect(delBuildOnlyRes.status).toBe(200);
      await expect(delBuildOnlyRes.json()).resolves.toEqual({ removed: 0 });
      expect(deletedKeys).toEqual([
        `https://cache.so1ve.dev/build-trace-v2/${buildOnlyDrv}/out.doi`,
      ]);
      expect(
        (await callWorker(`/build-trace-v2/${buildOnlyDrv}/out.doi`)).status,
      ).toBe(404);

      // 3. PR webhook close and admin PR delete invalidate PR .doi while keeping path-only removed count
      const pr81Jwt = await issueOidcJwt({
        ref: "refs/pull/81/merge",
        event_name: "pull_request",
      });
      const pr81Hash = "44444444444444444444444444444444";
      const pr81Path = `/nix/store/${pr81Hash}-pr81`;
      const pr81Drv = `${"c".repeat(32)}-pr81.drv`;
      await uploadAndCommit(pr81Jwt, "so1ve/latchshot-cache", pr81Path, "pr81");
      await postUploadJson("/api/v1/uploads/commit", pr81Jwt, {
        entries: [],
        build_traces: [
          { drv_path: pr81Drv, output_name: "out", out_path: pr81Path },
        ],
      } satisfies CommitRequest);

      expect(
        (
          await callWorker(
            `/pr/so1ve/latchshot/81/build-trace-v2/${pr81Drv}/out.doi`,
          )
        ).status,
      ).toBe(200);

      deletedKeys.length = 0;
      const whBody = JSON.stringify({
        action: "closed",
        repository: { name: "latchshot", owner: { id: 58_381_667 } },
        pull_request: { number: 81 },
      });
      const whRes = await callWorker(
        new Request("https://alt.cache.local/api/v1/webhooks/github", {
          method: "POST",
          headers: {
            "X-GitHub-Event": "pull_request",
            "X-Hub-Signature-256": await signWebhook("whsec_test", whBody),
          },
          body: whBody,
        }),
      );

      expect(whRes.status).toBe(204);
      expect(deletedKeys).toContain(
        `https://cache.so1ve.dev/pr/so1ve/latchshot/81/build-trace-v2/${pr81Drv}/out.doi`,
      );
      expect(
        (
          await callWorker(
            `/pr/so1ve/latchshot/81/build-trace-v2/${pr81Drv}/out.doi`,
          )
        ).status,
      ).toBe(404);

      const pr82Jwt = await issueOidcJwt({
        ref: "refs/pull/82/merge",
        event_name: "pull_request",
      });
      const pr82Hash = "55555555555555555555555555555555";
      const pr82Path = `/nix/store/${pr82Hash}-pr82`;
      const pr82Drv = `${"d".repeat(32)}-pr82.drv`;
      await uploadAndCommit(pr82Jwt, "so1ve/latchshot-cache", pr82Path, "pr82");
      await postUploadJson("/api/v1/uploads/commit", pr82Jwt, {
        entries: [],
        build_traces: [
          { drv_path: pr82Drv, output_name: "out", out_path: pr82Path },
        ],
      } satisfies CommitRequest);

      expect(
        (
          await callWorker(
            `/pr/so1ve/latchshot/82/build-trace-v2/${pr82Drv}/out.doi`,
          )
        ).status,
      ).toBe(200);

      deletedKeys.length = 0;
      const delPrRes = await callAdmin(
        "/api/v1/admin/prs/so1ve/latchshot/82",
        "DELETE",
      );

      expect(delPrRes.status).toBe(200);
      await expect(delPrRes.json()).resolves.toEqual({
        owner: "so1ve",
        repo: "latchshot",
        pr_number: 82,
        removed: 1,
      });
      expect(deletedKeys).toContain(
        `https://cache.so1ve.dev/pr/so1ve/latchshot/82/build-trace-v2/${pr82Drv}/out.doi`,
      );
      expect(
        (
          await callWorker(
            `/pr/so1ve/latchshot/82/build-trace-v2/${pr82Drv}/out.doi`,
          )
        ).status,
      ).toBe(404);
    } finally {
      deleteSpy.mockRestore();
    }

    // 4. prTtlDays <= 0 and mainLruDays <= 0 skip PR TTL and main LRU eviction
    const skipPrJwt = await issueOidcJwt({
      ref: "refs/pull/83/merge",
      event_name: "pull_request",
    });
    const skipPrHash = "77777777777777777777777777777777";
    const skipPrPath = `/nix/store/${skipPrHash}-skip-pr`;
    const skipPrDrv = `${"9".repeat(32)}-skip-pr.drv`;
    const staleMainStoreHash = "88888888888888888888888888888888";
    const staleMainStorePath = `/nix/store/${staleMainStoreHash}-skip-main-path`;
    const staleMainDrv = `${"f".repeat(32)}-skip-lru.drv`;
    const staleMainPath = `/nix/store/${"6".repeat(32)}-skip-lru`;

    await uploadAndCommit(
      skipPrJwt,
      "so1ve/latchshot-cache",
      skipPrPath,
      "skip-pr",
    );

    expect(
      (
        await postUploadJson("/api/v1/uploads/commit", skipPrJwt, {
          entries: [],
          build_traces: [
            { drv_path: skipPrDrv, output_name: "out", out_path: skipPrPath },
          ],
        } satisfies CommitRequest)
      ).status,
    ).toBe(200);

    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      staleMainStorePath,
      "skip-main-path",
    );

    expect(
      (
        await postUploadJson("/api/v1/uploads/commit", mainJwt, {
          entries: [],
          build_traces: [
            {
              drv_path: staleMainDrv,
              output_name: "out",
              out_path: staleMainPath,
            },
          ],
        } satisfies CommitRequest)
      ).status,
    ).toBe(200);

    await db.run("UPDATE pr_scopes SET updated_at = 100 WHERE pr_number = 83");
    await db.run(
      "UPDATE store_paths SET last_accessed_at = 100 WHERE store_hash = ?1",
      [staleMainStoreHash],
    );
    await db.run(
      "UPDATE build_traces SET last_accessed_at = 100 WHERE drv_path = ?1",
      [staleMainDrv],
    );

    const loaded = await loadConfig(testEnv);
    const skipReport = await runGc(
      db,
      { ...loaded, gc: { ...loaded.gc, prTtlDays: 0, mainLruDays: 0 } },
      false,
    );

    expect(skipReport.pr_paths_removed).toBe(0);
    expect(skipReport.pr_build_traces_removed).toBe(0);
    expect(skipReport.main_paths_removed).toBe(0);
    expect(skipReport.main_build_traces_removed).toBe(0);
    expect(
      (await callWorker(`/pr/so1ve/latchshot/83/${skipPrHash}.narinfo`)).status,
    ).toBe(200);
    expect(
      (
        await callWorker(
          `/pr/so1ve/latchshot/83/build-trace-v2/${skipPrDrv}/out.doi`,
        )
      ).status,
    ).toBe(200);
    expect((await callWorker(`/${staleMainStoreHash}.narinfo`)).status).toBe(
      200,
    );
    expect(
      (await callWorker(`/build-trace-v2/${staleMainDrv}/out.doi`)).status,
    ).toBe(200);
  });

  it("shadows main build traces in PR overlays, validates malformed inputs, escapes '?' in drvPath, and purges dangling main traces on GC", async () => {
    const keys = await (
      await callWorker("/api/v1/public-keys")
    ).json<{
      main_public_key: string;
      pr_public_key: string;
    }>();
    const mainJwt = await issueOidcJwt({
      ref: "refs/heads/main",
      event_name: "push",
    });
    const prJwt = await issueOidcJwt({
      ref: "refs/pull/88/merge",
      event_name: "pull_request",
    });

    // Legacy client omitting build_traces receives responses without build_trace fields
    const legacyHash = "1".repeat(32);
    const legacyPlan = await postUploadJson("/api/v1/uploads/plan", mainJwt, {
      store_paths: [`/nix/store/${legacyHash}-legacy`],
    } satisfies PlanRequest);

    expect(legacyPlan.status).toBe(200);
    await expect(legacyPlan.json<PlanResponse>()).resolves.not.toHaveProperty(
      "missing_build_traces",
    );

    const legacyCommit = await postUploadJson(
      "/api/v1/uploads/commit",
      mainJwt,
      { entries: [] } satisfies CommitRequest,
    );

    expect(legacyCommit.status).toBe(200);
    await expect(
      legacyCommit.json<CommitResponse>(),
    ).resolves.not.toHaveProperty("committed_build_traces");

    // Malformed build_traces and ca values return 400
    expect(
      (
        await postUploadJson("/api/v1/uploads/plan", mainJwt, {
          store_paths: [],
          build_traces: [{ drv_path: "not-a-drv", output_name: "out" }],
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await postUploadJson("/api/v1/uploads/commit", mainJwt, {
          entries: [],
          build_traces: "bad",
        })
      ).status,
    ).toBe(400);
    expect(
      (
        await postUploadJson("/api/v1/uploads/commit", mainJwt, {
          entries: [
            {
              store_path: `/nix/store/${legacyHash}-bad-ca`,
              nar_hash:
                "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73",
              nar_size: 1,
              file_hash:
                "sha256:0mdqa9w1p6cmli6976v4wi0sw9r4p5prkj7lzfd1877wk11c9c73",
              file_size: 1,
              manifest_digest: `sha256:${"a".repeat(64)}`,
              blob_digest: "b".repeat(64),
              ca: "floating:sha256:invalid",
              references: [],
            },
          ],
        })
      ).status,
    ).toBe(400);

    // PR overlay shadows main build trace for the same (drvPath, outputName) without mutating main
    const sharedDrv = `${"2".repeat(32)}-shadow?drv.drv`;
    const mainOutHash = "3".repeat(32);
    const mainOut = `/nix/store/${mainOutHash}-main-out`;
    const prOut = `/nix/store/${"4".repeat(32)}-pr-out`;
    await uploadAndCommit(
      mainJwt,
      "so1ve/latchshot-cache",
      mainOut,
      "main-shadow-nar",
    );

    expect(
      (
        await postUploadJson("/api/v1/uploads/commit", mainJwt, {
          entries: [],
          build_traces: [
            { drv_path: sharedDrv, output_name: "out", out_path: mainOut },
          ],
        } satisfies CommitRequest)
      ).status,
    ).toBe(200);
    expect(
      (
        await postUploadJson("/api/v1/uploads/commit", prJwt, {
          entries: [],
          build_traces: [
            { drv_path: sharedDrv, output_name: "out", out_path: prOut },
          ],
        } satisfies CommitRequest)
      ).status,
    ).toBe(200);

    const encodedDrv = sharedDrv.replaceAll("?", "%3F");
    const mainDoi = await callWorker(`/build-trace-v2/${encodedDrv}/out.doi`);
    const prDoi = await callWorker(
      `/pr/so1ve/latchshot/88/build-trace-v2/${encodedDrv}/out.doi`,
    );

    expect(mainDoi.status).toBe(200);
    expect(prDoi.status).toBe(200);
    await expect(
      verifySignedDoi(mainDoi, keys.main_public_key, sharedDrv, "out", mainOut),
    ).resolves.toMatchObject({ matchesKey: true });
    await expect(
      verifySignedDoi(prDoi, keys.pr_public_key, sharedDrv, "out", prOut),
    ).resolves.toMatchObject({ matchesKey: true });

    // When main LRU evicts mainOut, its recently-accessed main build trace is also purged so no dangling .doi remains
    const db = d1Adapter(env.DB!);
    await db.run(
      "UPDATE store_paths SET last_accessed_at = 100 WHERE scope = 'main' AND store_hash = ?1",
      [mainOutHash],
    );
    const gcRes = await callWorker("/api/v1/admin/gc", {
      method: "POST",
      headers: { Authorization: "Bearer admin-secret-token" },
    });

    expect(gcRes.status).toBe(200);

    const gcReport = await gcRes.json<GcReport>();

    expect(gcReport.main_paths_removed).toBe(1);
    expect(gcReport.main_build_traces_removed).toBe(1);
    expect(
      (await callWorker(`/build-trace-v2/${encodedDrv}/out.doi`)).status,
    ).toBe(404);
    expect(
      (
        await callWorker(
          `/pr/so1ve/latchshot/88/build-trace-v2/${encodedDrv}/out.doi`,
        )
      ).status,
    ).toBe(200);
  });
});
