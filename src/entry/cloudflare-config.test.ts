import { describe, expect, it } from "vitest";

import {
  LOCAL_D1_DATABASE_ID,
  buildFirnConfig,
} from "../../cloudflare.config.ts";

describe("cloudflare.config.ts", () => {
  it("builds default Firn Worker config", () => {
    const { worker } = buildFirnConfig({});

    expect(worker.name).toBe("firn");
    expect(worker.entrypoint).toBe("src/entry/cloudflare.ts");
    expect(worker.domains).toBeUndefined();
    expect(worker.triggers).toEqual([
      expect.objectContaining({ schedule: "*/30 * * * *" }),
    ]);
    expect(worker.env.DB).toEqual(expect.objectContaining({ name: "firn" }));
    expect(worker.env.PUBLIC_BASE_URL).toBeUndefined();
  });

  it("uses deterministic local D1 database ID in development mode", () => {
    const { worker } = buildFirnConfig(
      { FIRN_D1_DATABASE_ID: "prod-uuid" },
      "development",
    );

    expect(worker.env.DB).toEqual(
      expect.objectContaining({
        name: "firn",
        id: LOCAL_D1_DATABASE_ID,
      }),
    );
  });

  it("applies FIRN_* environment overrides and normalizes custom domains", () => {
    const { worker } = buildFirnConfig({
      FIRN_WORKER_NAME: "my-firn",
      FIRN_D1_DATABASE_NAME: "custom-firn-db",
      FIRN_D1_DATABASE_ID: "db-uuid-123",
      FIRN_CUSTOM_DOMAIN: "https://cache.example.com/, mirror.example.com/path",
      FIRN_OWNERS_JSON: '[{"name":"so1ve"}]',
      FIRN_GITHUB_APP_ID: "12345",
      FIRN_GC_PR_TTL_DAYS: "7",
      FIRN_GC_MAIN_LRU_DAYS: "30",
      FIRN_GC_MAX_SUBREQUESTS: "800",
      FIRN_GC_CRON: "0 0,12 * * *",
    });

    expect(worker.name).toBe("my-firn");
    expect(worker.domains).toEqual(["cache.example.com", "mirror.example.com"]);
    expect(worker.triggers).toEqual([
      expect.objectContaining({ schedule: "0 0,12 * * *" }),
    ]);
    expect(worker.env.DB).toEqual(
      expect.objectContaining({
        name: "custom-firn-db",
        id: "db-uuid-123",
      }),
    );
    expect(worker.env.PUBLIC_BASE_URL).toEqual(
      expect.objectContaining({ value: "https://cache.example.com" }),
    );
    expect(worker.env.OWNERS_JSON).toEqual(
      expect.objectContaining({ value: '[{"name":"so1ve"}]' }),
    );
    expect(worker.env.GITHUB_APP_ID).toEqual(
      expect.objectContaining({ value: "12345" }),
    );
    expect(worker.env.GC_PR_TTL_DAYS).toEqual(
      expect.objectContaining({ value: "7" }),
    );
    expect(worker.env.GC_MAIN_LRU_DAYS).toEqual(
      expect.objectContaining({ value: "30" }),
    );
    expect(worker.env.GC_MAX_SUBREQUESTS).toEqual(
      expect.objectContaining({ value: "800" }),
    );
  });

  it("prefers explicit FIRN_PUBLIC_BASE_URL over derived domain URL", () => {
    const { worker } = buildFirnConfig({
      FIRN_CUSTOM_DOMAIN: "cache.example.com",
      FIRN_PUBLIC_BASE_URL: "https://nix.example.com/",
    });

    expect(worker.env.PUBLIC_BASE_URL).toEqual(
      expect.objectContaining({ value: "https://nix.example.com" }),
    );
  });

  it("supports libSQL Worker config, credential/conflict rejection, and cache window vars", () => {
    const { worker: publicLibsql } = buildFirnConfig({
      FIRN_LIBSQL_URL: "libsql://firn-org.turso.io",
      FIRN_TOUCH_THROTTLE_SECONDS: "60",
      FIRN_MAIN_NARINFO_MAX_AGE: "600",
    });

    expect(publicLibsql.env.DB).toBeUndefined();
    expect(publicLibsql.env.LIBSQL_URL).toEqual(
      expect.objectContaining({ value: "libsql://firn-org.turso.io" }),
    );
    expect(publicLibsql.env.TOUCH_THROTTLE_SECONDS).toEqual(
      expect.objectContaining({ value: "60" }),
    );
    expect(publicLibsql.env.MAIN_NARINFO_MAX_AGE).toEqual(
      expect.objectContaining({ value: "600" }),
    );

    expect(() =>
      buildFirnConfig({
        FIRN_LIBSQL_URL: "libsql://firn-org.turso.io?authToken=secret",
      }),
    ).toThrow(/must not embed credentials/);
    expect(() =>
      buildFirnConfig({
        FIRN_LIBSQL_URL: "https://user:pass@sqld.example.com",
      }),
    ).toThrow(/HTTP Basic credentials/);
    expect(() =>
      buildFirnConfig({
        FIRN_LIBSQL_URL: "libsql://host:8080?tls=invalid",
      }),
    ).toThrow(/unsupported libsql tls parameter/);
    expect(() =>
      buildFirnConfig({
        FIRN_LIBSQL_URL: "libsql://firn-org.turso.io",
        FIRN_D1_DATABASE_ID: "db-uuid-123",
      }),
    ).toThrow(/not both/);

    const { worker: secretLibsql } = buildFirnConfig({
      LIBSQL_URL: "https://firn-org.turso.io?authToken=secret",
    });

    expect(secretLibsql.env.DB).toBeUndefined();
    expect(secretLibsql.env.LIBSQL_URL).toBeUndefined();

    // Explicit D1 config wins over an unrelated shell LIBSQL_URL
    const { worker: explicitD1 } = buildFirnConfig({
      FIRN_D1_DATABASE_ID: "db-uuid-123",
      LIBSQL_URL: "http://127.0.0.1:8080",
    });

    expect(explicitD1.env.DB).toEqual(
      expect.objectContaining({ id: "db-uuid-123" }),
    );
    expect(explicitD1.env.LIBSQL_URL).toBeUndefined();
  });
});
