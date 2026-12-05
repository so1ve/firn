import type { CloseableFirnStore, FirnStore } from "../db.ts";
import { openSqlStore } from "../db.ts";

export function remoteStorageLabel(url: string): "postgres" | "mongodb" {
  switch (url.slice(0, url.indexOf(":")).toLowerCase()) {
    case "postgres":
    case "postgresql": {
      return "postgres";
    }
    case "mongodb":
    case "mongodb+srv": {
      return "mongodb";
    }
    default: {
      throw new Error(
        "DATABASE_URL must use postgres:, postgresql:, mongodb:, or mongodb+srv:",
      );
    }
  }
}

export async function openRemoteStore(
  url: string,
  maxConnections?: number,
): Promise<CloseableFirnStore> {
  // Load drivers only for deployments that use them
  if (remoteStorageLabel(url) === "postgres") {
    const { openPostgres } = await import("./postgres.ts");

    return openSqlStore(openPostgres(url, maxConnections));
  }
  const { openMongoStore } = await import("./mongo.ts");

  return openMongoStore(url, maxConnections);
}

export function createLazyRemoteStore(
  url: string,
  maxConnections?: number,
): {
  store: FirnStore;
  isOpen: () => boolean;
  close: () => Promise<void>;
} {
  // Validate the URL scheme up front even if the request never touches the DB.
  remoteStorageLabel(url);

  let opened: Promise<CloseableFirnStore> | null = null;
  function get(): Promise<CloseableFirnStore> {
    opened ??= openRemoteStore(url, maxConnections).catch((error: unknown) => {
      opened = null;

      throw error;
    });

    return opened;
  }

  const store = new Proxy({} as FirnStore, {
    get(_target, prop) {
      if (typeof prop !== "string" || prop === "then") {
        return undefined;
      }

      return async (...args: unknown[]) => {
        const target = await get();
        const method = Reflect.get(target, prop) as (
          ...callArgs: unknown[]
        ) => unknown;

        return Reflect.apply(method, target, args);
      };
    },
  });

  return {
    store,
    isOpen: () => opened !== null,
    async close() {
      if (!opened) {
        return;
      }
      const pending = opened;
      opened = null;
      const target = await pending.catch(() => null);
      await target?.close();
    },
  };
}
