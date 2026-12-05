import type { CloseableFirnStore } from "../db.ts";
import { openSqlStore } from "./sql.ts";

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
): Promise<CloseableFirnStore> {
  // Load drivers only for deployments that use them
  if (remoteStorageLabel(url) === "postgres") {
    const { openPostgres } = await import("./postgres.ts");

    return openSqlStore(openPostgres(url));
  }
  const { openMongoStore } = await import("./mongo.ts");

  return openMongoStore(url);
}
