import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    environment: "node",
    include: [
      "src/server/portable.test.ts",
      "src/server/store.test.ts",
      "scripts/deploy-worker.test.ts",
    ],
  },
});
