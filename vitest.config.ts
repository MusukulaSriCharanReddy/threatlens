import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["tests/**/*.test.ts"],
    environment: "node",
    testTimeout: 15_000,
    coverage: {
      provider: "v8",
      reporter: ["text-summary", "text", "html"],
      // Core and server hold the analysis logic; UI packages are covered by their DOM tests and the e2e suite.
      include: ["packages/core/src/**", "packages/server/src/**"],
      exclude: ["packages/server/src/index.ts", "packages/server/src/version.ts"],
      thresholds: { lines: 85, functions: 85, branches: 75, statements: 85 }
    }
  }
});
