import { defineConfig } from "vitest/config";

export default defineConfig({
  // The examples import the built package; tests run them against the source.
  resolve: { alias: { authloom: new URL("./src/index.ts", import.meta.url).pathname } },
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 20000,
    hookTimeout: 30000,
    coverage: { include: ["src/**"], reporter: ["text", "html"] },
  },
});
