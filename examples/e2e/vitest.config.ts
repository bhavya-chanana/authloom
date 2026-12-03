import { defineConfig } from "vitest/config";

export default defineConfig({
  test: {
    include: ["*.test.ts"],
    // Starting the stack builds the Next.js app, which takes a while.
    hookTimeout: 600_000,
    testTimeout: 60_000,
    fileParallelism: false,
  },
});
