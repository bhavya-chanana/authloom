import { defineConfig } from "vitest/config";

const path = (p: string): string => new URL(p, import.meta.url).pathname;

export default defineConfig({
  // The examples import the built package; tests run them against the source.
  // Packages only an example installs are stubbed: the tests never connect to Redis or an SMTP server.
  resolve: {
    alias: [
      { find: /^authloom$/, replacement: path("./src/index.ts") },
      { find: /^authloom\/(.+)$/, replacement: `${path("./src/")}$1/index.ts` },
      { find: /^(ioredis|nodemailer)$/, replacement: path("./test/examples/stub.ts") },
    ],
  },
  test: {
    include: ["test/**/*.test.ts"],
    testTimeout: 20000,
    hookTimeout: 30000,
    coverage: { include: ["src/**"], reporter: ["text", "html"] },
  },
});
