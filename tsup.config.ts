import { defineConfig } from "tsup";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    "adapters/memory/index": "src/adapters/memory/index.ts",
    "adapters/postgres/index": "src/adapters/postgres/index.ts",
    "express/index": "src/express/index.ts",
    "oauth/index": "src/oauth/index.ts",
  },
  format: ["esm", "cjs"],
  dts: true,
  sourcemap: true,
  clean: true,
  target: "node20",
  external: ["pg", "express", "@node-rs/argon2", "jose", "oauth4webapi"],
});
