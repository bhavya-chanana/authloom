import { defineConfig } from "tsup";

export default defineConfig({
  entry: {
    index: "src/index.ts",
    "adapters/memory/index": "src/adapters/memory/index.ts",
    "adapters/postgres/index": "src/adapters/postgres/index.ts",
    "adapters/mongodb/index": "src/adapters/mongodb/index.ts",
    "adapters/sqlite/index": "src/adapters/sqlite/index.ts",
    "express/index": "src/express/index.ts",
    "oauth/index": "src/oauth/index.ts",
    "next/index": "src/next/index.ts",
    "provider/index": "src/provider/index.ts",
    "resource/index": "src/resource/index.ts",
    "scim/index": "src/scim/index.ts",
  },
  format: ["esm", "cjs"],
  dts: true,
  sourcemap: true,
  clean: true,
  // Shared chunks in the CommonJS build too (ESM has them by default): otherwise every entry point gets its own copy of
  // AuthloomError, and authloom/next and authloom/express answer 500 to errors thrown by authloom.
  splitting: true,
  target: "node20",
  external: ["pg", "mongodb", "@simplewebauthn/server", "express", "@node-rs/argon2", "jose", "oauth4webapi"],
});
