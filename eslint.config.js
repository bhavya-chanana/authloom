import js from "@eslint/js";
import tseslint from "typescript-eslint";
import { builtinModules } from "node:module";

export default tseslint.config(
  { ignores: ["dist", "coverage", "node_modules"] },
  js.configs.recommended,
  ...tseslint.configs.recommended,
  {
    rules: {
      "@typescript-eslint/no-unused-vars": ["error", { argsIgnorePattern: "^_", varsIgnorePattern: "^_" }],
    },
  },
  {
    // The resource server must stay edge-safe: jose only, no Node built-ins.
    files: ["src/resource/**/*.ts"],
    rules: {
      "no-restricted-imports": ["error", { patterns: [{ group: ["node:*", ...builtinModules], message: "src/resource must not import Node built-ins (edge-safe)." }] }],
    },
  },
);
