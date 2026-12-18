import { describe, expect, it } from "vitest";
import { assertSeedAllowed, loadConfig } from "../../examples/auth-server/src/config.js";

const prod = {
  NODE_ENV: "production",
  AUTHLOOM_SECRET: "x".repeat(40),
  AUTHLOOM_PRIVATE_KEY: "pem",
  MAIL_FROM: "A <a@example.com>",
  SMTP_URL: "smtp://u:p@smtp.example.com:587",
};

describe("auth-server config", () => {
  it("requires an https issuer in production", () => {
    expect(() => loadConfig({ ...prod, ISSUER: "http://auth.example.com" })).toThrow(/https/);
    expect(loadConfig({ ...prod, ISSUER: "https://auth.example.com" }).issuer).toBe("https://auth.example.com");
  });

  it("allows an http issuer outside production", () => {
    expect(loadConfig({ DATABASE: "memory", ISSUER: "http://localhost:4000" }).issuer).toBe("http://localhost:4000");
  });

  it("passes JWT_ALG through and rejects unknown values", () => {
    // Keys are given, so nothing is generated (ML-DSA key generation needs Node 24.7+).
    const keys = { DATABASE: "memory", AUTHLOOM_SECRET: "x".repeat(40), AUTHLOOM_PRIVATE_KEY: "pem" };
    expect(loadConfig(keys).jwtAlg).toBe("ES256");
    expect(loadConfig({ ...keys, JWT_ALG: "ML-DSA-65" }).jwtAlg).toBe("ML-DSA-65");
    expect(() => loadConfig({ ...keys, JWT_ALG: "none" })).toThrow(/JWT_ALG/);
  });
});

describe("seed guard", () => {
  it("refuses production and a configured Postgres unless SEED_DEMO=1", () => {
    expect(() => assertSeedAllowed({ NODE_ENV: "production", SEED_DEMO: "1" })).toThrow(/production/);
    expect(() => assertSeedAllowed({ DATABASE_URL: "postgres://x" })).toThrow(/SEED_DEMO/);
    expect(() => assertSeedAllowed({ DATABASE_URL: "postgres://x", SEED_DEMO: "1" })).not.toThrow();
    expect(() => assertSeedAllowed({})).not.toThrow();
  });
});
