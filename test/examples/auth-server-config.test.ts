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
    expect(loadConfig({ ...keys, JWT_ALG: "ES384" }).jwtAlg).toBe("ES384");
    expect(loadConfig({ ...keys, JWT_ALG: "ML-DSA-65" }).jwtAlg).toBe("ML-DSA-65");
    expect(() => loadConfig({ ...keys, JWT_ALG: "none" })).toThrow(/JWT_ALG/);
  });

  it("CHECK_REVOCATION is on unless 0, REVOKE_ON_SIGN_OUT off unless 1", () => {
    const flags = (env: Record<string, string>) => {
      const c = loadConfig({ DATABASE: "memory", ...env });
      return [c.checkRevocation, c.revokeOnSignOut];
    };
    expect(flags({})).toEqual([true, false]);
    expect(flags({ CHECK_REVOCATION: "", REVOKE_ON_SIGN_OUT: "" })).toEqual([true, false]);
    expect(flags({ CHECK_REVOCATION: "0", REVOKE_ON_SIGN_OUT: "0" })).toEqual([false, false]);
    expect(flags({ CHECK_REVOCATION: "1" })).toEqual([true, false]);
    expect(flags({ REVOKE_ON_SIGN_OUT: "1" })).toEqual([true, true]);
    expect(() => flags({ CHECK_REVOCATION: "true" })).toThrow(/CHECK_REVOCATION must be 1 or 0/);
    expect(() => flags({ REVOKE_ON_SIGN_OUT: "yes" })).toThrow(/REVOKE_ON_SIGN_OUT must be 1 or 0/);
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
