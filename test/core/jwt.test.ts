import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { decodeProtectedHeader } from "jose";
import { createJwtService, generateKeyPairPem } from "../../src/core/jwt.js";

const clock = (start = 1_700_000_000_000) => {
  let t = start;
  return { now: () => new Date(t), advance: (s: number) => (t += s * 1000) };
};
const base = { issuer: "https://auth.test", audience: "api" };

const rsaPem = () => generateKeyPairSync("rsa", { modulusLength: 2048, privateKeyEncoding: { type: "pkcs8", format: "pem" }, publicKeyEncoding: { type: "spki", format: "pem" } }).privateKey;
const mlSupported = (() => {
  try {
    generateKeyPairSync("ml-dsa-44" as "x448");
    return true;
  } catch {
    return false;
  }
})();

describe.each(["ES256", "ES384", "EdDSA"] as const)("jwt %s", (alg) => {
  const { privateKeyPem } = generateKeyPairPem(alg);
  it("signs, verifies and exposes JWKS", async () => {
    const c = clock();
    const svc = await createJwtService({ ...base, alg, privateKeyPem }, c.now);
    const { token, expiresIn } = await svc.sign("user1", { role: "admin", sub: "evil", exp: 1 });
    expect(expiresIn).toBe(900);
    const header = decodeProtectedHeader(token);
    expect(header.alg).toBe(alg);
    const claims = await svc.verify(token);
    expect(claims).toMatchObject({ sub: "user1", iss: base.issuer, aud: "api", role: "admin" });
    expect(claims.jti).toBeTruthy();
    const jwks = await svc.getJwks();
    expect(jwks.keys).toHaveLength(1);
    expect(jwks.keys[0]).toMatchObject({ kid: header.kid, alg, use: "sig" });
    expect(jwks.keys[0]).not.toHaveProperty("d");
  });
  it("expires via injected clock", async () => {
    const c = clock();
    const svc = await createJwtService({ ...base, alg, privateKeyPem, accessTokenTtlSeconds: 60 }, c.now);
    const { token } = await svc.sign("u");
    c.advance(60 + 31);
    await expect(svc.verify(token)).rejects.toMatchObject({ code: "TOKEN_EXPIRED" });
  });
});

describe("jwt misc", () => {
  const { privateKeyPem } = generateKeyPairPem("ES256");
  it("wrong audience, tampering and cross-key tokens are INVALID_TOKEN", async () => {
    const c = clock();
    const svc = await createJwtService({ ...base, privateKeyPem }, c.now);
    const { token } = await svc.sign("u");
    await expect(svc.verify(token, { audience: "other" })).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    await expect(svc.verify(token, { audience: ["x", "api"] })).resolves.toBeTruthy();
    const parts = token.split(".");
    const tampered = `${parts[0]}.${Buffer.from(JSON.stringify({ sub: "admin" })).toString("base64url")}.${parts[2]}`;
    await expect(svc.verify(tampered)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    await expect(svc.verify("not.a.jwt")).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    const other = await createJwtService({ ...base, privateKeyPem: generateKeyPairPem("ES256").privateKeyPem }, c.now);
    await expect(other.verify(token)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
  });

  it("never accepts an ID-token-shaped token as an access token", async () => {
    const svc = await createJwtService({ ...base, privateKeyPem: generateKeyPairPem("ES256").privateKeyPem }, clock().now);
    const mk = (claims: Record<string, unknown>) => svc.signJwt(claims, { ...base, expiresInSeconds: 600, subject: "u" });
    for (const claims of [{ azp: "client" }, { nonce: "n" }, { at_hash: "h" }]) {
      await expect(svc.verify(await mk(claims))).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    }
    await expect(svc.verify(await mk({ scope: "x" }))).resolves.toMatchObject({ sub: "u" });
    // issueTokens extraClaims cannot smuggle these claims into a first-party token either
    const { token } = await svc.sign("u", { azp: "client", nonce: "n", at_hash: "h", role: "r" });
    await expect(svc.verify(token)).resolves.toMatchObject({ sub: "u", role: "r" });
  });
  it("rejects provider access tokens (typ at+jwt or client_id) but not first-party ones", async () => {
    const svc = await createJwtService({ ...base, privateKeyPem: generateKeyPairPem("ES256").privateKeyPem }, clock().now);
    const o = { ...base, expiresInSeconds: 600, subject: "u1" };
    await expect(svc.verify(await svc.signJwt({}, { ...o, typ: "at+jwt" }))).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    await expect(svc.verify(await svc.signJwt({ client_id: "c" }, o))).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    const { token } = await svc.sign("u1", { client_id: "x" });
    const claims = await svc.verify(token);
    expect(claims).not.toHaveProperty("client_id");
  });
  it("custom kid", async () => {
    const svc = await createJwtService({ ...base, privateKeyPem, kid: "my-key" }, () => new Date());
    expect((await svc.getJwks()).keys[0]).toMatchObject({ kid: "my-key" });
  });
  it("HS256 works, rejects short secrets, has empty JWKS", async () => {
    const svc = await createJwtService({ ...base, alg: "HS256", secret: "x".repeat(32) }, () => new Date());
    const { token } = await svc.sign("u");
    expect(decodeProtectedHeader(token)).toMatchObject({ alg: "HS256", kid: "hs256" });
    expect((await svc.verify(token)).sub).toBe("u");
    expect((await svc.getJwks()).keys).toEqual([]);
    await expect(createJwtService({ ...base, alg: "HS256", secret: "short" }, () => new Date())).rejects.toMatchObject({
      code: "CONFIG_ERROR",
    });
    await expect(createJwtService({ ...base, alg: "HS256" }, () => new Date())).rejects.toMatchObject({ code: "CONFIG_ERROR" });
  });
  it("rejects HS256 token presented to ES256 verifier (alg pinning)", async () => {
    const hs = await createJwtService({ ...base, alg: "HS256", secret: "x".repeat(32) }, () => new Date());
    const es = await createJwtService({ ...base, privateKeyPem }, () => new Date());
    const { token } = await hs.sign("u");
    await expect(es.verify(token)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
  });
  it("missing or bad key is CONFIG_ERROR", async () => {
    await expect(createJwtService({ ...base }, () => new Date())).rejects.toMatchObject({ code: "CONFIG_ERROR" });
    await expect(createJwtService({ ...base, privateKeyPem: "nope" }, () => new Date())).rejects.toMatchObject({ code: "CONFIG_ERROR" });
    const rsa = rsaPem();
    await expect(createJwtService({ ...base, alg: "ES256", privateKeyPem: rsa }, () => new Date())).rejects.toMatchObject({
      code: "CONFIG_ERROR",
    });
  });
});

describe("jwt ES384", () => {
  it("signs with P-384 and publishes the public key only", async () => {
    const svc = await createJwtService({ ...base, alg: "ES384", privateKeyPem: generateKeyPairPem("ES384").privateKeyPem }, clock().now);
    const { token } = await svc.sign("u");
    expect(svc.alg).toBe("ES384");
    expect(Buffer.from(token.split(".")[2]!, "base64url")).toHaveLength(96); // two 48-byte numbers (RFC 7518 3.4)
    const { keys } = await svc.getJwks();
    expect(keys[0]).toMatchObject({ kty: "EC", crv: "P-384", alg: "ES384", use: "sig" });
    expect(keys[0]).not.toHaveProperty("d");
  });
  it("is opt-in: ES256 stays the default", async () => {
    const { privateKeyPem } = generateKeyPairPem();
    expect(createPrivateKey(privateKeyPem).asymmetricKeyDetails?.namedCurve).toBe("prime256v1");
    expect((await createJwtService({ ...base, privateKeyPem }, clock().now)).alg).toBe("ES256");
  });
  it.each([
    ["ES384", "ES256"],
    ["ES256", "ES384"],
    ["ES384", "EdDSA"],
  ] as const)("jwt.alg %s refuses an %s key", async (alg, keyAlg) => {
    await expect(createJwtService({ ...base, alg, privateKeyPem: generateKeyPairPem(keyAlg).privateKeyPem }, () => new Date())).rejects.toMatchObject({ code: "CONFIG_ERROR" });
  });
});

describe.skipIf(!mlSupported)("jwt ML-DSA", () => {
  it.each(["ML-DSA-44", "ML-DSA-65", "ML-DSA-87"] as const)("%s signs, verifies and exposes JWKS", async (alg) => {
    const svc = await createJwtService({ ...base, alg, privateKeyPem: generateKeyPairPem(alg).privateKeyPem }, clock().now);
    const { token } = await svc.sign("u1");
    expect(decodeProtectedHeader(token).alg).toBe(alg);
    expect(svc.alg).toBe(alg);
    expect((await svc.verify(token)).sub).toBe("u1");
    const { keys } = await svc.getJwks();
    expect(keys[0]).toMatchObject({ kty: "AKP", alg, use: "sig", kid: decodeProtectedHeader(token).kid });
    expect(keys[0]).not.toHaveProperty("priv");
  });
  it("rejects a key of another alg", async () => {
    await expect(createJwtService({ ...base, alg: "ML-DSA-65", privateKeyPem: generateKeyPairPem("ML-DSA-44").privateKeyPem }, () => new Date())).rejects.toMatchObject({
      code: "CONFIG_ERROR",
    });
  });
});

describe("jwt RS256 is verify-only", () => {
  it("rejects jwt.alg RS256 with a migration hint", async () => {
    const p = createJwtService({ ...base, alg: "RS256" as "ES256", privateKeyPem: rsaPem() }, () => new Date());
    await expect(p).rejects.toMatchObject({ code: "CONFIG_ERROR", message: expect.stringContaining("verify-only") });
  });
});
