import { createPrivateKey } from "node:crypto";
import { describe, expect, it } from "vitest";
import { decodeProtectedHeader, SignJWT } from "jose";
import { createJwtService, generateKeyPairPem } from "../../src/core/jwt.js";
import type { JwtSigningKey } from "../../src/config.js";

const clock = (start = 1_700_000_000_000) => {
  let t = start;
  return { now: () => new Date(t), advance: (s: number) => (t += s * 1000) };
};
const base = { issuer: "https://auth.test", audience: "api" };
const code = (p: Promise<unknown>) => p.then(() => "ok", (e: { code?: string }) => e.code);

describe("jwt key rotation (jwt.keys)", () => {
  const pemA = generateKeyPairPem("ES256").privateKeyPem;
  const pemB = generateKeyPairPem("ES256").privateKeyPem;
  const svc = (keys: JwtSigningKey[], c = clock()) => createJwtService({ ...base, keys }, c.now);

  it("rotation sequence: old tokens verify after the new key is active; removed keys fail", async () => {
    const c = clock();
    const s1 = await svc([{ privateKeyPem: pemA }], c);
    const old = (await s1.sign("u1")).token;
    const kidA = decodeProtectedHeader(old).kid!;

    // 1. publish B as verify-only (JWKS has both, A still signs)
    const s2 = await svc([{ privateKeyPem: pemA }, { privateKeyPem: pemB, status: "verify-only" }], c);
    expect(decodeProtectedHeader((await s2.sign("u1")).token).kid).toBe(kidA);
    expect((await s2.getJwks()).keys).toHaveLength(2);

    // 2. B becomes active, A stays verify-only
    const s3 = await svc([{ privateKeyPem: pemA, status: "verify-only" }, { privateKeyPem: pemB, status: "active" }], c);
    const fresh = (await s3.sign("u2")).token;
    const kidB = decodeProtectedHeader(fresh).kid!;
    expect(kidB).not.toBe(kidA);
    expect((await s3.verify(old)).sub).toBe("u1");
    expect((await s3.verify(fresh)).sub).toBe("u2");
    // a service that has not learned about B yet rejects B's tokens
    await expect(s1.verify(fresh)).rejects.toMatchObject({ code: "INVALID_TOKEN" });

    // 3. A removed: its tokens stop verifying
    const s4 = await svc([{ privateKeyPem: pemB }], c);
    await expect(s4.verify(old)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    expect((await s4.verify(fresh)).sub).toBe("u2");
    expect((await s4.getJwks()).keys.map((k) => k.kid)).toEqual([kidB]);
  });

  it("JWKS lists every key as public material with kid, alg and use", async () => {
    const s = await svc([{ privateKeyPem: pemA, kid: "k-a", status: "verify-only" }, { privateKeyPem: pemB, kid: "k-b" }]);
    const { keys } = await s.getJwks();
    expect(keys.map((k) => k.kid)).toEqual(["k-a", "k-b"]);
    for (const k of keys) {
      expect(k).toMatchObject({ alg: "ES256", use: "sig", kty: "EC" });
      expect(k).not.toHaveProperty("d");
    }
    expect(decodeProtectedHeader((await s.sign("u")).token).kid).toBe("k-b");
  });

  it("rejects an unknown kid, a missing kid and a different key under a known kid", async () => {
    const c = clock();
    const mine = await svc([{ privateKeyPem: pemA, kid: "a" }], c);
    const stranger = await createJwtService({ ...base, privateKeyPem: pemB, kid: "a" }, c.now);
    await expect(mine.verify((await stranger.sign("u")).token)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    const other = await createJwtService({ ...base, privateKeyPem: pemB, kid: "zzz" }, c.now);
    await expect(mine.verify((await other.sign("u")).token)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    const iat = Math.floor(c.now().getTime() / 1000);
    const noKid = await new SignJWT({})
      .setProtectedHeader({ alg: "ES256" })
      .setIssuer(base.issuer)
      .setAudience("api")
      .setSubject("u")
      .setJti("j")
      .setIssuedAt(iat)
      .setExpirationTime(iat + 60)
      .sign(createPrivateKey(pemA));
    await expect(mine.verify(noKid)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    await expect(mine.verifyJwt(noKid, { issuer: base.issuer })).rejects.toMatchObject({ code: "INVALID_TOKEN" });
  });

  it("verifyJwt (provider tokens) also verifies by kid across keys", async () => {
    const c = clock();
    const s1 = await svc([{ privateKeyPem: pemA }], c);
    const t = await s1.signJwt({ scope: "read" }, { issuer: base.issuer, audience: "api", expiresInSeconds: 60, typ: "at+jwt", subject: "u" });
    const s2 = await svc([{ privateKeyPem: pemA, status: "verify-only" }, { privateKeyPem: pemB }], c);
    expect((await s2.verifyJwt(t, { issuer: base.issuer, typ: "at+jwt" })).sub).toBe("u");
  });

  it("config errors", async () => {
    const ok = { privateKeyPem: pemA };
    expect(await code(svc([]))).toBe("CONFIG_ERROR");
    expect(await code(svc([{ ...ok, status: "verify-only" }]))).toBe("CONFIG_ERROR"); // no active key
    expect(await code(svc([ok, { privateKeyPem: pemB }]))).toBe("CONFIG_ERROR"); // two active keys
    expect(await code(svc([{ ...ok, kid: "x" }, { privateKeyPem: pemB, kid: "x", status: "verify-only" }]))).toBe("CONFIG_ERROR");
    expect(await code(svc([ok, { privateKeyPem: pemA, status: "verify-only" }]))).toBe("CONFIG_ERROR"); // same key twice
    expect(await code(svc([{ privateKeyPem: "not a pem" }]))).toBe("CONFIG_ERROR");
    expect(await code(svc([{ ...ok, status: "bogus" as "active" }]))).toBe("CONFIG_ERROR");
    // keys must match alg: RSA and Ed25519 keys under ES256
    expect(await code(svc([{ privateKeyPem: generateKeyPairPem("RS256").privateKeyPem }]))).toBe("CONFIG_ERROR");
    expect(await code(svc([ok, { privateKeyPem: generateKeyPairPem("EdDSA").privateKeyPem, status: "verify-only" }]))).toBe("CONFIG_ERROR");
    // HS256 and mixing with the single-key options
    expect(await code(createJwtService({ ...base, alg: "HS256", keys: [ok] }, clock().now))).toBe("CONFIG_ERROR");
    expect(await code(createJwtService({ ...base, privateKeyPem: pemA, keys: [ok] }, clock().now))).toBe("CONFIG_ERROR");
    expect(await code(createJwtService({ ...base, kid: "k", keys: [ok] }, clock().now))).toBe("CONFIG_ERROR");
  });

  it("single-key and HS256 configs behave as before", async () => {
    const c = clock();
    const s = await createJwtService({ ...base, privateKeyPem: pemA }, c.now);
    expect((await s.getJwks()).keys).toHaveLength(1);
    expect((await s.verify((await s.sign("u")).token)).sub).toBe("u");
    const hs = await createJwtService({ ...base, alg: "HS256", secret: "x".repeat(40) }, c.now);
    expect((await hs.getJwks()).keys).toEqual([]);
    expect((await hs.verify((await hs.sign("u")).token)).sub).toBe("u");
  });
});
