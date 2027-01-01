import { createPrivateKey, generateKeyPairSync } from "node:crypto";
import { describe, expect, it } from "vitest";
import { decodeProtectedHeader, SignJWT } from "jose";
import { createJwtService, generateKeyPairPem } from "../../src/core/jwt.js";
import type { JwtSigningKey } from "../../src/config.js";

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
    expect(await code(svc([{ privateKeyPem: rsaPem() }]))).toBe("CONFIG_ERROR");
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

describe("jwt.keys with per-key alg", () => {
  const es = generateKeyPairPem("ES256").privateKeyPem;
  const rsa = rsaPem();
  const svc = (keys: JwtSigningKey[], c = clock()) => createJwtService({ ...base, keys }, c.now);
  const rsaToken = async (kid: string, c: ReturnType<typeof clock>) => {
    const iat = Math.floor(c.now().getTime() / 1000);
    return new SignJWT({})
      .setProtectedHeader({ alg: "RS256", kid, typ: "JWT" })
      .setIssuer(base.issuer).setAudience("api").setSubject("old").setJti("j").setIssuedAt(iat).setExpirationTime(iat + 60)
      .sign(createPrivateKey(rsa));
  };

  it("verify-only RS256 verifies legacy tokens while ES256 signs; JWKS carries each alg", async () => {
    const c = clock();
    const s = await svc([{ privateKeyPem: rsa, alg: "RS256", kid: "r", status: "verify-only" }, { privateKeyPem: es }], c);
    expect(s.alg).toBe("ES256");
    expect((await s.verify(await rsaToken("r", c))).sub).toBe("old");
    expect((await s.getJwks()).keys.map((k) => k.alg)).toEqual(["RS256", "ES256"]);
  });

  it("rejects an active RS256 key", async () => {
    expect(await code(svc([{ privateKeyPem: rsa, alg: "RS256" }]))).toBe("CONFIG_ERROR");
    expect(await code(svc([{ privateKeyPem: rsa, alg: "RS256", status: "verify-only" }, { privateKeyPem: es }]))).toBe("ok");
  });

  it("rejects a header alg that differs from the resolved key's alg", async () => {
    const c = clock();
    // kid "r" is an RS256 key, but the token claims ES256 (both algs are allowed globally).
    const s = await svc([{ privateKeyPem: rsa, alg: "RS256", kid: "r", status: "verify-only" }, { privateKeyPem: es, kid: "e" }], c);
    const forged = await new SignJWT({}).setProtectedHeader({ alg: "ES256", kid: "r" }).setIssuer(base.issuer).setAudience("api").setSubject("u").setJti("j")
      .setIssuedAt(Math.floor(c.now().getTime() / 1000)).setExpirationTime(Math.floor(c.now().getTime() / 1000) + 60).sign(createPrivateKey(es));
    await expect(s.verify(forged)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
  });

  it("rotates from ES256 to ES384 and back, and retires the old key", async () => {
    const c = clock();
    const es384 = generateKeyPairPem("ES384").privateKeyPem;
    const before = await svc([{ privateKeyPem: es }], c);
    const old = (await before.sign("u1")).token;

    // 1. publish the ES384 key; ES256 still signs
    const s1 = await svc([{ privateKeyPem: es }, { privateKeyPem: es384, alg: "ES384", status: "verify-only" }], c);
    expect(s1.alg).toBe("ES256");
    expect((await s1.getJwks()).keys.map((k) => k.alg)).toEqual(["ES256", "ES384"]);

    // 2. ES384 signs; ES256 verifies until its date
    const verifyUntil = new Date(c.now().getTime() + 3600_000);
    const s2 = await svc([{ privateKeyPem: es, alg: "ES256", status: "verify-only", verifyUntil }, { privateKeyPem: es384, alg: "ES384" }], c);
    const fresh = (await s2.sign("u2")).token;
    expect(decodeProtectedHeader(fresh).alg).toBe("ES384");
    expect((await s2.verify(old)).sub).toBe("u1");
    expect((await s2.verify(fresh)).sub).toBe("u2");
    expect((await s1.verify(fresh)).sub).toBe("u2"); // an instance still on step 1 accepts it
    expect(await code(before.verify(fresh))).toBe("INVALID_TOKEN"); // one that never learned the key does not

    // 3. rolling back is the same rotation the other way round
    const back = await svc([{ privateKeyPem: es }, { privateKeyPem: es384, alg: "ES384", status: "verify-only" }], c);
    expect((await back.verify(fresh)).sub).toBe("u2");

    c.advance(3600);
    expect(await code(s2.verify(old))).toBe("INVALID_TOKEN");
    expect((await s2.getJwks()).keys.map((k) => k.alg)).toEqual(["ES384"]);
  });

  it("keeps ES256 and ES384 keys apart", async () => {
    const c = clock();
    const es384 = generateKeyPairPem("ES384").privateKeyPem;
    const s = await svc([{ privateKeyPem: es, kid: "k256", status: "verify-only" }, { privateKeyPem: es384, kid: "k384", alg: "ES384" }], c);
    const iat = Math.floor(c.now().getTime() / 1000);
    const forge = (alg: string, kid: string, pem: string) =>
      new SignJWT({}).setProtectedHeader({ alg, kid, typ: "JWT" }).setIssuer(base.issuer).setAudience("api").setSubject("u").setJti("j")
        .setIssuedAt(iat).setExpirationTime(iat + 60).sign(createPrivateKey(pem));
    expect(await code(s.verify(await forge("ES384", "k384", es384)))).toBe("ok"); // the forge helper itself is sound
    // each key under the other one's kid
    expect(await code(s.verify(await forge("ES256", "k384", es)))).toBe("INVALID_TOKEN");
    expect(await code(s.verify(await forge("ES384", "k256", es384)))).toBe("INVALID_TOKEN");
    // a key listed with the wrong alg does not load
    expect(await code(svc([{ privateKeyPem: es384 }], c))).toBe("CONFIG_ERROR");
    expect(await code(svc([{ privateKeyPem: es, alg: "ES384" }], c))).toBe("CONFIG_ERROR");
  });

  it.skipIf(!mlSupported)("rotates from ES256 to ML-DSA-65 across algs", async () => {
    const c = clock();
    const ml = generateKeyPairPem("ML-DSA-65").privateKeyPem;
    const old = (await (await svc([{ privateKeyPem: es }], c)).sign("u1")).token;
    const s = await svc([{ privateKeyPem: es, status: "verify-only" }, { privateKeyPem: ml, alg: "ML-DSA-65" }], c);
    expect(s.alg).toBe("ML-DSA-65");
    const fresh = (await s.sign("u2")).token;
    expect(decodeProtectedHeader(fresh).alg).toBe("ML-DSA-65");
    expect((await s.verify(old)).sub).toBe("u1");
    expect((await s.verify(fresh)).sub).toBe("u2");
    expect((await s.getJwks()).keys.map((k) => k.alg)).toEqual(["ES256", "ML-DSA-65"]);
    // a service that only knows the ES256 key rejects ML-DSA tokens
    await expect((await svc([{ privateKeyPem: es }], c)).verify(fresh)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
  });

  describe("verifyUntil (retiring verify-only keys)", () => {
    const T = 1_700_000_000 + 3600;
    const until = new Date(T * 1000);
    it("trusts the retired-by-date key until verifyUntil, then rejects its tokens and drops it from the JWKS", async () => {
      const c = clock();
      const old = (await (await svc([{ privateKeyPem: es }], c)).sign("u1")).token;
      const s = await svc([{ privateKeyPem: es, status: "verify-only", verifyUntil: until }, { privateKeyPem: generateKeyPairPem("ES256").privateKeyPem }], c);
      expect((await s.verify(old)).sub).toBe("u1");
      expect((await s.getJwks()).keys).toHaveLength(2);
      c.advance(3600); // now == verifyUntil
      const kidA = decodeProtectedHeader(old).kid!;
      expect(await code(s.verify(old))).toBe("INVALID_TOKEN");
      expect((await s.getJwks()).keys.map((k) => k.kid)).not.toContain(kidA);
      expect((await s.getJwks()).keys).toHaveLength(1);
    });
    it("accepts a Date or an ISO string, and rejects bad values or an active key with verifyUntil", async () => {
      expect(await code(svc([{ privateKeyPem: es, status: "verify-only", verifyUntil: until.toISOString() }, { privateKeyPem: generateKeyPairPem("ES256").privateKeyPem }]))).toBe("ok");
      expect(await code(svc([{ privateKeyPem: es, status: "verify-only", verifyUntil: "nope" }, { privateKeyPem: generateKeyPairPem("ES256").privateKeyPem }]))).toBe("CONFIG_ERROR");
      expect(await code(svc([{ privateKeyPem: es, verifyUntil: until }]))).toBe("CONFIG_ERROR");
    });
    it.skipIf(!mlSupported)("retires an ES256 key after moving to ML-DSA", async () => {
      const c = clock();
      const old = (await (await svc([{ privateKeyPem: es }], c)).sign("u1")).token;
      const ml = generateKeyPairPem("ML-DSA-65").privateKeyPem;
      const s = await svc([{ privateKeyPem: es, status: "verify-only", verifyUntil: until }, { privateKeyPem: ml, alg: "ML-DSA-65" }], c);
      expect((await s.verify(old)).sub).toBe("u1");
      c.advance(3600);
      expect(await code(s.verify(old))).toBe("INVALID_TOKEN");
      expect((await s.getJwks()).keys.map((k) => k.alg)).toEqual(["ML-DSA-65"]);
    });
  });
});
