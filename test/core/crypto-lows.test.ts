import { createCipheriv, createHmac, hkdfSync, randomBytes } from "node:crypto";
import { SignJWT } from "jose";
import { describe, expect, it } from "vitest";
import { createJwtService, generateKeyPairPem } from "../../src/core/jwt.js";
import { createSecretBox } from "../../src/core/secret-box.js";
import { base32Decode, base32Encode, generateTotpSecret, hotp, totpStep } from "../../src/core/totp.js";
import { signJson, verifyJson } from "../../src/http/signed.js";
import { localKms } from "../../src/index.js";
import { createResourceServer } from "../../src/resource/index.js";
import { PW, setup, signUpOk } from "./helpers.js";

const S1 = "k".repeat(40);

/** A `v2.` value exactly as 0.8.0 wrote it: HKDF without salt, no AAD unless given. */
function legacyV2(secret: string, info: string, plain: string, aad?: string): string {
  const key = Buffer.from(hkdfSync("sha256", secret, Buffer.alloc(0), info, 32));
  const ref = createHmac("sha256", key).update("authloom:keyid").digest().subarray(0, 8).toString("base64url");
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  if (aad !== undefined) c.setAAD(Buffer.from(aad, "utf8"));
  const ct = Buffer.concat([c.update(plain, "utf8"), c.final()]);
  return ["v2", ref, iv.toString("base64url"), ct.toString("base64url"), c.getAuthTag().toString("base64url")].join(".");
}

/** A localKms wrapped key exactly as 0.8.0 wrote it. */
function legacyWrap(secret: string, keyId: string, dataKey: Buffer): string {
  const key = Buffer.from(hkdfSync("sha256", secret, Buffer.alloc(0), "authloom:local-kms:v1", 32));
  const iv = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, iv);
  c.setAAD(Buffer.from(`authloom:local-kms:${keyId}`, "utf8"));
  const ct = Buffer.concat([c.update(dataKey.toString("base64"), "utf8"), c.final()]);
  return [iv, ct, c.getAuthTag()].map((b) => b.toString("base64url")).join(".");
}

describe("L2: salted, versioned key derivation", () => {
  it("writes v3 under a salted key that differs from the 0.8.0 key", async () => {
    const b = createSecretBox(S1, "oauth-tokens");
    const t = await b.encrypt("x", "a");
    expect(t).toMatch(/^v3\./);
    expect(t.split(".")[1]).not.toBe(legacyV2(S1, "authloom:oauth-tokens:v1", "x").split(".")[1]);
    expect(b.needsReencrypt(t)).toBe(false);
  });

  it("still decrypts 0.8.0 v2 values and flags them for re-encryption", async () => {
    const old = legacyV2(S1, "authloom:sso-client:v1", "client-secret", "conn-1");
    const b = createSecretBox(S1, "sso-client");
    expect(await b.decrypt(old, "conn-1")).toBe("client-secret");
    await expect(b.decrypt(old, "conn-2")).rejects.toThrow("cannot decrypt");
    expect(b.needsReencrypt(old)).toBe(true);
  });

  it("refuses a ciphertext whose authentication tag was shortened", async () => {
    const b = createSecretBox(S1, "oauth-tokens");
    const parts = (await b.encrypt("x", "a")).split(".");
    parts[4] = Buffer.from(parts[4]!, "base64url").subarray(0, 4).toString("base64url");
    await expect(b.decrypt(parts.join("."), "a")).rejects.toThrow("cannot decrypt");
  });

  it("localKms writes under a salted key and still unwraps 0.8.0 wrapped keys", async () => {
    const dk = randomBytes(32);
    const kms = localKms(S1, "k");
    expect(Buffer.from(await kms.unwrapKey(legacyWrap(S1, "k", dk), "k")).equals(dk)).toBe(true);
    const fresh = await kms.wrapKey(new Uint8Array(dk));
    expect(Buffer.from(await kms.unwrapKey(fresh, "k")).equals(dk)).toBe(true);
    // the new wrap does not open under the old unsalted key
    const [iv, ct, tag] = fresh.split(".").slice(-3) as [string, string, string];
    expect(fresh.split(".")).toHaveLength(4);
    await expect(kms.unwrapKey([iv, ct, tag].join("."), "k")).rejects.toThrow();
  });

  it("state cookies are signed with a derived key, not the raw secret", async () => {
    const payload = Buffer.from(JSON.stringify({ a: 1 })).toString("base64url");
    const rawSig = createHmac("sha256", S1).update(payload).digest("base64url");
    expect(await verifyJson(S1, `${payload}.${rawSig}`)).toBeNull();
    const signed = await signJson(S1, { a: 1 });
    expect(signed).not.toBe(`${payload}.${rawSig}`);
    expect(await verifyJson(S1, signed)).toEqual({ a: 1 });
  });
});

describe("L1: TOTP ciphertext is bound to its tenant, user and factor", () => {
  type S = ReturnType<typeof setup>;
  const codeFor = (s: S, b32: string) => hotp(base32Decode(b32), totpStep(s.clock.now()));
  async function user(s: S, email: string) {
    const u = (await signUpOk(s.auth.signUp({ email, password: PW }))).user;
    await s.adapter.updateUser(u.id, { emailVerifiedAt: new Date() });
    return u;
  }
  async function enroll(s: S, email: string) {
    const u = await user(s, email);
    const enr = await s.auth.mfa.enrollTotp(u.id);
    await s.auth.mfa.confirmTotp(u.id, enr.factorId, codeFor(s, enr.secret));
    s.clock.advance(31_000);
    return { u, enr };
  }

  it("a ciphertext copied onto another user's factor does not decrypt", async () => {
    const s = setup({ secret: S1, rateLimit: { limiter: false } });
    const a = await enroll(s, "a@b.co");
    const v = await enroll(s, "v@b.co");
    const [fa] = await s.adapter.listMfaFactors(a.u.id);
    expect(fa!.secret).toMatch(/^v3\./);
    await s.adapter.updateMfaFactor(v.enr.factorId, { secret: fa!.secret });
    await expect(s.auth.mfa.verifyCode(v.u.id, codeFor(s, a.enr.secret))).rejects.toMatchObject({ code: "CONFIG_ERROR" });
  });

  it.each(["secret", "kms"] as const)("0.8.0 unbound TOTP ciphertexts (%s) verify and are re-encrypted bound with mfa.unboundSecrets accept", async (mode) => {
    const kms = localKms(S1, "kid");
    const s = setup({ ...(mode === "kms" ? { kms } : { secret: S1 }), mfa: { unboundSecrets: "accept" }, rateLimit: { limiter: false } });
    const u = await user(s, "old@b.co");
    const b32 = base32Encode(generateTotpSecret());
    // 0.8.0 wrote TOTP secrets with no AAD
    const old = mode === "kms" ? await createSecretBox(undefined, "totp", kms).encrypt(b32) : legacyV2(S1, "authloom:totp:v1", b32);
    const t = s.clock.now();
    await s.adapter.createMfaFactor({ id: "f-old", userId: u.id, type: "totp", secret: old, label: null, confirmedAt: t, lastUsedStep: null, createdAt: t });
    await s.adapter.updateUser(u.id, { mfaEnabled: true });
    expect(await s.auth.mfa.verifyCode(u.id, codeFor(s, b32))).toBe(true);
    const after = (await s.adapter.listMfaFactors(u.id))[0]!.secret;
    expect(after).not.toBe(old);
    // the rewrite is bound: it no longer opens without the factor's context
    await expect(createSecretBox(S1, "totp", mode === "kms" ? kms : undefined).decrypt(after)).rejects.toThrow("cannot decrypt");
    s.clock.advance(31_000);
    expect(await s.auth.mfa.verifyCode(u.id, codeFor(s, b32))).toBe(true);
  });
});

describe("L3: bounded clock tolerance", () => {
  const base = { issuer: "https://auth.test", audience: "api" };
  const { privateKeyPem } = generateKeyPairPem("ES256");
  const now = () => new Date(1_700_000_000_000);
  const nowS = 1_700_000_000;

  it("rejects tolerances above 300 s or invalid", async () => {
    for (const bad of [301, 86_400, -1, Number.NaN, "30" as unknown as number]) {
      await expect(createJwtService({ ...base, privateKeyPem, clockToleranceSeconds: bad }, now)).rejects.toMatchObject({ code: "CONFIG_ERROR" });
      expect(() => createResourceServer({ ...base, jwks: { keys: [] }, clockToleranceSeconds: bad })).toThrow(/clockToleranceSeconds/);
    }
    await expect(createJwtService({ ...base, privateKeyPem, clockToleranceSeconds: 300 }, now)).resolves.toBeTruthy();
  });

  it("ignoreExpiration accepts an expired token but keeps nbf and iat strict", async () => {
    const svc = await createJwtService({ ...base, privateKeyPem }, now);
    const key = (await import("node:crypto")).createPrivateKey(privateKeyPem);
    const mk = (claims: Record<string, number>) =>
      new SignJWT({ ...claims }).setProtectedHeader({ alg: "ES256", typ: "JWT" }).setIssuer(base.issuer).setAudience("api").setSubject("u").sign(key);
    const opts = { issuer: base.issuer, typ: "JWT", ignoreExpiration: true };
    expect(await svc.verifyJwt(await mk({ iat: nowS - 7200, exp: nowS - 3600 }), opts)).toMatchObject({ sub: "u" });
    await expect(svc.verifyJwt(await mk({ iat: nowS - 7200, exp: nowS - 3600 }), { ...opts, ignoreExpiration: false })).rejects.toMatchObject({ code: "TOKEN_EXPIRED" });
    await expect(svc.verifyJwt(await mk({ iat: nowS, nbf: nowS + 86_400, exp: nowS - 3600 }), opts)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    await expect(svc.verifyJwt(await mk({ iat: nowS + 86_400, exp: nowS - 3600 }), opts)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
    await expect(svc.verifyJwt(await mk({ iat: nowS + 86_400, exp: nowS + 90_000 }), { ...opts, ignoreExpiration: false })).rejects.toMatchObject({ code: "INVALID_TOKEN" });
  });
});
