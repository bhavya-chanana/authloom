/** What the `cnsa2` mode refuses at start or on use, and what stays as it was without it. */
import { createPublicKey } from "node:crypto";
import { createServer } from "node:http";
import type { AddressInfo } from "node:net";
import { calculateJwkThumbprint, createLocalJWKSet, decodeProtectedHeader, exportJWK, importPKCS8, jwtVerify, SignJWT } from "jose";
import { describe, expect, it, onTestFinished } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createTokenHasher, sha256Hex } from "../../src/core/crypto.js";
import { createSecretBox } from "../../src/core/secret-box.js";
import { createCore } from "../../src/http/core.js";
import { signJson, verifyJson } from "../../src/http/signed.js";
import { createAuthloom, generateKeyPairPem, localKms, pwnedPasswords } from "../../src/index.js";
import type { Authloom, AuthloomConfig, Cnsa2Config, Cnsa2Exception, KeyManagementProvider } from "../../src/index.js";
import { createOAuth, github } from "../../src/oauth/index.js";
import { createProvider } from "../../src/provider/index.js";
import { signKwAfter } from "../../src/provider/util.js";
import { createResourceServer } from "../../src/resource/index.js";
import { signUpOk } from "../core/helpers.js";
import { code, mlDsa, PW, SECRET, SHA256, SHA384 } from "./helpers.js";

const ISS = "https://auth.test";
const es256 = generateKeyPairPem("ES256").privateKeyPem;
const pem87 = mlDsa ? generateKeyPairPem("ML-DSA-87").privateKeyPem : "";
const jwt87 = { issuer: ISS, audience: "api", alg: "ML-DSA-87" as const, privateKeyPem: pem87 };

const start = (cnsa2: unknown, over: Partial<AuthloomConfig> = {}) =>
  createAuthloom({ adapter: memoryAdapter(), secret: SECRET, cnsa2: cnsa2 as Cnsa2Config, ...over });
const thrown = (f: () => unknown): { code?: string; message: string } => {
  try {
    f();
  } catch (e) {
    return e as { code?: string; message: string };
  }
  return { message: "did not throw" };
};
const refuse = { existingData: "refuse" } as const;
const migrate = { existingData: "migrate" } as const;

describe("the setting", () => {
  it.each([null, false, true, "on", {}, { existingData: "keep" }, { ...refuse, exceptions: "totp" }, { ...refuse, exceptions: ["argon2id"] }, { ...refuse, exception: ["totp"] }])("rejects %j", (v) => {
    expect(thrown(() => start(v)).code).toBe("CONFIG_ERROR");
  });

  it.each([
    ["passkeys", { webauthn: { rpId: "x.test", rpName: "X", origins: ["https://x.test"] } }],
    ["totp", { mfa: {} }],
    ["sso", { sso: {} }],
    ["pwned-passwords", { password: { validate: pwnedPasswords() } }],
  ] as [Cnsa2Exception, Partial<AuthloomConfig>][])("does not start with %s configured unless it is an exception", (name, over) => {
    const e = thrown(() => start(refuse, over));
    expect(e.code).toBe("CONFIG_ERROR");
    expect(e.message).toContain(`"${name}"`);
    start({ ...refuse, exceptions: [name] }, over);
    // Another exception does not help.
    expect(thrown(() => start({ ...refuse, exceptions: ["pkce"] }, over)).code).toBe("CONFIG_ERROR");
  });

  it("createOAuth and createProvider throw unless they are exceptions", () => {
    const social = thrown(() => createOAuth(start(refuse), { providers: [] }));
    expect(social).toMatchObject({ code: "CONFIG_ERROR", message: expect.stringContaining('"social-login"') as string });
    createOAuth(start({ ...refuse, exceptions: ["social-login"] }), { providers: [] });
    const opts = { loginUrl: () => "/login", consentUrl: () => "/consent" };
    const provider = thrown(() => createProvider(start(refuse), opts));
    expect(provider).toMatchObject({ code: "CONFIG_ERROR", message: expect.stringContaining('"pkce"') as string });
  });

  it("TOTP and enterprise SSO, which need no setting of their own, are refused on use", async () => {
    const auth = start(refuse);
    const { user } = await signUpOk(auth.signUp({ email: "a@example.com", password: PW }));
    expect(await code(auth.mfa.enrollTotp(user.id))).toBe("CONFIG_ERROR");
    expect(await code(auth.mfa.confirmTotp(user.id, "f", "000000"))).toBe("CONFIG_ERROR");
    expect(await code(auth.bindTotpSecrets())).toBe("CONFIG_ERROR");
    expect(await code(auth.sso.create({ name: "x", issuer: "https://idp.test", clientId: "c" }))).toBe("CONFIG_ERROR");
    expect(await code(auth.sso.authorizationUrl("x", { redirectUri: "https://app.test/cb" }))).toBe("CONFIG_ERROR");
    expect(await auth.sso.list()).toEqual([]);
  });

});

describe("signing keys", () => {
  it.each([
    ["the ES256 default", { privateKeyPem: es256 }],
    ["ES256", { alg: "ES256", privateKeyPem: es256 }],
    ["ES384", { alg: "ES384", privateKeyPem: generateKeyPairPem("ES384").privateKeyPem }],
    ["EdDSA", { alg: "EdDSA", privateKeyPem: generateKeyPairPem("EdDSA").privateKeyPem }],
    ["HS256", { alg: "HS256", secret: SECRET }],
    ["an ES256 key called ML-DSA-87", { alg: "ML-DSA-87", privateKeyPem: es256 }],
    ["ML-DSA-65", { alg: "ML-DSA-65", privateKeyPem: "x" }],
  ])("does not start with %s", (_n, jwt) => {
    expect(thrown(() => start(refuse, { jwt: { issuer: ISS, audience: "api", ...jwt } as AuthloomConfig["jwt"] })).code).toBe("CONFIG_ERROR");
  });

  describe.skipIf(!mlDsa)("with ML-DSA", () => {
    it("another algorithm may only verify, only with migrate, and only until a date", () => {
      const verifyUntil = new Date(Date.now() + 900_000);
      const jwt = (extra: object) => ({ jwt: { issuer: ISS, audience: "api", keys: [{ privateKeyPem: pem87, alg: "ML-DSA-87" as const }, { privateKeyPem: es256, alg: "ES256" as const, ...extra }] } });
      start(migrate, jwt({ status: "verify-only", verifyUntil }));
      expect(thrown(() => start(refuse, jwt({ status: "verify-only", verifyUntil }))).code).toBe("CONFIG_ERROR");
      expect(thrown(() => start(migrate, jwt({ status: "verify-only" }))).code).toBe("CONFIG_ERROR");
      expect(thrown(() => start(migrate, jwt({}))).code).toBe("CONFIG_ERROR");
      // ES384 is no exception: P-384 is not on the CNSA 2.0 list
      const es384 = (extra: object) => ({ jwt: { issuer: ISS, audience: "api", keys: [{ privateKeyPem: pem87, alg: "ML-DSA-87" as const }, { privateKeyPem: generateKeyPairPem("ES384").privateKeyPem, alg: "ES384" as const, ...extra }] } });
      start(migrate, es384({ status: "verify-only", verifyUntil }));
      expect(thrown(() => start(refuse, es384({ status: "verify-only", verifyUntil }))).code).toBe("CONFIG_ERROR");
      expect(thrown(() => start(migrate, es384({ status: "verify-only" }))).code).toBe("CONFIG_ERROR");
      const pem65 = generateKeyPairPem("ML-DSA-65").privateKeyPem;
      expect(thrown(() => start(migrate, { jwt: { ...jwt87, privateKeyPem: pem65 } })).code).toBe("CONFIG_ERROR");
      expect(thrown(() => start(migrate, { jwt: { issuer: ISS, audience: "api", keys: [{ privateKeyPem: pem65, alg: "ML-DSA-65", status: "verify-only" }] } })).code).toBe("CONFIG_ERROR");
    });

    it("signs with ML-DSA-87 and rejects a token signed with anything else", async () => {
      const auth = start(migrate, { jwt: jwt87 });
      const { user } = await signUpOk(auth.signUp({ email: "a@example.com", password: PW }));
      const { accessToken } = await auth.issueTokens(user.id);
      expect(decodeProtectedHeader(accessToken).alg).toBe("ML-DSA-87");
      expect((await auth.verifyAccessToken(accessToken)).sub).toBe(user.id);
      const kid = decodeProtectedHeader(accessToken).kid!;
      const forged = await new SignJWT({ tid: "default" }).setProtectedHeader({ alg: "ES256", kid, typ: "JWT" })
        .setIssuer(ISS).setAudience("api").setSubject(user.id).setIssuedAt().setExpirationTime("5m").setJti("x").sign(await importPKCS8(es256, "ES256"));
      expect(await code(auth.verifyAccessToken(forged))).toBe("INVALID_TOKEN");
    });

    it.each([
      ["one key", jwt87],
      ["jwt.keys", { issuer: ISS, audience: "api", keys: [{ privateKeyPem: pem87, alg: "ML-DSA-87" as const }] }],
    ])("the key id is a SHA-384 thumbprint; migrate also keeps the SHA-256 one (%s)", async (_n, jwt) => {
      const adapter = memoryAdapter();
      const old = createAuthloom({ adapter, jwt });
      const { user } = await signUpOk(old.signUp({ email: "a@example.com", password: PW }));
      const before = (await old.issueTokens(user.id)).accessToken;
      const kids = async (a: typeof old) => ((await a.getJwks()).keys as { kid: string }[]).map((k) => k.kid);
      const jwk = (await old.getJwks()).keys[0]!;
      const [k256, k384] = await Promise.all((["sha256", "sha384"] as const).map((h) => calculateJwkThumbprint(jwk, h)));
      expect(await kids(old)).toEqual([k256]);

      const on = createAuthloom({ adapter, jwt, cnsa2: migrate });
      expect((await kids(on)).sort()).toEqual([k256, k384].sort());
      expect((await on.verifyAccessToken(before)).sub).toBe(user.id);
      const after = (await on.issueTokens(user.id)).accessToken;
      expect(decodeProtectedHeader(after).kid).toBe(k384);
      const jwks = createLocalJWKSet((await on.getJwks()) as never);
      for (const t of [before, after]) await jwtVerify(t, jwks, { issuer: ISS, audience: "api" });
      expect(await kids(createAuthloom({ adapter, jwt, cnsa2: refuse }))).toEqual([k384]);

      // Off again, or an instance the mode has not reached yet: same JWKS as ever, and tokens from the mode still verify.
      const off = createAuthloom({ adapter, jwt });
      expect(await kids(off)).toEqual([k256]);
      expect((await off.verifyAccessToken(after)).sub).toBe(user.id);
      expect(await code(createAuthloom({ adapter, jwt, cnsa2: refuse }).verifyAccessToken(before))).toBe("INVALID_TOKEN");
    });
  });
});

describe("resource server", () => {
  const base = { issuer: ISS, audience: "api" };
  it("cnsa2 accepts only ML-DSA-87 settings", async () => {
    const jwk = { ...(await exportJWK(createPublicKey(es256))), alg: "ES256", kid: "k" };
    expect(thrown(() => createResourceServer({ ...base, jwksUri: `${ISS}/jwks`, cnsa2: true, algorithms: ["ML-DSA-87", "ES256"] })).message).toContain("cnsa2");
    expect(thrown(() => createResourceServer({ ...base, jwks: { keys: [jwk] } as never, cnsa2: true })).message).toContain("cnsa2");
    expect(thrown(() => createResourceServer({ ...base, jwksUri: `${ISS}/jwks`, cnsa2: "yes" as never })).message).toContain("cnsa2");
    createResourceServer({ ...base, jwksUri: `${ISS}/jwks`, cnsa2: true, algorithms: ["ML-DSA-87"] });
    createResourceServer({ ...base, jwks: { keys: [jwk] } as never });
  });

  it.skipIf(!mlDsa)("cnsa2 verifies ML-DSA-87 tokens and never uses another key the issuer publishes", async () => {
    const mint = async (alg: "ES256" | "ML-DSA-87", pem: string) => {
      const auth = createAuthloom({ adapter: memoryAdapter(), jwt: { issuer: ISS, audience: "api", alg, privateKeyPem: pem } });
      const { user } = await signUpOk(auth.signUp({ email: "a@example.com", password: PW }));
      return { token: (await auth.issueTokens(user.id)).accessToken, keys: (await auth.getJwks()).keys };
    };
    const [good, bad] = [await mint("ML-DSA-87", pem87), await mint("ES256", es256)];
    const server = createServer((_req, res) => void res.setHeader("content-type", "application/json").end(JSON.stringify({ keys: [...good.keys, ...bad.keys] })));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    onTestFinished(() => void server.close());
    const jwksUri = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks`;
    const rs = (cnsa2: boolean) => createResourceServer({ ...base, jwksUri, cnsa2 });
    await rs(false).verify(bad.token);
    await rs(true).verify(good.token);
    await expect(rs(true).verify(bad.token)).rejects.toMatchObject({ code: "invalid_token" });
  });
});

describe("hashes", () => {
  const [short, long] = ["a".repeat(43), "a".repeat(64)];
  const sha384 = createTokenHasher("refuse").hash;

  it("a token's length picks its hash; refuse knows only SHA-384", () => {
    for (const m of [null, "migrate", "refuse"] as const) {
      const h = createTokenHasher(m);
      expect(h.hashToken(long)).toBe(sha384(long));
      expect(h.hashToken(short)).toBe(m === "refuse" ? sha384(short) : sha256Hex(short));
      expect(h.newToken()).toHaveLength(m ? 64 : 43);
      expect(h.hash(h.newToken())).toMatch(m ? SHA384 : SHA256);
    }
  });

  it("recovery codes: both hashes are tried, except with refuse", () => {
    const [a, b] = [sha256Hex("x"), sha384("x")];
    expect(([null, "migrate", "refuse"] as const).map((m) => createTokenHasher(m).hashes("x"))).toEqual([[a, b], [b, a], [b]]);
  });

  it("matches by the mode, and never matches a missing row", () => {
    const h384 = sha384("abc");
    expect(h384).toBe("cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7"); // FIPS 180-4 example
    const accepts = (m: "migrate" | "refuse" | null) => [sha256Hex("abc"), h384].map((s) => createTokenHasher(m).matchesHash("abc", s));
    expect(accepts(null)).toEqual([true, true]);
    expect(accepts("migrate")).toEqual([true, true]);
    expect(accepts("refuse")).toEqual([false, true]);
    for (const m of [null, "migrate", "refuse"] as const) {
      const h = createTokenHasher(m);
      for (const bad of [null, "", "0".repeat(64), "0".repeat(96), "x"]) expect(h.matchesHash("abc", bad)).toBe(false);
    }
  });
});

describe("encrypted values", () => {
  it("v4 is written with the mode on; v3 is read with migrate only; v4 is read with the mode off", async () => {
    const [off, mig, ref] = [createSecretBox(SECRET), createSecretBox(SECRET, "totp", undefined, "migrate"), createSecretBox(SECRET, "totp", undefined, "refuse")];
    const [v3, v4] = [await off.encrypt("s", "a"), await mig.encrypt("s", "a")];
    expect([v3.slice(0, 3), v4.slice(0, 3), (await ref.encrypt("s")).slice(0, 3)]).toEqual(["v3.", "v4.", "v4."]);
    expect(await mig.decrypt(v3, "a")).toBe("s");
    for (const b of [off, mig, ref]) expect(await b.decrypt(v4, "a")).toBe("s");
    expect(await code(ref.decrypt(v3, "a"))).toBe("CONFIG_ERROR");
    expect(await code(ref.decrypt(v4, "b"))).toBe("CONFIG_ERROR");
    expect(await code(ref.decrypt(v3.replace("v3", "v4"), "a"))).toBe("CONFIG_ERROR");
    expect([off.needsReencrypt(v4), mig.needsReencrypt(v3), mig.needsReencrypt(v4)]).toEqual([true, true, false]);
  });

  it("a rotated secret still decrypts v4 values", async () => {
    const old = await createSecretBox(SECRET, "totp", undefined, "refuse").encrypt("s");
    const box = createSecretBox(["n".repeat(40), SECRET], "totp", undefined, "refuse");
    expect(await box.decrypt(old)).toBe("s");
    expect(box.needsReencrypt(old)).toBe(true);
  });

  it("localKms needs the option too, and follows it", async () => {
    expect(thrown(() => start(refuse, { kms: localKms(SECRET) })).message).toContain("localKms");
    expect(thrown(() => start(refuse, { kms: { ...localKms(SECRET) } })).message).toContain("localKms"); // a copy too
    expect(thrown(() => localKms(SECRET, "local", { cnsa2: "on" as never })).code).toBe("CONFIG_ERROR");
    start(refuse, { kms: localKms(SECRET, "local", { cnsa2: "refuse" }) });
    for (const [mode, other] of [[refuse, "migrate"], [migrate, "refuse"]] as const) {
      expect(thrown(() => start(mode, { kms: localKms(SECRET, "local", { cnsa2: other }) })).code).toBe("CONFIG_ERROR");
    }
    const custom: KeyManagementProvider = { keyId: "k", wrapKey: async () => "w", unwrapKey: async () => new Uint8Array(32) };
    start(migrate, { kms: custom });

    const box = (mode?: "migrate" | "refuse") => createSecretBox(undefined, "totp", localKms(SECRET, "local", mode ? { cnsa2: mode } : {}), mode ?? null);
    const [before, after] = [await box().encrypt("s"), await box("migrate").encrypt("s")];
    const wrapped = (v: string) => Buffer.from(v.split(".")[2]!, "base64url").toString();
    expect([wrapped(before).slice(0, 2), wrapped(after).slice(0, 2)]).toEqual(["2.", "3."]);
    expect(await box("migrate").decrypt(before)).toBe("s");
    expect(await code(box("refuse").decrypt(before))).toBe("CONFIG_ERROR");
    for (const m of [undefined, "migrate", "refuse"] as const) expect(await box(m).decrypt(after)).toBe("s");
    expect([box("migrate").needsReencrypt(before), box("migrate").needsReencrypt(after), box().needsReencrypt(before)]).toEqual([true, false, false]);
  });
});

describe("signed cookies and markers", () => {
  it("SHA-384 signatures verify only where that hash is accepted", async () => {
    const [s256, s384] = [await signJson(SECRET, { a: 1 }), await signJson(SECRET, { a: 1 }, "SHA-384")];
    expect(Buffer.from(s384.split(".")[1]!, "base64url")).toHaveLength(48);
    expect(await verifyJson(SECRET, s256)).toEqual({ a: 1 });
    expect(await verifyJson(SECRET, s384)).toBeNull();
    expect(await verifyJson(SECRET, s384, ["SHA-384", "SHA-256"])).toEqual({ a: 1 });
    expect(await verifyJson(SECRET, s256, ["SHA-384", "SHA-256"])).toEqual({ a: 1 });
    expect(await verifyJson(SECRET, s256, ["SHA-384"])).toBeNull();
    expect(await verifyJson(SECRET, `${s384}x`, ["SHA-384"])).toBeNull();
  });

  it.each([
    [undefined, 32],
    [migrate, 48],
    [refuse, 48],
  ])("the HTTP layer signs its state cookie as cnsa2 %j says, also for a copy of auth", async (mode, bytes) => {
    const cnsa2 = mode && { ...mode, exceptions: ["social-login" as const] };
    const auth = createAuthloom({ adapter: memoryAdapter(), secret: SECRET, ...(cnsa2 ? { cnsa2 } : {}) });
    const oauth = createOAuth(auth, { providers: [github({ clientId: "c", clientSecret: "s", redirectUri: "https://app.test/oauth/github/callback" })] });
    for (const a of [auth, { ...auth }, { ...auth.tenant("default") }, { ...auth, tenant: (id: string) => ({ ...auth.tenant(id) }) }] as Authloom[]) {
      const core = createCore(a, { secret: SECRET, oauth } as Parameters<typeof createCore>[1]);
      const r = await core.handle({ method: "GET", url: "https://app.test/oauth/github", path: "/oauth/github", header: () => null, body: {}, ip: null }, () => undefined);
      const cookie = r!.cookies.find((c) => c.includes("oauth"))!;
      const sig = decodeURIComponent(cookie.split(";")[0]!.split("=")[1]!).split(".")[1]!;
      expect(Buffer.from(sig, "base64url")).toHaveLength(bytes);
    }
  });

  it("the re-authentication marker has a SHA-384 form", () => {
    const [a, b] = (["sha256", "sha384"] as const).map((h) => Buffer.from(signKwAfter(h, SECRET, "t", "c", 1), "base64url").length);
    expect([a, b]).toEqual([32, 48]);
  });
});

describe("without the setting", () => {
  it("nothing changes: ES256, SHA-256, argon2id", async () => {
    const adapter = memoryAdapter();
    const auth = createAuthloom({ adapter, secret: SECRET, jwt: { issuer: ISS, audience: "api", privateKeyPem: es256 } });
    const { user, session } = await signUpOk(auth.signUp({ email: "a@example.com", password: PW }));
    expect((await adapter.getUserById(user.id))!.passwordHash).toMatch(/^\$argon2id\$/);
    expect((await adapter.listSessionsByUser(user.id)).find((s) => s.id === session.id)!.tokenHash).toMatch(SHA256);
    expect(decodeProtectedHeader((await auth.issueTokens(user.id)).accessToken).alg).toBe("ES256");
  });
});
