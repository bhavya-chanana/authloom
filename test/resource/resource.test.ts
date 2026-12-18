import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";
import { readdirSync, readFileSync } from "node:fs";
import { createHmac, createPublicKey, generateKeyPairSync } from "node:crypto";
import express from "express";
import request from "supertest";
import { SignJWT, exportJWK, decodeProtectedHeader, generateKeyPair } from "jose";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { createResourceServer, ResourceServerError } from "../../src/resource/index.js";
import type { ResourceServer, VerifiedToken } from "../../src/resource/index.js";
import { requireToken } from "../../src/express/index.js";
import { withToken } from "../../src/next/index.js";
import { generateKeyPairPem } from "../../src/index.js";
import { basic, form, getCode, ISS, newClient, REDIRECT, setup, signedUp, type Harness } from "../provider/helpers.js";

let h: Harness;
beforeEach(() => void (h = setup({}, { extraScopes: ["api:read", "api:write"] })));

const rsFor = async (over: Partial<Parameters<typeof createResourceServer>[0]> = {}) =>
  createResourceServer({ issuer: ISS, audience: "api", jwks: (await h.auth.getJwks()) as { keys: never[] }, now: h.clock.now, ...over });

/** A machine token from the real provider (typ at+jwt). */
async function providerToken(scope = "api:read api:write", tenant?: string) {
  const p = tenant ? h.provider.tenant(tenant) : h.provider;
  const r = await p.clients.create({
    name: "svc",
    firstParty: true,
    redirectUris: [],
    scopes: ["api:read", "api:write"],
    grantTypes: ["client_credentials"],
  });
  const res = await p.token(form({ grant_type: "client_credentials", scope }, basic(r.client.id, r.clientSecret!)));
  expect(res.status).toBe(200);
  return { token: res.body!.access_token as string, clientId: r.client.id };
}

const code = (p: Promise<unknown>) =>
  p.then(
    () => "ok",
    (e: { code?: string; status?: number }) => `${e.code}/${e.status}`,
  );

describe("resource server: provider access tokens (at+jwt)", () => {
  it("verifies and maps claims", async () => {
    const rs = await rsFor();
    const { token, clientId } = await providerToken("api:read");
    const t = await rs.verify(token);
    expect(t).toMatchObject({ clientId, tid: "default", scopes: ["api:read"], amr: [] });
    expect(typeof t.sub).toBe("string");
    expect(t.claims.iss).toBe(ISS);
    expect(decodeProtectedHeader(token).typ).toBe("at+jwt");
  });

  it("returns user, amr and tenant for an authorization-code token", async () => {
    const rs = await rsFor();
    const c = await newClient(h, { scopes: ["openid", "api:read"], grantTypes: ["authorization_code"] });
    const { session, user } = await signedUp(h);
    const g = await getCode(h, c.client.id, session, { scope: "openid api:read" });
    const r = await h.provider.token(
      form({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier }, basic(c.client.id, c.secret!)),
    );
    const at = await rs.verify(r.body!.access_token as string, { scopes: ["api:read"] });
    expect(at).toMatchObject({ sub: user.id, clientId: c.client.id, tid: "default", scopes: ["openid", "api:read"], amr: ["pwd"] });
    // the ID token of the same flow shares the signing key but is never an access token
    await expect(rs.verify(r.body!.id_token as string)).rejects.toMatchObject({ code: "invalid_token" });
    await expect(rsFor({ acceptFirstPartyTokens: false }).then((x) => x.verify(r.body!.id_token as string))).rejects.toMatchObject({ code: "invalid_token" });
  });

  it("checks issuer, audience (string and array) and per-tenant issuers", async () => {
    const { token } = await providerToken();
    expect(await code((await rsFor({ issuer: "https://other.test" })).verify(token))).toBe("invalid_token/401");
    expect(await code((await rsFor({ audience: "other-api" })).verify(token))).toBe("invalid_token/401");
    expect(await code((await rsFor({ audience: ["x", "api"], issuer: ["https://nope.test", ISS] })).verify(token))).toBe("ok");

    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = await providerToken("api:read", "acme");
    const only = await rsFor();
    expect(await code(only.verify(acme.token))).toBe("invalid_token/401"); // issuer is ISS/t/acme
    const both = await rsFor({ issuer: [ISS, `${ISS}/t/acme`] });
    expect(await both.verify(acme.token)).toMatchObject({ tid: "acme", clientId: acme.clientId });
  });

  it("rejects expired tokens, honours tolerance, and rejects tampering", async () => {
    const rs = await rsFor({ clockToleranceSeconds: 5 });
    const { token } = await providerToken();
    h.clock.advance(900 * 1000 + 3000);
    expect(await code(rs.verify(token))).toBe("ok"); // inside tolerance
    h.clock.advance(5000);
    const err = (await rs.verify(token).catch((e: unknown) => e)) as ResourceServerError;
    expect(err).toBeInstanceOf(ResourceServerError);
    expect(err).toMatchObject({ code: "invalid_token", status: 401, description: "The access token expired" });
    const parts = token.split(".");
    const bad = `${parts[0]}.${parts[1]}.${parts[2]!.slice(0, -2)}${parts[2]!.endsWith("AA") ? "BB" : "AA"}`;
    expect(await code((await rsFor()).verify(bad))).toBe("invalid_token/401");
    expect(await code((await rsFor()).verify("garbage"))).toBe("invalid_token/401");
    expect(await code((await rsFor()).verify(""))).toBe("invalid_token/401");
  });

  it("checks scopes: all of `scopes`, any of `anyScopes`, and both together", async () => {
    const rs = await rsFor();
    const { token } = await providerToken("api:read");
    expect(await code(rs.verify(token, { scopes: ["api:read"] }))).toBe("ok");
    expect(await code(rs.verify(token, { anyScopes: ["api:write", "api:read"] }))).toBe("ok");
    expect(await code(rs.verify(token, { scopes: ["api:read", "api:write"] }))).toBe("insufficient_scope/403");
    expect(await code(rs.verify(token, { anyScopes: ["api:write", "admin"] }))).toBe("insufficient_scope/403");
    expect(await code(rs.verify(token, { scopes: ["api:read"], anyScopes: ["admin"] }))).toBe("insufficient_scope/403");
    const e = (await rs.verify(token, { scopes: ["api:write"], anyScopes: ["a", "b"] }).catch((x: unknown) => x)) as ResourceServerError;
    expect(e.wwwAuthenticate).toBe(
      'Bearer realm="authloom", error="insufficient_scope", error_description="The token does not carry the required scope", scope="api:write a b"',
    );
    await expect(rs.verify(token, { anyScopes: [] })).rejects.toThrow(/anyScopes/);
  });

  it("invalid_token challenge header carries error and description", async () => {
    const rs = await rsFor();
    const e = (await rs.verify("garbage").catch((x: unknown) => x)) as ResourceServerError;
    expect(e.wwwAuthenticate).toBe('Bearer realm="authloom", error="invalid_token", error_description="The access token is invalid"');
    expect(e.body).toEqual({ error: "invalid_token", error_description: "The access token is invalid" });
  });
});

describe("resource server: first-party tokens (typ JWT)", () => {
  it("accepts them by default and maps claims; scope absent means []", async () => {
    const rs = await rsFor();
    const { user } = await signedUp(h);
    const pair = await h.auth.issueTokens(user.id);
    const t = await rs.verify(pair.accessToken);
    expect(t).toMatchObject({ sub: user.id, tid: "default", clientId: null, scopes: [], amr: expect.any(Array) });
    expect(await code(rs.verify(pair.accessToken, { scopes: ["api:read"] }))).toBe("insufficient_scope/403");
    // an extra `scope` claim is mapped
    const scoped = await h.auth.issueTokens(user.id, { scope: "api:read api:write" });
    expect((await rs.verify(scoped.accessToken)).scopes).toEqual(["api:read", "api:write"]);
  });

  it("rejects them when acceptFirstPartyTokens is false, but still accepts at+jwt", async () => {
    const rs = await rsFor({ acceptFirstPartyTokens: false });
    const { user } = await signedUp(h);
    expect(await code(rs.verify((await h.auth.issueTokens(user.id)).accessToken))).toBe("invalid_token/401");
    expect(await code(rs.verify((await providerToken()).token))).toBe("ok");
  });
});

describe("resource server: hardening", () => {
  const { privateKeyPem } = generateKeyPairPem("ES256");
  it("rejects alg none, HS256 confusion with the public key, and unknown typ", async () => {
    const rs = await rsFor();
    const jwks = (await h.auth.getJwks()) as { keys: Array<Record<string, unknown>> };
    const iat = Math.floor(h.clock.now().getTime() / 1000);
    const claims = { sub: "u", scope: "api:read", client_id: "c" };
    const common = (s: SignJWT) => s.setIssuer(ISS).setAudience("api").setIssuedAt(iat).setExpirationTime(iat + 600).setJti("j");

    // none
    const none = `${Buffer.from(JSON.stringify({ alg: "none", typ: "at+jwt" })).toString("base64url")}.${Buffer.from(JSON.stringify({ ...claims, iss: ISS, aud: "api", iat, exp: iat + 600 })).toString("base64url")}.`;
    expect(await code(rs.verify(none))).toBe("invalid_token/401");

    // HS256 signed with the public JWK material as the HMAC secret (classic confusion attack)
    const pubPem = createPublicKey({ key: jwks.keys[0] as never, format: "jwk" }).export({ type: "spki", format: "pem" }) as string;
    const header = Buffer.from(JSON.stringify({ alg: "HS256", typ: "at+jwt", kid: jwks.keys[0]!.kid })).toString("base64url");
    const body = Buffer.from(JSON.stringify({ ...claims, iss: ISS, aud: "api", iat, exp: iat + 600 })).toString("base64url");
    const sig = createHmac("sha256", pubPem).update(`${header}.${body}`).digest("base64url");
    expect(await code(rs.verify(`${header}.${body}.${sig}`))).toBe("invalid_token/401");

    // validly signed by an unrelated key
    const evil = await common(new SignJWT(claims).setProtectedHeader({ alg: "ES256", typ: "at+jwt", kid: jwks.keys[0]!.kid as string })).sign(
      (await import("node:crypto")).createPrivateKey(privateKeyPem),
    );
    expect(await code(rs.verify(evil))).toBe("invalid_token/401");
  });

  it("rejects missing sub/exp/iat and a wrong typ even when signed by the real key", async () => {
    const { token } = await providerToken();
    const rs = await rsFor();
    expect(await code(rs.verify(token))).toBe("ok");
    // re-signing is only possible through the service; use signJwt via the auth jwt service for odd shapes
    const internals = (await import("../../src/core/context.js")).getInternals(h.auth);
    const svc = await internals.jwtService();
    const mk = (claims: Record<string, unknown>, typ?: string, subject?: string) =>
      svc.signJwt(claims, { issuer: ISS, audience: "api", expiresInSeconds: 600, ...(typ ? { typ } : {}), ...(subject ? { subject } : {}) });
    expect(await code(rs.verify(await mk({ scope: "x" }, "at+jwt")))).toBe("invalid_token/401"); // no sub
    expect(await code(rs.verify(await mk({ scope: "x" }, "oauth-state+jwt", "u")))).toBe("invalid_token/401"); // other typ
    expect(await code(rs.verify(await mk({ scope: "x" }, "at+jwt", "u")))).toBe("ok");
    expect(await code(rs.verify(await mk({ scope: "x", nonce: "n" }, "JWT", "u")))).toBe("invalid_token/401"); // id-token shaped
    expect(await code(rs.verify(await mk({ scope: "x", azp: "c" }, "JWT", "u")))).toBe("invalid_token/401"); // id-token shaped, no nonce
    expect(await code(rs.verify(await mk({ scope: "x" }, "application/at+jwt", "u")))).toBe("ok");
  });

  it("validates configuration", async () => {
    const jwks = (await h.auth.getJwks()) as { keys: never[] };
    const base = { issuer: ISS, audience: "api" };
    expect(() => createResourceServer({ ...base })).toThrow(/exactly one/);
    expect(() => createResourceServer({ ...base, jwks, jwksUri: "https://a.test/jwks" })).toThrow(/exactly one/);
    expect(() => createResourceServer({ ...base, jwksUri: "http://auth.example.com/jwks" })).toThrow(/https/);
    expect(() => createResourceServer({ ...base, jwksUri: "nope" })).toThrow(/valid URL/);
    expect(() => createResourceServer({ issuer: [], audience: "api", jwks })).toThrow(/issuer/);
    expect(() => createResourceServer({ ...base, audience: "", jwks })).toThrow(/audience/);
    expect(() => createResourceServer({ ...base, jwks: { keys: [{ kty: "oct", k: "c2VjcmV0" } as never] } })).toThrow(/asymmetric/);
    expect(() => createResourceServer({ ...base, jwks: { keys: [] } })).toThrow(/non-empty/);
    expect(() => createResourceServer({ ...base, jwks: { keys: [{ kty: "EC", crv: "P-256", x: "a", y: "b", alg: "HS256" } as never] } })).toThrow(/alg/);
    expect(() => createResourceServer({ ...base, jwksUri: "https://auth.example.com/jwks" })).not.toThrow();
    expect(() => createResourceServer({ ...base, jwksUri: "http://localhost:1/jwks" })).not.toThrow();
  });

  it("works with a key set from rotation (kid selection)", async () => {
    const a = generateKeyPairPem("ES256").privateKeyPem;
    const b = generateKeyPairPem("ES256").privateKeyPem;
    const h1 = setup({ jwt: { issuer: ISS, audience: "api", keys: [{ privateKeyPem: a, status: "verify-only" }, { privateKeyPem: b }] } });
    const { user } = await signedUp(h1);
    const { accessToken } = await h1.auth.issueTokens(user.id);
    const rs = createResourceServer({ issuer: ISS, audience: "api", jwks: (await h1.auth.getJwks()) as { keys: never[] }, now: h1.clock.now });
    expect((await h1.auth.getJwks()).keys).toHaveLength(2);
    expect((await rs.verify(accessToken)).sub).toBe(user.id);
  });
});

describe("resource server: remote JWKS", () => {
  let server: Server;
  let hits = 0;
  let url = "";
  let body = "{}";
  beforeEach(async () => {
    hits = 0;
    server = createServer((req, res) => {
      if (req.url === "/jwks.json") {
        hits++;
        res.writeHead(200, { "Content-Type": "application/json" }).end(body);
      } else res.writeHead(404).end();
    });
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks.json`;
  });
  afterEach(() => new Promise<void>((r) => server.close(() => r())));

  it("fetches, caches and verifies", async () => {
    body = JSON.stringify(await h.auth.getJwks());
    const rs = createResourceServer({ issuer: ISS, audience: "api", jwksUri: url, now: h.clock.now });
    const { token, clientId } = await providerToken();
    expect((await rs.verify(token)).clientId).toBe(clientId);
    await rs.verify(token);
    expect(hits).toBe(1);
  });

  it("rejects a token whose kid is not in the JWKS, and fails closed when the JWKS is unreachable", async () => {
    const other = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const jwk = { ...(await exportJWK(other.publicKey)), kid: "other", alg: "ES256", use: "sig" };
    body = JSON.stringify({ keys: [jwk] });
    const rs = createResourceServer({ issuer: ISS, audience: "api", jwksUri: url, now: h.clock.now });
    const { token } = await providerToken();
    expect(await code(rs.verify(token))).toBe("invalid_token/401");

    const down = createResourceServer({ issuer: ISS, audience: "api", jwksUri: "http://127.0.0.1:1/jwks.json", now: h.clock.now });
    const err = await down.verify(token).catch((e: unknown) => e);
    expect(err).toBeInstanceOf(Error);
    expect(err).not.toBeInstanceOf(ResourceServerError); // an outage is not a bad token, and is never a pass
  });
});

describe("resource server: algorithms pin", () => {
  let server: Server;
  let url = "";
  beforeEach(async () => {
    server = createServer((_req, res) => void res.writeHead(200, { "Content-Type": "application/json" }).end(JSON.stringify({ keys: jwksKeys })));
    await new Promise<void>((r) => server.listen(0, "127.0.0.1", r));
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}/jwks.json`;
  });
  afterEach(() => new Promise<void>((r) => server.close(() => r())));
  let jwksKeys: unknown[] = [];

  async function tokenFor(alg: "ES256" | "EdDSA") {
    const { publicKey, privateKey } = await generateKeyPair(alg, { extractable: true });
    const jwk = { ...(await exportJWK(publicKey)), kid: alg, use: "sig" }; // no `alg`: the default list would accept both
    const now = Math.floor(Date.now() / 1000);
    const token = await new SignJWT({ client_id: "c" })
      .setProtectedHeader({ alg, typ: "at+jwt", kid: alg })
      .setIssuer(ISS).setAudience("api").setSubject("u").setIssuedAt(now).setExpirationTime(now + 600).setJti("j")
      .sign(privateKey);
    return { token, jwk };
  }

  it("with jwksUri, `algorithms` rejects a valid token of another alg from the same JWKS", async () => {
    const es = await tokenFor("ES256");
    const ed = await tokenFor("EdDSA");
    jwksKeys = [es.jwk, ed.jwk];
    const rs = createResourceServer({ issuer: ISS, audience: "api", jwksUri: url, algorithms: ["EdDSA"] });
    expect(await code(rs.verify(es.token))).toBe("invalid_token/401");
    expect((await rs.verify(ed.token)).sub).toBe("u");
    const open = createResourceServer({ issuer: ISS, audience: "api", jwksUri: url });
    expect((await open.verify(es.token)).sub).toBe("u"); // default unchanged
  });

  it("with jwks, `algorithms` narrows the declared algs", async () => {
    const es = await tokenFor("ES256");
    const ed = await tokenFor("EdDSA");
    const rs = createResourceServer({ issuer: ISS, audience: "api", jwks: { keys: [es.jwk, ed.jwk] } as never, algorithms: ["EdDSA"] });
    expect(await code(rs.verify(es.token))).toBe("invalid_token/401");
    expect((await rs.verify(ed.token)).sub).toBe("u");
  });

  it("rejects invalid `algorithms` at construction", async () => {
    const es = await tokenFor("ES256");
    const base = { issuer: ISS, audience: "api" };
    expect(() => createResourceServer({ ...base, jwksUri: url, algorithms: [] })).toThrow(/algorithms/);
    expect(() => createResourceServer({ ...base, jwksUri: url, algorithms: ["HS256"] })).toThrow(/algorithms/);
    expect(() => createResourceServer({ ...base, jwks: { keys: [{ ...es.jwk, alg: "ES256" }] } as never, algorithms: ["EdDSA"] })).toThrow(/algorithms/);
  });
});

describe("resource server: fromRequest", () => {
  const get = async () => (await rsFor()).fromRequest;
  const req = (authorization?: string) => new Request("https://api.test/x", authorization ? { headers: { authorization } } : {});

  it("extracts a Bearer token from Fetch requests and from Node header objects", async () => {
    const from = await get();
    expect(from(req("Bearer abc.def.ghi"))).toBe("abc.def.ghi");
    expect(from(req("bearer abc.def.ghi"))).toBe("abc.def.ghi");
    expect(from({ headers: { authorization: "Bearer abc" } })).toBe("abc");
    expect(from({ headers: { Authorization: "Bearer abc" } })).toBe("abc");
    expect(from({ headers: new Headers({ authorization: "Bearer abc" }) })).toBe("abc");
  });

  it("missing credentials or another scheme: 401 with a plain challenge (no error param)", async () => {
    const from = await get();
    for (const r of [req(), req("Basic dXNlcjpwdw=="), req("Token abc"), { headers: {} }]) {
      const e = (() => {
        try {
          from(r);
        } catch (x) {
          return x as ResourceServerError;
        }
        throw new Error("expected throw");
      })();
      expect(e).toBeInstanceOf(ResourceServerError);
      expect(e.status).toBe(401);
      expect(e.wwwAuthenticate).toBe('Bearer realm="authloom"');
    }
  });

  it("malformed Bearer values are invalid_token with the error param", async () => {
    const from = await get();
    for (const v of ["Bearer", "Bearer ", "Bearer a b", "Bearer a,b", `Bearer ${"a".repeat(20_000)}`]) {
      expect(() => from(req(v))).toThrow(ResourceServerError);
    }
    expect(() => from({ headers: { authorization: ["Bearer a", "Bearer b"] } })).toThrow(ResourceServerError);
    try {
      from(req("Bearer a b"));
    } catch (e) {
      expect((e as ResourceServerError).wwwAuthenticate).toContain('error="invalid_token"');
    }
  });
});

describe("edge safety", () => {
  it("src/resource has no Node built-in imports", () => {
    const dir = new URL("../../src/resource/", import.meta.url);
    const files = readdirSync(dir).filter((f) => f.endsWith(".ts"));
    expect(files.length).toBeGreaterThan(0);
    for (const f of files) {
      const src = readFileSync(new URL(f, dir), "utf8");
      const specs = [...src.matchAll(/(?:from|import)\s*\(?\s*["']([^"']+)["']/g)].map((m) => m[1]!);
      for (const s of specs) {
        expect(s.startsWith("node:"), `${f} imports ${s}`).toBe(false);
        expect(["jose"].includes(s) || s.startsWith("."), `${f} imports ${s}`).toBe(true);
      }
    }
  });
});

describe("express requireToken", () => {
  async function app(opts?: Parameters<typeof requireToken>[1], rs?: ResourceServer) {
    const a = express();
    a.get("/api", requireToken(rs ?? (await rsFor()), opts), (req, res) => void res.json({ sub: req.authloomToken!.sub, scopes: req.authloomToken!.scopes }));
    return a;
  }

  it("lets a valid token through and sets req.authloomToken", async () => {
    const { token } = await providerToken("api:read");
    const res = await request(await app({ scopes: ["api:read"] })).get("/api").set("Authorization", `Bearer ${token}`);
    expect(res.status).toBe(200);
    expect(res.body.scopes).toEqual(["api:read"]);
  });

  it("401 without a token (plain challenge), 401 invalid_token, 403 insufficient_scope", async () => {
    const a = await app({ scopes: ["api:write"] });
    const none = await request(a).get("/api");
    expect(none.status).toBe(401);
    expect(none.headers["www-authenticate"]).toBe('Bearer realm="authloom"');
    expect(none.body.error).toBe("invalid_token");

    const bad = await request(a).get("/api").set("Authorization", "Bearer abc.def.ghi");
    expect(bad.status).toBe(401);
    expect(bad.headers["www-authenticate"]).toMatch(/^Bearer realm="authloom", error="invalid_token", error_description="/);
    expect(bad.body).toEqual({ error: "invalid_token", error_description: "The access token is invalid" });

    const { token } = await providerToken("api:read");
    const low = await request(a).get("/api").set("Authorization", `Bearer ${token}`);
    expect(low.status).toBe(403);
    expect(low.headers["www-authenticate"]).toMatch(/error="insufficient_scope".*scope="api:write"$/);
    expect(low.body.error).toBe("insufficient_scope");
    expect(low.headers["cache-control"]).toBe("no-store");
  });

  it("rejects an empty anyScopes at setup and passes infrastructure errors to next(err)", async () => {
    expect(() => requireToken({} as ResourceServer, { anyScopes: [] })).toThrow(/anyScopes/);
    const boom = { fromRequest: () => "t", verify: async () => Promise.reject(new Error("jwks down")) } as unknown as ResourceServer;
    const res = await request(await app(undefined, boom)).get("/api").set("Authorization", "Bearer t");
    expect(res.status).toBe(500);
  });
});

describe("next withToken", () => {
  const call = async (opts: Parameters<typeof withToken>[2], auth?: string) => {
    let seen: VerifiedToken | undefined;
    let seenCtx: unknown;
    const handler = withToken(
      await rsFor(),
      (_req, token, ctx: { params: string }) => {
        seen = token;
        seenCtx = ctx;
        return Response.json({ sub: token.sub });
      },
      opts,
    );
    const res = await handler(new Request("https://api.test/x", auth ? { headers: { authorization: auth } } : {}), { params: "p" });
    return { res, seen, seenCtx };
  };

  it("passes the verified token as the second argument and the context as the third", async () => {
    const { token, clientId } = await providerToken("api:read");
    const { res, seen, seenCtx } = await call({ anyScopes: ["api:read", "api:write"] }, `Bearer ${token}`);
    expect(res.status).toBe(200);
    expect(seen).toMatchObject({ clientId, scopes: ["api:read"] });
    expect(seenCtx).toEqual({ params: "p" });
  });

  it("answers 401 and 403 with RFC 6750 headers and never calls the handler", async () => {
    const none = await call({}, undefined);
    expect(none.res.status).toBe(401);
    expect(none.res.headers.get("www-authenticate")).toBe('Bearer realm="authloom"');
    expect(none.seen).toBeUndefined();

    const bad = await call({}, "Bearer abc.def.ghi");
    expect(bad.res.status).toBe(401);
    expect(bad.res.headers.get("www-authenticate")).toContain('error="invalid_token"');
    expect(await bad.res.json()).toMatchObject({ error: "invalid_token" });

    const { token } = await providerToken("api:read");
    const low = await call({ scopes: ["api:write"] }, `Bearer ${token}`);
    expect(low.res.status).toBe(403);
    expect(low.res.headers.get("www-authenticate")).toMatch(/error="insufficient_scope".*scope="api:write"$/);
    expect(low.res.headers.get("cache-control")).toBe("no-store");
    expect(low.seen).toBeUndefined();
  });

  it("rethrows unexpected errors instead of answering", async () => {
    const boom = { fromRequest: () => "t", verify: async () => Promise.reject(new Error("jwks down")) } as unknown as ResourceServer;
    await expect(withToken(boom, () => new Response("ok"))(new Request("https://api.test/x"), undefined)).rejects.toThrow("jwks down");
  });
});

const mldsa = await generateKeyPair("ML-DSA-65").then(() => true, () => false);
describe.skipIf(!mldsa)("resource server: ML-DSA-65 tokens", () => {
  async function setupPq(declareAlg: boolean) {
    const { publicKey, privateKey } = await generateKeyPair("ML-DSA-65");
    const jwk = { ...(await exportJWK(publicKey)), kid: "pq", use: "sig", ...(declareAlg ? { alg: "ML-DSA-65" } : {}) };
    const now = Math.floor(Date.now() / 1000);
    const token = await new SignJWT({ scope: "api:read", client_id: "c" })
      .setProtectedHeader({ alg: "ML-DSA-65", typ: "at+jwt", kid: "pq" })
      .setIssuer(ISS).setAudience("api").setSubject("u").setIssuedAt(now).setExpirationTime(now + 600).setJti("j")
      .sign(privateKey);
    return { token, rs: createResourceServer({ issuer: ISS, audience: "api", jwks: { keys: [jwk] } as never }) };
  }
  it("verifies with a declared alg", async () => {
    const { token, rs } = await setupPq(true);
    expect((await rs.verify(token)).sub).toBe("u");
  });
  it("verifies via the default list when the JWKS has no alg", async () => {
    const { token, rs } = await setupPq(false);
    expect((await rs.verify(token)).sub).toBe("u");
  });
  it("rejects a tampered token", async () => {
    const { token, rs } = await setupPq(true);
    const [h, , s] = token.split(".");
    const body = Buffer.from(JSON.stringify({ sub: "attacker", iss: ISS, aud: "api", exp: 9999999999, iat: 1 })).toString("base64url");
    expect(await code(rs.verify(`${h}.${body}.${s}`))).toBe("invalid_token/401");
  });
});
