import { createLocalJWKSet, decodeJwt, jwtVerify } from "jose";
import { beforeEach, describe, expect, it } from "vitest";
import { sha256Hex } from "../../src/core/crypto.js";
import type { ProviderSessionInfo } from "../../src/provider/index.js";
import { authorizeUrl, basic, form, getCode, ISS, newClient, pkce, REDIRECT, setup, signedUp, type Harness } from "./helpers.js";
import { signUpOk } from "../core/helpers.js";

let h: Harness;
beforeEach(() => void (h = setup()));
type C = Awaited<ReturnType<typeof newClient>>;
const codeParams = (c: { code: string; verifier: string }) => ({ grant_type: "authorization_code", code: c.code, redirect_uri: REDIRECT, code_verifier: c.verifier });
const exchange = (c: C, params: Record<string, string | undefined>, ip?: string) => h.provider.token(form(params, basic(c.client.id, c.secret!), ip));
const confidential = () => newClient(h, { scopes: ["openid", "profile", "email", "offline_access"] });
const sec = (d: Date) => Math.floor(d.getTime() / 1000);

async function login(c: C, session?: ProviderSessionInfo) {
  const s = session ?? (await signedUp(h)).session;
  const g = await getCode(h, c.client.id, s, { scope: "openid offline_access" });
  const r = await exchange(c, codeParams(g));
  return { r, body: r.body as unknown as { id_token: string; access_token: string; refresh_token: string }, session: s };
}

describe("auth_time on refreshed ID tokens", () => {
  it("carries the original auth time through rotation into ID tokens", async () => {
    const c = await confidential();
    const { body, session } = await login(c);
    const original = sec(session.authTime);
    expect(decodeJwt(body.id_token).auth_time).toBe(original);
    const first = await h.adapter.getRefreshTokenByHash(sha256Hex(body.refresh_token));
    expect(first!.authTime!.getTime()).toBe(session.authTime.getTime());

    h.clock.advance(600_000);
    const r1 = await exchange(c, { grant_type: "refresh_token", refresh_token: body.refresh_token });
    expect(r1.status).toBe(200);
    const b1 = r1.body as unknown as { id_token: string; refresh_token: string };
    expect(decodeJwt(b1.id_token).auth_time).toBe(original);
    expect(decodeJwt(b1.id_token).iat).toBeGreaterThan(original);

    h.clock.advance(600_000);
    const r2 = await exchange(c, { grant_type: "refresh_token", refresh_token: b1.refresh_token });
    expect(decodeJwt((r2.body as unknown as { id_token: string }).id_token).auth_time).toBe(original);
  });
  it("omits auth_time when the refresh token has none", async () => {
    const c = await confidential();
    const { body } = await login(c);
    const row = (await h.adapter.getRefreshTokenByHash(sha256Hex(body.refresh_token)))!;
    // Simulate a token issued before auth_time was recorded.
    await h.adapter.createRefreshToken({ ...row, id: "legacy-1", tokenHash: sha256Hex("legacy-token"), authTime: null, usedAt: null });
    const r = await exchange(c, { grant_type: "refresh_token", refresh_token: "legacy-token" });
    expect(r.status).toBe(200);
    expect(decodeJwt((r.body as unknown as { id_token: string }).id_token)).not.toHaveProperty("auth_time");
  });
  it("first-party token issuing records the session start", async () => {
    const r = await signUpOk(h.auth.signUp({ email: "fp@example.com", password: "correct horse battery" }));
    h.clock.advance(5_000);
    const tokens = await h.auth.issueTokens(r.user.id, undefined, { amr: r.session.amr, authTime: r.session.createdAt });
    const row = await h.adapter.getRefreshTokenByHash(sha256Hex(tokens.refreshToken));
    expect(row!.authTime!.getTime()).toBe(r.session.createdAt.getTime());
    const rotated = await h.auth.refresh(tokens.refreshToken);
    const child = await h.adapter.getRefreshTokenByHash(sha256Hex(rotated.refreshToken));
    expect(child!.authTime!.getTime()).toBe(r.session.createdAt.getTime());
    const bare = await h.auth.issueTokens(r.user.id);
    expect((await h.adapter.getRefreshTokenByHash(sha256Hex(bare.refreshToken)))!.authTime).toBeNull();
  });
});

describe("acr", () => {
  it("is sfa for password-only and mfa when amr has otp or hwk", async () => {
    const c = await confidential();
    const jwks = createLocalJWKSet((await h.auth.getJwks()) as never);
    const { session } = await signedUp(h);
    const acrOf = async (amr: ProviderSessionInfo["amr"]) => {
      const { body } = await login(c, { ...session, amr });
      return (await jwtVerify(body.id_token, jwks, { issuer: ISS, audience: c.client.id })).payload.acr;
    };
    expect(await acrOf(["pwd"])).toBe("urn:authloom:acr:sfa");
    expect(await acrOf(["pwd", "otp"])).toBe("urn:authloom:acr:mfa");
    expect(await acrOf(["hwk"])).toBe("urn:authloom:acr:mfa");
    expect(await acrOf([])).toBe("urn:authloom:acr:sfa");
  });
  it("keeps acr on refreshed ID tokens", async () => {
    const c = await confidential();
    const { session } = await signedUp(h);
    const { body } = await login(c, { ...session, amr: ["pwd", "otp"] });
    const r = await exchange(c, { grant_type: "refresh_token", refresh_token: body.refresh_token });
    expect(decodeJwt((r.body as unknown as { id_token: string }).id_token).acr).toBe("urn:authloom:acr:mfa");
  });
  it("is advertised in discovery", () => {
    const d = h.provider.discovery() as { acr_values_supported: string[]; claims_supported: string[] };
    expect(d.acr_values_supported).toEqual(["urn:authloom:acr:sfa", "urn:authloom:acr:mfa"]);
    expect(d.claims_supported).toContain("acr");
  });
  it("accepts acr_values on authorize without rejecting", async () => {
    const c = await confidential();
    const { session } = await signedUp(h);
    const { challenge } = pkce();
    const r = await h.provider.authorize(authorizeUrl(c.client.id, { challenge, acr_values: "urn:authloom:acr:mfa urn:other" }), session);
    expect(r.type).toBe("redirect");
    expect(new URL((r as { url: string }).url).searchParams.get("code")).toBeTruthy();
  });
});

describe("client authentication throttling", () => {
  // The default budget is 300/min; use 60 here to keep the loops short.
  beforeEach(() => void (h = setup({ rateLimit: { limits: { clientAuth: { limit: 60, windowSeconds: 60 } } } })));
  const bad = (c: C, ip?: string) => h.provider.token(form({ grant_type: "client_credentials" }, basic(c.client.id, "wrong"), ip));

  it("returns 429 temporarily_unavailable with Retry-After after the budget is spent", async () => {
    const c = await confidential();
    for (let i = 0; i < 60; i++) expect((await bad(c)).status).toBe(401);
    const r = await bad(c);
    expect(r.status).toBe(429);
    expect(r.body).toMatchObject({ error: "temporarily_unavailable" });
    expect(r.body?.error_description).toBeTruthy();
    expect(Number(r.headers["Retry-After"])).toBeGreaterThan(0);
    // Failed attempts can't lock the real client out: correct credentials still authenticate
    // (the request then fails on the bogus code, not on client auth).
    const ok = await exchange(c, codeParams({ code: "x", verifier: "y" }));
    expect(ok.status).toBe(400);
    expect(ok.body).toMatchObject({ error: "invalid_grant" });
    expect(h.events.some((e) => e.type === "rate_limited" && e.action === "clientAuth")).toBe(true);
  });
  it("resets after the window", async () => {
    const c = await confidential();
    for (let i = 0; i < 61; i++) await bad(c);
    h.clock.advance(61_000);
    expect((await bad(c)).status).toBe(401);
  });
  it("throttles per client independently of other clients", async () => {
    const a = await confidential();
    const b = await confidential();
    for (let i = 0; i < 61; i++) await bad(a);
    expect((await bad(a)).status).toBe(429);
    expect((await bad(b)).status).toBe(401);
  });
  it("throttles every attempt from one IP, correct credentials included", async () => {
    const c = await confidential();
    for (let i = 0; i < 60; i++) await exchange(c, codeParams({ code: "x", verifier: "y" }), "203.0.113.7");
    const r = await exchange(c, codeParams({ code: "x", verifier: "y" }), "203.0.113.7");
    expect(r.status).toBe(429);
    expect((await exchange(c, codeParams({ code: "x", verifier: "y" }), "198.51.100.7")).status).toBe(400);
  });
  it("rejects overlong client ids without touching the limiter", async () => {
    const r = await h.provider.token(form({ grant_type: "client_credentials" }, basic("x".repeat(129), "s")));
    expect(r.status).toBe(401);
    expect(h.events.some((e) => e.type === "rate_limited")).toBe(false);
  });
  it("throttles per IP across clients", async () => {
    const a = await confidential();
    const b = await confidential();
    for (let i = 0; i < 30; i++) {
      await bad(a, "203.0.113.9");
      await bad(b, "203.0.113.9");
    }
    expect((await bad(a, "203.0.113.9")).status).toBe(429);
    expect((await bad(b, "203.0.113.9")).status).toBe(429);
    expect((await bad(b, "198.51.100.1")).status).toBe(401);
  });
  it("applies to revoke and introspect and shares the budget", async () => {
    const c = await confidential();
    for (let i = 0; i < 20; i++) {
      await bad(c);
      await h.provider.revoke(form({ token: "t" }, basic(c.client.id, "wrong")));
      await h.provider.introspect(form({ token: "t" }, basic(c.client.id, "wrong")));
    }
    const rv = await h.provider.revoke(form({ token: "t" }, basic(c.client.id, "wrong")));
    const it = await h.provider.introspect(form({ token: "t" }, basic(c.client.id, "wrong")));
    for (const r of [rv, it]) {
      expect(r.status).toBe(429);
      expect(r.body).toMatchObject({ error: "temporarily_unavailable" });
      expect(r.headers["Retry-After"]).toBeTruthy();
    }
  });
  it("is scoped to the tenant", async () => {
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const a = await confidential();
    for (let i = 0; i < 61; i++) await bad(a);
    const other = await newClient(h, { scopes: ["openid"] }, "acme");
    const r = await h.provider.tenant("acme").token(form({ grant_type: "client_credentials" }, basic(other.client.id, "wrong")));
    expect(r.status).toBe(401);
  });
  it("honours config.rateLimit.limits.clientAuth", async () => {
    h = setup({ rateLimit: { limits: { clientAuth: { limit: 2, windowSeconds: 60 } } } });
    const c = await confidential();
    await bad(c);
    await bad(c);
    expect((await bad(c)).status).toBe(429);
  });
});

describe("introspection token_type (RFC 7662)", () => {
  it("is Bearer for access tokens and absent for refresh tokens", async () => {
    const c = await confidential();
    const { body } = await login(c);
    const at = await h.provider.introspect(form({ token: body.access_token }, basic(c.client.id, c.secret!)));
    expect(at.body).toMatchObject({ active: true, token_type: "Bearer" });
    const rt = await h.provider.introspect(form({ token: body.refresh_token }, basic(c.client.id, c.secret!)));
    expect(rt.body).toMatchObject({ active: true });
    expect(rt.body).not.toHaveProperty("token_type");
  });
});
