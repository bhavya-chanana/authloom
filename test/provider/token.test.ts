import { createHash } from "node:crypto";
import { createLocalJWKSet, decodeProtectedHeader, jwtVerify } from "jose";
import { beforeEach, describe, expect, it } from "vitest";
import { sha256Hex } from "../../src/core/crypto.js";
import { authorizeUrl, basic, code as errCode, expectNoStore, form, getCode, ISS, newClient, pkce, q, REDIRECT, setup, signedUp, type Harness } from "./helpers.js";

let h: Harness;
beforeEach(() => void (h = setup({}, { extraScopes: ["api:read", "api:write"] })));

interface Tok { access_token: string; id_token: string; refresh_token: string; scope: string }
type C = Awaited<ReturnType<typeof newClient>>;
const codeParams = (c: { code: string; verifier: string }, extra: Record<string, string | undefined> = {}) => ({
  grant_type: "authorization_code",
  code: c.code,
  redirect_uri: REDIRECT,
  code_verifier: c.verifier,
  ...extra,
});
const exchange = (c: C, params: Record<string, string | undefined>) => h.provider.token(form(params, basic(c.client.id, c.secret!)));
const refresh = (c: C, token: string, extra: Record<string, string> = {}) => exchange(c, { grant_type: "refresh_token", refresh_token: token, ...extra });
const err = (r: { body: Record<string, unknown> | null }) => r.body?.error;

async function flow(c: C, scope = "openid profile email offline_access", extra: Record<string, string | undefined> = {}) {
  const { session, user } = await signedUp(h, `u${Math.random().toString(36).slice(2)}@example.com`);
  const g = await getCode(h, c.client.id, session, { scope, nonce: "n-1", ...extra });
  const r = await exchange(c, codeParams(g));
  return { r, g, session, user, body: r.body as unknown as Tok };
}
const confidential = (over = {}) => newClient(h, { scopes: ["openid", "profile", "email", "offline_access", "api:read", "api:write"], grantTypes: ["authorization_code", "refresh_token", "client_credentials"], ...over });

describe("token: authorization_code", () => {
  it("issues access, id and refresh tokens with no-store headers", async () => {
    const c = await confidential();
    const { r, body, user } = await flow(c);
    expect(r.status).toBe(200);
    expect(expectNoStore(r)).toBe(true);
    expect(r.headers["Content-Type"]).toBe("application/json");
    expect(body).toMatchObject({ token_type: "Bearer", expires_in: 900, scope: "openid profile email offline_access" });
    expect(body.refresh_token).toBeTruthy();

    const jwks = createLocalJWKSet((await h.auth.getJwks()) as never);
    const at = await jwtVerify(body.access_token, jwks, { issuer: ISS, audience: "api", typ: "at+jwt" });
    expect(at.payload).toMatchObject({ sub: user.id, client_id: c.client.id, scope: "openid profile email offline_access", tid: "default", amr: ["pwd"] });
    expect(at.payload.jti).toBeTruthy();
    expect(decodeProtectedHeader(body.access_token)).toMatchObject({ typ: "at+jwt", alg: "ES256" });

    const idt = await jwtVerify(body.id_token, jwks, { issuer: ISS, audience: c.client.id });
    const atHash = createHash("sha256").update(body.access_token).digest().subarray(0, 16).toString("base64url");
    expect(idt.payload).toMatchObject({
      sub: user.id, azp: c.client.id, nonce: "n-1", amr: ["pwd"], tid: "default", at_hash: atHash,
      name: "Ann Lee", email: user.email, email_verified: false,
    });
    expect(idt.payload.auth_time).toBe(Math.floor(h.clock.now().getTime() / 1000));
    expect(idt.payload.exp! - idt.payload.iat!).toBe(3600);
    expect(idt.payload.picture).toBeUndefined();
    expect(h.events.filter((e) => e.type === "client.token_issued")).toEqual([{ type: "client.token_issued", tenantId: "default", clientId: c.client.id, userId: user.id, grantType: "authorization_code" }]);
    const rt = await h.adapter.getRefreshTokenByHash(sha256Hex(body.refresh_token));
    expect(rt).toMatchObject({ clientId: c.client.id, scope: "openid profile email offline_access", amr: ["pwd"], userId: user.id });
  });
  it("only includes ID token for openid, claims per scope, and refresh token for offline_access", async () => {
    const c = await confidential();
    const jwks = createLocalJWKSet((await h.auth.getJwks()) as never);
    const only = (await flow(c, "openid")).body;
    expect(only.refresh_token).toBeUndefined();
    const p = (await jwtVerify(only.id_token, jwks, { audience: c.client.id })).payload;
    expect(p.name).toBeUndefined();
    expect(p.email).toBeUndefined();
    const noOpenid = (await flow(c, "api:read")).body;
    expect(noOpenid.id_token).toBeUndefined();
    expect(noOpenid.refresh_token).toBeUndefined();
    const noRefreshGrant = await newClient(h, { grantTypes: ["authorization_code"], scopes: ["openid", "offline_access"] });
    expect((await flow(noRefreshGrant, "openid offline_access")).body.refresh_token).toBeUndefined();
  });
  it("applies extraClaims but never lets them override core claims", async () => {
    const h2 = setup({}, { extraClaims: ({ userId, clientId }) => ({ roles: ["admin"], sub: "evil", iss: "evil", u: userId, c: clientId }) });
    const c = await newClient(h2);
    const { session, user } = await signedUp(h2);
    const g = await getCode(h2, c.client.id, session);
    const r = await h2.provider.token(form(codeParams(g), basic(c.client.id, c.secret!)));
    const jwks = createLocalJWKSet((await h2.auth.getJwks()) as never);
    const p = (await jwtVerify(r.body!.id_token as string, jwks, { issuer: ISS, audience: c.client.id })).payload;
    expect(p).toMatchObject({ sub: user.id, roles: ["admin"], u: user.id, c: c.client.id });
  });
  it("verifies PKCE and the redirect URI", async () => {
    const c = await confidential();
    const { session } = await signedUp(h);
    const mk = () => getCode(h, c.client.id, session);
    const g1 = await mk();
    expect(err(await exchange(c, codeParams(g1, { code_verifier: "x".repeat(43) })))).toBe("invalid_grant");
    expect(err(await exchange(c, codeParams(g1, { code_verifier: undefined })))).toBe("invalid_grant");
    expect(err(await exchange(c, codeParams(g1, { code_verifier: "short" })))).toBe("invalid_grant");
    expect(err(await exchange(c, codeParams(g1, { redirect_uri: "https://app.test/other" })))).toBe("invalid_grant");
    expect(err(await exchange(c, codeParams(g1, { redirect_uri: undefined })))).toBe("invalid_grant");
    // Failed attempts do not burn the code.
    expect((await exchange(c, codeParams(g1))).status).toBe(200);
  });
  it("rejects missing, unknown and expired codes", async () => {
    const c = await confidential();
    const { session } = await signedUp(h);
    expect(err(await exchange(c, { grant_type: "authorization_code" }))).toBe("invalid_request");
    expect(err(await exchange(c, codeParams({ code: "nope", verifier: "x".repeat(43) })))).toBe("invalid_grant");
    const g = await getCode(h, c.client.id, session);
    h.clock.advance(61_000);
    expect(err(await exchange(c, codeParams(g)))).toBe("invalid_grant");
  });
  it("makes codes single use and revokes the refresh family on reuse", async () => {
    const c = await confidential();
    const { r, g, body, user } = await flow(c);
    expect(r.status).toBe(200);
    const again = await exchange(c, codeParams(g));
    expect(again.status).toBe(400);
    expect(err(again)).toBe("invalid_grant");
    expect(expectNoStore(again)).toBe(true);
    expect((await refresh(c, body.refresh_token)).status).toBe(400);
    expect(h.events).toContainEqual(expect.objectContaining({ type: "token.reuse_detected", userId: user.id }));
  });
  it("a login on a session older than 30 days gets a refresh token that works", async () => {
    h = setup({ session: { ttlSeconds: 90 * 86_400 } }, { extraScopes: ["api:read", "api:write"] });
    const c = await confidential();
    const { session } = await signedUp(h);
    h.clock.advance(36 * 86_400_000);
    const r = await exchange(c, codeParams(await getCode(h, c.client.id, session, { scope: "openid offline_access" })));
    expect((await refresh(c, r.body!.refresh_token as string)).status).toBe(200);
  });
  it("a family rotated every day ends 30 days after the sign-in, and a 0.8.0 row 30 days after it was issued", async () => {
    const c = await confidential();
    const { session, user } = await signedUp(h);
    let r = await exchange(c, codeParams(await getCode(h, c.client.id, session, { scope: "openid offline_access" })));
    for (let d = 1; d < 30; d++) {
      h.clock.advance(86_400_000);
      r = await refresh(c, r.body!.refresh_token as string);
      expect(r.status).toBe(200);
    }
    const row = await h.adapter.getRefreshTokenByHash(sha256Hex(r.body!.refresh_token as string));
    expect(row!.expiresAt.getTime()).toBe(session.authTime.getTime() + 30 * 86_400_000);
    h.clock.advance(86_400_000);
    expect((await refresh(c, r.body!.refresh_token as string)).status).toBe(400);

    const t0 = h.clock.now();
    const at = (ms: number) => new Date(t0.getTime() + ms * 86_400_000);
    await h.adapter.createRefreshToken({
      id: "old", userId: user.id, tenantId: "default", clientId: c.client.id, scope: "openid offline_access", amr: ["pwd"], authTime: null, familyCreatedAt: null, sessionId: null,
      familyId: "old", tokenHash: sha256Hex("old-raw"), parentId: null, expiresAt: at(30), usedAt: null, revokedAt: null, createdAt: t0,
    });
    h.clock.advance(20 * 86_400_000);
    const rotated = (await refresh(c, "old-raw")).body!.refresh_token as string;
    expect(await h.adapter.getRefreshTokenByHash(sha256Hex(rotated))).toMatchObject({ familyCreatedAt: t0, expiresAt: at(30) });
    // The cap is checked on use too, not only when the row is written.
    const stretched = { ...(await h.adapter.getRefreshTokenByHash(sha256Hex(rotated)))!, id: "s", familyId: "s", tokenHash: sha256Hex("stretched"), expiresAt: at(90) };
    await h.adapter.createRefreshToken(stretched);
    h.clock.advance(10 * 86_400_000);
    expect((await refresh(c, "stretched")).status).toBe(400);
  });
  it.each(["signOutEverywhere", "changePassword"])("a code not redeemed yet dies with the user's other credentials (%s)", async (how) => {
    const c = await confidential();
    const { session, user } = await signedUp(h);
    const g = await getCode(h, c.client.id, session, { scope: "openid offline_access" });
    if (how === "changePassword") await h.auth.changePassword(user.id, "correct horse battery", "a brand new password 9");
    else await h.auth.signOutEverywhere(user.id);
    expect(err(await exchange(c, codeParams(g)))).toBe("invalid_grant");
  });
  it("offline_access on a sign-in older than refreshToken.absoluteTtlSeconds asks for a new sign-in", async () => {
    h = setup({ refreshToken: { absoluteTtlSeconds: 3600 } }, { extraScopes: ["api:read", "api:write"] });
    const c = await confidential();
    const { session } = await signedUp(h);
    h.clock.advance(3600_000);
    const at = (scope: string, prompt?: string) => h.provider.authorize(authorizeUrl(c.client.id, { challenge: pkce().challenge, scope, prompt }), session);
    expect((await at("openid offline_access")).type).toBe("login");
    expect(q(((await at("openid offline_access", "none")) as { url: string }).url).get("error")).toBe("login_required");
    expect(q(((await at("openid")) as { url: string }).url).get("code")).toBeTruthy();
  });
  it("revokes the winner's refresh token when a concurrent replay of the code is detected", async () => {
    const c = await confidential();
    const { session } = await signedUp(h);
    const g = await getCode(h, c.client.id, session, { scope: "openid offline_access" });
    const mark = h.adapter.markAuthorizationCodeUsed.bind(h.adapter);
    let replay: ReturnType<typeof exchange> | null = null;
    // The replay runs right after the winner consumes the code (between its mark and its response).
    h.adapter.markAuthorizationCodeUsed = async (...a) => {
      const r = await mark(...a);
      if (r && !replay) await (replay = exchange(c, codeParams(g)));
      return r;
    };
    const won = await exchange(c, codeParams(g));
    expect(err((await replay)!)).toBe("invalid_grant");
    const rt = won.body?.refresh_token as string | undefined;
    if (rt) expect((await refresh(c, rt)).status).toBe(400);
    else expect(won.status).toBe(400);
  });
  it("rejects codes issued to another client and codes redeemed on another tenant", async () => {
    const a = await confidential();
    const b = await confidential();
    const { session } = await signedUp(h);
    const g = await getCode(h, a.client.id, session);
    expect(err(await exchange(b, codeParams(g)))).toBe("invalid_grant");
    expect((await exchange(a, codeParams(g))).status).toBe(200);
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const t = await newClient(h, {}, "acme");
    const g2 = await getCode(h, a.client.id, session);
    const r = await h.provider.tenant("acme").token(form(codeParams(g2), basic(a.client.id, a.secret!)));
    expect(err(r)).toBe("invalid_client");
    expect(t).toBeTruthy();
  });
  it("fails if the user was disabled or deleted after the code was issued", async () => {
    const c = await confidential();
    const { session, user } = await signedUp(h);
    const g = await getCode(h, c.client.id, session);
    await h.auth.disableUser(user.id);
    expect(err(await exchange(c, codeParams(g)))).toBe("invalid_grant");
  });
  it("public clients use PKCE only", async () => {
    const c = await newClient(h, { tokenEndpointAuthMethod: "none", scopes: ["openid", "offline_access"] });
    const { session } = await signedUp(h);
    const g = await getCode(h, c.client.id, session, { scope: "openid offline_access" });
    const r = await h.provider.token(form({ ...codeParams(g), client_id: c.client.id }));
    expect(r.status).toBe(200);
    expect(r.body?.refresh_token).toBeTruthy();
    const g2 = await getCode(h, c.client.id, session, { scope: "openid" });
    expect(err(await h.provider.token(form({ ...codeParams(g2, { code_verifier: "y".repeat(43) }), client_id: c.client.id })))).toBe("invalid_grant");
  });
  it("rejects grants the client is not registered for", async () => {
    const c = await newClient(h, { grantTypes: ["authorization_code"] });
    const r = await exchange(c, { grant_type: "client_credentials" });
    expect(r.status).toBe(400);
    expect(err(r)).toBe("unauthorized_client");
    expect(err(await exchange(c, { grant_type: "refresh_token", refresh_token: "x" }))).toBe("unauthorized_client");
  });
  it("rejects unsupported and missing grant types", async () => {
    const c = await confidential();
    expect(err(await exchange(c, { grant_type: "password", username: "a", password: "b" }))).toBe("unsupported_grant_type");
    expect(err(await exchange(c, { grant_type: "implicit" }))).toBe("unsupported_grant_type");
    expect(err(await exchange(c, {}))).toBe("invalid_request");
  });
});

describe("token: client authentication", () => {
  it("accepts client_secret_basic with URL-encoded credentials", async () => {
    const c = await confidential();
    // Secrets are base64url, but encoding must still round-trip (RFC 6749 2.3.1).
    const enc = "Basic " + Buffer.from(`${encodeURIComponent(c.client.id)}:${encodeURIComponent(c.secret!)}`).toString("base64");
    expect((await h.provider.token(form({ grant_type: "client_credentials" }, enc))).status).toBe(200);
    const plus = "Basic " + Buffer.from(`${c.client.id}:${c.secret}`).toString("base64");
    expect((await h.provider.token(form({ grant_type: "client_credentials" }, plus))).status).toBe(200);
    // Custom secret containing characters that need encoding.
    const odd = "p@ss word:+%/";
    await h.adapter.updateClient(c.client.id, { secretHash: sha256Hex(odd) });
    const oddHeader = "Basic " + Buffer.from(`${encodeURIComponent(c.client.id)}:${encodeURIComponent(odd).replace(/%20/g, "+")}`).toString("base64");
    expect((await h.provider.token(form({ grant_type: "client_credentials" }, oddHeader))).status).toBe(200);
  });
  it("accepts client_secret_post for clients registered with it, and rejects mismatching methods", async () => {
    const post = await newClient(h, { tokenEndpointAuthMethod: "client_secret_post", grantTypes: ["client_credentials"], redirectUris: [], scopes: ["api:read"] });
    const ok = await h.provider.token(form({ grant_type: "client_credentials", client_id: post.client.id, client_secret: post.secret! }));
    expect(ok.status).toBe(200);
    const viaBasic = await h.provider.token(form({ grant_type: "client_credentials" }, basic(post.client.id, post.secret!)));
    expect(viaBasic.status).toBe(401);
    expect(err(viaBasic)).toBe("invalid_client");
    const b = await confidential();
    const viaPost = await h.provider.token(form({ grant_type: "client_credentials", client_id: b.client.id, client_secret: b.secret! }));
    expect(viaPost.status).toBe(401);
    // A confidential client cannot downgrade to "none".
    const none = await h.provider.token(form({ grant_type: "client_credentials", client_id: b.client.id }));
    expect(none.status).toBe(401);
    // A public client cannot present a secret.
    const pub = await newClient(h, { tokenEndpointAuthMethod: "none" });
    expect((await h.provider.token(form({ grant_type: "authorization_code", client_id: pub.client.id, client_secret: "x" }))).status).toBe(401);
  });
  it("returns 401 invalid_client with WWW-Authenticate for bad credentials", async () => {
    const c = await confidential();
    for (const authorization of [basic(c.client.id, "wrong"), basic("unknown", "x"), "Basic !!!", "Basic " + Buffer.from("nocolon").toString("base64"), undefined]) {
      const r = await h.provider.token(form({ grant_type: "client_credentials" }, authorization));
      expect(r.status).toBe(401);
      expect(err(r)).toBe("invalid_client");
      expect(r.headers["WWW-Authenticate"]).toMatch(/^Basic /);
      expect(expectNoStore(r)).toBe(true);
    }
  });
  it("rejects multiple authentication methods in one request", async () => {
    const c = await confidential();
    const r = await h.provider.token(form({ grant_type: "client_credentials", client_secret: c.secret! }, basic(c.client.id, c.secret!)));
    expect(r.status).toBe(400);
    expect(err(r)).toBe("invalid_request");
    expect((await h.provider.token(form({ grant_type: "client_credentials", client_id: "other" }, basic(c.client.id, c.secret!)))).status).toBe(401);
  });
});

describe("token: refresh_token", () => {
  it("rotates tokens, issues an ID token and keeps the family", async () => {
    const c = await confidential();
    const { body, user } = await flow(c);
    const r = await refresh(c, body.refresh_token);
    expect(r.status).toBe(200);
    const b2 = r.body as unknown as Tok;
    expect(b2.refresh_token).not.toBe(body.refresh_token);
    expect(b2.id_token).toBeTruthy();
    expect(b2.scope).toBe("openid profile email offline_access");
    const jwks = createLocalJWKSet((await h.auth.getJwks()) as never);
    const idp = (await jwtVerify(b2.id_token, jwks, { audience: c.client.id })).payload;
    expect(idp.sub).toBe(user.id);
    expect(idp.nonce).toBeUndefined();
    const old = await h.adapter.getRefreshTokenByHash(sha256Hex(body.refresh_token));
    const next = await h.adapter.getRefreshTokenByHash(sha256Hex(b2.refresh_token));
    expect(old?.usedAt).not.toBeNull();
    expect(next).toMatchObject({ familyId: old?.familyId, parentId: old?.id, clientId: c.client.id, scope: "openid profile email offline_access" });
    expect((await refresh(c, b2.refresh_token)).status).toBe(200);
  });
  it("detects reuse and revokes the whole family", async () => {
    const c = await confidential();
    const { body, user } = await flow(c);
    const r1 = await refresh(c, body.refresh_token);
    const r2 = await refresh(c, body.refresh_token);
    expect(r2.status).toBe(400);
    expect(err(r2)).toBe("invalid_grant");
    expect(err(await refresh(c, r1.body!.refresh_token as string))).toBe("invalid_grant");
    expect(h.events).toContainEqual(expect.objectContaining({ type: "token.reuse_detected", userId: user.id }));
  });
  it("honours refreshToken.reuseIntervalSeconds: repeat inside the window rotates, outside revokes", async () => {
    h = setup({ refreshToken: { reuseIntervalSeconds: 5 } }, { extraScopes: ["api:read", "api:write"] });
    const c = await confidential();
    const { body } = await flow(c);
    const r1 = await refresh(c, body.refresh_token);
    h.clock.advance(4_000);
    const r2 = await refresh(c, body.refresh_token);
    expect(r2.status).toBe(200);
    expect(r2.body!.refresh_token).not.toBe(r1.body!.refresh_token);
    expect(h.events.some((e) => e.type === "token.reuse_detected")).toBe(false);
    h.clock.advance(2_000);
    expect(err(await refresh(c, body.refresh_token))).toBe("invalid_grant");
    expect(err(await refresh(c, r2.body!.refresh_token as string))).toBe("invalid_grant");
  });
  it("supports scope narrowing but never widening", async () => {
    const c = await confidential();
    const { body } = await flow(c, "openid profile email offline_access api:read");
    expect(err(await refresh(c, body.refresh_token, { scope: "openid api:write" }))).toBe("invalid_scope");
    const bad = await h.adapter.getRefreshTokenByHash(sha256Hex(body.refresh_token));
    expect(bad?.usedAt).toBeNull(); // rejected before rotation
    const r = await refresh(c, body.refresh_token, { scope: "openid api:read" });
    expect(r.status).toBe(200);
    expect(r.body?.scope).toBe("openid api:read");
    const jwks = createLocalJWKSet((await h.auth.getJwks()) as never);
    const at = (await jwtVerify(r.body!.access_token as string, jwks, { issuer: ISS, audience: "api" })).payload;
    expect(at.scope).toBe("openid api:read");
    const idp = (await jwtVerify(r.body!.id_token as string, jwks, { audience: c.client.id })).payload;
    expect(idp.email).toBeUndefined();
    // The rotated refresh token still carries the original grant.
    const next = await refresh(c, r.body!.refresh_token as string);
    expect(next.body?.scope).toBe("openid profile email offline_access api:read");
    // Narrowing away openid yields no ID token.
    const r3 = await refresh(c, next.body!.refresh_token as string, { scope: "api:read" });
    expect(r3.body).not.toHaveProperty("id_token");
  });
  it("rejects refresh tokens of other clients, tenants, first-party mode and bad input", async () => {
    const a = await confidential();
    const b = await confidential();
    const { body, user } = await flow(a);
    const cross = await refresh(b, body.refresh_token);
    expect(err(cross)).toBe("invalid_grant");
    expect((await refresh(a, body.refresh_token)).status).toBe(200); // not burned by the cross-client attempt
    expect(err(await exchange(a, { grant_type: "refresh_token" }))).toBe("invalid_request");
    expect(err(await refresh(a, "garbage"))).toBe("invalid_grant");
    const fp = await h.auth.issueTokens(user.id);
    expect(err(await refresh(a, fp.refreshToken))).toBe("invalid_grant");
    expect(await errCode(h.auth.refresh(body.refresh_token))).toBe("INVALID_TOKEN"); // and vice versa
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    expect(err(await h.provider.tenant("acme").token(form({ grant_type: "refresh_token", refresh_token: body.refresh_token }, basic(a.client.id, a.secret!))))).toBe("invalid_client");
  });
  it("rejects expired, revoked and disabled-user refresh tokens", async () => {
    const c = await confidential();
    const x = await flow(c);
    h.clock.advance(31 * 86_400_000);
    expect(err(await refresh(c, x.body.refresh_token))).toBe("invalid_grant");
    const y = await flow(c);
    await h.provider.revoke(form({ token: y.body.refresh_token }, basic(c.client.id, c.secret!)));
    expect(err(await refresh(c, y.body.refresh_token))).toBe("invalid_grant");
    const z = await flow(c);
    await h.auth.disableUser(z.user.id);
    expect(err(await refresh(c, z.body.refresh_token))).toBe("invalid_grant");
  });
  it("honours refreshTokenTtlSeconds", async () => {
    const h2 = setup({}, { refreshTokenTtlSeconds: 100 });
    const c = await newClient(h2, { scopes: ["openid", "offline_access"] });
    const { session } = await signedUp(h2);
    const g = await getCode(h2, c.client.id, session, { scope: "openid offline_access" });
    const r = await h2.provider.token(form(codeParams(g), basic(c.client.id, c.secret!)));
    const row = await h2.adapter.getRefreshTokenByHash(sha256Hex(r.body!.refresh_token as string));
    expect(row!.expiresAt.getTime() - row!.createdAt.getTime()).toBe(100_000);
  });
});

describe("token: client_credentials", () => {
  it("issues a machine access token without ID or refresh token", async () => {
    const c = await confidential();
    const r = await exchange(c, { grant_type: "client_credentials", scope: "api:read" });
    expect(r.status).toBe(200);
    expect(expectNoStore(r)).toBe(true);
    expect(r.body).toMatchObject({ token_type: "Bearer", scope: "api:read" });
    expect(r.body).not.toHaveProperty("id_token");
    expect(r.body).not.toHaveProperty("refresh_token");
    const jwks = createLocalJWKSet((await h.auth.getJwks()) as never);
    const p = (await jwtVerify(r.body!.access_token as string, jwks, { issuer: ISS, audience: "api", typ: "at+jwt" })).payload;
    expect(p).toMatchObject({ sub: c.client.id, client_id: c.client.id, scope: "api:read", tid: "default" });
    expect(p.amr).toBeUndefined();
    expect(h.events).toContainEqual({ type: "client.token_issued", tenantId: "default", clientId: c.client.id, userId: null, grantType: "client_credentials" });
  });
  it("defaults to the client's machine scopes and rejects user or ungranted scopes", async () => {
    const c = await confidential();
    expect((await exchange(c, { grant_type: "client_credentials" })).body?.scope).toBe("api:read api:write");
    for (const scope of ["openid", "offline_access", "profile api:read", "other"]) {
      expect(err(await exchange(c, { grant_type: "client_credentials", scope }))).toBe("invalid_scope");
    }
    const narrow = await newClient(h, { grantTypes: ["client_credentials"], redirectUris: [], scopes: ["api:read"] });
    expect(err(await exchange(narrow, { grant_type: "client_credentials", scope: "api:write" }))).toBe("invalid_scope");
  });
  it("is denied for public clients", async () => {
    const pub = await newClient(h, { tokenEndpointAuthMethod: "none" });
    const r = await h.provider.token(form({ grant_type: "client_credentials", client_id: pub.client.id }));
    expect(r.status).toBe(400); // grant not registered (public clients cannot have it)
    expect(err(r)).toBe("unauthorized_client");
    // Even a tampered client record cannot use it.
    await h.adapter.updateClient(pub.client.id, { grantTypes: ["client_credentials"] });
    const r2 = await h.provider.token(form({ grant_type: "client_credentials", client_id: pub.client.id }));
    expect(r2.status).toBe(401);
  });
});
