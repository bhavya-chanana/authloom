import { beforeEach, describe, expect, it } from "vitest";
import { sha256Hex } from "../../src/core/crypto.js";
import { basic, expectNoStore, form, getCode, ISS, newClient, REDIRECT, setup, signedUp, type Harness } from "./helpers.js";

let h: Harness;
beforeEach(() => void (h = setup({}, { extraScopes: ["api:read"] })));

interface Tok { access_token: string; id_token: string; refresh_token: string }
type C = Awaited<ReturnType<typeof newClient>>;
const confidential = (over = {}) => newClient(h, { scopes: ["openid", "profile", "email", "offline_access", "api:read"], grantTypes: ["authorization_code", "refresh_token", "client_credentials"], ...over });
const exchange = (c: C, params: Record<string, string | undefined>) => h.provider.token(form(params, basic(c.client.id, c.secret!)));

async function login(c: C, scope = "openid profile email offline_access", email = "ann@example.com", tenant?: string) {
  const { session, user } = await signedUp(h, email, tenant);
  const p = tenant ? h.provider.tenant(tenant) : h.provider;
  const { verifier, challenge } = await import("./helpers.js").then((m) => m.pkce());
  const { authorizeUrl, q } = await import("./helpers.js");
  const r = await p.authorize(authorizeUrl(c.client.id, { challenge, scope }, tenant ? `${ISS}/t/${tenant}` : ISS), session);
  if (r.type !== "redirect") throw new Error(JSON.stringify(r));
  const t = await p.token(form({ grant_type: "authorization_code", code: q(r.url).get("code")!, redirect_uri: REDIRECT, code_verifier: verifier }, basic(c.client.id, c.secret!)));
  return { user, session, body: t.body as unknown as Tok };
}
const bearer = (t: string) => ({ params: {}, authorization: `Bearer ${t}` });

describe("userinfo", () => {
  it("returns claims by scope", async () => {
    const c = await confidential();
    const full = await login(c);
    const r = await h.provider.userinfo(bearer(full.body.access_token));
    expect(r.status).toBe(200);
    expect(expectNoStore(r)).toBe(true);
    expect(r.body).toMatchObject({ sub: full.user.id, name: "Ann Lee", email: "ann@example.com", email_verified: false });
    expect(r.body).toHaveProperty("updated_at");

    const openidOnly = await login(c, "openid", "b@example.com");
    expect((await h.provider.userinfo(bearer(openidOnly.body.access_token))).body).toEqual({ sub: openidOnly.user.id });
    const emailOnly = await login(c, "openid email", "c@example.com");
    expect((await h.provider.userinfo(bearer(emailOnly.body.access_token))).body).toEqual({ sub: emailOnly.user.id, email: "c@example.com", email_verified: false });
  });
  it("reports email_verified once verified and accepts bearer scheme case-insensitively and POST access_token", async () => {
    const c = await confidential();
    const { body, user } = await login(c);
    await h.adapter.updateUser(user.id, { emailVerifiedAt: h.clock.now() });
    expect((await h.provider.userinfo({ params: {}, authorization: `bearer ${body.access_token}` })).body?.email_verified).toBe(true);
    expect((await h.provider.userinfo({ params: { access_token: body.access_token } })).status).toBe(200);
  });
  it("includes extraClaims", async () => {
    const h2 = setup({}, { extraClaims: () => ({ roles: ["admin"] }) });
    const c = await newClient(h2);
    const { session } = await signedUp(h2);
    const g = await getCode(h2, c.client.id, session);
    const t = await h2.provider.token(form({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier }, basic(c.client.id, c.secret!)));
    expect((await h2.provider.userinfo(bearer(t.body!.access_token as string))).body?.roles).toEqual(["admin"]);
  });
  it("answers errors with 401 and WWW-Authenticate", async () => {
    const c = await confidential();
    const { body, user } = await login(c);
    const bad = async (r: Promise<{ status: number; headers: Record<string, string>; body: unknown }>) => {
      const x = await r;
      expect(x.status).toBe(401);
      return x;
    };
    expect((await bad(h.provider.userinfo({ params: {} }))).headers["WWW-Authenticate"]).toMatch(/^Bearer /);
    const garbage = await bad(h.provider.userinfo(bearer("garbage")));
    expect(garbage.headers["WWW-Authenticate"]).toContain('error="invalid_token"');
    expect(garbage.body).toEqual({ error: "invalid_token" });
    // ID tokens and first-party tokens are not userinfo credentials.
    await bad(h.provider.userinfo(bearer(body.id_token)));
    await bad(h.provider.userinfo(bearer((await h.auth.issueTokens(user.id)).accessToken)));
    // Tampered signature.
    await bad(h.provider.userinfo(bearer(body.access_token.slice(0, -3) + "AAA")));
    // client_credentials tokens have no user and no openid.
    const cc = await exchange(c, { grant_type: "client_credentials", scope: "api:read" });
    await bad(h.provider.userinfo(bearer(cc.body!.access_token as string)));
    // Deleting the client or disabling the user invalidates.
    await h.auth.disableUser(user.id);
    await bad(h.provider.userinfo(bearer(body.access_token)));
    await h.auth.enableUser(user.id);
    await bad(h.provider.userinfo(bearer(body.access_token))); // disabling revoked it for good
    const other = await login(c, "openid", "other@example.com");
    expect((await h.provider.userinfo(bearer(other.body.access_token))).status).toBe(200);
    await h.provider.clients.delete(c.client.id);
    await bad(h.provider.userinfo(bearer(other.body.access_token)));
  });
  it("requires the openid scope (403 insufficient_scope) and rejects expired tokens", async () => {
    const c = await confidential();
    const { body } = await login(c, "api:read");
    const r = await h.provider.userinfo(bearer(body.access_token));
    expect(r.status).toBe(403);
    expect(r.headers["WWW-Authenticate"]).toContain("insufficient_scope");
    const full = await login(c, "openid", "z@example.com");
    h.clock.advance(901_000 + 30_000);
    expect((await h.provider.userinfo(bearer(full.body.access_token))).status).toBe(401);
  });
});

describe("revocation", () => {
  it("revokes the refresh token family and answers 200 for everything else", async () => {
    const c = await confidential();
    const { body } = await login(c);
    const rotated = await exchange(c, { grant_type: "refresh_token", refresh_token: body.refresh_token });
    const r = await h.provider.revoke(form({ token: rotated.body!.refresh_token as string, token_type_hint: "refresh_token" }, basic(c.client.id, c.secret!)));
    expect(r).toMatchObject({ status: 200, body: null });
    expect(expectNoStore(r)).toBe(true);
    expect((await exchange(c, { grant_type: "refresh_token", refresh_token: rotated.body!.refresh_token as string })).status).toBe(400);
    const row = await h.adapter.getRefreshTokenByHash(sha256Hex(body.refresh_token));
    expect(row?.revokedAt).not.toBeNull();
    for (const token of ["unknown-token", body.access_token, "a.b.c"]) {
      expect((await h.provider.revoke(form({ token }, basic(c.client.id, c.secret!)))).status).toBe(200);
    }
    // The access tokens issued with that family end too (jwt.checkRevocation).
    expect((await h.provider.userinfo(bearer(body.access_token))).status).toBe(401);
  });
  it("requires client authentication and ignores other clients' tokens", async () => {
    const a = await confidential();
    const b = await confidential();
    const { body } = await login(a);
    expect((await h.provider.revoke(form({ token: body.refresh_token }))).status).toBe(401);
    expect((await h.provider.revoke(form({ token: body.refresh_token }, basic(a.client.id, "bad")))).status).toBe(401);
    expect((await h.provider.revoke(form({ token: body.refresh_token }, basic(b.client.id, b.secret!)))).status).toBe(200);
    expect((await exchange(a, { grant_type: "refresh_token", refresh_token: body.refresh_token })).status).toBe(200);
    expect((await h.provider.revoke(form({}, basic(a.client.id, a.secret!)))).body).toMatchObject({ error: "invalid_request" });
  });
  it("revokes a refresh token even when the hint says access_token (RFC 7009 §2.1)", async () => {
    const c = await confidential();
    const { body } = await login(c);
    expect((await h.provider.revoke(form({ token: body.refresh_token, token_type_hint: "access_token" }, basic(c.client.id, c.secret!)))).status).toBe(200);
    expect((await exchange(c, { grant_type: "refresh_token", refresh_token: body.refresh_token })).status).toBe(400);
  });
  it("lets public clients revoke their own tokens", async () => {
    const pub = await newClient(h, { tokenEndpointAuthMethod: "none", scopes: ["openid", "offline_access"] });
    const { session } = await signedUp(h);
    const g = await getCode(h, pub.client.id, session, { scope: "openid offline_access" });
    const t = await h.provider.token(form({ grant_type: "authorization_code", client_id: pub.client.id, code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier }));
    const rt = t.body!.refresh_token as string;
    expect((await h.provider.revoke(form({ token: rt, client_id: pub.client.id }))).status).toBe(200);
    expect((await h.provider.token(form({ grant_type: "refresh_token", refresh_token: rt, client_id: pub.client.id }))).status).toBe(400);
  });
});

describe("introspection", () => {
  it("reports active access and refresh tokens", async () => {
    const c = await confidential();
    const { body, user } = await login(c);
    const at = await h.provider.introspect(form({ token: body.access_token }, basic(c.client.id, c.secret!)));
    expect(at.status).toBe(200);
    expect(expectNoStore(at)).toBe(true);
    expect(at.body).toMatchObject({ active: true, scope: "openid profile email offline_access", client_id: c.client.id, sub: user.id, iss: ISS, aud: "api", token_type: "Bearer", tid: "default" });
    expect(typeof at.body?.exp).toBe("number");
    expect(typeof at.body?.iat).toBe("number");
    const rt = await h.provider.introspect(form({ token: body.refresh_token, token_type_hint: "refresh_token" }, basic(c.client.id, c.secret!)));
    expect(rt.body).toMatchObject({ active: true, scope: "openid profile email offline_access", client_id: c.client.id, sub: user.id });
    expect(rt.body).not.toHaveProperty("token_type");
    expect(typeof rt.body?.exp).toBe("number");
  });
  it("reports inactive for expired, rotated, revoked, garbage, foreign and other-tenant tokens", async () => {
    const c = await confidential();
    const other = await confidential();
    const { body, user } = await login(c);
    const ask = (tok: string, as: C = c) => h.provider.introspect(form({ token: tok }, basic(as.client.id, as.secret!)));
    const inactive = { status: 200, body: { active: false } };
    expect(await ask("garbage")).toMatchObject(inactive);
    expect(await ask("a.b.c")).toMatchObject(inactive);
    expect(await ask(body.id_token)).toMatchObject(inactive);
    expect(await ask((await h.auth.issueTokens(user.id)).accessToken)).toMatchObject(inactive);
    expect(await ask(body.refresh_token, other)).toMatchObject(inactive); // not the caller's token
    const rot = await exchange(c, { grant_type: "refresh_token", refresh_token: body.refresh_token });
    expect(await ask(body.refresh_token)).toMatchObject(inactive);
    await h.provider.revoke(form({ token: rot.body!.refresh_token as string }, basic(c.client.id, c.secret!)));
    expect(await ask(rot.body!.refresh_token as string)).toMatchObject(inactive);
    // Other tenant: a token from tenant acme is inactive on default, and vice versa.
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const ac = await newClient(h, {}, "acme");
    const acme = await login(ac, "openid", "bob@example.com", "acme");
    expect(await ask(acme.body.access_token)).toMatchObject(inactive);
    const acmeAsk = (tok: string) => h.provider.tenant("acme").introspect(form({ token: tok }, basic(ac.client.id, ac.secret!)));
    expect((await acmeAsk(acme.body.access_token)).body).toMatchObject({ active: true, tid: "acme", iss: `${ISS}/t/acme` });
    expect((await acmeAsk(body.access_token)).body).toEqual({ active: false });
    // Expiry.
    h.clock.advance(1_000_000);
    expect((await ask(body.access_token)).body).toEqual({ active: false });
    h.clock.advance(31 * 86_400_000);
    expect((await ask(rot.body!.access_token as string)).body).toEqual({ active: false });
  });
  it("requires a confidential client and valid credentials", async () => {
    const c = await confidential();
    const pub = await newClient(h, { tokenEndpointAuthMethod: "none" });
    const { body } = await login(c);
    expect((await h.provider.introspect(form({ token: body.access_token }))).status).toBe(401);
    expect((await h.provider.introspect(form({ token: body.access_token }, basic(c.client.id, "nope")))).status).toBe(401);
    const r = await h.provider.introspect(form({ token: body.access_token, client_id: pub.client.id }));
    expect(r.status).toBe(401);
    expect((await h.provider.introspect(form({}, basic(c.client.id, c.secret!)))).status).toBe(400);
  });
  it("reports another client's access token as inactive (RFC 7662 §4)", async () => {
    const c = await confidential();
    const other = await confidential();
    const { body } = await login(c);
    expect((await h.provider.introspect(form({ token: body.access_token }, basic(other.client.id, other.secret!)))).body).toEqual({ active: false });
    const cc = await h.provider.token(form({ grant_type: "client_credentials", scope: "api:read" }, basic(c.client.id, c.secret!)));
    expect((await h.provider.introspect(form({ token: cc.body!.access_token as string }, basic(other.client.id, other.secret!)))).body).toEqual({ active: false });
  });
  it("introspects client_credentials tokens", async () => {
    const c = await confidential();
    const cc = await exchange(c, { grant_type: "client_credentials", scope: "api:read" });
    const r = await h.provider.introspect(form({ token: cc.body!.access_token as string }, basic(c.client.id, c.secret!)));
    expect(r.body).toMatchObject({ active: true, sub: c.client.id, client_id: c.client.id, scope: "api:read" });
  });
});

describe("end session", () => {
  it("validates id_token_hint and post_logout_redirect_uri", async () => {
    const c = await confidential();
    const { body, user } = await login(c);
    const hint = body.id_token;
    const ok = await h.provider.endSession({ params: { id_token_hint: hint, post_logout_redirect_uri: "https://app.test/bye", state: "s 1" } });
    expect(ok).toEqual({ url: "https://app.test/bye?state=s+1", signOutUserId: user.id });
    // Expired hints are still accepted.
    h.clock.advance(2 * 3600_000);
    expect((await h.provider.endSession({ params: { id_token_hint: hint, post_logout_redirect_uri: "https://app.test/bye" } })).signOutUserId).toBe(user.id);
    // Unregistered redirect: ignored.
    expect(await h.provider.endSession({ params: { id_token_hint: hint, post_logout_redirect_uri: "https://evil.test/" } })).toEqual({ url: null, signOutUserId: user.id });
    expect((await h.provider.endSession({ params: { id_token_hint: hint, post_logout_redirect_uri: "https://app.test/bye/" } })).url).toBeNull();
    // Without hint: client_id identifies the client but nobody is signed out.
    expect(await h.provider.endSession({ params: { client_id: c.client.id, post_logout_redirect_uri: "https://app.test/bye" } })).toEqual({ url: "https://app.test/bye", signOutUserId: null });
    // Invalid hints are ignored.
    expect(await h.provider.endSession({ params: { id_token_hint: "garbage", post_logout_redirect_uri: "https://app.test/bye" } })).toEqual({ url: null, signOutUserId: null });
    expect(await h.provider.endSession({ params: { id_token_hint: body.access_token } })).toEqual({ url: null, signOutUserId: null });
    expect(await h.provider.endSession({ params: { id_token_hint: (await h.auth.issueTokens(user.id)).accessToken } })).toEqual({ url: null, signOutUserId: null });
    expect(await h.provider.endSession({ params: {} })).toEqual({ url: null, signOutUserId: null });
    // client_id conflicting with the hint's audience voids the hint.
    const other = await confidential({ postLogoutRedirectUris: [] });
    expect(await h.provider.endSession({ params: { id_token_hint: hint, client_id: other.client.id, post_logout_redirect_uri: "https://app.test/bye" } })).toEqual({ url: null, signOutUserId: null });
  });
  it("rejects hints from another tenant", async () => {
    const c = await confidential();
    const { body } = await login(c);
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    expect(await h.provider.tenant("acme").endSession({ params: { id_token_hint: body.id_token } })).toEqual({ url: null, signOutUserId: null });
  });
});

describe("tenant isolation", () => {
  it("issues tokens with the tenant issuer and tid, and clients only work in their tenant", async () => {
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = h.provider.tenant("acme");
    const ac = await newClient(h, {}, "acme");
    const dc = await confidential();
    const { body: ab } = await login(ac, "openid email", "bob@example.com", "acme");
    const { decodeJwt } = await import("jose");
    expect(decodeJwt(ab.access_token)).toMatchObject({ iss: `${ISS}/t/acme`, tid: "acme", client_id: ac.client.id });
    expect(decodeJwt(ab.id_token)).toMatchObject({ iss: `${ISS}/t/acme`, tid: "acme", aud: ac.client.id });
    // Client A on tenant B's endpoints.
    const bad = await h.provider.token(form({ grant_type: "client_credentials" }, basic(ac.client.id, ac.secret!)));
    expect(bad.status).toBe(401);
    expect((await acme.token(form({ grant_type: "client_credentials" }, basic(dc.client.id, dc.secret!)))).status).toBe(401);
    // Userinfo: token of tenant acme at the default tenant, and vice versa.
    expect((await acme.userinfo(bearer(ab.access_token))).status).toBe(200);
    expect((await h.provider.userinfo(bearer(ab.access_token))).status).toBe(401);
    const { body: db } = await login(dc);
    expect((await acme.userinfo(bearer(db.access_token))).status).toBe(401);
    // Consents list only this tenant's users.
    expect(await h.provider.listConsents((await h.auth.getUserByEmail("bob@example.com"))?.id ?? "x")).toEqual([]);
  });
});

describe("unknown tenants", () => {
  it("provider.tenant() is lazy and every async method rejects with TENANT_NOT_FOUND", async () => {
    const ghost = h.provider.tenant("ghost");
    const ep = { params: {} };
    for (const p of [
      ghost.authorize("https://auth.test/t/ghost/oauth2/authorize?client_id=x", null),
      ghost.token(ep), ghost.userinfo(ep), ghost.revoke(ep), ghost.introspect(ep), ghost.endSession(ep),
      ghost.listConsents("u"), ghost.revokeConsent("u", "c"), ghost.getConsentRequest("t"),
      ghost.submitConsent("t", { approved: true, userId: "u" }), ghost.clients.list(),
    ]) expect(await import("./helpers.js").then((m) => m.code(p))).toBe("TENANT_NOT_FOUND");
  });
});
