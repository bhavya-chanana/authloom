import { describe, expect, it } from "vitest";
import { decodeJwt } from "jose";
import { sha256Hex } from "../../src/core/crypto.js";
import { createJwtService } from "../../src/core/jwt.js";
import { generateKeyPairPem } from "../../src/index.js";
import type { ProviderOptions, ProviderSessionInfo } from "../../src/provider/index.js";
import { authorizeUrl, basic, code, form, getCode, ISS, newClient, pkce, PW, q, REDIRECT, setup, signedUp } from "./helpers.js";

const jwt = { issuer: ISS, audience: "api", privateKeyPem: generateKeyPairPem().privateKeyPem };

async function world(checkRevocation: boolean | undefined, opts: Partial<ProviderOptions> = {}, client: Parameters<typeof newClient>[1] = {}) {
  const h = setup({ jwt: { ...jwt, checkRevocation }, rateLimit: { limiter: false } }, { extraScopes: ["api:read"], ...opts });
  const c = await newClient(h, { scopes: ["openid", "email", "offline_access", "api:read"], grantTypes: ["authorization_code", "refresh_token", "client_credentials"], ...client });
  const who = await signedUp(h);
  const auth = basic(c.client.id, c.secret!);
  const exchange = (p: Record<string, string>) => h.provider.token(form(p, auth));
  const mint = (scope: string, session: ProviderSessionInfo = who.session) => getCode(h, c.client.id, session, { scope });
  const redeem = (g: { code: string; verifier: string }) => exchange({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier });
  const login = async (scope: string, session?: ProviderSessionInfo) => {
    const r = await redeem(await mint(scope, session));
    if (r.status !== 200) throw new Error(JSON.stringify(r.body));
    return r.body as unknown as { access_token: string; refresh_token?: string };
  };
  const refresh = (t: string) => exchange({ grant_type: "refresh_token", refresh_token: t });
  /** [userinfo answers, introspection says active] */
  const works = async (t: string) => [
    (await h.provider.userinfo({ params: {}, authorization: `Bearer ${t}` })).status === 200,
    (await h.provider.introspect(form({ token: t }, auth))).body!.active,
  ];
  return { h, c, who, auth, exchange, mint, redeem, login, refresh, works };
}
type W = Awaited<ReturnType<typeof world>>;
const YES = [true, true];
const NO = [false, false];
const ONLINE = "openid email";
const OFFLINE = "openid email offline_access";

const ends: Array<[string, (w: W) => Promise<unknown>]> = [
  ["signOutEverywhere", (w) => w.h.auth.signOutEverywhere(w.who.user.id)],
  ["a password change", (w) => w.h.auth.changePassword(w.who.user.id, PW, "another long password 1")],
  ["disable and enable", async (w) => {
    await w.h.auth.disableUser(w.who.user.id);
    await w.h.auth.enableUser(w.who.user.id);
  }],
  ["revokeConsent", (w) => w.h.provider.revokeConsent(w.who.user.id, w.c.client.id)],
];

const grant = (w: W, scope: string) => {
  const at = w.h.clock.now();
  return w.h.adapter.upsertConsent({ userId: w.who.user.id, clientId: w.c.client.id, scopes: scope.split(" "), createdAt: at, updatedAt: at });
};

/** A client that is not first-party, with the user's consent already given. */
async function consented(check: boolean | undefined, opts: Partial<ProviderOptions> = {}) {
  const w = await world(check, opts, { firstParty: false });
  await grant(w, OFFLINE);
  return w;
}

describe("jwt.checkRevocation: provider access tokens at userinfo and introspection", () => {
  it.each(ends.flatMap(([n, end]) => [ONLINE, OFFLINE].map((scope) => [n, scope, end] as const)))("%s ends a token with scope %s", async (_n, scope, end) => {
    const w = await consented(true);
    const t = await w.login(scope);
    expect(!!t.refresh_token).toBe(scope === OFFLINE);
    expect(await w.works(t.access_token)).toEqual(YES);
    await end(w);
    expect(await w.works(t.access_token)).toEqual(NO);
  });
  it.each(ends.flatMap(([n, end]) => [ONLINE, OFFLINE].map((scope) => [n, scope, end] as const)))("turned off: %s leaves a token with scope %s", async (_n, scope, end) => {
    const w = await consented(false);
    const t = await w.login(scope);
    await end(w);
    expect(await w.works(t.access_token)).toEqual(YES);
  });
  it.each([ONLINE, OFFLINE])("turned off, a disabled user is still refused (scope %s)", async (scope) => {
    const w = await consented(false);
    const t = await w.login(scope);
    await w.h.auth.disableUser(w.who.user.id);
    expect(await w.works(t.access_token)).toEqual(NO);
  });
  it.each([ONLINE, OFFLINE])("a database failure is an error, not an invalid token (scope %s)", async (scope) => {
    const w = await consented(undefined);
    const t = await w.login(scope);
    const down = () => Promise.reject(new Error("db down"));
    w.h.adapter.listSessionsByUser = down;
    w.h.adapter.getRefreshTokenByHash = down;
    await expect(w.h.provider.userinfo({ params: {}, authorization: `Bearer ${t.access_token}` })).rejects.toThrow("db down");
    await expect(w.h.provider.introspect(form({ token: t.access_token }, w.auth))).rejects.toThrow("db down");
    expect((await w.h.provider.userinfo({ params: {}, authorization: "Bearer junk" })).status).toBe(401);
  });
  it.each([ONLINE, OFFLINE])("is on by default (scope %s)", async (scope) => {
    const w = await consented(undefined);
    const t = await w.login(scope);
    expect(await w.works(t.access_token)).toEqual(YES);
    await w.h.auth.signOutEverywhere(w.who.user.id);
    expect(await w.works(t.access_token)).toEqual(NO);
  });
  it("signOut ends the token of a client without offline_access, for that session only", async () => {
    const w = await world(true);
    const t = await w.login(ONLINE);
    const other = await w.h.auth.createSession(w.who.user.id);
    const o = await w.login(ONLINE, { userId: w.who.user.id, authTime: other.session.createdAt, amr: ["pwd"], sessionId: other.session.id });
    expect(decodeJwt(t.access_token).al_sid).toBe(sha256Hex(w.who.session.sessionId!));
    await w.h.auth.signOut(w.who.sessionToken);
    expect(await w.works(t.access_token)).toEqual(NO);
    expect(await w.works(o.access_token)).toEqual(YES);
  });
  it("signOut ends the token of an offline_access client only with revokeOnSignOut", async () => {
    for (const revokeOnSignOut of [false, true]) {
      const w = await world(true, { revokeOnSignOut });
      const t = await w.login(OFFLINE);
      const next = (await w.refresh(t.refresh_token!)).body as { access_token: string };
      expect(await w.works(next.access_token)).toEqual(YES);
      await w.h.auth.signOut(w.who.sessionToken);
      expect(await w.works(t.access_token)).toEqual(revokeOnSignOut ? NO : YES);
      expect(await w.works(next.access_token)).toEqual(revokeOnSignOut ? NO : YES);
    }
  });
  it("off by default: signOut leaves client access tokens alone", async () => {
    const w = await world(false);
    const [a, b] = [await w.login(ONLINE), await w.login(OFFLINE)];
    await w.h.auth.signOut(w.who.sessionToken);
    expect(await w.works(a.access_token)).toEqual(YES);
    expect(await w.works(b.access_token)).toEqual(YES);
  });
  it("a session past its absolute end no longer backs a token", async () => {
    const w = await world(true, { accessTokenTtlSeconds: 90 * 86_400 });
    const t = await w.login(ONLINE);
    w.h.clock.advance(31 * 86_400_000);
    await w.h.adapter.updateSession(w.who.session.sessionId!, { expiresAt: new Date(w.h.clock.now().getTime() + 1e9) });
    expect(await w.works(t.access_token)).toEqual(NO);
  });
  it("the revocation endpoint and client deletion end the access token", async () => {
    const w = await world(true);
    const t = await w.login(OFFLINE);
    await w.h.provider.revoke(form({ token: t.refresh_token }, w.auth));
    expect(await w.works(t.access_token)).toEqual(NO);
    const u = await w.login(ONLINE);
    await w.h.provider.clients.delete(w.c.client.id);
    expect((await w.h.provider.userinfo({ params: {}, authorization: `Bearer ${u.access_token}` })).status).toBe(401);
  });
  it("refuses user tokens that carry neither claim: older ones, and ones authorized without a sessionId", async () => {
    const w = await world(true);
    const { sessionId: _drop, ...anonymous } = w.who.session;
    expect(await w.works((await w.login(ONLINE, anonymous)).access_token)).toEqual(NO);
    expect(await w.works((await w.login(OFFLINE, anonymous)).access_token)).toEqual(YES); // the refresh token backs it
    const svc = await createJwtService(jwt, w.h.clock.now);
    const old = await svc.signJwt({ scope: ONLINE, client_id: w.c.client.id, tid: "default", amr: ["pwd"] }, { issuer: ISS, audience: "api", expiresInSeconds: 900, typ: "at+jwt", subject: w.who.user.id });
    expect(await w.works(old)).toEqual(NO);
  });
  it("withdrawing consent and granting less does not bring an older, broader token back", async () => {
    const w = await consented(true);
    const t = await w.login(ONLINE);
    await w.h.provider.revokeConsent(w.who.user.id, w.c.client.id);
    await grant(w, "openid");
    expect(await w.works(t.access_token)).toEqual(NO);
    expect(await w.works((await w.login("openid")).access_token)).toEqual(YES);
  });
  it.each([ONLINE, OFFLINE])("withdrawing consent and granting it again does not bring an older token back (%s); widening it leaves tokens alone", async (scope) => {
    const w = await consented(true);
    const t = await w.login(scope);
    w.h.clock.advance(5);
    await grant(w, `${OFFLINE} api:read`);
    expect(await w.works(t.access_token)).toEqual(YES);
    await w.h.provider.revokeConsent(w.who.user.id, w.c.client.id);
    w.h.clock.advance(5);
    await grant(w, `${OFFLINE} api:read`);
    expect(await w.works(t.access_token)).toEqual(NO);
    expect(await w.works((await w.login(scope)).access_token)).toEqual(YES);
  });
  it("an approval saved while consent is being withdrawn does not bring an older token back", async () => {
    const w = await consented(true);
    const t = await w.login(ONLINE);
    const { challenge } = pkce();
    const ask = await w.h.provider.authorize(authorizeUrl(w.c.client.id, { challenge, scope: `${OFFLINE} api:read` }), w.who.session);
    if (ask.type !== "consent") throw new Error(ask.type);
    const upsert = w.h.adapter.upsertConsent;
    w.h.adapter.upsertConsent = async (c) => {
      await w.h.provider.revokeConsent(w.who.user.id, w.c.client.id);
      return upsert(c);
    };
    w.h.clock.advance(5);
    await w.h.provider.submitConsent(q(ask.url).get("token")!, { approved: true, userId: w.who.user.id });
    expect(await w.works(t.access_token)).toEqual(NO);
  });
  it("a token with a refresh token behind it needs consent for its scopes too", async () => {
    const w = await consented(true);
    const t = await w.login(OFFLINE);
    await grant(w, "openid offline_access");
    expect(await w.works(t.access_token)).toEqual(NO);
    const narrowed = (await w.exchange({ grant_type: "refresh_token", refresh_token: t.refresh_token!, scope: "openid" })).body as { access_token: string };
    expect(await w.works(narrowed.access_token)).toEqual(YES);
  });
  it("client_credentials tokens have no user and are not affected", async () => {
    const w = await world(true);
    const t = (await w.exchange({ grant_type: "client_credentials", scope: "api:read" })).body!.access_token as string;
    expect((await w.h.provider.introspect(form({ token: t }, w.auth))).body!.active).toBe(true);
  });
  it("SSO enforcement ends tokens of a non-SSO sign-in", async () => {
    const w = await world(true);
    const t = await w.login(ONLINE);
    const at = w.h.clock.now();
    await w.h.adapter.createTenantDomain({ id: "d1", tenantId: "default", domain: "example.com", verificationToken: "v", verifiedAt: at, createdAt: at });
    await w.h.adapter.createSsoConnection({
      id: "c1", tenantId: "default", type: "oidc", name: "IdP", issuer: "https://idp.example", clientId: "x", clientSecret: null, scopes: ["openid"],
      tokenEndpointAuthMethod: "client_secret_basic", enabled: true, createdAt: at, updatedAt: at,
    });
    await w.h.auth.tenants.updateSettings("default", { enforceSso: true });
    expect(await w.works(t.access_token)).toEqual(NO);
  });
  it("extraClaims cannot put the binding claims in an ID token", async () => {
    const w = await world(true, { extraClaims: () => ({ al_rt: "x", al_sid: "y", role: "r" }) });
    const t = (await w.login(ONLINE)) as unknown as { id_token: string };
    const id = decodeJwt(t.id_token);
    expect(id.role).toBe("r");
    expect([id.al_rt, id.al_sid]).toEqual([undefined, undefined]);
  });
});

describe("a code needs the consent it was issued under", () => {
  const refused = { status: 400, body: { error: "invalid_grant" } };
  it.each([ONLINE, OFFLINE])("is refused once consent is withdrawn, with scope %s", async (scope) => {
    const w = await consented(false);
    const g = await w.mint(scope);
    await w.h.provider.revokeConsent(w.who.user.id, w.c.client.id);
    expect(await w.redeem(g)).toMatchObject(refused);
    await grant(w, "openid"); // less than the code asks for
    expect(await w.redeem(await w.mint("openid"))).toMatchObject({ status: 200 });
  });
  it("is refused when the consent now covers less", async () => {
    const w = await consented(false);
    const g = await w.mint(OFFLINE);
    await w.h.provider.revokeConsent(w.who.user.id, w.c.client.id);
    await grant(w, "openid offline_access");
    expect(await w.redeem(g)).toMatchObject(refused);
  });
  it("consent withdrawn while the code is being redeemed leaves no live refresh token", async () => {
    const w = await consented(false);
    const g = await w.mint(OFFLINE);
    const create = w.h.adapter.createRefreshToken.bind(w.h.adapter);
    let hash: string | undefined;
    w.h.adapter.createRefreshToken = async (row) => {
      await w.h.provider.revokeConsent(w.who.user.id, w.c.client.id);
      hash = row.tokenHash;
      return create(row);
    };
    expect(await w.redeem(g)).toMatchObject(refused);
    expect((await w.h.adapter.getRefreshTokenByHash(hash!))!.revokedAt).not.toBeNull();
  });
  it("refuses a code issued under a consent that was withdrawn and given again", async () => {
    const w = await consented(false);
    const g = await w.mint(OFFLINE);
    await w.h.provider.revokeConsent(w.who.user.id, w.c.client.id);
    await grant(w, OFFLINE);
    expect(await w.redeem(g)).toMatchObject(refused);
  });
  it.each([undefined, "consent"])("the normal flow records consent before it issues a code (prompt=%s), also for a client that was first-party", async (prompt) => {
    const w = await world(true);
    const old = await w.mint(OFFLINE); // issued without asking
    await w.h.provider.clients.update(w.c.client.id, { firstParty: false });
    expect(await w.redeem(old)).toMatchObject(refused);
    const { verifier, challenge } = pkce();
    const ask = await w.h.provider.authorize(authorizeUrl(w.c.client.id, { challenge, scope: OFFLINE, prompt }), w.who.session);
    if (ask.type !== "consent") throw new Error(ask.type);
    const { url } = await w.h.provider.submitConsent(q(ask.url).get("token")!, { approved: true, userId: w.who.user.id });
    const back = await w.h.provider.authorize(url, w.who.session);
    if (back.type !== "redirect") throw new Error(back.type);
    const r = await w.redeem({ code: q(back.url).get("code")!, verifier });
    expect(r.status).toBe(200);
    expect(await w.works(r.body!.access_token as string)).toEqual(YES);
  });
  it.each([false, true])("ends a refresh token of a client that stopped being first-party, until the user consents (checkRevocation %s)", async (check) => {
    const w = await world(check);
    const t = await w.login(OFFLINE);
    await w.h.provider.clients.update(w.c.client.id, { firstParty: false });
    const refresh = () => w.h.provider.token(form({ grant_type: "refresh_token", refresh_token: t.refresh_token! }, w.auth));
    expect((await w.h.provider.introspect(form({ token: t.refresh_token! }, w.auth))).body).toEqual({ active: false });
    expect(await refresh()).toMatchObject(refused);
    await grant(w, OFFLINE); // consent given later starts a new family, it does not revive this one
    expect(await refresh()).toMatchObject(refused);
  });
});

describe("revokeOnSignOut", () => {
  it("off by default: a client refresh token survives a plain sign-out", async () => {
    const w = await world(false);
    const t = await w.login(OFFLINE);
    await w.h.auth.signOut(w.who.sessionToken);
    expect((await w.refresh(t.refresh_token!)).status).toBe(200);
  });
  it("on: signOut revokes that session's client refresh tokens, rotated or not, and no others", async () => {
    const w = await world(false, { revokeOnSignOut: true });
    const other = await w.h.auth.createSession(w.who.user.id);
    const kept = await w.login(OFFLINE, { userId: w.who.user.id, authTime: other.session.createdAt, amr: ["pwd"], sessionId: other.session.id });
    const t = await w.login(OFFLINE);
    const rotated = (await w.refresh((await w.login(OFFLINE)).refresh_token!)).body!.refresh_token as string;
    await w.h.auth.signOut(w.who.sessionToken);
    for (const x of [t.refresh_token!, rotated]) expect(await w.refresh(x)).toMatchObject({ status: 400, body: { error: "invalid_grant" } });
    expect((await w.refresh(kept.refresh_token!)).status).toBe(200);
  });
  it("on: a code redeemed after its session ended gives no tokens", async () => {
    const w = await world(false, { revokeOnSignOut: true });
    const g = await w.mint(OFFLINE);
    await w.h.auth.signOut(w.who.sessionToken);
    expect(await w.redeem(g)).toMatchObject({ status: 400, body: { error: "invalid_grant" } });
  });
  it("on: a sign-out while the code is being redeemed leaves no live refresh token", async () => {
    const w = await world(false, { revokeOnSignOut: true });
    const g = await w.mint(OFFLINE);
    const create = w.h.adapter.createRefreshToken.bind(w.h.adapter);
    let hash: string | undefined;
    w.h.adapter.createRefreshToken = async (row) => {
      await w.h.auth.signOut(w.who.sessionToken); // deletes the session and revokes before this row exists
      hash = row.tokenHash;
      return create(row);
    };
    expect(await w.redeem(g)).toMatchObject({ status: 400, body: { error: "invalid_grant" } });
    expect((await w.h.adapter.getRefreshTokenByHash(hash!))!.revokedAt).not.toBeNull();
  });
  it("on: a sign-out during a rotation leaves no live refresh token", async () => {
    const w = await world(false, { revokeOnSignOut: true });
    const t = await w.login(OFFLINE);
    const create = w.h.adapter.createRefreshToken.bind(w.h.adapter);
    let hash: string | undefined;
    w.h.adapter.createRefreshToken = async (row) => {
      await w.h.auth.signOut(w.who.sessionToken);
      hash = row.tokenHash;
      return create(row);
    };
    expect(await w.refresh(t.refresh_token!)).toMatchObject({ status: 400, body: { error: "invalid_grant" } });
    expect((await w.h.adapter.getRefreshTokenByHash(hash!))!.revokedAt).not.toBeNull();
  });
  it("on: refuses what it cannot tie to a session", async () => {
    const w = await world(false, { revokeOnSignOut: true });
    const { sessionId: _drop, ...anonymous } = w.who.session;
    expect(await code(w.mint(OFFLINE, anonymous))).toBe("CONFIG_ERROR");
    // An adapter that does not store the code's sessionId.
    const get = w.h.adapter.getAuthorizationCode.bind(w.h.adapter);
    w.h.adapter.getAuthorizationCode = async (hash) => {
      const { sessionId: _lost, ...row } = (await get(hash))!;
      return row as Awaited<ReturnType<typeof get>>;
    };
    const r = await w.redeem(await w.mint(OFFLINE));
    expect(r).toMatchObject({ status: 400, body: { error: "invalid_grant" } });
    expect(r.body!.error_description).toMatch(/names no session/);
  });
});
