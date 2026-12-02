import { beforeEach, describe, expect, it } from "vitest";
import { authorizeUrl, basic, code, form, getCode, ISS, newClient, pkce, q, REDIRECT, setup, signedUp, type Harness } from "./helpers.js";

let h: Harness;
beforeEach(() => void (h = setup()));

const redirectParams = (r: { type: string; url?: string }) => {
  expect(r.type).toBe("redirect");
  return q(r.url!);
};

describe("authorize: request validation", () => {
  it("shows an error page (no redirect) for unknown clients and unregistered redirect URIs", async () => {
    const { client } = await newClient(h);
    const { session } = await signedUp(h);
    const { challenge } = pkce();
    expect(await h.provider.authorize(authorizeUrl("nope", { challenge }), session)).toMatchObject({ type: "error", status: 400, error: "invalid_client" });
    expect(await h.provider.authorize(authorizeUrl("", { challenge, client_id: undefined }), session)).toMatchObject({ type: "error", error: "invalid_request" });
    expect(await h.provider.authorize(authorizeUrl(client.id, { challenge, redirect_uri: "https://evil.test/cb" }), session)).toMatchObject({ type: "error", error: "invalid_request" });
    expect(await h.provider.authorize(authorizeUrl(client.id, { challenge, redirect_uri: REDIRECT + "/" }), session)).toMatchObject({ type: "error" });
    expect(await h.provider.authorize(authorizeUrl(client.id, { challenge, redirect_uri: REDIRECT + "?x=1" }), session)).toMatchObject({ type: "error" });
    expect(await h.provider.authorize(authorizeUrl(client.id, { challenge, redirect_uri: undefined }), session)).toMatchObject({ type: "error" });
  });
  it("treats clients of another tenant as unknown", async () => {
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const { client } = await newClient(h, {}, "acme");
    const { challenge } = pkce();
    expect(await h.provider.authorize(authorizeUrl(client.id, { challenge }), null)).toMatchObject({ type: "error", error: "invalid_client" });
    expect(await h.provider.tenant("acme").authorize(authorizeUrl(client.id, { challenge }, `${ISS}/t/acme`), null)).toMatchObject({ type: "login" });
  });
  it("redirects other errors with error, state and iss", async () => {
    const { client } = await newClient(h);
    const { session } = await signedUp(h);
    const { challenge } = pkce();
    const err = async (extra: Record<string, string | undefined>, c: string | null = challenge) => {
      const r = await h.provider.authorize(authorizeUrl(client.id, { ...(c ? { challenge: c } : {}), ...extra }), session);
      const p = redirectParams(r);
      expect(p.get("state")).toBe("st-1");
      expect(p.get("iss")).toBe(ISS);
      expect(p.get("code"), JSON.stringify(extra)).toBeNull();
      expect(r.type === "redirect" && r.url.startsWith(REDIRECT + "?")).toBe(true);
      return p.get("error");
    };
    expect(await err({}, null)).toBe("invalid_request"); // PKCE missing
    expect(await err({ code_challenge_method: "plain" })).toBe("invalid_request");
    expect(await err({ code_challenge_method: undefined })).toBe("invalid_request");
    expect(await err({ code_challenge: "short" })).toBe("invalid_request");
    expect(await err({ response_type: "token" })).toBe("unsupported_response_type");
    expect(await err({ response_type: "id_token" })).toBe("unsupported_response_type");
    expect(await err({ request: "eyJ" })).toBe("request_not_supported");
    expect(await err({ request_uri: "https://x/r" })).toBe("request_uri_not_supported");
    expect(await err({ scope: "openid admin" })).toBe("invalid_scope");
    expect(await err({ scope: "openid offline_access" })).toBe("invalid_scope"); // not allowed for this client
    expect(await err({ scope: undefined })).toBe("invalid_scope");
    expect(await err({ prompt: "select_account" })).toBe("invalid_request");
    expect(await err({ prompt: "none login" })).toBe("invalid_request");
    expect(await err({ max_age: "abc" })).toBe("invalid_request");
    expect(await err({ response_mode: "fragment" })).toBe("invalid_request");
  });
  it("rejects duplicate parameters", async () => {
    const { client } = await newClient(h);
    const { challenge } = pkce();
    const r = await h.provider.authorize(authorizeUrl(client.id, { challenge }) + "&scope=openid", null);
    expect(redirectParams(r).get("error")).toBe("invalid_request");
  });
  it("rejects clients without the authorization_code grant and validation happens before login", async () => {
    const { client } = await newClient(h, { grantTypes: ["client_credentials"], redirectUris: [REDIRECT], scopes: ["openid"] });
    const { challenge } = pkce();
    const r = await h.provider.authorize(authorizeUrl(client.id, { challenge }), null);
    expect(redirectParams(r).get("error")).toBe("unauthorized_client");
  });
  it("allows non-OIDC requests (no openid scope) and omits nothing needed", async () => {
    const h2 = setup({}, { extraScopes: ["api:read"] });
    const { client, secret } = await newClient(h2, { scopes: ["api:read"] });
    const { session } = await signedUp(h2);
    const c = await getCode(h2, client.id, session, { scope: "api:read" });
    const t = await h2.provider.token(form({ grant_type: "authorization_code", code: c.code, redirect_uri: REDIRECT, code_verifier: c.verifier }, basic(client.id, secret!)));
    expect(t.status).toBe(200);
    expect(t.body).toMatchObject({ scope: "api:read" });
    expect(t.body).not.toHaveProperty("id_token");
  });
});

describe("authorize: authentication", () => {
  it("sends anonymous users to login with a returnTo that resumes the request", async () => {
    const { client } = await newClient(h);
    const { challenge } = pkce();
    const url = authorizeUrl(client.id, { challenge, login_hint: "ann@example.com" });
    const r = await h.provider.authorize(url, null);
    expect(r.type).toBe("login");
    const login = new URL((r as { url: string }).url);
    expect(login.origin + login.pathname).toBe("https://auth.test/login");
    expect(login.searchParams.get("tenant")).toBe("default");
    expect(login.searchParams.get("returnTo")).toBe(url);
    expect(login.searchParams.get("hint")).toBe("ann@example.com");
  });
  it("prompt=none without a session is login_required", async () => {
    const { client } = await newClient(h);
    const { challenge } = pkce();
    const p = redirectParams(await h.provider.authorize(authorizeUrl(client.id, { challenge, prompt: "none" }), null));
    expect(p.get("error")).toBe("login_required");
    expect(p.get("state")).toBe("st-1");
    expect(p.get("iss")).toBe(ISS);
  });
  it("treats sessions of disabled, deleted or foreign users as no session", async () => {
    const { client } = await newClient(h);
    const { user, session } = await signedUp(h);
    const { challenge } = pkce();
    const url = authorizeUrl(client.id, { challenge });
    expect((await h.provider.authorize(url, session)).type).toBe("redirect");
    await h.auth.disableUser(user.id);
    expect((await h.provider.authorize(url, session)).type).toBe("login");
    await h.auth.enableUser(user.id);
    expect((await h.provider.authorize(url, { ...session, userId: "ghost" })).type).toBe("login");
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const other = await signedUp(h, "bob@example.com", "acme");
    expect((await h.provider.authorize(url, other.session)).type).toBe("login");
  });
  it("max_age forces re-login once the session is older", async () => {
    const { client } = await newClient(h);
    const { session } = await signedUp(h);
    const { challenge } = pkce();
    const url = authorizeUrl(client.id, { challenge, max_age: "60" });
    h.clock.advance(30_000);
    expect((await h.provider.authorize(url, session)).type).toBe("redirect");
    h.clock.advance(31_000);
    expect((await h.provider.authorize(url, session)).type).toBe("login");
    const none = await h.provider.authorize(authorizeUrl(client.id, { challenge, max_age: "60", prompt: "none" }), session);
    expect(redirectParams(none).get("error")).toBe("login_required");
    // A fresh session satisfies it.
    const fresh = await signedUp(h, "bob@example.com");
    expect((await h.provider.authorize(url, fresh.session)).type).toBe("redirect");
  });
  it("prompt=login requires a session created after the signed al_after marker", async () => {
    const { client } = await newClient(h);
    const { session, user } = await signedUp(h);
    const { challenge } = pkce();
    h.clock.advance(5_000);
    const r1 = await h.provider.authorize(authorizeUrl(client.id, { challenge, prompt: "login" }), session);
    expect(r1.type).toBe("login");
    const returnTo = new URL(new URL((r1 as { url: string }).url).searchParams.get("returnTo")!);
    expect(returnTo.searchParams.has("prompt")).toBe(false);
    const kw = returnTo.searchParams.get("al_after")!;
    expect(kw).toMatch(/^\d+\.[A-Za-z0-9_-]+$/);
    // The old session does not satisfy it.
    expect((await h.provider.authorize(returnTo, session)).type).toBe("login");
    // A session created after the marker does.
    h.clock.advance(2_000);
    const fresh = await h.auth.createSession(user.id, {}, { amr: ["pwd"] });
    const freshInfo = { userId: user.id, authTime: fresh.session.createdAt, amr: fresh.session.amr };
    const ok = await h.provider.authorize(returnTo, freshInfo);
    expect(redirectParams(ok).get("code")).toBeTruthy();
    // Replaying a stale marker (older than 10 minutes) forces another login.
    h.clock.advance(11 * 60_000);
    const later = await h.auth.createSession(user.id, {}, { amr: ["pwd"] });
    expect((await h.provider.authorize(returnTo, { userId: user.id, authTime: later.session.createdAt, amr: ["pwd"] })).type).toBe("login");
  });
  it("rejects forged al_after markers", async () => {
    const { client } = await newClient(h);
    const { session } = await signedUp(h);
    const { challenge } = pkce();
    const ts = Math.floor(h.clock.now().getTime() / 1000) - 1000;
    for (const forged of [`${ts}.AAAA`, `${ts}`, `${ts}.`, `.sig`, "abc.def", `${ts}.${"A".repeat(43)}`]) {
      const r = await h.provider.authorize(authorizeUrl(client.id, { challenge, al_after: forged }), session);
      expect(r.type, forged).toBe("login");
    }
    // A marker signed for another client does not verify either.
    const other = await newClient(h);
    const r1 = await h.provider.authorize(authorizeUrl(other.client.id, { challenge, prompt: "login" }), session);
    const kw = new URL(new URL((r1 as { url: string }).url).searchParams.get("returnTo")!).searchParams.get("al_after")!;
    expect((await h.provider.authorize(authorizeUrl(client.id, { challenge, al_after: kw }), session)).type).toBe("login");
  });
  it("prompt=login with prompt=none is rejected by combination rules and keeps other prompt values", async () => {
    const { client } = await newClient(h, { firstParty: false });
    const { session } = await signedUp(h);
    const { challenge } = pkce();
    const r = await h.provider.authorize(authorizeUrl(client.id, { challenge, prompt: "login consent" }), session);
    const ret = new URL(new URL((r as { url: string }).url).searchParams.get("returnTo")!);
    expect(ret.searchParams.get("prompt")).toBe("consent");
  });
});

describe("authorize: consent", () => {
  const consentToken = (r: { type: string; url?: string }) => {
    expect(r.type).toBe("consent");
    return new URL(r.url!).searchParams.get("token")!;
  };

  it("first-party clients skip consent; third-party clients are sent to consent", async () => {
    const fp = await newClient(h);
    const tp = await newClient(h, { firstParty: false });
    const { session } = await signedUp(h);
    const { challenge } = pkce();
    expect((await h.provider.authorize(authorizeUrl(fp.client.id, { challenge }), session)).type).toBe("redirect");
    expect((await h.provider.authorize(authorizeUrl(fp.client.id, { challenge, prompt: "consent" }), session)).type).toBe("redirect");
    const url = authorizeUrl(tp.client.id, { challenge });
    const r = await h.provider.authorize(url, session);
    expect(r.type).toBe("consent");
    const cu = new URL((r as { url: string }).url);
    expect(cu.searchParams.get("returnTo")).toBe(url);
    const req = await h.provider.getConsentRequest(cu.searchParams.get("token")!);
    expect(req).toMatchObject({ clientId: tp.client.id, clientName: "App", userId: session.userId, scopes: ["openid", "profile", "email"], returnTo: url });
    expect(req.expiresAt.getTime()).toBe(h.clock.now().getTime() + 600_000 - (h.clock.now().getTime() % 1000));
  });
  it("prompt=none with missing consent is consent_required", async () => {
    const tp = await newClient(h, { firstParty: false });
    const { session } = await signedUp(h);
    const { challenge } = pkce();
    const r = await h.provider.authorize(authorizeUrl(tp.client.id, { challenge, prompt: "none" }), session);
    expect(redirectParams(r).get("error")).toBe("consent_required");
  });
  it("approving stores consent, resumes the request and skips consent next time", async () => {
    const tp = await newClient(h, { firstParty: false });
    const { session, user } = await signedUp(h);
    const { challenge } = pkce();
    const url = authorizeUrl(tp.client.id, { challenge });
    const token = consentToken(await h.provider.authorize(url, session));
    const res = await h.provider.submitConsent(token, { approved: true, userId: user.id });
    expect(res.url).toBe(url);
    expect(await h.adapter.getConsent(user.id, tp.client.id)).toMatchObject({ scopes: ["openid", "profile", "email"] });
    expect(redirectParams(await h.provider.authorize(url, session)).get("code")).toBeTruthy();
    // prompt=none now succeeds too.
    expect(redirectParams(await h.provider.authorize(authorizeUrl(tp.client.id, { challenge, prompt: "none" }), session)).get("code")).toBeTruthy();
    expect(await h.provider.listConsents(user.id)).toEqual([{ clientId: tp.client.id, clientName: "App", scopes: ["openid", "profile", "email"], updatedAt: expect.any(Date) }]);
  });
  it("re-prompts for only the new scopes and unions them with existing consent", async () => {
    const tp = await newClient(h, { firstParty: false, scopes: ["openid", "profile", "email", "offline_access"] });
    const { session, user } = await signedUp(h);
    const { challenge } = pkce();
    const t1 = consentToken(await h.provider.authorize(authorizeUrl(tp.client.id, { challenge, scope: "openid" }), session));
    await h.provider.submitConsent(t1, { approved: true, userId: user.id });
    expect((await h.provider.authorize(authorizeUrl(tp.client.id, { challenge, scope: "openid" }), session)).type).toBe("redirect");
    const r = await h.provider.authorize(authorizeUrl(tp.client.id, { challenge, scope: "openid email offline_access" }), session);
    const req = await h.provider.getConsentRequest(consentToken(r));
    expect(req.scopes).toEqual(["email", "offline_access"]);
    await h.provider.submitConsent(consentToken(r), { approved: true, userId: user.id });
    expect((await h.adapter.getConsent(user.id, tp.client.id))?.scopes.sort()).toEqual(["email", "offline_access", "openid"]);
  });
  it("prompt=consent re-asks even when consent exists and returnTo drops it", async () => {
    const tp = await newClient(h, { firstParty: false });
    const { session, user } = await signedUp(h);
    const { challenge } = pkce();
    const token = consentToken(await h.provider.authorize(authorizeUrl(tp.client.id, { challenge }), session));
    await h.provider.submitConsent(token, { approved: true, userId: user.id });
    const r = await h.provider.authorize(authorizeUrl(tp.client.id, { challenge, prompt: "consent" }), session);
    const req = await h.provider.getConsentRequest(consentToken(r));
    expect(q(req.returnTo).has("prompt")).toBe(false);
    expect((await h.provider.authorize(req.returnTo, session)).type).toBe("redirect");
  });
  it("denying redirects with access_denied, state and iss, and stores nothing", async () => {
    const tp = await newClient(h, { firstParty: false });
    const { session, user } = await signedUp(h);
    const { challenge } = pkce();
    const token = consentToken(await h.provider.authorize(authorizeUrl(tp.client.id, { challenge }), session));
    const res = await h.provider.submitConsent(token, { approved: false, userId: user.id });
    const p = q(res.url);
    expect(res.url.startsWith(REDIRECT + "?")).toBe(true);
    expect([p.get("error"), p.get("state"), p.get("iss")]).toEqual(["access_denied", "st-1", ISS]);
    expect(await h.adapter.getConsent(user.id, tp.client.id)).toBeNull();
  });
  it("binds the consent token to its user and rejects tampering, expiry and other tenants", async () => {
    const tp = await newClient(h, { firstParty: false });
    const { session, user } = await signedUp(h);
    const bob = await signedUp(h, "bob@example.com");
    const { challenge } = pkce();
    const token = consentToken(await h.provider.authorize(authorizeUrl(tp.client.id, { challenge }), session));
    expect(await code(h.provider.submitConsent(token, { approved: true, userId: bob.user.id }))).toBe("FORBIDDEN");
    expect(await code(h.provider.submitConsent(token + "x", { approved: true, userId: user.id }))).toBe("INVALID_TOKEN");
    expect(await code(h.provider.getConsentRequest("garbage"))).toBe("INVALID_TOKEN");
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    expect(await code(h.provider.tenant("acme").getConsentRequest(token))).toBe("INVALID_TOKEN");
    // A first-party access token is not a consent token.
    const at = (await h.auth.issueTokens(user.id)).accessToken;
    expect(await code(h.provider.getConsentRequest(at))).toBe("INVALID_TOKEN");
    h.clock.advance(11 * 60_000);
    expect(await code(h.provider.getConsentRequest(token))).toBe("TOKEN_EXPIRED");
    expect(await code(h.provider.submitConsent(token, { approved: true, userId: user.id }))).toBe("TOKEN_EXPIRED");
  });
  it("revoking consent removes it and revokes only that client's refresh tokens", async () => {
    const a = await newClient(h, { scopes: ["openid", "offline_access"] });
    const b = await newClient(h, { scopes: ["openid", "offline_access"] });
    const { session, user } = await signedUp(h);
    const exchange = async (c: typeof a) => {
      const g = await getCode(h, c.client.id, session, { scope: "openid offline_access" });
      const r = await h.provider.token(form({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier }, basic(c.client.id, c.secret!)));
      return r.body!.refresh_token as string;
    };
    const ra = await exchange(a);
    const rb = await exchange(b);
    await h.adapter.upsertConsent({ userId: user.id, clientId: a.client.id, scopes: ["openid"], createdAt: h.clock.now(), updatedAt: h.clock.now() });
    await h.provider.revokeConsent(user.id, a.client.id);
    expect(await h.adapter.getConsent(user.id, a.client.id)).toBeNull();
    const refresh = (c: typeof a, t: string) => h.provider.token(form({ grant_type: "refresh_token", refresh_token: t }, basic(c.client.id, c.secret!)));
    expect((await refresh(a, ra)).status).toBe(400);
    expect((await refresh(b, rb)).status).toBe(200);
    await h.provider.revokeConsent("ghost", a.client.id); // no-op
  });
});
