import { createLocalJWKSet, jwtVerify } from "jose";
import * as oauth from "oauth4webapi";
import { describe, expect, it } from "vitest";
import { ISS, newClient, REDIRECT, setup, signedUp, type Harness } from "./helpers.js";

/** An in-process "HTTP server" for one tenant: maps URLs to provider methods so a real RP library can drive it. */
function router(h: Harness, tenant?: string) {
  const p = tenant ? h.provider.tenant(tenant) : h.provider;
  const iss = tenant ? `${ISS}/t/${tenant}` : ISS;
  const calls: string[] = [];
  const fetchFn: typeof fetch = async (input, init) => {
    const req = new Request(input as string, init);
    const url = new URL(req.url);
    const path = url.pathname.slice(new URL(iss).pathname.replace(/\/$/, "").length);
    calls.push(`${req.method} ${path}`);
    const json = (status: number, body: unknown, headers: Record<string, string> = {}) =>
      new Response(body === null ? null : JSON.stringify(body), { status, headers: { "content-type": "application/json", ...headers } });
    if (path === "/.well-known/openid-configuration") return json(200, p.discovery());
    if (path === "/.well-known/jwks.json") return json(200, await h.auth.getJwks());
    const params: Record<string, string> = {};
    if (req.method === "POST") new URLSearchParams(await req.text()).forEach((v, k) => (params[k] = v));
    const ep = { params, authorization: req.headers.get("authorization") };
    const res =
      path === "/oauth2/token" ? await p.token(ep)
      : path === "/oauth2/userinfo" ? await p.userinfo(ep)
      : path === "/oauth2/revoke" ? await p.revoke(ep)
      : path === "/oauth2/introspect" ? await p.introspect(ep)
      : null;
    if (!res) return json(404, { error: "not_found" });
    return new Response(res.body ? JSON.stringify(res.body) : null, { status: res.status, headers: res.headers });
  };
  return { fetch: fetchFn, calls, iss };
}

describe("a real relying party (oauth4webapi) signing in through Authloom", () => {
  it("runs discovery, PKCE code flow, ID token validation, userinfo, refresh, introspection, revocation", async () => {
    const h = setup();
    const net = router(h);
    const { client, secret } = await newClient(h, { scopes: ["openid", "profile", "email", "offline_access"], firstParty: false });
    const { session, user } = await signedUp(h);
    const f = { [oauth.customFetch]: net.fetch };

    // 1. discovery (validates the issuer)
    const issuer = new URL(ISS);
    const as = await oauth.processDiscoveryResponse(issuer, await oauth.discoveryRequest(issuer, f));
    expect(as.issuer).toBe(ISS);
    expect(as.code_challenge_methods_supported).toEqual(["S256"]);
    expect(as.authorization_response_iss_parameter_supported).toBe(true);

    // 2. authorization request with PKCE, nonce and state
    const rpClient: oauth.Client = { client_id: client.id, id_token_signed_response_alg: "ES256" };
    const rpAuth = oauth.ClientSecretBasic(secret!);
    const verifier = oauth.generateRandomCodeVerifier();
    const challenge = await oauth.calculatePKCECodeChallenge(verifier);
    const state = oauth.generateRandomState();
    const nonce = oauth.generateRandomNonce();
    const authUrl = new URL(as.authorization_endpoint!);
    authUrl.search = new URLSearchParams({
      client_id: client.id, redirect_uri: REDIRECT, response_type: "code", scope: "openid profile email offline_access",
      code_challenge: challenge, code_challenge_method: "S256", state, nonce,
    }).toString();

    // 3. the browser: login (we already have a session), then consent, then back to authorize
    // offline_access is requested, so consent is required for a third-party client.
    let r = await h.provider.authorize(authUrl, session);
    expect(r.type).toBe("consent");
    const token = new URL((r as { url: string }).url).searchParams.get("token")!;
    const resume = await h.provider.submitConsent(token, { approved: true, userId: user.id });
    r = await h.provider.authorize(resume.url, session);
    expect(r.type).toBe("redirect");
    const callback = new URL((r as { url: string }).url);
    expect(callback.origin + callback.pathname).toBe(REDIRECT);

    // 4. RP validates the response (state, RFC 9207 iss) and exchanges the code
    const params = oauth.validateAuthResponse(as, rpClient, callback, state);
    const tokenRes = await oauth.authorizationCodeGrantRequest(as, rpClient, rpAuth, params, REDIRECT, verifier, f);
    const result = await oauth.processAuthorizationCodeResponse(as, rpClient, tokenRes, { expectedNonce: nonce, requireIdToken: true });
    expect(result.token_type).toBe("bearer");
    expect(result.refresh_token).toBeTruthy();
    const claims = oauth.getValidatedIdTokenClaims(result)!;
    expect(claims).toMatchObject({ iss: ISS, sub: user.id, aud: client.id, nonce, azp: client.id });
    expect(claims.auth_time).toBeTypeOf("number");

    // 5. ID token signature against the published JWKS (what oauth4webapi leaves to the caller)
    const jwks = createLocalJWKSet((await (await net.fetch(as.jwks_uri!)).json()) as never);
    const verified = await jwtVerify(result.id_token!, jwks, { issuer: ISS, audience: client.id });
    expect(verified.protectedHeader.alg).toBe("ES256");
    expect(verified.payload.nonce).toBe(nonce);
    // at_hash binding: oauth4webapi validates it internally when present; double check the access token is verifiable too.
    const at = await jwtVerify(result.access_token, jwks, { issuer: ISS, audience: "api", typ: "at+jwt" });
    expect(at.payload.sub).toBe(user.id);

    // 6. userinfo
    const ui = await oauth.processUserInfoResponse(as, rpClient, claims.sub, await oauth.userInfoRequest(as, rpClient, result.access_token, f));
    expect(ui).toMatchObject({ sub: user.id, email: user.email, name: "Ann Lee" });

    // 7. refresh token rotation
    const refreshed = await oauth.processRefreshTokenResponse(as, rpClient, await oauth.refreshTokenGrantRequest(as, rpClient, rpAuth, result.refresh_token!, f));
    expect(refreshed.refresh_token).toBeTruthy();
    expect(refreshed.refresh_token).not.toBe(result.refresh_token);
    expect(refreshed.id_token).toBeTruthy();
    const introspect = async () => oauth.processIntrospectionResponse(as, rpClient, await oauth.introspectionRequest(as, rpClient, rpAuth, refreshed.access_token, f));
    expect(await introspect()).toMatchObject({ active: true, sub: user.id, client_id: client.id });
    const reuse = oauth.refreshTokenGrantRequest(as, rpClient, rpAuth, result.refresh_token!, f).then((res) => oauth.processRefreshTokenResponse(as, rpClient, res));
    await expect(reuse).rejects.toMatchObject({ error: "invalid_grant" });

    // 8. introspection and revocation (the reuse above already revoked the family, and its access tokens with it)
    expect((await introspect()).active).toBe(false);
    const dead = await oauth.processIntrospectionResponse(as, rpClient, await oauth.introspectionRequest(as, rpClient, rpAuth, refreshed.refresh_token!, f));
    expect(dead.active).toBe(false);
    await oauth.processRevocationResponse(await oauth.revocationRequest(as, rpClient, rpAuth, refreshed.access_token, f));
    expect(net.calls).toContain("POST /oauth2/token");
  });

  it("works for public clients with PKCE only and rejects a tampered state or issuer", async () => {
    const h = setup();
    const net = router(h);
    const { client } = await newClient(h, { tokenEndpointAuthMethod: "none" });
    const { session } = await signedUp(h);
    const f = { [oauth.customFetch]: net.fetch };
    const issuer = new URL(ISS);
    const as = await oauth.processDiscoveryResponse(issuer, await oauth.discoveryRequest(issuer, f));
    const rpClient: oauth.Client = { client_id: client.id, id_token_signed_response_alg: "ES256" };
    const verifier = oauth.generateRandomCodeVerifier();
    const state = oauth.generateRandomState();
    const nonce = oauth.generateRandomNonce();
    const url = new URL(as.authorization_endpoint!);
    url.search = new URLSearchParams({
      client_id: client.id, redirect_uri: REDIRECT, response_type: "code", scope: "openid", state, nonce,
      code_challenge: await oauth.calculatePKCECodeChallenge(verifier), code_challenge_method: "S256",
    }).toString();
    const r = await h.provider.authorize(url, session);
    const cb = new URL((r as { url: string }).url);
    expect(() => oauth.validateAuthResponse(as, rpClient, cb, "other-state")).toThrow();
    const wrongIss = new URL(cb);
    wrongIss.searchParams.set("iss", "https://evil.test");
    expect(() => oauth.validateAuthResponse(as, rpClient, wrongIss, state)).toThrow();
    const params = oauth.validateAuthResponse(as, rpClient, cb, state);
    // Wrong verifier is rejected by the server.
    const bad = await oauth.authorizationCodeGrantRequest(as, rpClient, oauth.None(), params, REDIRECT, oauth.generateRandomCodeVerifier(), f);
    await expect(oauth.processAuthorizationCodeResponse(as, rpClient, bad, { expectedNonce: nonce })).rejects.toMatchObject({ error: "invalid_grant" });
    // The failed attempt did not burn the code; the right verifier succeeds.
    const good = await oauth.authorizationCodeGrantRequest(as, rpClient, oauth.None(), params, REDIRECT, verifier, f);
    const res = await oauth.processAuthorizationCodeResponse(as, rpClient, good, { expectedNonce: nonce, requireIdToken: true });
    expect(oauth.getValidatedIdTokenClaims(res)?.nonce).toBe(nonce);
  });

  it("supports client_credentials and a per-tenant issuer end to end", async () => {
    const h = setup({}, { extraScopes: ["api:read"] });
    await h.auth.tenants.create({ id: "acme", name: "Acme" });
    const net = router(h, "acme");
    const { client, secret } = await newClient(h, { grantTypes: ["client_credentials"], redirectUris: [], scopes: ["api:read"] }, "acme");
    const f = { [oauth.customFetch]: net.fetch };
    const issuer = new URL(net.iss);
    const as = await oauth.processDiscoveryResponse(issuer, await oauth.discoveryRequest(issuer, f));
    expect(as.issuer).toBe(`${ISS}/t/acme`);
    const rpClient: oauth.Client = { client_id: client.id };
    const res = await oauth.processClientCredentialsResponse(
      as, rpClient, await oauth.clientCredentialsGrantRequest(as, rpClient, oauth.ClientSecretBasic(secret!), new URLSearchParams({ scope: "api:read" }), f),
    );
    expect(res.scope).toBe("api:read");
    const jwks = createLocalJWKSet((await h.auth.getJwks()) as never);
    const { payload } = await jwtVerify(res.access_token, jwks, { issuer: `${ISS}/t/acme`, audience: "api", typ: "at+jwt" });
    expect(payload).toMatchObject({ sub: client.id, tid: "acme" });
    // The default tenant's endpoint does not know this client.
    const net2 = router(h);
    const as2 = await oauth.processDiscoveryResponse(new URL(ISS), await oauth.discoveryRequest(new URL(ISS), { [oauth.customFetch]: net2.fetch }));
    const wrong = await oauth.clientCredentialsGrantRequest(as2, rpClient, oauth.ClientSecretBasic(secret!), new URLSearchParams(), { [oauth.customFetch]: net2.fetch });
    await expect(oauth.processClientCredentialsResponse(as2, rpClient, wrong)).rejects.toBeInstanceOf(oauth.WWWAuthenticateChallengeError);
  });
});
