import { describe, expect, it } from "vitest";
import type { Authloom } from "../../src/index.js";
import type { Provider } from "../../src/provider/index.js";
import { basic, form, getCode, PW, REDIRECT, type Harness } from "../provider/helpers.js";

// Loaded through a computed URL: see auth-server.ts.
const load = (file: string) => import(/* @vite-ignore */ new URL(`../../examples/auth-server/src/${file}.ts`, import.meta.url).href);

describe("auth-server: CHECK_REVOCATION and REVOKE_ON_SIGN_OUT", () => {
  it.each([
    // [access token of an app with offline_access, its refresh token, access token of an app without]
    [undefined, undefined, [200, 200, 401]], // the defaults: offline_access outlives a sign-out
    ["0", "0", [200, 200, 200]],
    ["1", "1", [401, 400, 401]],
  ])("set to %s and %s: what a sign-out ends", async (check, revoke, expected) => {
    const [{ loadConfig }, { createServices }] = await Promise.all([load("config"), load("services")]);
    const env = { DATABASE: "memory", ISSUER: "http://127.0.0.1:4000", CHECK_REVOCATION: check, REVOKE_ON_SIGN_OUT: revoke };
    const h = (await createServices(loadConfig(env), { hooks: {} })) as { auth: Authloom; provider: Provider };
    const c = await h.provider.clients.create({ name: "App", firstParty: true, redirectUris: [REDIRECT], scopes: ["openid", "offline_access"] });
    const u = await h.auth.signUp({ email: "a@example.com", password: PW });
    if (u.verificationRequired) throw new Error("unexpected");
    const session = { userId: u.user.id, authTime: u.session.createdAt, amr: u.session.amr, sessionId: u.session.id };
    const post = (p: Record<string, string>) => h.provider.token(form(p, basic(c.client.id, c.clientSecret!)));
    const login = async (scope: string) => {
      const g = await getCode(h as unknown as Harness, c.client.id, session, { scope });
      return (await post({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier })).body as { access_token: string; refresh_token: string };
    };
    const userinfo = async (token: string) => (await h.provider.userinfo({ params: {}, authorization: `Bearer ${token}` })).status;
    const [offline, online] = [await login("openid offline_access"), await login("openid")];
    expect([await userinfo(offline.access_token), await userinfo(online.access_token)]).toEqual([200, 200]);
    await h.auth.signOut(u.sessionToken);
    const refresh = async () => (await post({ grant_type: "refresh_token", refresh_token: offline.refresh_token })).status;
    expect([await userinfo(offline.access_token), await refresh(), await userinfo(online.access_token)]).toEqual(expected);
  });
});
