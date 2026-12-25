import { describe, expect, it } from "vitest";
import type { Authloom } from "../../src/index.js";
import type { Provider } from "../../src/provider/index.js";
import { basic, form, getCode, PW, REDIRECT, type Harness } from "../provider/helpers.js";

// Loaded through a computed URL: see auth-server.ts.
const load = (file: string) => import(/* @vite-ignore */ new URL(`../../examples/auth-server/src/${file}.ts`, import.meta.url).href);

describe("auth-server: CHECK_REVOCATION and REVOKE_ON_SIGN_OUT", () => {
  it.each([undefined, "1"])("set to %s: what a sign-out ends", async (flag) => {
    const [{ loadConfig }, { createServices }] = await Promise.all([load("config"), load("services")]);
    const env = { DATABASE: "memory", ISSUER: "http://127.0.0.1:4000", CHECK_REVOCATION: flag, REVOKE_ON_SIGN_OUT: flag };
    const h = (await createServices(loadConfig(env), { hooks: {} })) as { auth: Authloom; provider: Provider };
    const c = await h.provider.clients.create({ name: "App", firstParty: true, redirectUris: [REDIRECT], scopes: ["openid", "offline_access"] });
    const u = await h.auth.signUp({ email: "a@example.com", password: PW });
    if (u.verificationRequired) throw new Error("unexpected");
    const session = { userId: u.user.id, authTime: u.session.createdAt, amr: u.session.amr, sessionId: u.session.id };
    const post = (p: Record<string, string>) => h.provider.token(form(p, basic(c.client.id, c.clientSecret!)));
    const g = await getCode(h as unknown as Harness, c.client.id, session, { scope: "openid offline_access" });
    const t = (await post({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier })).body as { access_token: string; refresh_token: string };
    const statuses = async () => [
      (await h.provider.userinfo({ params: {}, authorization: `Bearer ${t.access_token}` })).status,
      (await post({ grant_type: "refresh_token", refresh_token: t.refresh_token })).status,
    ];
    await h.auth.signOut(u.sessionToken);
    expect(await statuses()).toEqual(flag ? [401, 400] : [200, 200]);
  });
});
