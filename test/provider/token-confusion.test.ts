import { expect, it } from "vitest";
import { setup, signedUp, newClient, getCode, basic, form, REDIRECT } from "./helpers.js";
import { createCore } from "../../src/http/core.js";

const req = (path: string, at: string) => ({
  method: "POST",
  url: `https://auth.test${path}`,
  path,
  header: (n: string) => (n.toLowerCase() === "authorization" ? `Bearer ${at}` : null),
  body: {},
  ip: "1.2.3.4",
});

it("OIDC-provider access tokens are never first-party access tokens", async () => {
  const h = setup({ webauthn: { rpId: "auth.test", rpName: "x", origins: ["https://auth.test"] } } as never);
  const { session, user } = await signedUp(h);
  const c = await newClient(h, { firstParty: false, scopes: ["openid"], grantTypes: ["authorization_code", "client_credentials"] });
  await h.adapter.upsertConsent({ userId: user.id, clientId: c.client.id, scopes: ["openid"], createdAt: new Date(), updatedAt: new Date() });
  const g = await getCode(h, c.client.id, session, { scope: "openid" });
  const r = await h.provider.token(form({ grant_type: "authorization_code", code: g.code, redirect_uri: REDIRECT, code_verifier: g.verifier }, basic(c.client.id, c.secret!)));
  const at = r.body!.access_token as string;

  await expect(h.auth.verifyAccessToken(at)).rejects.toMatchObject({ code: "INVALID_TOKEN" });
  const core = createCore(h.auth, { secret: "x".repeat(40), provider: h.provider });
  expect((await core.handle(req("/passkeys/register/options", at), () => undefined))!.status).toBe(401);
  expect((await core.handle(req("/sign-out-everywhere", at), () => undefined))!.status).toBe(401);
  await expect(core.authenticateApi(req("/x", at), undefined, { allowToken: true })).rejects.toMatchObject({ status: 401 });
  expect(await core.authenticate(req("/x", at), undefined, false, [])).toBeNull();

  const cc = await h.provider.token(form({ grant_type: "client_credentials" }, basic(c.client.id, c.secret!)));
  expect(cc.status).toBe(200);
  await expect(h.auth.verifyAccessToken(cc.body!.access_token as string)).rejects.toMatchObject({ code: "INVALID_TOKEN" });

  // provider side is unaffected
  expect((await h.provider.userinfo({ params: {}, authorization: `Bearer ${at}` })).status).toBe(200);
  // first-party tokens still work
  const fp = (await h.auth.issueTokens(user.id)).accessToken;
  await expect(h.auth.verifyAccessToken(fp)).resolves.toMatchObject({ sub: user.id });
  expect(await core.authenticate(req("/x", fp), undefined, false, [])).not.toBeNull();
});
