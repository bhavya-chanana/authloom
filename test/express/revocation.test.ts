import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { authloomExpress } from "../../src/express/index.js";
import { authloomNext } from "../../src/next/index.js";
import { createProvider } from "../../src/provider/index.js";
import { authorizeUrl, basic, pkce, REDIRECT } from "../provider/helpers.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const ISS = "https://auth.test";
const pem = generateKeyPairPem().privateKeyPem;

async function world(on: boolean) {
  const auth = createAuthloom({
    adapter: memoryAdapter(),
    secret: SECRET,
    jwt: { issuer: ISS, audience: "api", privateKeyPem: pem, checkRevocation: on },
    rateLimit: { limiter: false },
  });
  const provider = createProvider(auth, { loginUrl: () => "/login", consentUrl: () => "/consent", revokeOnSignOut: on });
  const kw = authloomExpress(auth, { secret: SECRET, provider });
  const next = authloomNext(auth, { secret: SECRET });
  const app = express();
  app.get("/me", kw.requireAuth(), (req, res) => void res.json({ id: req.authloom!.userId }));
  app.get("/api", kw.requireApiAuth(), (_req, res) => void res.json({ ok: true }));
  app.use("/", kw.router);
  const up = await request(app).post("/sign-up").send({ email: "a@b.co", password: PW });
  const cookie = (up.headers["set-cookie"] as unknown as string[])[0]!.split(";")[0]!;
  const bearer = (path: string, t: string) => request(app).get(path).set("Authorization", `Bearer ${t}`).then((r) => r.status);
  return { app, provider, next, cookie, bearer };
}

describe.each([[true], [false]])("sign-out over HTTP, checkRevocation and revokeOnSignOut %s", (on) => {
  it("first-party access tokens on requireAuth, requireApiAuth and next getAuth", async () => {
    const w = await world(on);
    const t = (await request(w.app).post("/token").set("Cookie", w.cookie)).body.accessToken as string;
    const all = async () => [await w.bearer("/me", t), await w.bearer("/api", t), (await w.next.getAuth({ cookies: null, authorization: `Bearer ${t}` })) !== null];
    expect(await all()).toEqual([200, 200, true]);
    expect((await request(w.app).post("/sign-out").set("Cookie", w.cookie)).status).toBe(204);
    expect(await all()).toEqual(on ? [401, 401, false] : [200, 200, true]);
  });
  it("tokens of an OAuth client the session signed in to", async () => {
    const w = await world(on);
    const c = await w.provider.clients.create({ name: "App", firstParty: true, redirectUris: [REDIRECT], scopes: ["openid", "offline_access"] });
    const client = basic(c.client.id, c.clientSecret!);
    const login = async (scope: string) => {
      const { verifier, challenge } = pkce();
      const r = await request(w.app).get(authorizeUrl(c.client.id, { challenge, scope }).slice(ISS.length)).set("Cookie", w.cookie);
      const code = new URL(r.headers.location!).searchParams.get("code")!;
      return (await request(w.app).post("/oauth2/token").set("Authorization", client).type("form").send({ grant_type: "authorization_code", code, redirect_uri: REDIRECT, code_verifier: verifier })).body;
    };
    const [online, offline] = [await login("openid"), await login("openid offline_access")];
    expect([await w.bearer("/oauth2/userinfo", online.access_token), await w.bearer("/oauth2/userinfo", offline.access_token)]).toEqual([200, 200]);
    await request(w.app).post("/sign-out").set("Cookie", w.cookie);
    expect([await w.bearer("/oauth2/userinfo", online.access_token), await w.bearer("/oauth2/userinfo", offline.access_token)]).toEqual(on ? [401, 401] : [200, 200]);
    const r = await request(w.app).post("/oauth2/token").set("Authorization", client).type("form").send({ grant_type: "refresh_token", refresh_token: offline.refresh_token });
    expect(r.status).toBe(on ? 400 : 200);
  });
});
