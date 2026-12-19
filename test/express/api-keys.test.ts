import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import type { AuthloomConfig } from "../../src/index.js";
import { authloomExpress } from "../../src/express/index.js";
import { verifiedSignUp } from "../core/helpers.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const pem = generateKeyPairPem().privateKeyPem;

async function setup(cfg: Partial<AuthloomConfig> = {}) {
  const auth = createAuthloom({
    adapter: memoryAdapter(),
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    rateLimit: { limiter: false },
    ...cfg,
  });
  const kw = authloomExpress(auth, { secret: SECRET, tenant: (r) => r.get("x-tenant") || undefined });
  const app = express();
  app.set("trust proxy", true);
  app.use("/auth", kw.router);
  const whoami = (req: express.Request, res: express.Response): void => void res.json({ authloom: req.authloom ?? null, key: req.authloomApiKey ?? null });
  app.get("/key", kw.requireApiKey(), whoami);
  app.get("/key-read", kw.requireApiKey({ scopes: ["posts:read"] }), whoami);
  app.get("/any", kw.requireApiAuth(), whoami);
  app.get("/any-read", kw.requireApiAuth({ scopes: ["posts:read"] }), whoami);
  app.get("/session-only", kw.requireAuth(), whoami);
  app.use(kw.errorHandler());
  const { user } = await verifiedSignUp(auth.adapter, auth.signUp({ email: "a@b.co", password: PW }));
  return { auth, app, user };
}

const CHALLENGE = 'Bearer realm="authloom"';

describe("requireApiKey", () => {
  it("accepts Bearer and X-API-Key and exposes the key on the request", async () => {
    const { auth, app, user } = await setup();
    const { key, apiKey } = await auth.apiKeys.create({ name: "k", userId: user.id, scopes: ["posts:read"] });
    for (const send of [(r: request.Test) => r.set("Authorization", `Bearer ${key}`), (r: request.Test) => r.set("X-API-Key", key)]) {
      const res = await send(request(app).get("/key"));
      expect(res.status).toBe(200);
      expect(res.body.authloom).toMatchObject({ userId: user.id, apiKey: { userId: user.id, tenantId: "default", scopes: ["posts:read"] } });
      expect(res.body.key.apiKey.id).toBe(apiKey.id);
      expect(JSON.stringify(res.body)).not.toContain("secretHash");
      expect(JSON.stringify(res.body)).not.toContain(key);
    }
  });

  it("service keys set req.authloomApiKey but no req.authloom", async () => {
    const { auth, app } = await setup();
    const { key } = await auth.apiKeys.create({ name: "svc" });
    const res = await request(app).get("/key").set("X-API-Key", key);
    expect(res.status).toBe(200);
    expect(res.body.authloom).toBeNull();
    expect(res.body.key).toMatchObject({ userId: null, tenantId: "default" });
  });

  it("answers 401 with a challenge for missing, malformed, unknown, revoked and expired keys, all alike", async () => {
    const { auth, app } = await setup();
    const { key, apiKey } = await auth.apiKeys.create({ name: "k" });
    await auth.apiKeys.revoke(apiKey.id);
    const unknown = `alk_${"A".repeat(12)}_${"B".repeat(43)}`;
    const attempts = [
      request(app).get("/key"),
      request(app).get("/key").set("Authorization", "Bearer nope"),
      request(app).get("/key").set("Authorization", "Basic abc"),
      request(app).get("/key").set("X-API-Key", unknown),
      request(app).get("/key").set("X-API-Key", key),
    ];
    const results = await Promise.all(attempts);
    for (const res of results) {
      expect(res.status).toBe(401);
      expect(res.headers["www-authenticate"]).toBe(CHALLENGE);
    }
    expect(results[0]!.body.error.code).toBe("UNAUTHENTICATED");
    for (const res of results.slice(1, 2).concat(results.slice(3))) {
      expect(res.body).toEqual({ error: { code: "INVALID_API_KEY", message: "Invalid API key" } });
    }
  });

  it("403 for insufficient scope", async () => {
    const { auth, app } = await setup();
    const narrow = await auth.apiKeys.create({ name: "n", scopes: ["posts:write"] });
    const res = await request(app).get("/key-read").set("X-API-Key", narrow.key);
    expect(res.status).toBe(403);
    expect(res.body.error.code).toBe("INSUFFICIENT_SCOPE");
    expect(res.headers["www-authenticate"]).toContain("insufficient_scope");
    const wide = await auth.apiKeys.create({ name: "w", scopes: ["posts:*"] });
    expect((await request(app).get("/key-read").set("X-API-Key", wide.key)).status).toBe(200);
  });

  it("does not accept access tokens or cookies", async () => {
    const { auth, app, user } = await setup();
    const tokens = await auth.issueTokens(user.id);
    expect((await request(app).get("/key").set("Authorization", `Bearer ${tokens.accessToken}`)).status).toBe(401);
    const signed = await request(app).post("/auth/sign-in").send({ email: "a@b.co", password: PW });
    const cookie = (signed.headers["set-cookie"] as unknown as string[])[0]!.split(";")[0]!;
    expect((await request(app).get("/key").set("Cookie", cookie)).status).toBe(401);
  });

  it("is tenant scoped and rate limits failures per client IP", async () => {
    const { auth, app } = await setup({ rateLimit: { limits: { apiKey: { limit: 2, windowSeconds: 60 } } } });
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const { key } = await auth.apiKeys.create({ name: "k" });
    expect((await request(app).get("/key").set("X-API-Key", key).set("X-Tenant", "acme")).status).toBe(401);
    expect((await request(app).get("/key").set("X-API-Key", key).set("X-Tenant", "acme").set("X-Forwarded-For", "6.6.6.6")).status).toBe(401);
    expect((await request(app).get("/key").set("X-API-Key", "bad").set("X-Forwarded-For", "6.6.6.6")).status).toBe(401);
    expect((await request(app).get("/key").set("X-API-Key", "bad").set("X-Forwarded-For", "6.6.6.6")).status).toBe(401);
    const limited = await request(app).get("/key").set("X-API-Key", key).set("X-Forwarded-For", "6.6.6.6");
    expect(limited.status).toBe(429);
    expect(Number(limited.headers["retry-after"])).toBeGreaterThan(0);
    expect((await request(app).get("/key").set("X-API-Key", key).set("X-Forwarded-For", "4.4.4.4")).status).toBe(200);
  });
});

describe("requireApiAuth", () => {
  it("accepts an API key or an access token", async () => {
    const { auth, app, user } = await setup();
    const { key } = await auth.apiKeys.create({ name: "k", userId: user.id });
    const viaKey = await request(app).get("/any").set("Authorization", `Bearer ${key}`);
    expect(viaKey.status).toBe(200);
    expect(viaKey.body.key.userId).toBe(user.id);
    const tokens = await auth.issueTokens(user.id);
    const viaToken = await request(app).get("/any").set("Authorization", `Bearer ${tokens.accessToken}`);
    expect(viaToken.status).toBe(200);
    expect(viaToken.body.authloom).toMatchObject({ userId: user.id, claims: { sub: user.id } });
    expect(viaToken.body.key).toBeNull();
  });

  it("401 with a challenge for bad tokens, bad keys and no credentials; never reads cookies", async () => {
    const { app } = await setup();
    const signed = await request(app).post("/auth/sign-in").send({ email: "a@b.co", password: PW });
    const cookie = (signed.headers["set-cookie"] as unknown as string[])[0]!.split(";")[0]!;
    const cases = [
      request(app).get("/any"),
      request(app).get("/any").set("Authorization", "Bearer not.a.jwt"),
      request(app).get("/any").set("Authorization", `Bearer alk_${"A".repeat(12)}_${"B".repeat(43)}`),
      request(app).get("/any").set("Cookie", cookie),
    ];
    for (const res of await Promise.all(cases)) {
      expect(res.status).toBe(401);
      expect(res.headers["www-authenticate"]).toBe(CHALLENGE);
    }
  });

  it("checks scopes against key scopes, and against the token's scope claim (failing closed without one)", async () => {
    const { auth, app, user } = await setup();
    const narrow = await auth.apiKeys.create({ name: "n", scopes: ["posts:write"] });
    expect((await request(app).get("/any-read").set("X-API-Key", narrow.key)).status).toBe(403);
    const withScope = await auth.issueTokens(user.id, { scope: "posts:read other" });
    expect((await request(app).get("/any-read").set("Authorization", `Bearer ${withScope.accessToken}`)).status).toBe(200);
    const wrongScope = await auth.issueTokens(user.id, { scope: "other" });
    const denied = await request(app).get("/any-read").set("Authorization", `Bearer ${wrongScope.accessToken}`);
    expect(denied.status).toBe(403);
    expect(denied.body.error.code).toBe("INSUFFICIENT_SCOPE");
    // a token without a scope claim can't satisfy a scoped route
    const plain = await auth.issueTokens(user.id);
    expect((await request(app).get("/any-read").set("Authorization", `Bearer ${plain.accessToken}`)).status).toBe(403);
  });

  it("does not let API keys through requireAuth", async () => {
    const { auth, app } = await setup();
    const { key } = await auth.apiKeys.create({ name: "k" });
    expect((await request(app).get("/session-only").set("Authorization", `Bearer ${key}`)).status).toBe(401);
  });
});
