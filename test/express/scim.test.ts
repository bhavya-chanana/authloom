import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { authloomScimExpress } from "../../src/express/index.js";

const pem = generateKeyPairPem().privateKeyPem;

async function setup(mount: (app: express.Express, h: express.RequestHandler) => void, opts: Partial<Parameters<typeof authloomScimExpress>[1]> = {}) {
  const auth = createAuthloom({ adapter: memoryAdapter(), jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem }, rateLimit: { limiter: false } });
  await auth.tenants.create({ id: "acme", name: "Acme" });
  const { key } = await auth.tenant("acme").apiKeys.create({ name: "scim", scopes: ["scim"] });
  const app = express();
  mount(app, authloomScimExpress(auth, { exposeRole: () => true, ...opts }));
  app.get("/other", (_req, res) => void res.send("other"));
  return { app, key, auth };
}

describe("authloomScimExpress", () => {
  it("serves SCIM at the root and passes other routes through", async () => {
    const { app, key } = await setup((a, h) => a.use(h));
    expect((await request(app).get("/other")).text).toBe("other");
    expect((await request(app).get("/t/acme/scim/v2/Users")).status).toBe(401);
    const created = await request(app).post("/t/acme/scim/v2/Users").set("Authorization", `Bearer ${key}`).set("Content-Type", "application/scim+json").send({ userName: "a@b.co" });
    expect(created.status).toBe(201);
    expect(created.headers["content-type"]).toContain("application/scim+json");
    expect(created.body.meta.location).toMatch(/^http:\/\/127\.0\.0\.1:\d+\/t\/acme\/scim\/v2\/Users\//);
    const list = await request(app).get("/t/acme/scim/v2/Users").set("Authorization", `Bearer ${key}`);
    expect(list.body.totalResults).toBe(1);
    const patched = await request(app)
      .patch(`/t/acme/scim/v2/Users/${created.body.id}`)
      .set("Authorization", `Bearer ${key}`)
      .set("Content-Type", "application/json")
      .send({ schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "Replace", path: "active", value: "False" }] });
    expect(patched.body.active).toBe(false);
    expect((await request(app).delete(`/t/acme/scim/v2/Users/${created.body.id}`).set("Authorization", `Bearer ${key}`)).status).toBe(204);
  });

  it("works when mounted under a prefix with basePath, and after a body parser", async () => {
    const { app, key } = await setup((a, h) => a.use("/api", express.json({ type: ["application/json", "application/scim+json"] }), h), { basePath: "/api", origin: "https://auth.example.com" });
    const r = await request(app).post("/api/t/acme/scim/v2/Groups").set("Authorization", `Bearer ${key}`).set("Content-Type", "application/scim+json").send({ displayName: "Eng" });
    expect(r.status).toBe(201);
    expect(r.body.meta.location).toBe(`https://auth.example.com/api/t/acme/scim/v2/Groups/${r.body.id}`);
    expect((await request(app).get("/t/acme/scim/v2/Groups").set("Authorization", `Bearer ${key}`)).status).toBe(404);
  });

  it("answers 413 for oversized bodies and a uniform 401 for a key of another tenant", async () => {
    const { app, key, auth } = await setup((a, h) => a.use(h));
    const big = await request(app).post("/t/acme/scim/v2/Users").set("Authorization", `Bearer ${key}`).set("Content-Type", "application/scim+json").send("x".repeat(1024 * 1024 + 10));
    expect(big.status).toBe(413);
    expect(big.body.schemas).toEqual(["urn:ietf:params:scim:api:messages:2.0:Error"]);
    await auth.tenants.create({ id: "globex", name: "Globex" });
    const other = (await auth.tenant("globex").apiKeys.create({ name: "k", scopes: ["scim"] })).key;
    const r = await request(app).get("/t/acme/scim/v2/Users").set("Authorization", `Bearer ${other}`);
    expect(r.status).toBe(401);
  });

  it("feeds req.ip to the rate limiter by default", async () => {
    const auth = createAuthloom({
      adapter: memoryAdapter(),
      jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
      rateLimit: { limits: { apiKey: { max: 2, windowSeconds: 60 } } } as never,
    });
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const app = express();
    app.use(authloomScimExpress(auth, { exposeRole: () => true }));
    const bad = `alk_${"A".repeat(12)}_${"B".repeat(43)}`;
    const codes: number[] = [];
    for (let i = 0; i < 4; i++) codes.push((await request(app).get("/t/acme/scim/v2/Users").set("Authorization", `Bearer ${bad}`)).status);
    expect(codes).toContain(429);
  });
});
