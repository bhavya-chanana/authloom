import express from "express";
import request from "supertest";
import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { authloomExpress } from "../../src/express/index.js";
import { signUpOk } from "../core/helpers.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const pem = generateKeyPairPem().privateKeyPem;

async function setup() {
  const sent: { tenantId: string; token: string }[] = [];
  const auth = createAuthloom({
    adapter: memoryAdapter(),
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    rateLimit: { limiter: false },
    hooks: { sendInvitation: ({ tenantId, token }) => void sent.push({ tenantId, token }) },
  });
  await auth.tenants.create({ id: "acme", name: "Acme" });
  const kw = authloomExpress(auth, { secret: SECRET, tenant: (r) => r.get("x-tenant") || undefined });
  const app = express();
  app.use("/auth", kw.router);
  app.get("/me", kw.requireAuth(), (req, res) => void res.json(req.authloom));
  app.use(kw.errorHandler());
  return { auth, app, sent };
}
const cookieOf = (res: request.Response): string => {
  const c = (res.headers["set-cookie"] as unknown as string[] | undefined) ?? [];
  return c.find((x) => x.startsWith("authloom.session="))?.split(";")[0] ?? "";
};

describe("POST /auth/invitations/accept", () => {
  it("creates the user, sets the session cookie, and the token works once", async () => {
    const { auth, app, sent } = await setup();
    await auth.tenant("acme").invitations.create({ email: "New@Acme.com" });
    const res = await request(app).post("/auth/invitations/accept").set("x-tenant", "acme").send({ token: sent[0]!.token, password: PW, name: "Nina" });
    expect(res.status).toBe(201);
    expect(res.body).toMatchObject({ created: true, mfaRequired: false, user: { email: "new@acme.com", name: "Nina", tenantId: "acme" } });
    expect(JSON.stringify(res.body)).not.toContain("passwordHash");
    const cookie = cookieOf(res);
    expect(cookie).not.toBe("");
    const me = await request(app).get("/me").set("x-tenant", "acme").set("Cookie", cookie);
    expect(me.status).toBe(200);
    expect(me.body.userId).toBe(res.body.user.id);
    const again = await request(app).post("/auth/invitations/accept").set("x-tenant", "acme").send({ token: sent[0]!.token });
    expect(again.status).toBe(401);
    expect(again.body.error.code).toBe("INVALID_TOKEN");
    expect(cookieOf(again)).toBe("");
  });

  it("gives 200 and no session for an existing user, 400 for a missing token or weak password, 401 in the wrong tenant", async () => {
    const { auth, app, sent } = await setup();
    const acme = auth.tenant("acme");
    await signUpOk(acme.signUp({ email: "have@acme.com", password: PW }));
    await acme.invitations.create({ email: "have@acme.com" });
    await acme.invitations.create({ email: "weak@acme.com" });
    const wrongTenant = await request(app).post("/auth/invitations/accept").send({ token: sent[0]!.token }); // default tenant
    expect(wrongTenant.status).toBe(401);
    expect((await request(app).post("/auth/invitations/accept").set("x-tenant", "acme").send({})).status).toBe(400);
    const weak = await request(app).post("/auth/invitations/accept").set("x-tenant", "acme").send({ token: sent[1]!.token, password: "x" });
    expect(weak.status).toBe(400);
    expect(weak.body.error.code).toBe("WEAK_PASSWORD");
    const ok = await request(app).post("/auth/invitations/accept").set("x-tenant", "acme").send({ token: sent[0]!.token });
    expect(ok.status).toBe(200);
    expect(ok.body).toMatchObject({ created: false, signInRequired: true }); // unverified existing account: joined, but no session
    expect(cookieOf(ok)).toBe("");
  });
});

describe("POST /auth/invitations/accept: existing verified user", () => {
  it("joins but gets no cookie: the link is not a sign-in link", async () => {
    const { auth, app, sent } = await setup();
    const acme = auth.tenant("acme");
    const u = await signUpOk(acme.signUp({ email: "have@acme.com", password: PW }));
    await auth.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    await acme.invitations.create({ email: "have@acme.com" });
    const res = await request(app).post("/auth/invitations/accept").set("x-tenant", "acme").send({ token: sent[0]!.token });
    expect(res.status).toBe(200);
    expect(res.body).toMatchObject({ created: false, signInRequired: true, user: { id: u.user.id } });
    expect(cookieOf(res)).toBe("");
  });
});

describe("POST /auth/discover", () => {
  it("returns the tenant of a verified domain and null otherwise", async () => {
    const records: Record<string, string[][]> = {};
    const auth = createAuthloom({
      adapter: memoryAdapter(),
      jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
      rateLimit: { limiter: false },
      dns: { resolveTxt: async (n) => records[n] ?? Promise.reject(new Error("ENOTFOUND")) },
    });
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const { domain, txtRecord } = await auth.tenant("acme").domains.add("acme.com");
    records[txtRecord.name] = [[txtRecord.value]];
    await auth.tenant("acme").domains.verify(domain.id);
    const kw = authloomExpress(auth, { secret: SECRET });
    const app = express();
    app.use("/auth", kw.router);
    app.use(kw.errorHandler());
    const hit = await request(app).post("/auth/discover").send({ email: "bob@acme.com" });
    expect(hit.status).toBe(200);
    expect(hit.body).toEqual({ discovery: { tenantId: "acme", ssoConnectionId: null } });
    const miss = await request(app).post("/auth/discover").send({ email: "bob@nowhere.com" });
    expect(miss.body).toEqual({ discovery: null });
    expect((await request(app).post("/auth/discover").send({})).status).toBe(400);
  });
});
