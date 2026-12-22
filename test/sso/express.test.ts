import express from "express";
import request from "supertest";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { authloomExpress, type AuthloomExpressOptions } from "../../src/express/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { startFakeProvider, type FakeProvider } from "../oauth/fake-provider.js";
import { signUpOk } from "../core/helpers.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const pem = generateKeyPairPem().privateKeyPem;

let fake: FakeProvider;
beforeAll(async () => void (fake = await startFakeProvider("ES256")));
afterAll(async () => fake.close());

const setCookies = (res: request.Response): string[] => (res.headers["set-cookie"] as unknown as string[] | undefined) ?? [];
const pairOf = (res: request.Response, name: string): string => setCookies(res).find((c) => c.startsWith(`${name}=`))?.split(";")[0] ?? "";

async function setup(opts: Partial<AuthloomExpressOptions> = {}) {
  const records: Record<string, string[][]> = {};
  const adapter = memoryAdapter();
  const auth = createAuthloom({
    adapter,
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    secret: SECRET,
    rateLimit: { limiter: false },
    sso: { fetch: fake.fetch, allowInsecureRequests: true },
    dns: { resolveTxt: async (n) => records[n] ?? Promise.reject(new Error("ENOTFOUND")) },
  });
  await auth.tenants.create({ id: "acme", name: "Acme" });
  await auth.tenants.create({ id: "globex", name: "Globex" });
  const conn = await auth.tenant("acme").sso.create({ name: "IdP", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret });
  const kw = authloomExpress(auth, { secret: SECRET, tenant: (r) => r.get("x-tenant") || undefined, oauthRedirect: { success: "/dash", failure: "/login" }, ...opts });
  const app = express();
  app.use("/auth", kw.router);
  app.get("/me", kw.requireAuth(), (req, res) => void res.json(req.authloom));
  app.use(kw.errorHandler());
  return { auth, adapter, app, conn, records };
}

describe("express: enterprise SSO routes", () => {
  it("start redirects to the IdP with PKCE/state/nonce and a signed state cookie; the callback signs the user in", async () => {
    const { app, conn, auth } = await setup({ sso: { baseUrl: "https://app.test/auth" } });
    const start = await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "acme");
    expect(start.status).toBe(302);
    const loc = new URL(start.headers.location!);
    expect(loc.origin + loc.pathname).toBe(`${fake.base}/authorize`);
    expect(loc.searchParams.get("redirect_uri")).toBe(`https://app.test/auth/sso/${conn.id}/callback`);
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    expect(loc.searchParams.get("nonce")).toBeTruthy();
    const cookie = setCookies(start).find((c) => c.startsWith("authloom.sso="))!;
    expect(cookie).toMatch(/HttpOnly/i);
    expect(cookie).toMatch(/Max-Age=600/);
    const code = fake.issueCode(start.headers.location!, { claims: { sub: "e-1", email: "Pat@acme.com", email_verified: true, name: "Pat" } });
    const cb = await request(app)
      .get(`/auth/sso/${conn.id}/callback?code=${code}&state=${loc.searchParams.get("state")}`)
      .set("x-tenant", "acme")
      .set("Cookie", pairOf(start, "authloom.sso"));
    expect(cb.status).toBe(302);
    expect(cb.headers.location).toBe("/dash");
    expect(setCookies(cb).some((c) => c.startsWith("authloom.sso=;") && /Max-Age=0/.test(c))).toBe(true);
    const session = pairOf(cb, "authloom.session");
    expect(session).not.toBe("");
    const me = await request(app).get("/me").set("x-tenant", "acme").set("Cookie", session);
    expect(me.status).toBe(200);
    expect((await me.body.userId) as string).toBeTruthy();
    expect((await auth.tenant("acme").validateSession(session.split("=")[1]!))!.user.email).toBe("pat@acme.com");
  });

  it("derives the callback from the request URL when no baseUrl is set", async () => {
    const { app, conn } = await setup();
    const start = await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "acme");
    const ru = new URL(new URL(start.headers.location!).searchParams.get("redirect_uri")!);
    expect(ru.pathname).toBe(`/auth/sso/${conn.id}/callback`);
    expect(ru.search).toBe("");
  });

  it("unknown, other-tenant and disabled connections answer 404 on start", async () => {
    const { app, conn, auth } = await setup();
    expect((await request(app).get("/auth/sso/nope").set("x-tenant", "acme")).status).toBe(404);
    expect((await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "globex")).status).toBe(404);
    expect((await request(app).get(`/auth/sso/${conn.id}`)).status).toBe(404); // default tenant
    await auth.tenant("acme").sso.update(conn.id, { enabled: false });
    const r = await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "acme");
    expect(r.status).toBe(404);
    expect(r.body.error.code).toBe("SSO_CONNECTION_NOT_FOUND");
  });

  it("callback failures redirect to the failure URL with the error code, set no session and clear the state cookie", async () => {
    const { app, conn, auth } = await setup();
    const start = await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "acme");
    const loc = new URL(start.headers.location!);
    const state = loc.searchParams.get("state");
    const pair = pairOf(start, "authloom.sso");
    // No cookie.
    const none = await request(app).get(`/auth/sso/${conn.id}/callback?code=x&state=${state}`).set("x-tenant", "acme");
    expect(none.headers.location).toBe("/login?error=OAUTH_ERROR");
    expect(pairOf(none, "authloom.session")).toBe("");
    // Tampered cookie signature.
    const tampered = await request(app).get(`/auth/sso/${conn.id}/callback?code=x&state=${state}`).set("x-tenant", "acme").set("Cookie", `${pair}x`);
    expect(tampered.headers.location).toBe("/login?error=OAUTH_ERROR");
    // Cookie of tenant acme presented to globex.
    const wrongTenant = await request(app).get(`/auth/sso/${conn.id}/callback?code=x&state=${state}`).set("x-tenant", "globex").set("Cookie", pair);
    expect(wrongTenant.headers.location).toBe("/login?error=OAUTH_ERROR");
    // Cookie for one connection presented to another connection of the same tenant.
    const second = await auth.tenant("acme").sso.create({ name: "Second", issuer: fake.issuer, clientId: fake.clientId });
    const crossed = await request(app).get(`/auth/sso/${second.id}/callback?code=x&state=${state}`).set("x-tenant", "acme").set("Cookie", pair);
    expect(crossed.headers.location).toBe("/login?error=OAUTH_ERROR");
    // Wrong state / error response from the IdP.
    const badState = await request(app).get(`/auth/sso/${conn.id}/callback?code=x&state=forged`).set("x-tenant", "acme").set("Cookie", pair);
    expect(badState.headers.location).toBe("/login?error=OAUTH_ERROR");
    expect(setCookies(badState).some((c) => c.startsWith("authloom.sso=;"))).toBe(true);
    const denied = await request(app).get(`/auth/sso/${conn.id}/callback?error=access_denied&state=${state}`).set("x-tenant", "acme").set("Cookie", pair);
    expect(denied.headers.location).toBe("/login?error=OAUTH_ERROR");
  });

  it("a provisioning refusal (invite-only tenant) redirects with the library error code", async () => {
    const { app, conn, auth } = await setup();
    await auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    const start = await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "acme");
    const code = fake.issueCode(start.headers.location!, { claims: { sub: "p-1", email: "x@acme.com", email_verified: true } });
    const r = await request(app)
      .get(`/auth/sso/${conn.id}/callback?code=${code}&state=${new URL(start.headers.location!).searchParams.get("state")}`)
      .set("x-tenant", "acme")
      .set("Cookie", pairOf(start, "authloom.sso"));
    expect(r.headers.location).toBe("/login?error=SIGNUP_NOT_ALLOWED");
    expect(pairOf(r, "authloom.session")).toBe("");
  });

  it("with Secure cookies the state cookie is __Host-authloom.sso", async () => {
    const { app, conn } = await setup({ cookie: { secure: true } });
    const start = await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "acme");
    expect(setCookies(start).find((c) => c.startsWith("__Host-authloom.sso="))).toMatch(/; Path=\/;.*; Secure$/);
    const code = fake.issueCode(start.headers.location!, { claims: { sub: "h-1", email: "h@acme.com", email_verified: true } });
    const r = await request(app)
      .get(`/auth/sso/${conn.id}/callback?code=${code}&state=${new URL(start.headers.location!).searchParams.get("state")}`)
      .set("x-tenant", "acme")
      .set("Cookie", pairOf(start, "__Host-authloom.sso"));
    expect(r.headers.location).toBe("/dash");
    expect(setCookies(r).find((c) => c.startsWith("__Host-authloom.sso=;"))).toMatch(/Max-Age=0/);
  });

  it("with Secure cookies a state under the unprefixed name is refused, and an unexpected callback error is reported", async () => {
    const reports: { status: number; path: string }[] = [];
    const { app, conn, auth } = await setup({ cookie: { secure: true }, onError: (r) => void reports.push(r) });
    const start = await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "acme");
    const state = new URL(start.headers.location!).searchParams.get("state");
    const callback = (cookie: string) => request(app).get(`/auth/sso/${conn.id}/callback?code=x&state=${state}`).set("x-tenant", "acme").set("Cookie", cookie);
    const pair = pairOf(start, "__Host-authloom.sso");
    expect((await callback(pair.replace("__Host-", ""))).headers.location).toContain("error=OAUTH_ERROR");
    expect(reports).toEqual([]);
    const get = auth.adapter.getSsoConnection.bind(auth.adapter);
    auth.adapter.getSsoConnection = () => Promise.reject(new Error("db down"));
    try {
      expect((await callback(pair)).headers.location).toContain("error=OAUTH_ERROR");
    } finally {
      auth.adapter.getSsoConnection = get;
    }
    expect(reports).toEqual([expect.objectContaining({ status: 500, path: `/sso/${conn.id}/callback` })]);
  });

  it("MFA users get ?mfa=1, the mfaToken in an HttpOnly cookie, and no session cookie", async () => {
    const { app, conn, auth, adapter, records } = await setup();
    const { domain, txtRecord } = await auth.tenant("acme").domains.add("acme.com");
    records[txtRecord.name] = [[txtRecord.value]];
    await auth.tenant("acme").domains.verify(domain.id);
    const u = await signUpOk(auth.tenant("acme").signUp({ email: "mfa@acme.com", password: PW }));
    await adapter.updateUser(u.user.id, { emailVerifiedAt: new Date(), mfaEnabled: true });
    await adapter.createMfaFactor({ id: "f1", userId: u.user.id, type: "totp", secret: "x", label: null, confirmedAt: new Date(), lastUsedStep: null, createdAt: new Date() });
    const start = await request(app).get(`/auth/sso/${conn.id}`).set("x-tenant", "acme");
    const code = fake.issueCode(start.headers.location!, { claims: { sub: "m-1", email: "mfa@acme.com", email_verified: true } });
    const r = await request(app)
      .get(`/auth/sso/${conn.id}/callback?code=${code}&state=${new URL(start.headers.location!).searchParams.get("state")}`)
      .set("x-tenant", "acme")
      .set("Cookie", pairOf(start, "authloom.sso"));
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe("/dash?mfa=1");
    expect(pairOf(r, "authloom.mfa")).toMatch(/^authloom\.mfa=.+/);
    expect(pairOf(r, "authloom.session")).toBe("");
  });

  it("enforceSso answers password sign-in with 403 SSO_REQUIRED and the connection id", async () => {
    const { app, conn, auth, records } = await setup();
    const t = auth.tenant("acme");
    const { domain, txtRecord } = await t.domains.add("acme.com");
    records[txtRecord.name] = [[txtRecord.value]];
    await t.domains.verify(domain.id);
    await auth.tenants.updateSettings("acme", { enforceSso: true });
    const r = await request(app).post("/auth/sign-in").set("x-tenant", "acme").send({ email: "a@acme.com", password: PW });
    expect(r.status).toBe(403);
    expect(r.body).toEqual({ error: { code: "SSO_REQUIRED", message: "Single sign-on is required for this email address", connectionId: conn.id } });
    expect(pairOf(r, "authloom.session")).toBe("");
    const up = await request(app).post("/auth/sign-up").set("x-tenant", "acme").send({ email: "b@acme.com", password: PW });
    expect(up.status).toBe(403);
    expect(up.body.error.connectionId).toBe(conn.id);
  });

  it("rejects an invalid baseUrl at construction", async () => {
    const auth = createAuthloom({ adapter: memoryAdapter(), jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem }, secret: SECRET });
    for (const baseUrl of ["nope", "ftp://x.test", "https://x.test/a?q=1", "https://u:p@x.test"]) {
      expect(() => authloomExpress(auth, { secret: SECRET, sso: { baseUrl } })).toThrow();
    }
  });
});
