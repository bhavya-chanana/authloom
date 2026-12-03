import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { authloomNext, type AuthloomNextOptions } from "../../src/next/index.js";
import { startFakeProvider, type FakeProvider } from "../oauth/fake-provider.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const O = "http://app.test";
const pem = generateKeyPairPem().privateKeyPem;

let fake: FakeProvider;
beforeAll(async () => void (fake = await startFakeProvider("ES256")));
afterAll(async () => fake.close());

const get = (path: string, o: { tenant?: string; cookie?: string } = {}): Request => {
  const headers = new Headers();
  if (o.tenant) headers.set("x-tenant", o.tenant);
  if (o.cookie) headers.set("cookie", o.cookie);
  return new Request(`${O}/api/auth${path}`, { headers });
};
const cookiesOf = (r: Response): string[] => r.headers.getSetCookie();
const pairOf = (r: Response, name: string): string => cookiesOf(r).find((c) => c.startsWith(`${name}=`))?.split(";")[0] ?? "";

async function setup(opts: Partial<AuthloomNextOptions> = {}) {
  const records: Record<string, string[][]> = {};
  const auth = createAuthloom({
    adapter: memoryAdapter(),
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    secret: SECRET,
    rateLimit: { limiter: false },
    sso: { fetch: fake.fetch, allowInsecureRequests: true },
    dns: { resolveTxt: async (n) => records[n] ?? Promise.reject(new Error("ENOTFOUND")) },
  });
  await auth.tenants.create({ id: "acme", name: "Acme" });
  await auth.tenants.create({ id: "globex", name: "Globex" });
  const conn = await auth.tenant("acme").sso.create({ name: "IdP", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret });
  const kw = authloomNext(auth, { secret: SECRET, tenant: (r) => r.headers.get("x-tenant") || undefined, oauthRedirect: { success: "/dash", failure: "/login" }, ...opts });
  return { auth, kw, conn, records };
}

describe("next: enterprise SSO routes", () => {
  it("start redirects to the IdP and sets the state cookie; the callback signs the user in and clears it", async () => {
    const { kw, conn, auth } = await setup({ sso: { baseUrl: "https://app.test/api/auth" } });
    const start = await kw.handler(get(`/sso/${conn.id}`, { tenant: "acme" }));
    expect(start.status).toBe(302);
    const location = start.headers.get("location")!;
    const loc = new URL(location);
    expect(loc.origin + loc.pathname).toBe(`${fake.base}/authorize`);
    expect(loc.searchParams.get("redirect_uri")).toBe(`https://app.test/api/auth/sso/${conn.id}/callback`);
    expect(loc.searchParams.get("code_challenge_method")).toBe("S256");
    const raw = cookiesOf(start).find((c) => c.startsWith("authloom.sso="))!;
    expect(raw).toMatch(/HttpOnly/i);
    const code = fake.issueCode(location, { claims: { sub: "n-1", email: "Nia@acme.com", email_verified: true } });
    const cb = await kw.handler(get(`/sso/${conn.id}/callback?code=${code}&state=${loc.searchParams.get("state")}`, { tenant: "acme", cookie: pairOf(start, "authloom.sso") }));
    expect(cb.status).toBe(302);
    expect(cb.headers.get("location")).toBe("/dash");
    expect(cookiesOf(cb).some((c) => c.startsWith("authloom.sso=;"))).toBe(true);
    const session = pairOf(cb, "authloom.session");
    expect(session).not.toBe("");
    expect((await auth.tenant("acme").validateSession(session.split("=")[1]!))!.user.email).toBe("nia@acme.com");
  });

  it("start answers 404 for unknown, other-tenant and disabled connections", async () => {
    const { kw, conn, auth } = await setup();
    expect((await kw.handler(get("/sso/nope", { tenant: "acme" }))).status).toBe(404);
    expect((await kw.handler(get(`/sso/${conn.id}`, { tenant: "globex" }))).status).toBe(404);
    await auth.tenant("acme").sso.update(conn.id, { enabled: false });
    expect((await kw.handler(get(`/sso/${conn.id}`, { tenant: "acme" }))).status).toBe(404);
  });

  it("without baseUrl the callback comes from the request URL, and a non-https public origin is refused (400)", async () => {
    const { kw, conn } = await setup();
    const res = await kw.handler(get(`/sso/${conn.id}`, { tenant: "acme" })); // http://app.test is not loopback
    expect(res.status).toBe(400);
    expect(pairOf(res, "authloom.sso")).toBe("");
    const local = await kw.handler(new Request(`http://localhost:3000/api/auth/sso/${conn.id}`, { headers: { "x-tenant": "acme" } }));
    expect(local.status).toBe(302);
    expect(new URL(local.headers.get("location")!).searchParams.get("redirect_uri")).toBe(`http://localhost:3000/api/auth/sso/${conn.id}/callback`);
  });

  it("callback failures redirect to the failure URL: missing, tampered or foreign-tenant state, forged state, IdP error", async () => {
    const { kw, conn } = await setup({ sso: { baseUrl: "https://app.test/api/auth" } });
    const start = await kw.handler(get(`/sso/${conn.id}`, { tenant: "acme" }));
    const state = new URL(start.headers.get("location")!).searchParams.get("state");
    const pair = pairOf(start, "authloom.sso");
    const cb = (q: string, tenant: string, cookie?: string) => kw.handler(get(`/sso/${conn.id}/callback?${q}`, { tenant, ...(cookie ? { cookie } : {}) }));
    expect((await cb(`code=x&state=${state}`, "acme")).headers.get("location")).toBe("/login?error=OAUTH_ERROR");
    expect((await cb(`code=x&state=${state}`, "acme", `${pair}x`)).headers.get("location")).toBe("/login?error=OAUTH_ERROR");
    expect((await cb(`code=x&state=${state}`, "globex", pair)).headers.get("location")).toBe("/login?error=OAUTH_ERROR");
    const forged = await cb("code=x&state=forged", "acme", pair);
    expect(forged.headers.get("location")).toBe("/login?error=OAUTH_ERROR");
    expect(pairOf(forged, "authloom.session")).toBe("");
    expect((await cb(`error=access_denied&state=${state}`, "acme", pair)).headers.get("location")).toBe("/login?error=OAUTH_ERROR");
  });

  it("enforceSso answers password sign-in with 403 SSO_REQUIRED and the connection id", async () => {
    const { kw, conn, auth, records } = await setup();
    const t = auth.tenant("acme");
    const { domain, txtRecord } = await t.domains.add("acme.com");
    records[txtRecord.name] = [[txtRecord.value]];
    await t.domains.verify(domain.id);
    await auth.tenants.updateSettings("acme", { enforceSso: true });
    const res = await kw.handler(
      new Request(`${O}/api/auth/sign-in`, {
        method: "POST",
        headers: { "content-type": "application/json", "x-tenant": "acme" },
        body: JSON.stringify({ email: "a@acme.com", password: PW }),
      }),
    );
    expect(res.status).toBe(403);
    expect(await res.json()).toEqual({ error: { code: "SSO_REQUIRED", message: "Single sign-on is required for this email address", connectionId: conn.id } });
    expect(pairOf(res, "authloom.session")).toBe("");
  });

  it("rejects an invalid baseUrl at construction", async () => {
    const auth = createAuthloom({ adapter: memoryAdapter(), jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem }, secret: SECRET });
    expect(() => authloomNext(auth, { secret: SECRET, sso: { baseUrl: "nope" } })).toThrow();
  });
});
