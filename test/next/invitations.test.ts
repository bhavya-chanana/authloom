import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { authloomNext } from "../../src/next/index.js";
import { signUpOk } from "../core/helpers.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const pem = generateKeyPairPem().privateKeyPem;
const O = "http://app.test";

function post(path: string, body: unknown, tenant?: string): Request {
  const headers = new Headers({ "content-type": "application/json" });
  if (tenant) headers.set("x-tenant", tenant);
  return new Request(`${O}/api/auth${path}`, { method: "POST", headers, body: JSON.stringify(body) });
}
const sessionCookie = (r: Response): string => r.headers.getSetCookie().find((c) => c.startsWith("authloom.session="))?.split(";")[0] ?? "";

async function setup() {
  const sent: string[] = [];
  const records: Record<string, string[][]> = {};
  const auth = createAuthloom({
    adapter: memoryAdapter(),
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    rateLimit: { limiter: false },
    secret: SECRET,
    hooks: { sendInvitation: ({ token }) => void sent.push(token) },
    dns: { resolveTxt: async (n) => records[n] ?? Promise.reject(new Error("ENOTFOUND")) },
  });
  await auth.tenants.create({ id: "acme", name: "Acme" });
  const kw = authloomNext(auth, { secret: SECRET, tenant: (r) => r.headers.get("x-tenant") || undefined });
  return { auth, kw, sent, records };
}

describe("next: POST invitations/accept", () => {
  it("creates the user and sets the session cookie; a second use is 401", async () => {
    const { auth, kw, sent } = await setup();
    await auth.tenant("acme").invitations.create({ email: "n@acme.com", expiresInSeconds: 600 });
    const res = await kw.handler(post("/invitations/accept", { token: sent[0], password: PW }, "acme"));
    expect(res.status).toBe(201);
    const body = (await res.json()) as { created: boolean; user: { email: string } };
    expect(body).toMatchObject({ created: true, user: { email: "n@acme.com" } });
    expect(sessionCookie(res)).not.toBe("");
    const again = await kw.handler(post("/invitations/accept", { token: sent[0] }, "acme"));
    expect(again.status).toBe(401);
    expect(sessionCookie(again)).toBe("");
    const noToken = await kw.handler(post("/invitations/accept", {}, "acme"));
    expect(noToken.status).toBe(400);
  });

  it("an existing verified user joins but gets no cookie", async () => {
    const { auth, kw, sent } = await setup();
    const acme = auth.tenant("acme");
    const u = await signUpOk(acme.signUp({ email: "have@acme.com", password: PW }));
    await auth.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    await acme.invitations.create({ email: "have@acme.com" });
    const res = await kw.handler(post("/invitations/accept", { token: sent[0] }, "acme"));
    expect(res.status).toBe(200);
    expect(await res.json()).toMatchObject({ created: false, signInRequired: true });
    expect(sessionCookie(res)).toBe("");
  });
});

describe("next: POST discover", () => {
  it("routes an email to the tenant that verified its domain", async () => {
    const { auth, kw, records } = await setup();
    const { domain, txtRecord } = await auth.tenant("acme").domains.add("acme.com");
    records[txtRecord.name] = [[txtRecord.value]];
    await auth.tenant("acme").domains.verify(domain.id);
    const hit = await kw.handler(post("/discover", { email: "x@acme.com" }));
    expect(hit.status).toBe(200);
    expect(await hit.json()).toEqual({ discovery: { tenantId: "acme", ssoConnectionId: null } });
    expect(await (await kw.handler(post("/discover", { email: "x@other.com" }))).json()).toEqual({ discovery: null });
  });
});
