import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import { authloomNext } from "../../src/next/index.js";
import { verifiedSignUp } from "../core/helpers.js";

const SECRET = "s".repeat(40);
const pem = generateKeyPairPem().privateKeyPem;

async function setup() {
  const auth = createAuthloom({
    adapter: memoryAdapter(),
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    rateLimit: { limiter: false },
  });
  const kw = authloomNext(auth, { secret: SECRET });
  const { user } = await verifiedSignUp(auth.adapter, auth.signUp({ email: "a@b.co", password: "correct horse battery" }));
  const echo = (_req: Request, ctx: { apiKey?: unknown; authloom?: unknown }) => Response.json({ apiKey: ctx.apiKey ?? null, authloom: ctx.authloom ?? null });
  return { auth, kw, user, echo };
}
const j = async (r: Response): Promise<any> => r.json(); // eslint-disable-line @typescript-eslint/no-explicit-any
const get = (headers: Record<string, string> = {}) => new Request("http://app.test/api/x", { headers });

describe("withApiKey / withApiAuth", () => {
  it("withApiKey authenticates keys from X-API-Key or Bearer and passes them in ctx", async () => {
    const { auth, kw, user, echo } = await setup();
    const owned = await auth.apiKeys.create({ name: "o", userId: user.id, scopes: ["a"] });
    const service = await auth.apiKeys.create({ name: "s", scopes: ["a"] });
    const h = kw.withApiKey(echo, { scopes: ["a"] });
    const r1 = await h(get({ "x-api-key": owned.key }), {});
    expect(r1.status).toBe(200);
    const b1 = await j(r1);
    expect(b1.apiKey).toMatchObject({ userId: user.id, tenantId: "default" });
    expect(b1.authloom).toEqual({ userId: user.id });
    expect(JSON.stringify(b1)).not.toContain("secretHash");
    const b2 = await j(await h(get({ authorization: `Bearer ${service.key}` }), {}));
    expect(b2.apiKey.userId).toBeNull();
    expect(b2.authloom).toBeNull();
  });

  it("401 with a challenge, 403 for scope, uniform errors", async () => {
    const { auth, kw, echo } = await setup();
    const narrow = await auth.apiKeys.create({ name: "n", scopes: ["b"] });
    const h = kw.withApiKey(echo, { scopes: ["a"] });
    const none = await h(get(), {});
    expect(none.status).toBe(401);
    expect(none.headers.get("www-authenticate")).toBe('Bearer realm="authloom"');
    const bad = await h(get({ "x-api-key": "alk_nope" }), {});
    expect(bad.status).toBe(401);
    expect((await j(bad)).error.code).toBe("INVALID_API_KEY");
    expect(bad.headers.get("www-authenticate")).toBe('Bearer realm="authloom"');
    const scope = await h(get({ "x-api-key": narrow.key }), {});
    expect(scope.status).toBe(403);
    expect((await j(scope)).error.code).toBe("INSUFFICIENT_SCOPE");
  });

  it("withApiAuth also accepts access tokens, honouring their scope claim", async () => {
    const { auth, kw, user, echo } = await setup();
    const h = kw.withApiAuth(echo, { scopes: ["a"] });
    const ok = await auth.issueTokens(user.id, { scope: "a b" });
    const r = await h(get({ authorization: `Bearer ${ok.accessToken}` }), {});
    expect(r.status).toBe(200);
    expect((await j(r)).authloom).toMatchObject({ userId: user.id });
    const wrong = await auth.issueTokens(user.id, { scope: "b" });
    expect((await h(get({ authorization: `Bearer ${wrong.accessToken}` }), {})).status).toBe(403);
    const junk = await h(get({ authorization: "Bearer junk" }), {});
    expect(junk.status).toBe(401);
    expect(junk.headers.get("www-authenticate")).toBe('Bearer realm="authloom"');
    // withApiKey refuses tokens
    expect((await kw.withApiKey(echo)(get({ authorization: `Bearer ${ok.accessToken}` }), {})).status).toBe(401);
  });
});
