import { beforeEach, describe, expect, it, vi } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem, AuthloomError } from "../../src/index.js";
import type { Authloom, AuthloomConfig } from "../../src/index.js";
import { authloomNext } from "../../src/next/index.js";
import type { AuthloomNextOptions } from "../../src/next/index.js";
import type { OAuth } from "../../src/oauth/types.js";
import type { AuthorizeResult } from "../../src/provider/types.js";
import { fakeProvider } from "./fakes.js";
import { signUpOk } from "../core/helpers.js";
import { memoryRateLimiter } from "../../src/core/rate-limit.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const pem = generateKeyPairPem().privateKeyPem;
const O = "http://app.test";

function setup(opts: Partial<AuthloomNextOptions> = {}, cfg: Partial<AuthloomConfig> = {}) {
  const mails: { kind: string; token: string }[] = [];
  const auth = createAuthloom({
    adapter: memoryAdapter(),
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    rateLimit: { limiter: false },
    secret: SECRET,
    hooks: {
      sendVerificationEmail: ({ token }) => void mails.push({ kind: "verify", token }),
      sendPasswordResetEmail: ({ token }) => void mails.push({ kind: "reset", token }),
    },
    ...cfg,
  });
  const kw = authloomNext(auth, { secret: SECRET, ...opts });
  return { auth, kw, mails };
}

interface Init { method?: string; body?: unknown; form?: Record<string, string>; headers?: Record<string, string>; cookie?: string }
function req(path: string, init: Init = {}, base = "/api/auth"): Request {
  const headers = new Headers(init.headers);
  if (init.cookie) headers.set("cookie", init.cookie);
  let body: string | undefined;
  if (init.body !== undefined) {
    headers.set("content-type", "application/json");
    body = typeof init.body === "string" ? init.body : JSON.stringify(init.body);
  } else if (init.form) {
    headers.set("content-type", "application/x-www-form-urlencoded");
    body = new URLSearchParams(init.form).toString();
  }
  return new Request(`${O}${base}${path}`, { method: init.method ?? (body !== undefined ? "POST" : "GET"), headers, ...(body !== undefined ? { body } : {}) });
}
const cookiesOf = (r: Response): string[] => r.headers.getSetCookie();
const pair = (r: Response, name = "authloom.session"): string => cookiesOf(r).find((c) => c.startsWith(`${name}=`))?.split(";")[0] ?? "";

async function signUp(kw: ReturnType<typeof setup>["kw"], email = "a@b.co") {
  const res = await kw.handler(req("/sign-up", { body: { email, password: PW, name: "A" } }));
  const body = (await res.json()) as { user: { id: string } };
  return { res, cookie: pair(res), id: body.user.id };
}
async function j(r: Response): Promise<any> { // eslint-disable-line @typescript-eslint/no-explicit-any
  return r.json();
}

describe("construction and routing", () => {
  it("throws on a short secret", () => {
    const { auth } = setup();
    expect(() => authloomNext(auth, { secret: "x" })).toThrow(/32/);
  });
  it("404s outside basePath and for unknown routes; honors custom basePath", async () => {
    const { kw } = setup();
    expect((await kw.handler(new Request(`${O}/other/sign-in`, { method: "POST" }))).status).toBe(404);
    const r = await kw.handler(req("/nope"));
    expect(r.status).toBe(404);
    expect((await j(r)).error.code).toBe("NOT_FOUND");
    const c = setup({ basePath: "/x/auth/" });
    const ok = await c.kw.handler(req("/sign-up", { body: { email: "a@b.co", password: PW } }, "/x/auth"));
    expect(ok.status).toBe(201);
    expect((await c.kw.handler(req("/sign-up", { body: { email: "z@b.co", password: PW } }))).status).toBe(404);
  });
});

describe("auth routes", () => {
  let s: ReturnType<typeof setup>;
  beforeEach(() => void (s = setup()));

  it("sign-up sets the cookie; errors map", async () => {
    const { res, cookie } = await signUp(s.kw);
    expect(res.status).toBe(201);
    expect(cookie).toMatch(/^authloom\.session=.+/);
    expect(res.headers.get("cache-control")).toBe("no-store");
    const dup = await s.kw.handler(req("/sign-up", { body: { email: "A@b.co", password: PW } }));
    expect(dup.status).toBe(409);
    expect((await j(dup)).error.code).toBe("EMAIL_TAKEN");
    expect((await s.kw.handler(req("/sign-up", { body: { email: "x@b.co" } }))).status).toBe(400);
    expect((await s.kw.handler(req("/sign-in", { body: "{nope" }))).status).toBe(400);
    const big = await s.kw.handler(req("/sign-in", { body: { email: "a".repeat(200_000) } }));
    expect(big.status).toBe(413);
  });
  it("sign-in passes captchaToken to the CAPTCHA hook", async () => {
    const seen: string[] = [];
    const c = setup({}, { rateLimit: { limiter: memoryRateLimiter() }, signIn: { captchaAfter: 1 }, hooks: { verifyCaptcha: ({ token }) => (seen.push(token), token === "good") } });
    await signUp(c.kw);
    await c.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: "wrong-password" } }));
    const need = await c.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: PW } }));
    expect(need.status).toBe(401);
    expect((await j(need)).error.code).toBe("CAPTCHA_REQUIRED");
    expect((await c.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: PW, captchaToken: "good" } }))).status).toBe(200);
    expect(seen).toEqual(["good"]);
  });
  it("sign-in / session / sign-out", async () => {
    await signUp(s.kw);
    const bad = await s.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: "wrong-password" } }));
    expect(bad.status).toBe(401);
    const ok = await s.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: PW } }));
    const body = await j(ok);
    expect(body.mfaRequired).toBe(false);
    const cookie = pair(ok);
    const sess = await s.kw.handler(req("/session", { cookie }));
    expect(sess.status).toBe(200);
    expect((await j(sess)).user.email).toBe("a@b.co");
    const out = await s.kw.handler(req("/sign-out", { method: "POST", cookie }));
    expect(out.status).toBe(204);
    expect(cookiesOf(out)[0]).toMatch(/Max-Age=0/);
    expect((await s.kw.handler(req("/session", { cookie }))).status).toBe(401);
    expect((await s.kw.handler(req("/sign-out", { method: "POST" }))).status).toBe(204);
  });
  it("sign-in returns the MFA challenge without a cookie, mfa/verify finishes it", async () => {
    const { id } = await signUp(s.kw);
    await s.auth.adapter.updateUser(id, { mfaEnabled: true });
    const r = await s.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: PW } }));
    const b = await j(r);
    expect(b).toMatchObject({ mfaRequired: true });
    expect(cookiesOf(r)).toEqual([]);
    const spy = vi.spyOn(s.auth.mfa, "verifySignIn").mockImplementation(() => s.auth.createSession(id, {}, { amr: ["pwd", "otp"] }));
    const v = await s.kw.handler(req("/mfa/verify", { body: { mfaToken: b.mfaToken, recoveryCode: "abcd" } }));
    expect(v.status).toBe(200);
    expect(pair(v)).not.toBe("");
    expect(spy).toHaveBeenCalledWith(b.mfaToken, { recoveryCode: "abcd" }, expect.anything());
    expect((await s.kw.handler(req("/mfa/verify", { body: { mfaToken: "t" } }))).status).toBe(400);
  });
  it("sign-out-everywhere, tokens, jwks", async () => {
    const { cookie } = await signUp(s.kw);
    const other = pair(await s.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: PW } })));
    expect((await s.kw.handler(req("/sign-out-everywhere", { method: "POST" }))).status).toBe(401);
    const t = await j(await s.kw.handler(req("/token", { method: "POST", cookie })));
    expect(t.tokenType).toBe("Bearer");
    const r = await s.kw.handler(req("/token/refresh", { body: { refreshToken: t.refreshToken } }));
    expect(r.status).toBe(200);
    const reuse = await s.kw.handler(req("/token/refresh", { body: { refreshToken: t.refreshToken } }));
    expect((await j(reuse)).error.code).toBe("TOKEN_REUSED");
    const fresh = await j(await s.kw.handler(req("/token", { method: "POST", cookie })));
    expect((await s.kw.handler(req("/token/revoke", { body: { refreshToken: fresh.refreshToken } }))).status).toBe(204);
    const jwks = await s.kw.handler(req("/.well-known/jwks.json"));
    expect(jwks.headers.get("cache-control")).toBe("public, max-age=300");
    expect(jwks.headers.get("access-control-allow-origin")).toBe("*");
    expect((await j(jwks)).keys).toHaveLength(1);
    expect((await s.kw.handler(req("/sign-out-everywhere", { method: "POST", cookie }))).status).toBe(204);
    expect((await s.kw.handler(req("/session", { cookie: other }))).status).toBe(401);
    const off = setup({ routes: { tokens: false } });
    expect((await off.kw.handler(req("/.well-known/jwks.json"))).status).toBe(404);
  });
  it("email verification and password reset/change", async () => {
    const { cookie } = await signUp(s.kw);
    s.mails.length = 0;
    expect((await s.kw.handler(req("/email/verify-request", { method: "POST", cookie }))).status).toBe(204);
    const v = await s.kw.handler(req("/email/verify", { body: { token: s.mails[0]!.token } }));
    expect((await j(v)).user.emailVerifiedAt).toBeTruthy();
    s.mails.length = 0;
    expect((await s.kw.handler(req("/password/reset-request", { body: { email: "a@b.co" } }))).status).toBe(204);
    const rs = await s.kw.handler(req("/password/reset", { body: { token: s.mails[0]!.token, password: "brand new password" } }));
    expect(rs.status).toBe(204);
    expect(cookiesOf(rs)[0]).toMatch(/Max-Age=0/);
    const c2 = pair(await s.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: "brand new password" } })));
    expect((await s.kw.handler(req("/password/change", { body: { currentPassword: "x", newPassword: "yet another one" } }))).status).toBe(401);
    const ch = await s.kw.handler(req("/password/change", { cookie: c2, body: { currentPassword: "brand new password", newPassword: "yet another one" } }));
    expect(ch.status).toBe(204);
  });
  it.each([["with its refresh token keeps the app signed in", true, 200], ["without it signs the app out", false, 401]])("email verification from an app %s", async (_n, send, status) => {
    const { cookie } = await signUp(s.kw);
    const app = await j(await s.kw.handler(req("/token", { method: "POST", cookie })));
    const other = await j(await s.kw.handler(req("/token", { method: "POST", cookie })));
    const v = await s.kw.handler(req("/email/verify", { body: { token: s.mails[0]!.token, ...(send ? { refreshToken: app.refreshToken } : {}) } }));
    expect([v.status, Object.keys(await j(v))]).toEqual([200, ["user"]]);
    expect((await s.kw.handler(req("/token/refresh", { body: { refreshToken: app.refreshToken } }))).status).toBe(status);
    expect((await s.kw.handler(req("/token/refresh", { body: { refreshToken: other.refreshToken } }))).status).toBe(401);
    expect((await s.kw.handler(req("/session", { cookie }))).status).toBe(401);
  });
  it("rate limiting maps to 429 + Retry-After", async () => {
    const t = setup({}, { rateLimit: { limiter: { consume: () => Promise.resolve({ allowed: false, retryAfterSeconds: 4.2 }) } } });
    const r = await t.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: PW } }));
    expect(r.status).toBe(429);
    expect(r.headers.get("retry-after")).toBe("5");
  });
  it("passes the ip option into the request context", async () => {
    const seen: unknown[] = [];
    const t = setup({ ip: () => "9.9.9.9" });
    vi.spyOn(t.auth, "signIn").mockImplementation((_i, ctx) => (seen.push(ctx), Promise.reject(new AuthloomError("INVALID_CREDENTIALS"))));
    await t.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: PW }, headers: { "user-agent": "ua" } }));
    expect(seen[0]).toEqual({ ip: "9.9.9.9", userAgent: "ua" });
  });
  it("magic links", async () => {
    const links: string[] = [];
    const t = setup({}, { magicLink: { allowSignUp: true }, hooks: { sendMagicLink: ({ token }) => void links.push(token) } });
    expect((await t.kw.handler(req("/magic-link/request", { body: { email: "m@b.co" } }))).status).toBe(204);
    const v = await t.kw.handler(req("/magic-link/verify", { body: { token: links[0] } }));
    expect(v.status).toBe(200);
    expect(pair(v)).not.toBe("");
  });
});

describe("cookies and CSRF", () => {
  it("cookie attributes and naming", async () => {
    const a = setup({ cookie: { secure: true, sameSite: "strict" } });
    const c = cookiesOf((await signUp(a.kw)).res)[0]!;
    expect(c).toMatch(/^__Host-authloom\.session=.*HttpOnly.*SameSite=Strict.*; Secure/);
    const b = setup({ cookie: { secure: true, domain: "example.com" } });
    expect(cookiesOf((await signUp(b.kw)).res)[0]).toMatch(/^__Secure-authloom\.session=.*Domain=example\.com/);
    const d = setup({ cookie: { secure: false, name: "sid" } });
    const dc = cookiesOf((await signUp(d.kw)).res)[0]!;
    expect(dc).toMatch(/^sid=/);
    expect(Number(/Max-Age=(\d+)/.exec(dc)![1])).toBe(30 * 86400);
  });
  it("rejects foreign Origin, allows same-origin / allowedOrigins / none / bearer", async () => {
    const s = setup({ allowedOrigins: ["https://web.test"] });
    const body = { email: "a@b.co", password: PW };
    expect((await s.kw.handler(req("/sign-up", { body, headers: { origin: "https://evil.test" } }))).status).toBe(403);
    expect((await s.kw.handler(req("/sign-up", { body, headers: { origin: O } }))).status).toBe(201);
    expect((await s.kw.handler(req("/sign-in", { body, headers: { origin: "https://web.test" } }))).status).toBe(200);
    expect((await s.kw.handler(req("/sign-in", { body }))).status).toBe(200);
    expect((await s.kw.handler(req("/session", { headers: { origin: "https://evil.test" } }))).status).toBe(401);
    const { cookie } = await signUp(s.kw, "z@b.co");
    const tok = await j(await s.kw.handler(req("/token", { method: "POST", cookie })));
    const b = await s.kw.handler(req("/token/revoke", { body: { refreshToken: tok.refreshToken }, headers: { origin: "https://evil.test", authorization: `Bearer ${tok.accessToken}` } }));
    expect(b.status).toBe(204);
    const c = await s.kw.handler(req("/sign-out-everywhere", { method: "POST", cookie, headers: { origin: "https://evil.test" } }));
    expect(c.status).toBe(403);
    // A Bearer header doesn't excuse a request that also carries the session cookie.
    const both = await s.kw.handler(req("/sign-out-everywhere", { method: "POST", cookie, headers: { origin: "https://evil.test", authorization: `Bearer ${tok.accessToken}` } }));
    expect(both.status).toBe(403);
  });
  it("cookies are Secure unless NODE_ENV is development or test", async () => {
    const prev = process.env.NODE_ENV;
    try {
      for (const [env, secure] of [[undefined, true], ["staging", true], ["production", true], ["development", false], ["test", false]] as const) {
        if (env === undefined) delete process.env.NODE_ENV;
        else process.env.NODE_ENV = env;
        const c = cookiesOf((await signUp(setup().kw)).res)[0]!;
        expect([env, /; Secure/.test(c)]).toEqual([env, secure]);
      }
    } finally {
      process.env.NODE_ENV = prev;
    }
  });
  it("stops reading a body past 100 KB even without Content-Length", async () => {
    const s = setup();
    let pulled = 0;
    const chunk = new TextEncoder().encode("x".repeat(16_384));
    const body = new ReadableStream<Uint8Array>({ pull: (ctl) => void (pulled++ < 1000 ? ctl.enqueue(chunk) : ctl.close()) });
    const r = new Request(`${O}/api/auth/sign-in`, { method: "POST", headers: { "content-type": "application/json" }, body, duplex: "half" } as RequestInit);
    expect((await s.kw.handler(r)).status).toBe(413);
    expect(pulled).toBeLessThan(10);
  });
  it("warns once at setup when no ip option is given", () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    try {
      setup();
      expect(warn).toHaveBeenCalledTimes(1);
      expect(String(warn.mock.calls[0]![0])).toMatch(/no `ip` option/);
      warn.mockClear();
      setup({ ip: () => "1.2.3.4" });
      expect(warn).not.toHaveBeenCalled();
    } finally {
      warn.mockRestore();
    }
  });
});

describe("OAuth client routes", () => {
  function fake(auth: Authloom, mfa = false) {
    const calls: unknown[] = [];
    const o: OAuth = {
      getProvider(id) {
        if (id !== "fake") throw new AuthloomError("OAUTH_ERROR", "unknown");
        return {} as ReturnType<OAuth["getProvider"]>;
      },
      createAuthorizationRequest: () => Promise.resolve({ url: "https://idp.test/authorize?x=1", state: "st8", codeVerifier: "ver", nonce: "n0" }),
      async handleCallback(provider, input) {
        calls.push({ provider, input });
        if (input.callbackUrl.toString().includes("error=")) throw new AuthloomError("OAUTH_ERROR", "secret detail");
        const u = await signUpOk(auth.signUp({ email: "o@b.co", password: PW }));
        const profile = { id: "1", email: "o@b.co", emailVerified: true, name: null, image: null, raw: {} };
        if (mfa) return { mfaRequired: true, mfaToken: "mfa-tok", userId: u.user.id, methods: ["totp"], expiresAt: new Date(), isNewUser: false, profile };
        return { ...u, mfaRequired: false, isNewUser: true, profile };
      },
      linkAccount: () => Promise.reject(new Error("unused")),
      unlinkAccount: () => Promise.resolve(),
      getAccountTokens: () => Promise.resolve(null),
    };
    return { o, calls };
  }
  function mkApp(extra: Partial<AuthloomNextOptions> = {}, mfa = false) {
    const base = setup();
    const f = fake(base.auth, mfa);
    const kw = authloomNext(base.auth, { secret: SECRET, oauth: f.o, ...extra });
    return { kw, ...f };
  }
  const begin = async (kw: ReturnType<typeof setup>["kw"]) => {
    const r = await kw.handler(req("/oauth/fake"));
    return { r, raw: cookiesOf(r).find((c) => c.startsWith("authloom.oauth="))! };
  };

  it("redirects with a signed state cookie; unknown provider 404", async () => {
    const { kw } = mkApp();
    const { r, raw } = await begin(kw);
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("https://idp.test/authorize?x=1");
    expect(raw).toMatch(/HttpOnly/);
    expect(Number(/Max-Age=(\d+)/.exec(raw)![1])).toBe(600);
    const [payload] = decodeURIComponent(raw.split(";")[0]!.split("=")[1]!).split(".");
    expect(JSON.parse(Buffer.from(payload!, "base64url").toString())).toMatchObject({ provider: "fake", state: "st8" });
    expect((await kw.handler(req("/oauth/nope"))).status).toBe(404);
  });
  it("callback creates the session and clears state; failures redirect with a code", async () => {
    const { kw, calls } = mkApp({ oauthRedirect: { success: "/dash", failure: "/login" } });
    const { raw } = await begin(kw);
    const state = raw.split(";")[0]!;
    const r = await kw.handler(req("/oauth/fake/callback?code=c&state=st8", { cookie: state }));
    expect(r.headers.get("location")).toBe("/dash");
    expect(pair(r)).not.toBe("");
    expect(cookiesOf(r).some((c) => c.startsWith("authloom.oauth=;"))).toBe(true);
    expect(calls[0]).toMatchObject({ input: { callbackUrl: `${O}/api/auth/oauth/fake/callback?code=c&state=st8`, expectedState: "st8", codeVerifier: "ver", nonce: "n0" } });
    const none = await kw.handler(req("/oauth/fake/callback?code=c"));
    expect(none.headers.get("location")).toBe("/login?error=OAUTH_ERROR");
    const [name, val] = [state.split("=")[0]!, decodeURIComponent(state.slice(state.indexOf("=") + 1))];
    // Change the first character of the signature: the last ones hold few bits, so a fixed ending can be the real one by chance.
    const sig = val.indexOf(".") + 1;
    const tampered = `${name}=${encodeURIComponent(val.slice(0, sig) + (val[sig] === "A" ? "B" : "A") + val.slice(sig + 1))}`;
    expect((await kw.handler(req("/oauth/fake/callback?code=c", { cookie: tampered }))).headers.get("location")).toBe("/login?error=OAUTH_ERROR");
    const err = await kw.handler(req("/oauth/fake/callback?error=denied", { cookie: state }));
    expect(err.headers.get("location")).not.toContain("secret");
  });
  it("MFA challenge redirects with ?mfa=1, the token in an HttpOnly cookie, and no session cookie", async () => {
    const { kw } = mkApp({ oauthRedirect: { success: "/d?x=1", failure: "/l" } }, true);
    const { raw } = await begin(kw);
    const r = await kw.handler(req("/oauth/fake/callback?code=c&state=st8", { cookie: raw.split(";")[0]! }));
    expect(r.headers.get("location")).toBe("/d?x=1&mfa=1");
    expect(cookiesOf(r).some((c) => c.startsWith("authloom.mfa=mfa-tok;") && /HttpOnly/.test(c))).toBe(true);
    expect(pair(r)).toBe("");
  });
  it("per-tenant oauth factory", async () => {
    const base = setup();
    const seen: Array<string | undefined> = [];
    const f = fake(base.auth);
    const kw = authloomNext(base.auth, { secret: SECRET, oauth: (t) => (seen.push(t), f.o), tenant: (r) => r.headers.get("x-tenant") || undefined });
    await kw.handler(req("/oauth/fake", { headers: { "x-tenant": "acme" } }));
    await kw.handler(req("/oauth/fake"));
    expect(seen).toEqual(["acme", undefined]);
    expect((await setup().kw.handler(req("/oauth/fake"))).status).toBe(404);
  });
});

describe("tenants", () => {
  it("resolves per request and isolates sessions", async () => {
    const s = setup({ tenant: (r) => r.headers.get("x-tenant") || undefined });
    await s.auth.tenants.create({ id: "acme", name: "Acme" });
    const as = { "x-tenant": "acme" };
    const b = await s.kw.handler(req("/sign-up", { body: { email: "a@b.co", password: PW }, headers: as }));
    expect((await j(b)).user.tenantId).toBe("acme");
    const cookie = pair(b);
    expect((await s.kw.handler(req("/session", { cookie, headers: as }))).status).toBe(200);
    expect((await s.kw.handler(req("/session", { cookie }))).status).toBe(401);
    const ghost = await s.kw.handler(req("/sign-in", { body: { email: "a@b.co", password: PW }, headers: { "x-tenant": "ghost" } }));
    expect(ghost.status).toBe(404);
    expect((await j(ghost)).error.code).toBe("TENANT_NOT_FOUND");
    // getSession with a cookie string + headers for tenant resolution
    expect(await s.kw.getSession({ cookies: cookie, headers: new Headers(as) })).not.toBeNull();
    expect(await s.kw.getSession({ cookies: cookie })).toBeNull();
    expect(await s.kw.getSession({ cookies: cookie, tenantId: "acme" })).not.toBeNull();
  });
});

describe("getSession / getAuth", () => {
  it("accepts Request, cookie string, and Bearer for getAuth", async () => {
    const s = setup();
    const { cookie, id } = await signUp(s.kw);
    expect((await s.kw.getSession({ cookies: cookie }))?.user.id).toBe(id);
    expect((await s.kw.getSession(req("/x", { cookie })))?.session.id).toBeTruthy();
    expect(await s.kw.getSession({ cookies: null })).toBeNull();
    expect(await s.kw.getSession({ cookies: "authloom.session=bogus" })).toBeNull();
    expect(await s.kw.getSession({ cookies: `a=1; ${cookie}; b=2` })).not.toBeNull();
    const tok = await j(await s.kw.handler(req("/token", { method: "POST", cookie })));
    const viaBearer = await s.kw.getAuth(req("/x", { headers: { authorization: `Bearer ${tok.accessToken}` } }));
    expect(viaBearer?.userId).toBe(id);
    expect(viaBearer?.claims?.sub).toBe(id);
    expect(await s.kw.getAuth({ cookies: null, authorization: "Bearer junk" })).toBeNull();
    expect((await s.kw.getAuth({ cookies: cookie }))?.user?.email).toBe("a@b.co");
    // A database failure is an error, not "signed out", for a Bearer token as for a cookie.
    s.auth.adapter.getRefreshTokenByHash = () => Promise.reject(new Error("db down"));
    await expect(s.kw.getAuth({ cookies: null, authorization: `Bearer ${tok.accessToken}` })).rejects.toThrow("db down");
    expect(await s.kw.getAuth({ cookies: null, authorization: "Bearer junk" })).toBeNull();
  });
});

describe("middleware", () => {
  it("continues when signed in, redirects pages, 401s api paths", async () => {
    const s = setup();
    const { cookie } = await signUp(s.kw);
    const mw = s.kw.middleware({ protect: (p) => p.startsWith("/dashboard") || p.startsWith("/api/private"), redirectTo: "/login" });
    const page = (p: string, c?: string) => new Request(`${O}${p}`, c ? { headers: { cookie: c } } : {});
    expect(await mw(page("/public"))).toBeUndefined();
    expect(await mw(page("/dashboard/x", cookie))).toBeUndefined();
    const red = (await mw(page("/dashboard/x?y=1")))!;
    expect(red.status).toBe(302);
    expect(red.headers.get("location")).toBe(`${O}/login?next=${encodeURIComponent("/dashboard/x?y=1")}`);
    const api = (await mw(page("/api/private/data")))!;
    expect(api.status).toBe(401);
    expect((await j(api)).error.code).toBe("UNAUTHENTICATED");
    expect((await mw(page("/dashboard", "authloom.session=bogus")))!.status).toBe(302);
  });
  it("default protect skips the auth API; cookie mode only checks presence", async () => {
    const s = setup();
    const mw = s.kw.middleware();
    expect(await mw(new Request(`${O}/api/auth/session`))).toBeUndefined();
    expect((await mw(new Request(`${O}/home`)))!.status).toBe(302);
    const lite = s.kw.middleware({ mode: "cookie" });
    expect(await lite(new Request(`${O}/home`, { headers: { cookie: "authloom.session=anything" } }))).toBeUndefined();
    expect((await lite(new Request(`${O}/home`)))!.status).toBe(302);
  });
});

describe("withAuth", () => {
  it("401 / 403 / pass-through with identity and route ctx", async () => {
    const s = setup();
    const { cookie, id } = await signUp(s.kw);
    const h = s.kw.withAuth<{ params: { id: string } }>((_r, ctx) => Response.json({ who: ctx.authloom.userId, p: ctx.params.id }), {
      permission: "posts:write",
      scope: (_r, ctx) => ctx.params.id,
    });
    const call = (c?: string, pid = "t1") => h(new Request(`${O}/x`, c ? { headers: { cookie: c } } : {}), { params: { id: pid } });
    expect((await call()).status).toBe(401);
    expect((await call(cookie)).status).toBe(403);
    await s.auth.rbac.createRole("writer", { permissions: ["posts:write"] });
    await s.auth.rbac.assignRole(id, "writer", { scope: "t1" });
    const ok = await call(cookie);
    expect(ok.status).toBe(200);
    expect(await j(ok)).toEqual({ who: id, p: "t1" });
    expect((await call(cookie, "t2")).status).toBe(403);
    const plain = s.kw.withAuth((_r, c) => Response.json({ id: c.authloom.userId }));
    expect((await plain(new Request(`${O}/x`, { headers: { cookie } }), undefined)).status).toBe(200);
    const csrf = await plain(new Request(`${O}/x`, { method: "POST", headers: { cookie, origin: "https://evil.test" } }), undefined);
    expect(csrf.status).toBe(403);
    const bad = s.kw.withAuth(() => { throw new Error("internal detail"); });
    const br = await bad(new Request(`${O}/x`, { headers: { cookie } }), undefined);
    expect(br.status).toBe(500);
    expect(JSON.stringify(await j(br))).not.toContain("internal detail");
  });
  it("appends cookie updates when the session was extended", async () => {
    let t = Date.UTC(2026, 0, 1);
    const s = setup({}, { now: () => new Date(t), session: { absoluteTtlSeconds: 90 * 86400 } });
    const { cookie } = await signUp(s.kw);
    t += 2 * 86_400_000;
    const h = s.kw.withAuth(() => new Response("ok"));
    const r = await h(new Request(`${O}/x`, { headers: { cookie } }), undefined);
    expect(r.status).toBe(200);
    expect(cookiesOf(r)[0]!.split(";")[0]).toBe(cookie);
  });
});

describe("MFA management and step-up", () => {
  async function user(s: ReturnType<typeof setup>) {
    const { cookie, id } = await signUp(s.kw);
    return { cookie, id };
  }
  const post = (path: string, cookie: string, body: unknown = {}, method = "POST") => req(path, { method, body, cookie });

  it("enroll / confirm / list / remove / regenerate delegate to auth.mfa", async () => {
    const s = setup();
    const { cookie, id } = await user(s);
    const enroll = vi.spyOn(s.auth.mfa, "enrollTotp").mockResolvedValue({ factorId: "f1", secret: "SEC", otpauthUrl: "otpauth://x" });
    const confirm = vi.spyOn(s.auth.mfa, "confirmTotp").mockResolvedValue({ recoveryCodes: ["r1"] });
    const list = vi.spyOn(s.auth.mfa, "listFactors").mockResolvedValue([]);
    const remove = vi.spyOn(s.auth.mfa, "removeFactor").mockResolvedValue();
    const regen = vi.spyOn(s.auth.mfa, "regenerateRecoveryCodes").mockResolvedValue(["n1", "n2"]);
    expect((await s.kw.handler(post("/mfa/totp/enroll", ""))).status).toBe(401);
    const e = await s.kw.handler(post("/mfa/totp/enroll", cookie, { label: "me" }));
    expect(await j(e)).toEqual({ factorId: "f1", secret: "SEC", otpauthUrl: "otpauth://x" });
    expect(enroll).toHaveBeenCalledWith(id, { label: "me" });
    const c = await s.kw.handler(post("/mfa/totp/confirm", cookie, { factorId: "f1", code: "123456" }));
    expect(await j(c)).toEqual({ recoveryCodes: ["r1"] });
    expect(confirm).toHaveBeenCalledWith(id, "f1", "123456", expect.objectContaining({ keepSessionId: expect.any(String) }));
    expect((await s.kw.handler(post("/mfa/totp/confirm", cookie, { factorId: "f1" }))).status).toBe(400);
    expect(await j(await s.kw.handler(req("/mfa/factors", { cookie })))).toEqual({ factors: [] });
    expect(list).toHaveBeenCalledWith(id);
    expect((await s.kw.handler(post("/mfa/factors/f1", cookie, undefined, "DELETE"))).status).toBe(204);
    expect((await s.kw.handler(post("/mfa/factors/f2/delete", cookie))).status).toBe(204);
    expect(remove.mock.calls.map((x) => x[1])).toEqual(["f1", "f2"]);
    expect(await j(await s.kw.handler(post("/mfa/recovery-codes", cookie)))).toEqual({ recoveryCodes: ["n1", "n2"] });
    expect(regen).toHaveBeenCalledWith(id);
  });
  it("step-up: old sessions get 403 REAUTH_REQUIRED whatever their amr; fresh ones pass", async () => {
    let t = Date.now();
    const s = setup({}, { now: () => new Date(t), session: { absoluteTtlSeconds: 90 * 86400 } });
    const { id } = await user(s);
    vi.spyOn(s.auth.mfa, "enrollTotp").mockResolvedValue({ factorId: "f1", secret: "S", otpauthUrl: "u" });
    vi.spyOn(s.auth.mfa, "removeFactor").mockResolvedValue();
    vi.spyOn(s.auth.mfa, "regenerateRecoveryCodes").mockResolvedValue([]);
    vi.spyOn(s.auth.passkeys, "startRegistration").mockResolvedValue({ challengeId: "c", options: {} });
    vi.spyOn(s.auth.passkeys, "remove").mockResolvedValue();
    // session created "an hour ago" per the injected clock; the adapter compares against real time
    const old = await s.auth.createSession(id, {}, { amr: ["pwd"] });
    old.session.createdAt = new Date(Date.now() - 3_600_000);
    const spy = vi.spyOn(s.auth, "validateSession");
    const oldCookie = `authloom.session=${old.sessionToken}`;
    for (const [path, m] of [["/mfa/totp/enroll", "POST"], ["/mfa/factors/f1", "DELETE"], ["/mfa/recovery-codes", "POST"]] as const) {
      spy.mockResolvedValueOnce({ user: old.user, session: old.session, extended: false });
      const r = await s.kw.handler(post(path, oldCookie, {}, m));
      expect(r.status).toBe(403);
      expect((await j(r)).error.code).toBe("REAUTH_REQUIRED");
    }
    for (const [path, m] of [["/passkeys/register/options", "POST"], ["/passkeys/pk1", "DELETE"]] as const) {
      spy.mockResolvedValueOnce({ user: old.user, session: old.session, extended: false });
      expect((await s.kw.handler(post(path, oldCookie, {}, m))).status).toBe(403);
    }
    // a second factor of any age no longer counts
    for (const amr of [["pwd", "otp"], ["hwk"]] as const) {
      spy.mockResolvedValueOnce({ user: old.user, session: { ...old.session, amr: [...amr] }, extended: false });
      const r = await s.kw.handler(post("/mfa/totp/enroll", oldCookie));
      expect(r.status).toBe(403);
      expect((await j(r)).error.code).toBe("REAUTH_REQUIRED");
    }
    // a fresh session passes whatever its amr
    spy.mockResolvedValueOnce({ user: old.user, session: { ...old.session, createdAt: new Date() }, extended: false });
    expect((await s.kw.handler(post("/mfa/totp/enroll", oldCookie))).status).toBe(200);
    // confirm and list do not need step-up
    vi.spyOn(s.auth.mfa, "listFactors").mockResolvedValue([]);
    spy.mockResolvedValueOnce({ user: old.user, session: old.session, extended: false });
    expect((await s.kw.handler(req("/mfa/factors", { cookie: oldCookie }))).status).toBe(200);
    t += 1;
  });
  it("password/set needs a session and delegates to setPassword", async () => {
    const s = setup();
    const { cookie, id } = await user(s);
    const spy = vi.spyOn(s.auth, "setPassword").mockResolvedValue();
    expect((await s.kw.handler(req("/password/set", { body: { password: "x" } }))).status).toBe(401);
    expect((await s.kw.handler(req("/password/set", { body: {}, cookie }))).status).toBe(400);
    expect((await s.kw.handler(req("/password/set", { body: { password: "new password!" }, cookie }))).status).toBe(204);
    expect(spy).toHaveBeenCalledWith(id, "new password!");
  });
});

describe("passkey routes", () => {
  it("registration, authentication, list, rename, delete", async () => {
    const s = setup();
    const { cookie, id } = await signUp(s.kw);
    const startReg = vi.spyOn(s.auth.passkeys, "startRegistration").mockResolvedValue({ challengeId: "ch1", options: { challenge: "x" } });
    const finishReg = vi.spyOn(s.auth.passkeys, "finishRegistration").mockResolvedValue({ id: "pk1", name: "Mac" } as never);
    const startAuth = vi.spyOn(s.auth.passkeys, "startAuthentication").mockResolvedValue({ challengeId: "ch2", options: {} });
    const finishAuth = vi.spyOn(s.auth.passkeys, "finishAuthentication").mockImplementation(() => s.auth.createSession(id, {}, { amr: ["hwk"] }));
    const list = vi.spyOn(s.auth.passkeys, "list").mockResolvedValue([{ id: "pk1" }] as never);
    const rename = vi.spyOn(s.auth.passkeys, "rename").mockResolvedValue();
    const remove = vi.spyOn(s.auth.passkeys, "remove").mockResolvedValue();

    expect((await s.kw.handler(req("/passkeys/register/options", { method: "POST" }))).status).toBe(401);
    expect(await j(await s.kw.handler(req("/passkeys/register/options", { method: "POST", cookie })))).toEqual({ challengeId: "ch1", options: { challenge: "x" } });
    expect(startReg).toHaveBeenCalledWith(id);
    const v = await s.kw.handler(req("/passkeys/register/verify", { cookie, body: { challengeId: "ch1", response: { id: "r" }, name: "Mac" } }));
    expect(v.status).toBe(201);
    expect(finishReg).toHaveBeenCalledWith(id, "ch1", { id: "r" }, { name: "Mac" });
    expect((await s.kw.handler(req("/passkeys/register/verify", { cookie, body: { challengeId: "ch1" } }))).status).toBe(400);

    const o = await s.kw.handler(req("/passkeys/authenticate/options", { body: { email: "a@b.co" }, headers: { "user-agent": "ua" } }));
    expect(o.status).toBe(200);
    expect(startAuth).toHaveBeenCalledWith({ email: "a@b.co" }, { ip: null, userAgent: "ua" });
    await s.kw.handler(req("/passkeys/authenticate/options", { body: {} }));
    expect(startAuth).toHaveBeenLastCalledWith({}, expect.anything());
    const a = await s.kw.handler(req("/passkeys/authenticate/verify", { body: { challengeId: "ch2", response: { id: "r" } } }));
    expect(a.status).toBe(200);
    expect(pair(a)).not.toBe("");
    expect(finishAuth).toHaveBeenCalledWith("ch2", { id: "r" }, expect.anything());

    expect(await j(await s.kw.handler(req("/passkeys", { cookie })))).toEqual({ passkeys: [{ id: "pk1" }] });
    expect(list).toHaveBeenCalledWith(id);
    expect((await s.kw.handler(req("/passkeys/pk1", { method: "PATCH", cookie, body: { name: "New" } }))).status).toBe(204);
    expect(rename).toHaveBeenCalledWith(id, "pk1", "New");
    expect((await s.kw.handler(req("/passkeys/pk1", { method: "DELETE", cookie }))).status).toBe(204);
    expect(remove).toHaveBeenCalledWith(id, "pk1", expect.objectContaining({ keepSessionId: expect.any(String) }));
    expect((await s.kw.handler(req("/passkeys/pk1", { method: "DELETE", cookie, headers: { origin: "https://evil.test" } }))).status).toBe(403);
  });
  it("register/remove reject Bearer tokens", async () => {
    const s = setup();
    const { id } = await signUp(s.kw);
    vi.spyOn(s.auth.passkeys, "startRegistration").mockResolvedValue({ challengeId: "c", options: {} });
    vi.spyOn(s.auth.passkeys, "remove").mockResolvedValue();
    const headers = { authorization: `Bearer ${(await s.auth.issueTokens(id)).accessToken}` };
    expect((await s.kw.handler(req("/passkeys/register/options", { method: "POST", headers }))).status).toBe(401);
    expect((await s.kw.handler(req("/passkeys/pk1", { method: "DELETE", headers }))).status).toBe(401);
  });
});

describe("OIDC provider routes", () => {
  function mkProvider(authorize?: (url: string, session: unknown) => AuthorizeResult) {
    const s = setup();
    const fp = fakeProvider(authorize ? { authorize } : {});
    const kw = authloomNext(s.auth, { secret: SECRET, provider: fp.provider });
    return { ...s, kw, ...fp };
  }
  const pr = (path: string, init: Init = {}) => req(path, init, "/api/auth");

  it("absent without a provider option", async () => {
    expect((await setup().kw.handler(pr("/.well-known/openid-configuration"))).status).toBe(404);
  });
  it("discovery and jwks for default and /t/:tenant, with CORS", async () => {
    const { kw, provider } = mkProvider();
    const d = await kw.handler(pr("/.well-known/openid-configuration"));
    expect(d.status).toBe(200);
    expect(d.headers.get("access-control-allow-origin")).toBe("*");
    expect(d.headers.get("access-control-allow-credentials")).toBeNull();
    expect(await j(d)).toEqual({ issuer: "https://auth.test/default" });
    expect(await j(await kw.handler(pr("/t/acme/.well-known/openid-configuration")))).toEqual({ issuer: "https://auth.test/acme" });
    expect(provider.tenant).toHaveBeenCalledWith("acme");
    expect((await j(await kw.handler(pr("/t/acme/.well-known/jwks.json")))).keys).toHaveLength(1);
  });
  it("authorize passes the session cookie info and maps results", async () => {
    const { kw, calls, auth } = mkProvider((url) => {
      if (url.includes("mode=login")) return { type: "login", url: "https://app.test/login?returnTo=x" };
      if (url.includes("mode=consent")) return { type: "consent", url: "https://app.test/consent?t=1" };
      if (url.includes("mode=error")) return { type: "error", status: 400, error: "invalid_request", errorDescription: "<script>alert(1)</script>" };
      return { type: "redirect", url: "https://rp.test/cb?code=abc" };
    });
    const anon = await kw.handler(pr("/oauth2/authorize?client_id=c&mode=login"));
    expect(anon.status).toBe(302);
    expect(anon.headers.get("location")).toBe("https://app.test/login?returnTo=x");
    expect((calls["authorize:default"]![0] as { session: unknown }).session).toBeNull();
    const { cookie, id } = await signUp(kw);
    const r = await kw.handler(pr("/oauth2/authorize?client_id=c", { cookie }));
    expect(r.headers.get("location")).toBe("https://rp.test/cb?code=abc");
    const seen = calls["authorize:default"]![1] as { session: { userId: string; authTime: Date; amr: string[] }; url: string };
    expect(seen.session).toMatchObject({ userId: id, amr: ["pwd"] });
    expect(seen.session.authTime).toBeInstanceOf(Date);
    expect(seen.url).toBe(`${O}/api/auth/oauth2/authorize?client_id=c`);
    expect((await kw.handler(pr("/oauth2/authorize?mode=consent", { cookie }))).headers.get("location")).toBe("https://app.test/consent?t=1");
    const e = await kw.handler(pr("/oauth2/authorize?mode=error"));
    expect(e.status).toBe(400);
    expect(e.headers.get("content-type")).toMatch(/text\/html/);
    const html = await e.text();
    expect(html).not.toContain("<script>alert");
    expect(html).toContain("&lt;script&gt;");
    // invalid cookie is cleared; tenant path uses the url tenant
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const bad = await kw.handler(pr("/t/acme/oauth2/authorize?x=1", { cookie: "authloom.session=bogus" }));
    expect(cookiesOf(bad)[0]).toMatch(/Max-Age=0/);
    expect(calls["authorize:acme"]).toHaveLength(1);
  });
  it("token accepts form bodies, forwards Authorization, skips CSRF, and has CORS", async () => {
    const { kw, calls } = mkProvider();
    const r = await kw.handler(pr("/oauth2/token", { form: { grant_type: "authorization_code", code: "c" }, headers: { authorization: "Basic abc", origin: "https://rp.test" } }));
    expect(r.status).toBe(200);
    expect(await j(r)).toEqual({ access_token: "at", token_type: "Bearer" });
    expect(r.headers.get("access-control-allow-origin")).toBe("*");
    expect(calls["token:default"]![0]).toEqual({ params: { grant_type: "authorization_code", code: "c" }, authorization: "Basic abc" });
    await kw.handler(pr("/t/acme/oauth2/token", { form: { grant_type: "refresh_token" } }));
    expect(calls["token:acme"]).toHaveLength(1);
    const rev = await kw.handler(pr("/oauth2/revoke", { form: { token: "t" }, headers: { origin: "https://rp.test" } }));
    expect(rev.status).toBe(200);
    expect(rev.headers.get("access-control-allow-origin")).toBeNull();
    expect((await kw.handler(pr("/oauth2/introspect", { form: { token: "t" }, headers: { origin: "https://rp.test" } }))).status).toBe(200);
    // json token body is also accepted, non-strings ignored
    await kw.handler(pr("/oauth2/token", { body: { grant_type: "x", n: 1 } }));
    expect((calls["token:default"]![1] as { params: unknown }).params).toEqual({ grant_type: "x" });
  });
  it("CORS preflight on token/userinfo/jwks/discovery only", async () => {
    const { kw } = mkProvider();
    for (const p of ["/oauth2/token", "/oauth2/userinfo", "/.well-known/jwks.json", "/.well-known/openid-configuration", "/t/a/oauth2/token"]) {
      const r = await kw.handler(new Request(`${O}/api/auth${p}`, { method: "OPTIONS", headers: { origin: "https://rp.test", "access-control-request-method": "POST" } }));
      expect(r.status).toBe(204);
      expect(r.headers.get("access-control-allow-origin")).toBe("*");
      expect(r.headers.get("access-control-allow-headers")).toMatch(/Authorization/);
      expect(r.headers.get("access-control-allow-methods")).toMatch(/POST/);
    }
    expect((await kw.handler(new Request(`${O}/api/auth/oauth2/revoke`, { method: "OPTIONS" }))).status).toBe(404);
  });
  it("userinfo via GET (header only, never ?access_token=) and POST (form), bearer header forwarded", async () => {
    const { kw, calls } = mkProvider();
    const g = await kw.handler(pr("/oauth2/userinfo?access_token=leak", { headers: { authorization: "Bearer tok" } }));
    expect(await j(g)).toEqual({ sub: "u" });
    expect(calls.userinfo![0]).toEqual({ params: {}, authorization: "Bearer tok" });
    await kw.handler(pr("/oauth2/userinfo", { form: { access_token: "z" } }));
    expect((calls.userinfo![1] as { params: unknown }).params).toEqual({ access_token: "z" });
  });
  it("logout signs out the matching session and redirects", async () => {
    const { kw } = mkProvider();
    const { cookie, id } = await signUp(kw);
    const r = await kw.handler(pr(`/oauth2/logout?sign_out_user=${id}&post_logout_redirect_uri=${encodeURIComponent("https://rp.test/bye")}`, { cookie }));
    expect(r.status).toBe(302);
    expect(r.headers.get("location")).toBe("https://rp.test/bye");
    expect(cookiesOf(r)[0]).toMatch(/Max-Age=0/);
    expect((await kw.handler(pr("/session", { cookie }))).status).toBe(401);
    const other = await signUp(kw, "o@b.co");
    const keep = await kw.handler(pr("/oauth2/logout?sign_out_user=someone-else", { cookie: other.cookie }));
    // No matching id_token_hint: ask instead of claiming a sign-out that didn't happen (OIDC RP-Initiated Logout §2).
    expect(keep.status).toBe(200);
    const page = await keep.text();
    expect(page).toContain("Sign out?");
    expect(page).toContain('<form method="post" action="/api/auth/oauth2/logout?sign_out_user=someone-else">');
    expect(cookiesOf(keep)).toEqual([]);
    expect((await kw.handler(pr("/session", { cookie: other.cookie }))).status).toBe(200);
    const confirmed = await kw.handler(pr("/oauth2/logout?sign_out_user=someone-else", { cookie: other.cookie, method: "POST" }));
    expect(confirmed.status).toBe(200);
    expect(await confirmed.text()).toContain("You have been signed out.");
    expect(cookiesOf(confirmed)[0]).toMatch(/Max-Age=0/);
    expect((await kw.handler(pr("/session", { cookie: other.cookie }))).status).toBe(401);
    const forged = await kw.handler(pr("/oauth2/logout", { cookie: other.cookie, method: "POST", headers: { origin: "https://evil.test" } }));
    expect(forged.status).toBe(403);
  });
  it("consent helpers require the matching user", async () => {
    const { kw, calls } = mkProvider();
    const { cookie, id } = await signUp(kw);
    expect((await kw.handler(pr("/oauth2/consent?consent_token=x:u"))).status).toBe(401);
    expect((await kw.handler(pr("/oauth2/consent", { cookie }))).status).toBe(400);
    const mine = await kw.handler(pr(`/oauth2/consent?consent_token=tok:${id}`, { cookie }));
    expect(await j(mine)).toMatchObject({ clientId: "c1", scopes: ["openid"] });
    expect((await kw.handler(pr("/oauth2/consent?consent_token=tok:other", { cookie }))).status).toBe(403);
    const ok = await kw.handler(pr("/oauth2/consent", { cookie, body: { consentToken: `tok:${id}`, approved: true } }));
    expect(await j(ok)).toEqual({ redirectTo: "https://auth.test/oauth2/authorize?x=1" });
    expect(calls.submitConsent![0]).toEqual({ t: `tok:${id}`, d: { approved: true, userId: id } });
    expect((await kw.handler(pr("/oauth2/consent", { cookie, body: { consentToken: `tok:${id}`, approved: "yes" } }))).status).toBe(400);
    expect((await kw.handler(pr("/oauth2/consent", { cookie, body: { consentToken: `tok:other`, approved: true } }))).status).toBe(403);
    expect((await kw.handler(pr("/oauth2/consent", { cookie, body: { consentToken: `tok:${id}`, approved: true }, headers: { origin: "https://evil.test" } }))).status).toBe(403);
  });
  it("provider failures on OAuth endpoints use the OAuth error shape", async () => {
    const { kw, provider } = mkProvider();
    vi.spyOn(provider, "token").mockRejectedValue(new Error("boom internals"));
    const r = await kw.handler(pr("/oauth2/token", { form: { grant_type: "x" } }));
    expect(r.status).toBe(500);
    expect(await j(r)).toEqual({ error: "server_error" });
  });
});
