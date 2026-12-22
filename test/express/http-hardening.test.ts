// Security review 2026-12, Area E L1-L3 / Area D F8: cookie prefixes, MFA token out of the URL, error reporting.
import express from "express";
import request from "supertest";
import { afterEach, describe, expect, it, vi } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { AuthloomError, createAuthloom, generateKeyPairPem } from "../../src/index.js";
import type { Authloom } from "../../src/index.js";
import { authloomExpress } from "../../src/express/index.js";
import type { AuthloomExpressOptions } from "../../src/express/index.js";
import { authloomNext } from "../../src/next/index.js";
import type { OAuth } from "../../src/oauth/types.js";
import { signUpOk } from "../core/helpers.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const pem = generateKeyPairPem().privateKeyPem;

const newAuth = () =>
  createAuthloom({ adapter: memoryAdapter(), jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem }, rateLimit: { limiter: false } });

function fakeOAuth(auth: Authloom, mfa: boolean): OAuth {
  let user: Awaited<ReturnType<typeof signUpOk>> | undefined;
  return {
    getProvider: () => ({}) as ReturnType<OAuth["getProvider"]>,
    createAuthorizationRequest: () => Promise.resolve({ url: "https://idp.test/authorize", state: "st8", codeVerifier: "ver", nonce: "n0" }),
    async handleCallback() {
      const u = (user ??= await signUpOk(auth.signUp({ email: "o@b.co", password: PW })));
      const profile = { id: "1", email: "o@b.co", emailVerified: true, name: null, image: null, raw: {} };
      if (mfa) return { mfaRequired: true, mfaToken: "mfa-tok", userId: u.user.id, methods: ["totp"], expiresAt: new Date(Date.now() + 300_000), isNewUser: false, profile };
      return { ...u, mfaRequired: false, isNewUser: false, profile };
    },
    linkAccount: () => Promise.reject(new Error("unused")),
    unlinkAccount: () => Promise.resolve(),
    getAccountTokens: () => Promise.resolve(null),
  };
}

function mk(opts: Partial<AuthloomExpressOptions> = {}, mfa = false) {
  const auth = newAuth();
  const kw = authloomExpress(auth, { secret: SECRET, oauth: fakeOAuth(auth, mfa), oauthRedirect: { success: "/dash?x=1", failure: "/login" }, ...opts });
  const app = express();
  app.use("/auth", kw.router);
  app.get("/me", kw.requireAuth(), (req, res) => void res.json({ id: req.authloom?.userId }));
  app.post("/boom", (_req, _res, next) => next(new Error("db down")));
  app.use(kw.errorHandler());
  return { auth, app };
}

const setCookies = (r: request.Response): string[] => (r.headers["set-cookie"] as unknown as string[] | undefined) ?? [];
const find = (r: request.Response, name: string) => setCookies(r).find((c) => c.startsWith(`${name}=`));

afterEach(() => vi.restoreAllMocks());

describe("L1: OAuth state cookie uses __Host- when Secure", () => {
  it("sets and reads __Host-authloom.oauth, and only that name", async () => {
    const { app } = mk({ cookie: { secure: true } });
    const start = await request(app).get("/auth/oauth/fake");
    const raw = find(start, "__Host-authloom.oauth")!;
    expect(raw).toMatch(/; Path=\/;/);
    expect(raw).toMatch(/; Secure/);
    expect(raw).not.toMatch(/Domain=/);
    const pair = raw.split(";")[0]!;
    const ok = await request(app).get("/auth/oauth/fake/callback?code=c&state=st8").set("Cookie", pair);
    expect(ok.headers.location).toBe("/dash?x=1");
    expect(find(ok, "__Host-authloom.oauth")).toMatch(/Max-Age=0/);
    // A valid state planted under the unprefixed name is refused, also by an instance that started after it was minted.
    for (const target of [app, mk({ cookie: { secure: true } }).app]) {
      const replanted = await request(target).get("/auth/oauth/fake/callback?code=c&state=st8").set("Cookie", pair.replace("__Host-", ""));
      expect(replanted.headers.location).toBe("/login?error=OAUTH_ERROR");
      expect(find(replanted, "__Host-authloom.session")).toBeUndefined();
    }
  });
  it("a name padded with a character browsers do not trim is not read as __Host-", async () => {
    const auth = newAuth();
    const kw = authloomNext(auth, { secret: SECRET, oauth: fakeOAuth(auth, false), cookie: { secure: true }, ip: () => null, oauthRedirect: { success: "/dash", failure: "/login" } });
    const start = await kw.handler(new Request("https://app.test/api/auth/oauth/fake"));
    const pair = start.headers.get("set-cookie")!.split(";")[0]!;
    const cb = async (cookie: string) => (await kw.handler(new Request("https://app.test/api/auth/oauth/fake/callback?code=c&state=st8", { headers: { cookie } }))).headers.get("location");
    expect(await cb(`\u00a0${pair}`)).toBe("/login?error=OAUTH_ERROR");
    expect(await cb(` \t${pair} `)).toBe("/dash");
  });
  it("keeps the plain name without Secure", async () => {
    const { app } = mk({ cookie: { secure: false } });
    expect(find(await request(app).get("/auth/oauth/fake"), "authloom.oauth")).toBeTruthy();
  });
});

describe("L2/F8: the mfaToken never goes in the redirect URL", () => {
  it("OAuth MFA sets an HttpOnly cookie; POST /mfa/verify reads it and clears it", async () => {
    const { app, auth } = mk({ cookie: { secure: true } }, true);
    const start = await request(app).get("/auth/oauth/fake");
    const cb = await request(app).get("/auth/oauth/fake/callback?code=c&state=st8").set("Cookie", find(start, "__Host-authloom.oauth")!.split(";")[0]!);
    expect(cb.headers.location).toBe("/dash?x=1&mfa=1");
    expect(cb.headers.location).not.toContain("mfa-tok");
    const mfa = find(cb, "__Host-authloom.mfa")!;
    const maxAge = Number(/Max-Age=(\d+)/.exec(mfa)![1]); // the fake challenge lives 300 s
    expect(maxAge).toBeGreaterThan(290);
    expect(maxAge).toBeLessThanOrEqual(300);
    expect(mfa).toMatch(/HttpOnly/);
    expect(mfa).toMatch(/; Secure/);
    expect(mfa).toMatch(/SameSite=Lax/);
    const userId = (await auth.adapter.getUserByEmail(auth.tenantId, "o@b.co"))!.id;
    const spy = vi.spyOn(auth.mfa, "verifySignIn").mockImplementation(async () => auth.createSession(userId, {}, { amr: ["oauth", "otp"] }));
    const v = await request(app).post("/auth/mfa/verify").set("Cookie", mfa.split(";")[0]!).send({ code: "123456" });
    expect(v.status).toBe(200);
    expect(spy).toHaveBeenLastCalledWith("mfa-tok", { code: "123456" }, expect.anything());
    expect(find(v, "__Host-authloom.mfa")).toMatch(/Max-Age=0/);
    // An explicit body token (password sign-in flow) still wins.
    await request(app).post("/auth/mfa/verify").set("Cookie", mfa.split(";")[0]!).send({ mfaToken: "body-tok", code: "1" });
    expect(spy).toHaveBeenLastCalledWith("body-tok", { code: "1" }, expect.anything());
  });
});

describe("L3: errors are reported, never leaked", () => {
  it("unexpected 500s go to onError (default console.error) with no request secrets", async () => {
    const onError = vi.fn();
    const { app, auth } = mk({ onError });
    vi.spyOn(auth, "signIn").mockRejectedValue(new Error("db down"));
    const r = await request(app).post("/auth/sign-in").set("Cookie", "authloom.session=sess-secret").send({ email: "a@b.co", password: "pw-secret" });
    expect(r.status).toBe(500);
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ status: 500, code: "INTERNAL", method: "POST", path: "/sign-in" }));
    expect(JSON.stringify(onError.mock.calls[0]![0], (_k, v: unknown) => (v instanceof Error ? v.message : v))).not.toMatch(/secret/);
    await request(app).post("/boom");
    expect(onError).toHaveBeenLastCalledWith(expect.objectContaining({ status: 500, path: "/boom" }));

    const log = vi.spyOn(console, "error").mockImplementation(() => {});
    const d = mk();
    vi.spyOn(d.auth, "signIn").mockRejectedValue(new Error("db down"));
    await request(d.app).post("/auth/sign-in").send({ email: "a@b.co", password: "pw" });
    expect(log).toHaveBeenCalled();
  });
  it("CSRF rejections are reported", async () => {
    const onError = vi.fn();
    const { app } = mk({ onError });
    const r = await request(app).post("/auth/sign-in").set("Origin", "https://evil.test").send({ email: "a@b.co", password: PW });
    expect(r.status).toBe(403);
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ status: 403, code: "FORBIDDEN", path: "/sign-in" }));
  });
  it("CONFIG_ERROR details stay on the server", async () => {
    const onError = vi.fn();
    const { app, auth } = mk({ onError });
    vi.spyOn(auth, "signIn").mockRejectedValue(new AuthloomError("CONFIG_ERROR", "Invalid private key for ES256: internal detail"));
    const r = await request(app).post("/auth/sign-in").send({ email: "a@b.co", password: PW });
    expect(r.status).toBe(500);
    expect(r.body).toEqual({ error: { code: "INTERNAL", message: "Internal server error" } });
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ status: 500, code: "CONFIG_ERROR" }));
  });
  it("an unexpected error inside an OAuth callback is reported; an expected refusal is not", async () => {
    const onError = vi.fn();
    const auth = newAuth();
    const oauth = fakeOAuth(auth, false);
    const { app } = mk({ onError, oauth, cookie: { secure: true } });
    const pair = find(await request(app).get("/auth/oauth/fake"), "__Host-authloom.oauth")!.split(";")[0]!;
    const cb = () => request(app).get("/auth/oauth/fake/callback?code=c&state=st8").set("Cookie", pair);
    oauth.handleCallback = () => Promise.reject(new AuthloomError("ACCOUNT_LINK_DENIED"));
    expect((await cb()).headers.location).toBe("/login?error=ACCOUNT_LINK_DENIED");
    expect(onError).not.toHaveBeenCalled();
    oauth.handleCallback = () => Promise.reject(new Error("db down"));
    expect((await cb()).headers.location).toBe("/login?error=OAUTH_ERROR");
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ status: 500, path: "/oauth/fake/callback" }));
  });
  it("an async onError that rejects is contained", async () => {
    const unhandled = vi.fn();
    process.on("unhandledRejection", unhandled);
    try {
      const { app, auth } = mk({ onError: () => Promise.reject(new Error("sink down")) as unknown as void });
      vi.spyOn(auth, "signIn").mockRejectedValue(new Error("db down"));
      expect((await request(app).post("/auth/sign-in").send({ email: "a@b.co", password: PW })).status).toBe(500);
      await new Promise((r) => setTimeout(r, 20));
      expect(unhandled).not.toHaveBeenCalled();
    } finally {
      process.off("unhandledRejection", unhandled);
    }
  });
  it("Next withAuth reports the path of a rejected cross-origin request", async () => {
    const onError = vi.fn();
    const auth = newAuth();
    const kw = authloomNext(auth, { secret: SECRET, onError, ip: () => null });
    const u = await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    const req = new Request("http://app.test/api/orders", { method: "POST", headers: { origin: "https://evil.test", cookie: `authloom.session=${u.sessionToken}` } });
    expect((await kw.withAuth(() => new Response("ok"))(req, {})).status).toBe(403);
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ status: 403, path: "/api/orders" }));
  });
  it("Next withAuth reports a throwing route handler", async () => {
    const onError = vi.fn();
    const auth = newAuth();
    const kw = authloomNext(auth, { secret: SECRET, onError, ip: () => null });
    const u = await signUpOk(auth.signUp({ email: "n@b.co", password: PW }));
    const route = kw.withAuth(() => {
      throw new Error("handler bug");
    });
    const r = await route(new Request("http://app.test/api/x", { headers: { cookie: `authloom.session=${u.sessionToken}` } }), {});
    expect(r.status).toBe(500);
    expect(onError).toHaveBeenCalledWith(expect.objectContaining({ status: 500, method: "GET" }));
  });
});
