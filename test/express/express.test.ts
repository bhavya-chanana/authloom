import express from "express";
import type { Express } from "express";
import request from "supertest";
import { beforeEach, describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem, AuthloomError, memoryRateLimiter } from "../../src/index.js";
import { vi } from "vitest";
import type { Authloom, AuthloomConfig } from "../../src/index.js";
import { authloomExpress } from "../../src/express/index.js";
import type { AuthloomExpressOptions } from "../../src/express/index.js";
import type { OAuth, OAuthCallbackInput } from "../../src/oauth/types.js";
import { fakeProvider } from "../next/fakes.js";
import { signUpOk } from "../core/helpers.js";

const SECRET = "s".repeat(40);
const PW = "correct horse battery";
const pem = generateKeyPairPem().privateKeyPem;

function setup(opts: Partial<AuthloomExpressOptions> = {}, cfg: Partial<AuthloomConfig> = {}) {
  const mails: { kind: string; token: string }[] = [];
  const auth = createAuthloom({
    adapter: memoryAdapter(),
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: pem },
    rateLimit: { limiter: false },
    hooks: {
      sendVerificationEmail: ({ token }) => void mails.push({ kind: "verify", token }),
      sendPasswordResetEmail: ({ token }) => void mails.push({ kind: "reset", token }),
    },
    ...cfg,
  });
  const kw = authloomExpress(auth, { secret: SECRET, ...opts });
  const app = express();
  app.use("/auth", kw.router);
  app.get("/me", kw.requireAuth(), (req, res) => void res.json(req.authloom));
  app.get("/maybe", kw.optionalAuth(), (req, res) => void res.json({ id: req.authloom?.userId ?? null }));
  app.get("/admin", kw.requirePermission("admin:read"), (_req, res) => void res.json({ ok: true }));
  app.get("/t/:tid", kw.requirePermission("posts:write", { scope: (r) => String(r.params.tid) }), (_req, res) => void res.json({ ok: true }));
  app.post("/boom", (_req, _res, next) => next(new Error("secret internals")));
  app.post("/limited", (_req, _res, next) => next(new AuthloomError("RATE_LIMITED", "slow", { retryAfterSeconds: 7 })));
  app.use(kw.errorHandler());
  return { auth, app, mails, kw };
}

const cookieOf = (res: request.Response): string[] => (res.headers["set-cookie"] as unknown as string[] | undefined) ?? [];
const sessionPair = (res: request.Response, name = "authloom.session") => {
  const c = cookieOf(res).find((x) => x.startsWith(`${name}=`));
  return c ? c.split(";")[0]! : "";
};

async function signedUp(app: Express, email = "a@b.co") {
  const res = await request(app).post("/auth/sign-up").send({ email, password: PW, name: "A" });
  return { res, cookie: sessionPair(res) };
}

describe("construction", () => {
  it("throws on a short secret", () => {
    const { auth } = setup();
    expect(() => authloomExpress(auth, { secret: "short" })).toThrow(/32/);
  });
});

describe("auth routes", () => {
  let s: ReturnType<typeof setup>;
  beforeEach(() => void (s = setup()));

  it("sign-up sets cookie and returns user", async () => {
    const { res, cookie } = await signedUp(s.app);
    expect(res.status).toBe(201);
    expect(res.body.user.email).toBe("a@b.co");
    expect(res.body.user.passwordHash).toBeUndefined();
    expect(cookie).toMatch(/^authloom\.session=.+/);
  });
  it("sign-up errors", async () => {
    await signedUp(s.app);
    const dup = await request(s.app).post("/auth/sign-up").send({ email: "A@b.co", password: PW });
    expect(dup.status).toBe(409);
    expect(dup.body.error.code).toBe("EMAIL_TAKEN");
    const weak = await request(s.app).post("/auth/sign-up").send({ email: "x@b.co", password: "x" });
    expect(weak.status).toBe(400);
    const missing = await request(s.app).post("/auth/sign-up").send({ email: "x@b.co" });
    expect(missing.status).toBe(400);
    expect(missing.body.error.code).toBe("BAD_REQUEST");
    const badJson = await request(s.app).post("/auth/sign-in").set("content-type", "application/json").send("{nope");
    expect(badJson.status).toBe(400);
  });
  it("sign-in / session / sign-out", async () => {
    await signedUp(s.app);
    const bad = await request(s.app).post("/auth/sign-in").send({ email: "a@b.co", password: "wrong-password" });
    expect(bad.status).toBe(401);
    expect(bad.body.error.code).toBe("INVALID_CREDENTIALS");
    const ok = await request(s.app).post("/auth/sign-in").send({ email: "a@b.co", password: PW });
    expect(ok.status).toBe(200);
    const cookie = sessionPair(ok);
    const sess = await request(s.app).get("/auth/session").set("Cookie", cookie);
    expect(sess.status).toBe(200);
    expect(sess.body.user.email).toBe("a@b.co");
    expect(sess.body.session.id).toBeTruthy();
    expect(sess.body.session.tokenHash).toBeUndefined();
    const out = await request(s.app).post("/auth/sign-out").set("Cookie", cookie);
    expect(out.status).toBe(204);
    expect(cookieOf(out)[0]).toMatch(/Max-Age=0/);
    expect((await request(s.app).get("/auth/session").set("Cookie", cookie)).status).toBe(401);
    expect((await request(s.app).post("/auth/sign-out")).status).toBe(204);
    expect((await request(s.app).get("/auth/session")).status).toBe(401);
  });
  it("sign-out-everywhere", async () => {
    const { cookie } = await signedUp(s.app);
    const other = sessionPair(await request(s.app).post("/auth/sign-in").send({ email: "a@b.co", password: PW }));
    expect((await request(s.app).post("/auth/sign-out-everywhere")).status).toBe(401);
    expect((await request(s.app).post("/auth/sign-out-everywhere").set("Cookie", cookie)).status).toBe(204);
    expect((await request(s.app).get("/auth/session").set("Cookie", other)).status).toBe(401);
  });
  it("tokens: issue, refresh, revoke, jwks", async () => {
    const { cookie } = await signedUp(s.app);
    expect((await request(s.app).post("/auth/token")).status).toBe(401);
    const t = await request(s.app).post("/auth/token").set("Cookie", cookie);
    expect(t.status).toBe(200);
    expect(t.body.tokenType).toBe("Bearer");
    const r = await request(s.app).post("/auth/token/refresh").send({ refreshToken: t.body.refreshToken });
    expect(r.status).toBe(200);
    const reuse = await request(s.app).post("/auth/token/refresh").send({ refreshToken: t.body.refreshToken });
    expect(reuse.status).toBe(401);
    expect(reuse.body.error.code).toBe("TOKEN_REUSED");
    const fresh = await request(s.app).post("/auth/token").set("Cookie", cookie);
    expect((await request(s.app).post("/auth/token/revoke").send({ refreshToken: fresh.body.refreshToken })).status).toBe(204);
    expect((await request(s.app).post("/auth/token/refresh").send({ refreshToken: fresh.body.refreshToken })).status).toBe(401);
    expect((await request(s.app).post("/auth/token/refresh").send({})).status).toBe(400);
    const jwks = await request(s.app).get("/auth/.well-known/jwks.json");
    expect(jwks.status).toBe(200);
    expect(jwks.headers["cache-control"]).toBe("public, max-age=300");
    expect(jwks.body.keys).toHaveLength(1);
  });
  it("sign-out revokes refresh tokens minted from that session", async () => {
    const { cookie } = await signedUp(s.app);
    const t = await request(s.app).post("/auth/token").set("Cookie", cookie);
    expect((await request(s.app).post("/auth/sign-out").set("Cookie", cookie)).status).toBe(204);
    expect((await request(s.app).post("/auth/token/refresh").send({ refreshToken: t.body.refreshToken })).status).toBe(401);
  });
  it("POST /token answers 403 REAUTH_REQUIRED when the sign-in is too old for a refresh token", async () => {
    const { cookie } = await signedUp(s.app);
    const issue = s.auth.issueTokens;
    s.auth.issueTokens = () => Promise.reject(new AuthloomError("LOGIN_REQUIRED"));
    try {
      const r = await request(s.app).post("/auth/token").set("Cookie", cookie);
      expect([r.status, r.body.error.code]).toEqual([403, "REAUTH_REQUIRED"]);
    } finally {
      s.auth.issueTokens = issue;
    }
  });
  it("POST /token counts the refresh family from the sign-in, not from the call", async () => {
    const { cookie } = await signedUp(s.app);
    const issue = vi.spyOn(s.auth, "issueTokens");
    await request(s.app).post("/auth/token").set("Cookie", cookie);
    const [session] = await s.auth.adapter.listSessionsByUser((await s.auth.getUserByEmail("a@b.co"))!.id);
    expect(issue).toHaveBeenCalledWith(session!.userId, undefined, expect.objectContaining({ authTime: session!.createdAt, sessionId: session!.id }));
  });
  it("tokens route disabled", async () => {
    const t = setup({ routes: { tokens: false } });
    expect((await request(t.app).get("/auth/.well-known/jwks.json")).status).toBe(404);
  });
  it("email verification", async () => {
    const { cookie } = await signedUp(s.app);
    s.mails.length = 0;
    expect((await request(s.app).post("/auth/email/verify-request")).status).toBe(401);
    s.mails.length = 0;
    expect((await request(s.app).post("/auth/email/verify-request").send({ email: "a@b.co" })).status).toBe(204);
    expect((await request(s.app).post("/auth/email/verify-request").send({ email: "nobody@b.co" })).status).toBe(204);
    await new Promise((r) => setTimeout(r, 0));
    expect(s.mails.filter((m) => m.kind === "verify")).toHaveLength(1);
    s.mails.length = 0;
    expect((await request(s.app).post("/auth/email/verify-request").set("Cookie", cookie)).status).toBe(204);
    const token = s.mails[0]!.token;
    const v = await request(s.app).post("/auth/email/verify").send({ token });
    expect(v.status).toBe(200);
    expect(v.body.user.emailVerifiedAt).toBeTruthy();
    expect((await request(s.app).post("/auth/email/verify").send({ token: "nope" })).status).toBe(401);
  });
  it("email verification in the signed-in browser keeps that session", async () => {
    const { cookie } = await signedUp(s.app);
    const token = s.mails.filter((m) => m.kind === "verify").at(-1)!.token;
    expect((await request(s.app).post("/auth/email/verify").set("Cookie", cookie).send({ token })).status).toBe(200);
    expect((await request(s.app).get("/auth/session").set("Cookie", cookie)).status).toBe(200);
  });
  it("email verification from another browser ends the signed-up session", async () => {
    const { cookie } = await signedUp(s.app);
    const token = s.mails.filter((m) => m.kind === "verify").at(-1)!.token;
    expect((await request(s.app).post("/auth/email/verify").send({ token })).status).toBe(200);
    expect((await request(s.app).get("/auth/session").set("Cookie", cookie)).status).toBe(401);
  });
  it.each([["with its refresh token keeps the app signed in", true, 200], ["without it signs the app out", false, 401]])("email verification from an app %s", async (_n, send, status) => {
    const { cookie } = await signedUp(s.app);
    const app = (await request(s.app).post("/auth/token").set("Cookie", cookie)).body;
    const other = (await request(s.app).post("/auth/token").set("Cookie", cookie)).body;
    const token = s.mails.filter((m) => m.kind === "verify").at(-1)!.token;
    const v = await request(s.app).post("/auth/email/verify").send({ token, ...(send ? { refreshToken: app.refreshToken } : {}) });
    expect([v.status, Object.keys(v.body)]).toEqual([200, ["user"]]);
    expect((await request(s.app).get("/me").set("Authorization", `Bearer ${app.accessToken}`)).status).toBe(status);
    expect((await request(s.app).post("/auth/token/refresh").send({ refreshToken: app.refreshToken })).status).toBe(status);
    expect((await request(s.app).post("/auth/token/refresh").send({ refreshToken: other.refreshToken })).status).toBe(401);
    expect((await request(s.app).get("/auth/session").set("Cookie", cookie)).status).toBe(401);
  });
  it("email verification ignores a refreshToken that is not a string", async () => {
    await signedUp(s.app);
    const token = s.mails.filter((m) => m.kind === "verify").at(-1)!.token;
    const v = await request(s.app).post("/auth/email/verify").send({ token, refreshToken: { $ne: null } });
    expect([v.status, Object.keys(v.body)]).toEqual([200, ["user"]]);
  });
  it("password reset and change", async () => {
    const { cookie } = await signedUp(s.app);
    s.mails.length = 0;
    expect((await request(s.app).post("/auth/password/reset-request").send({ email: "ghost@x.co" })).status).toBe(204);
    expect((await request(s.app).post("/auth/password/reset-request").send({ email: "a@b.co" })).status).toBe(204);
    const token = s.mails[0]!.token;
    const rs = await request(s.app).post("/auth/password/reset").send({ token, password: "brand new password" });
    expect(rs.status).toBe(204);
    expect(cookieOf(rs)[0]).toMatch(/Max-Age=0/);
    expect((await request(s.app).get("/auth/session").set("Cookie", cookie)).status).toBe(401);
    expect((await request(s.app).post("/auth/password/reset").send({ token, password: "another password" })).status).toBe(401);

    const c2 = sessionPair(await request(s.app).post("/auth/sign-in").send({ email: "a@b.co", password: "brand new password" }));
    const c3 = sessionPair(await request(s.app).post("/auth/sign-in").send({ email: "a@b.co", password: "brand new password" }));
    expect((await request(s.app).post("/auth/password/change").send({ currentPassword: "x", newPassword: "yet another one" })).status).toBe(401);
    const bad = await request(s.app).post("/auth/password/change").set("Cookie", c2).send({ currentPassword: "wrong wrong", newPassword: "yet another one" });
    expect(bad.status).toBe(401);
    const ch = await request(s.app).post("/auth/password/change").set("Cookie", c2).send({ currentPassword: "brand new password", newPassword: "yet another one" });
    expect(ch.status).toBe(204);
    expect((await request(s.app).get("/auth/session").set("Cookie", c2)).status).toBe(200);
    expect((await request(s.app).get("/auth/session").set("Cookie", c3)).status).toBe(401);
  });
  it("rate limiting surfaces 429 + Retry-After", async () => {
    const t = setup({}, { rateLimit: { limiter: memoryRateLimiter(), limits: { signIn: { limit: 2, windowSeconds: 60 } } } });
    for (let i = 0; i < 2; i++) await request(t.app).post("/auth/sign-in").send({ email: "a@b.co", password: "wrong-password" });
    const r = await request(t.app).post("/auth/sign-in").send({ email: "a@b.co", password: "wrong-password" });
    expect(r.status).toBe(429);
    expect(r.body.error.code).toBe("RATE_LIMITED");
    expect(Number(r.headers["retry-after"])).toBeGreaterThan(0);
  });
});

describe("cookie attributes", () => {
  it("defaults: HttpOnly, Lax, Path=/, Max-Age, no Secure", async () => {
    const { app } = setup({ cookie: { secure: false } });
    const { res } = await signedUp(app);
    const c = cookieOf(res)[0]!;
    expect(c).toMatch(/^authloom\.session=/);
    expect(c).toMatch(/HttpOnly/);
    expect(c).toMatch(/SameSite=Lax/);
    expect(c).toMatch(/Path=\//);
    expect(c).not.toMatch(/Secure/);
    expect(Number(/Max-Age=(\d+)/.exec(c)![1])).toBe(30 * 86400);
  });
  it("secure uses __Host- prefix", async () => {
    const { app } = setup({ cookie: { secure: true, sameSite: "strict" } });
    const { res } = await signedUp(app);
    const c = cookieOf(res)[0]!;
    expect(c).toMatch(/^__Host-authloom\.session=/);
    expect(c).toMatch(/; Secure/);
    expect(c).toMatch(/SameSite=Strict/);
  });
  it("domain disables the __Host- prefix; custom name honored", async () => {
    const a = setup({ cookie: { secure: true, domain: "example.com" } });
    expect(cookieOf((await signedUp(a.app)).res)[0]).toMatch(/^__Secure-authloom\.session=.*Domain=example\.com/);
    const b = setup({ cookie: { name: "sid", secure: false } });
    expect(cookieOf((await signedUp(b.app)).res)[0]).toMatch(/^sid=/);
  });
});

describe("CSRF", () => {
  it("rejects a foreign Origin on state-changing routes", async () => {
    const { app } = setup();
    const r = await request(app).post("/auth/sign-in").set("Origin", "https://evil.test").send({ email: "a@b.co", password: PW });
    expect(r.status).toBe(403);
    expect(r.body.error.code).toBe("FORBIDDEN");
  });
  it("allows same-origin, allowedOrigins, and missing Origin; GET unaffected", async () => {
    const { app } = setup({ allowedOrigins: ["https://app.test"] });
    const same = await request(app).post("/auth/sign-up").set("Host", "api.test").set("Origin", "http://api.test").send({ email: "a@b.co", password: PW });
    expect(same.status).toBe(201);
    const allowed = await request(app).post("/auth/sign-in").set("Origin", "https://app.test").send({ email: "a@b.co", password: PW });
    expect(allowed.status).toBe(200);
    expect((await request(app).post("/auth/sign-in").send({ email: "a@b.co", password: PW })).status).toBe(200);
    expect((await request(app).get("/auth/session").set("Origin", "https://evil.test")).status).toBe(401);
  });
  it("bearer requests skip the check; cookie-authed requireAuth enforces it", async () => {
    const { app } = setup();
    const { cookie } = await signedUp(app);
    const tok = await request(app).post("/auth/token").set("Cookie", cookie);
    const b = await request(app).post("/auth/token/revoke").set("Authorization", `Bearer ${tok.body.accessToken}`).set("Origin", "https://evil.test").send({ refreshToken: tok.body.refreshToken });
    expect(b.status).toBe(204);
    const c = await request(app).post("/auth/sign-out-everywhere").set("Cookie", cookie).set("Origin", "https://evil.test");
    expect(c.status).toBe(403);
    const unprotected = express();
    const kw = authloomExpress(setup().auth, { secret: SECRET });
    unprotected.post("/x", kw.requireAuth(), (_q, r) => void r.json({}));
    unprotected.use(kw.errorHandler());
    expect((await request(unprotected).post("/x").set("Origin", "https://evil.test")).status).toBe(401);
  });
});

describe("requireAuth / optionalAuth", () => {
  it("401 without credentials", async () => {
    const { app } = setup();
    const r = await request(app).get("/me");
    expect(r.status).toBe(401);
    expect(r.body.error.code).toBe("UNAUTHENTICATED");
    expect((await request(app).get("/maybe")).body).toEqual({ id: null });
  });
  it("accepts a session cookie", async () => {
    const { app } = setup();
    const { cookie, res } = await signedUp(app);
    const r = await request(app).get("/me").set("Cookie", cookie);
    expect(r.status).toBe(200);
    expect(r.body.userId).toBe(res.body.user.id);
    expect(r.body.user.email).toBe("a@b.co");
    expect(r.body.session.id).toBeTruthy();
    expect((await request(app).get("/maybe").set("Cookie", cookie)).body.id).toBe(res.body.user.id);
  });
  it("accepts a bearer token and rejects bad ones", async () => {
    const { app } = setup();
    const { cookie, res } = await signedUp(app);
    const tok = await request(app).post("/auth/token").set("Cookie", cookie);
    const r = await request(app).get("/me").set("Authorization", `Bearer ${tok.body.accessToken}`);
    expect(r.status).toBe(200);
    expect(r.body.userId).toBe(res.body.user.id);
    expect(r.body.claims.sub).toBe(res.body.user.id);
    const bad = await request(app).get("/me").set("Authorization", "Bearer garbage").set("Cookie", cookie);
    expect(bad.status).toBe(401);
    expect(bad.body.error.code).toBe("INVALID_TOKEN");
    expect((await request(app).get("/maybe").set("Authorization", "Bearer garbage")).body).toEqual({ id: null });
  });
  it("invalid cookie is cleared", async () => {
    const { app } = setup();
    const r = await request(app).get("/me").set("Cookie", "authloom.session=bogus");
    expect(r.status).toBe(401);
    expect(cookieOf(r)[0]).toMatch(/Max-Age=0/);
  });
  it("re-sets the cookie when the sliding session is extended", async () => {
    let t = Date.UTC(2026, 0, 1);
    const { app } = setup({}, { now: () => new Date(t), session: { absoluteTtlSeconds: 90 * 86400 } });
    const { cookie } = await signedUp(app);
    const first = await request(app).get("/me").set("Cookie", cookie);
    expect(cookieOf(first)).toHaveLength(0);
    t += 2 * 86_400_000;
    const later = await request(app).get("/me").set("Cookie", cookie);
    expect(later.status).toBe(200);
    const c = cookieOf(later)[0]!;
    expect(c.split(";")[0]).toBe(cookie);
    expect(Number(/Max-Age=(\d+)/.exec(c)![1])).toBe(30 * 86400);
  });
});

describe("requirePermission", () => {
  it("403 / 200 with unscoped and scope-limited roles", async () => {
    const { app, auth } = setup();
    const { cookie, res } = await signedUp(app);
    const uid: string = res.body.user.id;
    expect((await request(app).get("/admin")).status).toBe(401);
    const denied = await request(app).get("/admin").set("Cookie", cookie);
    expect(denied.status).toBe(403);
    expect(denied.body.error.code).toBe("FORBIDDEN");
    await auth.rbac.createRole("admin", { permissions: ["admin:*"] });
    await auth.rbac.assignRole(uid, "admin");
    expect((await request(app).get("/admin").set("Cookie", cookie)).status).toBe(200);

    await auth.rbac.createRole("writer", { permissions: ["posts:write"] });
    await auth.rbac.assignRole(uid, "writer", { scope: "t1" });
    expect((await request(app).get("/t/t1").set("Cookie", cookie)).status).toBe(200);
    expect((await request(app).get("/t/t2").set("Cookie", cookie)).status).toBe(403);
  });
  it("works with bearer auth", async () => {
    const { app, auth } = setup();
    const { cookie, res } = await signedUp(app);
    await auth.rbac.createRole("admin", { permissions: ["*"] });
    await auth.rbac.assignRole(res.body.user.id, "admin");
    const tok = await request(app).post("/auth/token").set("Cookie", cookie);
    expect((await request(app).get("/admin").set("Authorization", `Bearer ${tok.body.accessToken}`)).status).toBe(200);
  });
});

describe("errorHandler", () => {
  it("maps authloom errors, hides internals", async () => {
    const { app } = setup();
    const lim = await request(app).post("/limited");
    expect(lim.status).toBe(429);
    expect(lim.headers["retry-after"]).toBe("7");
    expect(lim.body).toEqual({ error: { code: "RATE_LIMITED", message: "slow" } });
    const boom = await request(app).post("/boom");
    expect(boom.status).toBe(500);
    expect(boom.body).toEqual({ error: { code: "INTERNAL", message: "Internal server error" } });
    expect(JSON.stringify(boom.body)).not.toContain("secret internals");
  });
});

// ---- OAuth ----
function fakeOAuth(auth: Authloom, opts: { mfa?: boolean } = {}) {
  const calls: { provider: string; input: OAuthCallbackInput; ctx: unknown }[] = [];
  const o: OAuth = {
    getProvider(id) {
      if (id !== "fake") throw new AuthloomError("OAUTH_ERROR", "unknown provider");
      return {} as ReturnType<OAuth["getProvider"]>;
    },
    createAuthorizationRequest: () => Promise.resolve({ url: "https://idp.test/authorize?x=1", state: "st8", codeVerifier: "ver", nonce: "n0" }),
    async handleCallback(provider, input, ctx) {
      calls.push({ provider, input, ctx });
      if (input.callbackUrl.toString().includes("error=")) throw new AuthloomError("OAUTH_ERROR", "provider said: super secret detail");
      const user = await signUpOk(auth.signUp({ email: "o@b.co", password: PW }));
      const profile = { id: "1", email: "o@b.co", emailVerified: true, name: null, image: null, raw: {} };
      if (opts.mfa) {
        return { mfaRequired: true, mfaToken: "mfa-tok", userId: user.user.id, methods: ["totp", "recovery_code"], expiresAt: new Date(), isNewUser: false, profile };
      }
      return { ...user, mfaRequired: false, isNewUser: true, profile };
    },
    linkAccount: () => Promise.reject(new Error("unused")),
    unlinkAccount: () => Promise.resolve(),
    getAccountTokens: () => Promise.resolve(null),
  };
  return { o, calls };
}

describe("oauth routes", () => {
  async function begin(app: Express, provider = "fake") {
    const r = await request(app).get(`/auth/oauth/${provider}`);
    const raw = cookieOf(r).find((c) => c.startsWith("authloom.oauth="))!;
    return { r, raw, pair: raw.split(";")[0]! };
  }
  function mk(extra: Partial<AuthloomExpressOptions> = {}, fo: { mfa?: boolean } = {}) {
    const base = setup();
    const f = fakeOAuth(base.auth, fo);
    const kw = authloomExpress(base.auth, { secret: SECRET, oauth: f.o, ...extra });
    const app = express();
    app.use("/auth", kw.router);
    return { app, ...f, auth: base.auth };
  }

  it("redirects to the provider with a signed HttpOnly cookie", async () => {
    const { app } = mk();
    const { r, raw } = await begin(app);
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe("https://idp.test/authorize?x=1");
    expect(raw).toMatch(/HttpOnly/);
    expect(raw).toMatch(/SameSite=Lax/);
    expect(Number(/Max-Age=(\d+)/.exec(raw)![1])).toBe(600);
    const [payload, sig] = decodeURIComponent(raw.split(";")[0]!.split("=")[1]!).split(".");
    expect(sig).toBeTruthy();
    expect(JSON.parse(Buffer.from(payload!, "base64url").toString())).toMatchObject({ provider: "fake", state: "st8", codeVerifier: "ver", nonce: "n0" });
  });
  it("404 for unknown provider", async () => {
    const { app } = mk();
    expect((await request(app).get("/auth/oauth/nope")).status).toBe(404);
  });
  it("successful callback creates the session and redirects", async () => {
    const { app, calls } = mk({ oauthRedirect: { success: "/dashboard", failure: "/login" } });
    const { pair } = await begin(app);
    const r = await request(app).get("/auth/oauth/fake/callback?code=c&state=st8").set("Host", "api.test").set("Cookie", pair);
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe("/dashboard");
    expect(cookieOf(r).some((c) => c.startsWith("authloom.session="))).toBe(true);
    expect(cookieOf(r).some((c) => c.startsWith("authloom.oauth=;") && /Max-Age=0/.test(c))).toBe(true);
    expect(calls[0]).toMatchObject({
      provider: "fake",
      input: { callbackUrl: "http://api.test/auth/oauth/fake/callback?code=c&state=st8", expectedState: "st8", codeVerifier: "ver", nonce: "n0" },
    });
    const me = await request(app).get("/auth/session").set("Cookie", sessionPair(r));
    expect(me.status).toBe(200);
  });
  it("default redirects", async () => {
    const { app } = mk();
    const { pair } = await begin(app);
    expect((await request(app).get("/auth/oauth/fake/callback?code=c").set("Cookie", pair)).headers.location).toBe("/");
    const f = await request(app).get("/auth/oauth/fake/callback?code=c");
    expect(f.headers.location).toBe("/?error=OAUTH_ERROR");
  });
  it("missing, tampered, expired and mismatched-provider cookies fail", async () => {
    const { app, calls } = mk({ oauthRedirect: { success: "/", failure: "/login" } });
    const { pair } = await begin(app);
    const [name, val] = [pair.split("=")[0]!, decodeURIComponent(pair.slice(pair.indexOf("=") + 1))];
    const [payload, sig] = val.split(".") as [string, string];
    const tamperedPayload = Buffer.from(JSON.stringify({ ...JSON.parse(Buffer.from(payload, "base64url").toString()), state: "evil" })).toString("base64url");
    const { signJson } = await import("../../src/http/signed.js");
    const expired = await signJson(SECRET, { provider: "fake", state: "st8", codeVerifier: "ver", nonce: null, exp: Date.now() - 1 });
    const cases: string[] = [
      "",
      `${name}=${encodeURIComponent(`${tamperedPayload}.${sig}`)}`,
      `${name}=${encodeURIComponent(expired)}`,
      `${name}=garbage`,
    ];
    for (const c of cases) {
      const r = await request(app).get("/auth/oauth/fake/callback?code=c&state=st8").set("Cookie", c);
      expect(r.status).toBe(302);
      expect(r.headers.location).toBe("/login?error=OAUTH_ERROR");
      expect(cookieOf(r).some((x) => /Max-Age=0/.test(x))).toBe(true);
    }
    const mismatch = await request(app).get("/auth/oauth/other/callback?code=c").set("Cookie", pair);
    expect(mismatch.headers.location).toBe("/login?error=OAUTH_ERROR");
    expect(calls).toHaveLength(0);
  });
  it("provider failure redirects with a code and never echoes the message", async () => {
    const { app } = mk();
    const { pair } = await begin(app);
    const r = await request(app).get("/auth/oauth/fake/callback?error=access_denied").set("Cookie", pair);
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe("/?error=OAUTH_ERROR");
    expect(r.headers.location).not.toContain("secret");
  });
  it("an MFA challenge redirects to the success URL with ?mfa=1, the token in a cookie, and no session cookie", async () => {
    const { app } = mk({ oauthRedirect: { success: "/dashboard?x=1", failure: "/login" } }, { mfa: true });
    const { pair } = await begin(app);
    const r = await request(app).get("/auth/oauth/fake/callback?code=c&state=st8").set("Cookie", pair);
    expect(r.status).toBe(302);
    expect(r.headers.location).toBe("/dashboard?x=1&mfa=1");
    expect(cookieOf(r).some((c) => c.startsWith("authloom.mfa=mfa-tok;") && /HttpOnly/.test(c))).toBe(true);
    expect(cookieOf(r).some((c) => c.startsWith("authloom.session="))).toBe(false);
    expect(cookieOf(r).some((c) => c.startsWith("authloom.oauth=;") && /Max-Age=0/.test(c))).toBe(true);
  });
  it("oauth may be a per-tenant factory", async () => {
    const base = setup();
    const seen: Array<string | undefined> = [];
    const f = fakeOAuth(base.auth);
    const kw = authloomExpress(base.auth, {
      secret: SECRET,
      oauth: (tid) => (seen.push(tid), f.o),
      tenant: (req) => req.get("x-tenant") || undefined,
    });
    const app = express();
    app.use("/auth", kw.router);
    await request(app).get("/auth/oauth/fake").set("x-tenant", "acme");
    await request(app).get("/auth/oauth/fake");
    expect(seen).toEqual(["acme", undefined]);
  });
  it("oauth routes absent without oauth option", async () => {
    const { app } = setup();
    expect((await request(app).get("/auth/oauth/fake")).status).toBe(404);
  });
});

// ---- MFA, magic links, tenants ----
describe("MFA and magic-link routes", () => {
  async function mfaUser(s: ReturnType<typeof setup>) {
    const r = await request(s.app).post("/auth/sign-up").send({ email: "a@b.co", password: PW });
    await s.auth.adapter.updateUser(r.body.user.id, { mfaEnabled: true });
    return r.body.user.id as string;
  }

  it("sign-in with MFA returns a challenge and no cookie", async () => {
    const s = setup();
    const userId = await mfaUser(s);
    const r = await request(s.app).post("/auth/sign-in").send({ email: "a@b.co", password: PW });
    expect(r.status).toBe(200);
    expect(r.body).toMatchObject({ mfaRequired: true, methods: ["totp", "recovery_code"] });
    expect(typeof r.body.mfaToken).toBe("string");
    expect(typeof r.body.expiresAt).toBe("string");
    expect(r.body.userId).toBeUndefined();
    expect(cookieOf(r).some((c) => c.startsWith("authloom.session="))).toBe(false);
    expect(userId).toBeTruthy();
  });
  it("a plain sign-in reports mfaRequired false", async () => {
    const s = setup();
    await signedUp(s.app);
    const r = await request(s.app).post("/auth/sign-in").send({ email: "a@b.co", password: PW });
    expect(r.body.mfaRequired).toBe(false);
    expect(r.body.user.email).toBe("a@b.co");
  });
  it("POST /mfa/verify passes the proof to mfa.verifySignIn and sets the cookie", async () => {
    const s = setup();
    const userId = await mfaUser(s);
    const spy = vi.spyOn(s.auth.mfa, "verifySignIn").mockImplementation(async () => s.auth.createSession(userId, {}, { amr: ["pwd", "otp"] }));
    const r = await request(s.app).post("/auth/mfa/verify").send({ mfaToken: "tok", code: "123456" });
    expect(r.status).toBe(200);
    expect(r.body.user.id).toBe(userId);
    expect(sessionPair(r)).toMatch(/^authloom\.session=.+/);
    expect(spy).toHaveBeenLastCalledWith("tok", { code: "123456" }, expect.objectContaining({}));
    await request(s.app).post("/auth/mfa/verify").send({ mfaToken: "tok", recoveryCode: "abcd-efgh" });
    expect(spy).toHaveBeenLastCalledWith("tok", { recoveryCode: "abcd-efgh" }, expect.objectContaining({}));
    expect((await request(s.app).post("/auth/mfa/verify").send({ mfaToken: "tok" })).status).toBe(400);
    expect((await request(s.app).post("/auth/mfa/verify").send({ code: "1" })).status).toBe(400);
    spy.mockRejectedValueOnce(new AuthloomError("INVALID_MFA_CODE", "bad code"));
    const bad = await request(s.app).post("/auth/mfa/verify").send({ mfaToken: "tok", code: "000000" });
    expect(bad.status).toBe(401);
    expect(bad.body.error.code).toBe("INVALID_MFA_CODE");
    expect(cookieOf(bad)).toEqual([]);
  });
  it("mfa/verify rejects an unknown mfaToken", async () => {
    const s = setup();
    const r = await request(s.app).post("/auth/mfa/verify").send({ mfaToken: "tok", code: "123456" });
    expect(r.status).toBe(401);
  });

  function magicSetup(cfg: Partial<AuthloomConfig> = {}) {
    const links: { email: string; token: string }[] = [];
    const s = setup({}, {
      magicLink: { allowSignUp: true },
      hooks: { sendMagicLink: ({ email, token }) => void links.push({ email, token }) },
      ...cfg,
    });
    return { ...s, links };
  }
  it("magic link request is always 204; verify sets the cookie", async () => {
    const s = magicSetup({ magicLink: { allowSignUp: false } });
    await signedUp(s.app);
    expect((await request(s.app).post("/auth/magic-link/request").send({ email: "ghost@x.co" })).status).toBe(204);
    expect(s.links).toHaveLength(0);
    expect((await request(s.app).post("/auth/magic-link/request").send({ email: "a@b.co" })).status).toBe(204);
    expect((await request(s.app).post("/auth/magic-link/request").send({})).status).toBe(400);
    const v = await request(s.app).post("/auth/magic-link/verify").send({ token: s.links[0]!.token });
    expect(v.status).toBe(200);
    expect(v.body).toMatchObject({ mfaRequired: false, user: { email: "a@b.co" } });
    expect(sessionPair(v)).toMatch(/^authloom\.session=.+/);
    expect((await request(s.app).get("/auth/session").set("Cookie", sessionPair(v))).status).toBe(200);
    expect((await request(s.app).post("/auth/magic-link/verify").send({ token: s.links[0]!.token })).status).toBe(401);
  });
  it("magic link sign-up and MFA challenge on verify", async () => {
    const s = magicSetup();
    await request(s.app).post("/auth/magic-link/request").send({ email: "new@b.co" });
    const v = await request(s.app).post("/auth/magic-link/verify").send({ token: s.links[0]!.token });
    expect(v.body.user.email).toBe("new@b.co");
    const user = await s.auth.getUserByEmail("new@b.co");
    await s.auth.adapter.updateUser(user!.id, { mfaEnabled: true });
    await request(s.app).post("/auth/magic-link/request").send({ email: "new@b.co" });
    const c = await request(s.app).post("/auth/magic-link/verify").send({ token: s.links[1]!.token });
    expect(c.status).toBe(200);
    expect(c.body.mfaRequired).toBe(true);
    expect(cookieOf(c)).toEqual([]);
  });
  it("magic link without the hook is a config error, not a leak", async () => {
    const s = setup();
    expect((await request(s.app).post("/auth/magic-link/request").send({ email: "a@b.co" })).status).toBe(500);
  });
});

describe("per-request tenants", () => {
  function tenantApp() {
    const s = setup({ tenant: (req) => req.get("x-tenant") || undefined });
    return s;
  }
  async function withAcme() {
    const s = tenantApp();
    await s.auth.tenants.create({ id: "acme", name: "Acme" });
    return s;
  }
  const as = (t: string) => ({ "x-tenant": t });

  it("routes use the resolved tenant; the same email lives in both", async () => {
    const s = await withAcme();
    const a = await request(s.app).post("/auth/sign-up").send({ email: "a@b.co", password: PW });
    const b = await request(s.app).post("/auth/sign-up").set(as("acme")).send({ email: "a@b.co", password: PW });
    expect(a.body.user.tenantId).toBe("default");
    expect(b.body.user.tenantId).toBe("acme");
    expect(a.body.user.id).not.toBe(b.body.user.id);
    expect(sessionPair(a)).not.toBe("");
    expect(sessionPair(b)).not.toBe("");
  });
  it("a session cookie only works in its own tenant", async () => {
    const s = await withAcme();
    const b = await request(s.app).post("/auth/sign-up").set(as("acme")).send({ email: "a@b.co", password: PW });
    const cookie = sessionPair(b);
    expect((await request(s.app).get("/auth/session").set(as("acme")).set("Cookie", cookie)).status).toBe(200);
    const wrong = await request(s.app).get("/auth/session").set("Cookie", cookie);
    expect(wrong.status).toBe(401);
    // the middleware behaves the same way
    expect((await request(s.app).get("/me").set(as("acme")).set("Cookie", cookie)).status).toBe(200);
    expect((await request(s.app).get("/me").set("Cookie", cookie)).status).toBe(401);
  });
  it("bearer tokens are tenant-bound", async () => {
    const s = await withAcme();
    const b = await request(s.app).post("/auth/sign-up").set(as("acme")).send({ email: "a@b.co", password: PW });
    const tok = await request(s.app).post("/auth/token").set(as("acme")).set("Cookie", sessionPair(b));
    const bearer = { Authorization: `Bearer ${tok.body.accessToken}` };
    expect((await request(s.app).get("/me").set(as("acme")).set(bearer)).status).toBe(200);
    expect((await request(s.app).get("/me").set(bearer)).status).toBe(401);
    const refresh = (t: string | undefined) => request(s.app).post("/auth/token/refresh").set(t ? as(t) : {}).send({ refreshToken: tok.body.refreshToken });
    expect((await refresh(undefined)).status).toBe(401);
    expect((await refresh("acme")).status).toBe(200);
  });
  it("requirePermission checks roles in the resolved tenant", async () => {
    const s = await withAcme();
    const acme = s.auth.tenant("acme");
    const b = await request(s.app).post("/auth/sign-up").set(as("acme")).send({ email: "a@b.co", password: PW });
    await acme.rbac.createRole("admin", { permissions: ["admin:*"] });
    await acme.rbac.assignRole(b.body.user.id, "admin");
    const cookie = sessionPair(b);
    expect((await request(s.app).get("/admin").set(as("acme")).set("Cookie", cookie)).status).toBe(200);
    expect((await request(s.app).get("/admin").set("Cookie", cookie)).status).toBe(401);
  });
  it("an unknown tenant is a 404", async () => {
    const s = tenantApp();
    const r = await request(s.app).post("/auth/sign-in").set(as("ghost")).send({ email: "a@b.co", password: PW });
    expect(r.status).toBe(404);
    expect(r.body.error.code).toBe("TENANT_NOT_FOUND");
  });
});

describe("sliding session cookie", () => {
  it("re-sets the cookie only when validateSession extended the session", async () => {
    let t = Date.UTC(2026, 0, 1);
    const s = setup({}, { now: () => new Date(t), session: { updateAgeSeconds: 60, absoluteTtlSeconds: 90 * 86400 } });
    const { cookie } = await signedUp(s.app);
    const first = await request(s.app).get("/auth/session").set("Cookie", cookie);
    expect(cookieOf(first)).toEqual([]);
    t += 61_000;
    const second = await request(s.app).get("/auth/session").set("Cookie", cookie);
    expect(sessionPair(second)).toBe(cookie);
    expect(cookieOf(second)[0]).toMatch(/Max-Age=2592000/);
    const third = await request(s.app).get("/auth/session").set("Cookie", cookie);
    expect(cookieOf(third)).toEqual([]);
  });
});

// ---- MFA management, passkeys, password/set, provider ----
describe("new routes (express)", () => {
  it("MFA management delegates and enforces step-up", async () => {
    const s = setup();
    const { cookie, res } = await signedUp(s.app);
    const id: string = res.body.user.id;
    vi.spyOn(s.auth.mfa, "enrollTotp").mockResolvedValue({ factorId: "f1", secret: "S", otpauthUrl: "u" });
    const confirm = vi.spyOn(s.auth.mfa, "confirmTotp").mockResolvedValue({ recoveryCodes: ["r1"] });
    vi.spyOn(s.auth.mfa, "listFactors").mockResolvedValue([]);
    const remove = vi.spyOn(s.auth.mfa, "removeFactor").mockResolvedValue();
    vi.spyOn(s.auth.mfa, "regenerateRecoveryCodes").mockResolvedValue(["n1"]);
    expect((await request(s.app).post("/auth/mfa/totp/enroll")).status).toBe(401);
    const e = await request(s.app).post("/auth/mfa/totp/enroll").set("Cookie", cookie).send({ label: "x" });
    expect(e.body).toEqual({ factorId: "f1", secret: "S", otpauthUrl: "u" });
    const c = await request(s.app).post("/auth/mfa/totp/confirm").set("Cookie", cookie).send({ factorId: "f1", code: "123456" });
    expect(c.body).toEqual({ recoveryCodes: ["r1"] });
    expect(confirm).toHaveBeenCalledWith(id, "f1", "123456", expect.objectContaining({ keepSessionId: expect.any(String) }));
    expect((await request(s.app).get("/auth/mfa/factors").set("Cookie", cookie)).body).toEqual({ factors: [] });
    expect((await request(s.app).delete("/auth/mfa/factors/f1").set("Cookie", cookie)).status).toBe(204);
    expect((await request(s.app).post("/auth/mfa/factors/f2/delete").set("Cookie", cookie)).status).toBe(204);
    expect(remove.mock.calls.map((x) => x[1])).toEqual(["f1", "f2"]);
    expect(remove).toHaveBeenCalledWith(id, "f1", expect.objectContaining({ keepSessionId: expect.any(String) }));
    expect((await request(s.app).post("/auth/mfa/recovery-codes").set("Cookie", cookie)).body).toEqual({ recoveryCodes: ["n1"] });

    // old session without a strong factor -> REAUTH_REQUIRED
    const old = await s.auth.createSession(id, {}, { amr: ["pwd"] });
    old.session.createdAt = new Date(Date.now() - 3_600_000);
    vi.spyOn(s.auth, "validateSession").mockResolvedValue({ user: old.user, session: old.session, extended: false });
    const denied = await request(s.app).post("/auth/mfa/totp/enroll").set("Cookie", cookie);
    expect(denied.status).toBe(403);
    expect(denied.body.error.code).toBe("REAUTH_REQUIRED");
    expect((await request(s.app).delete("/auth/mfa/factors/f1").set("Cookie", cookie)).status).toBe(403);
    // a strong factor of any age no longer counts: sessions slide, only createdAt is recent-auth
    for (const amr of [["pwd", "otp"], ["hwk"]] as const) {
      old.session.amr = [...amr];
      const r = await request(s.app).post("/auth/mfa/totp/enroll").set("Cookie", cookie);
      expect(r.status).toBe(403);
      expect(r.body.error.code).toBe("REAUTH_REQUIRED");
    }
  });

  it("passkey routes", async () => {
    const s = setup();
    const { cookie, res } = await signedUp(s.app);
    const id: string = res.body.user.id;
    vi.spyOn(s.auth.passkeys, "startRegistration").mockResolvedValue({ challengeId: "ch1", options: { c: 1 } });
    const fin = vi.spyOn(s.auth.passkeys, "finishRegistration").mockResolvedValue({ id: "pk1" } as never);
    const start = vi.spyOn(s.auth.passkeys, "startAuthentication").mockResolvedValue({ challengeId: "ch2", options: {} });
    vi.spyOn(s.auth.passkeys, "finishAuthentication").mockImplementation(() => s.auth.createSession(id, {}, { amr: ["hwk"] }));
    vi.spyOn(s.auth.passkeys, "list").mockResolvedValue([{ id: "pk1" }] as never);
    const rename = vi.spyOn(s.auth.passkeys, "rename").mockResolvedValue();
    const remove = vi.spyOn(s.auth.passkeys, "remove").mockResolvedValue();
    expect((await request(s.app).post("/auth/passkeys/register/options")).status).toBe(401);
    expect((await request(s.app).post("/auth/passkeys/register/options").set("Cookie", cookie)).body).toEqual({ challengeId: "ch1", options: { c: 1 } });
    const v = await request(s.app).post("/auth/passkeys/register/verify").set("Cookie", cookie).send({ challengeId: "ch1", response: { id: "r" }, name: "Mac" });
    expect(v.status).toBe(201);
    expect(fin).toHaveBeenCalledWith(id, "ch1", { id: "r" }, { name: "Mac" });
    expect((await request(s.app).post("/auth/passkeys/register/verify").set("Cookie", cookie).send({ challengeId: "ch1" })).status).toBe(400);
    await request(s.app).post("/auth/passkeys/authenticate/options").set("User-Agent", "ua").send({ email: "a@b.co" });
    expect(start).toHaveBeenCalledWith({ email: "a@b.co" }, expect.objectContaining({ userAgent: "ua" }));
    const a = await request(s.app).post("/auth/passkeys/authenticate/verify").send({ challengeId: "ch2", response: { id: "r" } });
    expect(a.status).toBe(200);
    expect(sessionPair(a)).toMatch(/^authloom\.session=.+/);
    expect((await request(s.app).get("/auth/passkeys").set("Cookie", cookie)).body).toEqual({ passkeys: [{ id: "pk1" }] });
    expect((await request(s.app).patch("/auth/passkeys/pk1").set("Cookie", cookie).send({ name: "N" })).status).toBe(204);
    expect(rename).toHaveBeenCalledWith(id, "pk1", "N");
    expect((await request(s.app).delete("/auth/passkeys/pk1").set("Cookie", cookie)).status).toBe(204);
    expect(remove).toHaveBeenCalledWith(id, "pk1", expect.objectContaining({ keepSessionId: expect.any(String) }));
  });

  it("passkey register/remove need a session cookie (no Bearer) and a recent session", async () => {
    const s = setup();
    const { cookie, res } = await signedUp(s.app);
    const id: string = res.body.user.id;
    vi.spyOn(s.auth.passkeys, "startRegistration").mockResolvedValue({ challengeId: "ch1", options: {} });
    vi.spyOn(s.auth.passkeys, "finishRegistration").mockResolvedValue({ id: "pk1" } as never);
    vi.spyOn(s.auth.passkeys, "list").mockResolvedValue([{ id: "pk1" }] as never);
    vi.spyOn(s.auth.passkeys, "rename").mockResolvedValue();
    vi.spyOn(s.auth.passkeys, "remove").mockResolvedValue();
    const bearer = `Bearer ${(await s.auth.issueTokens(id)).accessToken}`;
    expect((await request(s.app).post("/auth/passkeys/register/options").set("Authorization", bearer)).status).toBe(401);
    expect((await request(s.app).post("/auth/passkeys/register/verify").set("Authorization", bearer).send({ challengeId: "c", response: {} })).status).toBe(401);
    expect((await request(s.app).delete("/auth/passkeys/pk1").set("Authorization", bearer)).status).toBe(401);
    expect((await request(s.app).get("/auth/passkeys").set("Authorization", bearer)).status).toBe(200);

    const old = await s.auth.createSession(id, {}, { amr: ["hwk"] });
    old.session.createdAt = new Date(Date.now() - 3_600_000);
    vi.spyOn(s.auth, "validateSession").mockResolvedValue({ user: old.user, session: old.session, extended: false });
    const opt = await request(s.app).post("/auth/passkeys/register/options").set("Cookie", cookie);
    expect(opt.status).toBe(403);
    expect(opt.body.error.code).toBe("REAUTH_REQUIRED");
    expect((await request(s.app).delete("/auth/passkeys/pk1").set("Cookie", cookie)).status).toBe(403);
    expect((await request(s.app).post("/auth/passkeys/register/verify").set("Cookie", cookie).send({ challengeId: "ch1", response: { id: "r" } })).status).toBe(201);
    expect((await request(s.app).patch("/auth/passkeys/pk1").set("Cookie", cookie).send({ name: "N" })).status).toBe(204);
  });

  it("password/set", async () => {
    const s = setup();
    const { cookie, res } = await signedUp(s.app);
    const spy = vi.spyOn(s.auth, "setPassword").mockResolvedValue();
    expect((await request(s.app).post("/auth/password/set").send({ password: "x" })).status).toBe(401);
    expect((await request(s.app).post("/auth/password/set").set("Cookie", cookie).send({ password: "new password!" })).status).toBe(204);
    expect(spy).toHaveBeenCalledWith(res.body.user.id, "new password!");
  });

  it("OIDC provider routes: discovery, authorize, urlencoded token, CORS, logout, consent", async () => {
    const base = setup();
    const fp = fakeProvider({ authorize: (u) => (u.includes("bad") ? { type: "error", status: 400, error: "e", errorDescription: "<b>x</b>" } : { type: "redirect", url: "https://rp.test/cb?code=1" }) });
    const kw = authloomExpress(base.auth, { secret: SECRET, provider: fp.provider });
    const app = express();
    app.use("/auth", kw.router);
    const d = await request(app).get("/auth/.well-known/openid-configuration");
    expect(d.status).toBe(200);
    expect(d.headers["access-control-allow-origin"]).toBe("*");
    expect((await request(app).get("/auth/t/acme/.well-known/openid-configuration")).body).toEqual({ issuer: "https://auth.test/acme" });
    const { cookie, res } = await signedUp(app);
    const id: string = res.body.user.id;
    const az = await request(app).get("/auth/oauth2/authorize?client_id=c").set("Host", "api.test").set("Cookie", cookie);
    expect(az.status).toBe(302);
    expect(az.headers.location).toBe("https://rp.test/cb?code=1");
    const call = fp.calls["authorize:default"]![0] as { url: string; session: { userId: string } };
    expect(call.url).toBe("http://api.test/auth/oauth2/authorize?client_id=c");
    expect(call.session.userId).toBe(id);
    const bad = await request(app).get("/auth/oauth2/authorize?bad=1");
    expect(bad.status).toBe(400);
    expect(bad.text).toContain("&lt;b&gt;");
    const tk = await request(app).post("/auth/oauth2/token").set("Origin", "https://rp.test").set("Authorization", "Basic abc").type("form").send({ grant_type: "authorization_code", code: "c" });
    expect(tk.status).toBe(200);
    expect(tk.body.access_token).toBe("at");
    expect(tk.headers["access-control-allow-origin"]).toBe("*");
    expect(fp.calls["token:default"]![0]).toEqual({ params: { grant_type: "authorization_code", code: "c" }, authorization: "Basic abc", ip: expect.any(String) });
    expect((await request(app).post("/auth/oauth2/revoke").set("Origin", "https://rp.test").type("form").send({ token: "t" })).status).toBe(200);
    const pre = await request(app).options("/auth/oauth2/token").set("Origin", "https://rp.test");
    expect(pre.status).toBe(204);
    expect(pre.headers["access-control-allow-headers"]).toMatch(/Authorization/);
    expect((await request(app).get("/auth/oauth2/userinfo?a=1").set("Authorization", "Bearer t")).body).toEqual({ sub: "u" });
    // A bearer token in the URL is never read (RFC 9700 §4.3.2, OAuth 2.1 §5.2).
    await request(app).get("/auth/oauth2/userinfo?access_token=leak");
    expect(fp.calls.userinfo!.at(-1)).toEqual({ params: {}, authorization: null });
    const cs = await request(app).get(`/auth/oauth2/consent?consent_token=tok:${id}`).set("Cookie", cookie);
    expect(cs.body.clientId).toBe("c1");
    expect((await request(app).get("/auth/oauth2/consent?consent_token=tok:zzz").set("Cookie", cookie)).status).toBe(403);
    const ok = await request(app).post("/auth/oauth2/consent").set("Cookie", cookie).send({ consentToken: `tok:${id}`, approved: true });
    expect(ok.body).toEqual({ redirectTo: "https://auth.test/oauth2/authorize?x=1" });
    const lo = await request(app).get(`/auth/oauth2/logout?sign_out_user=${id}&post_logout_redirect_uri=${encodeURIComponent("https://rp.test/bye")}`).set("Cookie", cookie);
    expect(lo.status).toBe(302);
    expect(lo.headers.location).toBe("https://rp.test/bye");
    expect(cookieOf(lo)[0]).toMatch(/Max-Age=0/);
    expect((await request(app).get("/auth/session").set("Cookie", cookie)).status).toBe(401);
  });
});
