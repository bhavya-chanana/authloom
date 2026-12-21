import { beforeEach, describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom, generateKeyPairPem, memoryRateLimiter, hashPassword } from "../../src/index.js";
import type { Authloom, AuthloomConfig, AuthloomEvent, SessionResult, SignInResult } from "../../src/index.js";
import { signUpOk } from "./helpers.js";

const PW = "correct horse battery";
const DAY = 86_400_000;

function setup(over: Partial<AuthloomConfig> = {}) {
  let t = Date.UTC(2026, 0, 1);
  const clock = { now: () => new Date(t), advance: (ms: number) => (t += ms) };
  const events: AuthloomEvent[] = [];
  const mails: { kind: string; email: string; token: string }[] = [];
  const adapter = memoryAdapter();
  const auth = createAuthloom({
    adapter,
    jwt: { issuer: "https://auth.test", audience: "api", privateKeyPem: generateKeyPairPem().privateKeyPem },
    now: clock.now,
    hooks: {
      onEvent: (e) => void events.push(e),
      sendVerificationEmail: ({ user, token }) => void mails.push({ kind: "verify", email: user.email, token }),
      sendPasswordResetEmail: ({ user, token }) => void mails.push({ kind: "reset", email: user.email, token }),
    },
    ...over,
  });
  return { auth, adapter, clock, events, mails };
}
/** Asserts a sign-in finished with a session (no MFA challenge). */
async function ok(p: Promise<SignInResult>): Promise<SessionResult> {
  const r = await p;
  if (r.mfaRequired) throw new Error("unexpected MFA challenge");
  return r;
}
const code = (p: Promise<unknown>) => p.then(() => "ok", (e: { code?: string }) => e.code);

describe("sign up / in / out", () => {
  let s: ReturnType<typeof setup>;
  beforeEach(() => void (s = setup()));

  it("signs up, normalizes email, never leaks the hash, sends verification", async () => {
    const r = await signUpOk(s.auth.signUp({ email: " Foo@Example.com ", password: PW, name: "Foo" }));
    expect(r.user.email).toBe("foo@example.com");
    expect(r.user).not.toHaveProperty("passwordHash");
    expect(r.sessionToken).toBeTruthy();
    expect(r.session.tokenHash).not.toBe(r.sessionToken);
    expect(s.mails).toHaveLength(1);
    expect(s.mails[0]).toMatchObject({ kind: "verify", email: "foo@example.com" });
    expect(s.events.map((e) => e.type)).toEqual(["user.signed_up"]);
    expect(await s.auth.getUser(r.user.id)).toEqual(r.user);
    expect(await s.auth.getUser("nope")).toBeNull();
  });
  it("validates input and rejects duplicates", async () => {
    expect(await code(signUpOk(s.auth.signUp({ email: "bad", password: PW })))).toBe("INVALID_EMAIL");
    expect(await code(signUpOk(s.auth.signUp({ email: "a@b.co", password: "short" })))).toBe("WEAK_PASSWORD");
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    expect(await code(signUpOk(s.auth.signUp({ email: "A@B.co", password: PW })))).toBe("EMAIL_TAKEN");
  });
  it("sendOnSignUp=false skips email", async () => {
    const s2 = setup({ emailVerification: { sendOnSignUp: false } });
    await signUpOk(s2.auth.signUp({ email: "a@b.co", password: PW }));
    expect(s2.mails).toHaveLength(0);
  });
  it("signs in; wrong password and unknown email give the same error", async () => {
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const first = await ok(s.auth.signIn({ email: "A@b.co", password: PW }, { ip: "1.1.1.1", userAgent: "ua" }));
    expect(first.session).toMatchObject({ ip: "1.1.1.1", userAgent: "ua" });
    const bad = await s.auth.signIn({ email: "a@b.co", password: "wrong-password" }).catch((e) => e);
    const unknown = await s.auth.signIn({ email: "zzz@b.co", password: PW }).catch((e) => e);
    expect(bad.code).toBe("INVALID_CREDENTIALS");
    expect(unknown.code).toBe("INVALID_CREDENTIALS");
    expect(unknown.message).toBe(bad.message);
    expect(s.events.filter((e) => e.type === "user.sign_in_failed")).toHaveLength(2);
    expect(s.events.some((e) => e.type === "user.signed_in")).toBe(true);
  });
  it("users without a password cannot sign in", async () => {
    const { user } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.adapter.updateUser(user.id, { passwordHash: null });
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("INVALID_CREDENTIALS");
  });
  it("disabled users cannot sign in or validate", async () => {
    const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.adapter.updateUser(r.user.id, { disabledAt: s.clock.now() });
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("USER_DISABLED");
    expect(await s.auth.validateSession(r.sessionToken)).toBeNull();
    expect(await code(s.auth.createSession(r.user.id))).toBe("USER_DISABLED");
    expect(await code(s.auth.issueTokens(r.user.id))).toBe("USER_DISABLED");
  });
  it("requireVerifiedEmail blocks until verified", async () => {
    const s2 = setup({ emailVerification: { requireVerifiedEmail: true } });
    expect(await s2.auth.signUp({ email: "a@b.co", password: PW })).toEqual({ verificationRequired: true });
    expect(await code(s2.auth.signIn({ email: "a@b.co", password: PW }))).toBe("EMAIL_NOT_VERIFIED");
    await s2.auth.verifyEmail(s2.mails[0]!.token);
    expect(await code(s2.auth.signIn({ email: "a@b.co", password: PW }))).toBe("ok");
  });
  it("rehashes weak hashes on sign in", async () => {
    const { user } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const { hash } = await import("@node-rs/argon2");
    const weak = await hash(PW, { memoryCost: 8192, timeCost: 1, parallelism: 1 });
    await s.adapter.updateUser(user.id, { passwordHash: weak });
    await s.auth.signIn({ email: "a@b.co", password: PW });
    const after = await s.adapter.getUserById(user.id);
    expect(after!.passwordHash).not.toBe(weak);
    expect(after!.passwordHash!.includes("m=19456,t=2,p=1")).toBe(true);
  });
  it("signOut and signOutEverywhere", async () => {
    const a = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const b = await ok(s.auth.signIn({ email: "a@b.co", password: PW }));
    await s.auth.signOut(a.sessionToken);
    expect(await s.auth.validateSession(a.sessionToken)).toBeNull();
    expect(await s.auth.validateSession(b.sessionToken)).not.toBeNull();
    const tokens = await s.auth.issueTokens(a.user.id);
    await s.auth.signOutEverywhere(a.user.id);
    expect(await s.auth.validateSession(b.sessionToken)).toBeNull();
    expect(await code(s.auth.refresh(tokens.refreshToken))).toBe("INVALID_TOKEN");
    await s.auth.signOut("garbage");
    expect(s.events.filter((e) => e.type === "user.signed_out")).toHaveLength(2);
  });
});

describe("session lifetime", () => {
  it("slides expiry only after updateAge, and expires", async () => {
    const s = setup({ session: { absoluteTtlSeconds: 90 * 86400 } }); // the default 30-day absolute end would cap the extension
    const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const initialExpiry = r.session.expiresAt.getTime();
    s.clock.advance(DAY / 2);
    const v1 = await s.auth.validateSession(r.sessionToken);
    expect(v1!.session.expiresAt.getTime()).toBe(initialExpiry);
    s.clock.advance(DAY);
    const v2 = await s.auth.validateSession(r.sessionToken);
    expect(v2!.session.expiresAt.getTime()).toBe(s.clock.now().getTime() + 30 * DAY);
    expect(v2!.session.lastUsedAt.getTime()).toBe(s.clock.now().getTime());
    s.clock.advance(31 * DAY);
    expect(await s.auth.validateSession(r.sessionToken)).toBeNull();
    expect(await s.adapter.listSessionsByUser(r.user.id)).toHaveLength(0);
    expect(await s.auth.validateSession("")).toBeNull();
  });
});

describe("token mode", () => {
  let s: ReturnType<typeof setup>;
  let userId: string;
  beforeEach(async () => {
    s = setup();
    userId = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user.id;
  });

  it("issues, verifies and exposes JWKS", async () => {
    const t = await s.auth.issueTokens(userId, { role: "x" });
    expect(t.tokenType).toBe("Bearer");
    expect(t.expiresIn).toBe(900);
    const claims = await s.auth.verifyAccessToken(t.accessToken);
    expect(claims).toMatchObject({ sub: userId, role: "x" });
    expect((await s.auth.getJwks()).keys).toHaveLength(1);
    s.clock.advance(1000 * 1000);
    expect(await code(s.auth.verifyAccessToken(t.accessToken))).toBe("TOKEN_EXPIRED");
    expect(await code(s.auth.issueTokens("missing"))).toBe("USER_NOT_FOUND");
  });
  it("requires jwt config", async () => {
    const s2 = setup({ jwt: undefined });
    expect(await code(s2.auth.issueTokens("x"))).toBe("CONFIG_ERROR");
    expect(await code(s2.auth.refresh("x"))).toBe("CONFIG_ERROR");
    expect(await code(s2.auth.verifyAccessToken("x"))).toBe("CONFIG_ERROR");
    expect(await code(s2.auth.getJwks())).toBe("CONFIG_ERROR");
  });
  it("surfaces invalid jwt config on use", async () => {
    const s2 = setup({ jwt: { issuer: "i", audience: "a", alg: "HS256", secret: "short" } });
    expect(await code(s2.auth.issueTokens(userId))).toBe("CONFIG_ERROR");
  });
  it("rotates refresh tokens within one family", async () => {
    const t1 = await s.auth.issueTokens(userId);
    const t2 = await s.auth.refresh(t1.refreshToken);
    expect(t2.refreshToken).not.toBe(t1.refreshToken);
    const r1 = await s.adapter.getRefreshTokenByHash((await import("../../src/core/crypto.js")).sha256Hex(t1.refreshToken));
    const r2 = await s.adapter.getRefreshTokenByHash((await import("../../src/core/crypto.js")).sha256Hex(t2.refreshToken));
    expect(r2!.familyId).toBe(r1!.familyId);
    expect(r2!.parentId).toBe(r1!.id);
    expect(r1!.usedAt).not.toBeNull();
    await s.auth.verifyAccessToken(t2.accessToken);
  });
  it("detects reuse and revokes the whole family", async () => {
    const t1 = await s.auth.issueTokens(userId);
    const t2 = await s.auth.refresh(t1.refreshToken);
    expect(await code(s.auth.refresh(t1.refreshToken))).toBe("TOKEN_REUSED");
    expect(s.events.some((e) => e.type === "token.reuse_detected")).toBe(true);
    expect(await code(s.auth.refresh(t2.refreshToken))).toBe("INVALID_TOKEN");
  });
  it("concurrent refresh of one token is treated as reuse and leaves no live token in the family", async () => {
    const t1 = await s.auth.issueTokens(userId);
    const results = await Promise.allSettled(Array.from({ length: 5 }, () => s.auth.refresh(t1.refreshToken)));
    const ok = results.filter((r): r is PromiseFulfilledResult<Awaited<ReturnType<typeof s.auth.refresh>>> => r.status === "fulfilled");
    expect(ok.length).toBeLessThanOrEqual(1);
    for (const r of results) if (r.status === "rejected") expect(r.reason.code).toBe("TOKEN_REUSED");
    // Whatever was issued during the race must be dead afterwards.
    for (const r of ok) expect(await code(s.auth.refresh(r.value.refreshToken))).toBe("INVALID_TOKEN");
  });
  describe("reuse interval (P1.5a)", () => {
    const graced = () => setup({ refreshToken: { reuseIntervalSeconds: 5 } });
    it("a repeat within the interval gets a fresh sibling rotation and revokes nothing", async () => {
      const g = graced();
      const uid = (await signUpOk(g.auth.signUp({ email: "g@b.co", password: PW }))).user.id;
      const t1 = await g.auth.issueTokens(uid);
      const t2 = await g.auth.refresh(t1.refreshToken);
      g.clock.advance(4_000);
      const t3 = await g.auth.refresh(t1.refreshToken);
      expect(t3.refreshToken).not.toBe(t2.refreshToken);
      const { sha256Hex } = await import("../../src/core/crypto.js");
      const [r1, r2, r3] = await Promise.all([t1, t2, t3].map((t) => g.adapter.getRefreshTokenByHash(sha256Hex(t.refreshToken))));
      expect(r3).toMatchObject({ familyId: r1!.familyId, parentId: r1!.id });
      expect(r2!.parentId).toBe(r1!.id);
      expect(g.events.some((e) => e.type === "token.reuse_detected")).toBe(false);
      // Both siblings stay live and keep rotating.
      await g.auth.refresh(t2.refreshToken);
      await g.auth.refresh(t3.refreshToken);
    });
    it("concurrent refreshes within the interval all succeed and leave live tokens", async () => {
      const g = graced();
      const uid = (await signUpOk(g.auth.signUp({ email: "g@b.co", password: PW }))).user.id;
      const t1 = await g.auth.issueTokens(uid);
      const results = await Promise.all(Array.from({ length: 5 }, () => g.auth.refresh(t1.refreshToken)));
      expect(new Set(results.map((r) => r.refreshToken)).size).toBe(5);
      for (const r of results) await g.auth.refresh(r.refreshToken);
      expect(g.events.some((e) => e.type === "token.reuse_detected")).toBe(false);
    });
    it("a repeat after the interval is reuse and revokes the family", async () => {
      const g = graced();
      const uid = (await signUpOk(g.auth.signUp({ email: "g@b.co", password: PW }))).user.id;
      const t1 = await g.auth.issueTokens(uid);
      const t2 = await g.auth.refresh(t1.refreshToken);
      g.clock.advance(5_000);
      expect(await code(g.auth.refresh(t1.refreshToken))).toBe("TOKEN_REUSED");
      expect(await code(g.auth.refresh(t2.refreshToken))).toBe("INVALID_TOKEN");
      expect(g.events.some((e) => e.type === "token.reuse_detected")).toBe(true);
    });
    it("a revoked family is not revived inside the interval", async () => {
      const g = graced();
      const uid = (await signUpOk(g.auth.signUp({ email: "g@b.co", password: PW }))).user.id;
      const t1 = await g.auth.issueTokens(uid);
      await g.auth.refresh(t1.refreshToken);
      await g.auth.revokeRefreshToken(t1.refreshToken);
      expect(await code(g.auth.refresh(t1.refreshToken))).toBe("INVALID_TOKEN");
    });
    it("default (no interval) stays strict even for an immediate repeat", async () => {
      const t1 = await s.auth.issueTokens(userId);
      await s.auth.refresh(t1.refreshToken);
      expect(await code(s.auth.refresh(t1.refreshToken))).toBe("TOKEN_REUSED");
    });
    it("a clock behind the rotating server neither bypasses strict mode nor widens the window", async () => {
      const t1 = await s.auth.issueTokens(userId);
      await s.auth.refresh(t1.refreshToken);
      s.clock.advance(-100);
      expect(await code(s.auth.refresh(t1.refreshToken))).toBe("TOKEN_REUSED");
      const g = graced();
      const uid = (await signUpOk(g.auth.signUp({ email: "g@b.co", password: PW }))).user.id;
      const g1 = await g.auth.issueTokens(uid);
      await g.auth.refresh(g1.refreshToken);
      g.clock.advance(-6_000);
      expect(await code(g.auth.refresh(g1.refreshToken))).toBe("TOKEN_REUSED");
    });
  });
  it("handles unknown, expired and revoked refresh tokens", async () => {
    expect(await code(s.auth.refresh("nope"))).toBe("INVALID_TOKEN");
    const t = await s.auth.issueTokens(userId);
    await s.auth.revokeRefreshToken(t.refreshToken);
    expect(await code(s.auth.refresh(t.refreshToken))).toBe("INVALID_TOKEN");
    const t2 = await s.auth.issueTokens(userId);
    s.clock.advance(31 * DAY);
    expect(await code(s.auth.refresh(t2.refreshToken))).toBe("TOKEN_EXPIRED");
  });
  it("disabled user cannot refresh", async () => {
    const t = await s.auth.issueTokens(userId);
    await s.adapter.updateUser(userId, { disabledAt: s.clock.now() });
    expect(await code(s.auth.refresh(t.refreshToken))).toBe("USER_DISABLED");
  });
});

describe("email verification", () => {
  it("verifies once, expires, and missing hook is CONFIG_ERROR", async () => {
    const s = setup();
    const { user } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const first = s.mails[0]!.token;
    await s.auth.requestEmailVerification(user.id);
    expect(s.mails).toHaveLength(2);
    expect(await code(s.auth.verifyEmail(first))).toBe("INVALID_TOKEN"); // older token invalidated
    const verified = await s.auth.verifyEmail(s.mails[1]!.token);
    expect(verified.emailVerifiedAt).not.toBeNull();
    expect(await code(s.auth.verifyEmail(s.mails[1]!.token))).toBe("INVALID_TOKEN");
    await s.auth.requestEmailVerification(user.id); // already verified: no-op
    expect(s.mails).toHaveLength(2);
    expect(await code(s.auth.requestEmailVerification("missing"))).toBe("USER_NOT_FOUND");

    const s2 = setup();
    const u2 = (await signUpOk(s2.auth.signUp({ email: "x@y.co", password: PW }))).user;
    s2.clock.advance(25 * 3600 * 1000);
    expect(await code(s2.auth.verifyEmail(s2.mails[0]!.token))).toBe("TOKEN_EXPIRED");
    const s3 = setup({ hooks: {} });
    expect(await code(s3.auth.requestEmailVerification(u2.id))).toBe("CONFIG_ERROR");
  });
});

describe("password reset", () => {
  let s: ReturnType<typeof setup>;
  let sess: { sessionToken: string; user: { id: string } };
  beforeEach(async () => {
    s = setup();
    sess = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
  });

  it("is silent for unknown emails and sends for known ones", async () => {
    await s.auth.requestPasswordReset("nobody@b.co");
    expect(s.mails.filter((m) => m.kind === "reset")).toHaveLength(0);
    await s.auth.requestPasswordReset("A@b.co");
    expect(s.mails.filter((m) => m.kind === "reset")).toHaveLength(1);
  });
  it("is single-use, revokes sessions and tokens, and verifies the email", async () => {
    const tokens = await s.auth.issueTokens(sess.user.id);
    await s.auth.requestPasswordReset("a@b.co");
    const token = s.mails.find((m) => m.kind === "reset")!.token;
    const user = await s.auth.resetPassword(token, "brand new password");
    expect(user.emailVerifiedAt).not.toBeNull();
    expect(await code(s.auth.resetPassword(token, "another password!"))).toBe("INVALID_TOKEN");
    expect(await s.auth.validateSession(sess.sessionToken)).toBeNull();
    expect(await code(s.auth.refresh(tokens.refreshToken))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("INVALID_CREDENTIALS");
    expect(await code(s.auth.signIn({ email: "a@b.co", password: "brand new password" }))).toBe("ok");
    expect(s.events).toContainEqual({ type: "user.password_changed", tenantId: "default", userId: sess.user.id, via: "reset" });
  });
  it("newer request invalidates older token; weak password does not burn the token", async () => {
    await s.auth.requestPasswordReset("a@b.co");
    await s.auth.requestPasswordReset("a@b.co");
    const [old, fresh] = s.mails.filter((m) => m.kind === "reset");
    expect(await code(s.auth.resetPassword(old!.token, "brand new password"))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.resetPassword(fresh!.token, "short"))).toBe("WEAK_PASSWORD");
    expect(await code(s.auth.resetPassword(fresh!.token, "brand new password"))).toBe("ok");
  });
  it("expires; missing hook is CONFIG_ERROR before lookup", async () => {
    await s.auth.requestPasswordReset("a@b.co");
    s.clock.advance(2 * 3600 * 1000);
    expect(await code(s.auth.resetPassword(s.mails.at(-1)!.token, "brand new password"))).toBe("TOKEN_EXPIRED");
    const s2 = setup({ hooks: {} });
    expect(await code(s2.auth.requestPasswordReset("nobody@b.co"))).toBe("CONFIG_ERROR");
  });
});

describe("changePassword", () => {
  it("verifies current password, keeps chosen session, revokes the rest", async () => {
    const s = setup();
    const a = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const b = await ok(s.auth.signIn({ email: "a@b.co", password: PW }));
    const tokens = await s.auth.issueTokens(a.user.id);
    expect(await code(s.auth.changePassword(a.user.id, "wrong", "brand new password"))).toBe("INVALID_CREDENTIALS");
    expect(await code(s.auth.changePassword(a.user.id, PW, "short"))).toBe("WEAK_PASSWORD");
    await s.auth.changePassword(a.user.id, PW, "brand new password", { keepSessionId: b.session.id });
    expect(await s.auth.validateSession(a.sessionToken)).toBeNull();
    expect(await s.auth.validateSession(b.sessionToken)).not.toBeNull();
    expect(await code(s.auth.refresh(tokens.refreshToken))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.signIn({ email: "a@b.co", password: "brand new password" }))).toBe("ok");
    expect(await code(s.auth.changePassword("missing", PW, PW))).toBe("USER_NOT_FOUND");
  });
});

describe("rate limiting", () => {
  it("limits sign-in by ip and by email, emits event, reports retryAfter", async () => {
    const s = setup({ rateLimit: { limits: { signIn: { limit: 2, windowSeconds: 60 } } } });
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const attempt = (email: string, ip?: string) => s.auth.signIn({ email, password: "wrong-password" }, { ip }).catch((e) => e);
    expect((await attempt("a@b.co", "9.9.9.9")).code).toBe("INVALID_CREDENTIALS");
    expect((await attempt("a@b.co", "9.9.9.9")).code).toBe("INVALID_CREDENTIALS");
    const blocked = await attempt("a@b.co", "9.9.9.9"); // this address's budget for the email is spent
    expect(blocked.code).toBe("RATE_LIMITED");
    expect(blocked.details.retryAfterSeconds).toBeGreaterThan(0);
    expect(s.events.some((e) => e.type === "rate_limited" && e.key === "signIn:default:ip:9.9.9.9")).toBe(true);
    expect((await attempt("a@b.co", "7.7.7.7")).code).toBe("INVALID_CREDENTIALS"); // another address is not locked out
    s.clock.advance(61_000);
    expect((await attempt("a@b.co", "9.9.9.9")).code).toBe("INVALID_CREDENTIALS");
  });
  it("limits sign-up per ip, skips when ip is missing, and can be disabled", async () => {
    const s = setup({ rateLimit: { limits: { signUp: { limit: 1, windowSeconds: 60 } } } });
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }, { ip: "1.1.1.1" }));
    expect(await code(signUpOk(s.auth.signUp({ email: "b@b.co", password: PW }, { ip: "1.1.1.1" })))).toBe("RATE_LIMITED");
    expect(await code(signUpOk(s.auth.signUp({ email: "c@b.co", password: PW })))).toBe("ok");
    expect(await code(signUpOk(s.auth.signUp({ email: "d@b.co", password: PW })))).toBe("ok");
    const off = setup({ rateLimit: { limiter: false, limits: { signUp: { limit: 1, windowSeconds: 60 } } } });
    await signUpOk(off.auth.signUp({ email: "a@b.co", password: PW }, { ip: "1.1.1.1" }));
    expect(await code(signUpOk(off.auth.signUp({ email: "b@b.co", password: PW }, { ip: "1.1.1.1" })))).toBe("ok");
  });
  it("limits password reset and verification requests", async () => {
    const s = setup({
      rateLimit: { limits: { passwordReset: { limit: 1, windowSeconds: 60 }, emailVerification: { limit: 1, windowSeconds: 60 } } },
    });
    const { user } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.requestPasswordReset("a@b.co");
    expect(await code(s.auth.requestPasswordReset("a@b.co"))).toBe("RATE_LIMITED");
    await s.auth.requestEmailVerification(user.id);
    expect(await code(s.auth.requestEmailVerification(user.id))).toBe("RATE_LIMITED");
  });
  it("memoryRateLimiter fixed window", async () => {
    let t = 0;
    const l = memoryRateLimiter(() => new Date(t));
    const o = { limit: 2, windowSeconds: 10 };
    expect((await l.consume("k", o)).allowed).toBe(true);
    expect((await l.consume("k", o)).allowed).toBe(true);
    expect(await l.consume("k", o)).toEqual({ allowed: false, retryAfterSeconds: 10 });
    t = 10_000;
    expect((await l.consume("k", o)).allowed).toBe(true);
  });
});

describe("hooks", () => {
  it("swallows onEvent errors and email hook failure on sign-up", async () => {
    const s = setup({
      hooks: {
        onEvent: () => {
          throw new Error("boom");
        },
        sendVerificationEmail: () => {
          throw new Error("smtp down");
        },
      },
    });
    const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    expect(r.user.email).toBe("a@b.co");
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("ok");
    expect(await code(s.auth.signIn({ email: "a@b.co", password: "wrong-password" }))).toBe("INVALID_CREDENTIALS");
  });
  it("password validate hook is applied on sign-up", async () => {
    const s = setup({ password: { validate: (p) => (p.includes("password") ? "too common" : null) } });
    expect(await code(signUpOk(s.auth.signUp({ email: "a@b.co", password: "my password 123" })))).toBe("WEAK_PASSWORD");
  });
  it("maps adapter conflicts to EMAIL_TAKEN (race)", async () => {
    const adapter = memoryAdapter();
    const racy = { ...adapter, getUserByEmail: async () => null };
    const auth: Authloom = createAuthloom({ adapter: racy, now: () => new Date() });
    await signUpOk(auth.signUp({ email: "a@b.co", password: PW }));
    expect(await code(signUpOk(auth.signUp({ email: "a@b.co", password: PW })))).toBe("EMAIL_TAKEN");
  });
  it("exposes rbac on the instance", async () => {
    const s = setup();
    await s.auth.rbac.createRole("r", { permissions: ["a:*"] });
    const { user } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.rbac.assignRole(user.id, "r");
    expect(await s.auth.rbac.can(user.id, "a:b")).toBe(true);
  });
  it("hashPassword export is usable", async () => {
    expect((await hashPassword("abcdefgh")).startsWith("$argon2id$")).toBe(true);
  });
});
