import { describe, expect, it } from "vitest";
import { sha256Hex } from "../../src/core/crypto.js";
import { base32Decode, hotp, totpStep } from "../../src/core/totp.js";
import { code, DAY, ok, PW, setup, signUpOk } from "./helpers.js";

const mk = (over: Parameters<typeof setup>[0] = {}) => setup({ secret: "k".repeat(40), rateLimit: { limiter: false }, ...over });
type S = ReturnType<typeof mk>;
const totp = (s: S, b32: string) => hotp(base32Decode(b32), totpStep(s.clock.now()));

async function verifiedUser(s: S) {
  const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
  await s.adapter.updateUser(r.user.id, { emailVerifiedAt: s.clock.now() });
  return r;
}

describe("absolute session lifetime (M1)", () => {
  it("a session used every day still ends absoluteTtlSeconds after sign-in", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    for (let d = 0; d < 29; d++) {
      s.clock.advance(DAY);
      const v = await s.auth.validateSession(r.sessionToken);
      expect(v).not.toBeNull();
      expect(v!.session.expiresAt.getTime()).toBeLessThanOrEqual(r.session.createdAt.getTime() + 30 * DAY);
    }
    s.clock.advance(DAY);
    expect(await s.auth.validateSession(r.sessionToken)).toBeNull();
  });
  it("is configurable and caps the first expiry too", async () => {
    const s = mk({ session: { absoluteTtlSeconds: 3600 } });
    const r = await verifiedUser(s);
    expect(r.session.expiresAt.getTime()).toBe(r.session.createdAt.getTime() + 3600_000);
    s.clock.advance(3600_000);
    expect(await s.auth.validateSession(r.sessionToken)).toBeNull();
  });
  it("a 0.8.0 session whose expiry was extended past the cap is refused", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    s.clock.advance(31 * DAY);
    await s.adapter.updateSession(r.session.id, { expiresAt: new Date(s.clock.now().getTime() + 10 * DAY) });
    expect(await s.auth.validateSession(r.sessionToken)).toBeNull();
  });
});

describe("absolute lifetime settings", () => {
  it.each([Number.NaN, 0, -1, Number.POSITIVE_INFINITY, "3600" as unknown as number])("refuses %s at startup", (absoluteTtlSeconds) => {
    expect(() => mk({ session: { absoluteTtlSeconds } })).toThrow(/session\.absoluteTtlSeconds/);
    expect(() => mk({ refreshToken: { absoluteTtlSeconds } })).toThrow(/refreshToken\.absoluteTtlSeconds/);
  });
  it("a sliding session is extended, but never past its absolute end", async () => {
    const s = mk({ session: { ttlSeconds: (7 * DAY) / 1000 } });
    const r = await verifiedUser(s);
    const end = r.session.createdAt.getTime() + 30 * DAY;
    let last = 0;
    for (let d = 5; d < 30; d += 5) {
      s.clock.advance(5 * DAY);
      last = (await s.auth.validateSession(r.sessionToken))!.session.expiresAt.getTime();
      expect(last).toBe(Math.min(s.clock.now().getTime() + 7 * DAY, end));
    }
    expect(last).toBe(end);
  });
  it("a 0.8.0 session extended past the cap reports its real end", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    s.clock.advance(20 * DAY);
    await s.adapter.updateSession(r.session.id, { expiresAt: new Date(s.clock.now().getTime() + 30 * DAY), lastUsedAt: s.clock.now() });
    expect((await s.auth.validateSession(r.sessionToken))!.session.expiresAt.getTime()).toBe(r.session.createdAt.getTime() + 30 * DAY);
  });
  it("lastUsedAt keeps moving once the session is at its absolute end", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    for (let d = 0; d < 20; d++) {
      s.clock.advance(1.1 * DAY);
      expect((await s.auth.validateSession(r.sessionToken))!.extended).toBe(false);
    }
    const [row] = await s.adapter.listSessionsByUser(r.user.id);
    expect(row!.lastUsedAt.getTime()).toBe(s.clock.now().getTime());
    expect(row!.expiresAt.getTime()).toBe(r.session.expiresAt.getTime());
  });
});

describe("absolute refresh-family lifetime (M1)", () => {
  it.each([{ ttlSeconds: (90 * DAY) / 1000 }, { ttlSeconds: (7 * DAY) / 1000, absoluteTtlSeconds: (90 * DAY) / 1000 }])("a session that may outlive 30 days still gets working refresh tokens (%o)", async (session) => {
    const s = mk({ session });
    const r = await verifiedUser(s);
    for (let d = 0; d < 36; d += 3) {
      s.clock.advance(3 * DAY);
      expect(await s.auth.validateSession(r.sessionToken)).not.toBeNull();
    }
    const t = await s.auth.issueTokens(r.user.id, undefined, { authTime: r.session.createdAt, sessionId: r.session.id });
    expect(t.refreshTokenExpiresAt.getTime()).toBeGreaterThan(s.clock.now().getTime());
    expect(await code(s.auth.refresh(t.refreshToken))).toBe("ok");
  });
  it("asks for a new sign-in instead of issuing an expired refresh token", async () => {
    const s = mk({ refreshToken: { absoluteTtlSeconds: 3600 } });
    const r = await verifiedUser(s);
    s.clock.advance(3600_000);
    expect(await code(s.auth.issueTokens(r.user.id, undefined, { authTime: r.session.createdAt }))).toBe("LOGIN_REQUIRED");
    expect(await code(s.auth.issueTokens(r.user.id))).toBe("ok");
  });
  it("a family rotated every day ends absoluteTtlSeconds after it started", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    let t = await s.auth.issueTokens(r.user.id);
    for (let d = 0; d < 29; d++) {
      s.clock.advance(DAY);
      t = await s.auth.refresh(t.refreshToken);
      expect(t.refreshTokenExpiresAt.getTime()).toBeLessThanOrEqual(r.session.createdAt.getTime() + 30 * DAY);
    }
    s.clock.advance(DAY);
    expect(await code(s.auth.refresh(t.refreshToken))).toBe("TOKEN_EXPIRED");
  });
  it("starts from authTime when given", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    s.clock.advance(20 * DAY);
    const t = await s.auth.issueTokens(r.user.id, undefined, { authTime: r.session.createdAt });
    expect(t.refreshTokenExpiresAt.getTime()).toBe(r.session.createdAt.getTime() + 30 * DAY);
  });
  it("a 0.8.0 row without authTime is capped from its own createdAt, and the cap carries through rotation", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    const raw = "legacy-refresh-token";
    const t0 = s.clock.now();
    await s.adapter.createRefreshToken({
      id: "legacy1", userId: r.user.id, tenantId: "default", clientId: null, scope: null, amr: ["pwd"], authTime: null, familyCreatedAt: null, sessionId: null,
      familyId: "fam1", tokenHash: sha256Hex(raw), parentId: null, expiresAt: new Date(t0.getTime() + 30 * DAY), usedAt: null, revokedAt: null, createdAt: t0,
    });
    s.clock.advance(20 * DAY);
    const t1 = await s.auth.refresh(raw);
    expect(t1.refreshTokenExpiresAt.getTime()).toBe(t0.getTime() + 30 * DAY);
    s.clock.advance(10 * DAY);
    expect(await code(s.auth.refresh(t1.refreshToken))).toBe("TOKEN_EXPIRED");
  });
});

describe("refresh tokens and the session that minted them (L2)", () => {
  it("signOut revokes refresh families bound to that session, rotated or not, and only those", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    const bound = await s.auth.issueTokens(r.user.id, undefined, { sessionId: r.session.id });
    const rotated = await s.auth.refresh((await s.auth.issueTokens(r.user.id, undefined, { sessionId: r.session.id })).refreshToken);
    const unbound = await s.auth.issueTokens(r.user.id);
    await s.auth.signOut(r.sessionToken);
    expect(await code(s.auth.refresh(bound.refreshToken))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.refresh(rotated.refreshToken))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.refresh(unbound.refreshToken))).toBe("ok");
  });
  it("a sign-out that lands while tokens are being issued still wins", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    const create = s.adapter.createRefreshToken.bind(s.adapter);
    let raw: string | undefined;
    s.adapter.createRefreshToken = async (t) => {
      if (!raw) await s.auth.signOut(r.sessionToken);
      raw = t.id;
      return create(t);
    };
    const revoked: string[] = [];
    const revoke = s.adapter.revokeRefreshTokenFamily.bind(s.adapter);
    s.adapter.revokeRefreshTokenFamily = async (f, at) => (revoked.push(f), revoke(f, at));
    expect(await code(s.auth.issueTokens(r.user.id, undefined, { sessionId: r.session.id }))).toBe("INVALID_TOKEN");
    expect(revoked).toHaveLength(1);
  });
  it("issueTokens refuses the id of a session that has expired", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    s.clock.advance(31 * DAY);
    expect(await code(s.auth.issueTokens(r.user.id, undefined, { sessionId: r.session.id }))).toBe("INVALID_TOKEN");
  });
  it("refresh fails for a disabled user", async () => {
    const s = mk();
    const r = await verifiedUser(s);
    const t = await s.auth.issueTokens(r.user.id);
    await s.auth.disableUser(r.user.id);
    expect(await code(s.auth.refresh(t.refreshToken))).not.toBe("ok");
  });
});

describe("factor changes cut off other sessions and tokens (L5)", () => {
  async function twoSessions(s: S) {
    const a = await verifiedUser(s);
    const b = await ok(s.auth.signIn({ email: "a@b.co", password: PW }));
    const t = await s.auth.issueTokens(a.user.id);
    return { a, b, t };
  }
  const alive = async (s: S, token: string) => (await s.auth.validateSession(token)) !== null;

  it("confirming TOTP keeps the current session and ends the others", async () => {
    const s = mk();
    const { a, b, t } = await twoSessions(s);
    const enr = await s.auth.mfa.enrollTotp(a.user.id);
    await s.auth.mfa.confirmTotp(a.user.id, enr.factorId, totp(s, enr.secret), { keepSessionId: a.session.id });
    expect([await alive(s, a.sessionToken), await alive(s, b.sessionToken)]).toEqual([true, false]);
    expect(await code(s.auth.refresh(t.refreshToken))).toBe("INVALID_TOKEN");
  });
  it("removing a confirmed TOTP factor ends the other sessions", async () => {
    const s = mk();
    const { a } = await twoSessions(s);
    const enr = await s.auth.mfa.enrollTotp(a.user.id);
    await s.auth.mfa.confirmTotp(a.user.id, enr.factorId, totp(s, enr.secret), { keepSessionId: a.session.id });
    const b = await s.auth.createSession(a.user.id);
    const t = await s.auth.issueTokens(a.user.id);
    await s.auth.mfa.removeFactor(a.user.id, enr.factorId, { keepSessionId: a.session.id });
    expect([await alive(s, a.sessionToken), await alive(s, b.sessionToken)]).toEqual([true, false]);
    expect(await code(s.auth.refresh(t.refreshToken))).toBe("INVALID_TOKEN");
  });
  it.each(["change", "everywhere"])("a pending reset link dies with the other credentials (%s)", async (how) => {
    const s = mk();
    const a = await verifiedUser(s);
    await s.auth.requestPasswordReset("a@b.co");
    const link = s.mails.at(-1)!.token;
    if (how === "change") await s.auth.changePassword(a.user.id, PW, "another long password 1");
    else await s.auth.signOutEverywhere(a.user.id);
    expect(await code(s.auth.resetPassword(link, "a third long password 1"))).toBe("INVALID_TOKEN");
  });
  /** Runs `during` once, right before the next session row is written. */
  const beforeNextSession = (s: S, during: () => Promise<unknown>) => {
    const create = s.adapter.createSession.bind(s.adapter);
    s.adapter.createSession = async (row) => {
      s.adapter.createSession = create;
      await during();
      return create(row);
    };
  };
  it("a password sign-in in flight while MFA is turned on gets the challenge, not a session", async () => {
    const s = mk();
    const a = await verifiedUser(s);
    const enr = await s.auth.mfa.enrollTotp(a.user.id);
    beforeNextSession(s, () => s.auth.mfa.confirmTotp(a.user.id, enr.factorId, totp(s, enr.secret), { keepSessionId: a.session.id }));
    expect((await s.auth.signIn({ email: "a@b.co", password: PW })).mfaRequired).toBe(true);
    expect((await s.adapter.listSessionsByUser(a.user.id)).map((x) => x.id)).toEqual([a.session.id]);
  });
  it("an MFA sign-in in flight during a password reset does not survive it", async () => {
    const s = mk();
    const a = await verifiedUser(s);
    const enr = await s.auth.mfa.enrollTotp(a.user.id);
    await s.auth.mfa.confirmTotp(a.user.id, enr.factorId, totp(s, enr.secret));
    s.clock.advance(31_000);
    const ch = await s.auth.signIn({ email: "a@b.co", password: PW });
    if (!ch.mfaRequired) throw new Error("expected challenge");
    await s.auth.requestPasswordReset("a@b.co");
    beforeNextSession(s, () => s.auth.resetPassword(s.mails.at(-1)!.token, "another long password 1"));
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: totp(s, enr.secret) }))).toBe("INVALID_TOKEN");
    expect(await s.adapter.listSessionsByUser(a.user.id)).toEqual([]);
  });
  it("revokeAllCredentials (password reset) also deletes pending MFA and magic-link tokens", async () => {
    const s = mk({ magicLink: {} });
    const a = await verifiedUser(s);
    const enr = await s.auth.mfa.enrollTotp(a.user.id);
    await s.auth.mfa.confirmTotp(a.user.id, enr.factorId, totp(s, enr.secret));
    s.clock.advance(31_000);
    const ch = await s.auth.signIn({ email: "a@b.co", password: PW });
    if (!ch.mfaRequired) throw new Error("expected challenge");
    await s.auth.magicLinks.request("a@b.co");
    await s.auth.requestPasswordReset("a@b.co");
    await s.auth.resetPassword(s.mails.at(-1)!.token, "another long password 1");
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: totp(s, enr.secret) }))).not.toBe("ok");
    expect(await code(s.auth.magicLinks.verify(s.magic.at(-1)!.token))).not.toBe("ok");
  });
});
