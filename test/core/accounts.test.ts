import { describe, expect, it, vi } from "vitest";
import { sha256Hex } from "../../src/core/crypto.js";
import type { RefreshToken } from "../../src/index.js";
import { code, DAY, PW, setup, signUpOk } from "./helpers.js";
import { SoftAuthenticator, userHandleFor } from "./webauthn-fixtures.js";

const RP = { rpId: "example.com", rpName: "Example", origins: ["https://app.example.com"] };
const VERIFY = { emailVerification: { requireVerifiedEmail: true } };

describe("unverified email cannot enrol factors or keys", () => {
  it("rejects passkey registration and API-key creation with EMAIL_NOT_VERIFIED, allows both once verified", async () => {
    const s = setup({ webauthn: RP });
    const { user } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    expect(await code(s.auth.passkeys.startRegistration(user.id))).toBe("EMAIL_NOT_VERIFIED");
    // A challenge from before the address was unverified (or a stale one) cannot finish either.
    const dev = new SoftAuthenticator();
    await s.adapter.updateUser(user.id, { emailVerifiedAt: new Date() });
    const reg = await s.auth.passkeys.startRegistration(user.id);
    await s.adapter.updateUser(user.id, { emailVerifiedAt: null });
    expect(await code(s.auth.passkeys.finishRegistration(user.id, reg.challengeId, dev.register(reg.options) as never))).toBe("EMAIL_NOT_VERIFIED");
    expect(await code(s.auth.apiKeys.create({ name: "k", userId: user.id }))).toBe("EMAIL_NOT_VERIFIED");
    expect(await code(s.auth.apiKeys.create({ name: "service" }))).toBe("ok"); // no owner, nothing to hijack
    await s.auth.verifyEmail(s.mails.find((m) => m.kind === "verify")!.token);
    expect(await code(s.auth.passkeys.startRegistration(user.id))).toBe("ok");
    expect(await code(s.auth.apiKeys.create({ name: "k", userId: user.id }))).toBe("ok");
  });

  it("verifyEmail ends sessions and refresh tokens made before it", async () => {
    const s = setup();
    const { user, sessionToken } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const tokens = await s.auth.issueTokens(user.id);
    await s.auth.verifyEmail(s.mails.find((m) => m.kind === "verify")!.token);
    expect(await s.auth.validateSession(sessionToken)).toBeNull();
    expect(await code(s.auth.refresh(tokens.refreshToken))).toBe("INVALID_TOKEN");
    const again = await s.auth.signIn({ email: "a@b.co", password: PW });
    if (again.mfaRequired) throw new Error("unexpected");
    expect(await s.auth.validateSession(again.sessionToken)).not.toBeNull();
  });
});

describe("verifyEmail keeps the session that opened the link", () => {
  it("keeps the verifying session and ends the others", async () => {
    const s = setup();
    const { user, sessionToken } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const other = await s.auth.createSession(user.id);
    const mine = await s.auth.validateSession(sessionToken);
    await s.auth.verifyEmail(s.mails.find((m) => m.kind === "verify")!.token, { keepSessionId: mine!.session.id });
    expect(await s.auth.validateSession(sessionToken)).not.toBeNull();
    expect(await s.auth.validateSession(other.sessionToken)).toBeNull();
  });

  it("a session of another user keeps nothing", async () => {
    const s = setup();
    const { sessionToken } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const { sessionToken: stranger } = await signUpOk(s.auth.signUp({ email: "x@b.co", password: PW }));
    const theirs = await s.auth.validateSession(stranger);
    await s.auth.verifyEmail(s.mails.find((m) => m.kind === "verify" && m.email === "a@b.co")!.token, { keepSessionId: theirs!.session.id });
    expect(await s.auth.validateSession(sessionToken)).toBeNull();
    expect(await s.auth.validateSession(stranger)).not.toBeNull();
  });
});

describe("verifyEmail keeps the app whose refresh token came with the link", () => {
  async function signedUp(over: Parameters<typeof setup>[0] = {}) {
    const s = setup(over);
    const { user, session, sessionToken } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    return { s, user, session, sessionToken, link: s.mails.find((m) => m.kind === "verify")!.token };
  }

  it("keeps that family and its access tokens, and ends every other family and session", async () => {
    const { s, user, sessionToken, link } = await signedUp();
    const first = await s.auth.issueTokens(user.id);
    const app = await s.auth.refresh(first.refreshToken); // the app's current token is usually not the first of its family
    const other = await s.auth.issueTokens(user.id);
    await s.auth.verifyEmail(link, { keepRefreshToken: app.refreshToken });
    expect(await code(s.auth.verifyAccessToken(app.accessToken))).toBe("ok");
    expect(await code(s.auth.verifyAccessToken(other.accessToken))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.refresh(other.refreshToken))).toBe("INVALID_TOKEN");
    expect(await s.auth.validateSession(sessionToken)).toBeNull();
    const child = await s.auth.refresh(app.refreshToken);
    const grandchild = await s.auth.refresh(child.refreshToken);
    expect(await code(s.auth.verifyAccessToken(grandchild.accessToken))).toBe("ok");
    expect(await code(s.auth.refresh(app.refreshToken))).toBe("TOKEN_REUSED"); // reuse detection still covers the kept family
    expect(await code(s.auth.refresh(grandchild.refreshToken))).toBe("INVALID_TOKEN");
  });

  it("keeps a session and a refresh token together", async () => {
    const { s, user, session, sessionToken, link } = await signedUp();
    const app = await s.auth.issueTokens(user.id);
    const ofSession = await s.auth.issueTokens(user.id, undefined, { sessionId: session.id });
    const otherSession = await s.auth.createSession(user.id);
    await s.auth.verifyEmail(link, { keepSessionId: session.id, keepRefreshToken: app.refreshToken });
    expect(await s.auth.validateSession(sessionToken)).not.toBeNull();
    expect(await code(s.auth.refresh(app.refreshToken))).toBe("ok");
    expect(await s.auth.validateSession(otherSession.sessionToken)).toBeNull();
    expect(await code(s.auth.refresh(ofSession.refreshToken))).toBe("INVALID_TOKEN");
  });

  it.each([["without the owner's own token", false], ["with the owner's own token", true]])("a pre-registrant's refresh token is dead %s", async (_n, withToken) => {
    const { s, user, sessionToken, link } = await signedUp(); // somebody else registered the address
    const theirs = await s.auth.issueTokens(user.id);
    const owners = await s.auth.issueTokens(user.id);
    await s.auth.verifyEmail(link, withToken ? { keepRefreshToken: owners.refreshToken } : {});
    expect(await code(s.auth.refresh(theirs.refreshToken))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.verifyAccessToken(theirs.accessToken))).toBe("INVALID_TOKEN");
    expect(await s.auth.validateSession(sessionToken)).toBeNull();
    expect(await code(s.auth.refresh(owners.refreshToken))).toBe(withToken ? "ok" : "INVALID_TOKEN");
  });

  const t0 = Date.UTC(2026, 0, 1);
  const before = (days: number) => new Date(t0 - days * DAY);
  // One field of an otherwise good row at a time, so each check is tested alone. The first case proves the row itself is good.
  const rows: [string, Partial<RefreshToken>, boolean][] = [
    ["a live first-party token", {}, true],
    ["another user's", { userId: "someone-else" }, false],
    ["another tenant's", { tenantId: "acme" }, false],
    ["an OAuth client's", { clientId: "client-1" }, false],
    ["revoked", { revokedAt: before(1) }, false],
    ["already used", { usedAt: before(1) }, false],
    ["past its sliding end", { expiresAt: new Date(t0) }, false],
    ["past its absolute end, counted from the sign-in", { authTime: before(30) }, false],
    ["past its absolute end, counted from the family", { familyCreatedAt: before(30) }, false],
    ["past its absolute end, a 0.8.0 row", { familyCreatedAt: null, createdAt: before(30) }, false],
  ];
  it.each(rows)("%s", async (_n, patch, kept) => {
    const { s, user, link } = await signedUp();
    const mine = await s.auth.issueTokens(user.id);
    const good = (await s.adapter.getRefreshTokenByHash(sha256Hex(mine.refreshToken)))!;
    await s.adapter.createRefreshToken({ ...good, id: "r", familyId: "fam", tokenHash: sha256Hex("presented"), ...patch });
    // A live sibling of this user in the same family shows whether the family was kept.
    await s.adapter.createRefreshToken({ ...good, id: "sibling", familyId: "fam", tokenHash: sha256Hex("sibling") });
    const verified = await s.auth.verifyEmail(link, { keepRefreshToken: "presented" });
    expect(verified).toEqual(await s.auth.getUser(user.id)); // the plain answer: nothing about the token
    expect(verified.emailVerifiedAt).not.toBeNull();
    expect(await code(s.auth.refresh("sibling"))).toBe(kept ? "ok" : "INVALID_TOKEN");
    expect(await code(s.auth.refresh(mine.refreshToken))).toBe("INVALID_TOKEN");
  });

  it.each([["unknown", "nope"], ["empty", ""], ["a number", 7], ["an object", { $ne: null }], ["null", null]])("%s: verifies and keeps nothing", async (_n, keepRefreshToken) => {
    const { s, user, link } = await signedUp();
    const mine = await s.auth.issueTokens(user.id);
    expect((await s.auth.verifyEmail(link, { keepRefreshToken: keepRefreshToken as string })).emailVerifiedAt).not.toBeNull();
    expect(await code(s.auth.refresh(mine.refreshToken))).toBe("INVALID_TOKEN");
  });

  it("a rotated token keeps nothing, also inside the reuse interval", async () => {
    const { s, user, link } = await signedUp({ refreshToken: { reuseIntervalSeconds: 60 } });
    const old = await s.auth.issueTokens(user.id);
    const current = await s.auth.refresh(old.refreshToken);
    await s.auth.verifyEmail(link, { keepRefreshToken: old.refreshToken });
    expect(await code(s.auth.refresh(current.refreshToken))).toBe("INVALID_TOKEN");
  });
});

describe("changePassword is throttled", () => {
  it("blocks guessing the current password, even when the right one comes after the limit", async () => {
    const s = setup();
    const { user } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    for (let i = 0; i < 10; i++) expect(await code(s.auth.changePassword(user.id, "wrong-password-1", "another long password"))).toBe("INVALID_CREDENTIALS");
    expect(await code(s.auth.changePassword(user.id, PW, "another long password"))).toBe("RATE_LIMITED");
  });
});

describe("sign-up does not reveal registered addresses when verification is required", () => {
  it("answers the same for new and existing emails, without a session", async () => {
    const s = setup(VERIFY);
    const a = await s.auth.signUp({ email: "a@b.co", password: PW });
    const b = await s.auth.signUp({ email: "a@b.co", password: PW });
    expect(a).toEqual({ verificationRequired: true });
    expect(b).toEqual(a);
    expect(s.mails.filter((m) => m.kind === "verify")).toHaveLength(1);
  });
});

describe("mail hooks do not make existing accounts distinguishable", () => {
  it("password reset and magic link resolve while the hook hangs or throws", async () => {
    const hang = () => new Promise<void>(() => undefined);
    const s = setup({ magicLink: {}, hooks: { sendPasswordResetEmail: hang, sendMagicLink: hang } });
    await s.auth.signUp({ email: "a@b.co", password: PW });
    await expect(Promise.race([s.auth.requestPasswordReset("a@b.co"), new Promise((_, r) => setTimeout(() => r(new Error("hung")), 1000))])).resolves.toBeUndefined();
    await expect(Promise.race([s.auth.magicLinks.request("a@b.co"), new Promise((_, r) => setTimeout(() => r(new Error("hung")), 1000))])).resolves.toBeUndefined();
    const warn = vi.spyOn(console, "warn").mockImplementation(() => undefined);
    const boom = () => Promise.reject(new Error("smtp down"));
    const t = setup({ magicLink: {}, hooks: { sendPasswordResetEmail: boom, sendMagicLink: boom } });
    await t.auth.signUp({ email: "a@b.co", password: PW });
    expect(await code(t.auth.requestPasswordReset("a@b.co"))).toBe("ok");
    expect(await code(t.auth.magicLinks.request("a@b.co"))).toBe("ok");
    await new Promise((r) => setTimeout(r, 10));
    expect(warn).toHaveBeenCalled();
    warn.mockRestore();
  });

  it("sign-up resolves while the verification hook hangs", async () => {
    const s = setup({ hooks: { sendVerificationEmail: () => new Promise<void>(() => undefined) } });
    await expect(Promise.race([s.auth.signUp({ email: "a@b.co", password: PW }), new Promise((_, r) => setTimeout(() => r(new Error("hung")), 1000))])).resolves.toMatchObject({ user: { email: "a@b.co" } });
  });

  it("passkey options never list credential ids", async () => {
    const s = setup({ webauthn: RP });
    const { user } = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.verifyEmail(s.mails.find((m) => m.kind === "verify")!.token);
    const dev = new SoftAuthenticator();
    const reg = await s.auth.passkeys.startRegistration(user.id);
    await s.auth.passkeys.finishRegistration(user.id, reg.challengeId, dev.register(reg.options) as never);
    const known = await s.auth.passkeys.startAuthentication({ email: "a@b.co" });
    const unknown = await s.auth.passkeys.startAuthentication({ email: "nobody@b.co" });
    expect((known.options as { allowCredentials?: unknown }).allowCredentials).toBeUndefined();
    expect((unknown.options as { allowCredentials?: unknown }).allowCredentials).toBeUndefined();
    void userHandleFor;
  });
});

describe("sign-in throttles cannot lock a victim out", () => {
  it("per-email rate limit needs the attacker's IP", async () => {
    const s = setup({ hooks: { verifyCaptcha: (a: { token: string }) => a.token === "good" }, signIn: { onMaxAttempts: "none" } });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    for (let i = 0; i < 10; i++) await code(s.auth.signIn({ email: "v@b.co", password: "wrong-password-1" }, { ip: "6.6.6.6" }));
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "6.6.6.6" }))).toBe("RATE_LIMITED");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "1.1.1.1", captchaToken: "good" }))).toBe("ok");
  });
});

describe("sign-in CAPTCHA hook", () => {
  const capSetup = (verifyCaptcha: (a: { token: string; ip: string | null }) => boolean | Promise<boolean> = (a) => a.token === "good") =>
    setup({ hooks: { verifyCaptcha: (a) => verifyCaptcha(a) } });
  const fails = async (s: ReturnType<typeof setup>, email: string, n: number) => {
    for (let i = 0; i < n; i++) expect(await code(s.auth.signIn({ email, password: "wrong-password-1" }, { ip: `8.8.8.${i}` }))).toBe("INVALID_CREDENTIALS");
  };

  it("a throwing hook counts as invalid and the token is not logged", async () => {
    const warn = vi.spyOn(console, "warn").mockImplementation(() => {});
    const s = capSetup(() => {
      throw new TypeError("boom");
    });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    await fails(s, "v@b.co", 5);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { captchaToken: "secret-token" }))).toBe("CAPTCHA_REQUIRED");
    expect(JSON.stringify(warn.mock.calls)).not.toContain("secret-token");
    warn.mockRestore();
  });

  it("an unknown email behaves the same as a real one", async () => {
    const s = capSetup();
    await fails(s, "nobody@b.co", 5);
    expect(await code(s.auth.signIn({ email: "nobody@b.co", password: PW }, { ip: "7.7.7.7" }))).toBe("CAPTCHA_REQUIRED");
    expect(await code(s.auth.signIn({ email: "nobody@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("INVALID_CREDENTIALS");
  });
});

describe("verification is enforced on every sign-in path", () => {
  it("completeSignIn (passkey path) refuses an unverified user when verification is required", async () => {
    const s = setup(VERIFY);
    await s.auth.signUp({ email: "a@b.co", password: PW });
    const u = (await s.auth.getUserByEmail("a@b.co"))!;
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("EMAIL_NOT_VERIFIED");
    const { getInternals } = await import("../../src/core/context.js");
    expect(await code(getInternals(s.auth).completeSignIn("default", u.id, ["hwk"]))).toBe("EMAIL_NOT_VERIFIED");
  });

  it("a domain-policy tenant treats unverified addresses as unproven", async () => {
    const s = setup();
    await s.auth.tenants.create({ id: "acme", name: "Acme" });
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "domain", allowedDomains: ["acme.com"] });
    const acme = s.auth.tenant("acme");
    const r = await acme.signUp({ email: "nobody@acme.com", password: PW });
    expect(r).toEqual({ verificationRequired: true });
    expect(await code(acme.signIn({ email: "nobody@acme.com", password: PW }))).toBe("EMAIL_NOT_VERIFIED");
    await acme.verifyEmail(s.mails.find((m) => m.kind === "verify")!.token);
    expect(await code(acme.signIn({ email: "nobody@acme.com", password: PW }))).toBe("ok");
  });
});

describe("password reset policy before consume", () => {
  it("a rejected password (email in it) does not burn the link", async () => {
    const s = setup();
    await s.auth.signUp({ email: "alice.smith@b.co", password: PW });
    await s.auth.requestPasswordReset("alice.smith@b.co");
    const token = s.mails.find((m) => m.kind === "reset")!.token;
    expect(await code(s.auth.resetPassword(token, "alice.smith-is-great"))).toBe("WEAK_PASSWORD");
    expect(await code(s.auth.resetPassword(token, "brand new password"))).toBe("ok");
    expect(await code(s.auth.resetPassword(token, "another password!"))).toBe("INVALID_TOKEN");
  });
});

describe("unauthenticated verification resend", () => {
  it("answers the same for unknown, verified and unverified emails; sends only for the unverified; rate limited", async () => {
    const s = setup({ rateLimit: { limits: { emailVerification: { limit: 4, windowSeconds: 60 } } } });
    await s.auth.signUp({ email: "un@b.co", password: PW });
    await s.auth.signUp({ email: "ok@b.co", password: PW });
    await s.adapter.updateUser((await s.adapter.getUserByEmail("default", "ok@b.co"))!.id, { emailVerifiedAt: new Date() });
    s.mails.length = 0;
    for (const e of ["nobody@b.co", "ok@b.co", "un@b.co"]) expect(await s.auth.requestEmailVerificationByEmail(e, { ip: "1.1.1.1" })).toBeUndefined();
    await new Promise((r) => setTimeout(r, 0));
    expect(s.mails.map((m) => m.email)).toEqual(["un@b.co"]);
    await s.auth.requestEmailVerificationByEmail("x@b.co", { ip: "1.1.1.1" });
    expect(await code(s.auth.requestEmailVerificationByEmail("y@b.co", { ip: "1.1.1.1" }))).toBe("RATE_LIMITED"); // per IP
    for (const ip of ["2.2.2.2", "3.3.3.3", "4.4.4.4"]) await s.auth.requestEmailVerificationByEmail("un@b.co", { ip });
    expect(await code(s.auth.requestEmailVerificationByEmail("un@b.co", { ip: "5.5.5.5" }))).toBe("RATE_LIMITED"); // per email
  });
});
