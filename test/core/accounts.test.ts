import { describe, expect, it, vi } from "vitest";
import { memoryRateLimiter } from "../../src/core/rate-limit.js";
import { code, PW, setup, signUpOk } from "./helpers.js";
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
  it("per-email lock needs the attacker's IP; failures are capped per email across IPs", async () => {
    const s = setup();
    await s.auth.signUp({ email: "v@b.co", password: PW });
    for (let i = 0; i < 10; i++) await code(s.auth.signIn({ email: "v@b.co", password: "wrong-password-1" }, { ip: "6.6.6.6" }));
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "6.6.6.6" }))).toBe("RATE_LIMITED");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "1.1.1.1" }))).toBe("ok");
  });

  it("signInFailure caps wrong guesses per email across addresses, and successes do not count", async () => {
    const s = setup({ rateLimit: { limits: { signInFailure: { limit: 3, windowSeconds: 3600 } } } });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    for (let i = 0; i < 3; i++) await s.auth.signIn({ email: "v@b.co", password: PW }, { ip: `9.9.9.${i}` });
    for (let i = 0; i < 3; i++) expect(await code(s.auth.signIn({ email: "v@b.co", password: "wrong-password-1" }, { ip: `8.8.8.${i}` }))).toBe("INVALID_CREDENTIALS");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7" }))).toBe("RATE_LIMITED");
  });
});

describe("a limiter without peek", () => {
  it("still caps sign-in per email across addresses, with or without the CAPTCHA hook", async () => {
    for (const hooks of [{}, { verifyCaptcha: () => true }]) {
      const { consume } = memoryRateLimiter();
      const s = setup({ hooks, rateLimit: { limiter: { consume } } });
      await s.auth.signUp({ email: "v@b.co", password: PW });
      for (let i = 0; i < 10; i++) await code(s.auth.signIn({ email: "v@b.co", password: "wrong-password-1" }, { ip: `8.8.8.${i}` }));
      expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7" }))).toBe("RATE_LIMITED");
    }
  });
});

describe("sign-in CAPTCHA step-up", () => {
  const capSetup = (verifyCaptcha: (a: { token: string; ip: string | null }) => boolean | Promise<boolean> = (a) => a.token === "good", extra: object = {}) => {
    return setup({ hooks: { verifyCaptcha: (a) => verifyCaptcha(a) }, ...extra });
  };
  const fails = async (s: ReturnType<typeof setup>, email: string, n: number) => {
    for (let i = 0; i < n; i++) expect(await code(s.auth.signIn({ email, password: "wrong-password-1" }, { ip: `8.8.8.${i}` }))).toBe("INVALID_CREDENTIALS");
  };

  it("after captchaAfter failures requires a token before the password is checked", async () => {
    const s = capSetup();
    await s.auth.signUp({ email: "v@b.co", password: PW });
    await fails(s, "v@b.co", 5);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7" }))).toBe("CAPTCHA_REQUIRED");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "bad" }))).toBe("CAPTCHA_REQUIRED");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: "wrong-password-1" }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("INVALID_CREDENTIALS");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("ok");
  });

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

  it("the owner is never hard-blocked by many failures from many IPs", async () => {
    const s = capSetup();
    await s.auth.signUp({ email: "v@b.co", password: PW });
    for (let i = 0; i < 110; i++) await code(s.auth.signIn({ email: "v@b.co", password: "wrong-password-1" }, { ip: `10.0.${i}.1`, captchaToken: "good" }));
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("ok");
  });

  it("an unknown email behaves the same as a real one", async () => {
    const s = capSetup();
    await fails(s, "nobody@b.co", 5);
    expect(await code(s.auth.signIn({ email: "nobody@b.co", password: PW }, { ip: "7.7.7.7" }))).toBe("CAPTCHA_REQUIRED");
    expect(await code(s.auth.signIn({ email: "nobody@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("INVALID_CREDENTIALS");
  });

  it("a failure limit below captchaAfter still triggers CAPTCHA (no unlimited guessing)", async () => {
    const s = capSetup(undefined, { rateLimit: { limits: { signInFailure: { limit: 3, windowSeconds: 3600 } } } });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    await fails(s, "v@b.co", 3);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7" }))).toBe("CAPTCHA_REQUIRED");
  });

  it("without the hook the hard per-email cap still applies", async () => {
    const s = setup({ rateLimit: { limits: { signInFailure: { limit: 3, windowSeconds: 3600 } } } });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    await fails(s, "v@b.co", 3);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("RATE_LIMITED");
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
