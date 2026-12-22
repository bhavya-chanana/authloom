import { describe, expect, it } from "vitest";
import { base32Decode, hotp, totpStep } from "../../src/core/totp.js";
import { code, ok, PW, setup, signUpOk } from "./helpers.js";

const mk = () => setup({ secret: "k".repeat(40), rateLimit: { limiter: false } });
type S = ReturnType<typeof mk>;
const codeFor = (s: S, b32: string) => hotp(base32Decode(b32), totpStep(s.clock.now()));

async function enrolled(s: S, email = "a@b.co") {
  const su = await signUpOk(s.auth.signUp({ email, password: PW }));
  const u = su.user;
  // Enrolling now needs a verified email; mark it only while setting up, to model rows that predate that rule.
  await s.adapter.updateUser(u.id, { emailVerifiedAt: new Date() });
  const enr = await s.auth.mfa.enrollTotp(u.id);
  await s.auth.mfa.confirmTotp(u.id, enr.factorId, codeFor(s, enr.secret), { keepSessionId: su.session.id }); // confirming ends the other sessions
  const { key } = await s.auth.apiKeys.create({ name: "mine", userId: u.id });
  await s.adapter.updateUser(u.id, { emailVerifiedAt: null });
  return { u, key };
}
async function reset(s: S, email: string, pw: string) {
  const n = s.mails.length;
  await s.auth.requestPasswordReset(email);
  await s.auth.resetPassword(s.mails[n]!.token, pw);
}

describe("password reset vs. pre-registered credentials", () => {
  it("scrubs everything an unverified registrant set up", async () => {
    const s = mk();
    const { u, key } = await enrolled(s);
    await s.adapter.createPasskey({
      id: "cred", userId: u.id, tenantId: "default", publicKey: "k", counter: 0, transports: [], deviceType: "singleDevice",
      backedUp: false, name: null, createdAt: new Date(), lastUsedAt: null,
    });
    await s.adapter.createAccount({
      id: "acct-1", userId: u.id, tenantId: "default", provider: "github", providerAccountId: "attacker-gh",
      accessToken: null, refreshToken: null, expiresAt: null, scope: null, createdAt: new Date(),
    });
    expect(await s.adapter.listSessionsByUser(u.id)).toHaveLength(1);

    await reset(s, "a@b.co", "brand new password");

    expect(await s.adapter.listMfaFactors(u.id)).toEqual([]);
    expect(await s.adapter.listRecoveryCodes(u.id)).toEqual([]);
    expect((await s.adapter.getUserById(u.id))!.mfaEnabled).toBe(false);
    expect(await s.adapter.listPasskeysByUser(u.id)).toEqual([]);
    expect(await s.adapter.listAccountsByUser(u.id)).toEqual([]);
    expect(await code(s.auth.apiKeys.verify(key))).toBe("INVALID_API_KEY");
    expect(await s.adapter.listSessionsByUser(u.id)).toEqual([]);
    const r = await ok(s.auth.signIn({ email: "a@b.co", password: "brand new password" }));
    expect(r.session).toBeTruthy();
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("INVALID_CREDENTIALS");
  });

  it("keeps the factors and keys of an already verified user", async () => {
    const s = mk();
    const { u, key } = await enrolled(s);
    await s.auth.verifyEmail(s.mails[0]!.token);
    await reset(s, "a@b.co", "brand new password");
    expect(await s.adapter.listMfaFactors(u.id)).toHaveLength(1);
    expect((await s.adapter.listRecoveryCodes(u.id)).length).toBeGreaterThan(0);
    expect((await s.adapter.getUserById(u.id))!.mfaEnabled).toBe(true);
    expect(await code(s.auth.apiKeys.verify(key))).toBe("ok");
    const r = await s.auth.signIn({ email: "a@b.co", password: "brand new password" });
    expect(r.mfaRequired).toBe(true);
  });

  it("verifyEmail keeps the registrant's own password (documented non-scrub)", async () => {
    const s = mk();
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.verifyEmail(s.mails[0]!.token);
    await ok(s.auth.signIn({ email: "a@b.co", password: PW }));
  });
});
