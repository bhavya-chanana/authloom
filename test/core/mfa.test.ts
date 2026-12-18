import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { base32Decode, hotp, totpStep } from "../../src/core/totp.js";
import { code, ok, PW, setup, signUpOk } from "./helpers.js";
import type { MfaChallenge } from "../../src/index.js";

const SECRET = "k".repeat(40);
const mk = (over = {}) => setup({ secret: SECRET, rateLimit: { limiter: false }, ...over });

type S = ReturnType<typeof mk>;
const codeFor = (s: S, b32: string, delta = 0) => hotp(base32Decode(b32), totpStep(s.clock.now()) + delta);

const verified = (s: S, id: string) => s.adapter.updateUser(id, { emailVerifiedAt: s.clock.now() });

async function enabledUser(s: S) {
  const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
  await verified(s, u.id);
  const enr = await s.auth.mfa.enrollTotp(u.id);
  const { recoveryCodes } = await s.auth.mfa.confirmTotp(u.id, enr.factorId, codeFor(s, enr.secret));
  s.clock.advance(31_000); // move past the step used to confirm
  return { u, enr, recoveryCodes };
}
const challenge = async (s: S): Promise<MfaChallenge> => {
  const r = await s.auth.signIn({ email: "a@b.co", password: PW });
  if (!r.mfaRequired) throw new Error("expected challenge");
  return r;
};

describe("mfa", () => {
  it("unverified email cannot enroll TOTP", async () => {
    const s = mk();
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    expect(await code(s.auth.mfa.enrollTotp(u.id))).toBe("EMAIL_NOT_VERIFIED");
    await verified(s, u.id);
    expect(await code(s.auth.mfa.enrollTotp(u.id))).toBe("ok");
  });
  it("recovery codes carry >= 112 bits and legacy 10-char codes still verify once", async () => {
    expect(24 * Math.log2(31)).toBeGreaterThanOrEqual(112);
    const s = mk();
    const { u } = await enabledUser(s);
    const legacy = "abcde-fghjk";
    await s.adapter.replaceRecoveryCodes(u.id, [
      { id: "legacy1", userId: u.id, codeHash: createHash("sha256").update("abcdefghjk").digest("hex"), usedAt: null, createdAt: s.clock.now() },
    ]);
    const ch = await challenge(s);
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { recoveryCode: legacy }))).toBe("ok");
    const ch2 = await challenge(s);
    expect(await code(s.auth.mfa.verifySignIn(ch2.mfaToken, { recoveryCode: legacy }))).toBe("INVALID_MFA_CODE");
  });
  it("enrolls, rejects a wrong code, confirms and issues 10 recovery codes", async () => {
    const s = mk();
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    await s.adapter.updateUser(u.id, { emailVerifiedAt: new Date() });
    const enr = await s.auth.mfa.enrollTotp(u.id, { label: "phone" });
    expect(enr.otpauthUrl).toContain("otpauth://totp/Authloom:a%40b.co");
    expect(await code(s.auth.mfa.confirmTotp(u.id, enr.factorId, "000000"))).toBe("INVALID_MFA_CODE");
    expect((await s.adapter.getUserById(u.id))!.mfaEnabled).toBe(false);
    const { recoveryCodes } = await s.auth.mfa.confirmTotp(u.id, enr.factorId, codeFor(s, enr.secret));
    expect(recoveryCodes).toHaveLength(10);
    expect(new Set(recoveryCodes).size).toBe(10);
    for (const c of recoveryCodes) expect(c).toMatch(/^([a-hj-km-np-z2-9]{6}-){3}[a-hj-km-np-z2-9]{6}$/);
    expect((await s.adapter.getUserById(u.id))!.mfaEnabled).toBe(true);
    const listed = await s.auth.mfa.listFactors(u.id);
    expect(listed).toHaveLength(1);
    expect(listed[0]).not.toHaveProperty("secret");
    expect(listed[0]).toMatchObject({ label: "phone" });
    expect(listed[0]!.confirmedAt).not.toBeNull();
    // already confirmed
    expect(await code(s.auth.mfa.confirmTotp(u.id, enr.factorId, codeFor(s, enr.secret, 1)))).toBe("INVALID_REQUEST");
    expect(s.events.map((e) => e.type)).toContain("mfa.enabled");
    expect(await code(s.auth.mfa.enrollTotp("nope"))).toBe("USER_NOT_FOUND");
  });

  it("replaces previous unconfirmed factors and stores secrets encrypted", async () => {
    const s = mk();
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    await s.adapter.updateUser(u.id, { emailVerifiedAt: new Date() });
    const e1 = await s.auth.mfa.enrollTotp(u.id);
    const e2 = await s.auth.mfa.enrollTotp(u.id);
    expect(await s.adapter.getMfaFactor(e1.factorId)).toBeNull();
    const row = (await s.adapter.getMfaFactor(e2.factorId))!;
    expect(row.secret.startsWith("v2.")).toBe(true);
    expect(row.secret).not.toContain(e2.secret);
    expect(await code(s.auth.mfa.confirmTotp(u.id, e1.factorId, "123456"))).toBe("INVALID_REQUEST");
    const other = (await signUpOk(s.auth.signUp({ email: "c@d.co", password: PW }))).user;
    await s.adapter.updateUser(other.id, { emailVerifiedAt: new Date() });
    expect(await code(s.auth.mfa.confirmTotp(other.id, e2.factorId, codeFor(s, e2.secret)))).toBe("INVALID_REQUEST");
  });

  it("password sign-in returns a challenge; TOTP finishes it with amr [pwd, otp]; replay is rejected", async () => {
    const s = mk();
    const { u, enr } = await enabledUser(s);
    const ch = await challenge(s);
    expect(ch).toMatchObject({ userId: u.id, methods: ["totp", "recovery_code"] });
    const c = codeFor(s, enr.secret);
    const r = await s.auth.mfa.verifySignIn(ch.mfaToken, { code: c }, { ip: "1.1.1.1" });
    expect(r.session.amr).toEqual(["pwd", "otp"]);
    expect(r.user.id).toBe(u.id);
    expect(s.events.some((e) => e.type === "user.signed_in" && e.amr.join() === "pwd,otp")).toBe(true);
    // token consumed
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: codeFor(s, enr.secret, 1) }))).toBe("INVALID_TOKEN");
    // same step replay on a new challenge
    const ch2 = await challenge(s);
    expect(await code(s.auth.mfa.verifySignIn(ch2.mfaToken, { code: c }))).toBe("INVALID_MFA_CODE");
    // challenge survives the wrong code
    s.clock.advance(30_000);
    expect(await code(s.auth.mfa.verifySignIn(ch2.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("ok");
  });

  it("recovery codes work once, normalized, and a wrong code keeps the challenge usable", async () => {
    const s = mk();
    const { recoveryCodes } = await enabledUser(s);
    const ch = await challenge(s);
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: "000000" }))).toBe("INVALID_MFA_CODE");
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { recoveryCode: "aaaaa-bbbbb" }))).toBe("INVALID_MFA_CODE");
    const r = await s.auth.mfa.verifySignIn(ch.mfaToken, { recoveryCode: recoveryCodes[0]!.toUpperCase().replace("-", " ") });
    expect(r.session.amr).toEqual(["pwd", "otp"]);
    const used = s.events.find((e) => e.type === "mfa.recovery_code_used");
    expect(used).toMatchObject({ remaining: 9 });
    const ch2 = await challenge(s);
    expect(await code(s.auth.mfa.verifySignIn(ch2.mfaToken, { recoveryCode: recoveryCodes[0]! }))).toBe("INVALID_MFA_CODE");
    expect(await code(s.auth.mfa.verifySignIn(ch2.mfaToken, { recoveryCode: recoveryCodes[1]! }))).toBe("ok");
  });

  it("expired and unknown challenges are rejected", async () => {
    const s = mk();
    await enabledUser(s);
    const ch = await challenge(s);
    s.clock.advance(301_000);
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: "123456" }))).toBe("TOKEN_EXPIRED");
    expect(await code(s.auth.mfa.verifySignIn("garbage", { code: "123456" }))).toBe("INVALID_TOKEN");
  });

  it("a challenge from another tenant is rejected", async () => {
    const s = mk();
    await s.auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = s.auth.tenant("acme");
    const u = (await signUpOk(acme.signUp({ email: "a@b.co", password: PW }))).user;
    await s.adapter.updateUser(u.id, { emailVerifiedAt: new Date() });
    const enr = await acme.mfa.enrollTotp(u.id);
    await acme.mfa.confirmTotp(u.id, enr.factorId, codeFor(s, enr.secret));
    s.clock.advance(31_000);
    const r = await acme.signIn({ email: "a@b.co", password: PW });
    if (!r.mfaRequired) throw new Error("expected challenge");
    expect(await code(s.auth.mfa.verifySignIn(r.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("INVALID_TOKEN");
    expect(await code(acme.mfa.verifySignIn(r.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("ok");
    expect(await code(s.auth.mfa.listFactors(u.id))).toBe("USER_NOT_FOUND");
  });

  it("disabled user cannot finish a challenge", async () => {
    const s = mk();
    const { u, enr } = await enabledUser(s);
    const ch = await challenge(s);
    await s.adapter.updateUser(u.id, { disabledAt: s.clock.now() });
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("USER_DISABLED");
  });

  it("removing the last factor turns MFA off and drops recovery codes", async () => {
    const s = mk();
    const { u, enr } = await enabledUser(s);
    await s.auth.mfa.removeFactor(u.id, enr.factorId);
    expect((await s.adapter.getUserById(u.id))!.mfaEnabled).toBe(false);
    expect(await s.adapter.listRecoveryCodes(u.id)).toHaveLength(0);
    expect(s.events.map((e) => e.type)).toContain("mfa.disabled");
    expect((await ok(s.auth.signIn({ email: "a@b.co", password: PW }))).session.amr).toEqual(["pwd"]);
    expect(await code(s.auth.mfa.removeFactor(u.id, enr.factorId))).toBe("INVALID_REQUEST");
  });

  it("regenerating recovery codes invalidates the old ones; requires MFA", async () => {
    const s = mk();
    const u0 = (await signUpOk(s.auth.signUp({ email: "z@b.co", password: PW }))).user;
    await s.adapter.updateUser(u0.id, { emailVerifiedAt: new Date() });
    expect(await code(s.auth.mfa.regenerateRecoveryCodes(u0.id))).toBe("MFA_NOT_ENABLED");
    const { u, recoveryCodes } = await enabledUser(s);
    const fresh = await s.auth.mfa.regenerateRecoveryCodes(u.id);
    expect(fresh).toHaveLength(10);
    expect(fresh.filter((c) => recoveryCodes.includes(c))).toHaveLength(0);
    const ch = await challenge(s);
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { recoveryCode: recoveryCodes[0]! }))).toBe("INVALID_MFA_CODE");
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { recoveryCode: fresh[0]! }))).toBe("ok");
  });

  it("requires a valid config.secret", async () => {
    const none = setup();
    const u = (await signUpOk(none.auth.signUp({ email: "a@b.co", password: PW }))).user;
    await none.adapter.updateUser(u.id, { emailVerifiedAt: new Date() });
    expect(await code(none.auth.mfa.enrollTotp(u.id))).toBe("CONFIG_ERROR");
    const short = setup({ secret: "short" });
    const u2 = (await signUpOk(short.auth.signUp({ email: "a@b.co", password: PW }))).user;
    await short.adapter.updateUser(u2.id, { emailVerifiedAt: new Date() });
    expect(await code(short.auth.mfa.enrollTotp(u2.id))).toBe("CONFIG_ERROR");
  });

  it("a rotated secret surfaces CONFIG_ERROR on verification", async () => {
    const s = mk();
    const { u } = await enabledUser(s);
    const f = (await s.adapter.listMfaFactors(u.id))[0]!;
    const other = mk({ adapter: s.adapter, secret: "z".repeat(40) });
    expect(await code(other.auth.mfa.verifyCode(u.id, "123456"))).toBe("CONFIG_ERROR");
    expect(f.confirmedAt).not.toBeNull();
  });

  it("magic link and OAuth-style email sign-ins hit the challenge; passkey (hwk) does not", async () => {
    const s = mk();
    const { u, enr } = await enabledUser(s);
    // verified: a magic link on an unverified account clears its factors instead (see magic-links tests)
    await s.adapter.updateUser(u.id, { emailVerifiedAt: s.clock.now() });
    await s.auth.magicLinks.request("a@b.co");
    const r = await s.auth.magicLinks.verify(s.magic[0]!.token);
    expect(r.mfaRequired).toBe(true);
    if (!r.mfaRequired) return;
    const done = await s.auth.mfa.verifySignIn(r.mfaToken, { code: codeFor(s, enr.secret) });
    expect(done.session.amr).toEqual(["email", "otp"]);

    const o = await s.auth.completeSignIn(u.id, ["oauth"]);
    expect(o.mfaRequired).toBe(true);
    const e = await s.auth.completeSignIn(u.id, ["email"]);
    expect(e.mfaRequired).toBe(true);
    const h = await s.auth.completeSignIn(u.id, ["hwk"]);
    expect(h.mfaRequired).toBe(false);
    if (!h.mfaRequired) expect(h.session.amr).toEqual(["hwk"]);
  });

  it("verifyCode is a step-up check that consumes the step", async () => {
    const s = mk();
    const { u, enr } = await enabledUser(s);
    const c = codeFor(s, enr.secret);
    expect(await s.auth.mfa.verifyCode(u.id, "000000")).toBe(false);
    expect(await s.auth.mfa.verifyCode(u.id, c)).toBe(true);
    expect(await s.auth.mfa.verifyCode(u.id, c)).toBe(false);
    expect(await s.auth.mfa.verifyCode(u.id, "abc")).toBe(false);
    expect(await code(s.auth.mfa.verifyCode("nope", c))).toBe("USER_NOT_FOUND");
  });

  it("rate limits verification attempts per challenge", async () => {
    const s = setup({ secret: SECRET, rateLimit: { limits: { mfa: { limit: 3, windowSeconds: 900 } } } });
    await enabledUser(s);
    const ch = await challenge(s);
    for (let i = 0; i < 3; i++) await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: "000000" }));
    expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: "000000" }))).toBe("RATE_LIMITED");
  });

  describe("per-user failure limit", () => {
    const lim = (n: number) => setup({ secret: SECRET, rateLimit: { limits: { mfaFailure: { limit: n, windowSeconds: 86400 } } } });

    it("blocks up front after N wrong codes across fresh challenges, then recovers", async () => {
      const s = lim(3);
      const { enr } = await enabledUser(s);
      for (let i = 0; i < 3; i++) {
        const ch = await challenge(s);
        expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: "000000" }))).toBe("INVALID_MFA_CODE");
      }
      const ch = await challenge(s);
      expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("RATE_LIMITED");
      expect(s.events.some((e) => e.type === "rate_limited" && e.action === "mfaFailure")).toBe(true);
      s.clock.advance(86_400_000 + 31_000);
      const ch2 = await challenge(s);
      expect(await code(s.auth.mfa.verifySignIn(ch2.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("ok");
    });

    it("counts wrong recovery codes too", async () => {
      const s = lim(2);
      const { recoveryCodes } = await enabledUser(s);
      for (let i = 0; i < 2; i++) {
        const ch = await challenge(s);
        expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { recoveryCode: "aaaaa-bbbbb" }))).toBe("INVALID_MFA_CODE");
      }
      const ch = await challenge(s);
      expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { recoveryCode: recoveryCodes[0]! }))).toBe("RATE_LIMITED");
    });

    it("verifyCode is limited too", async () => {
      const s = lim(3);
      const { u, enr } = await enabledUser(s);
      for (let i = 0; i < 3; i++) expect(await s.auth.mfa.verifyCode(u.id, "000000")).toBe(false);
      expect(await code(s.auth.mfa.verifyCode(u.id, codeFor(s, enr.secret)))).toBe("RATE_LIMITED");
    });

    it("is per user", async () => {
      const s = lim(2);
      const { u } = await enabledUser(s);
      const b = (await signUpOk(s.auth.signUp({ email: "c@d.co", password: PW }))).user;
      await s.adapter.updateUser(b.id, { emailVerifiedAt: new Date() });
      const enr = await s.auth.mfa.enrollTotp(b.id);
      await s.auth.mfa.confirmTotp(b.id, enr.factorId, codeFor(s, enr.secret));
      s.clock.advance(31_000);
      for (let i = 0; i < 2; i++) await s.auth.mfa.verifyCode(u.id, "000000");
      expect(await code(s.auth.mfa.verifyCode(u.id, "000000"))).toBe("RATE_LIMITED");
      expect(await s.auth.mfa.verifyCode(b.id, codeFor(s, enr.secret))).toBe(true);
    });

    it("does not count successes", async () => {
      const s = lim(2);
      const { enr } = await enabledUser(s);
      for (let i = 0; i < 5; i++) {
        const ch = await challenge(s);
        expect(await code(s.auth.mfa.verifySignIn(ch.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("ok");
        s.clock.advance(31_000);
      }
    });

    it("keeps one live challenge per user", async () => {
      const s = lim(5);
      const { enr } = await enabledUser(s);
      const first = await challenge(s);
      const second = await challenge(s);
      expect(await code(s.auth.mfa.verifySignIn(first.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("INVALID_TOKEN");
      expect(await code(s.auth.mfa.verifySignIn(second.mfaToken, { code: codeFor(s, enr.secret) }))).toBe("ok");
    });
  });
});
