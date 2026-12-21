import { describe, expect, it } from "vitest";
import { base32Decode, hotp, totpStep } from "../../src/core/totp.js";
import { localKms } from "../../src/index.js";
import { PW, setup, signUpOk } from "./helpers.js";

const S1 = "k".repeat(40);
const S2 = "r".repeat(40);

type S = ReturnType<typeof setup>;
const codeFor = (s: S, b32: string, delta = 0) => hotp(base32Decode(b32), totpStep(s.clock.now()) + delta);

async function enroll(s: S) {
  const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
  await s.adapter.updateUser(u.id, { emailVerifiedAt: new Date() });
  const enr = await s.auth.mfa.enrollTotp(u.id);
  await s.auth.mfa.confirmTotp(u.id, enr.factorId, codeFor(s, enr.secret));
  s.clock.advance(31_000);
  return { u, enr };
}

describe("mfa with rotated secrets and kms", () => {
  it("stores TOTP secrets as v3 ciphertext and accepts a secret list", async () => {
    const s = setup({ secret: [S1, S2], rateLimit: { limiter: false } });
    const { u, enr } = await enroll(s);
    const [f] = await s.adapter.listMfaFactors(u.id);
    expect(f!.secret).toMatch(/^v3\./);
    expect(f!.secret).not.toContain(enr.secret);
    expect(await s.auth.mfa.verifyCode(u.id, codeFor(s, enr.secret))).toBe(true);
  });

  it("factors written under an old secret keep verifying after rotation", async () => {
    const old = setup({ secret: S1, rateLimit: { limiter: false } });
    const { u, enr } = await enroll(old);
    // with the old secret dropped, the factor is unreadable (fails closed)
    const dropped = setup({ secret: S2, adapter: old.adapter, rateLimit: { limiter: false } });
    dropped.clock.advance(old.clock.now().getTime() - dropped.clock.now().getTime());
    await expect(dropped.auth.mfa.verifyCode(u.id, codeFor(dropped, enr.secret))).rejects.toMatchObject({ code: "CONFIG_ERROR" });
    // same adapter and clock, new config with [new, old]
    const rotated = setup({ secret: [S2, S1], adapter: old.adapter, rateLimit: { limiter: false } });
    rotated.clock.advance(old.clock.now().getTime() - rotated.clock.now().getTime());
    expect(await rotated.auth.mfa.verifyCode(u.id, codeFor(rotated, enr.secret))).toBe(true);
  });

  it("re-encrypts a factor with the current secret after a successful code", async () => {
    const old = setup({ secret: S1, rateLimit: { limiter: false } });
    const { u, enr } = await enroll(old);
    const before = (await old.adapter.listMfaFactors(u.id))[0]!.secret;
    const rotated = setup({ secret: [S2, S1], adapter: old.adapter, rateLimit: { limiter: false } });
    rotated.clock.advance(old.clock.now().getTime() - rotated.clock.now().getTime());
    // a wrong code leaves the stored value alone
    const good = codeFor(rotated, enr.secret);
    expect(await rotated.auth.mfa.verifyCode(u.id, good === "000000" ? "111111" : "000000")).toBe(false);
    expect((await old.adapter.listMfaFactors(u.id))[0]!.secret).toBe(before);
    expect(await rotated.auth.mfa.verifyCode(u.id, good)).toBe(true);
    const after = (await old.adapter.listMfaFactors(u.id))[0]!.secret;
    expect(after).not.toBe(before);
    // now readable with only the new secret
    const dropped = setup({ secret: S2, adapter: old.adapter, rateLimit: { limiter: false } });
    dropped.clock.advance(old.clock.now().getTime() - dropped.clock.now().getTime() + 31_000);
    expect(await dropped.auth.mfa.verifyCode(u.id, codeFor(dropped, enr.secret))).toBe(true);
  });

  it("envelope-encrypts TOTP secrets with kms and verifies codes", async () => {
    const kms = localKms(S2, "kms-1");
    const s = setup({ kms, rateLimit: { limiter: false } }); // no `secret` needed with kms
    const { u, enr } = await enroll(s);
    const [f] = await s.adapter.listMfaFactors(u.id);
    expect(f!.secret).toMatch(/^e1\./);
    expect(f!.secret).not.toContain(enr.secret);
    expect(await s.auth.mfa.verifyCode(u.id, codeFor(s, enr.secret))).toBe(true);
  });
});
