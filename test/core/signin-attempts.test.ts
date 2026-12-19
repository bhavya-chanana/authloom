import { describe, expect, it, vi } from "vitest";
import { memoryRateLimiter } from "../../src/core/rate-limit.js";
import * as password from "../../src/core/password.js";
import { code, ok, PW, setup } from "./helpers.js";

vi.mock("../../src/core/password.js", async (orig) => {
  const m = await orig<typeof import("../../src/core/password.js")>();
  return { ...m, verifyPassword: vi.fn(m.verifyPassword) };
});

const BAD = "wrong-password-1";
const wrong = (s: ReturnType<typeof setup>, n: number, email = "v@b.co", extra: object = {}) =>
  Promise.all(Array.from({ length: n }, (_, i) => code(s.auth.signIn({ email, password: BAD }, { ip: `8.8.${i >> 8}.${i & 255}`, ...extra }))));
const wrongSeq = async (s: ReturnType<typeof setup>, n: number, email = "v@b.co", extra: object = {}) => {
  for (let i = 0; i < n; i++) await code(s.auth.signIn({ email, password: BAD }, { ip: `8.8.8.${i}`, ...extra }));
};
const user = async (s: ReturnType<typeof setup>) => (await s.adapter.getUserByEmail("default", "v@b.co"))!;
const withUser = async (signIn?: object, extra: object = {}) => {
  const s = setup({ signIn, ...extra });
  await s.auth.signUp({ email: "v@b.co", password: PW });
  return s;
};

describe("per-account attempt count", () => {
  // Bun: vitest's vi.mock does not replace the module there, so the call count cannot be observed. Node CI runs it.
  it.skipIf(!!process.versions.bun)("20 parallel wrong guesses from distinct IPs: at most maxFailedAttempts password checks, account ends locked", async () => {
    const s = await withUser({ maxFailedAttempts: 3, onMaxAttempts: "support" });
    vi.mocked(password.verifyPassword).mockClear();
    const r = await wrong(s, 20);
    expect(r.every((c) => c === "INVALID_CREDENTIALS")).toBe(true);
    expect(vi.mocked(password.verifyPassword).mock.calls.length).toBeLessThanOrEqual(3);
    expect((await user(s)).signInLockedAt).not.toBeNull();
    expect(s.events.filter((e) => e.type === "user.sign_in_locked")).toHaveLength(1);
  });

  it("CAPTCHA after captchaAfter attempts; valid token proceeds; a success resets the count", async () => {
    const s = await withUser({ captchaAfter: 2, onMaxAttempts: "none" }, { hooks: { verifyCaptcha: ({ token }: { token: string }) => token === "good" } });
    await wrongSeq(s, 2);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7" }))).toBe("CAPTCHA_REQUIRED");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "bad" }))).toBe("CAPTCHA_REQUIRED");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("ok");
    expect((await user(s)).failedSignIns).toBe(0);
    await wrongSeq(s, 2);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }))).toBe("CAPTCHA_REQUIRED");
  });

  it("an unknown email steps up CAPTCHA after the same number of attempts", async () => {
    const s = setup({ signIn: { captchaAfter: 2 }, hooks: { verifyCaptcha: ({ token }: { token: string }) => token === "good" } });
    await wrongSeq(s, 2, "nobody@b.co");
    expect(await code(s.auth.signIn({ email: "nobody@b.co", password: PW }))).toBe("CAPTCHA_REQUIRED");
    expect(await code(s.auth.signIn({ email: "nobody@b.co", password: PW }, { captchaToken: "good" }))).toBe("INVALID_CREDENTIALS");
  });

  it("CAPTCHA rejections do not count toward the lock; the owner with a token still signs in", async () => {
    const s = await withUser({ captchaAfter: 5, maxFailedAttempts: 10 }, { hooks: { verifyCaptcha: ({ token }: { token: string }) => token === "good" } });
    s.mails.length = 0;
    await wrongSeq(s, 5);
    for (let i = 0; i < 20; i++) expect(await code(s.auth.signIn({ email: "v@b.co", password: BAD }, { ip: `9.9.9.${i}` }))).toBe("CAPTCHA_REQUIRED");
    await new Promise((r) => setTimeout(r, 0));
    expect(await user(s)).toMatchObject({ failedSignIns: 5, signInLockedAt: null });
    expect(s.mails.filter((m) => m.kind === "reset")).toHaveLength(0);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("ok");
  });

  describe("CAPTCHA state is the same for existing and unknown emails", () => {
    const seq = async (s: ReturnType<typeof setup>, email: string) => {
      const out: unknown[] = [];
      for (let i = 0; i < 6; i++) out.push(await code(s.auth.signIn({ email, password: BAD }, { ip: `5.5.5.${i}` })));
      return out;
    };
    const hooks = { verifyCaptcha: ({ token }: { token: string }) => token === "good" };
    const five = [...Array(5).fill("INVALID_CREDENTIALS"), "CAPTCHA_REQUIRED"];
    it("same answers, and both reset after the window", async () => {
      const s = await withUser({ captchaAfter: 5, onMaxAttempts: "none" }, { hooks });
      expect(await seq(s, "v@b.co")).toEqual(five);
      expect(await seq(s, "nobody@b.co")).toEqual(five);
      s.clock.advance(86_400_000 + 1000);
      expect(await seq(s, "v@b.co")).toEqual(five);
      expect(await seq(s, "nobody@b.co")).toEqual(five);
    });
    it("a consume-only limiter gives the same answers for both", async () => {
      const s = await withUser({ captchaAfter: 5, onMaxAttempts: "none" }, { hooks, rateLimit: { limiter: { consume: memoryRateLimiter().consume } } });
      expect(await seq(s, "v@b.co")).toEqual(await seq(s, "nobody@b.co"));
    });
    it("limiter: false disables the step-up for both", async () => {
      const s = await withUser({ captchaAfter: 2, onMaxAttempts: "none" }, { hooks, rateLimit: { limiter: false } });
      for (const email of ["v@b.co", "nobody@b.co"]) for (let i = 0; i < 6; i++) expect(await code(s.auth.signIn({ email, password: BAD }))).toBe("INVALID_CREDENTIALS");
    });
  });

  it("hooks.waitUntil receives the mail promise, which settles after the hook finishes", async () => {
    let done = false;
    const got: Promise<unknown>[] = [];
    const s = setup({
      hooks: {
        waitUntil: (p: Promise<unknown>) => void got.push(p),
        sendPasswordResetEmail: async () => {
          await new Promise((r) => setTimeout(r, 5));
          done = true;
        },
      },
    });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    await s.auth.requestPasswordReset("v@b.co");
    expect(got.length).toBeGreaterThan(0);
    expect(done).toBe(false);
    await Promise.all(got);
    expect(done).toBe(true);
  });

  it('"reset": locks at max, one email per lock, correct password refused, resetPassword unlocks', async () => {
    const s = await withUser({ maxFailedAttempts: 3 });
    s.mails.length = 0;
    await wrongSeq(s, 6);
    await new Promise((r) => setTimeout(r, 0));
    expect(s.mails.filter((m) => m.kind === "reset")).toHaveLength(1);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }))).toBe("INVALID_CREDENTIALS");
    await s.auth.resetPassword(s.mails.find((m) => m.kind === "reset")!.token, "another long password");
    expect(await user(s)).toMatchObject({ failedSignIns: 0, signInLockedAt: null });
    expect(s.events.map((e) => e.type)).toContain("user.sign_in_unlocked");
    expect(await code(s.auth.signIn({ email: "v@b.co", password: "another long password" }))).toBe("ok");
  });

  it("sendSignInLockedEmail is preferred over sendPasswordResetEmail", async () => {
    const locked: string[] = [];
    const s = await withUser({ maxFailedAttempts: 2 }, { hooks: { sendSignInLockedEmail: ({ token }: { token: string }) => void locked.push(token) } });
    s.mails.length = 0;
    await wrongSeq(s, 2);
    await new Promise((r) => setTimeout(r, 0));
    expect(locked).toHaveLength(1);
    expect(s.mails.filter((m) => m.kind === "reset")).toHaveLength(0);
    await s.auth.resetPassword(locked[0]!, "another long password");
  });

  it('"support": stays locked until unlockSignIn', async () => {
    const s = await withUser({ maxFailedAttempts: 3, onMaxAttempts: "support" });
    s.mails.length = 0;
    await wrongSeq(s, 3);
    expect(s.mails).toHaveLength(0);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }))).toBe("INVALID_CREDENTIALS");
    const u = await user(s);
    await s.auth.unlockSignIn(u.id);
    expect(await user(s)).toMatchObject({ failedSignIns: 0, signInLockedAt: null });
    expect(s.events.some((e) => e.type === "user.sign_in_unlocked")).toBe(true);
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }))).toBe("ok");
  });

  it('"none" with a CAPTCHA: never locks and never blocks the owner', async () => {
    const s = await withUser({ maxFailedAttempts: 2, onMaxAttempts: "none" }, { hooks: { verifyCaptcha: (a: { token: string }) => a.token === "good" } });
    await wrongSeq(s, 15, "v@b.co", { captchaToken: "good" });
    expect((await user(s)).signInLockedAt).toBeNull();
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "1.1.1.1", captchaToken: "good" }))).toBe("ok");
  });

  it("passkey and magic-link sign-in still work while locked", async () => {
    const s = await withUser({ maxFailedAttempts: 2, onMaxAttempts: "support" });
    await wrongSeq(s, 2);
    expect((await user(s)).signInLockedAt).not.toBeNull();
    const u = await user(s);
    expect(await code(s.auth.completeSignIn(u.id, ["hwk"]))).toBe("ok");
    await s.auth.magicLinks.request("v@b.co");
    expect((await ok(s.auth.magicLinks.verify(s.magic[0]!.token))).user.id).toBe(u.id);
  });

  it("rejects bad config", () => {
    expect(() => setup({ signIn: { captchaAfter: 0 } })).toThrow(/captchaAfter/);
    expect(() => setup({ signIn: { maxFailedAttempts: 0 } })).toThrow(/maxFailedAttempts/);
    expect(() => setup({ signIn: { onMaxAttempts: "x" as never } })).toThrow(/onMaxAttempts/);
  });

  it("without a reset-mail hook: explicit \"reset\" is a CONFIG_ERROR and the default never locks", async () => {
    expect(() => setup({ hooks: {}, signIn: { onMaxAttempts: "reset" } })).toThrow(/sendPasswordResetEmail/);
    const s = setup({ hooks: {}, signIn: { maxFailedAttempts: 2 } });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    for (let i = 0; i < 4; i++) await code(s.auth.signIn({ email: "v@b.co", password: "wrong-password-1" }, { ip: `8.8.8.${i}` }));
    expect((await s.adapter.getUserByEmail("default", "v@b.co"))?.signInLockedAt ?? null).toBeNull();
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7" }))).toBe("ok");
  });

  it("with neither a lock nor a CAPTCHA, guesses on one email from many IPs are still capped", async () => {
    const s = setup({ hooks: {}, signIn: { onMaxAttempts: "none" } });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    const seen = new Set<string>();
    for (let i = 0; i < 15; i++) seen.add(String(await code(s.auth.signIn({ email: "v@b.co", password: "wrong-password-1" }, { ip: `8.8.${i}.1` }))));
    expect(seen.has("RATE_LIMITED")).toBe(true);
    expect((await s.adapter.getUserByEmail("default", "v@b.co"))?.signInLockedAt ?? null).toBeNull();
  });
});

describe("rate limits", () => {
  it("a class-based limiter keeps its receiver on the CAPTCHA path", async () => {
    class Limiter {
      inner = memoryRateLimiter();
      consume(key: string, o: { limit: number; windowSeconds: number }) { return this.inner.consume(key, o); }
      peek(key: string, o: { limit: number; windowSeconds: number }) { return this.inner.peek!(key, o); }
    }
    const s = setup({ hooks: { verifyCaptcha: () => true, sendPasswordResetEmail: () => undefined }, rateLimit: { limiter: new Limiter() } });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "1.1.1.1" }))).toBe("ok");
  });
  it("a consume-only limiter does not lock the owner out via per-email limits", async () => {
    const s = setup({ hooks: { verifyCaptcha: (a: { token: string }) => a.token === "good" }, signIn: { onMaxAttempts: "none" }, rateLimit: { limiter: { consume: memoryRateLimiter().consume } } });
    await s.auth.signUp({ email: "v@b.co", password: PW });
    await wrongSeq(s, 12, "v@b.co", { captchaToken: "good" });
    expect(await code(s.auth.signIn({ email: "v@b.co", password: PW }, { ip: "7.7.7.7", captchaToken: "good" }))).toBe("ok");
  });

  it("several windows per action are all enforced", async () => {
    const s = setup({ rateLimit: { limits: { signUp: [{ limit: 2, windowSeconds: 1 }, { limit: 3, windowSeconds: 60 }] } } });
    const up = (i: number) => code(s.auth.signUp({ email: `u${i}@b.co`, password: PW }, { ip: "1.1.1.1" }));
    expect([await up(1), await up(2)]).toEqual(["ok", "ok"]);
    expect(await up(3)).toBe("RATE_LIMITED"); // 1s window
    s.clock.advance(1500);
    expect(await up(3)).toBe("ok");
    s.clock.advance(1500);
    expect(await up(4)).toBe("RATE_LIMITED"); // 60s window: 3 used
  });
});
