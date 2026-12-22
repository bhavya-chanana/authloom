// Security review 2026-12, Area E L4: the in-memory limiter must stay cheap and bounded under key floods.
import { describe, expect, it } from "vitest";
import { createMemoryRateLimiter, memoryRateLimiter } from "../../src/core/rate-limit.js";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom } from "../../src/index.js";
import type { RateLimiter } from "../../src/index.js";
import { signUpOk } from "./helpers.js";

const W = { limit: 1, windowSeconds: 3600 };

describe("memoryRateLimiter", () => {
  it("does not sweep the whole map on every request once it is large", async () => {
    const rl = memoryRateLimiter();
    const t0 = performance.now();
    for (let i = 0; i < 40_000; i++) await rl.consume(`signIn:t:email:${i}@x.co`, W);
    expect(performance.now() - t0).toBeLessThan(1500);
  });
  it("never drops a live counter at the cap, and still limits and serves new keys", async () => {
    let now = 0;
    const W2 = { limit: 2, windowSeconds: 3600 };
    const rl = memoryRateLimiter(() => new Date(now), 2);
    await rl.consume("victim", W2); // one attempt left
    await rl.consume("x", W2);
    for (let i = 0; i < 50; i++) await rl.consume(`flood${i}`, { limit: 5, windowSeconds: 3600 });
    // A new key is still served, and its own limit holds (shared counters only ever over-count).
    expect((await rl.consume("new", W2)).allowed).toBe(true);
    expect((await rl.consume("new", W2)).allowed).toBe(true);
    const r = await rl.consume("new", W2);
    expect(r.allowed).toBe(false);
    expect(r.retryAfterSeconds).toBeGreaterThan(0);
    expect((await rl.peek!("new", W2)).allowed).toBe(false);
    expect((await rl.consume("victim", W2)).allowed).toBe(true);
    expect((await rl.consume("victim", W2)).allowed).toBe(false); // the old count survived the flood
    now += 3600_000;
    expect((await rl.consume("new", W2)).allowed).toBe(true);
  });
  it("a count taken while full is not forgotten when room frees up", async () => {
    let now = 0;
    const rl = memoryRateLimiter(() => new Date(now), 1);
    await rl.consume("short", { limit: 1, windowSeconds: 5 });
    expect((await rl.consume("k", W)).allowed).toBe(true); // counted on a shared counter
    now += 20_000; // "short" is swept, so there is room for an own counter
    expect((await rl.consume("k", W)).allowed).toBe(false);
  });
  it("overflow counters are separate for each action, even with the same limit and window", async () => {
    const rl = createMemoryRateLimiter({ now: () => new Date(), maxKeys: 1, slots: 16_384 }); // small enough for the flood to fill
    await rl.consume("filler", W);
    for (let i = 0; i < 200_000; i++) await rl.consume(`r${i}`, { ...W, action: "passwordReset" });
    const refused = async (action: string) => {
      let n = 0;
      for (let i = 0; i < 50; i++) if (!(await rl.consume(`${action}${i}`, { ...W, action })).allowed) n++;
      return n;
    };
    expect(await refused("signUp")).toBeLessThan(3); // only the rare collision between the 50 themselves
    expect(await refused("passwordReset")).toBeGreaterThan(45);
  });
  it("overflow counters expire", async () => {
    let now = 0;
    const rl = memoryRateLimiter(() => new Date(now), 1);
    await rl.consume("filler", { limit: 1, windowSeconds: 86_400 });
    expect((await rl.consume("k", W)).allowed).toBe(true);
    expect((await rl.consume("k", W)).allowed).toBe(false);
    now += 3600_000;
    expect((await rl.consume("k", W)).allowed).toBe(true);
  });
  it("a reset flood that fills the limiter does not lock other users out of signing in", async () => {
    const auth = createAuthloom({ adapter: memoryAdapter(), rateLimit: { limiter: memoryRateLimiter(undefined, 100) }, hooks: { sendPasswordResetEmail: () => {} } });
    await auth.signUp({ email: "v@b.co", password: "correct horse battery" }, { ip: "9.9.9.9" });
    for (let i = 0; i < 400; i++) await auth.requestPasswordReset(`x${i}@none.co`, { ip: `2001:db8:1:${i.toString(16)}::1` });
    expect(await auth.signIn({ email: "v@b.co", password: "correct horse battery" }, { ip: "8.8.8.8" })).toMatchObject({ mfaRequired: false });
  });
  it("wrong MFA codes still count against the user while the limiter is full", async () => {
    const limiter = memoryRateLimiter(undefined, 1);
    await limiter.consume("filler", W);
    const adapter = memoryAdapter();
    const auth = createAuthloom({ adapter, secret: "k".repeat(40), rateLimit: { limiter, limits: { mfa: { limit: 100, windowSeconds: 900 }, mfaFailure: { limit: 3, windowSeconds: 86_400 } } } });
    const u = await signUpOk(auth.signUp({ email: "m@b.co", password: "correct horse battery" }));
    await adapter.updateUser(u.user.id, { mfaEnabled: true });
    const codes: string[] = [];
    for (let i = 0; i < 5; i++) {
      const c = await auth.completeSignIn(u.user.id, ["pwd"]);
      if (!c.mfaRequired) throw new Error("expected a challenge");
      codes.push(await auth.mfa.verifySignIn(c.mfaToken, { recoveryCode: "wrong" }).then(() => "ok", (e: { code: string }) => e.code));
    }
    expect(codes).toEqual(["INVALID_MFA_CODE", "INVALID_MFA_CODE", "INVALID_MFA_CODE", "RATE_LIMITED", "RATE_LIMITED"]);
  });
  it("still expires windows", async () => {
    let now = 0;
    const rl = memoryRateLimiter(() => new Date(now));
    expect((await rl.consume("k", W)).allowed).toBe(true);
    expect((await rl.consume("k", W)).allowed).toBe(false);
    now += 3600_000;
    expect((await rl.consume("k", W)).allowed).toBe(true);
  });
  it("mfa.verifySignIn checks the IP before creating a per-token counter", async () => {
    const inner = memoryRateLimiter();
    const keys: string[] = [];
    const limiter: RateLimiter = { consume: (k, w) => (keys.push(k), inner.consume(k, w)), peek: (k, w) => inner.peek!(k, w) };
    const auth = createAuthloom({ adapter: memoryAdapter(), rateLimit: { limiter, limits: { mfa: { limit: 1, windowSeconds: 900 } } } });
    await auth.mfa.verifySignIn("t1", { code: "000000" }, { ip: "1.2.3.4" }).catch(() => {});
    keys.length = 0;
    await expect(auth.mfa.verifySignIn("t2", { code: "000000" }, { ip: "1.2.3.4" })).rejects.toMatchObject({ code: "RATE_LIMITED" });
    expect(keys.some((k) => k.includes(":mfa:ip:"))).toBe(true);
    expect(keys.some((k) => !k.includes(":mfa:ip:"))).toBe(false);
  });
});
