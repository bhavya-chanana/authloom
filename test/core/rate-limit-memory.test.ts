// Security review 2026-12, Area E L4: the in-memory limiter must stay cheap and bounded under key floods.
import { describe, expect, it } from "vitest";
import { memoryRateLimiter } from "../../src/core/rate-limit.js";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createAuthloom } from "../../src/index.js";
import type { RateLimiter } from "../../src/index.js";

const W = { limit: 1, windowSeconds: 3600 };

describe("memoryRateLimiter", () => {
  it("does not sweep the whole map on every request once it is large", async () => {
    const rl = memoryRateLimiter();
    const t0 = performance.now();
    for (let i = 0; i < 40_000; i++) await rl.consume(`signIn:t:email:${i}@x.co`, W);
    expect(performance.now() - t0).toBeLessThan(1500);
  });
  it("caps the number of keys without ever dropping a live counter", async () => {
    let now = 0;
    const W2 = { limit: 2, windowSeconds: 3600 };
    const rl = memoryRateLimiter(() => new Date(now), 2);
    await rl.consume("victim", W2); // one attempt left
    await rl.consume("x", W2);
    for (let i = 0; i < 5; i++) expect((await rl.consume(`flood${i}`, W2)).allowed).toBe(false);
    const r = await rl.consume("new", W2);
    expect(r.allowed).toBe(false);
    expect(r.retryAfterSeconds).toBeGreaterThan(0);
    expect((await rl.consume("victim", W2)).allowed).toBe(true);
    expect((await rl.consume("victim", W2)).allowed).toBe(false); // the old count survived the flood
    now += 3600_000; // windows expire, the next sweep frees room
    expect((await rl.consume("new", W2)).allowed).toBe(true);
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
