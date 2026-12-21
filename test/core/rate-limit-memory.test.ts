// Security review 2026-12, Area E L4: the in-memory limiter must stay cheap and bounded under key floods.
import { describe, expect, it } from "vitest";
import { memoryRateLimiter } from "../../src/core/rate-limit.js";

const W = { limit: 1, windowSeconds: 3600 };

describe("memoryRateLimiter", () => {
  it("does not sweep the whole map on every request once it is large", async () => {
    const rl = memoryRateLimiter();
    const t0 = performance.now();
    for (let i = 0; i < 40_000; i++) await rl.consume(`signIn:t:email:${i}@x.co`, W);
    expect(performance.now() - t0).toBeLessThan(1500);
  });
  it("caps the number of keys, evicting the oldest window first", async () => {
    const rl = memoryRateLimiter(() => new Date(), 3);
    for (const k of ["a", "b", "c"]) expect((await rl.consume(k, W)).allowed).toBe(true);
    expect((await rl.consume("b", W)).allowed).toBe(false);
    await rl.consume("d", W); // evicts "a"
    expect((await rl.consume("a", W)).allowed).toBe(true);
    expect((await rl.consume("c", W)).allowed).toBe(false);
  });
  it("still expires windows", async () => {
    let now = 0;
    const rl = memoryRateLimiter(() => new Date(now));
    expect((await rl.consume("k", W)).allowed).toBe(true);
    expect((await rl.consume("k", W)).allowed).toBe(false);
    now += 3600_000;
    expect((await rl.consume("k", W)).allowed).toBe(true);
  });
});
