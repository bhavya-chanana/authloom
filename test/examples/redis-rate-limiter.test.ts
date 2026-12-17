import { describe, expect, it } from "vitest";
import { redisRateLimiter, type RedisLike } from "../../examples/auth-server/src/rate-limit.js";

/** In-memory stand-in for the four Redis commands the limiter uses. */
function fakeRedis() {
  const data = new Map<string, { n: number; ttl: number }>();
  const redis: RedisLike = {
    async incr(k) {
      const e = data.get(k) ?? { n: 0, ttl: -1 };
      e.n++;
      data.set(k, e);
      return e.n;
    },
    async expire(k, s) {
      const e = data.get(k);
      if (e) e.ttl = s;
      return 1;
    },
    async ttl(k) {
      return data.get(k)?.ttl ?? -2;
    },
    async get(k) {
      const e = data.get(k);
      return e ? String(e.n) : null;
    },
  };
  return { redis, data };
}

const opts = { limit: 2, windowSeconds: 60 };

describe("redisRateLimiter", () => {
  it("allows up to the limit, then blocks with the remaining window", async () => {
    const rl = redisRateLimiter(fakeRedis().redis);
    expect((await rl.consume("ip:1", opts)).allowed).toBe(true);
    expect((await rl.consume("ip:1", opts)).allowed).toBe(true);
    expect(await rl.consume("ip:1", opts)).toEqual({ allowed: false, retryAfterSeconds: 60 });
  });

  it("counts keys separately", async () => {
    const rl = redisRateLimiter(fakeRedis().redis);
    await rl.consume("a", { limit: 1, windowSeconds: 60 });
    expect((await rl.consume("b", { limit: 1, windowSeconds: 60 })).allowed).toBe(true);
  });

  it("sets an expiry on the first hit and repairs a key left without one", async () => {
    const { redis, data } = fakeRedis();
    const rl = redisRateLimiter(redis);
    await rl.consume("k", opts);
    const entry = [...data.values()][0]!;
    expect(entry.ttl).toBe(60);
    entry.ttl = -1;
    await rl.consume("k", opts);
    expect(entry.ttl).toBe(60);
  });

  it("peek does not count an attempt", async () => {
    const rl = redisRateLimiter(fakeRedis().redis);
    for (let i = 0; i < 5; i++) expect((await rl.peek("k", opts)).allowed).toBe(true);
    await rl.consume("k", opts);
    await rl.consume("k", opts);
    expect((await rl.peek("k", opts)).allowed).toBe(false);
  });
});
