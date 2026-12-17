import { describe, expect, it } from "vitest";
import { redisRateLimiter, type RedisLike } from "../../examples/auth-server/src/rate-limit.js";

/** In-memory stand-in for the Redis commands the limiter uses; `eval` mirrors the consume Lua script. ttl is in ms. */
function fakeRedis() {
  const data = new Map<string, { n: number; ttl: number }>();
  const evals: { script: string; args: (string | number)[] }[] = [];
  const redis: RedisLike = {
    async eval(script, numKeys, ...args) {
      evals.push({ script, args });
      expect(numKeys).toBe(1);
      const [k, px] = [String(args[0]), Number(args[1])];
      const e = data.get(k) ?? { n: 0, ttl: -1 };
      e.n++;
      data.set(k, e);
      if (e.n === 1 || e.ttl < 0) e.ttl = px;
      return [e.n, e.ttl];
    },
    async ttl(k) {
      const e = data.get(k);
      return e ? (e.ttl < 0 ? e.ttl : Math.ceil(e.ttl / 1000)) : -2;
    },
    async get(k) {
      const e = data.get(k);
      return e ? String(e.n) : null;
    },
  };
  return { redis, data, evals };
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
    expect(entry.ttl).toBe(60_000);
    entry.ttl = -1;
    await rl.consume("k", opts);
    expect(entry.ttl).toBe(60_000);
  });

  it("increments and sets expiry in one atomic EVAL", async () => {
    const { redis, evals } = fakeRedis();
    const rl = redisRateLimiter(redis);
    await rl.consume("k", opts);
    expect(evals).toHaveLength(1);
    expect(evals[0]!.args).toEqual(["authloom:rl:60:k", 60_000]);
    expect(evals[0]!.script).toMatch(/INCR[\s\S]*PEXPIRE/);
  });

  it("rounds a sub-second remaining window up to 1s", async () => {
    const { redis, data } = fakeRedis();
    const rl = redisRateLimiter(redis);
    await rl.consume("k", { limit: 1, windowSeconds: 60 });
    [...data.values()][0]!.ttl = 400;
    expect(await rl.consume("k", { limit: 1, windowSeconds: 60 })).toEqual({ allowed: false, retryAfterSeconds: 1 });
  });

  it("peek does not count an attempt", async () => {
    const rl = redisRateLimiter(fakeRedis().redis);
    for (let i = 0; i < 5; i++) expect((await rl.peek("k", opts)).allowed).toBe(true);
    await rl.consume("k", opts);
    await rl.consume("k", opts);
    expect((await rl.peek("k", opts)).allowed).toBe(false);
  });
});
