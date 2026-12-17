/** The Redis commands we use. ioredis and node-redis both provide them. */
export interface RedisLike {
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<unknown>;
  ttl(key: string): Promise<number>;
  get(key: string): Promise<string | null>;
}

type Opts = { limit: number; windowSeconds: number };

/** Fixed-window limiter shared by all instances; same semantics as authloom's in-memory one (a `RateLimiter`). */
export function redisRateLimiter(redis: RedisLike) {
  const k = (key: string, windowSeconds: number) => `authloom:rl:${windowSeconds}:${key}`;
  return {
    async consume(key: string, { limit, windowSeconds }: Opts) {
      const rk = k(key, windowSeconds);
      const count = await redis.incr(rk);
      let ttl = await redis.ttl(rk);
      if (count === 1 || ttl < 0) {
        await redis.expire(rk, windowSeconds); // also repairs a key left without expiry by a crash
        ttl = windowSeconds;
      }
      return count > limit ? { allowed: false, retryAfterSeconds: Math.max(1, ttl) } : { allowed: true, retryAfterSeconds: 0 };
    },
    // Lets API-key verification block an exhausted IP without counting the attempt.
    async peek(key: string, { limit, windowSeconds }: Opts) {
      const rk = k(key, windowSeconds);
      const count = Number((await redis.get(rk)) ?? 0);
      return count < limit ? { allowed: true, retryAfterSeconds: 0 } : { allowed: false, retryAfterSeconds: Math.max(1, await redis.ttl(rk)) };
    },
  };
}
