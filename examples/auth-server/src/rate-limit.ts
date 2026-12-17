/** The Redis commands we use (ioredis signatures). */
export interface RedisLike {
  eval(script: string, numKeys: number, ...args: (string | number)[]): Promise<unknown>;
  ttl(key: string): Promise<number>;
  get(key: string): Promise<string | null>;
}

// Atomic INCR + expiry: a crash can't leave the key without a TTL. Also repairs keys that lost one.
const CONSUME = `local n = redis.call('INCR', KEYS[1])
local t = redis.call('PTTL', KEYS[1])
if n == 1 or t < 0 then redis.call('PEXPIRE', KEYS[1], ARGV[1]); t = tonumber(ARGV[1]) end
return {n, t}`;

type Opts = { limit: number; windowSeconds: number };

/** Fixed-window limiter shared by all instances; same semantics as authloom's in-memory one (a `RateLimiter`). */
export function redisRateLimiter(redis: RedisLike) {
  const k = (key: string, windowSeconds: number) => `authloom:rl:${windowSeconds}:${key}`;
  return {
    async consume(key: string, { limit, windowSeconds }: Opts) {
      const rk = k(key, windowSeconds);
      const [count, pttl] = (await redis.eval(CONSUME, 1, rk, windowSeconds * 1000)) as [number, number];
      const ttl = Math.ceil(pttl / 1000);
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
