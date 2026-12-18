import type { RateLimiter, RateLimitAction } from "../config.js";

export const DEFAULT_LIMITS: Record<RateLimitAction, { limit: number; windowSeconds: number }> = {
  signIn: { limit: 10, windowSeconds: 900 },
  signUp: { limit: 5, windowSeconds: 3600 },
  passwordReset: { limit: 5, windowSeconds: 3600 },
  emailVerification: { limit: 5, windowSeconds: 3600 },
  magicLink: { limit: 5, windowSeconds: 3600 },
  mfa: { limit: 10, windowSeconds: 900 },
  mfaFailure: { limit: 20, windowSeconds: 86400 },
  signInFailure: { limit: 100, windowSeconds: 3600 },
  passkey: { limit: 20, windowSeconds: 900 },
  clientAuth: { limit: 300, windowSeconds: 60 },
  apiKey: { limit: 60, windowSeconds: 60 },
  invitation: { limit: 10, windowSeconds: 900 },
  discover: { limit: 30, windowSeconds: 60 },
};

/** Fixed-window in-memory limiter. Single-process only. */
export function memoryRateLimiter(now: () => Date = () => new Date()): RateLimiter {
  const buckets = new Map<string, { count: number; resetAt: number }>();
  return {
    async consume(key, { limit, windowSeconds }) {
      const t = now().getTime();
      if (buckets.size > 10_000) {
        for (const [k, b] of buckets) if (b.resetAt <= t) buckets.delete(k);
      }
      let b = buckets.get(key);
      if (!b || b.resetAt <= t) {
        b = { count: 0, resetAt: t + windowSeconds * 1000 };
        buckets.set(key, b);
      }
      if (b.count >= limit) {
        return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((b.resetAt - t) / 1000)) };
      }
      b.count++;
      return { allowed: true, retryAfterSeconds: 0 };
    },
    async peek(key, { limit }) {
      const t = now().getTime();
      const b = buckets.get(key);
      if (!b || b.resetAt <= t || b.count < limit) return { allowed: true, retryAfterSeconds: 0 };
      return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((b.resetAt - t) / 1000)) };
    },
  };
}
