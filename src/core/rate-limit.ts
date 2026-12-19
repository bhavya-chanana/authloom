import { isIP } from "node:net";
import type { RateLimiter, RateLimitAction, RateLimitWindow } from "../config.js";

export const DEFAULT_LIMITS: Record<RateLimitAction, RateLimitWindow> = {
  signIn: { limit: 10, windowSeconds: 900 },
  signUp: { limit: 5, windowSeconds: 3600 },
  passwordReset: { limit: 5, windowSeconds: 3600 },
  emailVerification: { limit: 5, windowSeconds: 3600 },
  magicLink: { limit: 5, windowSeconds: 3600 },
  mfa: { limit: 10, windowSeconds: 900 },
  mfaFailure: { limit: 20, windowSeconds: 86400 },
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

/**
 * Per-IP limit keys end in `:ip:<address>`. An IPv6 client usually controls a whole /64, so IPv6 addresses
 * count by their /64 network; IPv4-mapped IPv6 counts as the IPv4 address.
 */
export function ipBucketKey(key: string): string {
  const i = key.lastIndexOf(":ip:");
  if (i < 0) return key;
  const ip = key.slice(i + 4).split("%")[0]!.toLowerCase();
  if (isIP(ip) !== 6) return key;
  const v4 = /^::ffff:(\d+\.\d+\.\d+\.\d+)$/.exec(ip); // how Node reports IPv4 clients on a dual-stack socket
  if (v4) return key.slice(0, i + 4) + v4[1];
  const [head = "", tail] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail === undefined ? [] : tail ? tail.split(":") : [];
  const groups = [...h, ...Array<string>(Math.max(0, 8 - h.length - t.length)).fill("0"), ...t];
  return `${key.slice(0, i + 4)}${groups.slice(0, 4).map((g) => parseInt(g, 16).toString(16)).join(":")}::/64`;
}
