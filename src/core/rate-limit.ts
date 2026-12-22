import { createHmac, randomBytes } from "node:crypto";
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

/** Shared counters per action once the in-memory limiter is full. */
const OVERFLOW_SLOTS = 16_384;

/**
 * Fixed-window in-memory limiter. Single-process only. Expired windows are swept at most every 10 s. It holds at
 * most `maxKeys` exact counters; live counters are never dropped (that would reset enforcement). When it is full, new
 * keys share a fixed number of overflow counters instead: a shared window counts at least every attempt of each key in it.
 * Each action has its own overflow counters, so a flood of one (say, password resets) does not refuse another (sign-in); a
 * large enough flood of the same action can still refuse most of its new keys, which only a shared limiter with its own
 * eviction or an upstream filter avoids. The key-to-counter mapping is random per process so nobody can aim at someone else's.
 */
export function memoryRateLimiter(now: () => Date = () => new Date(), maxKeys = 100_000): RateLimiter {
  type Bucket = { count: number; resetAt: number };
  const buckets = new Map<string, Bucket>();
  const overflow = new Map<string, Bucket>();
  const seed = randomBytes(16);
  let nextSweep = 0;
  const live = (b: Bucket | undefined, t: number): b is Bucket => !!b && b.resetAt > t;
  type Opts = RateLimitWindow & { action?: string };
  const overflowKey = (key: string, w: Opts): string =>
    `${w.action ?? ""}:${w.limit}:${w.windowSeconds}:${createHmac("sha256", seed).update(key).digest().readUInt32BE(0) % OVERFLOW_SLOTS}`;
  /** The live counter that covers `key`: its own, else the shared one (also after room frees up, so its count is not forgotten). */
  const find = (key: string, w: Opts, t: number): Bucket | undefined => {
    const own = buckets.get(key);
    if (live(own, t)) return own;
    const shared = overflow.size > 0 ? overflow.get(overflowKey(key, w)) : undefined;
    return live(shared, t) ? shared : undefined;
  };
  return {
    async consume(key, w) {
      const t = now().getTime();
      if (t >= nextSweep) {
        nextSweep = t + 10_000;
        for (const m of [buckets, overflow]) for (const [k, b] of m) if (b.resetAt <= t) m.delete(k);
      }
      let b = find(key, w, t);
      if (!b) {
        b = { count: 0, resetAt: t + w.windowSeconds * 1000 };
        if (buckets.has(key) || buckets.size < maxKeys) buckets.set(key, b);
        else overflow.set(overflowKey(key, w), b);
      }
      if (b.count >= w.limit) {
        return { allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((b.resetAt - t) / 1000)) };
      }
      b.count++;
      return { allowed: true, retryAfterSeconds: 0 };
    },
    async peek(key, w) {
      const t = now().getTime();
      const b = find(key, w, t);
      if (!b || b.count < w.limit) return { allowed: true, retryAfterSeconds: 0 };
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
  const g = ipv6Groups(ip);
  const prefix = key.slice(0, i + 4);
  // IPv4-mapped (::ffff:0:0/96) in any spelling (dotted, hex, expanded) is the IPv4 client itself.
  if (g.slice(0, 5).every((x) => x === 0) && g[5] === 0xffff) return `${prefix}${g[6]! >> 8}.${g[6]! & 255}.${g[7]! >> 8}.${g[7]! & 255}`;
  return `${prefix}${g.slice(0, 4).map((x) => x.toString(16)).join(":")}::/64`;
}

/** The 8 16-bit groups of a valid IPv6 address (as checked by isIP), including a dotted IPv4 tail. */
function ipv6Groups(ip: string): number[] {
  const dotted = /(\d+)\.(\d+)\.(\d+)\.(\d+)$/.exec(ip);
  if (dotted) {
    const [o1, o2, o3, o4] = dotted.slice(1).map(Number) as [number, number, number, number];
    ip = `${ip.slice(0, dotted.index)}${((o1 << 8) | o2).toString(16)}:${((o3 << 8) | o4).toString(16)}`;
  }
  const [head = "", tail] = ip.split("::");
  const h = head ? head.split(":") : [];
  const t = tail ? tail.split(":") : [];
  const groups = [...h, ...Array<string>(tail === undefined ? 0 : 8 - h.length - t.length).fill("0"), ...t];
  return groups.map((x) => parseInt(x, 16));
}
