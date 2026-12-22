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

/** Shared counters per action, limit and window once the in-memory limiter is full (a power of two; 8 bytes each). */
const OVERFLOW_SLOTS = 2 ** 20;
/** Unit of the stored window ends: 32 bits of it are 13 years. */
const TICK_MS = 100;
const MAX_U32 = 2 ** 32 - 1;

/**
 * A fixed number of counters in typed arrays, each with its own window. Several keys can share one, so a counter holds at
 * least the attempts of each of them. Untouched pages cost no memory.
 */
class SharedCounters {
  private readonly counts: Uint32Array;
  /** End of each counter's window in ticks after `epoch`, rounded up so none ends early; 0 = never used. */
  private readonly ends: Uint32Array;
  /** When the last window in here ends. */
  lastEnd = -Infinity;
  constructor(private readonly slots: number, private readonly epoch: number) {
    this.counts = new Uint32Array(slots);
    this.ends = new Uint32Array(slots);
  }
  slot(seed: Buffer, key: string): number {
    return createHmac("sha256", seed).update(key).digest().readUInt32BE(0) % this.slots;
  }
  /** End of the window running in slot `i`, or null when there is none. */
  end(i: number, t: number): number | null {
    const e = this.epoch + this.ends[i]! * TICK_MS;
    return this.ends[i]! > 0 && e > t ? e : null;
  }
  /** Stops at the largest count, so a limit above that is enforced there instead of never. */
  exhausted(i: number, limit: number, t: number): boolean {
    return (this.end(i, t) === null ? 0 : this.counts[i]!) >= (limit === Infinity ? limit : Math.min(limit, MAX_U32));
  }
  add(i: number, windowSeconds: number, t: number): void {
    if (this.end(i, t) === null) {
      this.counts[i] = 0;
      this.ends[i] = Math.min(MAX_U32, Math.max(1, Math.ceil((t + windowSeconds * 1000 - this.epoch) / TICK_MS)));
      this.lastEnd = Math.max(this.lastEnd, this.end(i, t) ?? -Infinity);
    }
    if (this.counts[i]! < MAX_U32) this.counts[i]!++;
  }
}

/** What a full limiter counts on for one action, limit and window: the keys, and the attempts per IPv6 /48 and /29. */
type Overflow = { keys: SharedCounters; net48: SharedCounters; net29: SharedCounters };

/**
 * The IPv6 network in a key that names nothing but an address (as ipBucketKey writes it). Keys that also hold an email or
 * a client id do not match: the caller chooses that text and could name someone else's network in it.
 */
const V6_KEY = /^[^:]*(?::[^:]*)?:ip:(([0-9a-f]+):([0-9a-f]+):[0-9a-f]+):[0-9a-f]+::\/64(?::w|$)/;

/**
 * Fixed-window in-memory limiter. Single-process only. Expired windows are swept at most every 10 s. It holds at
 * most `maxKeys` exact counters; live counters are never dropped (that would reset enforcement). When it is full, new
 * keys share 2^20 overflow counters instead: a shared window counts at least every attempt of each key in it.
 * Each action has its own overflow counters (8 MB, plus 1 MB for the network budgets below; allocated when the action first
 * needs them, freed once all have expired), so a flood of one (say, password resets) does not refuse another (sign-in).
 * The key-to-counter mapping is random per process so nobody can aim at someone else's.
 *
 * To refuse a share of the new callers of one action, a flood has to use up that share of its overflow counters: `limit`
 * attempts each, so about 5 million counted attempts per window for 60% at a limit of 5. IPv6 makes the addresses for that
 * free, so while the limiter is full the per-address counters of one /48 (one site) may take at most 1/256 of it and those of
 * one /29 (the most a provider gets at RIPE without justifying it) at most 1/64: at a limit of 5, 20,480 and 81,920 attempts
 * per window, far above what one process serves to real users there. Beyond that only new callers from that network are
 * refused. IPv4 has no such budget: a whole /16 cannot take more than 1/16. A flood that large from many networks can still
 * refuse new callers of the action it hits, which only a shared limiter with its own eviction or an upstream filter avoids.
 */
export function memoryRateLimiter(now: () => Date = () => new Date(), maxKeys = 100_000): RateLimiter {
  return createMemoryRateLimiter({ now, maxKeys });
}

/** memoryRateLimiter with its sizes open to tests. Not part of the public API. */
export function createMemoryRateLimiter({ now, maxKeys, slots = OVERFLOW_SLOTS, tables = new Map() }: {
  now: () => Date;
  maxKeys: number;
  slots?: number;
  tables?: Map<string, Overflow>;
}): RateLimiter {
  type Bucket = { count: number; resetAt: number };
  const buckets = new Map<string, Bucket>();
  const seed = randomBytes(16);
  let nextSweep = 0;
  type Opts = RateLimitWindow & { action?: string };
  const allowed = () => ({ allowed: true, retryAfterSeconds: 0 });
  const refusal = (until: number, t: number) => ({ allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((until - t) / 1000)) });
  /**
   * The shared counters `key` counts on, each with its limit; none when it has (or can get) an own counter. A live shared
   * counter also applies after room frees up, so its count is not forgotten; the network budgets only while there is no room.
   */
  const shared = (key: string, w: Opts, t: number, create: boolean): Array<{ c: SharedCounters; i: number; limit: number }> => {
    const full = !buckets.has(key) && buckets.size >= maxKeys;
    if (!full && tables.size === 0) return [];
    const id = `${w.action ?? ""}:${w.limit}:${w.windowSeconds}`;
    let o = tables.get(id);
    if (!o) {
      if (!full || !create) return [];
      const nets = Math.ceil(slots / 16);
      o = { keys: new SharedCounters(slots, t), net48: new SharedCounters(nets, t), net29: new SharedCounters(nets, t) };
      tables.set(id, o);
    }
    const own = { c: o.keys, i: o.keys.slot(seed, key), limit: w.limit };
    if (!full) return own.c.end(own.i, t) === null ? [] : [own];
    const [, p48, hi, lo] = V6_KEY.exec(key) ?? [];
    if (!p48 || !lo) return [own];
    return [
      own,
      { c: o.net48, i: o.net48.slot(seed, p48), limit: (w.limit * slots) / 256 },
      { c: o.net29, i: o.net29.slot(seed, `${hi}:${parseInt(lo, 16) & 0xfff8}`), limit: (w.limit * slots) / 64 },
    ];
  };
  return {
    async consume(key, w) {
      const t = now().getTime();
      if (t >= nextSweep) {
        nextSweep = t + 10_000;
        for (const [k, b] of buckets) if (b.resetAt <= t) buckets.delete(k);
        for (const [k, o] of tables) if (Math.max(o.keys.lastEnd, o.net48.lastEnd, o.net29.lastEnd) <= t) tables.delete(k);
      }
      let b = buckets.get(key);
      if (!b || !(b.resetAt > t)) {
        const on = shared(key, w, t, true);
        if (on.length > 0) {
          // A refused attempt counts nowhere, so a network's refused flood does not use up the shared counters.
          const spent = on.find(({ c, i, limit }) => c.exhausted(i, limit, t));
          if (spent) return refusal(spent.c.end(spent.i, t) ?? t + w.windowSeconds * 1000, t);
          for (const { c, i } of on) c.add(i, w.windowSeconds, t);
          return allowed();
        }
        b = { count: 0, resetAt: t + w.windowSeconds * 1000 };
        buckets.set(key, b);
      }
      if (b.count >= w.limit) return refusal(b.resetAt, t);
      b.count++;
      return allowed();
    },
    async peek(key, w) {
      const t = now().getTime();
      const b = buckets.get(key);
      if (b && b.resetAt > t) return b.count < w.limit ? allowed() : refusal(b.resetAt, t);
      // Must see the network budgets too: callers that count only failures would otherwise go on unblocked and uncounted.
      const spent = shared(key, w, t, false).find(({ c, i, limit }) => c.exhausted(i, limit, t));
      return spent ? refusal(spent.c.end(spent.i, t) ?? t + w.windowSeconds * 1000, t) : allowed();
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
