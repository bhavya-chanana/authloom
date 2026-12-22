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
const MAX_U32 = 2 ** 32 - 1;
/** Longer keys (they hold caller text, like an email) are stored by their hash, so a flood of them cannot take gigabytes. */
const MAX_KEY_LENGTH = 256;
const SWEEP_MS = 10_000;

/**
 * A fixed number of counters in typed arrays, each with its own window. Several keys can share one, so a counter holds at
 * least the attempts of each of them. Untouched pages cost no memory.
 */
class SharedCounters {
  private readonly counts: Uint32Array;
  /** End of each counter's window in Unix seconds (32 bits last until 2106), rounded up so none ends early (see capEnds for the one exception); 0 = no window. */
  private readonly ends: Uint32Array;
  /** When the last window in here ends, in ms. */
  lastEnd = 0;
  constructor(private readonly slots: number, private readonly windowSeconds: number) {
    this.counts = new Uint32Array(slots);
    this.ends = new Uint32Array(slots);
  }
  slot(seed: Buffer, key: string): number {
    return createHmac("sha256", seed).update(key).digest().readUInt32BE(0) % this.slots;
  }
  /** End (in ms) of the window running in slot `i`, or null when there is none. */
  end(i: number, t: number): number | null {
    const e = this.ends[i]! * 1000;
    return e > 0 && e > t ? e : null;
  }
  /** The stored end of a window that starts at `t`; 0 for a window without a length, which counts nothing (as an own counter does). */
  private endFrom(t: number): number {
    return this.windowSeconds > 0 ? Math.min(MAX_U32, Math.max(1, Math.ceil(t / 1000 + this.windowSeconds))) : 0;
  }
  /** No window may end later than one that starts now. Only finds any after the clock was set back, so it rarely has to look.
   * Which of the two times was wrong is unknown then: if the clock later jumps forward again, a capped window ends early by that step. */
  capEnds(t: number): void {
    const max = this.endFrom(t);
    if (this.lastEnd <= max * 1000) return;
    for (let i = 0; i < this.slots; i++) if (this.ends[i]! > max) this.ends[i] = max;
    this.lastEnd = max * 1000;
  }
  /** Stops at the largest count, so a limit above that is enforced there instead of never. */
  exhausted(i: number, limit: number, t: number): boolean {
    return (this.end(i, t) === null ? 0 : this.counts[i]!) >= (limit === Infinity ? limit : Math.min(limit, MAX_U32));
  }
  add(i: number, t: number): void {
    if (this.end(i, t) === null) {
      this.counts[i] = 0;
      this.ends[i] = this.endFrom(t);
      this.lastEnd = Math.max(this.lastEnd, this.ends[i]! * 1000);
    }
    if (this.counts[i]! < MAX_U32) this.counts[i]!++;
  }
}

/** What a full limiter counts on for one action, limit and window: the keys, and the attempts per IPv6 /48 and /29. */
type Overflow = { keys: SharedCounters; net48: SharedCounters; net29: SharedCounters };
type Bucket = { count: number; resetAt: number };

/**
 * The IPv6 network in a key that names nothing but an address (as ipBucketKey writes it). Keys that also hold an email or
 * a client id do not match: the caller chooses that text and could name someone else's network in it.
 */
const V6_KEY = /^[^:]*(?::[^:]*)?:ip:(([0-9a-f]+):([0-9a-f]+):[0-9a-f]+):[0-9a-f]+::\/64(?::w|$)/;

/**
 * Fixed-window in-memory limiter. Single-process only. Expired windows are swept at most every 10 s. It holds at most
 * `maxKeys` exact counters, under keys of at most 256 characters (a longer one by its hash); live counters are never
 * dropped (that would reset enforcement). When it is full, new keys share 2^20 overflow counters instead: a shared window
 * counts at least every attempt of each key in it and ends up to a second late. Each action has its own overflow counters
 * (8 MB, plus 1 MB for the network budgets below; allocated when the action first needs them, freed once all have
 * expired), so a flood of one (say, password resets) does not refuse another (sign-in). The key-to-counter mapping is
 * random per process so nobody can aim at someone else's.
 *
 * To refuse a share of the new callers of one action, a flood has to use up a like share of its overflow counters: `limit`
 * attempts each, so millions per window at a limit of 5. IPv6 makes the addresses for that free, so while the limiter is full
 * the per-address counters of one /48 (one site) may take at most 1/256 of it and those of one /29 (the most a provider gets
 * at RIPE without justifying it) at most 1/64: at a limit of 5, 20,480 and 81,920 attempts per window, far above what one
 * process serves to real users there. Beyond that only new callers from that network are refused. IPv4 has no such budget: a
 * whole /16 has 1/16 as many addresses as there are counters.
 *
 * The budgets cover the per-address keys only. Password reset, magic link, email verification and sign-in also count one
 * or two keys with an email the caller chooses, and a caller is refused when any of their keys is. So the most one
 * network can make those refuse of everyone else's new requests is about 1.5% from a /48, 6% from a /29 and 21% from an
 * IPv4 /16 (4%, 13% and 41% for sign-in with neither a lock nor a CAPTCHA, which counts a third key). A large flood from
 * many networks can refuse more, which only a shared limiter with its own eviction or an upstream filter avoids.
 */
export function memoryRateLimiter(now: () => Date = () => new Date(), maxKeys = 100_000): RateLimiter {
  return createMemoryRateLimiter({ now, maxKeys });
}

/** memoryRateLimiter with its sizes open to tests. Not part of the public API. */
export function createMemoryRateLimiter({ now, maxKeys, slots = OVERFLOW_SLOTS, tables = new Map(), buckets = new Map(), seed = randomBytes(16) }: {
  now: () => Date;
  maxKeys: number;
  slots?: number;
  tables?: Map<string, Overflow>;
  buckets?: Map<string, Bucket>;
  seed?: Buffer;
}): RateLimiter {
  let nextSweep = 0;
  type Opts = RateLimitWindow & { action?: string };
  const allowed = () => ({ allowed: true, retryAfterSeconds: 0 });
  const refusal = (until: number, t: number) => ({ allowed: false, retryAfterSeconds: Math.max(1, Math.ceil((until - t) / 1000)) });
  /** The name `key` is counted under. A seeded hash, so no caller can pick text that is another key's name; UTF-16 keeps all keys apart. */
  const nameOf = (key: string) =>
    key.length > MAX_KEY_LENGTH ? `#${createHmac("sha256", seed).update(Buffer.from(key, "utf16le")).digest("hex")}` : key;
  /** Frees what has expired, at most every 10 s (or at once when the clock was set back). Both calls do it, so both see the same room. */
  const sweep = (t: number): void => {
    if (t < nextSweep && t >= nextSweep - SWEEP_MS) return;
    nextSweep = t + SWEEP_MS;
    for (const [k, b] of buckets) if (b.resetAt <= t) buckets.delete(k);
    for (const [k, o] of tables) {
      const all = [o.keys, o.net48, o.net29];
      for (const c of all) c.capEnds(t);
      if (all.every((c) => c.lastEnd <= t)) tables.delete(k);
    }
  };
  /**
   * The shared counters a key counts on, each with its limit; none when it has (or can get) an own counter. A live shared
   * counter also applies after room frees up, so its count is not forgotten; the network budgets only while there is no room.
   * `key` is the name it is counted under, `raw` the key as given: a hash no longer shows the network.
   */
  const shared = (key: string, raw: string, w: Opts, t: number, create: boolean): Array<{ c: SharedCounters; i: number; limit: number }> => {
    const full = !buckets.has(key) && buckets.size >= maxKeys;
    if (!full && tables.size === 0) return [];
    const id = `${w.action ?? ""}:${w.limit}:${w.windowSeconds}`;
    let o = tables.get(id);
    if (!o) {
      if (!full || !create) return [];
      const nets = Math.ceil(slots / 16);
      o = { keys: new SharedCounters(slots, w.windowSeconds), net48: new SharedCounters(nets, w.windowSeconds), net29: new SharedCounters(nets, w.windowSeconds) };
      tables.set(id, o);
    }
    const own = { c: o.keys, i: o.keys.slot(seed, key), limit: w.limit };
    if (!full) return own.c.end(own.i, t) === null ? [] : [own];
    const [, p48, hi, lo] = V6_KEY.exec(raw) ?? [];
    if (!p48 || !lo) return [own];
    return [
      own,
      { c: o.net48, i: o.net48.slot(seed, p48), limit: (w.limit * slots) / 256 },
      { c: o.net29, i: o.net29.slot(seed, `${hi}:${parseInt(lo, 16) & 0xfff8}`), limit: (w.limit * slots) / 64 },
    ];
  };
  return {
    async consume(raw, w) {
      const t = now().getTime();
      sweep(t);
      const key = nameOf(raw);
      let b = buckets.get(key);
      if (!b || !(b.resetAt > t)) {
        const on = shared(key, raw, w, t, true);
        if (on.length > 0) {
          // A refused attempt counts nowhere, so a network's refused flood does not use up the shared counters.
          const spent = on.find(({ c, i, limit }) => c.exhausted(i, limit, t));
          if (spent) return refusal(spent.c.end(spent.i, t) ?? t + w.windowSeconds * 1000, t);
          for (const { c, i } of on) c.add(i, t);
          return allowed();
        }
        b = { count: 0, resetAt: t + w.windowSeconds * 1000 };
        buckets.set(key, b);
      }
      if (b.count >= w.limit) return refusal(b.resetAt, t);
      b.count++;
      return allowed();
    },
    async peek(raw, w) {
      const t = now().getTime();
      sweep(t);
      const key = nameOf(raw);
      const b = buckets.get(key);
      if (b && b.resetAt > t) return b.count < w.limit ? allowed() : refusal(b.resetAt, t);
      // Must see the network budgets too: callers that count only failures would otherwise go on unblocked and uncounted.
      const spent = shared(key, raw, w, t, false).find(({ c, i, limit }) => c.exhausted(i, limit, t));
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
