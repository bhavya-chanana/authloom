// Security review 2026-12, finding 3: a flood of one action past the in-memory limiter's cap must not refuse everyone else.
import { describe, expect, it } from "vitest";
import { createMemoryRateLimiter, memoryRateLimiter } from "../../src/core/rate-limit.js";
import type { RateLimiter } from "../../src/index.js";

const HOUR = 3600_000;
const RESET = { limit: 5, windowSeconds: 3600, action: "passwordReset" };
const ipKey = (ip: string, action = "passwordReset") => `${action}:default:ip:${ip}:w3600`;
const hex = (n: number) => n.toString(16);

/** `n` addresses of a flood, `times` attempts each; returns how many attempts got through. */
async function flood(rl: RateLimiter, n: number, times: number, addr: (i: number) => string, w = RESET): Promise<number> {
  let served = 0;
  for (let i = 0; i < n; i++) for (let j = 0; j < times; j++) if ((await rl.consume(ipKey(addr(i)), w)).allowed) served++;
  return served;
}
/** How many of `n` new callers are refused. */
async function refused(rl: RateLimiter, n: number, addr: (i: number) => string, w = RESET): Promise<number> {
  let r = 0;
  for (let i = 0; i < n; i++) if (!(await rl.consume(ipKey(addr(i)), w)).allowed) r++;
  return r;
}
const innocent = (i: number) => `198.51.${i >> 8}.${i & 255}`;
const anywhere = (i: number) => `${hex(0x2400 + (i % 1009))}:${hex(i % 65521)}:${hex(i >> 8)}:${hex(i & 255)}::/64`;

describe("memoryRateLimiter under a flood of one action", () => {
  it("still serves nearly every new caller of that action", async () => {
    const rl = memoryRateLimiter(undefined, 1000);
    await flood(rl, 150_000, 1, anywhere);
    expect(await refused(rl, 1000, innocent)).toBeLessThan(10);
  });

  // The rest uses a small table (4,096 counters: /48 budget 16 counters' worth of attempts, /29 budget 64) to stay quick, and a
  // fixed seed: with so few counters, two networks would share one in about 1 of 200 runs.
  const small = (o: { now?: () => Date; maxKeys?: number; slots?: number; tables?: Map<string, unknown>; buckets?: Map<string, unknown> } = {}): RateLimiter =>
    createMemoryRateLimiter({ ...(o as Parameters<typeof createMemoryRateLimiter>[0]), now: o.now ?? (() => new Date()), maxKeys: o.maxKeys ?? 1, slots: o.slots ?? 4096, seed: Buffer.alloc(16, 7) });
  const full = async (o: Parameters<typeof small>[0] = {}) => {
    const rl = small(o);
    for (let i = 0; i < (o.maxKeys ?? 1); i++) await rl.consume(`filler${i}`, { limit: 1, windowSeconds: 86_400 });
    return rl;
  };

  it("a flood from one IPv6 /48 stops at its own budget and leaves others served, also in the same /29", async () => {
    const rl = await full();
    expect(await flood(rl, 5000, 5, (i) => `2001:db8:1:${hex(i)}::/64`)).toBe(16 * 5);
    expect(await refused(rl, 200, innocent)).toBeLessThan(8);
    expect(await refused(rl, 40, (i) => `2001:db8:${hex(0x100 + i)}:1::/64`)).toBeLessThan(10);
  });
  it("a flood from one IPv6 /29 stops at its own budget and leaves others served", async () => {
    const rl = await full();
    expect(await flood(rl, 5000, 5, (i) => `2001:${hex(0xdb8 + (i & 7))}:${hex(i)}:1::/64`)).toBe(64 * 5);
    expect(await refused(rl, 200, innocent)).toBeLessThan(24);
    expect(await refused(rl, 200, (i) => `2001:${hex(0x1000 + 8 * i)}:1:1::/64`)).toBeLessThan(24);
    // The /29s right below and above it too.
    expect(await refused(rl, 40, (i) => `2001:${hex(0xdb0 + (i & 7))}:${hex(i)}:1::/64`)).toBeLessThan(10);
    expect(await refused(rl, 40, (i) => `2001:${hex(0xdc0 + (i & 7))}:${hex(i)}:1::/64`)).toBeLessThan(10);
  });
  it("network budgets do not apply while there is room, nor to a key with its own counter", async () => {
    const rl = small({ maxKeys: 5000 });
    expect(await flood(rl, 5000, 1, (i) => `2001:db8:1:${hex(i)}::/64`)).toBe(5000);
    await flood(rl, 5000, 1, (i) => `2001:db8:1:${hex(5000 + i)}::/64`); // full now: this spends the /48 budget
    expect((await rl.consume(ipKey("2001:db8:1:ffff::/64"), RESET)).allowed).toBe(false);
    for (let j = 0; j < 4; j++) expect((await rl.consume(ipKey("2001:db8:1:7::/64"), RESET)).allowed).toBe(true);
    expect((await rl.consume(ipKey("2001:db8:1:7::/64"), RESET)).allowed).toBe(false);
  });
  it("a key that keeps its shared counter after room frees up is held to its own limit only", async () => {
    let now = 0;
    const rl = small({ now: () => new Date(now) });
    await rl.consume("short", { limit: 1, windowSeconds: 5 });
    const k = ipKey("2001:db8:1:ffff::/64");
    expect((await rl.consume(k, RESET)).allowed).toBe(true);
    await flood(rl, 200, 1, (i) => `2001:db8:1:${hex(i)}::/64`);
    expect((await rl.consume(k, RESET)).allowed).toBe(false); // the /48 budget
    now += 20_000; // "short" is swept
    let ok = 0;
    for (let i = 0; i < 10; i++) if ((await rl.consume(k, RESET)).allowed) ok++;
    expect(ok).toBeGreaterThan(0);
    expect(ok).toBeLessThanOrEqual(4);
  });
  it("peek reports an exhausted network budget and counts nothing", async () => {
    const rl = await full();
    const k = ipKey("2001:db8:1:ffff::/64");
    for (let i = 0; i < 1000; i++) expect((await rl.peek!(k, RESET)).allowed).toBe(true);
    await flood(rl, 1000, 1, (i) => `2001:db8:1:${hex(i)}::/64`);
    const p = await rl.peek!(k, RESET);
    expect(p.allowed).toBe(false);
    expect(p.retryAfterSeconds).toBeGreaterThan(3500);
    expect((await rl.consume(k, RESET)).allowed).toBe(false);
  });
  it("peek frees expired counters like consume, so it does not refuse on a network budget once there is room", async () => {
    let now = 0;
    const rl = small({ now: () => new Date(now), maxKeys: 50 });
    for (let i = 0; i < 50; i++) await rl.consume(`filler${i}`, { limit: 1, windowSeconds: 5 });
    await flood(rl, 1000, 1, (i) => `2001:db8:1:${hex(i)}::/64`); // spends the /48 budget
    const k = ipKey("2001:db8:1:ffff::/64");
    expect((await rl.peek!(k, RESET)).allowed).toBe(false);
    now += 20_000; // all own counters expired
    expect((await rl.peek!(k, RESET)).allowed).toBe(true);
    expect((await rl.consume(k, RESET)).allowed).toBe(true);
  });
  it("text chosen by the caller cannot spend another network's budget", async () => {
    const rl = await full();
    for (let i = 0; i < 1000; i++) {
      await rl.consume(`passwordReset:default:email:a${i}@b.co:ip:2001:db8:1:1::/64:w3600`, RESET);
      await rl.consume(`clientAuth:default:client:${i}:ip:2001:db8:1:1::/64:w3600`, RESET);
    }
    expect(await refused(rl, 60, (i) => `2001:db8:1:${hex(i)}::/64`)).toBeLessThan(6);
  });
  it("stores long keys by a hash: bounded memory, still one exact counter each, same network budgets", async () => {
    const buckets = new Map<string, unknown>();
    const rl = small({ maxKeys: 1000, buckets });
    const w = { ...RESET, limit: 2 };
    const long = "x".repeat(90_000);
    for (let j = 0; j < 2; j++)
      for (let i = 0; i < 100; i++) expect((await rl.consume(`passwordReset:default:email:${long}${i}:w3600`, w)).allowed).toBe(true);
    for (let i = 0; i < 100; i++) {
      expect((await rl.peek!(`passwordReset:default:email:${long}${i}:w3600`, w)).allowed).toBe(false);
      expect((await rl.consume(`passwordReset:default:email:${long}${i}:w3600`, w)).allowed).toBe(false);
    }
    // Differ only in a lone surrogate, which UTF-8 cannot tell apart.
    for (const c of ["\ud800", "\ud801"]) for (let j = 0; j < 2; j++) expect((await rl.consume(long + c, w)).allowed).toBe(true);
    expect(buckets.size).toBe(102);
    expect(Math.max(...[...buckets.keys()].map((k) => k.length))).toBeLessThanOrEqual(256);

    const f = await full();
    const tenant = "t".repeat(300);
    for (let i = 0; i < 1000; i++) await f.consume(`passwordReset:default:email:${"x".repeat(300)}${i}:ip:2001:db8:1:1::/64:w3600`, RESET);
    let served = 0; // a long tenant id does not take an address out of its network's budget
    for (let i = 0; i < 1000; i++) if ((await f.consume(`passwordReset:${tenant}:ip:2001:db8:1:${hex(i)}::/64:w3600`, RESET)).allowed) served++;
    expect(served).toBe(16 * 5);
  });

  it("a key's own limit holds while full, whatever else is counted", async () => {
    let now = 0;
    const rl = await full({ now: () => new Date(now) });
    const w = { limit: 20, windowSeconds: 86_400, action: "mfaFailure" };
    let ok = 0;
    for (let i = 0; i < 500; i++) {
      now += 1000;
      if ((await rl.consume("t:mfa:user:u1:w86400", w)).allowed) ok++;
      await rl.consume(`t:mfa:user:other${i}:w86400`, w);
    }
    expect(ok).toBeLessThanOrEqual(20);
    expect(ok).toBeGreaterThan(15);
    expect((await rl.peek!("t:mfa:user:u1:w86400", w)).allowed).toBe(false);
  });
  it("a shared window never ends early and at most a second late, also with sub-second windows and a clock that steps back", async () => {
    for (const windowSeconds of [0.25, 1, 3600, 30 * 86_400]) {
      const t0 = 1_700_000_000_123;
      let now = t0;
      const rl = await full({ now: () => new Date(now), slots: 2 ** 20 }); // the three keys must not share a counter
      const w = { limit: 1, windowSeconds };
      await rl.consume("other", w); // creates the table, 37 ms before k
      now += 37;
      const start = now;
      expect((await rl.consume("k", w)).allowed).toBe(true);
      now = start + windowSeconds * 1000 - 1;
      expect((await rl.consume("k", w)).allowed).toBe(false);
      now = t0 - HOUR;
      expect((await rl.consume("k", w)).allowed).toBe(false);
      expect((await rl.consume("back", w)).allowed).toBe(true); // first used while the clock is behind
      expect((await rl.consume("back", w)).allowed).toBe(false);
      now = start + windowSeconds * 1000 + 1000;
      expect((await rl.consume("k", w)).allowed).toBe(true);
    }
  });
  it("does not end late after a clock correction, and frees what the wrong clock left behind", async () => {
    const YEAR = 365 * 86_400_000;
    const T = 1_700_000_000_123;
    let now = T + YEAR;
    const tables = new Map<string, unknown>();
    const rl = createMemoryRateLimiter({ now: () => new Date(now), maxKeys: 1, tables: tables as never }); // "bad" and "good" must not share a counter
    const w = { limit: 1, windowSeconds: 3600 };
    await rl.consume("filler", { limit: 1, windowSeconds: 10 * YEAR });
    expect((await rl.consume("bad", w)).allowed).toBe(true); // creates the table while the clock is a year ahead
    now = T;
    expect((await rl.consume("good", w)).allowed).toBe(true);
    for (const k of ["bad", "good"]) {
      const r = await rl.consume(k, w);
      expect(r.allowed).toBe(false);
      expect(r.retryAfterSeconds).toBeGreaterThanOrEqual(3600);
      expect(r.retryAfterSeconds).toBeLessThanOrEqual(3601);
    }
    now = T + HOUR - 1;
    for (const k of ["bad", "good"]) expect((await rl.consume(k, w)).allowed).toBe(false);
    now = T + HOUR + 1000;
    for (const k of ["bad", "good"]) expect((await rl.peek!(k, w)).allowed).toBe(true);
    now += 10_000; // the next sweep
    await rl.peek!("good", w);
    expect(tables.size).toBe(0);
  });
  it("odd limits and windows behave as with an own counter", async () => {
    const rl = await full();
    const run = async (limit: number, windowSeconds = 60) => {
      let ok = 0;
      for (let i = 0; i < 10; i++) if ((await rl.consume("k", { limit, windowSeconds })).allowed) ok++;
      return ok;
    };
    expect(await run(0)).toBe(0);
    expect(await run(-1)).toBe(0);
    expect(await run(2.5)).toBe(3);
    expect(await run(Infinity)).toBe(10);
    expect(await run(2 ** 40)).toBe(10);
    expect(await run(3, Infinity)).toBe(3);
    for (const windowSeconds of [0, -5, NaN]) expect(await run(1, windowSeconds)).toBe(10); // no window: nothing to count in
  });
  it("frees an action's shared counters once all of them expired, and only then", async () => {
    let now = 0;
    const tables = new Map<string, unknown>();
    const rl = await full({ now: () => new Date(now), tables });
    expect(tables.size).toBe(0);
    await rl.peek!("k", RESET);
    expect(tables.size).toBe(0); // looking allocates nothing
    await rl.consume("a", RESET);
    now += HOUR / 2;
    await rl.consume("b", RESET);
    await rl.consume("c", { ...RESET, action: "signUp" });
    expect(tables.size).toBe(2);
    now += HOUR / 2 + 11_000;
    await rl.consume("filler0", RESET); // any request may sweep
    expect(tables.size).toBe(2);
    now += HOUR / 2;
    await rl.consume("filler0", RESET);
    expect(tables.size).toBe(0);
  });
  it("keeps the shared counters while only a network window is still running", async () => {
    let now = 0;
    const rl = await full({ now: () => new Date(now), slots: 1 }); // every key on one counter; a network budget of one attempt
    await rl.consume(ipKey("198.51.100.1"), RESET);
    now += HOUR / 2;
    expect((await rl.consume(ipKey("2001:db8:1:1::/64"), RESET)).allowed).toBe(true); // its network windows end half an hour after the key window
    now += HOUR / 2 + 11_000;
    expect((await rl.consume(ipKey("2001:db8:1:2::/64"), RESET)).allowed).toBe(false);
    expect((await rl.consume(ipKey("198.51.100.1"), RESET)).allowed).toBe(true);
  });
});
