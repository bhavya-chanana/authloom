import { describe, expect, it } from "vitest";
import { memoryRateLimiter } from "../../src/index.js";
import { code, PW, setup, verifiedSignUp } from "./helpers.js";

const KEY_RE = /^alk_[0-9A-Za-z]{12}_[0-9A-Za-z_-]{43}$/;

async function withUser(over: Parameters<typeof setup>[0] = {}) {
  const s = setup(over);
  const { user } = await verifiedSignUp(s.adapter, s.auth.signUp({ email: "a@b.co", password: PW }));
  return { ...s, user };
}

describe("apiKeys.create", () => {
  it("returns the key once, in the documented format, and stores only a hash of the secret", async () => {
    const { auth, adapter, user, events } = await withUser();
    const { apiKey, key } = await auth.apiKeys.create({ name: "ci", userId: user.id, scopes: ["read"] });
    expect(key).toMatch(KEY_RE);
    expect(apiKey).toMatchObject({ name: "ci", userId: user.id, scopes: ["read"], tenantId: "default", revokedAt: null, lastUsedAt: null, expiresAt: null });
    expect(apiKey.publicId).toBe(key.split("_")[1]);
    expect(apiKey).not.toHaveProperty("secretHash");
    const row = (await adapter.getApiKey(apiKey.id))!;
    const secret = key.slice("alk_".length + 12 + 1);
    expect(row.secretHash).toMatch(/^[0-9a-f]{64}$/);
    expect(JSON.stringify(row)).not.toContain(secret);
    expect(JSON.stringify(events)).not.toContain(secret);
    expect(events.find((e) => e.type === "api_key.created")).toMatchObject({ apiKeyId: apiKey.id, publicId: apiKey.publicId, userId: user.id });
  });

  it("makes unique keys and supports service keys", async () => {
    const { auth } = await withUser();
    const a = await auth.apiKeys.create({ name: "svc" });
    const b = await auth.apiKeys.create({ name: "svc" });
    expect(a.key).not.toBe(b.key);
    expect(a.apiKey.userId).toBeNull();
    expect((await auth.apiKeys.verify(a.key)).userId).toBeNull();
  });

  it("validates input", async () => {
    const { auth, user, clock } = await withUser();
    expect(await code(auth.apiKeys.create({ name: "  " }))).toBe("INVALID_REQUEST");
    expect(await code(auth.apiKeys.create({ name: "x".repeat(201) }))).toBe("INVALID_REQUEST");
    expect(await code(auth.apiKeys.create({ name: "x", scopes: ["has space"] }))).toBe("INVALID_SCOPE");
    expect(await code(auth.apiKeys.create({ name: "x", scopes: [""] }))).toBe("INVALID_SCOPE");
    expect(await code(auth.apiKeys.create({ name: "x", expiresAt: new Date(clock.now().getTime() - 1) }))).toBe("INVALID_REQUEST");
    expect(await code(auth.apiKeys.create({ name: "x", expiresAt: new Date("garbage") }))).toBe("INVALID_REQUEST");
    expect(await code(auth.apiKeys.create({ name: "x", userId: "nobody" }))).toBe("USER_NOT_FOUND");
    expect(await code(auth.apiKeys.create({ name: "x", userId: user.id }))).toBe("ok");
  });

  it("rejects an owner from another tenant", async () => {
    const { auth, user } = await withUser();
    await auth.tenants.create({ id: "acme", name: "Acme" });
    expect(await code(auth.tenant("acme").apiKeys.create({ name: "x", userId: user.id }))).toBe("USER_NOT_FOUND");
  });
});

describe("apiKeys.verify", () => {
  it("accepts a valid key and returns owner, tenant and scopes", async () => {
    const { auth, user } = await withUser();
    const { apiKey, key } = await auth.apiKeys.create({ name: "k", userId: user.id, scopes: ["a", "b"] });
    const r = await auth.apiKeys.verify(key);
    expect(r).toMatchObject({ userId: user.id, tenantId: "default", scopes: ["a", "b"] });
    expect(r.apiKey.id).toBe(apiKey.id);
    expect(r.apiKey).not.toHaveProperty("secretHash");
  });

  it("answers every kind of invalid key with the same error", async () => {
    const { auth, user, clock } = await withUser();
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const good = await auth.apiKeys.create({ name: "g", userId: user.id });
    const [pre, pid, secret] = [good.key.slice(0, 4), good.apiKey.publicId, good.key.slice(17)];
    const revoked = await auth.apiKeys.create({ name: "r" });
    await auth.apiKeys.revoke(revoked.apiKey.id);
    const expiring = await auth.apiKeys.create({ name: "e", expiresAt: new Date(clock.now().getTime() + 1000) });
    clock.advance(1000);
    const other = await auth.tenant("acme").apiKeys.create({ name: "o" });
    const { user: u2 } = await verifiedSignUp(auth.adapter, auth.signUp({ email: "d@b.co", password: PW }));
    const owned = await auth.apiKeys.create({ name: "d", userId: u2.id });
    await auth.disableUser(u2.id);

    const bad: Record<string, string> = {
      empty: "",
      garbage: "hello",
      prefixOnly: "alk_",
      shortSecret: `${pre}${pid}_abc`,
      wrongSecret: `${pre}${pid}_${"A".repeat(43)}`,
      unknownId: `${pre}${"Z".repeat(12)}_${secret}`,
      extraSuffix: `${good.key}x`,
      padded: ` ${good.key}`,
      revoked: revoked.key,
      expired: expiring.key,
      otherTenant: other.key,
      disabledOwner: owned.key,
      long: "alk_" + "a".repeat(500),
    };
    const results: Record<string, { code?: string; message?: string; status?: number }> = {};
    for (const [name, k] of Object.entries(bad)) {
      results[name] = await auth.apiKeys.verify(k).then(
        () => ({ code: "ok" }),
        (e: { code?: string; message?: string; status?: number }) => ({ code: e.code, message: e.message, status: e.status }),
      );
    }
    for (const [name, r] of Object.entries(results)) {
      expect(r, name).toEqual({ code: "INVALID_API_KEY", message: "Invalid API key", status: 401 });
    }
    // the good key is unaffected
    expect((await auth.apiKeys.verify(good.key)).userId).toBe(user.id);
  });

  it("rejects keys whose owner was deleted (cascade) and re-enabled owners work again", async () => {
    const { auth, user } = await withUser();
    const { key } = await auth.apiKeys.create({ name: "k", userId: user.id });
    await auth.disableUser(user.id);
    expect(await code(auth.apiKeys.verify(key))).toBe("INVALID_API_KEY");
    await auth.enableUser(user.id);
    expect(await code(auth.apiKeys.verify(key))).toBe("ok");
    await auth.deleteUser(user.id);
    expect(await code(auth.apiKeys.verify(key))).toBe("INVALID_API_KEY");
  });

  it("does not verify a key against another tenant", async () => {
    const { auth } = await withUser();
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const { key } = await auth.apiKeys.create({ name: "k" });
    expect(await code(auth.tenant("acme").apiKeys.verify(key))).toBe("INVALID_API_KEY");
    expect(await code(auth.apiKeys.verify(key))).toBe("ok");
  });

  it("enforces expiry at the boundary and revocation immediately", async () => {
    const { auth, clock } = await withUser();
    const { apiKey, key } = await auth.apiKeys.create({ name: "k", expiresAt: new Date(clock.now().getTime() + 5000) });
    clock.advance(4999);
    expect(await code(auth.apiKeys.verify(key))).toBe("ok");
    clock.advance(1);
    expect(await code(auth.apiKeys.verify(key))).toBe("INVALID_API_KEY");
    const b = await auth.apiKeys.create({ name: "b" });
    expect(await code(auth.apiKeys.verify(b.key))).toBe("ok");
    await auth.apiKeys.revoke(b.apiKey.id);
    expect(await code(auth.apiKeys.verify(b.key))).toBe("INVALID_API_KEY");
    void apiKey;
  });

  it("checks scopes, with RBAC-style wildcards, and throws INSUFFICIENT_SCOPE", async () => {
    const { auth } = await withUser();
    const { key } = await auth.apiKeys.create({ name: "k", scopes: ["posts:read", "files:*"] });
    expect(await code(auth.apiKeys.verify(key, { scopes: ["posts:read"] }))).toBe("ok");
    expect(await code(auth.apiKeys.verify(key, { scopes: ["files:upload", "posts:read"] }))).toBe("ok");
    expect(await code(auth.apiKeys.verify(key, { scopes: ["posts:write"] }))).toBe("INSUFFICIENT_SCOPE");
    expect(await code(auth.apiKeys.verify(key, { scopes: ["posts:read", "admin"] }))).toBe("INSUFFICIENT_SCOPE");
    const none = await auth.apiKeys.create({ name: "n" });
    expect(await code(auth.apiKeys.verify(none.key, { scopes: ["x"] }))).toBe("INSUFFICIENT_SCOPE");
    const star = await auth.apiKeys.create({ name: "s", scopes: ["*"] });
    expect(await code(auth.apiKeys.verify(star.key, { scopes: ["anything:at:all"] }))).toBe("ok");
    // a valid key with the wrong scope must not be told apart by status from "no such key" only via 401 vs 403 (key is proven valid)
    expect((await auth.apiKeys.verify(key).catch(() => null))!.scopes).toEqual(["posts:read", "files:*"]);
  });

  it("throttles lastUsedAt writes to once a minute", async () => {
    const { auth, adapter, clock } = await withUser();
    const { apiKey, key } = await auth.apiKeys.create({ name: "k" });
    const t0 = clock.now().getTime();
    await auth.apiKeys.verify(key);
    expect((await adapter.getApiKey(apiKey.id))!.lastUsedAt!.getTime()).toBe(t0);
    clock.advance(30_000);
    await auth.apiKeys.verify(key);
    expect((await adapter.getApiKey(apiKey.id))!.lastUsedAt!.getTime()).toBe(t0);
    clock.advance(30_000);
    await auth.apiKeys.verify(key);
    expect((await adapter.getApiKey(apiKey.id))!.lastUsedAt!.getTime()).toBe(t0 + 60_000);
    expect((await auth.apiKeys.get(apiKey.id))!.lastUsedAt!.getTime()).toBe(t0 + 60_000);
  });

  it("a failing lastUsedAt write does not fail verification", async () => {
    const { auth, adapter } = await withUser();
    const { key } = await auth.apiKeys.create({ name: "k" });
    adapter.touchApiKey = async () => {
      throw new Error("db down");
    };
    expect(await code(auth.apiKeys.verify(key))).toBe("ok");
  });

  it("emits verify_failed events without the secret and revoked once", async () => {
    const { auth, events } = await withUser();
    const { apiKey, key } = await auth.apiKeys.create({ name: "k" });
    const secret = key.slice(17);
    await auth.apiKeys.verify(`alk_${apiKey.publicId}_${"B".repeat(43)}`, { ip: "1.2.3.4" }).catch(() => undefined);
    await auth.apiKeys.verify("nonsense").catch(() => undefined);
    await auth.apiKeys.revoke(apiKey.id);
    await auth.apiKeys.revoke(apiKey.id);
    const failed = events.filter((e) => e.type === "api_key.verify_failed");
    expect(failed).toMatchObject([
      { reason: "bad_secret", publicId: apiKey.publicId, ip: "1.2.3.4" },
      { reason: "malformed", publicId: null, ip: null },
    ]);
    expect(events.filter((e) => e.type === "api_key.revoked")).toHaveLength(1);
    expect(JSON.stringify(events)).not.toContain(secret);
    expect(JSON.stringify(events)).not.toContain("BBBBBBBB");
  });
});

describe("apiKeys rate limiting", () => {
  it("blocks an IP after too many failures, before comparing, and still allows other IPs", async () => {
    const { auth, clock } = await withUser({
      rateLimit: { limiter: memoryRateLimiter(() => new Date(Date.UTC(2026, 0, 1))), limits: { apiKey: { limit: 3, windowSeconds: 60 } } },
    });
    const { key } = await auth.apiKeys.create({ name: "k" });
    const bad = `alk_${"Q".repeat(12)}_${"R".repeat(43)}`;
    for (let i = 0; i < 3; i++) expect(await code(auth.apiKeys.verify(bad, { ip: "9.9.9.9" }))).toBe("INVALID_API_KEY");
    // exhausted: even the correct key from this IP is refused up front
    const err = await auth.apiKeys.verify(key, { ip: "9.9.9.9" }).catch((e: { code: string; details?: { retryAfterSeconds?: number } }) => e);
    expect((err as { code: string }).code).toBe("RATE_LIMITED");
    expect((err as { details?: { retryAfterSeconds?: number } }).details?.retryAfterSeconds).toBeGreaterThan(0);
    expect(await code(auth.apiKeys.verify(key, { ip: "8.8.8.8" }))).toBe("ok");
    expect(await code(auth.apiKeys.verify(key))).toBe("ok");
    void clock;
  });

  it("only failures count: many successful verifies never trip the limiter", async () => {
    const { auth } = await withUser({ rateLimit: { limits: { apiKey: { limit: 3, windowSeconds: 60 } } } });
    const { key } = await auth.apiKeys.create({ name: "k" });
    for (let i = 0; i < 20; i++) expect(await code(auth.apiKeys.verify(key, { ip: "7.7.7.7" }))).toBe("ok");
  });

  it("without a limiter nothing is limited", async () => {
    const { auth } = await withUser({ rateLimit: { limiter: false } });
    for (let i = 0; i < 100; i++) expect(await code(auth.apiKeys.verify("bad", { ip: "1.1.1.1" }))).toBe("INVALID_API_KEY");
  });

  it("an exhausted limiter is checked per tenant", async () => {
    const { auth } = await withUser({ rateLimit: { limits: { apiKey: { limit: 1, windowSeconds: 60 } } } });
    await auth.tenants.create({ id: "acme", name: "Acme" });
    await auth.apiKeys.verify("bad", { ip: "5.5.5.5" }).catch(() => undefined);
    expect(await code(auth.apiKeys.verify("bad", { ip: "5.5.5.5" }))).toBe("RATE_LIMITED");
    expect(await code(auth.tenant("acme").apiKeys.verify("bad", { ip: "5.5.5.5" }))).toBe("INVALID_API_KEY");
  });
});

describe("apiKeys management", () => {
  it("lists, filters by owner and never exposes secret hashes", async () => {
    const { auth, user } = await withUser();
    const { user: u2 } = await verifiedSignUp(auth.adapter, auth.signUp({ email: "c@b.co", password: PW }));
    const a = await auth.apiKeys.create({ name: "a", userId: user.id });
    const b = await auth.apiKeys.create({ name: "b", userId: u2.id });
    const c = await auth.apiKeys.create({ name: "c" });
    expect((await auth.apiKeys.list()).map((k) => k.id).sort()).toEqual([a.apiKey.id, b.apiKey.id, c.apiKey.id].sort());
    expect((await auth.apiKeys.list({ userId: u2.id })).map((k) => k.id)).toEqual([b.apiKey.id]);
    for (const k of await auth.apiKeys.list()) expect(k).not.toHaveProperty("secretHash");
    await auth.apiKeys.revoke(a.apiKey.id);
    expect((await auth.apiKeys.list()).find((k) => k.id === a.apiKey.id)!.revokedAt).toBeInstanceOf(Date);
  });

  it("is tenant scoped for get, list and revoke", async () => {
    const { auth } = await withUser();
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const { apiKey, key } = await auth.apiKeys.create({ name: "k" });
    const acme = auth.tenant("acme");
    expect(await acme.apiKeys.get(apiKey.id)).toBeNull();
    expect(await acme.apiKeys.list()).toEqual([]);
    expect(await acme.apiKeys.revoke(apiKey.id)).toBeNull();
    expect(await code(auth.apiKeys.verify(key))).toBe("ok");
    expect((await auth.apiKeys.get(apiKey.id))!.id).toBe(apiKey.id);
    expect(await auth.apiKeys.get("missing")).toBeNull();
    expect(await auth.apiKeys.revoke("missing")).toBeNull();
  });

  it("revoke is idempotent and keeps the first revocation time", async () => {
    const { auth, clock } = await withUser();
    const { apiKey } = await auth.apiKeys.create({ name: "k" });
    const first = await auth.apiKeys.revoke(apiKey.id);
    clock.advance(5000);
    const second = await auth.apiKeys.revoke(apiKey.id);
    expect(first!.revokedAt).toEqual(second!.revokedAt);
  });

  it("deleting a tenant removes its keys", async () => {
    const { auth, adapter } = await withUser();
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const { apiKey, key } = await auth.tenant("acme").apiKeys.create({ name: "k" });
    await auth.tenants.delete("acme");
    expect(await adapter.getApiKey(apiKey.id)).toBeNull();
    expect(await code(auth.apiKeys.verify(key))).toBe("INVALID_API_KEY");
  });

  it("the tenant guard applies: unknown tenants throw TENANT_NOT_FOUND", async () => {
    const { auth } = await withUser();
    expect(await code(auth.tenant("ghost").apiKeys.create({ name: "k" }))).toBe("TENANT_NOT_FOUND");
  });
});
