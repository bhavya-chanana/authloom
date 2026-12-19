import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { AdapterConflictError } from "../../src/adapter.js";
import type { Session, User } from "../../src/types.js";

// The shared conformance suite (test/conformance) covers the full contract; these are quick sanity checks.
const d = new Date("2026-01-01T00:00:00Z");
const user = (id: string, email: string, tenantId = "t1"): User => ({
  id, tenantId, email, emailVerifiedAt: null, passwordHash: "h", name: null, image: null, metadata: {}, mfaEnabled: false, failedSignIns: 0, signInLockedAt: null, disabledAt: null, externalId: null, createdAt: d, updatedAt: d,
});
const session = (id: string, userId = "1", tokenHash = id): Session => ({
  id, userId, tenantId: "t1", tokenHash, amr: ["pwd"], expiresAt: d, lastUsedAt: d, ip: null, userAgent: null, createdAt: d,
});

describe("memory adapter", () => {
  it("copies on read and write", async () => {
    const a = memoryAdapter();
    const u = user("1", "a@b.co");
    await a.createUser(u);
    u.email = "mutated@b.co";
    const got = await a.getUserById("1");
    expect(got?.email).toBe("a@b.co");
    got!.email = "x";
    expect((await a.getUserByEmail("t1", "a@b.co"))?.id).toBe("1");
  });
  it("emails are unique per tenant only", async () => {
    const a = memoryAdapter();
    await a.createUser(user("1", "a@b.co"));
    await a.createUser(user("2", "a@b.co", "t2"));
    await expect(a.createUser(user("3", "a@b.co"))).rejects.toMatchObject({ field: "email" });
    expect((await a.getUserByEmail("t2", "a@b.co"))?.id).toBe("2");
    expect(await a.getUserByEmail("t3", "a@b.co")).toBeNull();
  });
  it("enforces uniqueness with camelCase fields", async () => {
    const a = memoryAdapter();
    await a.createSession(session("s1", "1", "h"));
    await expect(a.createSession(session("s2", "1", "h"))).rejects.toBeInstanceOf(AdapterConflictError);
    await expect(a.createSession(session("s2", "1", "h"))).rejects.toMatchObject({ field: "tokenHash" });
  });
  it("missing records are no-ops / null", async () => {
    const a = memoryAdapter();
    expect(await a.getUserById("x")).toBeNull();
    expect(await a.updateUser("x", { name: "n" })).toBeNull();
    expect(await a.updateSession("x", {})).toBeNull();
    expect(await a.markRefreshTokenUsed("x", d)).toBeNull();
    await expect(a.deleteUser("x")).resolves.toBeUndefined();
  });
  it("deleteExpiredSessions and deleteSessionsByUser except", async () => {
    const a = memoryAdapter();
    const mk = (id: string, exp: Date) => ({ ...session(id), expiresAt: exp });
    await a.createSession(mk("a", new Date(1000)));
    await a.createSession(mk("b", new Date(5000)));
    await a.createSession(mk("c", new Date(5000)));
    expect(await a.deleteExpiredSessions(new Date(1000))).toBe(1);
    await a.deleteSessionsByUser("1", "b");
    expect((await a.listSessionsByUser("1")).map((s) => s.id)).toEqual(["b"]);
  });
});
