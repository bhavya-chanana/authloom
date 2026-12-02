import { describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { AdapterConflictError } from "../../src/adapter.js";
import type { User } from "../../src/types.js";

const d = new Date("2026-01-01T00:00:00Z");
const user = (id: string, email: string): User => ({
  id, email, emailVerifiedAt: null, passwordHash: "h", name: null, image: null, metadata: {}, disabledAt: null, createdAt: d, updatedAt: d,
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
    expect((await a.getUserByEmail("a@b.co"))?.id).toBe("1");
  });
  it("enforces uniqueness", async () => {
    const a = memoryAdapter();
    await a.createUser(user("1", "a@b.co"));
    await expect(a.createUser(user("2", "a@b.co"))).rejects.toBeInstanceOf(AdapterConflictError);
    await a.createSession({ id: "s1", userId: "1", tokenHash: "h", expiresAt: d, lastUsedAt: d, ip: null, userAgent: null, createdAt: d });
    await expect(
      a.createSession({ id: "s2", userId: "1", tokenHash: "h", expiresAt: d, lastUsedAt: d, ip: null, userAgent: null, createdAt: d }),
    ).rejects.toBeInstanceOf(AdapterConflictError);
    const acc = { id: "a1", userId: "1", provider: "g", providerAccountId: "p", accessToken: null, refreshToken: null, expiresAt: null, scope: null, createdAt: d };
    await a.createAccount(acc);
    await expect(a.createAccount({ ...acc, id: "a2" })).rejects.toBeInstanceOf(AdapterConflictError);
    await a.createRole({ id: "r1", name: "x", description: null, createdAt: d });
    await expect(a.createRole({ id: "r2", name: "x", description: null, createdAt: d })).rejects.toBeInstanceOf(AdapterConflictError);
  });
  it("missing records are no-ops / null", async () => {
    const a = memoryAdapter();
    expect(await a.getUserById("x")).toBeNull();
    expect(await a.updateUser("x", { name: "n" })).toBeNull();
    expect(await a.updateSession("x", {})).toBeNull();
    expect(await a.markRefreshTokenUsed("x", d)).toBeNull();
    await expect(a.deleteUser("x")).resolves.toBeUndefined();
  });
  it("markRefreshTokenUsed is single-shot", async () => {
    const a = memoryAdapter();
    await a.createRefreshToken({ id: "t", userId: "1", familyId: "f", tokenHash: "h", parentId: null, expiresAt: d, usedAt: null, revokedAt: null, createdAt: d });
    expect(await a.markRefreshTokenUsed("t", d)).not.toBeNull();
    expect(await a.markRefreshTokenUsed("t", d)).toBeNull();
  });
  it("consumeVerificationToken is single-use and type-specific", async () => {
    const a = memoryAdapter();
    await a.createVerificationToken({ id: "v", identifier: "1", type: "password_reset", tokenHash: "h", expiresAt: d, createdAt: d });
    expect(await a.consumeVerificationToken("h", "email_verification")).toBeNull();
    expect(await a.consumeVerificationToken("h", "password_reset")).not.toBeNull();
    expect(await a.consumeVerificationToken("h", "password_reset")).toBeNull();
  });
  it("deleteUser cascades", async () => {
    const a = memoryAdapter();
    await a.createUser(user("1", "a@b.co"));
    await a.createSession({ id: "s1", userId: "1", tokenHash: "h", expiresAt: d, lastUsedAt: d, ip: null, userAgent: null, createdAt: d });
    await a.createRole({ id: "r", name: "x", description: null, createdAt: d });
    await a.assignRole({ userId: "1", roleId: "r", tenantId: null, createdAt: d });
    await a.deleteUser("1");
    expect(await a.getSessionByTokenHash("h")).toBeNull();
    expect(await a.listUserRoles("1")).toEqual([]);
  });
  it("listUserRoles tenant semantics and idempotent assign", async () => {
    const a = memoryAdapter();
    await a.createRole({ id: "r1", name: "g", description: null, createdAt: d });
    await a.createRole({ id: "r2", name: "t", description: null, createdAt: d });
    await a.assignRole({ userId: "u", roleId: "r1", tenantId: null, createdAt: d });
    await a.assignRole({ userId: "u", roleId: "r1", tenantId: null, createdAt: d });
    await a.assignRole({ userId: "u", roleId: "r2", tenantId: "t1", createdAt: d });
    expect(await a.listUserRoles("u")).toHaveLength(2);
    expect(await a.listUserRoles("u", null)).toHaveLength(1);
    expect(await a.listUserRoles("u", "t1")).toHaveLength(2);
    expect(await a.listUserRoles("u", "t2")).toHaveLength(1);
  });
  it("deleteExpiredSessions and deleteSessionsByUser except", async () => {
    const a = memoryAdapter();
    const mk = (id: string, exp: Date) => ({ id, userId: "1", tokenHash: id, expiresAt: exp, lastUsedAt: d, ip: null, userAgent: null, createdAt: d });
    await a.createSession(mk("a", new Date(1000)));
    await a.createSession(mk("b", new Date(5000)));
    await a.createSession(mk("c", new Date(5000)));
    expect(await a.deleteExpiredSessions(new Date(1000))).toBe(1);
    await a.deleteSessionsByUser("1", "b");
    expect((await a.listSessionsByUser("1")).map((s) => s.id)).toEqual(["b"]);
  });
});
