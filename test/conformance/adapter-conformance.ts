import { randomUUID } from "node:crypto";
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import { AdapterConflictError, type DatabaseAdapter } from "../../src/adapter.js";
import type { Account, RefreshToken, Role, Session, User, UserRole, VerificationToken } from "../../src/types.js";

const id = (): string => randomUUID();
const at = (ms: number): Date => new Date(1_700_000_000_000 + ms);

const mkUser = (o: Partial<User> = {}): User => ({
  id: id(),
  email: `${id()}@example.com`,
  emailVerifiedAt: null,
  passwordHash: null,
  name: null,
  image: null,
  metadata: {},
  disabledAt: null,
  createdAt: at(0),
  updatedAt: at(0),
  ...o,
});
const mkAccount = (userId: string, o: Partial<Account> = {}): Account => ({
  id: id(),
  userId,
  provider: "google",
  providerAccountId: id(),
  accessToken: null,
  refreshToken: null,
  expiresAt: null,
  scope: null,
  createdAt: at(0),
  ...o,
});
const mkSession = (userId: string, o: Partial<Session> = {}): Session => ({
  id: id(),
  userId,
  tokenHash: id(),
  expiresAt: at(100_000),
  lastUsedAt: at(0),
  ip: null,
  userAgent: null,
  createdAt: at(0),
  ...o,
});
const mkRefresh = (userId: string, o: Partial<RefreshToken> = {}): RefreshToken => ({
  id: id(),
  userId,
  familyId: id(),
  tokenHash: id(),
  parentId: null,
  expiresAt: at(100_000),
  usedAt: null,
  revokedAt: null,
  createdAt: at(0),
  ...o,
});
const mkVerification = (identifier: string, o: Partial<VerificationToken> = {}): VerificationToken => ({
  id: id(),
  identifier,
  type: "email_verification",
  tokenHash: id(),
  expiresAt: at(100_000),
  createdAt: at(0),
  ...o,
});
const mkRole = (o: Partial<Role> = {}): Role => ({ id: id(), name: `role-${id()}`, description: null, createdAt: at(0), ...o });
const mkAssign = (userId: string, roleId: string, tenantId: string | null = null, o: Partial<UserRole> = {}): UserRole => ({
  userId,
  roleId,
  tenantId,
  createdAt: at(0),
  ...o,
});

async function expectConflict(p: Promise<unknown>, field?: string): Promise<void> {
  const err = await p.then(
    () => null,
    (e: unknown) => e,
  );
  expect(err).toBeInstanceOf(AdapterConflictError);
  if (field) expect((err as AdapterConflictError).field).toBe(field);
}

export function runAdapterConformance(
  name: string,
  setup: () => Promise<{ adapter: DatabaseAdapter; cleanup: () => Promise<void> }>,
): void {
  describe(`adapter conformance: ${name}`, () => {
    let a: DatabaseAdapter;
    let cleanup: () => Promise<void>;

    beforeEach(async () => {
      ({ adapter: a, cleanup } = await setup());
    });
    afterEach(async () => {
      await cleanup();
    });

    describe("users", () => {
      it("round-trips every field", async () => {
        const u = mkUser({
          emailVerifiedAt: at(5),
          passwordHash: "$argon2id$x",
          name: "Ann",
          image: "http://i/x.png",
          metadata: { a: 1, b: [true, null, "x"], c: { d: "e" } },
          disabledAt: at(9),
          createdAt: at(1),
          updatedAt: at(2),
        });
        const created = await a.createUser(u);
        expect(created).toEqual(u);
        for (const got of [await a.getUserById(u.id), await a.getUserByEmail(u.email)]) {
          expect(got).toEqual(u);
          expect(got!.createdAt.getTime()).toBe(at(1).getTime());
          expect(got!.createdAt).toBeInstanceOf(Date);
        }
      });
      it("preserves null fields", async () => {
        const u = mkUser();
        await a.createUser(u);
        const got = (await a.getUserById(u.id))!;
        expect(got.emailVerifiedAt).toBeNull();
        expect(got.passwordHash).toBeNull();
        expect(got.name).toBeNull();
        expect(got.image).toBeNull();
        expect(got.disabledAt).toBeNull();
        expect(got.metadata).toEqual({});
      });
      it("returns null for missing", async () => {
        expect(await a.getUserById(id())).toBeNull();
        expect(await a.getUserByEmail("nobody@example.com")).toBeNull();
      });
      it("returns copies", async () => {
        const u = mkUser({ metadata: { k: "v" } });
        const created = await a.createUser(u);
        created.metadata.k = "mutated";
        created.name = "mutated";
        u.metadata.k = "mutated-input";
        const got = (await a.getUserById(u.id))!;
        expect(got.metadata).toEqual({ k: "v" });
        expect(got.name).toBeNull();
        got.metadata.k = "again";
        expect((await a.getUserById(u.id))!.metadata).toEqual({ k: "v" });
        expect(got).not.toBe(await a.getUserById(u.id));
      });
      it("rejects duplicate email and id", async () => {
        const u = mkUser();
        await a.createUser(u);
        await expectConflict(a.createUser(mkUser({ email: u.email })), "email");
        await expectConflict(a.createUser({ ...u, email: "other@example.com" }));
      });
      it("updates fields, keeps others, and returns the updated row", async () => {
        const u = mkUser({ name: "A", metadata: { x: 1 } });
        await a.createUser(u);
        const upd = await a.updateUser(u.id, {
          name: "B",
          passwordHash: "h",
          emailVerifiedAt: at(7),
          metadata: { y: [1, 2] },
          updatedAt: at(8),
          disabledAt: at(9),
        });
        expect(upd).toEqual({
          ...u,
          name: "B",
          passwordHash: "h",
          emailVerifiedAt: at(7),
          metadata: { y: [1, 2] },
          updatedAt: at(8),
          disabledAt: at(9),
        });
        expect(await a.getUserById(u.id)).toEqual(upd);
        const cleared = await a.updateUser(u.id, { name: null, disabledAt: null });
        expect(cleared!.name).toBeNull();
        expect(cleared!.disabledAt).toBeNull();
        expect(cleared!.passwordHash).toBe("h");
      });
      it("empty patch returns current row; missing id returns null", async () => {
        const u = mkUser();
        await a.createUser(u);
        expect(await a.updateUser(u.id, {})).toEqual(u);
        expect(await a.updateUser(id(), { name: "x" })).toBeNull();
        expect(await a.updateUser(id(), {})).toBeNull();
      });
      it("update to a taken email conflicts", async () => {
        const u1 = mkUser();
        const u2 = mkUser();
        await a.createUser(u1);
        await a.createUser(u2);
        await expectConflict(a.updateUser(u2.id, { email: u1.email }), "email");
      });
      it("delete is a no-op for missing ids", async () => {
        await expect(a.deleteUser(id())).resolves.toBeUndefined();
      });
      it("deletes the user", async () => {
        const u = mkUser();
        await a.createUser(u);
        await a.deleteUser(u.id);
        expect(await a.getUserById(u.id)).toBeNull();
        expect(await a.getUserByEmail(u.email)).toBeNull();
      });
    });

    describe("accounts", () => {
      it("round-trips and looks up", async () => {
        const u = mkUser();
        await a.createUser(u);
        const acc = mkAccount(u.id, { accessToken: "at", refreshToken: "rt", expiresAt: at(50), scope: "openid email", createdAt: at(3) });
        expect(await a.createAccount(acc)).toEqual(acc);
        expect(await a.getAccount(acc.provider, acc.providerAccountId)).toEqual(acc);
        expect(await a.listAccountsByUser(u.id)).toEqual([acc]);
      });
      it("null handling and missing", async () => {
        const u = mkUser();
        await a.createUser(u);
        const acc = mkAccount(u.id);
        await a.createAccount(acc);
        const got = (await a.getAccount(acc.provider, acc.providerAccountId))!;
        expect(got.accessToken).toBeNull();
        expect(got.expiresAt).toBeNull();
        expect(got.scope).toBeNull();
        expect(await a.getAccount("google", id())).toBeNull();
        expect(await a.getAccount("github", acc.providerAccountId)).toBeNull();
        expect(await a.listAccountsByUser(id())).toEqual([]);
      });
      it("unique (provider, providerAccountId); same id across providers is fine", async () => {
        const u = mkUser();
        await a.createUser(u);
        const acc = mkAccount(u.id);
        await a.createAccount(acc);
        await expectConflict(a.createAccount(mkAccount(u.id, { provider: acc.provider, providerAccountId: acc.providerAccountId })), "providerAccountId");
        await expect(a.createAccount(mkAccount(u.id, { provider: "github", providerAccountId: acc.providerAccountId }))).resolves.toBeTruthy();
      });
      it("updates, empty patch, missing", async () => {
        const u = mkUser();
        await a.createUser(u);
        const acc = mkAccount(u.id);
        await a.createAccount(acc);
        const upd = await a.updateAccount(acc.id, { accessToken: "n", expiresAt: at(77), scope: "s" });
        expect(upd).toEqual({ ...acc, accessToken: "n", expiresAt: at(77), scope: "s" });
        expect(await a.updateAccount(acc.id, {})).toEqual(upd);
        expect(await a.updateAccount(id(), { scope: "x" })).toBeNull();
        const cleared = await a.updateAccount(acc.id, { accessToken: null });
        expect(cleared!.accessToken).toBeNull();
      });
      it("deletes; missing is no-op", async () => {
        const u = mkUser();
        await a.createUser(u);
        const acc = mkAccount(u.id);
        await a.createAccount(acc);
        await a.deleteAccount(acc.id);
        expect(await a.getAccount(acc.provider, acc.providerAccountId)).toBeNull();
        await expect(a.deleteAccount(id())).resolves.toBeUndefined();
      });
    });

    describe("sessions", () => {
      it("round-trips with copies", async () => {
        const u = mkUser();
        await a.createUser(u);
        const s = mkSession(u.id, { ip: "1.2.3.4", userAgent: "UA", createdAt: at(4), lastUsedAt: at(5), expiresAt: at(600) });
        expect(await a.createSession(s)).toEqual(s);
        const got = (await a.getSessionByTokenHash(s.tokenHash))!;
        expect(got).toEqual(s);
        expect(got.expiresAt.getTime()).toBe(at(600).getTime());
        got.ip = "mutated";
        expect((await a.getSessionByTokenHash(s.tokenHash))!.ip).toBe("1.2.3.4");
      });
      it("null ip/userAgent and missing lookup", async () => {
        const u = mkUser();
        await a.createUser(u);
        const s = mkSession(u.id);
        await a.createSession(s);
        const got = (await a.getSessionByTokenHash(s.tokenHash))!;
        expect(got.ip).toBeNull();
        expect(got.userAgent).toBeNull();
        expect(await a.getSessionByTokenHash("nope")).toBeNull();
      });
      it("unique tokenHash", async () => {
        const u = mkUser();
        await a.createUser(u);
        const s = mkSession(u.id);
        await a.createSession(s);
        await expectConflict(a.createSession(mkSession(u.id, { tokenHash: s.tokenHash })), "tokenHash");
      });
      it("updates expiresAt/lastUsedAt, empty patch, missing", async () => {
        const u = mkUser();
        await a.createUser(u);
        const s = mkSession(u.id);
        await a.createSession(s);
        const upd = await a.updateSession(s.id, { expiresAt: at(900), lastUsedAt: at(10) });
        expect(upd).toEqual({ ...s, expiresAt: at(900), lastUsedAt: at(10) });
        expect(await a.updateSession(s.id, {})).toEqual(upd);
        expect(await a.updateSession(id(), { lastUsedAt: at(1) })).toBeNull();
      });
      it("deleteSession; missing is no-op", async () => {
        const u = mkUser();
        await a.createUser(u);
        const s = mkSession(u.id);
        await a.createSession(s);
        await a.deleteSession(s.id);
        expect(await a.getSessionByTokenHash(s.tokenHash)).toBeNull();
        await expect(a.deleteSession(id())).resolves.toBeUndefined();
      });
      it("listSessionsByUser is scoped to the user", async () => {
        const u1 = mkUser();
        const u2 = mkUser();
        await a.createUser(u1);
        await a.createUser(u2);
        const s1 = mkSession(u1.id);
        const s2 = mkSession(u1.id);
        const s3 = mkSession(u2.id);
        for (const s of [s1, s2, s3]) await a.createSession(s);
        const ids = (await a.listSessionsByUser(u1.id)).map((s) => s.id).sort();
        expect(ids).toEqual([s1.id, s2.id].sort());
        expect(await a.listSessionsByUser(id())).toEqual([]);
      });
      it("deleteSessionsByUser removes all, or all except one", async () => {
        const u1 = mkUser();
        const u2 = mkUser();
        await a.createUser(u1);
        await a.createUser(u2);
        const s = [mkSession(u1.id), mkSession(u1.id), mkSession(u1.id)] as [Session, Session, Session];
        const other = mkSession(u2.id);
        for (const x of [...s, other]) await a.createSession(x);
        await a.deleteSessionsByUser(u1.id, s[1].id);
        expect((await a.listSessionsByUser(u1.id)).map((x) => x.id)).toEqual([s[1].id]);
        expect(await a.listSessionsByUser(u2.id)).toHaveLength(1);
        await a.deleteSessionsByUser(u1.id);
        expect(await a.listSessionsByUser(u1.id)).toEqual([]);
        expect(await a.listSessionsByUser(u2.id)).toHaveLength(1);
        await expect(a.deleteSessionsByUser(id())).resolves.toBeUndefined();
      });
      it("deleteExpiredSessions deletes expiresAt <= now and returns the count", async () => {
        const u = mkUser();
        await a.createUser(u);
        const past = mkSession(u.id, { expiresAt: at(-1000) });
        const boundary = mkSession(u.id, { expiresAt: at(0) });
        const future = mkSession(u.id, { expiresAt: at(1000) });
        for (const s of [past, boundary, future]) await a.createSession(s);
        expect(await a.deleteExpiredSessions(at(0))).toBe(2);
        expect((await a.listSessionsByUser(u.id)).map((s) => s.id)).toEqual([future.id]);
        expect(await a.deleteExpiredSessions(at(0))).toBe(0);
      });
    });

    describe("refresh tokens", () => {
      it("round-trips and lookups", async () => {
        const u = mkUser();
        await a.createUser(u);
        const parent = mkRefresh(u.id, { usedAt: at(2), createdAt: at(1) });
        const t = mkRefresh(u.id, { familyId: parent.familyId, parentId: parent.id, revokedAt: at(3), usedAt: at(4) });
        await a.createRefreshToken(parent);
        expect(await a.createRefreshToken(t)).toEqual(t);
        expect(await a.getRefreshTokenByHash(t.tokenHash)).toEqual(t);
        expect(await a.getRefreshTokenByHash(parent.tokenHash)).toEqual(parent);
        expect(await a.getRefreshTokenByHash("nope")).toBeNull();
      });
      it("null usedAt/revokedAt/parentId preserved", async () => {
        const u = mkUser();
        await a.createUser(u);
        const t = mkRefresh(u.id);
        await a.createRefreshToken(t);
        const got = (await a.getRefreshTokenByHash(t.tokenHash))!;
        expect(got.usedAt).toBeNull();
        expect(got.revokedAt).toBeNull();
        expect(got.parentId).toBeNull();
      });
      it("unique tokenHash", async () => {
        const u = mkUser();
        await a.createUser(u);
        const t = mkRefresh(u.id);
        await a.createRefreshToken(t);
        await expectConflict(a.createRefreshToken(mkRefresh(u.id, { tokenHash: t.tokenHash })), "tokenHash");
      });
      it("markRefreshTokenUsed succeeds once, then returns null", async () => {
        const u = mkUser();
        await a.createUser(u);
        const t = mkRefresh(u.id);
        await a.createRefreshToken(t);
        const first = await a.markRefreshTokenUsed(t.id, at(20));
        expect(first).toEqual({ ...t, usedAt: at(20) });
        expect(await a.markRefreshTokenUsed(t.id, at(30))).toBeNull();
        expect((await a.getRefreshTokenByHash(t.tokenHash))!.usedAt).toEqual(at(20));
      });
      it("markRefreshTokenUsed returns null for revoked and missing tokens", async () => {
        const u = mkUser();
        await a.createUser(u);
        const t = mkRefresh(u.id, { revokedAt: at(1) });
        await a.createRefreshToken(t);
        expect(await a.markRefreshTokenUsed(t.id, at(2))).toBeNull();
        expect((await a.getRefreshTokenByHash(t.tokenHash))!.usedAt).toBeNull();
        expect(await a.markRefreshTokenUsed(id(), at(2))).toBeNull();
      });
      it("10 concurrent markRefreshTokenUsed calls: exactly one wins", async () => {
        const u = mkUser();
        await a.createUser(u);
        const t = mkRefresh(u.id);
        await a.createRefreshToken(t);
        const results = await Promise.all(Array.from({ length: 10 }, (_, i) => a.markRefreshTokenUsed(t.id, at(100 + i))));
        expect(results.filter((r) => r !== null)).toHaveLength(1);
      });
      it("revokeRefreshTokenFamily only touches non-revoked tokens of that family", async () => {
        const u = mkUser();
        await a.createUser(u);
        const fam = id();
        const t1 = mkRefresh(u.id, { familyId: fam });
        const t2 = mkRefresh(u.id, { familyId: fam, revokedAt: at(5) });
        const t3 = mkRefresh(u.id, { familyId: fam, usedAt: at(4) });
        const other = mkRefresh(u.id);
        for (const t of [t1, t2, t3, other]) await a.createRefreshToken(t);
        await a.revokeRefreshTokenFamily(fam, at(50));
        expect((await a.getRefreshTokenByHash(t1.tokenHash))!.revokedAt).toEqual(at(50));
        expect((await a.getRefreshTokenByHash(t2.tokenHash))!.revokedAt).toEqual(at(5));
        const g3 = (await a.getRefreshTokenByHash(t3.tokenHash))!;
        expect(g3.revokedAt).toEqual(at(50));
        expect(g3.usedAt).toEqual(at(4));
        expect((await a.getRefreshTokenByHash(other.tokenHash))!.revokedAt).toBeNull();
        await expect(a.revokeRefreshTokenFamily(id(), at(1))).resolves.toBeUndefined();
      });
      it("revokeRefreshTokensByUser only touches non-revoked tokens of that user", async () => {
        const u1 = mkUser();
        const u2 = mkUser();
        await a.createUser(u1);
        await a.createUser(u2);
        const t1 = mkRefresh(u1.id);
        const t2 = mkRefresh(u1.id, { revokedAt: at(5) });
        const t3 = mkRefresh(u2.id);
        for (const t of [t1, t2, t3]) await a.createRefreshToken(t);
        await a.revokeRefreshTokensByUser(u1.id, at(60));
        expect((await a.getRefreshTokenByHash(t1.tokenHash))!.revokedAt).toEqual(at(60));
        expect((await a.getRefreshTokenByHash(t2.tokenHash))!.revokedAt).toEqual(at(5));
        expect((await a.getRefreshTokenByHash(t3.tokenHash))!.revokedAt).toBeNull();
      });
    });

    describe("verification tokens", () => {
      it("round-trips via consume and returns a copy of the stored data", async () => {
        const t = mkVerification("user-1", { type: "password_reset", expiresAt: at(777), createdAt: at(3) });
        expect(await a.createVerificationToken(t)).toEqual(t);
        const got = await a.consumeVerificationToken(t.tokenHash, "password_reset");
        expect(got).toEqual(t);
        expect(got!.expiresAt.getTime()).toBe(at(777).getTime());
      });
      it("is single-use", async () => {
        const t = mkVerification("u");
        await a.createVerificationToken(t);
        expect(await a.consumeVerificationToken(t.tokenHash, t.type)).not.toBeNull();
        expect(await a.consumeVerificationToken(t.tokenHash, t.type)).toBeNull();
      });
      it("returns expired tokens too (core checks expiry)", async () => {
        const t = mkVerification("u", { expiresAt: at(-5000) });
        await a.createVerificationToken(t);
        expect(await a.consumeVerificationToken(t.tokenHash, t.type)).toEqual(t);
      });
      it("type mismatch returns null and does not consume", async () => {
        const t = mkVerification("u", { type: "email_verification" });
        await a.createVerificationToken(t);
        expect(await a.consumeVerificationToken(t.tokenHash, "password_reset")).toBeNull();
        expect(await a.consumeVerificationToken(t.tokenHash, "email_verification")).toEqual(t);
      });
      it("missing returns null", async () => {
        expect(await a.consumeVerificationToken("nope", "email_verification")).toBeNull();
      });
      it("concurrent consume: exactly one wins", async () => {
        const t = mkVerification("u");
        await a.createVerificationToken(t);
        const results = await Promise.all(Array.from({ length: 10 }, () => a.consumeVerificationToken(t.tokenHash, t.type)));
        expect(results.filter((r) => r !== null)).toHaveLength(1);
      });
      it("unique tokenHash", async () => {
        const t = mkVerification("u");
        await a.createVerificationToken(t);
        await expectConflict(a.createVerificationToken(mkVerification("u2", { tokenHash: t.tokenHash })), "tokenHash");
      });
      it("deleteVerificationTokens scopes by identifier and type", async () => {
        const a1 = mkVerification("u1", { type: "password_reset" });
        const a2 = mkVerification("u1", { type: "password_reset" });
        const a3 = mkVerification("u1", { type: "email_verification" });
        const b1 = mkVerification("u2", { type: "password_reset" });
        for (const t of [a1, a2, a3, b1]) await a.createVerificationToken(t);
        await a.deleteVerificationTokens("u1", "password_reset");
        expect(await a.consumeVerificationToken(a1.tokenHash, "password_reset")).toBeNull();
        expect(await a.consumeVerificationToken(a2.tokenHash, "password_reset")).toBeNull();
        expect(await a.consumeVerificationToken(a3.tokenHash, "email_verification")).not.toBeNull();
        expect(await a.consumeVerificationToken(b1.tokenHash, "password_reset")).not.toBeNull();
        await expect(a.deleteVerificationTokens("none", "password_reset")).resolves.toBeUndefined();
      });
    });

    describe("roles and permissions", () => {
      it("round-trips and looks up by id and name", async () => {
        const r = mkRole({ description: "Editors", createdAt: at(8) });
        expect(await a.createRole(r)).toEqual(r);
        expect(await a.getRoleById(r.id)).toEqual(r);
        expect(await a.getRoleByName(r.name)).toEqual(r);
        expect(await a.getRoleById(id())).toBeNull();
        expect(await a.getRoleByName("nope")).toBeNull();
        const plain = mkRole();
        await a.createRole(plain);
        expect((await a.getRoleById(plain.id))!.description).toBeNull();
      });
      it("returns copies", async () => {
        const r = mkRole();
        const created = await a.createRole(r);
        created.name = "mutated";
        expect((await a.getRoleById(r.id))!.name).toBe(r.name);
      });
      it("unique name and id", async () => {
        const r = mkRole();
        await a.createRole(r);
        await expectConflict(a.createRole(mkRole({ name: r.name })), "name");
        await expectConflict(a.createRole({ ...r, name: "different" }));
      });
      it("listRoles", async () => {
        expect(await a.listRoles()).toEqual([]);
        const r1 = mkRole();
        const r2 = mkRole();
        await a.createRole(r1);
        await a.createRole(r2);
        expect((await a.listRoles()).map((r) => r.id).sort()).toEqual([r1.id, r2.id].sort());
      });
      it("permissions are idempotent to add and remove", async () => {
        const r = mkRole();
        await a.createRole(r);
        await a.addPermissionToRole(r.id, "posts:read");
        await a.addPermissionToRole(r.id, "posts:read");
        await a.addPermissionToRole(r.id, "posts:write");
        expect((await a.listRolePermissions(r.id)).sort()).toEqual(["posts:read", "posts:write"]);
        await a.removePermissionFromRole(r.id, "posts:read");
        await a.removePermissionFromRole(r.id, "posts:read");
        await a.removePermissionFromRole(r.id, "never:had");
        expect(await a.listRolePermissions(r.id)).toEqual(["posts:write"]);
        expect(await a.listRolePermissions(id())).toEqual([]);
      });
      it("deleteRole cascades permissions and assignments; missing is a no-op", async () => {
        const u = mkUser();
        await a.createUser(u);
        const r = mkRole();
        const keep = mkRole();
        await a.createRole(r);
        await a.createRole(keep);
        await a.addPermissionToRole(r.id, "x");
        await a.addPermissionToRole(keep.id, "y");
        await a.assignRole(mkAssign(u.id, r.id));
        await a.assignRole(mkAssign(u.id, r.id, "t1"));
        await a.assignRole(mkAssign(u.id, keep.id));
        await a.deleteRole(r.id);
        expect(await a.getRoleById(r.id)).toBeNull();
        expect(await a.listRolePermissions(r.id)).toEqual([]);
        const roles = await a.listUserRoles(u.id);
        expect(roles.map((x) => x.roleId)).toEqual([keep.id]);
        expect(await a.listUserPermissions(u.id)).toEqual(["y"]);
        await expect(a.deleteRole(id())).resolves.toBeUndefined();
        // name can be reused after deletion
        await expect(a.createRole(mkRole({ name: r.name }))).resolves.toBeTruthy();
      });
    });

    describe("user role assignments", () => {
      async function seed(): Promise<{ u: User; admin: Role; editor: Role; viewer: Role }> {
        const u = mkUser();
        await a.createUser(u);
        const admin = mkRole({ name: `admin-${id()}` });
        const editor = mkRole({ name: `editor-${id()}` });
        const viewer = mkRole({ name: `viewer-${id()}` });
        for (const r of [admin, editor, viewer]) await a.createRole(r);
        await a.addPermissionToRole(admin.id, "all");
        await a.addPermissionToRole(admin.id, "shared");
        await a.addPermissionToRole(editor.id, "write");
        await a.addPermissionToRole(editor.id, "shared");
        await a.addPermissionToRole(viewer.id, "read");
        return { u, admin, editor, viewer };
      }

      it("assignRole is idempotent for global and tenant assignments", async () => {
        const { u, admin } = await seed();
        await a.assignRole(mkAssign(u.id, admin.id, null, { createdAt: at(1) }));
        await a.assignRole(mkAssign(u.id, admin.id, null, { createdAt: at(2) }));
        await a.assignRole(mkAssign(u.id, admin.id, "t1"));
        await a.assignRole(mkAssign(u.id, admin.id, "t1"));
        const all = await a.listUserRoles(u.id);
        expect(all).toHaveLength(2);
        const global = all.find((x) => x.tenantId === null)!;
        expect(global.createdAt).toEqual(at(1));
        expect(global.role).toEqual(admin);
        expect(global.userId).toBe(u.id);
        expect(global.roleId).toBe(admin.id);
      });
      it("removeRole is exact on tenant, idempotent, no-op on missing", async () => {
        const { u, admin } = await seed();
        await a.assignRole(mkAssign(u.id, admin.id, null));
        await a.assignRole(mkAssign(u.id, admin.id, "t1"));
        await a.removeRole(u.id, admin.id, "t1");
        await a.removeRole(u.id, admin.id, "t1");
        expect((await a.listUserRoles(u.id)).map((x) => x.tenantId)).toEqual([null]);
        await a.removeRole(u.id, admin.id, "t-missing");
        expect(await a.listUserRoles(u.id)).toHaveLength(1);
        await a.removeRole(u.id, admin.id, null);
        expect(await a.listUserRoles(u.id)).toEqual([]);
        await expect(a.removeRole(id(), id(), null)).resolves.toBeUndefined();
      });
      it("listUserRoles tenant semantics", async () => {
        const { u, admin, editor, viewer } = await seed();
        await a.assignRole(mkAssign(u.id, admin.id, null));
        await a.assignRole(mkAssign(u.id, editor.id, "t1"));
        await a.assignRole(mkAssign(u.id, viewer.id, "t2"));
        const key = (x: UserRole): string => `${x.roleId}|${x.tenantId}`;
        const k = (r: Role, t: string | null): string => `${r.id}|${t}`;
        expect((await a.listUserRoles(u.id)).map(key).sort()).toEqual([k(admin, null), k(editor, "t1"), k(viewer, "t2")].sort());
        expect((await a.listUserRoles(u.id, undefined)).map(key).sort()).toEqual([k(admin, null), k(editor, "t1"), k(viewer, "t2")].sort());
        expect((await a.listUserRoles(u.id, "t1")).map(key).sort()).toEqual([k(admin, null), k(editor, "t1")].sort());
        expect((await a.listUserRoles(u.id, "t2")).map(key).sort()).toEqual([k(admin, null), k(viewer, "t2")].sort());
        expect((await a.listUserRoles(u.id, "unknown")).map(key)).toEqual([k(admin, null)]);
        expect((await a.listUserRoles(u.id, null)).map(key)).toEqual([k(admin, null)]);
        expect(await a.listUserRoles(id())).toEqual([]);
      });
      it("listUserRoles returns copies", async () => {
        const { u, admin } = await seed();
        await a.assignRole(mkAssign(u.id, admin.id));
        const [first] = await a.listUserRoles(u.id);
        first!.role.name = "mutated";
        first!.tenantId = "mutated";
        const [again] = await a.listUserRoles(u.id);
        expect(again!.role.name).toBe(admin.name);
        expect(again!.tenantId).toBeNull();
      });
      it("listUserPermissions is a de-duplicated union with tenant semantics", async () => {
        const { u, admin, editor, viewer } = await seed();
        await a.assignRole(mkAssign(u.id, admin.id, null));
        await a.assignRole(mkAssign(u.id, editor.id, "t1"));
        await a.assignRole(mkAssign(u.id, viewer.id, "t2"));
        expect((await a.listUserPermissions(u.id)).sort()).toEqual(["all", "read", "shared", "write"]);
        expect((await a.listUserPermissions(u.id, "t1")).sort()).toEqual(["all", "shared", "write"]);
        expect((await a.listUserPermissions(u.id, "t2")).sort()).toEqual(["all", "read", "shared"]);
        expect((await a.listUserPermissions(u.id, "other")).sort()).toEqual(["all", "shared"]);
        expect((await a.listUserPermissions(u.id, null)).sort()).toEqual(["all", "shared"]);
        expect(await a.listUserPermissions(id())).toEqual([]);
      });
      it("permissions are empty for roles without permissions and update live", async () => {
        const { u, viewer } = await seed();
        const bare = mkRole();
        await a.createRole(bare);
        await a.assignRole(mkAssign(u.id, bare.id));
        expect(await a.listUserPermissions(u.id)).toEqual([]);
        await a.assignRole(mkAssign(u.id, viewer.id));
        expect(await a.listUserPermissions(u.id)).toEqual(["read"]);
        await a.removePermissionFromRole(viewer.id, "read");
        expect(await a.listUserPermissions(u.id)).toEqual([]);
      });
    });

    describe("cascades", () => {
      it("deleteUser removes sessions, refresh tokens, accounts and role assignments only for that user", async () => {
        const u = mkUser();
        const other = mkUser();
        await a.createUser(u);
        await a.createUser(other);
        const role = mkRole();
        await a.createRole(role);
        await a.addPermissionToRole(role.id, "p");

        const acc = mkAccount(u.id);
        const ses = mkSession(u.id);
        const rt = mkRefresh(u.id);
        await a.createAccount(acc);
        await a.createSession(ses);
        await a.createRefreshToken(rt);
        await a.assignRole(mkAssign(u.id, role.id));
        await a.assignRole(mkAssign(u.id, role.id, "t1"));

        const oAcc = mkAccount(other.id);
        const oSes = mkSession(other.id);
        const oRt = mkRefresh(other.id);
        await a.createAccount(oAcc);
        await a.createSession(oSes);
        await a.createRefreshToken(oRt);
        await a.assignRole(mkAssign(other.id, role.id));

        await a.deleteUser(u.id);

        expect(await a.getUserById(u.id)).toBeNull();
        expect(await a.getAccount(acc.provider, acc.providerAccountId)).toBeNull();
        expect(await a.listAccountsByUser(u.id)).toEqual([]);
        expect(await a.getSessionByTokenHash(ses.tokenHash)).toBeNull();
        expect(await a.getRefreshTokenByHash(rt.tokenHash)).toBeNull();
        expect(await a.listUserRoles(u.id)).toEqual([]);

        expect(await a.getUserById(other.id)).not.toBeNull();
        expect(await a.getAccount(oAcc.provider, oAcc.providerAccountId)).not.toBeNull();
        expect(await a.getSessionByTokenHash(oSes.tokenHash)).not.toBeNull();
        expect(await a.getRefreshTokenByHash(oRt.tokenHash)).not.toBeNull();
        expect(await a.listUserRoles(other.id)).toHaveLength(1);
        expect(await a.getRoleById(role.id)).not.toBeNull();
        expect(await a.listRolePermissions(role.id)).toEqual(["p"]);
      });
    });
  });
}
