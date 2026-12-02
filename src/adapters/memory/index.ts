import { AdapterConflictError, type DatabaseAdapter } from "../../adapter.js";
import type { Account, RefreshToken, Role, Session, User, UserRole, VerificationToken } from "../../types.js";

const clone = <T>(v: T): T => structuredClone(v);
const cloneOrNull = <T>(v: T | undefined | null): T | null => (v ? clone(v) : null);

/** In-memory adapter for tests and development. Not persistent. */
export function memoryAdapter(): DatabaseAdapter {
  const users = new Map<string, User>();
  const accounts = new Map<string, Account>();
  const sessions = new Map<string, Session>();
  const refresh = new Map<string, RefreshToken>();
  const verifications = new Map<string, VerificationToken>();
  const roles = new Map<string, Role>();
  const rolePerms = new Map<string, Set<string>>();
  let userRoles: UserRole[] = [];

  const find = <T>(m: Map<string, T>, pred: (v: T) => boolean): T | undefined => {
    for (const v of m.values()) if (pred(v)) return v;
    return undefined;
  };

  function assignmentsFor(userId: string, tenantId?: string | null): UserRole[] {
    return userRoles.filter((a) => {
      if (a.userId !== userId) return false;
      if (tenantId === undefined) return true;
      if (tenantId === null) return a.tenantId === null;
      return a.tenantId === null || a.tenantId === tenantId;
    });
  }

  return {
    async migrate() {},
    async close() {},

    async createUser(user) {
      if (users.has(user.id)) throw new AdapterConflictError("User id exists", "id");
      if (find(users, (u) => u.email === user.email)) throw new AdapterConflictError("Email already exists", "email");
      users.set(user.id, clone(user));
      return clone(user);
    },
    async getUserById(id) {
      return cloneOrNull(users.get(id));
    },
    async getUserByEmail(email) {
      return cloneOrNull(find(users, (u) => u.email === email));
    },
    async updateUser(id, patch) {
      const u = users.get(id);
      if (!u) return null;
      if (patch.email !== undefined && patch.email !== u.email && find(users, (x) => x.email === patch.email)) {
        throw new AdapterConflictError("Email already exists", "email");
      }
      const next = { ...u, ...clone(patch), id: u.id, createdAt: u.createdAt } as User;
      users.set(id, next);
      return clone(next);
    },
    async deleteUser(id) {
      if (!users.delete(id)) return;
      for (const [k, s] of sessions) if (s.userId === id) sessions.delete(k);
      for (const [k, t] of refresh) if (t.userId === id) refresh.delete(k);
      for (const [k, a] of accounts) if (a.userId === id) accounts.delete(k);
      for (const [k, v] of verifications) if (v.identifier === id) verifications.delete(k);
      userRoles = userRoles.filter((a) => a.userId !== id);
    },

    async createAccount(account) {
      if (accounts.has(account.id)) throw new AdapterConflictError("Account id exists", "id");
      if (find(accounts, (a) => a.provider === account.provider && a.providerAccountId === account.providerAccountId)) {
        throw new AdapterConflictError("Account already exists", "providerAccountId");
      }
      accounts.set(account.id, clone(account));
      return clone(account);
    },
    async getAccount(provider, providerAccountId) {
      return cloneOrNull(find(accounts, (a) => a.provider === provider && a.providerAccountId === providerAccountId));
    },
    async listAccountsByUser(userId) {
      return [...accounts.values()].filter((a) => a.userId === userId).map(clone);
    },
    async updateAccount(id, patch) {
      const a = accounts.get(id);
      if (!a) return null;
      const next = { ...a, ...clone(patch), id: a.id, userId: a.userId, createdAt: a.createdAt } as Account;
      accounts.set(id, next);
      return clone(next);
    },
    async deleteAccount(id) {
      accounts.delete(id);
    },

    async createSession(session) {
      if (sessions.has(session.id)) throw new AdapterConflictError("Session id exists", "id");
      if (find(sessions, (s) => s.tokenHash === session.tokenHash)) throw new AdapterConflictError("Session token exists", "tokenHash");
      sessions.set(session.id, clone(session));
      return clone(session);
    },
    async getSessionByTokenHash(tokenHash) {
      return cloneOrNull(find(sessions, (s) => s.tokenHash === tokenHash));
    },
    async updateSession(id, patch) {
      const s = sessions.get(id);
      if (!s) return null;
      const next = { ...s, ...clone(patch) };
      sessions.set(id, next);
      return clone(next);
    },
    async deleteSession(id) {
      sessions.delete(id);
    },
    async deleteSessionsByUser(userId, exceptSessionId) {
      for (const [k, s] of sessions) if (s.userId === userId && k !== exceptSessionId) sessions.delete(k);
    },
    async listSessionsByUser(userId) {
      return [...sessions.values()].filter((s) => s.userId === userId).map(clone);
    },
    async deleteExpiredSessions(now) {
      let n = 0;
      for (const [k, s] of sessions) {
        if (s.expiresAt.getTime() <= now.getTime()) {
          sessions.delete(k);
          n++;
        }
      }
      return n;
    },

    async createRefreshToken(token) {
      if (refresh.has(token.id)) throw new AdapterConflictError("Refresh token id exists", "id");
      if (find(refresh, (t) => t.tokenHash === token.tokenHash)) throw new AdapterConflictError("Refresh token exists", "tokenHash");
      refresh.set(token.id, clone(token));
      return clone(token);
    },
    async getRefreshTokenByHash(tokenHash) {
      return cloneOrNull(find(refresh, (t) => t.tokenHash === tokenHash));
    },
    async markRefreshTokenUsed(id, usedAt) {
      const t = refresh.get(id);
      if (!t || t.usedAt || t.revokedAt) return null;
      t.usedAt = clone(usedAt);
      return clone(t);
    },
    async revokeRefreshTokenFamily(familyId, revokedAt) {
      for (const t of refresh.values()) if (t.familyId === familyId && !t.revokedAt) t.revokedAt = clone(revokedAt);
    },
    async revokeRefreshTokensByUser(userId, revokedAt) {
      for (const t of refresh.values()) if (t.userId === userId && !t.revokedAt) t.revokedAt = clone(revokedAt);
    },

    async createVerificationToken(token) {
      if (verifications.has(token.id)) throw new AdapterConflictError("Verification token id exists", "id");
      if (find(verifications, (t) => t.tokenHash === token.tokenHash)) throw new AdapterConflictError("Verification token exists", "tokenHash");
      verifications.set(token.id, clone(token));
      return clone(token);
    },
    async consumeVerificationToken(tokenHash, type) {
      const t = find(verifications, (v) => v.tokenHash === tokenHash && v.type === type);
      if (!t) return null;
      verifications.delete(t.id);
      return clone(t);
    },
    async deleteVerificationTokens(identifier, type) {
      for (const [k, v] of verifications) if (v.identifier === identifier && v.type === type) verifications.delete(k);
    },

    async createRole(role) {
      if (roles.has(role.id)) throw new AdapterConflictError("Role id exists", "id");
      if (find(roles, (r) => r.name === role.name)) throw new AdapterConflictError("Role name exists", "name");
      roles.set(role.id, clone(role));
      return clone(role);
    },
    async getRoleByName(name) {
      return cloneOrNull(find(roles, (r) => r.name === name));
    },
    async getRoleById(id) {
      return cloneOrNull(roles.get(id));
    },
    async listRoles() {
      return [...roles.values()].map(clone);
    },
    async deleteRole(id) {
      roles.delete(id);
      rolePerms.delete(id);
      userRoles = userRoles.filter((a) => a.roleId !== id);
    },
    async addPermissionToRole(roleId, permission) {
      if (!roles.has(roleId)) return;
      let s = rolePerms.get(roleId);
      if (!s) rolePerms.set(roleId, (s = new Set()));
      s.add(permission);
    },
    async removePermissionFromRole(roleId, permission) {
      rolePerms.get(roleId)?.delete(permission);
    },
    async listRolePermissions(roleId) {
      return [...(rolePerms.get(roleId) ?? [])];
    },
    async assignRole(assignment) {
      const exists = userRoles.some(
        (a) => a.userId === assignment.userId && a.roleId === assignment.roleId && a.tenantId === assignment.tenantId,
      );
      if (!exists) userRoles.push(clone(assignment));
    },
    async removeRole(userId, roleId, tenantId) {
      userRoles = userRoles.filter((a) => !(a.userId === userId && a.roleId === roleId && a.tenantId === tenantId));
    },
    async listUserRoles(userId, tenantId) {
      const out: Array<UserRole & { role: Role }> = [];
      for (const a of assignmentsFor(userId, tenantId)) {
        const role = roles.get(a.roleId);
        if (role) out.push({ ...clone(a), role: clone(role) });
      }
      return out;
    },
    async listUserPermissions(userId, tenantId) {
      const set = new Set<string>();
      for (const a of assignmentsFor(userId, tenantId)) for (const p of rolePerms.get(a.roleId) ?? []) set.add(p);
      return [...set];
    },
  };
}
