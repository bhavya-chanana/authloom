import { AdapterConflictError, type DatabaseAdapter } from "../../adapter.js";
import type {
  Account,
  ApiKey,
  AuthorizationCode,
  Consent,
  Invitation,
  MfaFactor,
  OAuthClient,
  Passkey,
  RecoveryCode,
  RefreshToken,
  Role,
  Session,
  SsoConnection,
  Tenant,
  TenantDomain,
  User,
  UserRole,
  VerificationToken,
} from "../../types.js";

const clone = <T>(v: T): T => structuredClone(v);
const cloneOrNull = <T>(v: T | undefined | null): T | null => (v ? clone(v) : null);
/** Drops keys whose value is undefined so a partial patch never erases fields. */
const defined = <T extends object>(patch: T): Partial<T> =>
  Object.fromEntries(Object.entries(patch).filter(([, v]) => v !== undefined)) as Partial<T>;

/** createdAt ascending, then id. */
function byCreated<T extends { createdAt: Date }>(key: (v: T) => string): (a: T, b: T) => number {
  return (a, b) => a.createdAt.getTime() - b.createdAt.getTime() || (key(a) < key(b) ? -1 : key(a) > key(b) ? 1 : 0);
}
const sortedCopies = <T extends { createdAt: Date }>(items: Iterable<T>, key: (v: T) => string): T[] =>
  [...items].sort(byCreated(key)).map(clone);

/** In-memory adapter for tests and development. Not persistent. */
export function memoryAdapter(): DatabaseAdapter {
  const tenants = new Map<string, Tenant>();
  const users = new Map<string, User>();
  const accounts = new Map<string, Account>();
  const sessions = new Map<string, Session>();
  const refresh = new Map<string, RefreshToken>();
  const verifications = new Map<string, VerificationToken>();
  const roles = new Map<string, Role>();
  const rolePerms = new Map<string, Set<string>>();
  let userRoles: UserRole[] = [];
  const factors = new Map<string, MfaFactor>();
  const recovery = new Map<string, RecoveryCode>();
  const passkeys = new Map<string, Passkey>();
  const clients = new Map<string, OAuthClient>();
  const codes = new Map<string, AuthorizationCode>(); // keyed by codeHash
  const consents = new Map<string, Consent>(); // keyed by `${userId}\0${clientId}`
  const apiKeys = new Map<string, ApiKey>();
  const invitations = new Map<string, Invitation>();
  const domains = new Map<string, TenantDomain>();
  const ssoConnections = new Map<string, SsoConnection>();

  const find = <T>(m: Map<string, T>, pred: (v: T) => boolean): T | undefined => {
    for (const v of m.values()) if (pred(v)) return v;
    return undefined;
  };
  const removeWhere = <T>(m: Map<string, T>, pred: (v: T) => boolean): void => {
    for (const [k, v] of m) if (pred(v)) m.delete(k);
  };
  const consentKey = (userId: string, clientId: string) => `${userId}\0${clientId}`;

  function deleteRoleCascade(id: string): void {
    roles.delete(id);
    rolePerms.delete(id);
    userRoles = userRoles.filter((a) => a.roleId !== id);
  }
  function deleteClientCascade(id: string): void {
    clients.delete(id);
    removeWhere(codes, (c) => c.clientId === id);
    removeWhere(consents, (c) => c.clientId === id);
    removeWhere(refresh, (t) => t.clientId === id);
  }
  function deleteUserCascade(id: string): void {
    users.delete(id);
    removeWhere(accounts, (a) => a.userId === id);
    removeWhere(sessions, (s) => s.userId === id);
    removeWhere(refresh, (t) => t.userId === id);
    userRoles = userRoles.filter((a) => a.userId !== id);
    removeWhere(factors, (f) => f.userId === id);
    removeWhere(recovery, (r) => r.userId === id);
    removeWhere(passkeys, (p) => p.userId === id);
    removeWhere(codes, (c) => c.userId === id);
    removeWhere(consents, (c) => c.userId === id);
    removeWhere(apiKeys, (k) => k.userId === id);
    // Invitations outlive the people they point at; the references are cleared (ON DELETE SET NULL).
    for (const inv of invitations.values()) {
      if (inv.invitedBy === id) inv.invitedBy = null;
      if (inv.acceptedUserId === id) inv.acceptedUserId = null;
    }
  }

  function scopedAssignments(userId: string, scope?: string | null): UserRole[] {
    return userRoles.filter((a) => {
      if (a.userId !== userId) return false;
      if (scope === undefined) return true;
      if (scope === null) return a.scope === null;
      return a.scope === null || a.scope === scope;
    });
  }

  return {
    async migrate() {},
    async close() {},

    // ── tenants ──
    async createTenant(tenant) {
      if (tenants.has(tenant.id)) throw new AdapterConflictError("Tenant id exists", "id");
      tenants.set(tenant.id, clone(tenant));
      return clone(tenant);
    },
    async getTenant(id) {
      return cloneOrNull(tenants.get(id));
    },
    async listTenants() {
      return sortedCopies(tenants.values(), (t) => t.id);
    },
    async updateTenant(id, patch) {
      const t = tenants.get(id);
      if (!t) return null;
      const next = { ...t, ...clone(defined(patch)), id: t.id, createdAt: t.createdAt };
      tenants.set(id, next);
      return clone(next);
    },
    async deleteTenant(id) {
      if (!tenants.delete(id)) return;
      for (const u of [...users.values()]) if (u.tenantId === id) deleteUserCascade(u.id);
      for (const r of [...roles.values()]) if (r.tenantId === id) deleteRoleCascade(r.id);
      for (const c of [...clients.values()]) if (c.tenantId === id) deleteClientCascade(c.id);
      removeWhere(verifications, (v) => v.tenantId === id);
      // Belt and braces: records that point at the tenant but not at one of its users.
      removeWhere(accounts, (a) => a.tenantId === id);
      removeWhere(sessions, (s) => s.tenantId === id);
      removeWhere(refresh, (t) => t.tenantId === id);
      removeWhere(passkeys, (p) => p.tenantId === id);
      removeWhere(apiKeys, (k) => k.tenantId === id);
      removeWhere(codes, (c) => c.tenantId === id);
      removeWhere(invitations, (i) => i.tenantId === id);
      removeWhere(domains, (d) => d.tenantId === id);
      removeWhere(ssoConnections, (c) => c.tenantId === id);
    },

    // ── users ──
    async createUser(user) {
      if (users.has(user.id)) throw new AdapterConflictError("User id exists", "id");
      if (find(users, (u) => u.tenantId === user.tenantId && u.email === user.email)) {
        throw new AdapterConflictError("Email already exists", "email");
      }
      if (user.externalId != null && find(users, (u) => u.tenantId === user.tenantId && u.externalId === user.externalId)) {
        throw new AdapterConflictError("External id already exists", "externalId");
      }
      users.set(user.id, clone({ ...user, externalId: user.externalId ?? null }));
      return clone(user);
    },
    async getUserById(id) {
      return cloneOrNull(users.get(id));
    },
    async getUserByEmail(tenantId, email) {
      return cloneOrNull(find(users, (u) => u.tenantId === tenantId && u.email === email));
    },
    async getUserByExternalId(tenantId, externalId) {
      return cloneOrNull(find(users, (u) => u.tenantId === tenantId && u.externalId === externalId));
    },
    async updateUser(id, patch) {
      const u = users.get(id);
      if (!u) return null;
      const p = defined(patch); // null is a real value (clears externalId); only undefined is dropped
      if (p.externalId != null && find(users, (x) => x.id !== u.id && x.tenantId === u.tenantId && x.externalId === p.externalId)) {
        throw new AdapterConflictError("External id already exists", "externalId");
      }
      if (p.email !== undefined && p.email !== u.email && find(users, (x) => x.tenantId === u.tenantId && x.email === p.email)) {
        throw new AdapterConflictError("Email already exists", "email");
      }
      const next = { ...u, ...clone(p), id: u.id, tenantId: u.tenantId, createdAt: u.createdAt } as User;
      users.set(id, next);
      return clone(next);
    },
    async incrementFailedSignIns(userId) {
      const u = users.get(userId);
      if (!u) return 0;
      u.failedSignIns += 1;
      return u.failedSignIns;
    },
    async deleteUser(id) {
      if (users.has(id)) deleteUserCascade(id);
    },
    async listUsers(tenantId, opts) {
      let list = [...users.values()].filter((u) => u.tenantId === tenantId).sort((a, b) => (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
      if (opts?.after !== undefined) list = list.filter((u) => u.id > opts.after!);
      list = list.slice(0, Math.max(0, opts?.limit ?? 100));
      return list.map(clone);
    },

    // ── accounts ──
    async createAccount(account) {
      if (accounts.has(account.id)) throw new AdapterConflictError("Account id exists", "id");
      if (
        find(
          accounts,
          (a) => a.tenantId === account.tenantId && a.provider === account.provider && a.providerAccountId === account.providerAccountId,
        )
      ) {
        throw new AdapterConflictError("Account already exists", "providerAccountId");
      }
      accounts.set(account.id, clone(account));
      return clone(account);
    },
    async getAccount(tenantId, provider, providerAccountId) {
      return cloneOrNull(
        find(accounts, (a) => a.tenantId === tenantId && a.provider === provider && a.providerAccountId === providerAccountId),
      );
    },
    async listAccountsByUser(userId) {
      return sortedCopies([...accounts.values()].filter((a) => a.userId === userId), (a) => a.id);
    },
    async updateAccount(id, patch) {
      const a = accounts.get(id);
      if (!a) return null;
      const next = { ...a, ...clone(defined(patch)), id: a.id, userId: a.userId, tenantId: a.tenantId, createdAt: a.createdAt } as Account;
      accounts.set(id, next);
      return clone(next);
    },
    async deleteAccount(id) {
      accounts.delete(id);
    },

    // ── sessions ──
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
      const next = { ...s, ...clone(defined(patch)) };
      sessions.set(id, next);
      return clone(next);
    },
    async deleteSession(id) {
      sessions.delete(id);
    },
    async deleteSessionsByUser(userId, exceptSessionId) {
      removeWhere(sessions, (s) => s.userId === userId && s.id !== exceptSessionId);
    },
    async listSessionsByUser(userId) {
      return sortedCopies([...sessions.values()].filter((s) => s.userId === userId), (s) => s.id);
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

    // ── refresh tokens ──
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
    async revokeRefreshTokensByUser(userId, revokedAt, opts) {
      for (const t of refresh.values()) {
        if (t.userId !== userId || t.revokedAt) continue;
        if (opts?.clientId !== undefined && t.clientId !== opts.clientId) continue;
        if (opts?.sessionId !== undefined && t.sessionId !== opts.sessionId) continue;
        if (opts?.exceptFamilyId !== undefined && t.familyId === opts.exceptFamilyId) continue;
        t.revokedAt = clone(revokedAt);
      }
    },

    // ── verification tokens ──
    async createVerificationToken(token) {
      if (verifications.has(token.id)) throw new AdapterConflictError("Verification token id exists", "id");
      if (find(verifications, (t) => t.tokenHash === token.tokenHash)) throw new AdapterConflictError("Verification token exists", "tokenHash");
      verifications.set(token.id, clone(token));
      return clone(token);
    },
    async getVerificationToken(tokenHash, type) {
      return cloneOrNull(find(verifications, (v) => v.tokenHash === tokenHash && v.type === type));
    },
    async consumeVerificationToken(tokenHash, type) {
      const t = find(verifications, (v) => v.tokenHash === tokenHash && v.type === type);
      if (!t) return null;
      verifications.delete(t.id);
      return clone(t);
    },
    async deleteVerificationTokens(tenantId, identifier, type) {
      removeWhere(verifications, (v) => v.tenantId === tenantId && v.identifier === identifier && v.type === type);
    },

    // ── RBAC ──
    async createRole(role) {
      if (roles.has(role.id)) throw new AdapterConflictError("Role id exists", "id");
      if (find(roles, (r) => r.tenantId === role.tenantId && r.name === role.name)) throw new AdapterConflictError("Role name exists", "name");
      roles.set(role.id, clone(role));
      return clone(role);
    },
    async getRoleByName(tenantId, name) {
      return cloneOrNull(find(roles, (r) => r.tenantId === tenantId && r.name === name));
    },
    async getRoleById(id) {
      return cloneOrNull(roles.get(id));
    },
    async listRoles(tenantId) {
      return sortedCopies([...roles.values()].filter((r) => r.tenantId === tenantId), (r) => r.id);
    },
    async deleteRole(id) {
      if (roles.has(id)) deleteRoleCascade(id);
    },
    async updateRole(id, patch) {
      const r = roles.get(id);
      if (!r) return null;
      const p = defined(patch);
      if (p.name !== undefined && p.name !== r.name && find(roles, (x) => x.tenantId === r.tenantId && x.name === p.name)) {
        throw new AdapterConflictError("Role name exists", "name");
      }
      const next: Role = { ...r, ...clone(p), id: r.id, tenantId: r.tenantId, createdAt: r.createdAt };
      roles.set(id, next);
      return clone(next);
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
      return [...(rolePerms.get(roleId) ?? [])].sort();
    },
    async assignRole(assignment) {
      const exists = userRoles.some(
        (a) => a.userId === assignment.userId && a.roleId === assignment.roleId && a.scope === assignment.scope,
      );
      if (!exists) userRoles.push(clone(assignment));
    },
    async removeRole(userId, roleId, scope) {
      userRoles = userRoles.filter((a) => !(a.userId === userId && a.roleId === roleId && a.scope === scope));
    },
    async listRoleAssignments(roleId) {
      return userRoles
        .filter((a) => a.roleId === roleId)
        .sort(byCreated((a) => `${a.userId}\0${a.scope ?? ""}`))
        .map(clone);
    },
    async listUserRoles(userId, scope) {
      const out: Array<UserRole & { role: Role }> = [];
      for (const a of scopedAssignments(userId, scope)) {
        const role = roles.get(a.roleId);
        if (role) out.push({ ...clone(a), role: clone(role) });
      }
      return out.sort(byCreated((x) => `${x.roleId}\0${x.scope ?? ""}`));
    },
    async listUserPermissions(userId, scope) {
      const set = new Set<string>();
      for (const a of scopedAssignments(userId, scope)) {
        if (!roles.has(a.roleId)) continue;
        for (const p of rolePerms.get(a.roleId) ?? []) set.add(p);
      }
      return [...set].sort();
    },

    // ── MFA ──
    async createMfaFactor(factor) {
      if (factors.has(factor.id)) throw new AdapterConflictError("MFA factor id exists", "id");
      factors.set(factor.id, clone(factor));
      return clone(factor);
    },
    async getMfaFactor(id) {
      return cloneOrNull(factors.get(id));
    },
    async listMfaFactors(userId) {
      return sortedCopies([...factors.values()].filter((f) => f.userId === userId), (f) => f.id);
    },
    async updateMfaFactor(id, patch, ifSecret) {
      const f = factors.get(id);
      if (!f || (ifSecret !== undefined && f.secret !== ifSecret)) return null;
      const next = { ...f, ...clone(defined(patch)) };
      factors.set(id, next);
      return clone(next);
    },
    async advanceMfaFactorStep(id, step) {
      const f = factors.get(id);
      if (!f || (f.lastUsedStep !== null && f.lastUsedStep >= step)) return null;
      f.lastUsedStep = step;
      return clone(f);
    },
    async deleteMfaFactor(id) {
      factors.delete(id);
    },
    async replaceRecoveryCodes(userId, newCodes) {
      removeWhere(recovery, (r) => r.userId === userId);
      for (const c of newCodes) recovery.set(c.id, clone({ ...c, userId }));
    },
    async useRecoveryCode(userId, codeHash, usedAt) {
      const r = find(recovery, (x) => x.userId === userId && x.codeHash === codeHash && !x.usedAt);
      if (!r) return null;
      r.usedAt = clone(usedAt);
      return clone(r);
    },
    async listRecoveryCodes(userId) {
      return sortedCopies([...recovery.values()].filter((r) => r.userId === userId), (r) => r.id);
    },

    // ── passkeys ──
    async createPasskey(passkey) {
      if (passkeys.has(passkey.id)) throw new AdapterConflictError("Passkey id exists", "id");
      passkeys.set(passkey.id, clone(passkey));
      return clone(passkey);
    },
    async getPasskey(id) {
      return cloneOrNull(passkeys.get(id));
    },
    async listPasskeysByUser(userId) {
      return sortedCopies([...passkeys.values()].filter((p) => p.userId === userId), (p) => p.id);
    },
    async updatePasskey(id, patch) {
      const p = passkeys.get(id);
      if (!p) return null;
      const next = { ...p, ...clone(defined(patch)) };
      passkeys.set(id, next);
      return clone(next);
    },
    async deletePasskey(id) {
      passkeys.delete(id);
    },

    // ── OAuth/OIDC provider ──
    async createClient(client) {
      if (clients.has(client.id)) throw new AdapterConflictError("Client id exists", "id");
      clients.set(client.id, clone(client));
      return clone(client);
    },
    async getClient(id) {
      return cloneOrNull(clients.get(id));
    },
    async listClients(tenantId) {
      return sortedCopies([...clients.values()].filter((c) => c.tenantId === tenantId), (c) => c.id);
    },
    async updateClient(id, patch) {
      const c = clients.get(id);
      if (!c) return null;
      const next = { ...c, ...clone(defined(patch)), id: c.id, tenantId: c.tenantId, createdAt: c.createdAt } as OAuthClient;
      clients.set(id, next);
      return clone(next);
    },
    async deleteClient(id) {
      if (clients.has(id)) deleteClientCascade(id);
    },
    async createAuthorizationCode(code) {
      if (codes.has(code.codeHash)) throw new AdapterConflictError("Authorization code exists", "codeHash");
      codes.set(code.codeHash, clone(code));
      return clone(code);
    },
    async getAuthorizationCode(codeHash) {
      return cloneOrNull(codes.get(codeHash));
    },
    async markAuthorizationCodeUsed(codeHash, usedAt, familyId) {
      const c = codes.get(codeHash);
      if (!c || c.usedAt) return null;
      c.usedAt = clone(usedAt);
      c.familyId = familyId;
      return clone(c);
    },
    async invalidateAuthorizationCodesByUser(userId, usedAt) {
      let n = 0;
      for (const c of codes.values()) {
        if (c.userId === userId && !c.usedAt) {
          c.usedAt = clone(usedAt);
          n++;
        }
      }
      return n;
    },
    async deleteExpiredAuthorizationCodes(now) {
      let n = 0;
      for (const [k, c] of codes) {
        if (c.expiresAt.getTime() <= now.getTime()) {
          codes.delete(k);
          n++;
        }
      }
      return n;
    },
    async upsertConsent(consent) {
      const key = consentKey(consent.userId, consent.clientId);
      const prev = consents.get(key);
      const next = clone(prev ? { ...consent, createdAt: prev.createdAt } : consent);
      consents.set(key, next);
      return clone(next);
    },
    async getConsent(userId, clientId) {
      return cloneOrNull(consents.get(consentKey(userId, clientId)));
    },
    async listConsentsByUser(userId) {
      return sortedCopies([...consents.values()].filter((c) => c.userId === userId), (c) => c.clientId);
    },
    async deleteConsent(userId, clientId) {
      consents.delete(consentKey(userId, clientId));
    },

    // ── API keys ──
    async createApiKey(key) {
      if (apiKeys.has(key.id)) throw new AdapterConflictError("API key id exists", "id");
      if (find(apiKeys, (k) => k.publicId === key.publicId)) throw new AdapterConflictError("API key publicId exists", "publicId");
      apiKeys.set(key.id, clone(key));
      return clone(key);
    },
    async getApiKeyByPublicId(publicId) {
      return cloneOrNull(find(apiKeys, (k) => k.publicId === publicId));
    },
    async getApiKey(id) {
      return cloneOrNull(apiKeys.get(id));
    },
    async listApiKeys(tenantId, opts) {
      return sortedCopies(
        [...apiKeys.values()].filter((k) => k.tenantId === tenantId && (opts?.userId === undefined || k.userId === opts.userId)),
        (k) => k.id,
      );
    },
    async touchApiKey(id, lastUsedAt) {
      const k = apiKeys.get(id);
      if (k && (k.lastUsedAt === null || k.lastUsedAt.getTime() < lastUsedAt.getTime())) k.lastUsedAt = new Date(lastUsedAt);
    },
    async revokeApiKey(id, revokedAt) {
      const k = apiKeys.get(id);
      if (!k) return null;
      if (k.revokedAt === null) k.revokedAt = new Date(revokedAt);
      return clone(k);
    },

    // ── invitations ──
    async createInvitation(inv) {
      if (invitations.has(inv.id)) throw new AdapterConflictError("Invitation id exists", "id");
      if (find(invitations, (i) => i.tokenHash === inv.tokenHash)) throw new AdapterConflictError("Invitation token exists", "tokenHash");
      if (!inv.acceptedAt && !inv.revokedAt && find(invitations, (i) => i.tenantId === inv.tenantId && i.email === inv.email && !i.acceptedAt && !i.revokedAt)) {
        throw new AdapterConflictError("An open invitation for this email exists", "email");
      }
      invitations.set(inv.id, clone(inv));
      return clone(inv);
    },
    async getInvitation(id) {
      return cloneOrNull(invitations.get(id));
    },
    async getInvitationByTokenHash(tokenHash) {
      return cloneOrNull(find(invitations, (i) => i.tokenHash === tokenHash));
    },
    async listInvitations(tenantId, opts) {
      return sortedCopies(
        [...invitations.values()].filter((i) => i.tenantId === tenantId && (opts?.email === undefined || i.email === opts.email)),
        (i) => i.id,
      );
    },
    // No await between the check and the write, so the check-and-set is atomic on the event loop.
    async consumeInvitation(tokenHash, now) {
      const i = find(invitations, (x) => x.tokenHash === tokenHash);
      if (!i || i.acceptedAt || i.revokedAt || i.expiresAt.getTime() <= now.getTime()) return null;
      i.acceptedAt = new Date(now);
      return clone(i);
    },
    async setInvitationAcceptedUser(id, userId) {
      const i = invitations.get(id);
      if (i && i.acceptedAt && i.acceptedUserId === null) i.acceptedUserId = userId;
    },
    async rotateInvitation(id, tokenHash, expiresAt) {
      const i = invitations.get(id);
      if (!i || i.acceptedAt || i.revokedAt) return null;
      if (find(invitations, (x) => x.tokenHash === tokenHash && x.id !== id)) throw new AdapterConflictError("Invitation token exists", "tokenHash");
      i.tokenHash = tokenHash;
      i.expiresAt = new Date(expiresAt);
      return clone(i);
    },
    async revokeInvitation(id, revokedAt) {
      const i = invitations.get(id);
      if (!i) return null;
      if (!i.acceptedAt && !i.revokedAt) i.revokedAt = new Date(revokedAt);
      return clone(i);
    },

    // ── verified domains ──
    async createTenantDomain(d) {
      if (domains.has(d.id)) throw new AdapterConflictError("Domain id exists", "id");
      if (find(domains, (x) => x.tenantId === d.tenantId && x.domain === d.domain)) throw new AdapterConflictError("Domain already claimed by this tenant", "domain");
      if (d.verifiedAt && find(domains, (x) => x.domain === d.domain && x.verifiedAt !== null)) throw new AdapterConflictError("Domain already verified", "domain");
      domains.set(d.id, clone(d));
      return clone(d);
    },
    async getTenantDomain(id) {
      return cloneOrNull(domains.get(id));
    },
    async getTenantDomainByName(tenantId, domain) {
      return cloneOrNull(find(domains, (d) => d.tenantId === tenantId && d.domain === domain));
    },
    async getVerifiedTenantDomain(domain) {
      return cloneOrNull(find(domains, (d) => d.domain === domain && d.verifiedAt !== null));
    },
    async listTenantDomains(tenantId) {
      return sortedCopies([...domains.values()].filter((d) => d.tenantId === tenantId), (d) => d.id);
    },
    async markTenantDomainVerified(id, verifiedAt) {
      const d = domains.get(id);
      if (!d) return null;
      if (d.verifiedAt) return clone(d);
      if (find(domains, (x) => x.id !== id && x.domain === d.domain && x.verifiedAt !== null)) throw new AdapterConflictError("Domain already verified", "domain");
      d.verifiedAt = new Date(verifiedAt);
      return clone(d);
    },
    async deleteTenantDomain(id) {
      domains.delete(id);
    },

    // ── enterprise SSO ──
    async createSsoConnection(c) {
      if (ssoConnections.has(c.id)) throw new AdapterConflictError("SSO connection id exists", "id");
      ssoConnections.set(c.id, clone(c));
      return clone(c);
    },
    async getSsoConnection(id) {
      return cloneOrNull(ssoConnections.get(id));
    },
    async listSsoConnections(tenantId) {
      return sortedCopies([...ssoConnections.values()].filter((c) => c.tenantId === tenantId), (c) => c.id);
    },
    async updateSsoConnection(id, patch) {
      const c = ssoConnections.get(id);
      if (!c) return null;
      const next = { ...c, ...clone(defined(patch)), id: c.id, tenantId: c.tenantId, type: c.type, issuer: c.issuer, createdAt: c.createdAt };
      ssoConnections.set(id, next);
      return clone(next);
    },
    async deleteSsoConnection(id) {
      ssoConnections.delete(id);
    },
  };
}
