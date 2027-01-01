import type { Collection, Filter, IndexDescription, MongoClient } from "mongodb";
import type { DatabaseAdapter } from "../../adapter.js";
import type { Role, UserRole } from "../../types.js";
import {
  accountDoc,
  apiKeyDoc,
  authCodeDoc,
  clientDoc,
  copy,
  invitationDoc,
  type Doc,
  type Row,
  isDuplicateKey,
  mapAccount,
  mapApiKey,
  mapAuthCode,
  mapClient,
  mapConsent,
  mapInvitation,
  mapMfaFactor,
  mapPasskey,
  mapRecoveryCode,
  mapRefresh,
  mapRole,
  mapSession,
  mapSsoConnection,
  mapTenant,
  mapTenantDomain,
  mapUser,
  mapUserRole,
  mapVerification,
  mfaDoc,
  passkeyDoc,
  recoveryDoc,
  refreshDoc,
  rethrow,
  roleDoc,
  sessionDoc,
  ssoConnectionDoc,
  tenantDoc,
  tenantDomainDoc,
  userDoc,
  userRoleDoc,
  verificationDoc,
} from "./mappers.js";

export interface MongodbAdapterOptions {
  /** A MongoClient created by the application. The adapter never connects it; connect before first use. */
  client: MongoClient;
  /** Database name. Defaults to the one in the client's connection string. */
  dbName?: string;
  /** Collection name prefix. Default "authloom_". */
  collectionPrefix?: string;
  /**
   * When true, `close()` also closes the client. Default false: the application created the
   * client, so the application closes it.
   */
  ownsClient?: boolean;
}

const COLLECTIONS = [
  "tenants",
  "users",
  "accounts",
  "sessions",
  "refresh_tokens",
  "verification_tokens",
  "roles",
  "role_permissions",
  "user_roles",
  "mfa_factors",
  "recovery_codes",
  "passkeys",
  "oauth_clients",
  "authorization_codes",
  "consents",
  "api_keys",
  "invitations",
  "tenant_domains",
  "sso_connections",
] as const;
type CollectionName = (typeof COLLECTIONS)[number];

const idx = (name: string, key: Record<string, 1>, unique = false, partialFilterExpression?: Record<string, unknown>): IndexDescription => ({
  name,
  key,
  unique,
  ...(partialFilterExpression ? { partialFilterExpression } : {}),
});

/** Index definitions. Unique index names are mapped to conflict fields in mappers.ts (INDEX_FIELDS). */
const INDEXES: Record<CollectionName, IndexDescription[]> = {
  tenants: [],
  users: [
    idx("uq_users_tenant_email", { tenantId: 1, email: 1 }, true),
    // keyset pagination: WHERE tenantId = ? AND _id > ? ORDER BY _id
    idx("users_tenant_id", { tenantId: 1, _id: 1 }),
    // externalId is unique per tenant only while it is a string (null / absent are not indexed).
    idx("uq_users_tenant_external_id", { tenantId: 1, externalId: 1 }, true, { externalId: { $type: "string" } }),
  ],
  accounts: [
    idx("uq_accounts_provider", { tenantId: 1, provider: 1, providerAccountId: 1 }, true),
    idx("accounts_user", { userId: 1 }),
  ],
  sessions: [
    idx("uq_sessions_token_hash", { tokenHash: 1 }, true),
    idx("sessions_user", { userId: 1 }),
    idx("sessions_tenant", { tenantId: 1 }),
    idx("sessions_expires", { expiresAt: 1 }),
  ],
  refresh_tokens: [
    idx("uq_refresh_tokens_token_hash", { tokenHash: 1 }, true),
    idx("refresh_tokens_family", { familyId: 1 }),
    idx("refresh_tokens_user", { userId: 1 }),
    idx("refresh_tokens_tenant", { tenantId: 1 }),
    idx("refresh_tokens_client", { clientId: 1 }),
    idx("refresh_tokens_expires", { expiresAt: 1 }),
  ],
  verification_tokens: [
    idx("uq_verification_tokens_token_hash", { tokenHash: 1 }, true),
    idx("verification_tokens_identifier", { tenantId: 1, identifier: 1, type: 1 }),
    idx("verification_tokens_expires", { expiresAt: 1 }),
  ],
  roles: [idx("uq_roles_tenant_name", { tenantId: 1, name: 1 }, true)],
  role_permissions: [idx("uq_role_permissions", { roleId: 1, permission: 1 }, true)],
  // null scope is an ordinary value for Mongo unique indexes, so (user, role, null) is unique too.
  user_roles: [idx("uq_user_roles", { userId: 1, roleId: 1, scope: 1 }, true), idx("user_roles_role", { roleId: 1 })],
  mfa_factors: [idx("mfa_factors_user", { userId: 1 })],
  recovery_codes: [idx("uq_recovery_codes_user_code", { userId: 1, codeHash: 1 }, true)],
  passkeys: [idx("passkeys_user", { userId: 1 }), idx("passkeys_tenant", { tenantId: 1 })],
  oauth_clients: [idx("oauth_clients_tenant", { tenantId: 1 })],
  authorization_codes: [
    idx("authorization_codes_client", { clientId: 1 }),
    idx("authorization_codes_user", { userId: 1 }),
    idx("authorization_codes_tenant", { tenantId: 1 }),
    idx("authorization_codes_expires", { expiresAt: 1 }),
  ],
  consents: [idx("uq_consents_user_client", { userId: 1, clientId: 1 }, true), idx("consents_client", { clientId: 1 })],
  api_keys: [idx("uq_api_keys_public_id", { publicId: 1 }, true), idx("api_keys_tenant", { tenantId: 1 }), idx("api_keys_user", { userId: 1 })],
  invitations: [
    idx("uq_invitations_token_hash", { tokenHash: 1 }, true),
    idx("invitations_tenant_email", { tenantId: 1, email: 1 }),
    // One open (not accepted, not revoked) invitation per tenant and email.
    idx("uq_invitations_open_email", { tenantId: 1, email: 1 }, true, { acceptedAt: { $type: "null" }, revokedAt: { $type: "null" } }),
    idx("invitations_invited_by", { invitedBy: 1 }),
    idx("invitations_accepted_user", { acceptedUserId: 1 }),
  ],
  tenant_domains: [
    idx("uq_tenant_domains_tenant_domain", { tenantId: 1, domain: 1 }, true),
    // A domain is verified by at most one tenant in the deployment; pending claims may overlap.
    idx("uq_tenant_domains_verified_domain", { domain: 1 }, true, { verifiedAt: { $type: "date" } }),
  ],
  sso_connections: [idx("sso_connections_tenant", { tenantId: 1 })],
};

const CHUNK = 1000;
const BY_CREATED = { createdAt: 1, _id: 1 } as const;

/**
 * MongoDB adapter (MongoDB 6+, driver v6). Needs no replica set and no transactions: every write the
 * contract requires to be atomic is a single-document operation (findOneAndUpdate / findOneAndDelete).
 * Call `migrate()` once at startup to create the indexes (idempotent, safe to run concurrently).
 */
export function mongodbAdapter(opts: MongodbAdapterOptions): DatabaseAdapter {
  const { client } = opts;
  const prefix = opts.collectionPrefix ?? "authloom_";
  const db = client.db(opts.dbName);
  const C = (name: CollectionName): Collection<Doc> => db.collection(`${prefix}${name}`);

  const tenants = C("tenants");
  const users = C("users");
  const accounts = C("accounts");
  const sessions = C("sessions");
  const refreshTokens = C("refresh_tokens");
  const verificationTokens = C("verification_tokens");
  const roles = C("roles");
  const rolePermissions = C("role_permissions");
  const userRoles = C("user_roles");
  const mfaFactors = C("mfa_factors");
  const recoveryCodes = C("recovery_codes");
  const passkeys = C("passkeys");
  const clients = C("oauth_clients");
  const authCodes = C("authorization_codes");
  const consents = C("consents");
  const apiKeys = C("api_keys");
  const invitations = C("invitations");
  const tenantDomains = C("tenant_domains");
  const ssoConnections = C("sso_connections");

  /** Insert a document, translating duplicate-key errors. Returns the mapped stored record. */
  const create = async <R>(col: Collection<Doc>, doc: Doc, map: (d: Row) => R, idField = "id"): Promise<R> => {
    try {
      await col.insertOne(doc);
    } catch (err) {
      return rethrow(err, idField);
    }
    return map(doc);
  };

  const getOne = async <R>(col: Collection<Doc>, filter: Filter<Doc>, map: (d: Row) => R): Promise<R | null> => {
    const d = await col.findOne(filter);
    return d ? map(d) : null;
  };

  const list = async <R>(col: Collection<Doc>, filter: Filter<Doc>, map: (d: Row) => R, sort: Record<string, 1 | -1> = BY_CREATED): Promise<R[]> =>
    (await col.find(filter).sort(sort).toArray()).map(map);

  /**
   * $set the whitelisted keys of `patch` that are not undefined (null is a real value).
   * Empty patch returns the current record. Missing record returns null (findOneAndUpdate without upsert).
   */
  const update = async <R>(
    col: Collection<Doc>,
    id: string,
    patch: Record<string, unknown>,
    keys: readonly string[],
    map: (d: Row) => R,
    only: Filter<Doc> = {},
  ): Promise<R | null> => {
    const $set: Record<string, unknown> = {};
    for (const k of keys) {
      const v = patch[k];
      if (v !== undefined) $set[k] = copy(v);
    }
    if (Object.keys($set).length === 0) return getOne(col, { ...only, _id: id }, map);
    try {
      const d = await col.findOneAndUpdate({ ...only, _id: id }, { $set }, { returnDocument: "after" });
      return d ? map(d) : null;
    } catch (err) {
      return rethrow(err);
    }
  };

  /**
   * Revoke refresh tokens. An updateMany can miss a document inserted while it runs, such as the child a refresh stores
   * meanwhile: repeat until a fresh read finds nothing left. (Nothing modified is not enough: another revocation may have taken
   * the same documents first.) A child stored after that read started has a parent already revoked, and the refresh re-reads
   * the parent after storing the child, then revokes the family itself.
   */
  const revokeRefreshTokens = async (filter: Filter<Doc>, revokedAt: Date): Promise<void> => {
    const live = { ...filter, revokedAt: null };
    do await refreshTokens.updateMany(live, { $set: { revokedAt: new Date(revokedAt) } });
    while (await refreshTokens.findOne(live, { projection: { _id: 1 }, readPreference: "primary" })); // a secondary may lag behind
  };

  /** All `_id`s matching a filter (used by cascades). */
  const idsOf = async (col: Collection<Doc>, filter: Filter<Doc>): Promise<string[]> =>
    (await col.find(filter, { projection: { _id: 1 } }).toArray()).map((d) => d._id as string);

  /** deleteMany({ [field]: { $in: ids } }) in chunks so the filter never grows unbounded. */
  const deleteIn = async (col: Collection<Doc>, field: string, ids: string[]): Promise<void> => {
    for (let i = 0; i < ids.length; i += CHUNK) {
      await col.deleteMany({ [field]: { $in: ids.slice(i, i + CHUNK) } });
    }
  };

  /** Idempotent insert of a join-table row (no natural id: the driver adds an ObjectId `_id`, hence the `as Doc` casts at call sites): a duplicate means it already exists, which is fine. */
  const insertIgnoreDuplicate = async (col: Collection<Doc>, doc: Doc): Promise<void> => {
    try {
      await col.insertOne(doc);
    } catch (err) {
      if (!isDuplicateKey(err)) throw err;
    }
  };

  /** Matching user_roles for the scope semantics of the contract. */
  const scopeQuery = (userId: string, scope: string | null | undefined): Filter<Doc> => {
    if (scope === undefined) return { userId };
    if (scope === null) return { userId, scope: null };
    return { userId, scope: { $in: [scope, null] } };
  };

  const rolesFor = async (assignments: Doc[]): Promise<Map<string, Role>> => {
    const roleIds = [...new Set(assignments.map((a) => a.roleId as string))];
    const found = roleIds.length ? await roles.find({ _id: { $in: roleIds } }).toArray() : [];
    return new Map(found.map((d) => [d._id as string, mapRole(d)]));
  };

  return {
    /**
     * Creates every index. Idempotent (same name + spec is a no-op) and safe under concurrent calls:
     * collection-creation / index-build races reported by the server are retried once.
     */
    async migrate() {
      const raceCodes = new Set([48, 68, 85, 86]); // NamespaceExists, IndexAlreadyExists, IndexOptionsConflict, IndexKeySpecsConflict
      for (const name of COLLECTIONS) {
        const defs = INDEXES[name];
        if (defs.length === 0) {
          await db.createCollection(`${prefix}${name}`).catch((err: { code?: number }) => {
            if (err.code !== 48) throw err;
          });
          continue;
        }
        const col = C(name);
        try {
          await col.createIndexes(defs);
        } catch (err) {
          if (!raceCodes.has((err as { code?: number }).code ?? -1)) throw err;
          await col.createIndexes(defs);
        }
      }
    },
    async close() {
      if (opts.ownsClient) await client.close();
    },

    // ── tenants
    createTenant: (t) => create(tenants, tenantDoc(t), mapTenant),
    getTenant: (id) => getOne(tenants, { _id: id }, mapTenant),
    listTenants: () => list(tenants, {}, mapTenant),
    updateTenant: (id, patch) => update(tenants, id, patch, ["name", "metadata", "settings", "updatedAt"], mapTenant),
    /**
     * Cascade, dependents first (no foreign keys in Mongo). Not atomic: a crash midway leaves a
     * partially deleted tenant that a retry of deleteTenant finishes.
     */
    async deleteTenant(id) {
      const userIds = await idsOf(users, { tenantId: id });
      const roleIds = await idsOf(roles, { tenantId: id });
      const clientIds = await idsOf(clients, { tenantId: id });
      await deleteIn(rolePermissions, "roleId", roleIds);
      await deleteIn(userRoles, "roleId", roleIds);
      await deleteIn(userRoles, "userId", userIds);
      await deleteIn(mfaFactors, "userId", userIds);
      await deleteIn(recoveryCodes, "userId", userIds);
      await deleteIn(consents, "userId", userIds);
      await deleteIn(consents, "clientId", clientIds);
      await deleteIn(passkeys, "userId", userIds);
      await deleteIn(apiKeys, "userId", userIds);
      await deleteIn(authCodes, "userId", userIds);
      await deleteIn(authCodes, "clientId", clientIds);
      await deleteIn(refreshTokens, "clientId", clientIds);
      for (const col of [apiKeys, invitations, tenantDomains, ssoConnections, passkeys, authCodes, refreshTokens, sessions, accounts, verificationTokens, clients, roles, users]) {
        await col.deleteMany({ tenantId: id });
      }
      await tenants.deleteOne({ _id: id });
    },

    // ── users
    createUser: (u) => create(users, userDoc(u), mapUser),
    getUserById: (id) => getOne(users, { _id: id }, mapUser),
    getUserByEmail: (tenantId, email) => getOne(users, { tenantId, email }, mapUser),
    getUserByExternalId: (tenantId, externalId) => getOne(users, { tenantId, externalId }, mapUser),
    updateUser: (id, patch) =>
      update(
        users,
        id,
        patch,
        ["email", "emailVerifiedAt", "passwordHash", "name", "image", "metadata", "mfaEnabled", "failedSignIns", "signInLockedAt", "disabledAt", "externalId", "updatedAt"],
        mapUser,
      ),
    async incrementFailedSignIns(userId) {
      try {
        const d = await users.findOneAndUpdate({ _id: userId }, { $inc: { failedSignIns: 1 } } as Record<string, unknown>, { returnDocument: "after" });
        return d ? Number(d.failedSignIns ?? 0) : 0;
      } catch (err) {
        return rethrow(err);
      }
    },
    async deleteUser(id) {
      for (const col of [accounts, sessions, refreshTokens, userRoles, mfaFactors, recoveryCodes, passkeys, authCodes, consents, apiKeys]) {
        await col.deleteMany({ userId: id });
      }
      // Invitations outlive the people they point at; the references are cleared (as ON DELETE SET NULL would).
      await invitations.updateMany({ invitedBy: id }, { $set: { invitedBy: null } });
      await invitations.updateMany({ acceptedUserId: id }, { $set: { acceptedUserId: null } });
      await users.deleteOne({ _id: id });
    },
    // Ordered by _id so `after` ($gt) is a stable keyset cursor.
    async listUsers(tenantId, o) {
      const limit = o?.limit ?? 100;
      if (limit <= 0) return [];
      const filter: Filter<Doc> = o?.after === undefined ? { tenantId } : { tenantId, _id: { $gt: o.after } };
      return (await users.find(filter).sort({ _id: 1 }).limit(limit).toArray()).map(mapUser);
    },

    // ── accounts
    createAccount: (a) => create(accounts, accountDoc(a), mapAccount),
    getAccount: (tenantId, provider, providerAccountId) => getOne(accounts, { tenantId, provider, providerAccountId }, mapAccount),
    listAccountsByUser: (userId) => list(accounts, { userId }, mapAccount),
    updateAccount: (id, patch) =>
      update(accounts, id, patch, ["provider", "providerAccountId", "accessToken", "refreshToken", "expiresAt", "scope"], mapAccount),
    async deleteAccount(id) {
      await accounts.deleteOne({ _id: id });
    },

    // ── sessions
    createSession: (s) => create(sessions, sessionDoc(s), mapSession),
    getSessionByTokenHash: (h) => getOne(sessions, { tokenHash: h }, mapSession),
    updateSession: (id, patch) => update(sessions, id, patch, ["expiresAt", "lastUsedAt", "amr"], mapSession),
    async deleteSession(id) {
      await sessions.deleteOne({ _id: id });
    },
    async deleteSessionsByUser(userId, except) {
      await sessions.deleteMany(except === undefined ? { userId } : { userId, _id: { $ne: except } });
    },
    listSessionsByUser: (userId) => list(sessions, { userId }, mapSession),
    async deleteExpiredSessions(now) {
      return (await sessions.deleteMany({ expiresAt: { $lte: now } })).deletedCount;
    },

    // ── refresh tokens
    createRefreshToken: (t) => create(refreshTokens, refreshDoc(t), mapRefresh),
    getRefreshTokenByHash: (h) => getOne(refreshTokens, { tokenHash: h }, mapRefresh),
    /** Single-document findOneAndUpdate: the filter and the $set are applied atomically, so exactly one concurrent caller matches. */
    async markRefreshTokenUsed(id, usedAt) {
      const d = await refreshTokens.findOneAndUpdate(
        { _id: id, usedAt: null, revokedAt: null },
        { $set: { usedAt: new Date(usedAt) } },
        { returnDocument: "after" },
      );
      return d ? mapRefresh(d) : null;
    },
    revokeRefreshTokenFamily: (familyId, revokedAt) => revokeRefreshTokens({ familyId }, revokedAt),
    async revokeRefreshTokensByUser(userId, revokedAt, o) {
      const filter: Filter<Doc> = { userId };
      if (o?.clientId !== undefined) filter.clientId = o.clientId;
      if (o?.sessionId !== undefined) filter.sessionId = o.sessionId;
      if (o?.exceptFamilyId !== undefined) filter.familyId = { $ne: o.exceptFamilyId };
      await revokeRefreshTokens(filter, revokedAt);
    },

    // ── verification tokens
    createVerificationToken: (t) => create(verificationTokens, verificationDoc(t), mapVerification),
    getVerificationToken: (tokenHash, type) => getOne(verificationTokens, { tokenHash, type }, mapVerification),
    /** findOneAndDelete is atomic per document: only one concurrent caller receives the document. */
    async consumeVerificationToken(tokenHash, type) {
      const d = await verificationTokens.findOneAndDelete({ tokenHash, type });
      return d ? mapVerification(d) : null;
    },
    async deleteVerificationTokens(tenantId, identifier, type) {
      await verificationTokens.deleteMany({ tenantId, identifier, type });
    },

    // ── RBAC
    createRole: (r) => create(roles, roleDoc(r), mapRole),
    getRoleByName: (tenantId, name) => getOne(roles, { tenantId, name }, mapRole),
    getRoleById: (id) => getOne(roles, { _id: id }, mapRole),
    listRoles: (tenantId) => list(roles, { tenantId }, mapRole),
    async deleteRole(id) {
      await rolePermissions.deleteMany({ roleId: id });
      await userRoles.deleteMany({ roleId: id });
      await roles.deleteOne({ _id: id });
    },
    updateRole: (id, patch) => update(roles, id, patch, ["name", "description"], mapRole),
    addPermissionToRole: (roleId, permission) => insertIgnoreDuplicate(rolePermissions, { roleId, permission } as unknown as Doc),
    async removePermissionFromRole(roleId, permission) {
      await rolePermissions.deleteOne({ roleId, permission });
    },
    async listRolePermissions(roleId) {
      return (await rolePermissions.find({ roleId }).sort({ permission: 1 }).toArray()).map((d) => d.permission as string);
    },
    assignRole: (a) => insertIgnoreDuplicate(userRoles, userRoleDoc(a) as unknown as Doc),
    async removeRole(userId, roleId, scope) {
      await userRoles.deleteOne({ userId, roleId, scope });
    },
    async listRoleAssignments(roleId) {
      // null sorts before strings in Mongo, matching "scope NULLS FIRST".
      return (await userRoles.find({ roleId }).sort({ createdAt: 1, userId: 1, scope: 1 }).toArray()).map(mapUserRole);
    },
    async listUserRoles(userId, scope) {
      // null sorts before strings in Mongo, matching "scope NULLS FIRST".
      const assignments = await userRoles.find(scopeQuery(userId, scope)).sort({ createdAt: 1, roleId: 1, scope: 1 }).toArray();
      const byId = await rolesFor(assignments);
      const out: Array<UserRole & { role: Role }> = [];
      for (const a of assignments) {
        const role = byId.get(a.roleId as string);
        if (role) out.push({ ...mapUserRole(a), role });
      }
      return out;
    },
    async listUserPermissions(userId, scope) {
      const roleIds = [...new Set((await userRoles.find(scopeQuery(userId, scope)).toArray()).map((a) => a.roleId as string))];
      if (roleIds.length === 0) return [];
      const perms = await rolePermissions.distinct("permission", { roleId: { $in: roleIds } });
      return (perms as string[]).sort();
    },

    // ── MFA
    createMfaFactor: (f) => create(mfaFactors, mfaDoc(f), mapMfaFactor),
    getMfaFactor: (id) => getOne(mfaFactors, { _id: id }, mapMfaFactor),
    listMfaFactors: (userId) => list(mfaFactors, { userId }, mapMfaFactor),
    updateMfaFactor: (id, patch, ifSecret) => update(mfaFactors, id, patch, ["confirmedAt", "label", "secret"], mapMfaFactor, ifSecret === undefined ? {} : { secret: ifSecret }),
    /** Filter (null or lower step) and $set are one atomic document update, so a replayed step matches nothing. */
    async advanceMfaFactorStep(id, step) {
      const d = await mfaFactors.findOneAndUpdate(
        { _id: id, $or: [{ lastUsedStep: null }, { lastUsedStep: { $lt: step } }] },
        { $set: { lastUsedStep: step } },
        { returnDocument: "after" },
      );
      return d ? mapMfaFactor(d) : null;
    },
    async deleteMfaFactor(id) {
      await mfaFactors.deleteOne({ _id: id });
    },
    /**
     * NOT atomic (deleteMany, then insertMany): a crash in between leaves the user with no recovery
     * codes, and concurrent replaces could interleave. Acceptable because it only runs on explicit user
     * action (regenerate codes), and the caller can simply run it again.
     */
    async replaceRecoveryCodes(userId, codes) {
      await recoveryCodes.deleteMany({ userId });
      if (codes.length === 0) return;
      try {
        await recoveryCodes.insertMany(codes.map((c) => recoveryDoc(userId, c)));
      } catch (err) {
        rethrow(err);
      }
    },
    async useRecoveryCode(userId, codeHash, usedAt) {
      const d = await recoveryCodes.findOneAndUpdate(
        { userId, codeHash, usedAt: null },
        { $set: { usedAt: new Date(usedAt) } },
        { returnDocument: "after" },
      );
      return d ? mapRecoveryCode(d) : null;
    },
    listRecoveryCodes: (userId) => list(recoveryCodes, { userId }, mapRecoveryCode),

    // ── passkeys
    createPasskey: (p) => create(passkeys, passkeyDoc(p), mapPasskey),
    getPasskey: (id) => getOne(passkeys, { _id: id }, mapPasskey),
    listPasskeysByUser: (userId) => list(passkeys, { userId }, mapPasskey),
    updatePasskey: (id, patch) => update(passkeys, id, patch, ["counter", "lastUsedAt", "name", "backedUp"], mapPasskey),
    async deletePasskey(id) {
      await passkeys.deleteOne({ _id: id });
    },

    // ── OAuth/OIDC provider
    createClient: (c) => create(clients, clientDoc(c), mapClient),
    getClient: (id) => getOne(clients, { _id: id }, mapClient),
    listClients: (tenantId) => list(clients, { tenantId }, mapClient),
    updateClient: (id, patch) =>
      update(
        clients,
        id,
        patch,
        ["name", "secretHash", "redirectUris", "postLogoutRedirectUris", "grantTypes", "scopes", "tokenEndpointAuthMethod", "firstParty", "metadata", "updatedAt"],
        mapClient,
      ),
    async deleteClient(id) {
      await authCodes.deleteMany({ clientId: id });
      await consents.deleteMany({ clientId: id });
      await refreshTokens.deleteMany({ clientId: id });
      await clients.deleteOne({ _id: id });
    },
    createAuthorizationCode: (c) => create(authCodes, authCodeDoc(c), mapAuthCode, "codeHash"),
    getAuthorizationCode: (codeHash) => getOne(authCodes, { _id: codeHash }, mapAuthCode),
    async markAuthorizationCodeUsed(codeHash, usedAt, familyId) {
      const d = await authCodes.findOneAndUpdate(
        { _id: codeHash, usedAt: null },
        { $set: { usedAt: new Date(usedAt), familyId } },
        { returnDocument: "after" },
      );
      return d ? mapAuthCode(d) : null;
    },
    async invalidateAuthorizationCodesByUser(userId, usedAt) {
      return (await authCodes.updateMany({ userId, usedAt: null }, { $set: { usedAt: new Date(usedAt) } })).modifiedCount;
    },
    async deleteExpiredAuthorizationCodes(now) {
      return (await authCodes.deleteMany({ expiresAt: { $lte: now } })).deletedCount;
    },
    /**
     * Upsert on (userId, clientId): $set replaces scopes/updatedAt, $setOnInsert keeps the original
     * createdAt. Two concurrent first-time upserts can race to a duplicate-key error on the unique
     * index; the loser retries once and then takes the update path.
     */
    async upsertConsent(c) {
      for (let attempt = 0; ; attempt++) {
        try {
          const d = await consents.findOneAndUpdate(
            { userId: c.userId, clientId: c.clientId },
            { $set: { scopes: [...c.scopes], updatedAt: new Date(c.updatedAt) }, $setOnInsert: { createdAt: new Date(c.createdAt) } },
            { upsert: true, returnDocument: "after" },
          );
          return mapConsent(d!);
        } catch (err) {
          if (!isDuplicateKey(err) || attempt >= 2) return rethrow(err);
        }
      }
    },
    getConsent: (userId, clientId) => getOne(consents, { userId, clientId }, mapConsent),
    listConsentsByUser: (userId) => list(consents, { userId }, mapConsent, { createdAt: 1, clientId: 1 }),
    async deleteConsent(userId, clientId) {
      await consents.deleteOne({ userId, clientId });
    },

    // ── API keys
    createApiKey: (k) => create(apiKeys, apiKeyDoc(k), mapApiKey),
    getApiKeyByPublicId: (publicId) => getOne(apiKeys, { publicId }, mapApiKey),
    getApiKey: (id) => getOne(apiKeys, { _id: id }, mapApiKey),
    listApiKeys: (tenantId, o) => list(apiKeys, o?.userId !== undefined ? { tenantId, userId: o.userId } : { tenantId }, mapApiKey),
    /** Single conditional update: only moves lastUsedAt forward. */
    async touchApiKey(id, lastUsedAt) {
      await apiKeys.updateOne(
        { _id: id, $or: [{ lastUsedAt: null }, { lastUsedAt: { $lt: new Date(lastUsedAt) } }] },
        { $set: { lastUsedAt: new Date(lastUsedAt) } },
      );
    },
    /** Sets revokedAt only while it is null (first revocation wins), then returns the stored document. */
    async revokeApiKey(id, revokedAt) {
      await apiKeys.updateOne({ _id: id, revokedAt: null }, { $set: { revokedAt: new Date(revokedAt) } });
      return getOne(apiKeys, { _id: id }, mapApiKey);
    },

    // ── invitations
    createInvitation: (i) => create(invitations, invitationDoc(i), mapInvitation),
    getInvitation: (id) => getOne(invitations, { _id: id }, mapInvitation),
    getInvitationByTokenHash: (tokenHash) => getOne(invitations, { tokenHash }, mapInvitation),
    listInvitations: (tenantId, o) => list(invitations, o?.email !== undefined ? { tenantId, email: o.email } : { tenantId }, mapInvitation),
    /** Single findOneAndUpdate: only the call that still sees the invitation open sets acceptedAt. */
    async consumeInvitation(tokenHash, now) {
      const d = await invitations.findOneAndUpdate(
        { tokenHash, acceptedAt: null, revokedAt: null, expiresAt: { $gt: new Date(now) } },
        { $set: { acceptedAt: new Date(now) } },
        { returnDocument: "after" },
      );
      return d ? mapInvitation(d) : null;
    },
    async setInvitationAcceptedUser(id, userId) {
      await invitations.updateOne({ _id: id, acceptedAt: { $ne: null }, acceptedUserId: null }, { $set: { acceptedUserId: userId } });
    },
    async rotateInvitation(id, tokenHash, expiresAt) {
      try {
        const d = await invitations.findOneAndUpdate(
          { _id: id, acceptedAt: null, revokedAt: null },
          { $set: { tokenHash, expiresAt: new Date(expiresAt) } },
          { returnDocument: "after" },
        );
        return d ? mapInvitation(d) : null;
      } catch (err) {
        return rethrow(err);
      }
    },
    /** Sets revokedAt only while the invitation is open (first revocation wins), then returns the stored document. */
    async revokeInvitation(id, revokedAt) {
      await invitations.updateOne({ _id: id, acceptedAt: null, revokedAt: null }, { $set: { revokedAt: new Date(revokedAt) } });
      return getOne(invitations, { _id: id }, mapInvitation);
    },

    // ── verified domains
    createTenantDomain: (d) => create(tenantDomains, tenantDomainDoc(d), mapTenantDomain),
    getTenantDomain: (id) => getOne(tenantDomains, { _id: id }, mapTenantDomain),
    getTenantDomainByName: (tenantId, domain) => getOne(tenantDomains, { tenantId, domain }, mapTenantDomain),
    getVerifiedTenantDomain: (domain) => getOne(tenantDomains, { domain, verifiedAt: { $ne: null } }, mapTenantDomain),
    listTenantDomains: (tenantId) => list(tenantDomains, { tenantId }, mapTenantDomain),
    /** The partial unique index rejects a second verified claim of the same domain (duplicate key, mapped to a "domain" conflict). */
    async markTenantDomainVerified(id, verifiedAt) {
      try {
        const d = await tenantDomains.findOneAndUpdate({ _id: id, verifiedAt: null }, { $set: { verifiedAt: new Date(verifiedAt) } }, { returnDocument: "after" });
        if (d) return mapTenantDomain(d);
      } catch (err) {
        return rethrow(err);
      }
      return getOne(tenantDomains, { _id: id }, mapTenantDomain); // already verified (unchanged) or missing
    },
    async deleteTenantDomain(id) {
      await tenantDomains.deleteOne({ _id: id });
    },

    // ── enterprise SSO
    createSsoConnection: (c) => create(ssoConnections, ssoConnectionDoc(c), mapSsoConnection),
    getSsoConnection: (id) => getOne(ssoConnections, { _id: id }, mapSsoConnection),
    listSsoConnections: (tenantId) => list(ssoConnections, { tenantId }, mapSsoConnection),
    updateSsoConnection: (id, patch) =>
      update(ssoConnections, id, patch, ["name", "clientId", "clientSecret", "scopes", "tokenEndpointAuthMethod", "enabled", "updatedAt"], mapSsoConnection),
    async deleteSsoConnection(id) {
      await ssoConnections.deleteOne({ _id: id });
    },
  };
}
