/**
 * SQLite adapter. Requires SQLite 3.35+ (RETURNING) and a synchronous driver passed in by the caller,
 * so Authloom adds no dependency. Any object matching {@link SqliteDatabase} works.
 *
 * node:sqlite (Node 22.5+, built in):
 * ```ts
 * import { DatabaseSync } from "node:sqlite";
 * import { sqliteAdapter } from "authloom/adapters/sqlite";
 *
 * const adapter = sqliteAdapter({ database: new DatabaseSync("auth.db") });
 * await adapter.migrate();
 * ```
 *
 * bun:sqlite (Bun): `new Database("auth.db")` from "bun:sqlite", passed the same way.
 *
 * better-sqlite3:
 * ```ts
 * import Database from "better-sqlite3";
 * import { sqliteAdapter } from "authloom/adapters/sqlite";
 *
 * const adapter = sqliteAdapter({ database: new Database("auth.db") });
 * await adapter.migrate();
 * ```
 *
 * Storage: timestamps are integer epoch milliseconds, JSON values and arrays are TEXT JSON, booleans 0/1.
 * Every cascade in the contract is an `ON DELETE CASCADE` foreign key, so the adapter enables
 * `PRAGMA foreign_keys = ON` on the connection you pass in. The connection is shared, so run with a
 * single connection per database file (and enable WAL yourself for file databases if you want it).
 */
import type { DatabaseAdapter } from "../../adapter.js";
import type { Role, UserRole } from "../../types.js";
import type { SqliteDatabase, SqliteParam } from "./driver.js";
import {
  bit,
  jsonText,
  mapAccount,
  mapAuthCode,
  mapClient,
  mapApiKey,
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
  mapVerification,
  ms,
  rethrow,
  type Row,
} from "./mappers.js";
import { migrations, runMigrations, validatePrefix } from "./migrations.js";

export { migrations, runMigrations };
export type { Migration } from "./migrations.js";
export type { SqliteDatabase, SqliteParam, SqliteStatement } from "./driver.js";

export interface SqliteAdapterOptions {
  /** A `node:sqlite` DatabaseSync or a better-sqlite3 Database. */
  database: SqliteDatabase;
  /** Prefix for every table and index name. Default "authloom_". */
  tablePrefix?: string;
}

type Encoder = (v: never) => SqliteParam;
const date: Encoder = ((v: Date | null) => ms(v)) as Encoder;
const json: Encoder = ((v: unknown) => jsonText(v)) as Encoder;
const flag: Encoder = ((v: boolean) => bit(v)) as Encoder;
const plain: Encoder = ((v: SqliteParam) => v) as Encoder;

/** patch key -> [column, encoder] */
type Cols = Record<string, [column: string, encode: Encoder]>;

export function sqliteAdapter(opts: SqliteAdapterOptions): DatabaseAdapter {
  const { database: db } = opts;
  const prefix = validatePrefix(opts.tablePrefix ?? "authloom_");
  const T = (name: string): string => `"${prefix}${name}"`;

  db.exec("PRAGMA foreign_keys = ON");

  const exec = <R>(fn: () => R): R => {
    try {
      return fn();
    } catch (err) {
      return rethrow(err);
    }
  };
  const one = <R>(sql: string, params: SqliteParam[], map: (r: Row) => R): R | null =>
    exec(() => {
      const row = db.prepare(sql).get(...params) as Row | undefined;
      return row ? map(row) : null;
    });
  const many = <R>(sql: string, params: SqliteParam[], map: (r: Row) => R): R[] =>
    exec(() => (db.prepare(sql).all(...params) as Row[]).map(map));
  /** Statement that changes rows; returns the number of rows affected. */
  const write = (sql: string, params: SqliteParam[] = []): number =>
    exec(() => Number((db.prepare(sql).run(...params) as { changes: number | bigint }).changes));
  /** INSERT ... RETURNING for a create: always yields a row. */
  const insert = <R>(sql: string, params: SqliteParam[], map: (r: Row) => R): R => one(sql, params, map)!;

  /** UPDATE ... RETURNING from a patch. An empty patch returns the current row. */
  const update = <R>(table: string, id: string, patch: Record<string, unknown>, cols: Cols, map: (r: Row) => R, only?: [column: string, value: SqliteParam]): R | null => {
    const sets: string[] = [];
    const params: SqliteParam[] = [];
    for (const [key, [column, encode]] of Object.entries(cols)) {
      const v = patch[key];
      if (v === undefined) continue;
      params.push((encode as (v: unknown) => SqliteParam)(v));
      sets.push(`${column} = ?`);
    }
    params.push(id);
    if (only) params.push(only[1]);
    const where = `WHERE id = ?${only ? ` AND ${only[0]} = ?` : ""}`;
    if (sets.length === 0) return one(`SELECT * FROM ${T(table)} ${where}`, params, map);
    return one(`UPDATE ${T(table)} SET ${sets.join(", ")} ${where} RETURNING *`, params, map);
  };

  /** Runs `fn` inside a SAVEPOINT (valid whether or not the caller already has a transaction open). */
  const atomic = <R>(fn: () => R): R => {
    db.exec("SAVEPOINT authloom_tx");
    try {
      const out = fn();
      db.exec("RELEASE authloom_tx");
      return out;
    } catch (err) {
      db.exec("ROLLBACK TO authloom_tx");
      db.exec("RELEASE authloom_tx");
      throw err;
    }
  };

  /** scope filter shared by listUserRoles / listUserPermissions. */
  const scopeFilter = (scope: string | null | undefined, params: SqliteParam[]): string => {
    if (scope === undefined) return "";
    if (scope === null) return "AND ur.scope IS NULL";
    params.push(scope);
    return "AND (ur.scope = ? OR ur.scope IS NULL)";
  };

  const adapter: DatabaseAdapter = {
    async migrate() {
      runMigrations(db, prefix);
    },
    async close() {
      await db.close?.();
    },

    // ── tenants
    createTenant: async (t) =>
      insert(
        `INSERT INTO ${T("tenants")} (id, name, metadata, settings, created_at, updated_at) VALUES (?,?,?,?,?,?) RETURNING *`,
        [t.id, t.name, jsonText(t.metadata), jsonText(t.settings), ms(t.createdAt), ms(t.updatedAt)],
        mapTenant,
      ),
    getTenant: async (id) => one(`SELECT * FROM ${T("tenants")} WHERE id = ?`, [id], mapTenant),
    listTenants: async () => many(`SELECT * FROM ${T("tenants")} ORDER BY created_at, id`, [], mapTenant),
    updateTenant: async (id, patch) =>
      update("tenants", id, patch, { name: ["name", plain], metadata: ["metadata", json], settings: ["settings", json], updatedAt: ["updated_at", date] }, mapTenant),
    async deleteTenant(id) {
      write(`DELETE FROM ${T("tenants")} WHERE id = ?`, [id]);
    },

    // ── users
    createUser: async (u) =>
      insert(
        `INSERT INTO ${T("users")} (id, tenant_id, email, email_verified_at, password_hash, name, image, metadata, mfa_enabled, failed_sign_ins, sign_in_locked_at, disabled_at, external_id, created_at, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [u.id, u.tenantId, u.email, ms(u.emailVerifiedAt), u.passwordHash, u.name, u.image, jsonText(u.metadata), bit(u.mfaEnabled), u.failedSignIns, ms(u.signInLockedAt), ms(u.disabledAt), u.externalId ?? null, ms(u.createdAt), ms(u.updatedAt)],
        mapUser,
      ),
    getUserById: async (id) => one(`SELECT * FROM ${T("users")} WHERE id = ?`, [id], mapUser),
    getUserByEmail: async (tenantId, email) =>
      one(`SELECT * FROM ${T("users")} WHERE tenant_id = ? AND email = ?`, [tenantId, email], mapUser),
    getUserByExternalId: async (tenantId, externalId) =>
      one(`SELECT * FROM ${T("users")} WHERE tenant_id = ? AND external_id = ?`, [tenantId, externalId], mapUser),
    updateUser: async (id, patch) =>
      update(
        "users",
        id,
        patch,
        {
          email: ["email", plain],
          emailVerifiedAt: ["email_verified_at", date],
          passwordHash: ["password_hash", plain],
          name: ["name", plain],
          image: ["image", plain],
          metadata: ["metadata", json],
          mfaEnabled: ["mfa_enabled", flag],
          failedSignIns: ["failed_sign_ins", plain],
          signInLockedAt: ["sign_in_locked_at", date],
          disabledAt: ["disabled_at", date],
          externalId: ["external_id", plain],
          updatedAt: ["updated_at", date],
        },
        mapUser,
      ),
    async incrementFailedSignIns(userId) {
      const r = one(`UPDATE ${T("users")} SET failed_sign_ins = failed_sign_ins + 1 WHERE id = ? RETURNING failed_sign_ins`, [userId], (x) => Number(x.failed_sign_ins));
      return r ?? 0;
    },
    async deleteUser(id) {
      write(`DELETE FROM ${T("users")} WHERE id = ?`, [id]);
    },
    // Ordered by id so that `after` (id > after) is a stable keyset cursor.
    listUsers: async (tenantId, o) =>
      many(
        `SELECT * FROM ${T("users")} WHERE tenant_id = ? AND (? IS NULL OR id > ?) ORDER BY id LIMIT ?`,
        [tenantId, o?.after ?? null, o?.after ?? null, o?.limit ?? 100],
        mapUser,
      ),

    // ── accounts
    createAccount: async (a) =>
      insert(
        `INSERT INTO ${T("accounts")} (id, user_id, tenant_id, provider, provider_account_id, access_token, refresh_token, expires_at, scope, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [a.id, a.userId, a.tenantId, a.provider, a.providerAccountId, a.accessToken, a.refreshToken, ms(a.expiresAt), a.scope, ms(a.createdAt)],
        mapAccount,
      ),
    getAccount: async (tenantId, provider, providerAccountId) =>
      one(
        `SELECT * FROM ${T("accounts")} WHERE tenant_id = ? AND provider = ? AND provider_account_id = ?`,
        [tenantId, provider, providerAccountId],
        mapAccount,
      ),
    listAccountsByUser: async (userId) =>
      many(`SELECT * FROM ${T("accounts")} WHERE user_id = ? ORDER BY created_at, id`, [userId], mapAccount),
    updateAccount: async (id, patch) =>
      update(
        "accounts",
        id,
        patch,
        {
          provider: ["provider", plain],
          providerAccountId: ["provider_account_id", plain],
          accessToken: ["access_token", plain],
          refreshToken: ["refresh_token", plain],
          expiresAt: ["expires_at", date],
          scope: ["scope", plain],
        },
        mapAccount,
      ),
    async deleteAccount(id) {
      write(`DELETE FROM ${T("accounts")} WHERE id = ?`, [id]);
    },

    // ── sessions
    createSession: async (s) =>
      insert(
        `INSERT INTO ${T("sessions")} (id, user_id, tenant_id, token_hash, amr, expires_at, last_used_at, ip, user_agent, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [s.id, s.userId, s.tenantId, s.tokenHash, jsonText(s.amr), ms(s.expiresAt), ms(s.lastUsedAt), s.ip, s.userAgent, ms(s.createdAt)],
        mapSession,
      ),
    getSessionByTokenHash: async (h) => one(`SELECT * FROM ${T("sessions")} WHERE token_hash = ?`, [h], mapSession),
    updateSession: async (id, patch) =>
      update("sessions", id, patch, { expiresAt: ["expires_at", date], lastUsedAt: ["last_used_at", date], amr: ["amr", json] }, mapSession),
    async deleteSession(id) {
      write(`DELETE FROM ${T("sessions")} WHERE id = ?`, [id]);
    },
    async deleteSessionsByUser(userId, except) {
      if (except === undefined) write(`DELETE FROM ${T("sessions")} WHERE user_id = ?`, [userId]);
      else write(`DELETE FROM ${T("sessions")} WHERE user_id = ? AND id <> ?`, [userId, except]);
    },
    listSessionsByUser: async (userId) =>
      many(`SELECT * FROM ${T("sessions")} WHERE user_id = ? ORDER BY created_at, id`, [userId], mapSession),
    async deleteExpiredSessions(now) {
      return write(`DELETE FROM ${T("sessions")} WHERE expires_at <= ?`, [now.getTime()]);
    },

    // ── refresh tokens
    createRefreshToken: async (t) =>
      insert(
        `INSERT INTO ${T("refresh_tokens")} (id, user_id, tenant_id, client_id, scope, amr, auth_time, family_id, token_hash, parent_id, expires_at, used_at, revoked_at, created_at, family_created_at, session_id)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [t.id, t.userId, t.tenantId, t.clientId, t.scope, jsonText(t.amr), ms(t.authTime), t.familyId, t.tokenHash, t.parentId, ms(t.expiresAt), ms(t.usedAt), ms(t.revokedAt), ms(t.createdAt), ms(t.familyCreatedAt), t.sessionId],
        mapRefresh,
      ),
    getRefreshTokenByHash: async (h) => one(`SELECT * FROM ${T("refresh_tokens")} WHERE token_hash = ?`, [h], mapRefresh),
    markRefreshTokenUsed: async (id, usedAt) =>
      one(
        `UPDATE ${T("refresh_tokens")} SET used_at = ? WHERE id = ? AND used_at IS NULL AND revoked_at IS NULL RETURNING *`,
        [usedAt.getTime(), id],
        mapRefresh,
      ),
    async revokeRefreshTokenFamily(familyId, revokedAt) {
      write(`UPDATE ${T("refresh_tokens")} SET revoked_at = ? WHERE family_id = ? AND revoked_at IS NULL`, [revokedAt.getTime(), familyId]);
    },
    async revokeRefreshTokensByUser(userId, revokedAt, o) {
      const params: SqliteParam[] = [revokedAt.getTime(), userId];
      let filter = "";
      if (o?.clientId !== undefined) {
        params.push(o.clientId);
        filter += "AND client_id = ? ";
      }
      if (o?.sessionId !== undefined) {
        params.push(o.sessionId);
        filter += "AND session_id = ? ";
      }
      if (o?.exceptFamilyId !== undefined) {
        params.push(o.exceptFamilyId);
        filter += "AND family_id <> ?";
      }
      write(`UPDATE ${T("refresh_tokens")} SET revoked_at = ? WHERE user_id = ? AND revoked_at IS NULL ${filter}`, params);
    },

    // ── verification tokens
    createVerificationToken: async (t) =>
      insert(
        `INSERT INTO ${T("verification_tokens")} (id, tenant_id, identifier, type, token_hash, data, expires_at, created_at)
         VALUES (?,?,?,?,?,?,?,?) RETURNING *`,
        [t.id, t.tenantId, t.identifier, t.type, t.tokenHash, t.data === null ? null : JSON.stringify(t.data), ms(t.expiresAt), ms(t.createdAt)],
        mapVerification,
      ),
    getVerificationToken: async (tokenHash, type) =>
      one(`SELECT * FROM ${T("verification_tokens")} WHERE token_hash = ? AND type = ?`, [tokenHash, type], mapVerification),
    consumeVerificationToken: async (tokenHash, type) =>
      one(`DELETE FROM ${T("verification_tokens")} WHERE token_hash = ? AND type = ? RETURNING *`, [tokenHash, type], mapVerification),
    async deleteVerificationTokens(tenantId, identifier, type) {
      write(`DELETE FROM ${T("verification_tokens")} WHERE tenant_id = ? AND identifier = ? AND type = ?`, [tenantId, identifier, type]);
    },

    // ── RBAC
    createRole: async (r) =>
      insert(
        `INSERT INTO ${T("roles")} (id, tenant_id, name, description, created_at) VALUES (?,?,?,?,?) RETURNING *`,
        [r.id, r.tenantId, r.name, r.description, ms(r.createdAt)],
        mapRole,
      ),
    getRoleByName: async (tenantId, name) =>
      one(`SELECT * FROM ${T("roles")} WHERE tenant_id = ? AND name = ?`, [tenantId, name], mapRole),
    getRoleById: async (id) => one(`SELECT * FROM ${T("roles")} WHERE id = ?`, [id], mapRole),
    listRoles: async (tenantId) => many(`SELECT * FROM ${T("roles")} WHERE tenant_id = ? ORDER BY created_at, id`, [tenantId], mapRole),
    async deleteRole(id) {
      write(`DELETE FROM ${T("roles")} WHERE id = ?`, [id]);
    },
    updateRole: async (id, patch) => update("roles", id, patch, { name: ["name", plain], description: ["description", plain] }, mapRole),
    async addPermissionToRole(roleId, permission) {
      write(`INSERT OR IGNORE INTO ${T("role_permissions")} (role_id, permission) VALUES (?,?)`, [roleId, permission]);
    },
    async removePermissionFromRole(roleId, permission) {
      write(`DELETE FROM ${T("role_permissions")} WHERE role_id = ? AND permission = ?`, [roleId, permission]);
    },
    listRolePermissions: async (roleId) =>
      many(`SELECT permission FROM ${T("role_permissions")} WHERE role_id = ? ORDER BY permission`, [roleId], (r) => r.permission as string),
    async assignRole(a) {
      // OR IGNORE only swallows the unique-index conflicts (idempotency); FK violations still throw.
      write(`INSERT OR IGNORE INTO ${T("user_roles")} (user_id, role_id, scope, created_at) VALUES (?,?,?,?)`, [a.userId, a.roleId, a.scope, ms(a.createdAt)]);
    },
    async removeRole(userId, roleId, scope) {
      write(`DELETE FROM ${T("user_roles")} WHERE user_id = ? AND role_id = ? AND scope IS ?`, [userId, roleId, scope]);
    },
    listRoleAssignments: async (roleId) =>
      many(
        `SELECT * FROM ${T("user_roles")} WHERE role_id = ? ORDER BY created_at, user_id, scope`,
        [roleId],
        (r): UserRole => ({ userId: r.user_id as string, roleId: r.role_id as string, scope: (r.scope ?? null) as string | null, createdAt: new Date(Number(r.created_at)) }),
      ),
    listUserRoles: async (userId, scope) => {
      const params: SqliteParam[] = [userId];
      const filter = scopeFilter(scope, params);
      return many(
        `SELECT ur.user_id, ur.role_id, ur.scope, ur.created_at AS ur_created_at,
                r.id AS r_id, r.tenant_id AS r_tenant_id, r.name AS r_name, r.description AS r_description, r.created_at AS r_created_at
           FROM ${T("user_roles")} ur JOIN ${T("roles")} r ON r.id = ur.role_id
          WHERE ur.user_id = ? ${filter}
          ORDER BY ur.created_at, ur.role_id, ur.scope`,
        params,
        (r): UserRole & { role: Role } => ({
          userId: r.user_id as string,
          roleId: r.role_id as string,
          scope: (r.scope ?? null) as string | null,
          createdAt: new Date(Number(r.ur_created_at)),
          role: mapRole({ id: r.r_id, tenant_id: r.r_tenant_id, name: r.r_name, description: r.r_description, created_at: r.r_created_at }),
        }),
      );
    },
    listUserPermissions: async (userId, scope) => {
      const params: SqliteParam[] = [userId];
      const filter = scopeFilter(scope, params);
      return many(
        `SELECT DISTINCT rp.permission FROM ${T("user_roles")} ur
           JOIN ${T("role_permissions")} rp ON rp.role_id = ur.role_id
          WHERE ur.user_id = ? ${filter} ORDER BY rp.permission`,
        params,
        (r) => r.permission as string,
      );
    },

    // ── MFA
    createMfaFactor: async (f) =>
      insert(
        `INSERT INTO ${T("mfa_factors")} (id, user_id, type, secret, label, confirmed_at, last_used_step, created_at)
         VALUES (?,?,?,?,?,?,?,?) RETURNING *`,
        [f.id, f.userId, f.type, f.secret, f.label, ms(f.confirmedAt), f.lastUsedStep, ms(f.createdAt)],
        mapMfaFactor,
      ),
    getMfaFactor: async (id) => one(`SELECT * FROM ${T("mfa_factors")} WHERE id = ?`, [id], mapMfaFactor),
    listMfaFactors: async (userId) =>
      many(`SELECT * FROM ${T("mfa_factors")} WHERE user_id = ? ORDER BY created_at, id`, [userId], mapMfaFactor),
    updateMfaFactor: async (id, patch, ifSecret) =>
      update("mfa_factors", id, patch, { confirmedAt: ["confirmed_at", date], label: ["label", plain], secret: ["secret", plain] }, mapMfaFactor, ifSecret === undefined ? undefined : ["secret", ifSecret]),
    advanceMfaFactorStep: async (id, step) =>
      one(
        `UPDATE ${T("mfa_factors")} SET last_used_step = ? WHERE id = ? AND (last_used_step IS NULL OR last_used_step < ?) RETURNING *`,
        [step, id, step],
        mapMfaFactor,
      ),
    async deleteMfaFactor(id) {
      write(`DELETE FROM ${T("mfa_factors")} WHERE id = ?`, [id]);
    },
    async replaceRecoveryCodes(userId, codes) {
      atomic(() => {
        write(`DELETE FROM ${T("recovery_codes")} WHERE user_id = ?`, [userId]);
        for (const c of codes) {
          write(`INSERT INTO ${T("recovery_codes")} (id, user_id, code_hash, used_at, created_at) VALUES (?,?,?,?,?)`, [
            c.id,
            userId,
            c.codeHash,
            ms(c.usedAt),
            ms(c.createdAt),
          ]);
        }
      });
    },
    useRecoveryCode: async (userId, codeHash, usedAt) =>
      one(
        `UPDATE ${T("recovery_codes")} SET used_at = ? WHERE user_id = ? AND code_hash = ? AND used_at IS NULL RETURNING *`,
        [usedAt.getTime(), userId, codeHash],
        mapRecoveryCode,
      ),
    listRecoveryCodes: async (userId) =>
      many(`SELECT * FROM ${T("recovery_codes")} WHERE user_id = ? ORDER BY created_at, id`, [userId], mapRecoveryCode),

    // ── passkeys
    createPasskey: async (p) =>
      insert(
        `INSERT INTO ${T("passkeys")} (id, user_id, tenant_id, public_key, counter, transports, device_type, backed_up, name, created_at, last_used_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [p.id, p.userId, p.tenantId, p.publicKey, p.counter, jsonText(p.transports), p.deviceType, bit(p.backedUp), p.name, ms(p.createdAt), ms(p.lastUsedAt)],
        mapPasskey,
      ),
    getPasskey: async (id) => one(`SELECT * FROM ${T("passkeys")} WHERE id = ?`, [id], mapPasskey),
    listPasskeysByUser: async (userId) =>
      many(`SELECT * FROM ${T("passkeys")} WHERE user_id = ? ORDER BY created_at, id`, [userId], mapPasskey),
    updatePasskey: async (id, patch) =>
      update(
        "passkeys",
        id,
        patch,
        { counter: ["counter", plain], lastUsedAt: ["last_used_at", date], name: ["name", plain], backedUp: ["backed_up", flag] },
        mapPasskey,
      ),
    async deletePasskey(id) {
      write(`DELETE FROM ${T("passkeys")} WHERE id = ?`, [id]);
    },

    // ── OAuth/OIDC provider
    createClient: async (c) =>
      insert(
        `INSERT INTO ${T("oauth_clients")} (id, tenant_id, name, secret_hash, redirect_uris, post_logout_redirect_uris, grant_types, scopes, token_endpoint_auth_method, first_party, metadata, created_at, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [
          c.id,
          c.tenantId,
          c.name,
          c.secretHash,
          jsonText(c.redirectUris),
          jsonText(c.postLogoutRedirectUris),
          jsonText(c.grantTypes),
          jsonText(c.scopes),
          c.tokenEndpointAuthMethod,
          bit(c.firstParty),
          jsonText(c.metadata),
          ms(c.createdAt),
          ms(c.updatedAt),
        ],
        mapClient,
      ),
    getClient: async (id) => one(`SELECT * FROM ${T("oauth_clients")} WHERE id = ?`, [id], mapClient),
    listClients: async (tenantId) =>
      many(`SELECT * FROM ${T("oauth_clients")} WHERE tenant_id = ? ORDER BY created_at, id`, [tenantId], mapClient),
    updateClient: async (id, patch) =>
      update(
        "oauth_clients",
        id,
        patch,
        {
          name: ["name", plain],
          secretHash: ["secret_hash", plain],
          redirectUris: ["redirect_uris", json],
          postLogoutRedirectUris: ["post_logout_redirect_uris", json],
          grantTypes: ["grant_types", json],
          scopes: ["scopes", json],
          tokenEndpointAuthMethod: ["token_endpoint_auth_method", plain],
          firstParty: ["first_party", flag],
          metadata: ["metadata", json],
          updatedAt: ["updated_at", date],
        },
        mapClient,
      ),
    async deleteClient(id) {
      write(`DELETE FROM ${T("oauth_clients")} WHERE id = ?`, [id]);
    },
    createAuthorizationCode: async (c) =>
      insert(
        `INSERT INTO ${T("authorization_codes")} (code_hash, client_id, user_id, tenant_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, auth_time, amr, expires_at, used_at, family_id, created_at, session_id)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [c.codeHash, c.clientId, c.userId, c.tenantId, c.redirectUri, c.scope, c.codeChallenge, c.codeChallengeMethod, c.nonce, ms(c.authTime), jsonText(c.amr), ms(c.expiresAt), ms(c.usedAt), c.familyId, ms(c.createdAt), c.sessionId],
        mapAuthCode,
      ),
    getAuthorizationCode: async (codeHash) =>
      one(`SELECT * FROM ${T("authorization_codes")} WHERE code_hash = ?`, [codeHash], mapAuthCode),
    markAuthorizationCodeUsed: async (codeHash, usedAt, familyId) =>
      one(
        `UPDATE ${T("authorization_codes")} SET used_at = ?, family_id = ? WHERE code_hash = ? AND used_at IS NULL RETURNING *`,
        [usedAt.getTime(), familyId, codeHash],
        mapAuthCode,
      ),
    async invalidateAuthorizationCodesByUser(userId, usedAt) {
      return write(`UPDATE ${T("authorization_codes")} SET used_at = ? WHERE user_id = ? AND used_at IS NULL`, [usedAt.getTime(), userId]);
    },
    async deleteExpiredAuthorizationCodes(now) {
      return write(`DELETE FROM ${T("authorization_codes")} WHERE expires_at <= ?`, [now.getTime()]);
    },
    upsertConsent: async (c) =>
      insert(
        `INSERT INTO ${T("consents")} (user_id, client_id, scopes, created_at, updated_at) VALUES (?,?,?,?,?)
         ON CONFLICT (user_id, client_id) DO UPDATE SET scopes = excluded.scopes, updated_at = excluded.updated_at
         RETURNING *`,
        [c.userId, c.clientId, jsonText(c.scopes), ms(c.createdAt), ms(c.updatedAt)],
        mapConsent,
      ),
    getConsent: async (userId, clientId) =>
      one(`SELECT * FROM ${T("consents")} WHERE user_id = ? AND client_id = ?`, [userId, clientId], mapConsent),
    listConsentsByUser: async (userId) =>
      many(`SELECT * FROM ${T("consents")} WHERE user_id = ? ORDER BY created_at, client_id`, [userId], mapConsent),
    async deleteConsent(userId, clientId) {
      write(`DELETE FROM ${T("consents")} WHERE user_id = ? AND client_id = ?`, [userId, clientId]);
    },

    // ── API keys
    createApiKey: async (k) =>
      insert(
        `INSERT INTO ${T("api_keys")} (id, tenant_id, user_id, name, public_id, secret_hash, scopes, expires_at, last_used_at, revoked_at, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [k.id, k.tenantId, k.userId, k.name, k.publicId, k.secretHash, jsonText(k.scopes), ms(k.expiresAt), ms(k.lastUsedAt), ms(k.revokedAt), ms(k.createdAt)],
        mapApiKey,
      ),
    getApiKeyByPublicId: async (publicId) => one(`SELECT * FROM ${T("api_keys")} WHERE public_id = ?`, [publicId], mapApiKey),
    getApiKey: async (id) => one(`SELECT * FROM ${T("api_keys")} WHERE id = ?`, [id], mapApiKey),
    listApiKeys: async (tenantId, o) =>
      o?.userId !== undefined
        ? many(`SELECT * FROM ${T("api_keys")} WHERE tenant_id = ? AND user_id = ? ORDER BY created_at, id`, [tenantId, o.userId], mapApiKey)
        : many(`SELECT * FROM ${T("api_keys")} WHERE tenant_id = ? ORDER BY created_at, id`, [tenantId], mapApiKey),
    async touchApiKey(id, lastUsedAt) {
      write(`UPDATE ${T("api_keys")} SET last_used_at = ? WHERE id = ? AND (last_used_at IS NULL OR last_used_at < ?)`, [ms(lastUsedAt), id, ms(lastUsedAt)]);
    },
    revokeApiKey: async (id, revokedAt) =>
      one(`UPDATE ${T("api_keys")} SET revoked_at = COALESCE(revoked_at, ?) WHERE id = ? RETURNING *`, [ms(revokedAt), id], mapApiKey),

    // ── invitations
    createInvitation: async (i) =>
      insert(
        `INSERT INTO ${T("invitations")} (id, tenant_id, email, roles, invited_by, token_hash, expires_at, accepted_at, accepted_user_id, revoked_at, created_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [i.id, i.tenantId, i.email, jsonText(i.roles), i.invitedBy, i.tokenHash, ms(i.expiresAt), ms(i.acceptedAt), i.acceptedUserId, ms(i.revokedAt), ms(i.createdAt)],
        mapInvitation,
      ),
    getInvitation: async (id) => one(`SELECT * FROM ${T("invitations")} WHERE id = ?`, [id], mapInvitation),
    getInvitationByTokenHash: async (h) => one(`SELECT * FROM ${T("invitations")} WHERE token_hash = ?`, [h], mapInvitation),
    listInvitations: async (tenantId, o) =>
      o?.email !== undefined
        ? many(`SELECT * FROM ${T("invitations")} WHERE tenant_id = ? AND email = ? ORDER BY created_at, id`, [tenantId, o.email], mapInvitation)
        : many(`SELECT * FROM ${T("invitations")} WHERE tenant_id = ? ORDER BY created_at, id`, [tenantId], mapInvitation),
    consumeInvitation: async (tokenHash, now) =>
      one(
        `UPDATE ${T("invitations")} SET accepted_at = ?
         WHERE token_hash = ? AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > ? RETURNING *`,
        [ms(now), tokenHash, ms(now)],
        mapInvitation,
      ),
    async setInvitationAcceptedUser(id, userId) {
      write(`UPDATE ${T("invitations")} SET accepted_user_id = ? WHERE id = ? AND accepted_at IS NOT NULL AND accepted_user_id IS NULL`, [userId, id]);
    },
    rotateInvitation: async (id, tokenHash, expiresAt) =>
      one(
        `UPDATE ${T("invitations")} SET token_hash = ?, expires_at = ? WHERE id = ? AND accepted_at IS NULL AND revoked_at IS NULL RETURNING *`,
        [tokenHash, ms(expiresAt), id],
        mapInvitation,
      ),
    async revokeInvitation(id, revokedAt) {
      write(`UPDATE ${T("invitations")} SET revoked_at = ? WHERE id = ? AND accepted_at IS NULL AND revoked_at IS NULL`, [ms(revokedAt), id]);
      return one(`SELECT * FROM ${T("invitations")} WHERE id = ?`, [id], mapInvitation);
    },

    // ── verified domains
    createTenantDomain: async (d) =>
      insert(
        `INSERT INTO ${T("tenant_domains")} (id, tenant_id, domain, verification_token, verified_at, created_at) VALUES (?,?,?,?,?,?) RETURNING *`,
        [d.id, d.tenantId, d.domain, d.verificationToken, ms(d.verifiedAt), ms(d.createdAt)],
        mapTenantDomain,
      ),
    getTenantDomain: async (id) => one(`SELECT * FROM ${T("tenant_domains")} WHERE id = ?`, [id], mapTenantDomain),
    getTenantDomainByName: async (tenantId, domain) =>
      one(`SELECT * FROM ${T("tenant_domains")} WHERE tenant_id = ? AND domain = ?`, [tenantId, domain], mapTenantDomain),
    getVerifiedTenantDomain: async (domain) =>
      one(`SELECT * FROM ${T("tenant_domains")} WHERE domain = ? AND verified_at IS NOT NULL`, [domain], mapTenantDomain),
    listTenantDomains: async (tenantId) =>
      many(`SELECT * FROM ${T("tenant_domains")} WHERE tenant_id = ? ORDER BY created_at, id`, [tenantId], mapTenantDomain),
    // The partial unique index makes a second verified claim of the same domain fail (mapped to a "domain" conflict).
    markTenantDomainVerified: async (id, verifiedAt) =>
      one(`UPDATE ${T("tenant_domains")} SET verified_at = COALESCE(verified_at, ?) WHERE id = ? RETURNING *`, [ms(verifiedAt), id], mapTenantDomain),
    async deleteTenantDomain(id) {
      write(`DELETE FROM ${T("tenant_domains")} WHERE id = ?`, [id]);
    },

    // ── enterprise SSO
    createSsoConnection: async (c) =>
      insert(
        `INSERT INTO ${T("sso_connections")} (id, tenant_id, type, name, issuer, client_id, client_secret, scopes, token_endpoint_auth_method, enabled, created_at, updated_at)
         VALUES (?,?,?,?,?,?,?,?,?,?,?,?) RETURNING *`,
        [c.id, c.tenantId, c.type, c.name, c.issuer, c.clientId, c.clientSecret, jsonText(c.scopes), c.tokenEndpointAuthMethod, bit(c.enabled), ms(c.createdAt), ms(c.updatedAt)],
        mapSsoConnection,
      ),
    getSsoConnection: async (id) => one(`SELECT * FROM ${T("sso_connections")} WHERE id = ?`, [id], mapSsoConnection),
    listSsoConnections: async (tenantId) =>
      many(`SELECT * FROM ${T("sso_connections")} WHERE tenant_id = ? ORDER BY created_at, id`, [tenantId], mapSsoConnection),
    updateSsoConnection: async (id, patch) =>
      update(
        "sso_connections",
        id,
        patch,
        {
          name: ["name", plain],
          clientId: ["client_id", plain],
          clientSecret: ["client_secret", plain],
          scopes: ["scopes", json],
          tokenEndpointAuthMethod: ["token_endpoint_auth_method", plain],
          enabled: ["enabled", flag],
          updatedAt: ["updated_at", date],
        },
        mapSsoConnection,
      ),
    async deleteSsoConnection(id) {
      write(`DELETE FROM ${T("sso_connections")} WHERE id = ?`, [id]);
    },
  };
  return adapter;
}
