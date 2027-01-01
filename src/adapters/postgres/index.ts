import type { Pool, PoolClient, QueryResult } from "pg";
import type { DatabaseAdapter } from "../../adapter.js";
import type { Role, UserRole } from "../../types.js";
import {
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
  mapTenant,
  mapSsoConnection,
  mapTenantDomain,
  mapUser,
  mapVerification,
  rethrow,
  type Row,
} from "./mappers.js";
import { migrations, quoteSchema, runMigrations } from "./migrations.js";

export { migrations, runMigrations };
export type { Migration, RunMigrationsOptions } from "./migrations.js";

export interface PostgresAdapterOptions {
  pool: Pool;
  /** Dedicated Postgres schema. Default "authloom". Requires PostgreSQL 15+. */
  schema?: string;
}

const json = (v: unknown): string => JSON.stringify(v ?? {});

export function postgresAdapter(opts: PostgresAdapterOptions): DatabaseAdapter {
  const { pool } = opts;
  const schema = opts.schema ?? "authloom";
  const S = quoteSchema(schema);
  const T = (name: string): string => `${S}.${name}`;

  const run = async (c: Pool | PoolClient, text: string, params: unknown[]): Promise<QueryResult<Row>> => {
    try {
      return await c.query<Row>(text, params);
    } catch (err) {
      return rethrow(err);
    }
  };
  const q = (text: string, params: unknown[] = []): Promise<QueryResult<Row>> => run(pool, text, params);

  const one = async <R>(text: string, params: unknown[], map: (r: Row) => R): Promise<R | null> => {
    const row = (await q(text, params)).rows[0];
    return row ? map(row) : null;
  };
  const many = async <R>(text: string, params: unknown[], map: (r: Row) => R): Promise<R[]> =>
    (await q(text, params)).rows.map(map);
  /** INSERT ... RETURNING for a create: always yields a row. */
  const insert = async <R>(text: string, params: unknown[], map: (r: Row) => R): Promise<R> =>
    map((await q(text, params)).rows[0]!);

  /** Build `UPDATE ... SET` from a patch; `cols` maps patch keys to columns. Empty patch returns the current row. `only`: a column that must still hold a value. */
  const update = async <R>(
    table: string,
    id: string,
    patch: Record<string, unknown>,
    cols: Record<string, string>,
    map: (r: Row) => R,
    jsonKeys: string[] = [],
    only?: [column: string, value: unknown],
  ): Promise<R | null> => {
    const sets: string[] = [];
    const params: unknown[] = [id];
    for (const [key, col] of Object.entries(cols)) {
      const v = patch[key];
      if (v === undefined) continue;
      const isJson = jsonKeys.includes(key);
      params.push(isJson ? JSON.stringify(v) : v);
      sets.push(`${col} = $${params.length}${isJson ? "::jsonb" : ""}`);
    }
    const guard = only ? ` AND ${only[0]} = $${params.push(only[1])}` : "";
    if (sets.length === 0) return one(`SELECT * FROM ${T(table)} WHERE id = $1${guard}`, params, map);
    return one(`UPDATE ${T(table)} SET ${sets.join(", ")} WHERE id = $1${guard} RETURNING *`, params, map);
  };

  /**
   * Revoke refresh tokens. An UPDATE sees only rows committed before it started, so it misses a child that a refresh stores
   * meanwhile: repeat until a fresh read finds nothing left. (Zero rows changed is not enough: the UPDATE may have waited for
   * another revocation of the same rows.) A child stored after that read started has a parent already revoked, and the refresh
   * re-reads the parent after storing the child, then revokes the family itself.
   */
  const revokeRefreshTokens = async (where: string, params: unknown[]): Promise<void> => {
    const live = `${where} AND revoked_at IS NULL`;
    // `$2::timestamptz IS NOT NULL` only gives the SELECT the same parameters as the UPDATE.
    do await q(`UPDATE ${T("refresh_tokens")} SET revoked_at = $2 WHERE ${live}`, params);
    while ((await q(`SELECT 1 FROM ${T("refresh_tokens")} WHERE ${live} AND $2::timestamptz IS NOT NULL LIMIT 1`, params)).rowCount);
  };

  /** scope filter shared by listUserRoles / listUserPermissions. */
  const scopeFilter = (scope: string | null | undefined, params: unknown[]): string => {
    if (scope === undefined) return "";
    if (scope === null) return "AND ur.scope IS NULL";
    params.push(scope);
    return `AND (ur.scope = $${params.length} OR ur.scope IS NULL)`;
  };

  return {
    async migrate() {
      await runMigrations(pool, { schema });
    },
    async close() {
      await pool.end();
    },

    // ── tenants
    createTenant: (t) =>
      insert(
        `INSERT INTO ${T("tenants")} (id, name, metadata, settings, created_at, updated_at) VALUES ($1,$2,$3::jsonb,$4::jsonb,$5,$6) RETURNING *`,
        [t.id, t.name, json(t.metadata), json(t.settings), t.createdAt, t.updatedAt],
        mapTenant,
      ),
    getTenant: (id) => one(`SELECT * FROM ${T("tenants")} WHERE id = $1`, [id], mapTenant),
    listTenants: () => many(`SELECT * FROM ${T("tenants")} ORDER BY created_at, id`, [], mapTenant),
    updateTenant: (id, patch) =>
      update("tenants", id, patch, { name: "name", metadata: "metadata", settings: "settings", updatedAt: "updated_at" }, mapTenant, ["metadata", "settings"]),
    async deleteTenant(id) {
      await q(`DELETE FROM ${T("tenants")} WHERE id = $1`, [id]);
    },

    // ── users
    createUser: (u) =>
      insert(
        `INSERT INTO ${T("users")} (id, tenant_id, email, email_verified_at, password_hash, name, image, metadata, mfa_enabled, failed_sign_ins, sign_in_locked_at, disabled_at, external_id, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8::jsonb,$9,$10,$11,$12,$13,$14,$15) RETURNING *`,
        [u.id, u.tenantId, u.email, u.emailVerifiedAt, u.passwordHash, u.name, u.image, json(u.metadata), u.mfaEnabled, u.failedSignIns, u.signInLockedAt,u.disabledAt, u.externalId ?? null, u.createdAt, u.updatedAt],
        mapUser,
      ),
    getUserById: (id) => one(`SELECT * FROM ${T("users")} WHERE id = $1`, [id], mapUser),
    getUserByEmail: (tenantId, email) =>
      one(`SELECT * FROM ${T("users")} WHERE tenant_id = $1 AND email = $2`, [tenantId, email], mapUser),
    getUserByExternalId: (tenantId, externalId) =>
      one(`SELECT * FROM ${T("users")} WHERE tenant_id = $1 AND external_id = $2`, [tenantId, externalId], mapUser),
    updateUser: (id, patch) =>
      update(
        "users",
        id,
        patch,
        {
          email: "email",
          emailVerifiedAt: "email_verified_at",
          passwordHash: "password_hash",
          name: "name",
          image: "image",
          metadata: "metadata",
          mfaEnabled: "mfa_enabled",
          failedSignIns: "failed_sign_ins",
          signInLockedAt: "sign_in_locked_at",
          disabledAt: "disabled_at",
          externalId: "external_id",
          updatedAt: "updated_at",
        },
        mapUser,
        ["metadata"],
      ),
    async incrementFailedSignIns(userId) {
      const r = await q(`UPDATE ${T("users")} SET failed_sign_ins = failed_sign_ins + 1 WHERE id = $1 RETURNING failed_sign_ins`, [userId]);
      return r.rows[0] ? Number(r.rows[0].failed_sign_ins) : 0;
    },
    async deleteUser(id) {
      await q(`DELETE FROM ${T("users")} WHERE id = $1`, [id]);
    },
    // Ordered by id so that `after` (id > after) is a stable keyset cursor.
    listUsers: (tenantId, opts) =>
      many(
        `SELECT * FROM ${T("users")} WHERE tenant_id = $1 AND ($2::text IS NULL OR id > $2) ORDER BY id LIMIT $3`,
        [tenantId, opts?.after ?? null, opts?.limit ?? 100],
        mapUser,
      ),

    // ── accounts
    createAccount: (a) =>
      insert(
        `INSERT INTO ${T("accounts")} (id, user_id, tenant_id, provider, provider_account_id, access_token, refresh_token, expires_at, scope, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
        [a.id, a.userId, a.tenantId, a.provider, a.providerAccountId, a.accessToken, a.refreshToken, a.expiresAt, a.scope, a.createdAt],
        mapAccount,
      ),
    getAccount: (tenantId, provider, providerAccountId) =>
      one(
        `SELECT * FROM ${T("accounts")} WHERE tenant_id = $1 AND provider = $2 AND provider_account_id = $3`,
        [tenantId, provider, providerAccountId],
        mapAccount,
      ),
    listAccountsByUser: (userId) =>
      many(`SELECT * FROM ${T("accounts")} WHERE user_id = $1 ORDER BY created_at, id`, [userId], mapAccount),
    updateAccount: (id, patch) =>
      update(
        "accounts",
        id,
        patch,
        {
          provider: "provider",
          providerAccountId: "provider_account_id",
          accessToken: "access_token",
          refreshToken: "refresh_token",
          expiresAt: "expires_at",
          scope: "scope",
        },
        mapAccount,
      ),
    async deleteAccount(id) {
      await q(`DELETE FROM ${T("accounts")} WHERE id = $1`, [id]);
    },

    // ── sessions
    createSession: (s) =>
      insert(
        `INSERT INTO ${T("sessions")} (id, user_id, tenant_id, token_hash, amr, expires_at, last_used_at, ip, user_agent, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10) RETURNING *`,
        [s.id, s.userId, s.tenantId, s.tokenHash, s.amr, s.expiresAt, s.lastUsedAt, s.ip, s.userAgent, s.createdAt],
        mapSession,
      ),
    getSessionByTokenHash: (h) => one(`SELECT * FROM ${T("sessions")} WHERE token_hash = $1`, [h], mapSession),
    updateSession: (id, patch) =>
      update("sessions", id, patch, { expiresAt: "expires_at", lastUsedAt: "last_used_at", amr: "amr" }, mapSession),
    async deleteSession(id) {
      await q(`DELETE FROM ${T("sessions")} WHERE id = $1`, [id]);
    },
    async deleteSessionsByUser(userId, except) {
      if (except === undefined) await q(`DELETE FROM ${T("sessions")} WHERE user_id = $1`, [userId]);
      else await q(`DELETE FROM ${T("sessions")} WHERE user_id = $1 AND id <> $2`, [userId, except]);
    },
    listSessionsByUser: (userId) =>
      many(`SELECT * FROM ${T("sessions")} WHERE user_id = $1 ORDER BY created_at, id`, [userId], mapSession),
    async deleteExpiredSessions(now) {
      return (await q(`DELETE FROM ${T("sessions")} WHERE expires_at <= $1`, [now])).rowCount ?? 0;
    },

    // ── refresh tokens
    createRefreshToken: (t) =>
      insert(
        `INSERT INTO ${T("refresh_tokens")} (id, user_id, tenant_id, client_id, scope, amr, auth_time, family_id, token_hash, parent_id, expires_at, used_at, revoked_at, created_at, family_created_at, session_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING *`,
        [t.id, t.userId, t.tenantId, t.clientId, t.scope, t.amr, t.authTime, t.familyId, t.tokenHash, t.parentId, t.expiresAt, t.usedAt, t.revokedAt, t.createdAt, t.familyCreatedAt, t.sessionId],
        mapRefresh,
      ),
    getRefreshTokenByHash: (h) => one(`SELECT * FROM ${T("refresh_tokens")} WHERE token_hash = $1`, [h], mapRefresh),
    markRefreshTokenUsed: (id, usedAt) =>
      one(
        `UPDATE ${T("refresh_tokens")} SET used_at = $2 WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL RETURNING *`,
        [id, usedAt],
        mapRefresh,
      ),
    revokeRefreshTokenFamily: (familyId, revokedAt) => revokeRefreshTokens("family_id = $1", [familyId, revokedAt]),
    async revokeRefreshTokensByUser(userId, revokedAt, opts) {
      const params: unknown[] = [userId, revokedAt];
      let where = "user_id = $1";
      if (opts?.clientId !== undefined) {
        params.push(opts.clientId);
        where += ` AND client_id = $${params.length}`;
      }
      if (opts?.sessionId !== undefined) {
        params.push(opts.sessionId);
        where += ` AND session_id = $${params.length}`;
      }
      if (opts?.exceptFamilyId !== undefined) {
        params.push(opts.exceptFamilyId);
        where += ` AND family_id <> $${params.length}`;
      }
      await revokeRefreshTokens(where, params);
    },

    // ── verification tokens
    createVerificationToken: (t) =>
      insert(
        `INSERT INTO ${T("verification_tokens")} (id, tenant_id, identifier, type, token_hash, data, expires_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6::jsonb,$7,$8) RETURNING *`,
        [t.id, t.tenantId, t.identifier, t.type, t.tokenHash, t.data === null ? null : JSON.stringify(t.data), t.expiresAt, t.createdAt],
        mapVerification,
      ),
    getVerificationToken: (tokenHash, type) =>
      one(`SELECT * FROM ${T("verification_tokens")} WHERE token_hash = $1 AND type = $2`, [tokenHash, type], mapVerification),
    consumeVerificationToken: (tokenHash, type) =>
      one(`DELETE FROM ${T("verification_tokens")} WHERE token_hash = $1 AND type = $2 RETURNING *`, [tokenHash, type], mapVerification),
    async deleteVerificationTokens(tenantId, identifier, type) {
      await q(`DELETE FROM ${T("verification_tokens")} WHERE tenant_id = $1 AND identifier = $2 AND type = $3`, [tenantId, identifier, type]);
    },

    // ── RBAC
    createRole: (r) =>
      insert(
        `INSERT INTO ${T("roles")} (id, tenant_id, name, description, created_at) VALUES ($1,$2,$3,$4,$5) RETURNING *`,
        [r.id, r.tenantId, r.name, r.description, r.createdAt],
        mapRole,
      ),
    getRoleByName: (tenantId, name) =>
      one(`SELECT * FROM ${T("roles")} WHERE tenant_id = $1 AND name = $2`, [tenantId, name], mapRole),
    getRoleById: (id) => one(`SELECT * FROM ${T("roles")} WHERE id = $1`, [id], mapRole),
    listRoles: (tenantId) => many(`SELECT * FROM ${T("roles")} WHERE tenant_id = $1 ORDER BY created_at, id`, [tenantId], mapRole),
    async deleteRole(id) {
      await q(`DELETE FROM ${T("roles")} WHERE id = $1`, [id]);
    },
    updateRole: (id, patch) => update("roles", id, patch, { name: "name", description: "description" }, mapRole),
    async addPermissionToRole(roleId, permission) {
      await q(`INSERT INTO ${T("role_permissions")} (role_id, permission) VALUES ($1,$2) ON CONFLICT DO NOTHING`, [roleId, permission]);
    },
    async removePermissionFromRole(roleId, permission) {
      await q(`DELETE FROM ${T("role_permissions")} WHERE role_id = $1 AND permission = $2`, [roleId, permission]);
    },
    listRolePermissions: (roleId) =>
      many(`SELECT permission FROM ${T("role_permissions")} WHERE role_id = $1 ORDER BY permission`, [roleId], (r) => r.permission as string),
    async assignRole(a) {
      await q(
        `INSERT INTO ${T("user_roles")} (user_id, role_id, scope, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
        [a.userId, a.roleId, a.scope, a.createdAt],
      );
    },
    async removeRole(userId, roleId, scope) {
      await q(`DELETE FROM ${T("user_roles")} WHERE user_id = $1 AND role_id = $2 AND scope IS NOT DISTINCT FROM $3`, [userId, roleId, scope]);
    },
    listRoleAssignments: (roleId) =>
      many(
        `SELECT * FROM ${T("user_roles")} WHERE role_id = $1 ORDER BY created_at, user_id, scope NULLS FIRST`,
        [roleId],
        (r): UserRole => ({ userId: r.user_id as string, roleId: r.role_id as string, scope: (r.scope ?? null) as string | null, createdAt: r.created_at as Date }),
      ),
    async listUserRoles(userId, scope) {
      const params: unknown[] = [userId];
      const filter = scopeFilter(scope, params);
      return many(
        `SELECT ur.user_id, ur.role_id, ur.scope, ur.created_at AS ur_created_at,
                r.id AS r_id, r.tenant_id AS r_tenant_id, r.name AS r_name, r.description AS r_description, r.created_at AS r_created_at
           FROM ${T("user_roles")} ur JOIN ${T("roles")} r ON r.id = ur.role_id
          WHERE ur.user_id = $1 ${filter}
          ORDER BY ur.created_at, ur.role_id, ur.scope NULLS FIRST`,
        params,
        (r): UserRole & { role: Role } => ({
          userId: r.user_id as string,
          roleId: r.role_id as string,
          scope: (r.scope ?? null) as string | null,
          createdAt: r.ur_created_at as Date,
          role: mapRole({ id: r.r_id, tenant_id: r.r_tenant_id, name: r.r_name, description: r.r_description, created_at: r.r_created_at }),
        }),
      );
    },
    async listUserPermissions(userId, scope) {
      const params: unknown[] = [userId];
      const filter = scopeFilter(scope, params);
      return many(
        `SELECT DISTINCT rp.permission FROM ${T("user_roles")} ur
           JOIN ${T("role_permissions")} rp ON rp.role_id = ur.role_id
          WHERE ur.user_id = $1 ${filter} ORDER BY rp.permission`,
        params,
        (r) => r.permission as string,
      );
    },

    // ── MFA
    createMfaFactor: (f) =>
      insert(
        `INSERT INTO ${T("mfa_factors")} (id, user_id, type, secret, label, confirmed_at, last_used_step, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
        [f.id, f.userId, f.type, f.secret, f.label, f.confirmedAt, f.lastUsedStep, f.createdAt],
        mapMfaFactor,
      ),
    getMfaFactor: (id) => one(`SELECT * FROM ${T("mfa_factors")} WHERE id = $1`, [id], mapMfaFactor),
    listMfaFactors: (userId) =>
      many(`SELECT * FROM ${T("mfa_factors")} WHERE user_id = $1 ORDER BY created_at, id`, [userId], mapMfaFactor),
    updateMfaFactor: (id, patch, ifSecret) =>
      update("mfa_factors", id, patch, { confirmedAt: "confirmed_at", label: "label", secret: "secret" }, mapMfaFactor, [], ifSecret === undefined ? undefined : ["secret", ifSecret]),
    advanceMfaFactorStep: (id, step) =>
      one(
        `UPDATE ${T("mfa_factors")} SET last_used_step = $2 WHERE id = $1 AND (last_used_step IS NULL OR last_used_step < $2) RETURNING *`,
        [id, step],
        mapMfaFactor,
      ),
    async deleteMfaFactor(id) {
      await q(`DELETE FROM ${T("mfa_factors")} WHERE id = $1`, [id]);
    },
    async replaceRecoveryCodes(userId, codes) {
      const client = await pool.connect();
      try {
        await client.query("BEGIN");
        await run(client, `DELETE FROM ${T("recovery_codes")} WHERE user_id = $1`, [userId]);
        for (const c of codes) {
          await run(
            client,
            `INSERT INTO ${T("recovery_codes")} (id, user_id, code_hash, used_at, created_at) VALUES ($1,$2,$3,$4,$5)`,
            [c.id, userId, c.codeHash, c.usedAt, c.createdAt],
          );
        }
        await client.query("COMMIT");
      } catch (err) {
        await client.query("ROLLBACK").catch(() => undefined);
        throw err;
      } finally {
        client.release();
      }
    },
    useRecoveryCode: (userId, codeHash, usedAt) =>
      one(
        `UPDATE ${T("recovery_codes")} SET used_at = $3 WHERE user_id = $1 AND code_hash = $2 AND used_at IS NULL RETURNING *`,
        [userId, codeHash, usedAt],
        mapRecoveryCode,
      ),
    listRecoveryCodes: (userId) =>
      many(`SELECT * FROM ${T("recovery_codes")} WHERE user_id = $1 ORDER BY created_at, id`, [userId], mapRecoveryCode),

    // ── passkeys
    createPasskey: (p) =>
      insert(
        `INSERT INTO ${T("passkeys")} (id, user_id, tenant_id, public_key, counter, transports, device_type, backed_up, name, created_at, last_used_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
        [p.id, p.userId, p.tenantId, p.publicKey, p.counter, p.transports, p.deviceType, p.backedUp, p.name, p.createdAt, p.lastUsedAt],
        mapPasskey,
      ),
    getPasskey: (id) => one(`SELECT * FROM ${T("passkeys")} WHERE id = $1`, [id], mapPasskey),
    listPasskeysByUser: (userId) =>
      many(`SELECT * FROM ${T("passkeys")} WHERE user_id = $1 ORDER BY created_at, id`, [userId], mapPasskey),
    updatePasskey: (id, patch) =>
      update("passkeys", id, patch, { counter: "counter", lastUsedAt: "last_used_at", name: "name", backedUp: "backed_up" }, mapPasskey),
    async deletePasskey(id) {
      await q(`DELETE FROM ${T("passkeys")} WHERE id = $1`, [id]);
    },

    // ── OAuth/OIDC provider
    createClient: (c) =>
      insert(
        `INSERT INTO ${T("oauth_clients")} (id, tenant_id, name, secret_hash, redirect_uris, post_logout_redirect_uris, grant_types, scopes, token_endpoint_auth_method, first_party, metadata, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11::jsonb,$12,$13) RETURNING *`,
        [c.id, c.tenantId, c.name, c.secretHash, c.redirectUris, c.postLogoutRedirectUris, c.grantTypes, c.scopes, c.tokenEndpointAuthMethod, c.firstParty, json(c.metadata), c.createdAt, c.updatedAt],
        mapClient,
      ),
    getClient: (id) => one(`SELECT * FROM ${T("oauth_clients")} WHERE id = $1`, [id], mapClient),
    listClients: (tenantId) =>
      many(`SELECT * FROM ${T("oauth_clients")} WHERE tenant_id = $1 ORDER BY created_at, id`, [tenantId], mapClient),
    updateClient: (id, patch) =>
      update(
        "oauth_clients",
        id,
        patch,
        {
          name: "name",
          secretHash: "secret_hash",
          redirectUris: "redirect_uris",
          postLogoutRedirectUris: "post_logout_redirect_uris",
          grantTypes: "grant_types",
          scopes: "scopes",
          tokenEndpointAuthMethod: "token_endpoint_auth_method",
          firstParty: "first_party",
          metadata: "metadata",
          updatedAt: "updated_at",
        },
        mapClient,
        ["metadata"],
      ),
    async deleteClient(id) {
      await q(`DELETE FROM ${T("oauth_clients")} WHERE id = $1`, [id]);
    },
    createAuthorizationCode: (c) =>
      insert(
        `INSERT INTO ${T("authorization_codes")} (code_hash, client_id, user_id, tenant_id, redirect_uri, scope, code_challenge, code_challenge_method, nonce, auth_time, amr, expires_at, used_at, family_id, created_at, session_id)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12,$13,$14,$15,$16) RETURNING *`,
        [c.codeHash, c.clientId, c.userId, c.tenantId, c.redirectUri, c.scope, c.codeChallenge, c.codeChallengeMethod, c.nonce, c.authTime, c.amr, c.expiresAt, c.usedAt, c.familyId, c.createdAt, c.sessionId],
        mapAuthCode,
      ),
    getAuthorizationCode: (codeHash) =>
      one(`SELECT * FROM ${T("authorization_codes")} WHERE code_hash = $1`, [codeHash], mapAuthCode),
    markAuthorizationCodeUsed: (codeHash, usedAt, familyId) =>
      one(
        `UPDATE ${T("authorization_codes")} SET used_at = $2, family_id = $3 WHERE code_hash = $1 AND used_at IS NULL RETURNING *`,
        [codeHash, usedAt, familyId],
        mapAuthCode,
      ),
    async invalidateAuthorizationCodesByUser(userId, usedAt) {
      return (await q(`UPDATE ${T("authorization_codes")} SET used_at = $2 WHERE user_id = $1 AND used_at IS NULL`, [userId, usedAt])).rowCount ?? 0;
    },
    async deleteExpiredAuthorizationCodes(now) {
      return (await q(`DELETE FROM ${T("authorization_codes")} WHERE expires_at <= $1`, [now])).rowCount ?? 0;
    },
    upsertConsent: (c) =>
      insert(
        `INSERT INTO ${T("consents")} (user_id, client_id, scopes, created_at, updated_at) VALUES ($1,$2,$3,$4,$5)
         ON CONFLICT (user_id, client_id) DO UPDATE SET scopes = EXCLUDED.scopes, updated_at = EXCLUDED.updated_at
         RETURNING *`,
        [c.userId, c.clientId, c.scopes, c.createdAt, c.updatedAt],
        mapConsent,
      ),
    getConsent: (userId, clientId) =>
      one(`SELECT * FROM ${T("consents")} WHERE user_id = $1 AND client_id = $2`, [userId, clientId], mapConsent),
    listConsentsByUser: (userId) =>
      many(`SELECT * FROM ${T("consents")} WHERE user_id = $1 ORDER BY created_at, client_id`, [userId], mapConsent),
    async deleteConsent(userId, clientId) {
      await q(`DELETE FROM ${T("consents")} WHERE user_id = $1 AND client_id = $2`, [userId, clientId]);
    },

    // ── API keys
    createApiKey: (k) =>
      insert(
        `INSERT INTO ${T("api_keys")} (id, tenant_id, user_id, name, public_id, secret_hash, scopes, expires_at, last_used_at, revoked_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
        [k.id, k.tenantId, k.userId, k.name, k.publicId, k.secretHash, k.scopes, k.expiresAt, k.lastUsedAt, k.revokedAt, k.createdAt],
        mapApiKey,
      ),
    getApiKeyByPublicId: (publicId) => one(`SELECT * FROM ${T("api_keys")} WHERE public_id = $1`, [publicId], mapApiKey),
    getApiKey: (id) => one(`SELECT * FROM ${T("api_keys")} WHERE id = $1`, [id], mapApiKey),
    listApiKeys: (tenantId, o) =>
      o?.userId !== undefined
        ? many(`SELECT * FROM ${T("api_keys")} WHERE tenant_id = $1 AND user_id = $2 ORDER BY created_at, id`, [tenantId, o.userId], mapApiKey)
        : many(`SELECT * FROM ${T("api_keys")} WHERE tenant_id = $1 ORDER BY created_at, id`, [tenantId], mapApiKey),
    async touchApiKey(id, lastUsedAt) {
      await q(`UPDATE ${T("api_keys")} SET last_used_at = $2 WHERE id = $1 AND (last_used_at IS NULL OR last_used_at < $2)`, [id, lastUsedAt]);
    },
    revokeApiKey: (id, revokedAt) =>
      one(`UPDATE ${T("api_keys")} SET revoked_at = COALESCE(revoked_at, $2) WHERE id = $1 RETURNING *`, [id, revokedAt], mapApiKey),

    // ── invitations
    createInvitation: (i) =>
      insert(
        `INSERT INTO ${T("invitations")} (id, tenant_id, email, roles, invited_by, token_hash, expires_at, accepted_at, accepted_user_id, revoked_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11) RETURNING *`,
        [i.id, i.tenantId, i.email, i.roles, i.invitedBy, i.tokenHash, i.expiresAt, i.acceptedAt, i.acceptedUserId, i.revokedAt, i.createdAt],
        mapInvitation,
      ),
    getInvitation: (id) => one(`SELECT * FROM ${T("invitations")} WHERE id = $1`, [id], mapInvitation),
    getInvitationByTokenHash: (h) => one(`SELECT * FROM ${T("invitations")} WHERE token_hash = $1`, [h], mapInvitation),
    listInvitations: (tenantId, o) =>
      o?.email !== undefined
        ? many(`SELECT * FROM ${T("invitations")} WHERE tenant_id = $1 AND email = $2 ORDER BY created_at, id`, [tenantId, o.email], mapInvitation)
        : many(`SELECT * FROM ${T("invitations")} WHERE tenant_id = $1 ORDER BY created_at, id`, [tenantId], mapInvitation),
    // One conditional UPDATE: of any number of concurrent calls exactly one sees the row still open.
    consumeInvitation: (tokenHash, now) =>
      one(
        `UPDATE ${T("invitations")} SET accepted_at = $2
         WHERE token_hash = $1 AND accepted_at IS NULL AND revoked_at IS NULL AND expires_at > $2 RETURNING *`,
        [tokenHash, now],
        mapInvitation,
      ),
    async setInvitationAcceptedUser(id, userId) {
      await q(`UPDATE ${T("invitations")} SET accepted_user_id = $2 WHERE id = $1 AND accepted_at IS NOT NULL AND accepted_user_id IS NULL`, [id, userId]);
    },
    rotateInvitation: (id, tokenHash, expiresAt) =>
      one(
        `UPDATE ${T("invitations")} SET token_hash = $2, expires_at = $3 WHERE id = $1 AND accepted_at IS NULL AND revoked_at IS NULL RETURNING *`,
        [id, tokenHash, expiresAt],
        mapInvitation,
      ),
    async revokeInvitation(id, revokedAt) {
      await q(`UPDATE ${T("invitations")} SET revoked_at = $2 WHERE id = $1 AND accepted_at IS NULL AND revoked_at IS NULL`, [id, revokedAt]);
      return one(`SELECT * FROM ${T("invitations")} WHERE id = $1`, [id], mapInvitation);
    },

    // ── verified domains
    createTenantDomain: (d) =>
      insert(
        `INSERT INTO ${T("tenant_domains")} (id, tenant_id, domain, verification_token, verified_at, created_at) VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
        [d.id, d.tenantId, d.domain, d.verificationToken, d.verifiedAt, d.createdAt],
        mapTenantDomain,
      ),
    getTenantDomain: (id) => one(`SELECT * FROM ${T("tenant_domains")} WHERE id = $1`, [id], mapTenantDomain),
    getTenantDomainByName: (tenantId, domain) =>
      one(`SELECT * FROM ${T("tenant_domains")} WHERE tenant_id = $1 AND domain = $2`, [tenantId, domain], mapTenantDomain),
    getVerifiedTenantDomain: (domain) =>
      one(`SELECT * FROM ${T("tenant_domains")} WHERE domain = $1 AND verified_at IS NOT NULL`, [domain], mapTenantDomain),
    listTenantDomains: (tenantId) =>
      many(`SELECT * FROM ${T("tenant_domains")} WHERE tenant_id = $1 ORDER BY created_at, id`, [tenantId], mapTenantDomain),
    // The partial unique index makes a second verified claim of the same domain fail with 23505 (mapped to a "domain" conflict).
    markTenantDomainVerified: (id, verifiedAt) =>
      one(`UPDATE ${T("tenant_domains")} SET verified_at = COALESCE(verified_at, $2) WHERE id = $1 RETURNING *`, [id, verifiedAt], mapTenantDomain),
    async deleteTenantDomain(id) {
      await q(`DELETE FROM ${T("tenant_domains")} WHERE id = $1`, [id]);
    },

    // ── enterprise SSO
    createSsoConnection: (c) =>
      insert(
        `INSERT INTO ${T("sso_connections")} (id, tenant_id, type, name, issuer, client_id, client_secret, scopes, token_endpoint_auth_method, enabled, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9,$10,$11,$12) RETURNING *`,
        [c.id, c.tenantId, c.type, c.name, c.issuer, c.clientId, c.clientSecret, c.scopes, c.tokenEndpointAuthMethod, c.enabled, c.createdAt, c.updatedAt],
        mapSsoConnection,
      ),
    getSsoConnection: (id) => one(`SELECT * FROM ${T("sso_connections")} WHERE id = $1`, [id], mapSsoConnection),
    listSsoConnections: (tenantId) =>
      many(`SELECT * FROM ${T("sso_connections")} WHERE tenant_id = $1 ORDER BY created_at, id`, [tenantId], mapSsoConnection),
    updateSsoConnection: (id, patch) =>
      update(
        "sso_connections",
        id,
        patch,
        {
          name: "name",
          clientId: "client_id",
          clientSecret: "client_secret",
          scopes: "scopes",
          tokenEndpointAuthMethod: "token_endpoint_auth_method",
          enabled: "enabled",
          updatedAt: "updated_at",
        },
        mapSsoConnection,
      ),
    async deleteSsoConnection(id) {
      await q(`DELETE FROM ${T("sso_connections")} WHERE id = $1`, [id]);
    },
  };
}
