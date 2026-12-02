import type { Pool, QueryResult } from "pg";
import { AdapterConflictError, type DatabaseAdapter } from "../../adapter.js";
import type {
  Account,
  RefreshToken,
  Role,
  Session,
  User,
  UserRole,
  VerificationToken,
  VerificationTokenType,
} from "../../types.js";
import { migrations, quoteSchema, runMigrations } from "./migrations.js";

export { migrations, runMigrations };
export type { Migration, RunMigrationsOptions } from "./migrations.js";

export interface PostgresAdapterOptions {
  pool: Pool;
  /** Dedicated Postgres schema. Default "keyward". Requires PostgreSQL 15+. */
  schema?: string;
}

type Row = Record<string, unknown>;

const CONSTRAINT_FIELDS: Record<string, string> = {
  users_email_key: "email",
  accounts_provider_account_key: "providerAccountId",
  sessions_token_hash_key: "tokenHash",
  refresh_tokens_token_hash_key: "tokenHash",
  verification_tokens_token_hash_key: "tokenHash",
  roles_name_key: "name",
};

function rethrow(err: unknown): never {
  const e = err as { code?: string; constraint?: string };
  if (e && e.code === "23505") {
    const c = e.constraint ?? "";
    const field = CONSTRAINT_FIELDS[c] ?? (c.endsWith("_pkey") ? "id" : undefined);
    throw new AdapterConflictError(`Unique constraint violated${c ? ` (${c})` : ""}`, field);
  }
  throw err;
}

const date = (v: unknown): Date | null => (v == null ? null : (v as Date));
const str = (v: unknown): string | null => (v == null ? null : (v as string));

const mapUser = (r: Row): User => ({
  id: r.id as string,
  email: r.email as string,
  emailVerifiedAt: date(r.email_verified_at),
  passwordHash: str(r.password_hash),
  name: str(r.name),
  image: str(r.image),
  metadata: (r.metadata ?? {}) as User["metadata"],
  disabledAt: date(r.disabled_at),
  createdAt: r.created_at as Date,
  updatedAt: r.updated_at as Date,
});

const mapAccount = (r: Row): Account => ({
  id: r.id as string,
  userId: r.user_id as string,
  provider: r.provider as string,
  providerAccountId: r.provider_account_id as string,
  accessToken: str(r.access_token),
  refreshToken: str(r.refresh_token),
  expiresAt: date(r.expires_at),
  scope: str(r.scope),
  createdAt: r.created_at as Date,
});

const mapSession = (r: Row): Session => ({
  id: r.id as string,
  userId: r.user_id as string,
  tokenHash: r.token_hash as string,
  expiresAt: r.expires_at as Date,
  lastUsedAt: r.last_used_at as Date,
  ip: str(r.ip),
  userAgent: str(r.user_agent),
  createdAt: r.created_at as Date,
});

const mapRefresh = (r: Row): RefreshToken => ({
  id: r.id as string,
  userId: r.user_id as string,
  familyId: r.family_id as string,
  tokenHash: r.token_hash as string,
  parentId: str(r.parent_id),
  expiresAt: r.expires_at as Date,
  usedAt: date(r.used_at),
  revokedAt: date(r.revoked_at),
  createdAt: r.created_at as Date,
});

const mapVerification = (r: Row): VerificationToken => ({
  id: r.id as string,
  identifier: r.identifier as string,
  type: r.type as VerificationTokenType,
  tokenHash: r.token_hash as string,
  expiresAt: r.expires_at as Date,
  createdAt: r.created_at as Date,
});

const mapRole = (r: Row): Role => ({
  id: r.id as string,
  name: r.name as string,
  description: str(r.description),
  createdAt: r.created_at as Date,
});

export function postgresAdapter(opts: PostgresAdapterOptions): DatabaseAdapter {
  const { pool } = opts;
  const schema = opts.schema ?? "keyward";
  const S = quoteSchema(schema);
  const T = (name: string): string => `${S}.${name}`;

  const q = async (text: string, params: unknown[] = []): Promise<QueryResult<Row>> => {
    try {
      return await pool.query<Row>(text, params);
    } catch (err) {
      return rethrow(err);
    }
  };

  const one = async <R>(text: string, params: unknown[], map: (r: Row) => R): Promise<R | null> => {
    const res = await q(text, params);
    const row = res.rows[0];
    return row ? map(row) : null;
  };

  const many = async <R>(text: string, params: unknown[], map: (r: Row) => R): Promise<R[]> => {
    const res = await q(text, params);
    return res.rows.map(map);
  };

  /** Build `UPDATE ... SET` from a patch; `cols` maps patch keys to columns. Empty patch returns current row. */
  const update = async <R>(
    table: string,
    id: string,
    patch: Record<string, unknown>,
    cols: Record<string, string>,
    map: (r: Row) => R,
    json: string[] = [],
  ): Promise<R | null> => {
    const sets: string[] = [];
    const params: unknown[] = [id];
    for (const [key, col] of Object.entries(cols)) {
      const v = patch[key];
      if (v === undefined) continue;
      params.push(json.includes(key) ? JSON.stringify(v) : v);
      sets.push(`${col} = $${params.length}${json.includes(key) ? "::jsonb" : ""}`);
    }
    if (sets.length === 0) return one(`SELECT * FROM ${T(table)} WHERE id = $1`, [id], map);
    return one(`UPDATE ${T(table)} SET ${sets.join(", ")} WHERE id = $1 RETURNING *`, params, map);
  };

  return {
    async migrate() {
      await runMigrations(pool, { schema });
    },
    async close() {
      await pool.end();
    },

    // ── users
    createUser: (u) =>
      one(
        `INSERT INTO ${T("users")} (id, email, email_verified_at, password_hash, name, image, metadata, disabled_at, created_at, updated_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7::jsonb,$8,$9,$10) RETURNING *`,
        [u.id, u.email, u.emailVerifiedAt, u.passwordHash, u.name, u.image, JSON.stringify(u.metadata ?? {}), u.disabledAt, u.createdAt, u.updatedAt],
        mapUser,
      ) as Promise<User>,
    getUserById: (id) => one(`SELECT * FROM ${T("users")} WHERE id = $1`, [id], mapUser),
    getUserByEmail: (email) => one(`SELECT * FROM ${T("users")} WHERE email = $1`, [email], mapUser),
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
          disabledAt: "disabled_at",
          updatedAt: "updated_at",
        },
        mapUser,
        ["metadata"],
      ),
    async deleteUser(id) {
      await q(`DELETE FROM ${T("users")} WHERE id = $1`, [id]);
    },

    // ── accounts
    createAccount: (a) =>
      one(
        `INSERT INTO ${T("accounts")} (id, user_id, provider, provider_account_id, access_token, refresh_token, expires_at, scope, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
        [a.id, a.userId, a.provider, a.providerAccountId, a.accessToken, a.refreshToken, a.expiresAt, a.scope, a.createdAt],
        mapAccount,
      ) as Promise<Account>,
    getAccount: (provider, providerAccountId) =>
      one(`SELECT * FROM ${T("accounts")} WHERE provider = $1 AND provider_account_id = $2`, [provider, providerAccountId], mapAccount),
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
      one(
        `INSERT INTO ${T("sessions")} (id, user_id, token_hash, expires_at, last_used_at, ip, user_agent, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8) RETURNING *`,
        [s.id, s.userId, s.tokenHash, s.expiresAt, s.lastUsedAt, s.ip, s.userAgent, s.createdAt],
        mapSession,
      ) as Promise<Session>,
    getSessionByTokenHash: (h) => one(`SELECT * FROM ${T("sessions")} WHERE token_hash = $1`, [h], mapSession),
    updateSession: (id, patch) =>
      update("sessions", id, patch, { expiresAt: "expires_at", lastUsedAt: "last_used_at" }, mapSession),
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
      const res = await q(`DELETE FROM ${T("sessions")} WHERE expires_at <= $1`, [now]);
      return res.rowCount ?? 0;
    },

    // ── refresh tokens
    createRefreshToken: (t) =>
      one(
        `INSERT INTO ${T("refresh_tokens")} (id, user_id, family_id, token_hash, parent_id, expires_at, used_at, revoked_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6,$7,$8,$9) RETURNING *`,
        [t.id, t.userId, t.familyId, t.tokenHash, t.parentId, t.expiresAt, t.usedAt, t.revokedAt, t.createdAt],
        mapRefresh,
      ) as Promise<RefreshToken>,
    getRefreshTokenByHash: (h) => one(`SELECT * FROM ${T("refresh_tokens")} WHERE token_hash = $1`, [h], mapRefresh),
    markRefreshTokenUsed: (id, usedAt) =>
      one(
        `UPDATE ${T("refresh_tokens")} SET used_at = $2 WHERE id = $1 AND used_at IS NULL AND revoked_at IS NULL RETURNING *`,
        [id, usedAt],
        mapRefresh,
      ),
    async revokeRefreshTokenFamily(familyId, revokedAt) {
      await q(`UPDATE ${T("refresh_tokens")} SET revoked_at = $2 WHERE family_id = $1 AND revoked_at IS NULL`, [familyId, revokedAt]);
    },
    async revokeRefreshTokensByUser(userId, revokedAt) {
      await q(`UPDATE ${T("refresh_tokens")} SET revoked_at = $2 WHERE user_id = $1 AND revoked_at IS NULL`, [userId, revokedAt]);
    },

    // ── verification tokens
    createVerificationToken: (t) =>
      one(
        `INSERT INTO ${T("verification_tokens")} (id, identifier, type, token_hash, expires_at, created_at)
         VALUES ($1,$2,$3,$4,$5,$6) RETURNING *`,
        [t.id, t.identifier, t.type, t.tokenHash, t.expiresAt, t.createdAt],
        mapVerification,
      ) as Promise<VerificationToken>,
    consumeVerificationToken: (tokenHash, type) =>
      one(`DELETE FROM ${T("verification_tokens")} WHERE token_hash = $1 AND type = $2 RETURNING *`, [tokenHash, type], mapVerification),
    async deleteVerificationTokens(identifier, type) {
      await q(`DELETE FROM ${T("verification_tokens")} WHERE identifier = $1 AND type = $2`, [identifier, type]);
    },

    // ── RBAC
    createRole: (r) =>
      one(
        `INSERT INTO ${T("roles")} (id, name, description, created_at) VALUES ($1,$2,$3,$4) RETURNING *`,
        [r.id, r.name, r.description, r.createdAt],
        mapRole,
      ) as Promise<Role>,
    getRoleByName: (name) => one(`SELECT * FROM ${T("roles")} WHERE name = $1`, [name], mapRole),
    getRoleById: (id) => one(`SELECT * FROM ${T("roles")} WHERE id = $1`, [id], mapRole),
    listRoles: () => many(`SELECT * FROM ${T("roles")} ORDER BY created_at, id`, [], mapRole),
    async deleteRole(id) {
      await q(`DELETE FROM ${T("roles")} WHERE id = $1`, [id]);
    },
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
        `INSERT INTO ${T("user_roles")} (user_id, role_id, tenant_id, created_at) VALUES ($1,$2,$3,$4) ON CONFLICT DO NOTHING`,
        [a.userId, a.roleId, a.tenantId, a.createdAt],
      );
    },
    async removeRole(userId, roleId, tenantId) {
      await q(
        `DELETE FROM ${T("user_roles")} WHERE user_id = $1 AND role_id = $2 AND tenant_id IS NOT DISTINCT FROM $3`,
        [userId, roleId, tenantId],
      );
    },
    async listUserRoles(userId, tenantId) {
      const params: unknown[] = [userId];
      let filter = "";
      if (tenantId === null) filter = "AND ur.tenant_id IS NULL";
      else if (tenantId !== undefined) {
        params.push(tenantId);
        filter = "AND (ur.tenant_id = $2 OR ur.tenant_id IS NULL)";
      }
      return many(
        `SELECT ur.user_id, ur.role_id, ur.tenant_id, ur.created_at AS ur_created_at,
                r.id AS r_id, r.name AS r_name, r.description AS r_description, r.created_at AS r_created_at
           FROM ${T("user_roles")} ur JOIN ${T("roles")} r ON r.id = ur.role_id
          WHERE ur.user_id = $1 ${filter}
          ORDER BY ur.created_at, ur.role_id, ur.tenant_id NULLS FIRST`,
        params,
        (r): UserRole & { role: Role } => ({
          userId: r.user_id as string,
          roleId: r.role_id as string,
          tenantId: str(r.tenant_id),
          createdAt: r.ur_created_at as Date,
          role: mapRole({ id: r.r_id, name: r.r_name, description: r.r_description, created_at: r.r_created_at }),
        }),
      );
    },
    async listUserPermissions(userId, tenantId) {
      const params: unknown[] = [userId];
      let filter = "";
      if (tenantId === null) filter = "AND ur.tenant_id IS NULL";
      else if (tenantId !== undefined) {
        params.push(tenantId);
        filter = "AND (ur.tenant_id = $2 OR ur.tenant_id IS NULL)";
      }
      return many(
        `SELECT DISTINCT rp.permission FROM ${T("user_roles")} ur
           JOIN ${T("role_permissions")} rp ON rp.role_id = ur.role_id
          WHERE ur.user_id = $1 ${filter} ORDER BY rp.permission`,
        params,
        (r) => r.permission as string,
      );
    },
  };
}
