import type { Pool } from "pg";

/** Requires PostgreSQL 15+ (UNIQUE NULLS NOT DISTINCT on user_roles). */
export interface Migration {
  id: string;
  /** `schema` is the already-validated, already-quoted schema identifier. */
  sql: (schema: string) => string;
}

const SCHEMA_RE = /^[a-z_][a-z0-9_]*$/;

export function quoteSchema(schema: string): string {
  if (!SCHEMA_RE.test(schema)) {
    throw new Error(`Invalid schema name "${schema}": must match ${SCHEMA_RE.source}`);
  }
  return `"${schema}"`;
}

export const migrations: Migration[] = [
  {
    id: "0001_init",
    sql: (S) => `
CREATE TABLE IF NOT EXISTS ${S}.users (
  id text PRIMARY KEY,
  email text NOT NULL,
  email_verified_at timestamptz,
  password_hash text,
  name text,
  image text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  disabled_at timestamptz,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  CONSTRAINT users_email_key UNIQUE (email)
);

CREATE TABLE IF NOT EXISTS ${S}.accounts (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  provider text NOT NULL,
  provider_account_id text NOT NULL,
  access_token text,
  refresh_token text,
  expires_at timestamptz,
  scope text,
  created_at timestamptz NOT NULL,
  CONSTRAINT accounts_provider_account_key UNIQUE (provider, provider_account_id)
);
CREATE INDEX IF NOT EXISTS accounts_user_id_idx ON ${S}.accounts (user_id);

CREATE TABLE IF NOT EXISTS ${S}.sessions (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  token_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  last_used_at timestamptz NOT NULL,
  ip text,
  user_agent text,
  created_at timestamptz NOT NULL,
  CONSTRAINT sessions_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON ${S}.sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON ${S}.sessions (expires_at);

CREATE TABLE IF NOT EXISTS ${S}.refresh_tokens (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  family_id text NOT NULL,
  token_hash text NOT NULL,
  parent_id text,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS refresh_tokens_family_id_idx ON ${S}.refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_id_idx ON ${S}.refresh_tokens (user_id);

CREATE TABLE IF NOT EXISTS ${S}.verification_tokens (
  id text PRIMARY KEY,
  identifier text NOT NULL,
  type text NOT NULL,
  token_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  CONSTRAINT verification_tokens_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS verification_tokens_identifier_type_idx ON ${S}.verification_tokens (identifier, type);

CREATE TABLE IF NOT EXISTS ${S}.roles (
  id text PRIMARY KEY,
  name text NOT NULL,
  description text,
  created_at timestamptz NOT NULL,
  CONSTRAINT roles_name_key UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS ${S}.role_permissions (
  role_id text NOT NULL REFERENCES ${S}.roles (id) ON DELETE CASCADE,
  permission text NOT NULL,
  PRIMARY KEY (role_id, permission)
);

-- Requires PostgreSQL 15+ (UNIQUE NULLS NOT DISTINCT): a NULL tenant_id is a value.
CREATE TABLE IF NOT EXISTS ${S}.user_roles (
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  role_id text NOT NULL REFERENCES ${S}.roles (id) ON DELETE CASCADE,
  tenant_id text,
  created_at timestamptz NOT NULL,
  CONSTRAINT user_roles_unique UNIQUE NULLS NOT DISTINCT (user_id, role_id, tenant_id)
);
CREATE INDEX IF NOT EXISTS user_roles_user_id_idx ON ${S}.user_roles (user_id);
`,
  },
];

export interface RunMigrationsOptions {
  schema?: string;
}

/** Creates the schema and applies pending migrations. Safe to call concurrently. */
export async function runMigrations(pool: Pool, opts: RunMigrationsOptions = {}): Promise<void> {
  const schemaName = opts.schema ?? "keyward";
  const S = quoteSchema(schemaName);
  const lockSql = "SELECT pg_advisory_xact_lock(hashtext($1))";
  const lockKey = `keyward:migrations:${schemaName}`;

  const tx = async (fn: (c: import("pg").PoolClient) => Promise<void>): Promise<void> => {
    const client = await pool.connect();
    try {
      await client.query("BEGIN");
      await client.query(lockSql, [lockKey]);
      await fn(client);
      await client.query("COMMIT");
    } catch (err) {
      await client.query("ROLLBACK").catch(() => undefined);
      throw err;
    } finally {
      client.release();
    }
  };

  await tx(async (c) => {
    await c.query(`CREATE SCHEMA IF NOT EXISTS ${S}`);
    await c.query(
      `CREATE TABLE IF NOT EXISTS ${S}.keyward_migrations (id text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`,
    );
  });

  for (const m of migrations) {
    await tx(async (c) => {
      const done = await c.query(`SELECT 1 FROM ${S}.keyward_migrations WHERE id = $1`, [m.id]);
      if (done.rowCount) return;
      await c.query(m.sql(S));
      await c.query(`INSERT INTO ${S}.keyward_migrations (id, applied_at) VALUES ($1, now())`, [m.id]);
    });
  }
}
