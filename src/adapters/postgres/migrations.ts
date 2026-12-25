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
CREATE TABLE IF NOT EXISTS ${S}.tenants (
  id text PRIMARY KEY,
  name text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS ${S}.users (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  email text NOT NULL,
  email_verified_at timestamptz,
  password_hash text,
  name text,
  image text,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  mfa_enabled boolean NOT NULL DEFAULT false,
  disabled_at timestamptz,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  CONSTRAINT users_tenant_email_key UNIQUE (tenant_id, email)
);
CREATE INDEX IF NOT EXISTS users_tenant_created_idx ON ${S}.users (tenant_id, id);

CREATE TABLE IF NOT EXISTS ${S}.accounts (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  provider text NOT NULL,
  provider_account_id text NOT NULL,
  access_token text,
  refresh_token text,
  expires_at timestamptz,
  scope text,
  created_at timestamptz NOT NULL,
  CONSTRAINT accounts_provider_account_key UNIQUE (tenant_id, provider, provider_account_id)
);
CREATE INDEX IF NOT EXISTS accounts_user_id_idx ON ${S}.accounts (user_id);

CREATE TABLE IF NOT EXISTS ${S}.oauth_clients (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  name text NOT NULL,
  secret_hash text,
  redirect_uris text[] NOT NULL DEFAULT '{}',
  post_logout_redirect_uris text[] NOT NULL DEFAULT '{}',
  grant_types text[] NOT NULL DEFAULT '{}',
  scopes text[] NOT NULL DEFAULT '{}',
  token_endpoint_auth_method text NOT NULL,
  first_party boolean NOT NULL DEFAULT false,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS oauth_clients_tenant_idx ON ${S}.oauth_clients (tenant_id);

CREATE TABLE IF NOT EXISTS ${S}.sessions (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  token_hash text NOT NULL,
  amr text[] NOT NULL DEFAULT '{}',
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
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  client_id text REFERENCES ${S}.oauth_clients (id) ON DELETE CASCADE,
  scope text,
  amr text[] NOT NULL DEFAULT '{}',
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
CREATE INDEX IF NOT EXISTS refresh_tokens_client_id_idx ON ${S}.refresh_tokens (client_id);

CREATE TABLE IF NOT EXISTS ${S}.verification_tokens (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  identifier text NOT NULL,
  type text NOT NULL,
  token_hash text NOT NULL,
  data jsonb,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  CONSTRAINT verification_tokens_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS verification_tokens_identifier_type_idx ON ${S}.verification_tokens (tenant_id, identifier, type);

CREATE TABLE IF NOT EXISTS ${S}.roles (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  name text NOT NULL,
  description text,
  created_at timestamptz NOT NULL,
  CONSTRAINT roles_tenant_name_key UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS ${S}.role_permissions (
  role_id text NOT NULL REFERENCES ${S}.roles (id) ON DELETE CASCADE,
  permission text NOT NULL,
  PRIMARY KEY (role_id, permission)
);

-- Requires PostgreSQL 15+ (UNIQUE NULLS NOT DISTINCT): a NULL scope is a value (tenant-wide).
CREATE TABLE IF NOT EXISTS ${S}.user_roles (
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  role_id text NOT NULL REFERENCES ${S}.roles (id) ON DELETE CASCADE,
  scope text,
  created_at timestamptz NOT NULL,
  CONSTRAINT user_roles_unique UNIQUE NULLS NOT DISTINCT (user_id, role_id, scope)
);
CREATE INDEX IF NOT EXISTS user_roles_user_id_idx ON ${S}.user_roles (user_id);
CREATE INDEX IF NOT EXISTS user_roles_role_id_idx ON ${S}.user_roles (role_id);

CREATE TABLE IF NOT EXISTS ${S}.mfa_factors (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  type text NOT NULL,
  secret text NOT NULL,
  label text,
  confirmed_at timestamptz,
  last_used_step bigint,
  created_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS mfa_factors_user_id_idx ON ${S}.mfa_factors (user_id);

CREATE TABLE IF NOT EXISTS ${S}.recovery_codes (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  code_hash text NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT recovery_codes_user_code_key UNIQUE (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS ${S}.passkeys (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  public_key text NOT NULL,
  counter bigint NOT NULL DEFAULT 0,
  transports text[] NOT NULL DEFAULT '{}',
  device_type text NOT NULL,
  backed_up boolean NOT NULL DEFAULT false,
  name text,
  created_at timestamptz NOT NULL,
  last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS passkeys_user_id_idx ON ${S}.passkeys (user_id);

CREATE TABLE IF NOT EXISTS ${S}.authorization_codes (
  code_hash text PRIMARY KEY,
  client_id text NOT NULL REFERENCES ${S}.oauth_clients (id) ON DELETE CASCADE,
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  redirect_uri text NOT NULL,
  scope text NOT NULL,
  code_challenge text NOT NULL,
  code_challenge_method text NOT NULL,
  nonce text,
  auth_time timestamptz NOT NULL,
  amr text[] NOT NULL DEFAULT '{}',
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  family_id text,
  created_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS authorization_codes_expires_idx ON ${S}.authorization_codes (expires_at);
CREATE INDEX IF NOT EXISTS authorization_codes_user_id_idx ON ${S}.authorization_codes (user_id);
CREATE INDEX IF NOT EXISTS authorization_codes_client_id_idx ON ${S}.authorization_codes (client_id);

CREATE TABLE IF NOT EXISTS ${S}.consents (
  user_id text NOT NULL REFERENCES ${S}.users (id) ON DELETE CASCADE,
  client_id text NOT NULL REFERENCES ${S}.oauth_clients (id) ON DELETE CASCADE,
  scopes text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (user_id, client_id)
);
CREATE INDEX IF NOT EXISTS consents_client_id_idx ON ${S}.consents (client_id);
`,
  },
  {
    id: "0002_refresh_token_auth_time",
    sql: (S) => `
ALTER TABLE ${S}.refresh_tokens ADD COLUMN IF NOT EXISTS auth_time timestamptz;
`,
  },
  {
    id: "0003_api_keys",
    sql: (S) => `
CREATE TABLE IF NOT EXISTS ${S}.api_keys (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  user_id text REFERENCES ${S}.users (id) ON DELETE CASCADE,
  name text NOT NULL,
  public_id text NOT NULL,
  secret_hash text NOT NULL,
  scopes text[] NOT NULL DEFAULT '{}',
  expires_at timestamptz,
  last_used_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT api_keys_public_id_key UNIQUE (public_id)
);
CREATE INDEX IF NOT EXISTS api_keys_tenant_id_idx ON ${S}.api_keys (tenant_id);
CREATE INDEX IF NOT EXISTS api_keys_user_id_idx ON ${S}.api_keys (user_id);
`,
  },
  {
    id: "0004_b2b",
    sql: (S) => `
ALTER TABLE ${S}.tenants ADD COLUMN IF NOT EXISTS settings jsonb NOT NULL DEFAULT '{"signUpPolicy":"open","allowedDomains":[],"enforceSso":false,"autoJoin":{"enabled":false,"roles":[]}}'::jsonb;

ALTER TABLE ${S}.users ADD COLUMN IF NOT EXISTS external_id text;
CREATE UNIQUE INDEX IF NOT EXISTS users_tenant_external_id_key ON ${S}.users (tenant_id, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS ${S}.invitations (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  email text NOT NULL,
  roles text[] NOT NULL DEFAULT '{}',
  invited_by text REFERENCES ${S}.users (id) ON DELETE SET NULL,
  token_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  accepted_user_id text REFERENCES ${S}.users (id) ON DELETE SET NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT invitations_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS invitations_tenant_email_idx ON ${S}.invitations (tenant_id, email);
CREATE UNIQUE INDEX IF NOT EXISTS invitations_open_email_key ON ${S}.invitations (tenant_id, email) WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS invitations_invited_by_idx ON ${S}.invitations (invited_by);
CREATE INDEX IF NOT EXISTS invitations_accepted_user_id_idx ON ${S}.invitations (accepted_user_id);

CREATE TABLE IF NOT EXISTS ${S}.tenant_domains (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  domain text NOT NULL,
  verification_token text NOT NULL,
  verified_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT tenant_domains_tenant_domain_key UNIQUE (tenant_id, domain)
);
-- A domain is verified by at most one tenant in the whole deployment; pending claims may overlap.
CREATE UNIQUE INDEX IF NOT EXISTS tenant_domains_verified_domain_key ON ${S}.tenant_domains (domain) WHERE verified_at IS NOT NULL;
`,
  },
  {
    id: "0005_sso_connections",
    sql: (S) => `
CREATE TABLE IF NOT EXISTS ${S}.sso_connections (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES ${S}.tenants (id) ON DELETE CASCADE,
  type text NOT NULL,
  name text NOT NULL,
  issuer text NOT NULL,
  client_id text NOT NULL,
  -- Ciphertext produced by core (secret box purpose "sso-client"), never the plain secret.
  client_secret text,
  scopes text[] NOT NULL DEFAULT '{}',
  token_endpoint_auth_method text NOT NULL DEFAULT 'client_secret_basic',
  enabled boolean NOT NULL DEFAULT true,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS sso_connections_tenant_id_idx ON ${S}.sso_connections (tenant_id);
`,
  },
  {
    id: "0006_sign_in_attempts",
    sql: (S) => `
ALTER TABLE ${S}.users ADD COLUMN IF NOT EXISTS failed_sign_ins integer NOT NULL DEFAULT 0;
ALTER TABLE ${S}.users ADD COLUMN IF NOT EXISTS sign_in_locked_at timestamptz;
`,
  },
  {
    id: "0007_refresh_token_session",
    sql: (S) => `
ALTER TABLE ${S}.refresh_tokens ADD COLUMN IF NOT EXISTS family_created_at timestamptz;
ALTER TABLE ${S}.refresh_tokens ADD COLUMN IF NOT EXISTS session_id text;
`,
  },
  {
    id: "0008_authorization_code_session",
    sql: (S) => `
ALTER TABLE ${S}.authorization_codes ADD COLUMN IF NOT EXISTS session_id text;
`,
  },
];

export interface RunMigrationsOptions {
  schema?: string;
}

/** Creates the schema and applies pending migrations. Safe to call concurrently. */
export async function runMigrations(pool: Pool, opts: RunMigrationsOptions = {}): Promise<void> {
  const schemaName = opts.schema ?? "authloom";
  const S = quoteSchema(schemaName);
  const lockSql = "SELECT pg_advisory_xact_lock(hashtext($1))";
  const lockKey = `authloom:migrations:${schemaName}`;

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
      `CREATE TABLE IF NOT EXISTS ${S}.authloom_migrations (id text PRIMARY KEY, applied_at timestamptz NOT NULL DEFAULT now())`,
    );
  });

  for (const m of migrations) {
    await tx(async (c) => {
      const done = await c.query(`SELECT 1 FROM ${S}.authloom_migrations WHERE id = $1`, [m.id]);
      if (done.rowCount) return;
      await c.query(m.sql(S));
      await c.query(`INSERT INTO ${S}.authloom_migrations (id, applied_at) VALUES ($1, now())`, [m.id]);
    });
  }
}
