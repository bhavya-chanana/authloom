-- Mirrors the "0001_init" migration in src/adapters/postgres/migrations.ts (schema "keyward").
-- For people who manage migrations themselves. Requires PostgreSQL 15 or newer.
CREATE SCHEMA IF NOT EXISTS "keyward";

CREATE TABLE IF NOT EXISTS "keyward".users (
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

CREATE TABLE IF NOT EXISTS "keyward".accounts (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "keyward".users (id) ON DELETE CASCADE,
  provider text NOT NULL,
  provider_account_id text NOT NULL,
  access_token text,
  refresh_token text,
  expires_at timestamptz,
  scope text,
  created_at timestamptz NOT NULL,
  CONSTRAINT accounts_provider_account_key UNIQUE (provider, provider_account_id)
);
CREATE INDEX IF NOT EXISTS accounts_user_id_idx ON "keyward".accounts (user_id);

CREATE TABLE IF NOT EXISTS "keyward".sessions (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "keyward".users (id) ON DELETE CASCADE,
  token_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  last_used_at timestamptz NOT NULL,
  ip text,
  user_agent text,
  created_at timestamptz NOT NULL,
  CONSTRAINT sessions_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON "keyward".sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON "keyward".sessions (expires_at);

CREATE TABLE IF NOT EXISTS "keyward".refresh_tokens (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "keyward".users (id) ON DELETE CASCADE,
  family_id text NOT NULL,
  token_hash text NOT NULL,
  parent_id text,
  expires_at timestamptz NOT NULL,
  used_at timestamptz,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT refresh_tokens_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS refresh_tokens_family_id_idx ON "keyward".refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_id_idx ON "keyward".refresh_tokens (user_id);

CREATE TABLE IF NOT EXISTS "keyward".verification_tokens (
  id text PRIMARY KEY,
  identifier text NOT NULL,
  type text NOT NULL,
  token_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  CONSTRAINT verification_tokens_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS verification_tokens_identifier_type_idx ON "keyward".verification_tokens (identifier, type);

CREATE TABLE IF NOT EXISTS "keyward".roles (
  id text PRIMARY KEY,
  name text NOT NULL,
  description text,
  created_at timestamptz NOT NULL,
  CONSTRAINT roles_name_key UNIQUE (name)
);

CREATE TABLE IF NOT EXISTS "keyward".role_permissions (
  role_id text NOT NULL REFERENCES "keyward".roles (id) ON DELETE CASCADE,
  permission text NOT NULL,
  PRIMARY KEY (role_id, permission)
);

-- Requires PostgreSQL 15+ (UNIQUE NULLS NOT DISTINCT): a NULL tenant_id is a value.
CREATE TABLE IF NOT EXISTS "keyward".user_roles (
  user_id text NOT NULL REFERENCES "keyward".users (id) ON DELETE CASCADE,
  role_id text NOT NULL REFERENCES "keyward".roles (id) ON DELETE CASCADE,
  tenant_id text,
  created_at timestamptz NOT NULL,
  CONSTRAINT user_roles_unique UNIQUE NULLS NOT DISTINCT (user_id, role_id, tenant_id)
);
CREATE INDEX IF NOT EXISTS user_roles_user_id_idx ON "keyward".user_roles (user_id);
