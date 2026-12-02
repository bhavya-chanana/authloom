-- Mirrors the "0001_init" migration in src/adapters/postgres/migrations.ts (schema "authloom").
-- For people who manage migrations themselves. Requires PostgreSQL 15 or newer.
CREATE SCHEMA IF NOT EXISTS "authloom";

CREATE TABLE IF NOT EXISTS "authloom".tenants (
  id text PRIMARY KEY,
  name text NOT NULL,
  metadata jsonb NOT NULL DEFAULT '{}'::jsonb,
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL
);

CREATE TABLE IF NOT EXISTS "authloom".users (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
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
CREATE INDEX IF NOT EXISTS users_tenant_created_idx ON "authloom".users (tenant_id, id);

CREATE TABLE IF NOT EXISTS "authloom".accounts (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  provider text NOT NULL,
  provider_account_id text NOT NULL,
  access_token text,
  refresh_token text,
  expires_at timestamptz,
  scope text,
  created_at timestamptz NOT NULL,
  CONSTRAINT accounts_provider_account_key UNIQUE (tenant_id, provider, provider_account_id)
);
CREATE INDEX IF NOT EXISTS accounts_user_id_idx ON "authloom".accounts (user_id);

CREATE TABLE IF NOT EXISTS "authloom".oauth_clients (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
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
CREATE INDEX IF NOT EXISTS oauth_clients_tenant_idx ON "authloom".oauth_clients (tenant_id);

CREATE TABLE IF NOT EXISTS "authloom".sessions (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  token_hash text NOT NULL,
  amr text[] NOT NULL DEFAULT '{}',
  expires_at timestamptz NOT NULL,
  last_used_at timestamptz NOT NULL,
  ip text,
  user_agent text,
  created_at timestamptz NOT NULL,
  CONSTRAINT sessions_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS sessions_user_id_idx ON "authloom".sessions (user_id);
CREATE INDEX IF NOT EXISTS sessions_expires_at_idx ON "authloom".sessions (expires_at);

CREATE TABLE IF NOT EXISTS "authloom".refresh_tokens (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  client_id text REFERENCES "authloom".oauth_clients (id) ON DELETE CASCADE,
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
CREATE INDEX IF NOT EXISTS refresh_tokens_family_id_idx ON "authloom".refresh_tokens (family_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_user_id_idx ON "authloom".refresh_tokens (user_id);
CREATE INDEX IF NOT EXISTS refresh_tokens_client_id_idx ON "authloom".refresh_tokens (client_id);

CREATE TABLE IF NOT EXISTS "authloom".verification_tokens (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  identifier text NOT NULL,
  type text NOT NULL,
  token_hash text NOT NULL,
  data jsonb,
  expires_at timestamptz NOT NULL,
  created_at timestamptz NOT NULL,
  CONSTRAINT verification_tokens_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS verification_tokens_identifier_type_idx ON "authloom".verification_tokens (tenant_id, identifier, type);

CREATE TABLE IF NOT EXISTS "authloom".roles (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  name text NOT NULL,
  description text,
  created_at timestamptz NOT NULL,
  CONSTRAINT roles_tenant_name_key UNIQUE (tenant_id, name)
);

CREATE TABLE IF NOT EXISTS "authloom".role_permissions (
  role_id text NOT NULL REFERENCES "authloom".roles (id) ON DELETE CASCADE,
  permission text NOT NULL,
  PRIMARY KEY (role_id, permission)
);

-- Requires PostgreSQL 15+ (UNIQUE NULLS NOT DISTINCT): a NULL scope is a value (tenant-wide).
CREATE TABLE IF NOT EXISTS "authloom".user_roles (
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  role_id text NOT NULL REFERENCES "authloom".roles (id) ON DELETE CASCADE,
  scope text,
  created_at timestamptz NOT NULL,
  CONSTRAINT user_roles_unique UNIQUE NULLS NOT DISTINCT (user_id, role_id, scope)
);
CREATE INDEX IF NOT EXISTS user_roles_user_id_idx ON "authloom".user_roles (user_id);
CREATE INDEX IF NOT EXISTS user_roles_role_id_idx ON "authloom".user_roles (role_id);

CREATE TABLE IF NOT EXISTS "authloom".mfa_factors (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  type text NOT NULL,
  secret text NOT NULL,
  label text,
  confirmed_at timestamptz,
  last_used_step bigint,
  created_at timestamptz NOT NULL
);
CREATE INDEX IF NOT EXISTS mfa_factors_user_id_idx ON "authloom".mfa_factors (user_id);

CREATE TABLE IF NOT EXISTS "authloom".recovery_codes (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  code_hash text NOT NULL,
  used_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT recovery_codes_user_code_key UNIQUE (user_id, code_hash)
);

CREATE TABLE IF NOT EXISTS "authloom".passkeys (
  id text PRIMARY KEY,
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  public_key text NOT NULL,
  counter bigint NOT NULL DEFAULT 0,
  transports text[] NOT NULL DEFAULT '{}',
  device_type text NOT NULL,
  backed_up boolean NOT NULL DEFAULT false,
  name text,
  created_at timestamptz NOT NULL,
  last_used_at timestamptz
);
CREATE INDEX IF NOT EXISTS passkeys_user_id_idx ON "authloom".passkeys (user_id);

CREATE TABLE IF NOT EXISTS "authloom".authorization_codes (
  code_hash text PRIMARY KEY,
  client_id text NOT NULL REFERENCES "authloom".oauth_clients (id) ON DELETE CASCADE,
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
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
CREATE INDEX IF NOT EXISTS authorization_codes_expires_idx ON "authloom".authorization_codes (expires_at);
CREATE INDEX IF NOT EXISTS authorization_codes_user_id_idx ON "authloom".authorization_codes (user_id);
CREATE INDEX IF NOT EXISTS authorization_codes_client_id_idx ON "authloom".authorization_codes (client_id);

CREATE TABLE IF NOT EXISTS "authloom".consents (
  user_id text NOT NULL REFERENCES "authloom".users (id) ON DELETE CASCADE,
  client_id text NOT NULL REFERENCES "authloom".oauth_clients (id) ON DELETE CASCADE,
  scopes text[] NOT NULL DEFAULT '{}',
  created_at timestamptz NOT NULL,
  updated_at timestamptz NOT NULL,
  PRIMARY KEY (user_id, client_id)
);
CREATE INDEX IF NOT EXISTS consents_client_id_idx ON "authloom".consents (client_id);
