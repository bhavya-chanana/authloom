-- Mirrors the "0005_sso_connections" migration in src/adapters/postgres/migrations.ts (schema "authloom").
-- Apply after 0004_b2b.sql.
CREATE TABLE IF NOT EXISTS "authloom".sso_connections (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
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
CREATE INDEX IF NOT EXISTS sso_connections_tenant_id_idx ON "authloom".sso_connections (tenant_id);
