-- Mirrors the "0003_api_keys" migration in src/adapters/postgres/migrations.ts (schema "authloom").
-- Apply after 0002_refresh_token_auth_time.sql.
CREATE TABLE IF NOT EXISTS "authloom".api_keys (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  user_id text REFERENCES "authloom".users (id) ON DELETE CASCADE,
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
CREATE INDEX IF NOT EXISTS api_keys_tenant_id_idx ON "authloom".api_keys (tenant_id);
CREATE INDEX IF NOT EXISTS api_keys_user_id_idx ON "authloom".api_keys (user_id);
