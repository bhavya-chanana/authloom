-- Mirrors the "0004_b2b" migration in src/adapters/postgres/migrations.ts (schema "authloom").
-- Apply after 0003_api_keys.sql.
ALTER TABLE "authloom".tenants ADD COLUMN IF NOT EXISTS settings jsonb NOT NULL DEFAULT '{"signUpPolicy":"open","allowedDomains":[],"enforceSso":false,"autoJoin":{"enabled":false,"roles":[]}}'::jsonb;

ALTER TABLE "authloom".users ADD COLUMN IF NOT EXISTS external_id text;
CREATE UNIQUE INDEX IF NOT EXISTS users_tenant_external_id_key ON "authloom".users (tenant_id, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE IF NOT EXISTS "authloom".invitations (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  email text NOT NULL,
  roles text[] NOT NULL DEFAULT '{}',
  invited_by text REFERENCES "authloom".users (id) ON DELETE SET NULL,
  token_hash text NOT NULL,
  expires_at timestamptz NOT NULL,
  accepted_at timestamptz,
  accepted_user_id text REFERENCES "authloom".users (id) ON DELETE SET NULL,
  revoked_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT invitations_token_hash_key UNIQUE (token_hash)
);
CREATE INDEX IF NOT EXISTS invitations_tenant_email_idx ON "authloom".invitations (tenant_id, email);
CREATE UNIQUE INDEX IF NOT EXISTS invitations_open_email_key ON "authloom".invitations (tenant_id, email) WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX IF NOT EXISTS invitations_invited_by_idx ON "authloom".invitations (invited_by);
CREATE INDEX IF NOT EXISTS invitations_accepted_user_id_idx ON "authloom".invitations (accepted_user_id);

CREATE TABLE IF NOT EXISTS "authloom".tenant_domains (
  id text PRIMARY KEY,
  tenant_id text NOT NULL REFERENCES "authloom".tenants (id) ON DELETE CASCADE,
  domain text NOT NULL,
  verification_token text NOT NULL,
  verified_at timestamptz,
  created_at timestamptz NOT NULL,
  CONSTRAINT tenant_domains_tenant_domain_key UNIQUE (tenant_id, domain)
);
-- A domain is verified by at most one tenant in the whole deployment; pending claims may overlap.
CREATE UNIQUE INDEX IF NOT EXISTS tenant_domains_verified_domain_key ON "authloom".tenant_domains (domain) WHERE verified_at IS NOT NULL;
