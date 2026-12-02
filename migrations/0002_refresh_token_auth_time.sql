-- Mirrors the "0002_refresh_token_auth_time" migration in src/adapters/postgres/migrations.ts (schema "authloom").
-- Apply after 0001_init.sql.
ALTER TABLE "authloom".refresh_tokens ADD COLUMN IF NOT EXISTS auth_time timestamptz;
