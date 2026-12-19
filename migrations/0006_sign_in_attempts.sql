-- Mirrors the "0006_sign_in_attempts" migration in src/adapters/postgres/migrations.ts (schema "authloom").
-- Apply after 0005_sso_connections.sql.
ALTER TABLE "authloom".users ADD COLUMN IF NOT EXISTS failed_sign_ins integer NOT NULL DEFAULT 0;
ALTER TABLE "authloom".users ADD COLUMN IF NOT EXISTS sign_in_locked_at timestamptz;
