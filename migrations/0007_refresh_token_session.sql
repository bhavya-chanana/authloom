-- Mirrors the "0007_refresh_token_session" migration in src/adapters/postgres/migrations.ts (schema "authloom").
-- Apply after 0006_sign_in_attempts.sql.
ALTER TABLE "authloom".refresh_tokens ADD COLUMN IF NOT EXISTS family_created_at timestamptz;
ALTER TABLE "authloom".refresh_tokens ADD COLUMN IF NOT EXISTS session_id text;
