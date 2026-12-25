-- Mirrors the "0008_authorization_code_session" migration in src/adapters/postgres/migrations.ts (schema "authloom").
-- Apply after 0007_refresh_token_session.sql.
ALTER TABLE "authloom".authorization_codes ADD COLUMN IF NOT EXISTS session_id text;
