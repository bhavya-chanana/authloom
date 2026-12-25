import type { SqliteDatabase } from "./driver.js";

export interface Migration {
  id: string;
  /** `t(name)` yields a quoted, prefixed table identifier; `p` is the raw prefix (used to name indexes). */
  sql: (t: (name: string) => string, p: string) => string;
}

const PREFIX_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;

export function validatePrefix(prefix: string): string {
  if (!PREFIX_RE.test(prefix)) {
    throw new Error(`Invalid table prefix "${prefix}": must match ${PREFIX_RE.source}`);
  }
  return prefix;
}

/** Same ids as the Postgres adapter. Timestamps are integer epoch ms, JSON and arrays are TEXT, booleans 0/1. */
export const migrations: Migration[] = [
  {
    id: "0001_init",
    sql: (t, p) => `
CREATE TABLE ${t("tenants")} (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  metadata TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE ${t("users")} (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  email_verified_at INTEGER,
  password_hash TEXT,
  name TEXT,
  image TEXT,
  metadata TEXT NOT NULL DEFAULT '{}',
  mfa_enabled INTEGER NOT NULL DEFAULT 0,
  disabled_at INTEGER,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  UNIQUE (tenant_id, email)
);
CREATE INDEX ${p}users_tenant_id_idx ON ${t("users")} (tenant_id, id);

CREATE TABLE ${t("accounts")} (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  provider TEXT NOT NULL,
  provider_account_id TEXT NOT NULL,
  access_token TEXT,
  refresh_token TEXT,
  expires_at INTEGER,
  scope TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE (tenant_id, provider, provider_account_id)
);
CREATE INDEX ${p}accounts_user_id_idx ON ${t("accounts")} (user_id);

CREATE TABLE ${t("oauth_clients")} (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  secret_hash TEXT,
  redirect_uris TEXT NOT NULL DEFAULT '[]',
  post_logout_redirect_uris TEXT NOT NULL DEFAULT '[]',
  grant_types TEXT NOT NULL DEFAULT '[]',
  scopes TEXT NOT NULL DEFAULT '[]',
  token_endpoint_auth_method TEXT NOT NULL,
  first_party INTEGER NOT NULL DEFAULT 0,
  metadata TEXT NOT NULL DEFAULT '{}',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX ${p}oauth_clients_tenant_idx ON ${t("oauth_clients")} (tenant_id);

CREATE TABLE ${t("sessions")} (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  token_hash TEXT NOT NULL UNIQUE,
  amr TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER NOT NULL,
  last_used_at INTEGER NOT NULL,
  ip TEXT,
  user_agent TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX ${p}sessions_user_id_idx ON ${t("sessions")} (user_id);
CREATE INDEX ${p}sessions_expires_at_idx ON ${t("sessions")} (expires_at);

CREATE TABLE ${t("refresh_tokens")} (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  client_id TEXT REFERENCES ${t("oauth_clients")} (id) ON DELETE CASCADE,
  scope TEXT,
  amr TEXT NOT NULL DEFAULT '[]',
  family_id TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  parent_id TEXT,
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX ${p}refresh_tokens_family_id_idx ON ${t("refresh_tokens")} (family_id);
CREATE INDEX ${p}refresh_tokens_user_id_idx ON ${t("refresh_tokens")} (user_id);
CREATE INDEX ${p}refresh_tokens_client_id_idx ON ${t("refresh_tokens")} (client_id);

CREATE TABLE ${t("verification_tokens")} (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  identifier TEXT NOT NULL,
  type TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  data TEXT,
  expires_at INTEGER NOT NULL,
  created_at INTEGER NOT NULL
);
CREATE INDEX ${p}verification_tokens_identifier_type_idx ON ${t("verification_tokens")} (tenant_id, identifier, type);

CREATE TABLE ${t("roles")} (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT,
  created_at INTEGER NOT NULL,
  UNIQUE (tenant_id, name)
);

CREATE TABLE ${t("role_permissions")} (
  role_id TEXT NOT NULL REFERENCES ${t("roles")} (id) ON DELETE CASCADE,
  permission TEXT NOT NULL,
  PRIMARY KEY (role_id, permission)
);

-- A NULL scope means tenant-wide and counts as a value for uniqueness. SQLite treats NULLs as distinct
-- in UNIQUE indexes, so uniqueness is enforced with two partial unique indexes (exact, no sentinel value).
CREATE TABLE ${t("user_roles")} (
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  role_id TEXT NOT NULL REFERENCES ${t("roles")} (id) ON DELETE CASCADE,
  scope TEXT,
  created_at INTEGER NOT NULL
);
CREATE UNIQUE INDEX ${p}user_roles_scoped_unique ON ${t("user_roles")} (user_id, role_id, scope) WHERE scope IS NOT NULL;
CREATE UNIQUE INDEX ${p}user_roles_unscoped_unique ON ${t("user_roles")} (user_id, role_id) WHERE scope IS NULL;
CREATE INDEX ${p}user_roles_user_id_idx ON ${t("user_roles")} (user_id);
CREATE INDEX ${p}user_roles_role_id_idx ON ${t("user_roles")} (role_id);

CREATE TABLE ${t("mfa_factors")} (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  secret TEXT NOT NULL,
  label TEXT,
  confirmed_at INTEGER,
  last_used_step INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX ${p}mfa_factors_user_id_idx ON ${t("mfa_factors")} (user_id);

CREATE TABLE ${t("recovery_codes")} (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL,
  used_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE (user_id, code_hash)
);

CREATE TABLE ${t("passkeys")} (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  public_key TEXT NOT NULL,
  counter INTEGER NOT NULL DEFAULT 0,
  transports TEXT NOT NULL DEFAULT '[]',
  device_type TEXT NOT NULL,
  backed_up INTEGER NOT NULL DEFAULT 0,
  name TEXT,
  created_at INTEGER NOT NULL,
  last_used_at INTEGER
);
CREATE INDEX ${p}passkeys_user_id_idx ON ${t("passkeys")} (user_id);

CREATE TABLE ${t("authorization_codes")} (
  code_hash TEXT PRIMARY KEY,
  client_id TEXT NOT NULL REFERENCES ${t("oauth_clients")} (id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  redirect_uri TEXT NOT NULL,
  scope TEXT NOT NULL,
  code_challenge TEXT NOT NULL,
  code_challenge_method TEXT NOT NULL,
  nonce TEXT,
  auth_time INTEGER NOT NULL,
  amr TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER NOT NULL,
  used_at INTEGER,
  family_id TEXT,
  created_at INTEGER NOT NULL
);
CREATE INDEX ${p}authorization_codes_expires_idx ON ${t("authorization_codes")} (expires_at);
CREATE INDEX ${p}authorization_codes_user_id_idx ON ${t("authorization_codes")} (user_id);
CREATE INDEX ${p}authorization_codes_client_id_idx ON ${t("authorization_codes")} (client_id);

CREATE TABLE ${t("consents")} (
  user_id TEXT NOT NULL REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  client_id TEXT NOT NULL REFERENCES ${t("oauth_clients")} (id) ON DELETE CASCADE,
  scopes TEXT NOT NULL DEFAULT '[]',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL,
  PRIMARY KEY (user_id, client_id)
);
CREATE INDEX ${p}consents_client_id_idx ON ${t("consents")} (client_id);
`,
  },
  {
    id: "0002_refresh_token_auth_time",
    sql: (t) => `ALTER TABLE ${t("refresh_tokens")} ADD COLUMN auth_time INTEGER;`,
  },
  {
    id: "0003_api_keys",
    sql: (t, p) => `
CREATE TABLE ${t("api_keys")} (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  user_id TEXT REFERENCES ${t("users")} (id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  public_id TEXT NOT NULL UNIQUE,
  secret_hash TEXT NOT NULL,
  scopes TEXT NOT NULL DEFAULT '[]',
  expires_at INTEGER,
  last_used_at INTEGER,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX ${p}api_keys_tenant_id_idx ON ${t("api_keys")} (tenant_id);
CREATE INDEX ${p}api_keys_user_id_idx ON ${t("api_keys")} (user_id);
`,
  },
  {
    id: "0004_b2b",
    sql: (t, p) => `
ALTER TABLE ${t("tenants")} ADD COLUMN settings TEXT NOT NULL DEFAULT '{"signUpPolicy":"open","allowedDomains":[],"enforceSso":false,"autoJoin":{"enabled":false,"roles":[]}}';

ALTER TABLE ${t("users")} ADD COLUMN external_id TEXT;
CREATE UNIQUE INDEX ${p}users_tenant_external_id_key ON ${t("users")} (tenant_id, external_id) WHERE external_id IS NOT NULL;

CREATE TABLE ${t("invitations")} (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  email TEXT NOT NULL,
  roles TEXT NOT NULL DEFAULT '[]',
  invited_by TEXT REFERENCES ${t("users")} (id) ON DELETE SET NULL,
  token_hash TEXT NOT NULL UNIQUE,
  expires_at INTEGER NOT NULL,
  accepted_at INTEGER,
  accepted_user_id TEXT REFERENCES ${t("users")} (id) ON DELETE SET NULL,
  revoked_at INTEGER,
  created_at INTEGER NOT NULL
);
CREATE INDEX ${p}invitations_tenant_email_idx ON ${t("invitations")} (tenant_id, email);
CREATE UNIQUE INDEX ${p}invitations_open_email_key ON ${t("invitations")} (tenant_id, email) WHERE accepted_at IS NULL AND revoked_at IS NULL;
CREATE INDEX ${p}invitations_invited_by_idx ON ${t("invitations")} (invited_by);
CREATE INDEX ${p}invitations_accepted_user_id_idx ON ${t("invitations")} (accepted_user_id);

CREATE TABLE ${t("tenant_domains")} (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  domain TEXT NOT NULL,
  verification_token TEXT NOT NULL,
  verified_at INTEGER,
  created_at INTEGER NOT NULL,
  UNIQUE (tenant_id, domain)
);
-- A domain is verified by at most one tenant in the whole deployment; pending claims may overlap.
CREATE UNIQUE INDEX ${p}tenant_domains_verified_domain_key ON ${t("tenant_domains")} (domain) WHERE verified_at IS NOT NULL;
`,
  },
  {
    id: "0005_sso_connections",
    sql: (t, p) => `
CREATE TABLE ${t("sso_connections")} (
  id TEXT PRIMARY KEY,
  tenant_id TEXT NOT NULL REFERENCES ${t("tenants")} (id) ON DELETE CASCADE,
  type TEXT NOT NULL,
  name TEXT NOT NULL,
  issuer TEXT NOT NULL,
  client_id TEXT NOT NULL,
  -- Ciphertext produced by core (secret box purpose "sso-client"), never the plain secret.
  client_secret TEXT,
  scopes TEXT NOT NULL DEFAULT '[]',
  token_endpoint_auth_method TEXT NOT NULL DEFAULT 'client_secret_basic',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX ${p}sso_connections_tenant_id_idx ON ${t("sso_connections")} (tenant_id);
`,
  },
  {
    id: "0006_sign_in_attempts",
    sql: (t) => `
ALTER TABLE ${t("users")} ADD COLUMN failed_sign_ins INTEGER NOT NULL DEFAULT 0;
ALTER TABLE ${t("users")} ADD COLUMN sign_in_locked_at INTEGER;
`,
  },
  {
    id: "0007_refresh_token_session",
    sql: (t) => `
ALTER TABLE ${t("refresh_tokens")} ADD COLUMN family_created_at INTEGER;
ALTER TABLE ${t("refresh_tokens")} ADD COLUMN session_id TEXT;
`,
  },
  {
    id: "0008_authorization_code_session",
    sql: (t) => `ALTER TABLE ${t("authorization_codes")} ADD COLUMN session_id TEXT;`,
  },
];

/**
 * Creates the migrations table and applies pending migrations. Each migration runs in its own
 * `BEGIN IMMEDIATE` transaction (SQLite DDL is transactional) and re-checks the migrations table
 * after taking the write lock, so concurrent connections apply it once.
 */
export function runMigrations(db: SqliteDatabase, prefix: string): void {
  validatePrefix(prefix);
  const t = (name: string): string => `"${prefix}${name}"`;
  const mt = t("migrations");

  db.exec(`CREATE TABLE IF NOT EXISTS ${mt} (id TEXT PRIMARY KEY, applied_at INTEGER NOT NULL)`);

  for (const m of migrations) {
    db.exec("BEGIN IMMEDIATE");
    try {
      const done = db.prepare(`SELECT 1 AS ok FROM ${mt} WHERE id = ?`).get(m.id);
      if (!done) {
        db.exec(m.sql(t, prefix));
        db.prepare(`INSERT INTO ${mt} (id, applied_at) VALUES (?, ?)`).run(m.id, Date.now());
      }
      db.exec("COMMIT");
    } catch (err) {
      try {
        db.exec("ROLLBACK");
      } catch {
        /* already rolled back by the engine */
      }
      throw err;
    }
  }
}
