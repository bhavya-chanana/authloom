import { AdapterConflictError } from "../../adapter.js";
import { resolveTenantSettings } from "../../settings.js";
import type {
  Account,
  ApiKey,
  AuthMethod,
  AuthorizationCode,
  ClientAuthMethod,
  Consent,
  GrantType,
  Invitation,
  MfaFactor,
  OAuthClient,
  Passkey,
  RecoveryCode,
  RefreshToken,
  Role,
  Session,
  SsoConnection,
  Tenant,
  TenantDomain,
  User,
  VerificationToken,
  VerificationTokenType,
} from "../../types.js";

export type Row = Record<string, unknown>;

const CONSTRAINT_FIELDS: Record<string, string> = {
  users_tenant_email_key: "email",
  accounts_provider_account_key: "providerAccountId",
  sessions_token_hash_key: "tokenHash",
  refresh_tokens_token_hash_key: "tokenHash",
  verification_tokens_token_hash_key: "tokenHash",
  roles_tenant_name_key: "name",
  recovery_codes_user_code_key: "codeHash",
  authorization_codes_pkey: "codeHash",
  api_keys_public_id_key: "publicId",
  users_tenant_external_id_key: "externalId",
  invitations_token_hash_key: "tokenHash",
  invitations_open_email_key: "email",
  tenant_domains_tenant_domain_key: "domain",
  tenant_domains_verified_domain_key: "domain",
};

/** Maps a Postgres unique violation to AdapterConflictError; rethrows everything else unchanged. */
export function rethrow(err: unknown): never {
  const e = err as { code?: string; constraint?: string };
  if (e && e.code === "23505") {
    const c = e.constraint ?? "";
    const field = CONSTRAINT_FIELDS[c] ?? (c.endsWith("_pkey") ? "id" : undefined);
    throw new AdapterConflictError(`Unique constraint violated${c ? ` (${c})` : ""}`, field);
  }
  throw err;
}

const date = (v: unknown): Date | null => (v == null ? null : (v as Date));
const str = (v: unknown): string | null => (v == null ? null : (v as string));
/** bigint columns arrive as strings. */
const num = (v: unknown): number => Number(v);
const numOrNull = (v: unknown): number | null => (v == null ? null : Number(v));
const strs = (v: unknown): string[] => (v == null ? [] : [...(v as string[])]);

export const mapTenant = (r: Row): Tenant => ({
  id: r.id as string,
  name: r.name as string,
  metadata: (r.metadata ?? {}) as Tenant["metadata"],
  settings: resolveTenantSettings(r.settings),
  createdAt: r.created_at as Date,
  updatedAt: r.updated_at as Date,
});

export const mapUser = (r: Row): User => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  email: r.email as string,
  emailVerifiedAt: date(r.email_verified_at),
  passwordHash: str(r.password_hash),
  name: str(r.name),
  image: str(r.image),
  metadata: (r.metadata ?? {}) as User["metadata"],
  mfaEnabled: r.mfa_enabled as boolean,
  failedSignIns: Number(r.failed_sign_ins ?? 0),
  signInLockedAt: date(r.sign_in_locked_at),
  disabledAt: date(r.disabled_at),
  externalId: str(r.external_id),
  createdAt: r.created_at as Date,
  updatedAt: r.updated_at as Date,
});

export const mapAccount = (r: Row): Account => ({
  id: r.id as string,
  userId: r.user_id as string,
  tenantId: r.tenant_id as string,
  provider: r.provider as string,
  providerAccountId: r.provider_account_id as string,
  accessToken: str(r.access_token),
  refreshToken: str(r.refresh_token),
  expiresAt: date(r.expires_at),
  scope: str(r.scope),
  createdAt: r.created_at as Date,
});

export const mapSession = (r: Row): Session => ({
  id: r.id as string,
  userId: r.user_id as string,
  tenantId: r.tenant_id as string,
  tokenHash: r.token_hash as string,
  amr: strs(r.amr) as AuthMethod[],
  expiresAt: r.expires_at as Date,
  lastUsedAt: r.last_used_at as Date,
  ip: str(r.ip),
  userAgent: str(r.user_agent),
  createdAt: r.created_at as Date,
});

export const mapRefresh = (r: Row): RefreshToken => ({
  id: r.id as string,
  userId: r.user_id as string,
  tenantId: r.tenant_id as string,
  clientId: str(r.client_id),
  scope: str(r.scope),
  amr: strs(r.amr) as AuthMethod[],
  authTime: date(r.auth_time),
  familyCreatedAt: date(r.family_created_at),
  sessionId: str(r.session_id),
  familyId: r.family_id as string,
  tokenHash: r.token_hash as string,
  parentId: str(r.parent_id),
  expiresAt: r.expires_at as Date,
  usedAt: date(r.used_at),
  revokedAt: date(r.revoked_at),
  createdAt: r.created_at as Date,
});

export const mapVerification = (r: Row): VerificationToken => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  identifier: r.identifier as string,
  type: r.type as VerificationTokenType,
  tokenHash: r.token_hash as string,
  data: r.data == null ? null : (r.data as VerificationToken["data"]),
  expiresAt: r.expires_at as Date,
  createdAt: r.created_at as Date,
});

export const mapRole = (r: Row): Role => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  name: r.name as string,
  description: str(r.description),
  createdAt: r.created_at as Date,
});

export const mapMfaFactor = (r: Row): MfaFactor => ({
  id: r.id as string,
  userId: r.user_id as string,
  type: r.type as MfaFactor["type"],
  secret: r.secret as string,
  label: str(r.label),
  confirmedAt: date(r.confirmed_at),
  lastUsedStep: numOrNull(r.last_used_step),
  createdAt: r.created_at as Date,
});

export const mapRecoveryCode = (r: Row): RecoveryCode => ({
  id: r.id as string,
  userId: r.user_id as string,
  codeHash: r.code_hash as string,
  usedAt: date(r.used_at),
  createdAt: r.created_at as Date,
});

export const mapPasskey = (r: Row): Passkey => ({
  id: r.id as string,
  userId: r.user_id as string,
  tenantId: r.tenant_id as string,
  publicKey: r.public_key as string,
  counter: num(r.counter),
  transports: strs(r.transports),
  deviceType: r.device_type as Passkey["deviceType"],
  backedUp: r.backed_up as boolean,
  name: str(r.name),
  createdAt: r.created_at as Date,
  lastUsedAt: date(r.last_used_at),
});

export const mapClient = (r: Row): OAuthClient => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  name: r.name as string,
  secretHash: str(r.secret_hash),
  redirectUris: strs(r.redirect_uris),
  postLogoutRedirectUris: strs(r.post_logout_redirect_uris),
  grantTypes: strs(r.grant_types) as GrantType[],
  scopes: strs(r.scopes),
  tokenEndpointAuthMethod: r.token_endpoint_auth_method as ClientAuthMethod,
  firstParty: r.first_party as boolean,
  metadata: (r.metadata ?? {}) as OAuthClient["metadata"],
  createdAt: r.created_at as Date,
  updatedAt: r.updated_at as Date,
});

export const mapAuthCode = (r: Row): AuthorizationCode => ({
  codeHash: r.code_hash as string,
  clientId: r.client_id as string,
  userId: r.user_id as string,
  tenantId: r.tenant_id as string,
  redirectUri: r.redirect_uri as string,
  scope: r.scope as string,
  codeChallenge: r.code_challenge as string,
  codeChallengeMethod: r.code_challenge_method as "S256",
  nonce: str(r.nonce),
  authTime: r.auth_time as Date,
  amr: strs(r.amr) as AuthMethod[],
  expiresAt: r.expires_at as Date,
  sessionId: str(r.session_id),
  usedAt: date(r.used_at),
  familyId: str(r.family_id),
  createdAt: r.created_at as Date,
});

export const mapConsent = (r: Row): Consent => ({
  userId: r.user_id as string,
  clientId: r.client_id as string,
  scopes: strs(r.scopes),
  createdAt: r.created_at as Date,
  updatedAt: r.updated_at as Date,
});

export const mapApiKey = (r: Row): ApiKey => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  userId: str(r.user_id),
  name: r.name as string,
  publicId: r.public_id as string,
  secretHash: r.secret_hash as string,
  scopes: strs(r.scopes),
  expiresAt: date(r.expires_at),
  lastUsedAt: date(r.last_used_at),
  revokedAt: date(r.revoked_at),
  createdAt: r.created_at as Date,
});

export const mapInvitation = (r: Row): Invitation => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  email: r.email as string,
  roles: strs(r.roles),
  invitedBy: str(r.invited_by),
  tokenHash: r.token_hash as string,
  expiresAt: r.expires_at as Date,
  acceptedAt: date(r.accepted_at),
  acceptedUserId: str(r.accepted_user_id),
  revokedAt: date(r.revoked_at),
  createdAt: r.created_at as Date,
});

export const mapSsoConnection = (r: Row): SsoConnection => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  type: r.type as SsoConnection["type"],
  name: r.name as string,
  issuer: r.issuer as string,
  clientId: r.client_id as string,
  clientSecret: str(r.client_secret),
  scopes: strs(r.scopes),
  tokenEndpointAuthMethod: r.token_endpoint_auth_method as SsoConnection["tokenEndpointAuthMethod"],
  enabled: r.enabled as boolean,
  createdAt: r.created_at as Date,
  updatedAt: r.updated_at as Date,
});

export const mapTenantDomain = (r: Row): TenantDomain => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  domain: r.domain as string,
  verificationToken: r.verification_token as string,
  verifiedAt: date(r.verified_at),
  createdAt: r.created_at as Date,
});
