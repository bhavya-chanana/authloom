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

/** Last column of a "UNIQUE constraint failed: t.a, t.b" message to the contract's camelCase field. */
const COLUMN_FIELDS: Record<string, string> = {
  id: "id",
  email: "email",
  provider_account_id: "providerAccountId",
  token_hash: "tokenHash",
  name: "name",
  code_hash: "codeHash",
  public_id: "publicId",
  external_id: "externalId",
  domain: "domain",
};

/** Maps a SQLite unique violation to AdapterConflictError; rethrows everything else unchanged. */
export function rethrow(err: unknown): never {
  const message = err instanceof Error ? err.message : "";
  const m = /UNIQUE constraint failed: (.+)$/.exec(message);
  if (m) {
    const cols = m[1]!.split(",").map((c) => c.trim().split(".").pop()!);
    const field = COLUMN_FIELDS[cols[cols.length - 1]!];
    throw new AdapterConflictError(`Unique constraint violated (${m[1]})`, field);
  }
  throw err;
}

// ── encoding (JS value to bound parameter)
export const ms = (d: Date | null): number | null => (d === null ? null : d.getTime());
export const jsonText = (v: unknown): string => JSON.stringify(v ?? {});
export const bit = (b: boolean): number => (b ? 1 : 0);

// ── decoding (row value to JS value)
const date = (v: unknown): Date | null => (v == null ? null : new Date(Number(v)));
const reqDate = (v: unknown): Date => new Date(Number(v));
const str = (v: unknown): string | null => (v == null ? null : (v as string));
const numOrNull = (v: unknown): number | null => (v == null ? null : Number(v));
const bool = (v: unknown): boolean => Number(v) === 1;
const parse = <T>(v: unknown, fallback: T): T => (v == null ? fallback : (JSON.parse(v as string) as T));

export const mapTenant = (r: Row): Tenant => ({
  id: r.id as string,
  name: r.name as string,
  metadata: parse(r.metadata, {}),
  settings: resolveTenantSettings(parse<unknown>(r.settings, null)),
  createdAt: reqDate(r.created_at),
  updatedAt: reqDate(r.updated_at),
});

export const mapUser = (r: Row): User => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  email: r.email as string,
  emailVerifiedAt: date(r.email_verified_at),
  passwordHash: str(r.password_hash),
  name: str(r.name),
  image: str(r.image),
  metadata: parse(r.metadata, {}),
  mfaEnabled: bool(r.mfa_enabled),
  failedSignIns: Number(r.failed_sign_ins ?? 0),
  signInLockedAt: date(r.sign_in_locked_at),
  disabledAt: date(r.disabled_at),
  externalId: str(r.external_id),
  createdAt: reqDate(r.created_at),
  updatedAt: reqDate(r.updated_at),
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
  createdAt: reqDate(r.created_at),
});

export const mapSession = (r: Row): Session => ({
  id: r.id as string,
  userId: r.user_id as string,
  tenantId: r.tenant_id as string,
  tokenHash: r.token_hash as string,
  amr: parse<AuthMethod[]>(r.amr, []),
  expiresAt: reqDate(r.expires_at),
  lastUsedAt: reqDate(r.last_used_at),
  ip: str(r.ip),
  userAgent: str(r.user_agent),
  createdAt: reqDate(r.created_at),
});

export const mapRefresh = (r: Row): RefreshToken => ({
  id: r.id as string,
  userId: r.user_id as string,
  tenantId: r.tenant_id as string,
  clientId: str(r.client_id),
  scope: str(r.scope),
  amr: parse<AuthMethod[]>(r.amr, []),
  authTime: date(r.auth_time),
  familyCreatedAt: date(r.family_created_at),
  sessionId: str(r.session_id),
  familyId: r.family_id as string,
  tokenHash: r.token_hash as string,
  parentId: str(r.parent_id),
  expiresAt: reqDate(r.expires_at),
  usedAt: date(r.used_at),
  revokedAt: date(r.revoked_at),
  createdAt: reqDate(r.created_at),
});

export const mapVerification = (r: Row): VerificationToken => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  identifier: r.identifier as string,
  type: r.type as VerificationTokenType,
  tokenHash: r.token_hash as string,
  data: parse(r.data, null),
  expiresAt: reqDate(r.expires_at),
  createdAt: reqDate(r.created_at),
});

export const mapRole = (r: Row): Role => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  name: r.name as string,
  description: str(r.description),
  createdAt: reqDate(r.created_at),
});

export const mapMfaFactor = (r: Row): MfaFactor => ({
  id: r.id as string,
  userId: r.user_id as string,
  type: r.type as "totp",
  secret: r.secret as string,
  label: str(r.label),
  confirmedAt: date(r.confirmed_at),
  lastUsedStep: numOrNull(r.last_used_step),
  createdAt: reqDate(r.created_at),
});

export const mapRecoveryCode = (r: Row): RecoveryCode => ({
  id: r.id as string,
  userId: r.user_id as string,
  codeHash: r.code_hash as string,
  usedAt: date(r.used_at),
  createdAt: reqDate(r.created_at),
});

export const mapPasskey = (r: Row): Passkey => ({
  id: r.id as string,
  userId: r.user_id as string,
  tenantId: r.tenant_id as string,
  publicKey: r.public_key as string,
  counter: Number(r.counter),
  transports: parse<string[]>(r.transports, []),
  deviceType: r.device_type as Passkey["deviceType"],
  backedUp: bool(r.backed_up),
  name: str(r.name),
  createdAt: reqDate(r.created_at),
  lastUsedAt: date(r.last_used_at),
});

export const mapClient = (r: Row): OAuthClient => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  name: r.name as string,
  secretHash: str(r.secret_hash),
  redirectUris: parse<string[]>(r.redirect_uris, []),
  postLogoutRedirectUris: parse<string[]>(r.post_logout_redirect_uris, []),
  grantTypes: parse<GrantType[]>(r.grant_types, []),
  scopes: parse<string[]>(r.scopes, []),
  tokenEndpointAuthMethod: r.token_endpoint_auth_method as ClientAuthMethod,
  firstParty: bool(r.first_party),
  metadata: parse(r.metadata, {}),
  createdAt: reqDate(r.created_at),
  updatedAt: reqDate(r.updated_at),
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
  authTime: reqDate(r.auth_time),
  amr: parse<AuthMethod[]>(r.amr, []),
  expiresAt: reqDate(r.expires_at),
  sessionId: str(r.session_id),
  usedAt: date(r.used_at),
  familyId: str(r.family_id),
  createdAt: reqDate(r.created_at),
});

export const mapConsent = (r: Row): Consent => ({
  userId: r.user_id as string,
  clientId: r.client_id as string,
  scopes: parse<string[]>(r.scopes, []),
  createdAt: reqDate(r.created_at),
  updatedAt: reqDate(r.updated_at),
});

export const mapApiKey = (r: Row): ApiKey => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  userId: str(r.user_id),
  name: r.name as string,
  publicId: r.public_id as string,
  secretHash: r.secret_hash as string,
  scopes: parse<string[]>(r.scopes, []),
  expiresAt: date(r.expires_at),
  lastUsedAt: date(r.last_used_at),
  revokedAt: date(r.revoked_at),
  createdAt: reqDate(r.created_at),
});

export const mapInvitation = (r: Row): Invitation => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  email: r.email as string,
  roles: parse<string[]>(r.roles, []),
  invitedBy: str(r.invited_by),
  tokenHash: r.token_hash as string,
  expiresAt: reqDate(r.expires_at),
  acceptedAt: date(r.accepted_at),
  acceptedUserId: str(r.accepted_user_id),
  revokedAt: date(r.revoked_at),
  createdAt: reqDate(r.created_at),
});

export const mapSsoConnection = (r: Row): SsoConnection => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  type: r.type as SsoConnection["type"],
  name: r.name as string,
  issuer: r.issuer as string,
  clientId: r.client_id as string,
  clientSecret: str(r.client_secret),
  scopes: parse<string[]>(r.scopes, []),
  tokenEndpointAuthMethod: r.token_endpoint_auth_method as SsoConnection["tokenEndpointAuthMethod"],
  enabled: bool(r.enabled),
  createdAt: reqDate(r.created_at),
  updatedAt: reqDate(r.updated_at),
});

export const mapTenantDomain = (r: Row): TenantDomain => ({
  id: r.id as string,
  tenantId: r.tenant_id as string,
  domain: r.domain as string,
  verificationToken: r.verification_token as string,
  verifiedAt: date(r.verified_at),
  createdAt: reqDate(r.created_at),
});
