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
  UserRole,
  VerificationToken,
  VerificationTokenType,
} from "../../types.js";

/** Stored document shape: string `_id` (record id), everything else opaque. */
export interface Doc {
  _id: string;
  [key: string]: unknown;
}
/** Row read from a collection. */
export type Row = Record<string, unknown>;

/** Unique index name → camelCase conflict field (see adapter.ts). */
export const INDEX_FIELDS: Record<string, string> = {
  _id_: "id",
  uq_users_tenant_email: "email",
  uq_accounts_provider: "providerAccountId",
  uq_sessions_token_hash: "tokenHash",
  uq_refresh_tokens_token_hash: "tokenHash",
  uq_verification_tokens_token_hash: "tokenHash",
  uq_roles_tenant_name: "name",
  uq_recovery_codes_user_code: "codeHash",
  uq_api_keys_public_id: "publicId",
  uq_users_tenant_external_id: "externalId",
  uq_invitations_token_hash: "tokenHash",
  uq_invitations_open_email: "email",
  uq_tenant_domains_tenant_domain: "domain",
  uq_tenant_domains_verified_domain: "domain",
};

/** Field priority when deriving the conflict field from a key pattern. */
const KEY_FIELDS = ["email", "providerAccountId", "tokenHash", "name", "codeHash", "publicId", "externalId", "domain"];

export const isDuplicateKey = (err: unknown): boolean => (err as { code?: number } | null)?.code === 11000;

/**
 * Maps a duplicate-key error (code 11000) to AdapterConflictError; rethrows everything else.
 * `idField` is what a duplicate `_id` means for the collection ("id", or "codeHash" for authorization codes).
 */
export function rethrow(err: unknown, idField = "id"): never {
  if (!isDuplicateKey(err)) throw err;
  const e = err as {
    keyPattern?: Record<string, unknown>;
    message?: string;
    writeErrors?: Array<{ err?: { keyPattern?: Record<string, unknown>; errmsg?: string } }>;
  };
  const pattern = e.keyPattern ?? e.writeErrors?.[0]?.err?.keyPattern;
  const message = e.message ?? e.writeErrors?.[0]?.err?.errmsg ?? "";
  let field: string | undefined;
  if (pattern) {
    const keys = Object.keys(pattern);
    field = keys.includes("_id") ? idField : KEY_FIELDS.find((k) => keys.includes(k));
  }
  if (!field) {
    const name = /index: (\S+)/.exec(message)?.[1];
    if (name === "_id_") field = idField;
    else if (name) field = INDEX_FIELDS[name];
  }
  throw new AdapterConflictError(`Unique constraint violated${field ? ` (${field})` : ""}`, field);
}

// ── value helpers: Dates are copied, missing → null, arrays/objects are fresh copies.
const date = (v: unknown): Date | null => (v == null ? null : new Date(v as Date));
const reqDate = (v: unknown): Date => new Date(v as Date);
const str = (v: unknown): string | null => (v == null ? null : (v as string));
const strs = (v: unknown): string[] => (v == null ? [] : [...(v as string[])]);
const obj = <T>(v: unknown): T => structuredClone((v ?? {}) as T);
const dateOrNull = (v: Date | null | undefined): Date | null => (v == null ? null : new Date(v));
/** Value for storage: structured clone so later caller mutation can't leak in; undefined → null. */
export const copy = <T>(v: T): T | null => (v === undefined ? null : v instanceof Date ? (new Date(v) as T) : structuredClone(v));

// ── record → document
export const tenantDoc = (t: Tenant): Doc => ({
  _id: t.id,
  name: t.name,
  metadata: obj(t.metadata),
  settings: obj(resolveTenantSettings(t.settings)),
  createdAt: reqDate(t.createdAt),
  updatedAt: reqDate(t.updatedAt),
});
export const userDoc = (u: User): Doc => ({
  _id: u.id,
  tenantId: u.tenantId,
  email: u.email,
  emailVerifiedAt: dateOrNull(u.emailVerifiedAt),
  passwordHash: u.passwordHash ?? null,
  name: u.name ?? null,
  image: u.image ?? null,
  metadata: obj(u.metadata),
  mfaEnabled: u.mfaEnabled,
  failedSignIns: u.failedSignIns ?? 0,
  signInLockedAt: dateOrNull(u.signInLockedAt),
  disabledAt: dateOrNull(u.disabledAt),
  // null (not absent) when unset; the unique index only covers string values.
  externalId: u.externalId ?? null,
  createdAt: reqDate(u.createdAt),
  updatedAt: reqDate(u.updatedAt),
});
export const accountDoc = (a: Account): Doc => ({
  _id: a.id,
  userId: a.userId,
  tenantId: a.tenantId,
  provider: a.provider,
  providerAccountId: a.providerAccountId,
  accessToken: a.accessToken ?? null,
  refreshToken: a.refreshToken ?? null,
  expiresAt: dateOrNull(a.expiresAt),
  scope: a.scope ?? null,
  createdAt: reqDate(a.createdAt),
});
export const sessionDoc = (s: Session): Doc => ({
  _id: s.id,
  userId: s.userId,
  tenantId: s.tenantId,
  tokenHash: s.tokenHash,
  amr: [...s.amr],
  expiresAt: reqDate(s.expiresAt),
  lastUsedAt: reqDate(s.lastUsedAt),
  ip: s.ip ?? null,
  userAgent: s.userAgent ?? null,
  createdAt: reqDate(s.createdAt),
});
export const refreshDoc = (t: RefreshToken): Doc => ({
  _id: t.id,
  userId: t.userId,
  tenantId: t.tenantId,
  clientId: t.clientId ?? null,
  scope: t.scope ?? null,
  amr: [...t.amr],
  authTime: dateOrNull(t.authTime),
  familyCreatedAt: dateOrNull(t.familyCreatedAt),
  sessionId: t.sessionId ?? null,
  familyId: t.familyId,
  tokenHash: t.tokenHash,
  parentId: t.parentId ?? null,
  expiresAt: reqDate(t.expiresAt),
  usedAt: dateOrNull(t.usedAt),
  revokedAt: dateOrNull(t.revokedAt),
  createdAt: reqDate(t.createdAt),
});
export const verificationDoc = (t: VerificationToken): Doc => ({
  _id: t.id,
  tenantId: t.tenantId,
  identifier: t.identifier,
  type: t.type,
  tokenHash: t.tokenHash,
  data: t.data == null ? null : structuredClone(t.data),
  expiresAt: reqDate(t.expiresAt),
  createdAt: reqDate(t.createdAt),
});
export const roleDoc = (r: Role): Doc => ({
  _id: r.id,
  tenantId: r.tenantId,
  name: r.name,
  description: r.description ?? null,
  createdAt: reqDate(r.createdAt),
});
export const userRoleDoc = (a: UserRole): Row => ({
  userId: a.userId,
  roleId: a.roleId,
  scope: a.scope ?? null,
  createdAt: reqDate(a.createdAt),
});
export const mfaDoc = (f: MfaFactor): Doc => ({
  _id: f.id,
  userId: f.userId,
  type: f.type,
  secret: f.secret,
  label: f.label ?? null,
  confirmedAt: dateOrNull(f.confirmedAt),
  lastUsedStep: f.lastUsedStep ?? null,
  createdAt: reqDate(f.createdAt),
});
export const recoveryDoc = (userId: string, c: RecoveryCode): Doc => ({
  _id: c.id,
  userId,
  codeHash: c.codeHash,
  usedAt: dateOrNull(c.usedAt),
  createdAt: reqDate(c.createdAt),
});
export const passkeyDoc = (p: Passkey): Doc => ({
  _id: p.id,
  userId: p.userId,
  tenantId: p.tenantId,
  publicKey: p.publicKey,
  counter: p.counter,
  transports: [...p.transports],
  deviceType: p.deviceType,
  backedUp: p.backedUp,
  name: p.name ?? null,
  createdAt: reqDate(p.createdAt),
  lastUsedAt: dateOrNull(p.lastUsedAt),
});
export const clientDoc = (c: OAuthClient): Doc => ({
  _id: c.id,
  tenantId: c.tenantId,
  name: c.name,
  secretHash: c.secretHash ?? null,
  redirectUris: [...c.redirectUris],
  postLogoutRedirectUris: [...c.postLogoutRedirectUris],
  grantTypes: [...c.grantTypes],
  scopes: [...c.scopes],
  tokenEndpointAuthMethod: c.tokenEndpointAuthMethod,
  firstParty: c.firstParty,
  metadata: obj(c.metadata),
  createdAt: reqDate(c.createdAt),
  updatedAt: reqDate(c.updatedAt),
});
export const authCodeDoc = (c: AuthorizationCode): Doc => ({
  _id: c.codeHash,
  clientId: c.clientId,
  userId: c.userId,
  tenantId: c.tenantId,
  redirectUri: c.redirectUri,
  scope: c.scope,
  codeChallenge: c.codeChallenge,
  codeChallengeMethod: c.codeChallengeMethod,
  nonce: c.nonce ?? null,
  authTime: reqDate(c.authTime),
  amr: [...c.amr],
  sessionId: c.sessionId ?? null,
  expiresAt: reqDate(c.expiresAt),
  usedAt: dateOrNull(c.usedAt),
  familyId: c.familyId ?? null,
  createdAt: reqDate(c.createdAt),
});

// ── document → record
export const mapTenant = (d: Row): Tenant => ({
  id: d._id as string,
  name: d.name as string,
  metadata: obj(d.metadata),
  // A missing field (a tenant created before settings existed) reads as the defaults.
  settings: resolveTenantSettings(d.settings),
  createdAt: reqDate(d.createdAt),
  updatedAt: reqDate(d.updatedAt),
});
export const mapUser = (d: Row): User => ({
  id: d._id as string,
  tenantId: d.tenantId as string,
  email: d.email as string,
  emailVerifiedAt: date(d.emailVerifiedAt),
  passwordHash: str(d.passwordHash),
  name: str(d.name),
  image: str(d.image),
  metadata: obj(d.metadata),
  mfaEnabled: d.mfaEnabled as boolean,
  failedSignIns: Number(d.failedSignIns ?? 0),
  signInLockedAt: date(d.signInLockedAt),
  disabledAt: date(d.disabledAt),
  externalId: str(d.externalId),
  createdAt: reqDate(d.createdAt),
  updatedAt: reqDate(d.updatedAt),
});
export const mapAccount = (d: Row): Account => ({
  id: d._id as string,
  userId: d.userId as string,
  tenantId: d.tenantId as string,
  provider: d.provider as string,
  providerAccountId: d.providerAccountId as string,
  accessToken: str(d.accessToken),
  refreshToken: str(d.refreshToken),
  expiresAt: date(d.expiresAt),
  scope: str(d.scope),
  createdAt: reqDate(d.createdAt),
});
export const mapSession = (d: Row): Session => ({
  id: d._id as string,
  userId: d.userId as string,
  tenantId: d.tenantId as string,
  tokenHash: d.tokenHash as string,
  amr: strs(d.amr) as AuthMethod[],
  expiresAt: reqDate(d.expiresAt),
  lastUsedAt: reqDate(d.lastUsedAt),
  ip: str(d.ip),
  userAgent: str(d.userAgent),
  createdAt: reqDate(d.createdAt),
});
export const mapRefresh = (d: Row): RefreshToken => ({
  id: d._id as string,
  userId: d.userId as string,
  tenantId: d.tenantId as string,
  clientId: str(d.clientId),
  scope: str(d.scope),
  amr: strs(d.amr) as AuthMethod[],
  authTime: date(d.authTime),
  familyCreatedAt: date(d.familyCreatedAt),
  sessionId: str(d.sessionId),
  familyId: d.familyId as string,
  tokenHash: d.tokenHash as string,
  parentId: str(d.parentId),
  expiresAt: reqDate(d.expiresAt),
  usedAt: date(d.usedAt),
  revokedAt: date(d.revokedAt),
  createdAt: reqDate(d.createdAt),
});
export const mapVerification = (d: Row): VerificationToken => ({
  id: d._id as string,
  tenantId: d.tenantId as string,
  identifier: d.identifier as string,
  type: d.type as VerificationTokenType,
  tokenHash: d.tokenHash as string,
  data: d.data == null ? null : structuredClone(d.data as NonNullable<VerificationToken["data"]>),
  expiresAt: reqDate(d.expiresAt),
  createdAt: reqDate(d.createdAt),
});
export const mapRole = (d: Row): Role => ({
  id: d._id as string,
  tenantId: d.tenantId as string,
  name: d.name as string,
  description: str(d.description),
  createdAt: reqDate(d.createdAt),
});
export const mapUserRole = (d: Row): UserRole => ({
  userId: d.userId as string,
  roleId: d.roleId as string,
  scope: str(d.scope),
  createdAt: reqDate(d.createdAt),
});
export const mapMfaFactor = (d: Row): MfaFactor => ({
  id: d._id as string,
  userId: d.userId as string,
  type: d.type as MfaFactor["type"],
  secret: d.secret as string,
  label: str(d.label),
  confirmedAt: date(d.confirmedAt),
  lastUsedStep: d.lastUsedStep == null ? null : Number(d.lastUsedStep),
  createdAt: reqDate(d.createdAt),
});
export const mapRecoveryCode = (d: Row): RecoveryCode => ({
  id: d._id as string,
  userId: d.userId as string,
  codeHash: d.codeHash as string,
  usedAt: date(d.usedAt),
  createdAt: reqDate(d.createdAt),
});
export const mapPasskey = (d: Row): Passkey => ({
  id: d._id as string,
  userId: d.userId as string,
  tenantId: d.tenantId as string,
  publicKey: d.publicKey as string,
  counter: Number(d.counter),
  transports: strs(d.transports),
  deviceType: d.deviceType as Passkey["deviceType"],
  backedUp: d.backedUp as boolean,
  name: str(d.name),
  createdAt: reqDate(d.createdAt),
  lastUsedAt: date(d.lastUsedAt),
});
export const mapClient = (d: Row): OAuthClient => ({
  id: d._id as string,
  tenantId: d.tenantId as string,
  name: d.name as string,
  secretHash: str(d.secretHash),
  redirectUris: strs(d.redirectUris),
  postLogoutRedirectUris: strs(d.postLogoutRedirectUris),
  grantTypes: strs(d.grantTypes) as GrantType[],
  scopes: strs(d.scopes),
  tokenEndpointAuthMethod: d.tokenEndpointAuthMethod as ClientAuthMethod,
  firstParty: d.firstParty as boolean,
  metadata: obj(d.metadata),
  createdAt: reqDate(d.createdAt),
  updatedAt: reqDate(d.updatedAt),
});
export const mapAuthCode = (d: Row): AuthorizationCode => ({
  codeHash: d._id as string,
  clientId: d.clientId as string,
  userId: d.userId as string,
  tenantId: d.tenantId as string,
  redirectUri: d.redirectUri as string,
  scope: d.scope as string,
  codeChallenge: d.codeChallenge as string,
  codeChallengeMethod: d.codeChallengeMethod as "S256",
  nonce: str(d.nonce),
  authTime: reqDate(d.authTime),
  amr: strs(d.amr) as AuthMethod[],
  sessionId: str(d.sessionId),
  expiresAt: reqDate(d.expiresAt),
  usedAt: date(d.usedAt),
  familyId: str(d.familyId),
  createdAt: reqDate(d.createdAt),
});
export const mapConsent = (d: Row): Consent => ({
  userId: d.userId as string,
  clientId: d.clientId as string,
  scopes: strs(d.scopes),
  createdAt: reqDate(d.createdAt),
  updatedAt: reqDate(d.updatedAt),
});

export const apiKeyDoc = (k: ApiKey): Doc => ({
  _id: k.id,
  tenantId: k.tenantId,
  userId: k.userId ?? null,
  name: k.name,
  publicId: k.publicId,
  secretHash: k.secretHash,
  scopes: [...k.scopes],
  expiresAt: dateOrNull(k.expiresAt),
  lastUsedAt: dateOrNull(k.lastUsedAt),
  revokedAt: dateOrNull(k.revokedAt),
  createdAt: reqDate(k.createdAt),
});
export const mapApiKey = (d: Row): ApiKey => ({
  id: d._id as string,
  tenantId: d.tenantId as string,
  userId: str(d.userId),
  name: d.name as string,
  publicId: d.publicId as string,
  secretHash: d.secretHash as string,
  scopes: strs(d.scopes),
  expiresAt: date(d.expiresAt),
  lastUsedAt: date(d.lastUsedAt),
  revokedAt: date(d.revokedAt),
  createdAt: reqDate(d.createdAt),
});

export const invitationDoc = (i: Invitation): Doc => ({
  _id: i.id,
  tenantId: i.tenantId,
  email: i.email,
  roles: [...i.roles],
  invitedBy: i.invitedBy ?? null,
  tokenHash: i.tokenHash,
  expiresAt: reqDate(i.expiresAt),
  acceptedAt: dateOrNull(i.acceptedAt),
  acceptedUserId: i.acceptedUserId ?? null,
  revokedAt: dateOrNull(i.revokedAt),
  createdAt: reqDate(i.createdAt),
});
export const mapInvitation = (d: Row): Invitation => ({
  id: d._id as string,
  tenantId: d.tenantId as string,
  email: d.email as string,
  roles: strs(d.roles),
  invitedBy: str(d.invitedBy),
  tokenHash: d.tokenHash as string,
  expiresAt: reqDate(d.expiresAt),
  acceptedAt: date(d.acceptedAt),
  acceptedUserId: str(d.acceptedUserId),
  revokedAt: date(d.revokedAt),
  createdAt: reqDate(d.createdAt),
});

export const ssoConnectionDoc = (c: SsoConnection): Doc => ({
  _id: c.id,
  tenantId: c.tenantId,
  type: c.type,
  name: c.name,
  issuer: c.issuer,
  clientId: c.clientId,
  clientSecret: c.clientSecret ?? null,
  scopes: [...c.scopes],
  tokenEndpointAuthMethod: c.tokenEndpointAuthMethod,
  enabled: c.enabled,
  createdAt: reqDate(c.createdAt),
  updatedAt: reqDate(c.updatedAt),
});
export const mapSsoConnection = (d: Row): SsoConnection => ({
  id: d._id as string,
  tenantId: d.tenantId as string,
  type: d.type as SsoConnection["type"],
  name: d.name as string,
  issuer: d.issuer as string,
  clientId: d.clientId as string,
  clientSecret: str(d.clientSecret),
  scopes: strs(d.scopes),
  tokenEndpointAuthMethod: d.tokenEndpointAuthMethod === "client_secret_post" ? "client_secret_post" : "client_secret_basic",
  enabled: d.enabled === true,
  createdAt: reqDate(d.createdAt),
  updatedAt: reqDate(d.updatedAt),
});

export const tenantDomainDoc = (t: TenantDomain): Doc => ({
  _id: t.id,
  tenantId: t.tenantId,
  domain: t.domain,
  verificationToken: t.verificationToken,
  verifiedAt: dateOrNull(t.verifiedAt),
  createdAt: reqDate(t.createdAt),
});
export const mapTenantDomain = (d: Row): TenantDomain => ({
  id: d._id as string,
  tenantId: d.tenantId as string,
  domain: d.domain as string,
  verificationToken: d.verificationToken as string,
  verifiedAt: date(d.verifiedAt),
  createdAt: reqDate(d.createdAt),
});
