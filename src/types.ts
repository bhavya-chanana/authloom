/** Core data types shared by the core services and every database adapter. */

export type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

/** How a user authenticated (subset of RFC 8176 values). */
export type AuthMethod = "pwd" | "otp" | "hwk" | "email" | "oauth" | "sso";

/** Who may create an account in a tenant. Invitations are always allowed. */
export type SignUpPolicy = "open" | "invite-only" | "domain";

/** Per-tenant B2B settings. A tenant that never set any behaves as `open` with everything else off. */
export interface TenantSettings {
  signUpPolicy: SignUpPolicy;
  /** Lowercase hostnames. With the `domain` policy, emails at these domains (or at a domain verified to the tenant) may sign up. */
  allowedDomains: string[];
  /**
   * Require SSO for the tenant's verified domains. Enforced only while the tenant has at least one enabled SSO
   * connection: then users whose email is at a verified domain of the tenant cannot use a password or a magic link.
   */
  enforceSso: boolean;
  /** Give users at a verified domain of the tenant these roles when their email gets verified. */
  autoJoin: { enabled: boolean; roles: string[] };
}

/** An isolated pool of users, roles and clients. Every other record belongs to one tenant. */
export interface Tenant {
  /** Slug-like id: /^[a-z0-9][a-z0-9_-]{0,62}$/. "default" always exists. */
  id: string;
  name: string;
  metadata: Record<string, Json>;
  settings: TenantSettings;
  createdAt: Date;
  updatedAt: Date;
}

export interface User {
  id: string;
  tenantId: string;
  /** Normalized (trimmed, lowercased) email. Unique per tenant. */
  email: string;
  emailVerifiedAt: Date | null;
  /** argon2id PHC string; null for OAuth/passkey/magic-link-only users. Never returned from public APIs (see PublicUser). */
  passwordHash: string | null;
  name: string | null;
  image: string | null;
  metadata: Record<string, Json>;
  /** True once a confirmed MFA factor exists. */
  mfaEnabled: boolean;
  /** Password sign-in attempts counted since the last success or reset (reserved before the password is checked). */
  failedSignIns: number;
  /** Set when password sign-in is locked (signIn.onMaxAttempts); null otherwise. */
  signInLockedAt: Date | null;
  disabledAt: Date | null;
  /** Id of the user in an external directory (SCIM). Unique per tenant when not null. */
  externalId: string | null;
  createdAt: Date;
  updatedAt: Date;
}

/** User shape returned by public core APIs: never includes the password hash. */
export type PublicUser = Omit<User, "passwordHash">;

export interface Account {
  id: string;
  userId: string;
  tenantId: string;
  /** e.g. "google", "github". */
  provider: string;
  providerAccountId: string;
  /** Only stored when OAuthOptions.storeTokens is on. Stored encrypted (AES-256-GCM, versioned ciphertext keyed from config.secret); read them back with oauth.getAccountTokens(). */
  accessToken: string | null;
  refreshToken: string | null;
  expiresAt: Date | null;
  scope: string | null;
  createdAt: Date;
}

export interface Session {
  id: string;
  userId: string;
  tenantId: string;
  /** SHA-256 hex (SHA-384 with `cnsa2`) of the opaque session token. The raw token is never stored. */
  tokenHash: string;
  /** How the user authenticated for this session, e.g. ["pwd", "otp"]. */
  amr: AuthMethod[];
  expiresAt: Date;
  lastUsedAt: Date;
  ip: string | null;
  userAgent: string | null;
  createdAt: Date;
}

export interface RefreshToken {
  id: string;
  userId: string;
  tenantId: string;
  /** OAuth client the token was issued to (phase 4); null for first-party token mode. */
  clientId: string | null;
  /** Space-separated granted scopes for client tokens; null for first-party. */
  scope: string | null;
  /** How the user authenticated when the family started; carried into rotated tokens. */
  amr: AuthMethod[];
  /** When the user originally authenticated (session start); carried into rotated tokens. Null when unknown. */
  authTime: Date | null;
  /** When the family's first token was issued; carried into rotated tokens. Null on rows written before 0.9. */
  familyCreatedAt: Date | null;
  /**
   * The session the family was minted from: http `/token`, or an OAuth client's sign-in under the provider option
   * `revokeOnSignOut`. Signing that session out revokes the family.
   */
  sessionId: string | null;
  /** All tokens produced by rotating one original token share a family. */
  familyId: string;
  /** SHA-256 hex (SHA-384 with `cnsa2`) of the raw refresh token. */
  tokenHash: string;
  parentId: string | null;
  expiresAt: Date;
  usedAt: Date | null;
  revokedAt: Date | null;
  createdAt: Date;
}

export type VerificationTokenType =
  | "email_verification"
  | "password_reset"
  | "magic_link"
  | "mfa_pending"
  | "webauthn_challenge"
  /** A short-lived claim on one version of a SCIM resource while an If-Match write runs. */
  | "scim_version";

export interface VerificationToken {
  id: string;
  tenantId: string;
  /** Usually a user id. For magic-link sign-up of a new email: the normalized email. For anonymous WebAuthn challenges: "anonymous". */
  identifier: string;
  type: VerificationTokenType;
  /** SHA-256 hex (SHA-384 with `cnsa2`) of the raw token. */
  tokenHash: string;
  /** Extra state the flow needs (e.g. WebAuthn challenge, pending amr). */
  data: Record<string, Json> | null;
  expiresAt: Date;
  createdAt: Date;
}

export interface Role {
  id: string;
  tenantId: string;
  /** Unique per tenant. */
  name: string;
  description: string | null;
  createdAt: Date;
}

export interface UserRole {
  userId: string;
  roleId: string;
  /** Optional finer scope inside the tenant (e.g. a workspace id). null means tenant-wide. */
  scope: string | null;
  createdAt: Date;
}

export interface MfaFactor {
  id: string;
  userId: string;
  type: "totp";
  /** Encrypted TOTP secret (AES-256-GCM, produced by core). Adapters store it opaquely. */
  secret: string;
  label: string | null;
  /** null until the user proves possession with a first valid code. */
  confirmedAt: Date | null;
  /** Last accepted TOTP time step, to reject replays. */
  lastUsedStep: number | null;
  createdAt: Date;
}

export interface RecoveryCode {
  id: string;
  userId: string;
  /** SHA-256 hex (SHA-384 with `cnsa2`) of the normalized code. */
  codeHash: string;
  usedAt: Date | null;
  createdAt: Date;
}

export interface Passkey {
  /** WebAuthn credential id, base64url. Globally unique. */
  id: string;
  userId: string;
  tenantId: string;
  /** COSE public key, base64url. */
  publicKey: string;
  counter: number;
  transports: string[];
  deviceType: "singleDevice" | "multiDevice";
  backedUp: boolean;
  name: string | null;
  createdAt: Date;
  lastUsedAt: Date | null;
}

export type ClientAuthMethod = "client_secret_basic" | "client_secret_post" | "none";
export type GrantType = "authorization_code" | "refresh_token" | "client_credentials";

/** An application that signs users in through Authloom (phase 4). */
export interface OAuthClient {
  /** The public client_id. */
  id: string;
  tenantId: string;
  name: string;
  /** SHA-256 hex (SHA-384 with `cnsa2`) of the client secret; null for public clients. */
  secretHash: string | null;
  redirectUris: string[];
  postLogoutRedirectUris: string[];
  grantTypes: GrantType[];
  /** Scopes the client may request. */
  scopes: string[];
  tokenEndpointAuthMethod: ClientAuthMethod;
  /** First-party clients skip the consent screen. */
  firstParty: boolean;
  metadata: Record<string, Json>;
  createdAt: Date;
  updatedAt: Date;
}

export interface AuthorizationCode {
  /** SHA-256 hex (SHA-384 with `cnsa2`) of the code. */
  codeHash: string;
  clientId: string;
  userId: string;
  tenantId: string;
  redirectUri: string;
  scope: string;
  codeChallenge: string;
  codeChallengeMethod: "S256";
  nonce: string | null;
  authTime: Date;
  amr: AuthMethod[];
  /** The session that authorized the code. Null when the caller of `authorize` gave none, and on rows written before 0.9. */
  sessionId: string | null;
  expiresAt: Date;
  /** Set once exchanged. A second exchange attempt is reuse. */
  usedAt: Date | null;
  /** Refresh-token family issued from this code, so reuse can revoke it. */
  familyId: string | null;
  createdAt: Date;
}

export interface Consent {
  userId: string;
  clientId: string;
  scopes: string[];
  createdAt: Date;
  updatedAt: Date;
}

/** A machine-to-machine credential (`alk_<publicId>_<secret>`). Owned by a user or, with userId null, by nobody (service key). */
export interface ApiKey {
  id: string;
  tenantId: string;
  userId: string | null;
  name: string;
  /** 12 random base62 chars, globally unique. Part of the key string; safe to log and display. */
  publicId: string;
  /** SHA-256 hex (SHA-384 with `cnsa2`) of the secret part. The secret itself is never stored. */
  secretHash: string;
  scopes: string[];
  expiresAt: Date | null;
  lastUsedAt: Date | null;
  revokedAt: Date | null;
  createdAt: Date;
}

/** ApiKey shape returned by public core APIs: never includes the secret hash. */
export type PublicApiKey = Omit<ApiKey, "secretHash">;

export type InvitationStatus = "pending" | "accepted" | "revoked" | "expired";

/** An invitation to join a tenant, redeemed with a single-use emailed token. */
export interface Invitation {
  id: string;
  tenantId: string;
  /** Normalized (trimmed, lowercased) invitee email. */
  email: string;
  /** Role names to assign on acceptance. */
  roles: string[];
  /** The user who sent it. Null for system invitations or once that user is deleted. */
  invitedBy: string | null;
  /** SHA-256 hex (SHA-384 with `cnsa2`) of the raw token. The token itself is never stored. */
  tokenHash: string;
  expiresAt: Date;
  acceptedAt: Date | null;
  /** The user created or updated by acceptance. Null until accepted, and after that user is deleted. */
  acceptedUserId: string | null;
  revokedAt: Date | null;
  createdAt: Date;
}

/** Invitation shape returned by public core APIs: never includes the token hash. */
export type PublicInvitation = Omit<Invitation, "tokenHash"> & { status: InvitationStatus };

/** A domain a tenant claims. Proven by a DNS TXT record; only verified claims are unique across the deployment. */
export interface TenantDomain {
  id: string;
  tenantId: string;
  /** Lowercase ASCII hostname. */
  domain: string;
  /** Random value the TXT record must carry. Not a secret. */
  verificationToken: string;
  /** null while the claim is pending. */
  verifiedAt: Date | null;
  createdAt: Date;
}

/** An enterprise identity provider a tenant signs its users in with. Only OIDC exists; SAML is planned with the same shape. */
export interface SsoConnection {
  id: string;
  tenantId: string;
  type: "oidc";
  /** Shown to admins and login pages. */
  name: string;
  /** The OIDC issuer URL. Immutable: subject ids are only unique per issuer. */
  issuer: string;
  clientId: string;
  /** Encrypted at rest (secret box purpose "sso-client", bound to the connection id). Adapters store it opaquely. Null for a public (PKCE only) client. */
  clientSecret: string | null;
  /** Always contains "openid". */
  scopes: string[];
  /** How the client secret is sent to the token endpoint. Ignored when there is no secret (public client). */
  tokenEndpointAuthMethod: SsoTokenEndpointAuthMethod;
  enabled: boolean;
  createdAt: Date;
  updatedAt: Date;
}

export type SsoTokenEndpointAuthMethod = "client_secret_basic" | "client_secret_post";

/** SsoConnection shape returned by public core APIs: never includes the client secret, only whether there is one. */
export type PublicSsoConnection = Omit<SsoConnection, "clientSecret"> & { hasClientSecret: boolean };

/** Request metadata passed from framework adapters into core. */
export interface RequestContext {
  ip?: string | null;
  userAgent?: string | null;
  /** CAPTCHA response token from the client; checked by hooks.verifyCaptcha when sign-in requires it. */
  captchaToken?: string | null;
}
