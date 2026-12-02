import type { DatabaseAdapter } from "./adapter.js";
import type { PublicUser, RequestContext, Session } from "./types.js";

/** Pluggable rate limiter. Return allowed=false to reject with RATE_LIMITED. */
export interface RateLimiter {
  consume(key: string, opts: { limit: number; windowSeconds: number }): Promise<{ allowed: boolean; retryAfterSeconds: number }>;
}

export type RateLimitAction = "signIn" | "signUp" | "passwordReset" | "emailVerification";

export type KeywardEvent =
  | { type: "user.signed_up"; userId: string; ctx: RequestContext }
  | { type: "user.signed_in"; userId: string; method: "password" | "oauth"; ctx: RequestContext }
  | { type: "user.sign_in_failed"; email: string; reason: string; ctx: RequestContext }
  | { type: "user.signed_out"; userId: string; everywhere: boolean }
  | { type: "user.email_verified"; userId: string }
  | { type: "user.password_reset_requested"; userId: string }
  | { type: "user.password_changed"; userId: string; via: "reset" | "change" }
  | { type: "token.reuse_detected"; userId: string; familyId: string }
  | { type: "rate_limited"; action: RateLimitAction; key: string };

export interface JwtConfig {
  /** Token issuer (`iss`). */
  issuer: string;
  /** Default audience (`aud`). */
  audience: string | string[];
  /** ES256 (default) | EdDSA | RS256 | HS256. */
  alg?: "ES256" | "EdDSA" | "RS256" | "HS256";
  /** PKCS#8 PEM private key for asymmetric algs. */
  privateKeyPem?: string;
  /** Shared secret (>= 32 bytes) for HS256. */
  secret?: string;
  /** Key id placed in the JWT header and JWKS. Defaults to a hash of the public key. */
  kid?: string;
  /** Access token lifetime in seconds. Default 900 (15 min). */
  accessTokenTtlSeconds?: number;
  /** Allowed clock skew when verifying, seconds. Default 30. */
  clockToleranceSeconds?: number;
}

export interface KeywardConfig {
  adapter: DatabaseAdapter;
  /** Required for token mode (issueTokens/refresh/verifyAccessToken). Optional for session-only apps. */
  jwt?: JwtConfig;
  session?: {
    /** Default 30 days. */
    ttlSeconds?: number;
    /** Extend expiry when the session is older than this since last extension. Default 1 day. */
    updateAgeSeconds?: number;
  };
  refreshToken?: {
    /** Default 30 days. */
    ttlSeconds?: number;
  };
  password?: {
    /** Default 8. */
    minLength?: number;
    /** Default 256. */
    maxLength?: number;
    /** Extra check (e.g. breached-password lookup). Return an error message to reject. */
    validate?: (password: string) => Promise<string | null | undefined> | string | null | undefined;
  };
  emailVerification?: {
    /** Default 24h. */
    tokenTtlSeconds?: number;
    /** Reject sign-in until verified. Default false. */
    requireVerifiedEmail?: boolean;
    /** Send a verification email automatically on sign-up. Default true when the hook exists. */
    sendOnSignUp?: boolean;
  };
  passwordReset?: {
    /** Default 1h. */
    tokenTtlSeconds?: number;
  };
  rateLimit?: {
    /** Default: in-memory limiter. Pass false to disable. */
    limiter?: RateLimiter | false;
    /** Per-action limits. Defaults: signIn 10/15min, signUp 5/hour, passwordReset 5/hour, emailVerification 5/hour. */
    limits?: Partial<Record<RateLimitAction, { limit: number; windowSeconds: number }>>;
  };
  hooks?: {
    sendVerificationEmail?: (args: { user: PublicUser; token: string }) => Promise<void> | void;
    sendPasswordResetEmail?: (args: { user: PublicUser; token: string }) => Promise<void> | void;
    onEvent?: (event: KeywardEvent) => Promise<void> | void;
  };
  /** Injectable clock for tests. */
  now?: () => Date;
}

export interface SessionResult {
  user: PublicUser;
  session: Session;
  /** Raw opaque session token to hand to the client (cookie). Only returned on creation. */
  sessionToken: string;
}

export interface TokenPair {
  accessToken: string;
  /** Seconds until the access token expires. */
  expiresIn: number;
  refreshToken: string;
  refreshTokenExpiresAt: Date;
  tokenType: "Bearer";
}

export interface AccessTokenClaims {
  sub: string;
  iss: string;
  aud: string | string[];
  exp: number;
  iat: number;
  jti: string;
  [claim: string]: unknown;
}

export interface Rbac {
  createRole(name: string, opts?: { description?: string; permissions?: string[] }): Promise<import("./types.js").Role>;
  deleteRole(name: string): Promise<void>;
  listRoles(): Promise<import("./types.js").Role[]>;
  grant(roleName: string, ...permissions: string[]): Promise<void>;
  revoke(roleName: string, ...permissions: string[]): Promise<void>;
  assignRole(userId: string, roleName: string, opts?: { tenantId?: string | null }): Promise<void>;
  removeRole(userId: string, roleName: string, opts?: { tenantId?: string | null }): Promise<void>;
  getUserRoles(userId: string, opts?: { tenantId?: string | null }): Promise<string[]>;
  getUserPermissions(userId: string, opts?: { tenantId?: string | null }): Promise<string[]>;
  /**
   * Supports wildcards in granted permissions: "*" and "posts:*" (segments split on ":").
   * Without tenantId only global (tenant-less) role assignments count, so a role held in one
   * tenant never satisfies an un-scoped check. Pass tenantId to include that tenant's roles.
   */
  can(userId: string, permission: string, opts?: { tenantId?: string | null }): Promise<boolean>;
  /** Like can() but throws KeywardError("FORBIDDEN") when not allowed. */
  assert(userId: string, permission: string, opts?: { tenantId?: string | null }): Promise<void>;
}

export interface Keyward {
  readonly adapter: DatabaseAdapter;
  signUp(input: { email: string; password: string; name?: string }, ctx?: RequestContext): Promise<SessionResult>;
  signIn(input: { email: string; password: string }, ctx?: RequestContext): Promise<SessionResult>;
  /** Validates and (if due) extends the session. Returns null when invalid/expired/user disabled. */
  validateSession(sessionToken: string): Promise<{ user: PublicUser; session: Session } | null>;
  signOut(sessionToken: string): Promise<void>;
  signOutEverywhere(userId: string): Promise<void>;
  /** Create a session for a user already authenticated another way (e.g. OAuth). */
  createSession(userId: string, ctx?: RequestContext): Promise<SessionResult>;

  issueTokens(userId: string, extraClaims?: Record<string, unknown>): Promise<TokenPair>;
  /** Rotates the refresh token. Reuse of a used token revokes the family and throws TOKEN_REUSED. */
  refresh(refreshToken: string): Promise<TokenPair>;
  revokeRefreshToken(refreshToken: string): Promise<void>;
  verifyAccessToken(accessToken: string, opts?: { audience?: string | string[] }): Promise<AccessTokenClaims>;
  /** Public JWKS for asymmetric algs (empty keys array for HS256). */
  getJwks(): Promise<{ keys: Record<string, unknown>[] }>;

  requestEmailVerification(userId: string): Promise<void>;
  verifyEmail(token: string): Promise<PublicUser>;
  /** Always resolves (no user enumeration), even for unknown emails. */
  requestPasswordReset(email: string, ctx?: RequestContext): Promise<void>;
  /** Resets the password, revokes all sessions and refresh tokens. */
  resetPassword(token: string, newPassword: string): Promise<PublicUser>;
  /** Verifies the current password; revokes other sessions (keeps `keepSessionId` if given). */
  changePassword(userId: string, currentPassword: string, newPassword: string, opts?: { keepSessionId?: string }): Promise<void>;

  getUser(userId: string): Promise<PublicUser | null>;
  rbac: Rbac;
}
