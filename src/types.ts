/** Core data types shared by the core services and every database adapter. */

export type Json = string | number | boolean | null | Json[] | { [key: string]: Json };

export interface User {
  id: string;
  /** Normalized (trimmed, lowercased) email. Unique. */
  email: string;
  emailVerifiedAt: Date | null;
  /** argon2id PHC string; null for OAuth-only users. Never returned from public APIs (see PublicUser). */
  passwordHash: string | null;
  name: string | null;
  image: string | null;
  metadata: Record<string, Json>;
  disabledAt: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

/** User shape returned by public core APIs: never includes the password hash. */
export type PublicUser = Omit<User, "passwordHash">;

export interface Account {
  id: string;
  userId: string;
  /** e.g. "google", "github". */
  provider: string;
  providerAccountId: string;
  /** Only stored when OAuthOptions.storeTokens is on. Stored as-is today; encryption at rest is planned (SPEC P2.5). */
  accessToken: string | null;
  refreshToken: string | null;
  expiresAt: Date | null;
  scope: string | null;
  createdAt: Date;
}

export interface Session {
  id: string;
  userId: string;
  /** SHA-256 hex of the opaque session token. The raw token is never stored. */
  tokenHash: string;
  expiresAt: Date;
  lastUsedAt: Date;
  ip: string | null;
  userAgent: string | null;
  createdAt: Date;
}

export interface RefreshToken {
  id: string;
  userId: string;
  /** All tokens produced by rotating one original token share a family. */
  familyId: string;
  /** SHA-256 hex of the raw refresh token. */
  tokenHash: string;
  parentId: string | null;
  expiresAt: Date;
  usedAt: Date | null;
  revokedAt: Date | null;
  createdAt: Date;
}

export type VerificationTokenType = "email_verification" | "password_reset";

export interface VerificationToken {
  id: string;
  /** The user id the token belongs to. */
  identifier: string;
  type: VerificationTokenType;
  /** SHA-256 hex of the raw token. */
  tokenHash: string;
  expiresAt: Date;
  createdAt: Date;
}

export interface Role {
  id: string;
  name: string;
  description: string | null;
  createdAt: Date;
}

export interface UserRole {
  userId: string;
  roleId: string;
  /** null means the assignment is global (applies to every tenant). */
  tenantId: string | null;
  createdAt: Date;
}

/** Request metadata passed from framework adapters into core. */
export interface RequestContext {
  ip?: string | null;
  userAgent?: string | null;
}
