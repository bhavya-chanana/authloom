import type { DatabaseAdapter } from "./adapter.js";
import type { OAuthProfile } from "./oauth/types.js";
import type {
  AuthMethod,
  InvitationStatus,
  Json,
  MfaFactor,
  Passkey,
  PublicApiKey,
  PublicInvitation,
  PublicSsoConnection,
  SsoTokenEndpointAuthMethod,
  PublicUser,
  RequestContext,
  Role,
  Session,
  SignUpPolicy,
  Tenant,
  TenantDomain,
} from "./types.js";

/** Pluggable rate limiter. Return allowed=false to reject with RATE_LIMITED. */
export interface RateLimiter {
  /** `action` says which limit this is (informational: `key` already identifies the counter). */
  consume(key: string, opts: { limit: number; windowSeconds: number; action?: string }): Promise<{ allowed: boolean; retryAfterSeconds: number }>;
  /**
   * Optional: report whether `consume` would currently be allowed, without counting an attempt.
   * Used by API-key verification to block an exhausted IP before comparing, while only counting
   * failures. Limiters without it still count failures but cannot pre-block.
   */
  peek?(key: string, opts: { limit: number; windowSeconds: number; action?: string }): Promise<{ allowed: boolean; retryAfterSeconds: number }>;
}

export type RateLimitWindow = { limit: number; windowSeconds: number };

export type RateLimitAction = "signIn" | "signUp" | "passwordReset" | "emailVerification" | "magicLink" | "mfa" | "mfaFailure" | "passkey" | "clientAuth" | "apiKey" | "invitation" | "discover";

/** Every event carries the tenant it happened in. */
export type AuthloomEvent = { tenantId: string } & (
  | { type: "user.signed_up"; userId: string; method: "password" | "oauth" | "magic_link" | "invitation" | "sso"; ctx: RequestContext }
  | { type: "user.signed_in"; userId: string; amr: AuthMethod[]; ctx: RequestContext }
  | { type: "user.sign_in_failed"; email: string; reason: string; ctx: RequestContext }
  | { type: "user.sign_in_locked"; userId: string; onMaxAttempts: "reset" | "support"; ctx: RequestContext }
  | { type: "user.sign_in_unlocked"; userId: string; via: "reset" | "admin" }
  | { type: "user.mfa_challenged"; userId: string }
  | { type: "user.signed_out"; userId: string; everywhere: boolean }
  | { type: "user.email_verified"; userId: string }
  | { type: "user.password_reset_requested"; userId: string }
  | { type: "user.password_changed"; userId: string; via: "reset" | "change" }
  | { type: "mfa.enabled"; userId: string }
  | { type: "mfa.disabled"; userId: string }
  | { type: "mfa.recovery_code_used"; userId: string; remaining: number }
  /**
   * A code was not checked against this factor. "unbound": `mfa.unboundSecrets: "reject"` refuses it. "unreadable": no
   * configured `secret` or `kms` key opens it. The caller only sees a wrong code, or CONFIG_ERROR if that leaves no factor to check it against.
   */
  | { type: "mfa.factor_refused"; userId: string; factorId: string; reason: "unbound" | "unreadable" }
  | { type: "passkey.registered"; userId: string; passkeyId: string }
  | { type: "passkey.deleted"; userId: string; passkeyId: string }
  | { type: "token.reuse_detected"; userId: string; familyId: string }
  | { type: "client.token_issued"; clientId: string; userId: string | null; grantType: string }
  | { type: "api_key.created"; apiKeyId: string; publicId: string; userId: string | null }
  | { type: "api_key.revoked"; apiKeyId: string; publicId: string; userId: string | null }
  /** `reason` is for server-side audit only; never expose it to the caller. `publicId` is set when the key string was well formed. */
  | { type: "api_key.verify_failed"; reason: "malformed" | "unknown" | "bad_secret" | "wrong_tenant" | "revoked" | "expired" | "owner_missing" | "owner_disabled"; publicId: string | null; ip: string | null }
  /** Events never carry the invitation token. */
  | { type: "invitation.created"; invitationId: string; email: string; roles: string[]; invitedBy: string | null }
  | { type: "invitation.accepted"; invitationId: string; userId: string; created: boolean }
  | { type: "invitation.revoked"; invitationId: string }
  /**
   * SCIM provisioning. `apiKeyPublicId` is the public part of the API key that made the call (safe to log); the key itself never appears.
   * Deactivating (`active: false`) and deleting a user both emit `scim.user.deprovisioned`.
   */
  | { type: "scim.user.created"; userId: string; apiKeyPublicId: string; reprovisioned: boolean }
  | { type: "scim.user.updated"; userId: string; fields: string[]; apiKeyPublicId: string }
  | { type: "scim.user.deprovisioned"; userId: string; via: "delete" | "deactivate"; apiKeyPublicId: string }
  | { type: "scim.group.created"; roleId: string; name: string; members: number; apiKeyPublicId: string }
  | { type: "scim.group.updated"; roleId: string; name: string; renamed: boolean; added: number; removed: number; apiKeyPublicId: string }
  | { type: "scim.group.deleted"; roleId: string; name: string; apiKeyPublicId: string }
  /** SSO events never carry the client secret. */
  | { type: "sso.connection_created"; connectionId: string }
  | { type: "sso.connection_updated"; connectionId: string }
  | { type: "sso.connection_removed"; connectionId: string }
  | { type: "rate_limited"; action: RateLimitAction; key: string }
);

export interface JwtSigningKey {
  /** PKCS#8 PEM private key. */
  privateKeyPem: string;
  /** Defaults to the JWK thumbprint. Must be unique across `keys`. */
  kid?: string;
  /** Default "active". */
  status?: "active" | "verify-only";
  /**
   * Algorithm of this key. Defaults to `jwt.alg` (ES256). RS256 is verify-only (legacy tokens); the active
   * key's alg signs, so keys of different algs can be rotated into each other.
   */
  alg?: "ES256" | "ES384" | "EdDSA" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" | "RS256";
  /**
   * Verify-only keys: stop trusting and publishing this key after this time (Date or ISO string). Set it to the
   * rotation time plus the longest token lifetime (ID and access tokens). Not allowed on the active key.
   */
  verifyUntil?: Date | string;
}

/**
 * Envelope-encryption hook (AWS KMS, GCP KMS, Vault Transit, ...). authloom generates a fresh 256-bit data key
 * per stored value and asks the provider to wrap it; only the wrapped key is stored next to the ciphertext.
 */
export interface KeyManagementProvider {
  /** Identifies the KMS key used for new values. Stored with each value and passed back to `unwrapKey`. */
  keyId: string;
  wrapKey(dataKey: Uint8Array): Promise<string>;
  /** `keyId` is the one stored with the value, which may be an older key than the current `keyId`. */
  unwrapKey(wrapped: string, keyId: string): Promise<Uint8Array>;
  /** Optional: true when `wrapped` was made the old way, so that the value is wrapped again when it is next written. */
  needsRewrap?(wrapped: string, keyId: string): boolean;
}

/** What `cnsa2` refuses unless the app accepts it by name. Each needs an algorithm that is not on the CNSA 2.0 list. */
export type Cnsa2Exception =
  /** `webauthn`: the authenticator picks the algorithm. */
  | "passkeys"
  /** `createProvider`: OAuth clients send PKCE S256 (SHA-256). */
  | "pkce"
  /** `password.validate: pwnedPasswords()`: the breach list is looked up by SHA-1. */
  | "pwned-passwords"
  /** `createOAuth`: the login provider picks the algorithms. */
  | "social-login"
  /** `sso`: the customer's identity provider picks the algorithms. */
  | "sso"
  /** `mfa.enrollTotp` and TOTP codes: authenticator apps use HMAC-SHA-1. */
  | "totp";

export interface Cnsa2Config {
  /**
   * Hashes and encrypted values written before the mode was turned on. "migrate": they still work, and are replaced when
   * they are next written. "refuse": they are rejected, so people sign in again, and API keys and client secrets are issued
   * again. Passwords work with both. Required: neither is right for everyone. Going from "migrate" to "refuse", wait until the
   * longest session or refresh token from before has ended (docs/onboarding.md, "CNSA 2.0 algorithms").
   */
  existingData: "migrate" | "refuse";
  /** Features to use although they need an algorithm that is not on the list. */
  exceptions?: Cnsa2Exception[];
}

export interface JwtConfig {
  /** Issuer (`iss`) for the default tenant. Other tenants use `${issuer}/t/${tenantId}`. */
  issuer: string;
  /** Default audience (`aud`) for first-party access tokens. */
  audience: string | string[];
  /**
   * ES256 (default) | ES384 | EdDSA | ML-DSA-44 | ML-DSA-65 | ML-DSA-87 | HS256. OIDC provider mode requires an
   * asymmetric alg. ML-DSA (post-quantum) needs Node.js 24.7+. RS256 is verify-only: see `JwtSigningKey.alg`.
   */
  alg?: "ES256" | "ES384" | "EdDSA" | "ML-DSA-44" | "ML-DSA-65" | "ML-DSA-87" | "HS256";
  /** PKCS#8 PEM private key for asymmetric algs. */
  privateKeyPem?: string;
  /** Shared secret (>= 32 bytes) for HS256. */
  secret?: string;
  /** Key id placed in the JWT header and JWKS. Defaults to the JWK thumbprint. */
  kid?: string;
  /**
   * Signing key set for rotation (asymmetric algs only; replaces `privateKeyPem`/`kid`). Exactly one key is
   * `active` (the default status) and signs; every listed key verifies by header `kid` and is published in
   * the JWKS. Each key's `alg` defaults to `jwt.alg`; the active key's alg signs.
   */
  keys?: JwtSigningKey[];
  /** Access token lifetime in seconds. Default 900 (15 min). */
  accessTokenTtlSeconds?: number;
  /** Allowed clock skew when verifying, seconds. Default 30, at most 300 (larger values are a CONFIG_ERROR). */
  clockToleranceSeconds?: number;
  /**
   * Look every access token of a user up in the database when it is verified, so that sign-out, disable, a password reset
   * and every other revocation end it at once instead of when it expires. Default true. Applies to `verifyAccessToken`
   * (and so `requireAuth`, `requireApiAuth`, next `getAuth`) and to the OIDC provider's userinfo and introspection.
   * `authloom/resource` verifies by signature only and is not affected. Costs indexed reads per request (the refresh token
   * issued with the access token, the user, the tenant's settings), about what a cookie session costs. Tokens issued by
   * 0.8.0 are refused while it is on; clients refresh, or sign in again if they have no refresh token. For an upgrade without that, or while 0.8.0 instances still run, set
   * false until the last access token of 0.8.0 has expired.
   */
  checkRevocation?: boolean;
}

/** WebAuthn relying party settings. A function lets each tenant (app) have its own RP. */
export interface WebAuthnRpConfig {
  /** Relying party id, usually the registrable domain, e.g. "example.com". */
  rpId: string;
  rpName: string;
  /** Allowed origins, e.g. ["https://app.example.com"]. */
  origins: string[];
}

export interface AuthloomConfig {
  adapter: DatabaseAdapter;
  /**
   * App secret, >= 32 characters; use a random value (e.g. `openssl rand -base64 48`), not a passphrase. Used to
   * encrypt TOTP secrets and stored OAuth tokens at rest (AES-256-GCM, a separate key per purpose derived with
   * salted HKDF). Required for MFA. To rotate, pass `[current, ...previous]`: new values use the
   * first secret, old values still decrypt and are re-encrypted the next time they are written.
   */
  secret?: string | string[];
  /** Envelope encryption for stored secrets (see `KeyManagementProvider`, `localKms`). Replaces `secret` for new values. */
  kms?: KeyManagementProvider;
  /**
   * Opt-in: authloom's own cryptography uses only algorithms on the NSA's CNSA 2.0 list, except password hashing, which
   * stays Argon2id. ML-DSA-87 signs tokens (other signing keys are a CONFIG_ERROR) and SHA-384 replaces SHA-256. Features
   * that need another algorithm are a CONFIG_ERROR unless named in `exceptions`. Read "CNSA 2.0 algorithms" in
   * docs/onboarding.md first: it says what the mode does not cover.
   */
  cnsa2?: Cnsa2Config;
  /** Id of the tenant top-level calls use. Default "default"; created automatically. */
  defaultTenantId?: string;
  /** Required for token mode (issueTokens/refresh/verifyAccessToken) and the OIDC provider. */
  jwt?: JwtConfig;
  session?: {
    /** Default 30 days. */
    ttlSeconds?: number;
    /** Extend expiry when the session is older than this since last extension. Default 1 day. */
    updateAgeSeconds?: number;
    /** A session ends this long after sign-in however often it is used (sliding extension stops there). Default 30 days, or ttlSeconds if longer. */
    absoluteTtlSeconds?: number;
  };
  refreshToken?: {
    /** Default 30 days. */
    ttlSeconds?: number;
    /**
     * A refresh-token family ends this long after it started (its authTime, else when its first token was issued), however
     * often it is rotated. Also caps OIDC-provider refresh tokens. Default 30 days, or the refresh TTL or the session's absolute
     * lifetime if longer. If you set it shorter than the session's, a sign-in older than this must sign in again to get tokens.
     */
    absoluteTtlSeconds?: number;
    /**
     * Grace window (seconds) after a refresh token is first rotated during which presenting it again is not treated as
     * reuse: the repeat gets a fresh rotation from the same parent instead of revoking the family. Lets multi-tab clients
     * refresh concurrently. Anyone holding the old token can also refresh inside the window, so keep it short (a few
     * seconds). Default 0: strict, any reuse revokes the family (RFC 9700).
     */
    reuseIntervalSeconds?: number;
  };
  password?: {
    /** Default 15, counted in Unicode code points after NFKC. Values below 8 are raised to 8. */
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
  magicLink?: {
    /** Default 15 min. */
    tokenTtlSeconds?: number;
    /** Create a user when the email is unknown. Default false. */
    allowSignUp?: boolean;
  };
  mfa?: {
    /** Issuer label shown in authenticator apps. Default "Authloom". */
    issuer?: string;
    /** How long an mfaToken from sign-in stays valid. Default 5 min. */
    pendingTtlSeconds?: number;
    /**
     * TOTP secrets written by 0.8.0 are encrypted but not bound to their factor. "reject" (default): such a factor matches no
     * code and is never rewritten; recovery codes, passkeys and the user's other factors keep working, and
     * `mfa.factor_refused` is emitted. "accept": they work and are bound after the user's next correct code. A database that
     * ran 0.8.0 needs "accept" from the upgrade until `auth.bindTotpSecrets()` has nothing left to bind or report.
     */
    unboundSecrets?: "accept" | "reject";
  };
  /** Enterprise SSO (per tenant OIDC connections). Defaults are right for production. */
  sso?: {
    /** Custom fetch for discovery, token and JWKS requests (tests, proxies). */
    fetch?: typeof fetch;
    /** Allow http:// issuers and endpoints. Tests and local dev only. Default false. */
    allowInsecureRequests?: boolean;
    /**
     * Let the default SSO fetch reach loopback, private and link-local addresses (on-prem identity providers).
     * Default false. Ignored when a custom `fetch` is set, which bypasses the egress guard.
     */
    allowPrivateNetwork?: boolean;
  };
  webauthn?: WebAuthnRpConfig | ((tenantId: string) => WebAuthnRpConfig | Promise<WebAuthnRpConfig>);
  rateLimit?: {
    /** Default: in-memory limiter. Pass false to disable. */
    limiter?: RateLimiter | false;
    /**
     * Per-action limits (request speed). Each action takes one `{ limit, windowSeconds }` or an array of them: every window is
     * enforced separately, e.g. `[{ limit: 2, windowSeconds: 1 }, { limit: 10, windowSeconds: 900 }]`.
     * Defaults: signIn 10/15min (per IP, and per email and IP), signUp 5/hour, passwordReset 5/hour, emailVerification 5/hour, magicLink 5/hour, mfa 10/15min, mfaFailure 20/day (per user, failed MFA codes only; needs a limiter with peek), clientAuth 300/min (per IP on every attempt, per client on failures only), apiKey 60/min (per IP, failed verifications only), invitation 10/15min (per IP, every accept attempt), discover 30/min (per IP).
     */
    limits?: Partial<Record<RateLimitAction, RateLimitWindow | RateLimitWindow[]>>;
  };
  /**
   * Password sign-in attempt count per account (separate from `rateLimit`, which limits request speed).
   * Every attempt for an existing account is counted before the password is checked; a success resets the count.
   */
  signIn?: {
    /** Attempts after which sign-in needs a CAPTCHA token (needs hooks.verifyCaptcha). Integer >= 1, default 5. May exceed maxFailedAttempts: CAPTCHA then never shows. */
    captchaAfter?: number;
    /** Window of the per-email CAPTCHA failure counter (same for registered and unknown emails; needs a rate limiter). Integer >= 1, default 86400. */
    captchaWindowSeconds?: number;
    /** Counted attempts after which `onMaxAttempts` applies. Integer >= 1, default 10. */
    maxFailedAttempts?: number;
    /**
     * What happens at maxFailedAttempts. Default: "reset" when a mail hook below (or sendPasswordResetEmail) is set, else "none";
     * "reset" without one is a CONFIG_ERROR. "reset": password sign-in is locked and one email with a reset link goes out
     * (hooks.sendSignInLockedEmail, else hooks.sendPasswordResetEmail); completing the reset unlocks. "support": locked until
     * `unlockSignIn`. "none": never locked (CAPTCHA only). Passkeys, magic links and SSO are never blocked by the lock.
     */
    onMaxAttempts?: "reset" | "support" | "none";
  };
  hooks?: {
    sendVerificationEmail?: (args: { tenantId: string; user: PublicUser; token: string }) => Promise<void> | void;
    sendPasswordResetEmail?: (args: { tenantId: string; user: PublicUser; token: string }) => Promise<void> | void;
    /** Serverless: called with the promise of each detached mail so the runtime stays alive until it is sent (Vercel `waitUntil`, Next 15 `(p) => after(() => p)`, Cloudflare `ctx.waitUntil`). The promise never rejects. */
    waitUntil?: (promise: Promise<unknown>) => void;
    /** `user` is null when the link would sign up a new email (allowSignUp). */
    sendMagicLink?: (args: { tenantId: string; email: string; user: PublicUser | null; token: string }) => Promise<void> | void;
    /** Deliver an invitation. `token` is the single-use secret for `invitations.accept`; it is never stored or put in events, so this is the only place to read it. */
    sendInvitation?: (args: { tenantId: string; invitation: PublicInvitation; token: string }) => Promise<void> | void;
    /** Sent once when password sign-in is locked with `signIn.onMaxAttempts: "reset"`. `token` is a password-reset token (same as sendPasswordResetEmail). Falls back to sendPasswordResetEmail when absent. */
    sendSignInLockedEmail?: (args: { tenantId: string; user: PublicUser; token: string }) => Promise<void> | void;
    /**
     * CAPTCHA check (Turnstile, hCaptcha, reCAPTCHA...); the library makes no network call. Return true for a valid token.
     * With it, sign-in asks for `ctx.captchaToken` after `signIn.captchaAfter` failed attempts for an email in `signIn.captchaWindowSeconds` (CAPTCHA_REQUIRED). A throw counts as invalid.
     */
    verifyCaptcha?: (args: { tenantId: string; token: string; ip: string | null; action: "signIn" }) => Promise<boolean> | boolean;
    onEvent?: (event: AuthloomEvent) => Promise<void> | void;
  };
  /**
   * DNS resolver for verifying tenant domains (`tenant.domains.verify`). Default: `resolveTxt` from
   * node:dns/promises, imported on first use. Pass your own for tests or a DNS-over-HTTPS client.
   */
  dns?: { resolveTxt(name: string): Promise<string[][]> };
  /** Injectable clock for tests. */
  now?: () => Date;
}

export interface SessionResult {
  user: PublicUser;
  session: Session;
  /** Raw opaque session token to hand to the client (cookie). Only returned on creation. */
  sessionToken: string;
}

/** Returned instead of a session when the user has MFA on and the first factor wasn't a passkey. */
export interface MfaChallenge {
  mfaRequired: true;
  /** Opaque single-use token for mfa.verifySignIn. */
  mfaToken: string;
  userId: string;
  /** Second factors the user can use. */
  methods: Array<"totp" | "recovery_code" | "passkey">;
  expiresAt: Date;
}

/**
 * Sign-up outcome. Where sign-in needs a verified email (`emailVerification.requireVerifiedEmail`, or a `domain` sign-up policy)
 * there is no session and the answer is the same for new and registered addresses; otherwise a session, and EMAIL_TAKEN for a registered one.
 */
export type SignUpResult = (SessionResult & { verificationRequired?: false }) | { verificationRequired: true };

export type SignInResult = (SessionResult & { mfaRequired: false }) | MfaChallenge;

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
  /** Tenant id. */
  tid: string;
  amr?: AuthMethod[];
  [claim: string]: unknown;
}

export interface Rbac {
  createRole(name: string, opts?: { description?: string; permissions?: string[] }): Promise<Role>;
  deleteRole(name: string): Promise<void>;
  listRoles(): Promise<Role[]>;
  grant(roleName: string, ...permissions: string[]): Promise<void>;
  revoke(roleName: string, ...permissions: string[]): Promise<void>;
  assignRole(userId: string, roleName: string, opts?: { scope?: string | null }): Promise<void>;
  removeRole(userId: string, roleName: string, opts?: { scope?: string | null }): Promise<void>;
  /** scope omitted: every assignment. */
  getUserRoles(userId: string, opts?: { scope?: string | null }): Promise<string[]>;
  getUserPermissions(userId: string, opts?: { scope?: string | null }): Promise<string[]>;
  /**
   * Supports wildcards in granted permissions: "*" and "posts:*" (segments split on ":").
   * Without scope only unscoped (tenant-wide) assignments count. With a scope, that scope's
   * assignments count too. Users from another tenant are never allowed.
   */
  can(userId: string, permission: string, opts?: { scope?: string | null }): Promise<boolean>;
  /** Like can() but throws AuthloomError("FORBIDDEN") when not allowed. */
  assert(userId: string, permission: string, opts?: { scope?: string | null }): Promise<void>;
}

export interface TotpEnrollment {
  factorId: string;
  /** Base32 secret for manual entry. Shown once. */
  secret: string;
  /** otpauth:// URI for QR codes. */
  otpauthUrl: string;
}

export interface Mfa {
  enrollTotp(userId: string, opts?: { label?: string }): Promise<TotpEnrollment>;
  /**
   * Confirms the factor with a first code, turns MFA on, returns fresh recovery codes (shown once). Ends the user's other
   * sessions and refresh tokens (keeps `keepSessionId` if given).
   */
  confirmTotp(userId: string, factorId: string, code: string, opts?: { keepSessionId?: string }): Promise<{ recoveryCodes: string[] }>;
  /**
   * Removes a factor. Removing the last confirmed factor turns MFA off and deletes recovery codes. Removing a confirmed
   * factor ends the user's other sessions and refresh tokens (keeps `keepSessionId` if given).
   */
  removeFactor(userId: string, factorId: string, opts?: { keepSessionId?: string }): Promise<void>;
  listFactors(userId: string): Promise<Array<Omit<MfaFactor, "secret">>>;
  regenerateRecoveryCodes(userId: string): Promise<string[]>;
  /** Finishes a sign-in that returned an MfaChallenge. */
  verifySignIn(mfaToken: string, proof: { code: string } | { recoveryCode: string }, ctx?: RequestContext): Promise<SessionResult>;
  /** Step-up check for sensitive actions. Consumes the TOTP step on success. Throws RATE_LIMITED after too many wrong codes for this user (rateLimit.limits.mfaFailure). */
  verifyCode(userId: string, code: string): Promise<boolean>;
}

export interface MagicLinks {
  /** Always resolves (no enumeration). Sends through hooks.sendMagicLink. */
  request(email: string, ctx?: RequestContext): Promise<void>;
  /** Consumes the token, verifies the email, may create the user, then signs in (MFA may apply). */
  verify(token: string, ctx?: RequestContext): Promise<SignInResult>;
}

/** JSON-serializable WebAuthn option and response objects (as @simplewebauthn produces/consumes). */
export type WebAuthnJson = Record<string, Json | undefined>;

export interface Passkeys {
  /** Registration options for a signed-in user. Returns a challengeId to send back with the response. */
  startRegistration(userId: string): Promise<{ challengeId: string; options: WebAuthnJson }>;
  finishRegistration(userId: string, challengeId: string, response: WebAuthnJson, opts?: { name?: string }): Promise<Omit<Passkey, "publicKey">>;
  /** Authentication options. With email, allowCredentials lists that user's passkeys; without, discoverable (usernameless). */
  startAuthentication(opts?: { email?: string }, ctx?: RequestContext): Promise<{ challengeId: string; options: WebAuthnJson }>;
  /** Verifies the assertion and signs in. User verification (PIN or biometric) is required, so passkeys satisfy MFA (amr ["hwk"]). */
  finishAuthentication(challengeId: string, response: WebAuthnJson, ctx?: RequestContext): Promise<SessionResult>;
  list(userId: string): Promise<Array<Omit<Passkey, "publicKey">>>;
  rename(userId: string, passkeyId: string, name: string): Promise<void>;
  /** Removes a passkey and ends the user's other sessions and refresh tokens (keeps `keepSessionId` if given). */
  remove(userId: string, passkeyId: string, opts?: { keepSessionId?: string }): Promise<void>;
}

export interface ApiKeyCreateInput {
  name: string;
  /** Owner. Omit for a service key that belongs to nobody. */
  userId?: string;
  /** Scope strings; verify() requires every requested scope to be covered ("*" and "a:*" wildcards, like RBAC). Default []. */
  scopes?: string[];
  /** Must be in the future. Omit for a key that never expires. */
  expiresAt?: Date;
}

export interface ApiKeyVerifyResult {
  apiKey: PublicApiKey;
  /** Owner of the key; null for service keys. */
  userId: string | null;
  tenantId: string;
  scopes: string[];
}

export interface ApiKeys {
  /** `key` (alk_<publicId>_<secret>) is returned only here; only its hash is stored. */
  create(input: ApiKeyCreateInput): Promise<{ apiKey: PublicApiKey; key: string }>;
  /** Includes revoked and expired keys. Never returns secret hashes. */
  list(opts?: { userId?: string }): Promise<PublicApiKey[]>;
  /** null when missing or in another tenant. */
  get(id: string): Promise<PublicApiKey | null>;
  /** Idempotent. null when missing or in another tenant. */
  revoke(id: string): Promise<PublicApiKey | null>;
  /**
   * Throws INVALID_API_KEY (identical for malformed, unknown, wrong secret, revoked, expired, other tenant,
   * disabled or deleted owner), INSUFFICIENT_SCOPE, or RATE_LIMITED. With `ip`, failures are counted per IP
   * (`apiKey` rate-limit action) and an exhausted IP is rejected before any comparison.
   */
  verify(key: string, opts?: { scopes?: string[]; ip?: string | null }): Promise<ApiKeyVerifyResult>;
}

export interface InvitationCreateInput {
  email: string;
  /** Role names that exist in the tenant, assigned on acceptance. Default []. */
  roles?: string[];
  /** The inviting user, who must belong to the tenant. */
  invitedBy?: string | null;
  /** Lifetime in seconds. Default 7 days, at most 90 days. */
  expiresInSeconds?: number;
}

/** What `invitations.accept` returns: the new user's session (or an MFA challenge) plus whether the user was created. */
/** Only a user this accept creates gets a session. Any existing account (verified or not) joins the tenant with `signInRequired` and no session: an invitation link is not a sign-in link. A `password` sent for an existing account is ignored; a scrubbed unverified account signs in later through a magic link or a password reset. */
export type AcceptInvitationResult =
  | (SignInResult & { user: PublicUser; created: boolean; signInRequired?: false })
  | { signInRequired: true; mfaRequired: false; user: PublicUser; created: false };

export interface Invitations {
  /** Throws CONFIG_ERROR without hooks.sendInvitation. The token goes to that hook only; it is not returned. Throws INVITATION_EXISTS while a pending invitation for the email exists. */
  create(input: InvitationCreateInput): Promise<PublicInvitation>;
  /** Every invitation of the tenant, oldest first, with its status. */
  list(opts?: { status?: InvitationStatus }): Promise<PublicInvitation[]>;
  /** Idempotent. Throws INVITATION_NOT_FOUND (also for another tenant's id) and INVALID_REQUEST for an accepted invitation. */
  revoke(id: string): Promise<PublicInvitation>;
  /** Issues a new token and expiry for a pending (or expired, not accepted or revoked) invitation and sends it again. The old token stops working. */
  resend(id: string, opts?: { expiresInSeconds?: number }): Promise<PublicInvitation>;
  /**
   * Single use, atomic. Creates the user (email verified, password optional) or adds the roles to the existing
   * user of that email, then signs in like a magic link (an existing user with MFA gets an MfaChallenge).
   * Unknown, expired, revoked, used and other-tenant tokens all throw the same INVALID_TOKEN.
   */
  accept(token: string, input?: { password?: string; name?: string }, ctx?: RequestContext): Promise<AcceptInvitationResult>;
}

export interface DomainTxtRecord {
  /** `_authloom.<domain>` */
  name: string;
  /** `authloom-verification=<token>` */
  value: string;
}

export interface Domains {
  /** Claims a domain for the tenant (idempotent: claiming it again returns the same record). Nothing is checked yet; publish the TXT record, then call verify. */
  add(domain: string): Promise<{ domain: TenantDomain; txtRecord: DomainTxtRecord }>;
  /**
   * Looks up the TXT record and, when it matches, marks the claim verified. `verified: false` when the record is
   * not (yet) there. Throws DOMAIN_TAKEN when another tenant already verified the domain.
   */
  verify(id: string): Promise<{ verified: boolean; domain: TenantDomain }>;
  /** Pending and verified claims of this tenant. */
  list(): Promise<TenantDomain[]>;
  /** Drops a claim, verified or not. Idempotent. */
  remove(id: string): Promise<void>;
  /**
   * Re-checks a claim's TXT record; run it daily for every claim. A pending claim is verified as `verify` does. A
   * verified claim whose record is definitively gone is deleted (`{ verified: false, domain: null }`), which also
   * ends enforceSso and auto-join for that domain; a transient DNS error keeps it.
   */
  recheck(id: string): Promise<{ verified: boolean; domain: TenantDomain | null }>;
}

export interface SsoConnectionInput {
  /** Shown to admins and login pages. */
  name: string;
  /** OIDC issuer: https, or http only for a loopback host (local development). No query or fragment. Multi-tenant Microsoft issuers (common, organizations, consumers) are refused. */
  issuer: string;
  clientId: string;
  /** Encrypted at rest. Omit for a public client that relies on PKCE alone. */
  clientSecret?: string;
  /** How the secret is sent to the token endpoint. Default "client_secret_basic", the OIDC default; match how the client is registered at the identity provider. */
  tokenEndpointAuthMethod?: SsoTokenEndpointAuthMethod;
  /** Default `openid email profile`. `openid` is always requested. */
  scopes?: string[];
  /** Default true. */
  enabled?: boolean;
}

export interface SsoConnectionPatch {
  name?: string;
  clientId?: string;
  /** A string replaces the secret, null removes it. */
  clientSecret?: string | null;
  tokenEndpointAuthMethod?: SsoTokenEndpointAuthMethod;
  scopes?: string[];
  enabled?: boolean;
}

/**
 * What the HTTP layer keeps (in a short-lived signed cookie) between `authorizationUrl` and `callback`. Treat it
 * as opaque. It holds the PKCE verifier and nonce, so it must only travel to the browser that started the login.
 */
export interface SsoAuthorizationState {
  connectionId: string;
  state: string;
  codeVerifier: string;
  nonce: string;
  redirectUri: string;
}

export interface SsoCallbackInput {
  /** The full callback URL as received (with ?code=&state= or ?error=). */
  callbackUrl: string | URL;
  /** The value `authorizationUrl` returned for this browser. */
  state: SsoAuthorizationState;
}

/** A session, or an MfaChallenge when the user has MFA on (see SignInResult), plus what the identity provider said. */
export type SsoCallbackResult = SignInResult & {
  isNewUser: boolean;
  profile: OAuthProfile;
};

export interface Sso {
  /** Validates and stores a connection. The client secret is encrypted (needs `secret` or `kms`) and never returned. */
  create(input: SsoConnectionInput): Promise<PublicSsoConnection>;
  /** The tenant's connections, oldest first. */
  list(): Promise<PublicSsoConnection[]>;
  /** null when missing or in another tenant. */
  get(id: string): Promise<PublicSsoConnection | null>;
  /** The issuer cannot change (subject ids are only unique per issuer): create a new connection instead. Throws SSO_CONNECTION_NOT_FOUND. */
  update(id: string, patch: SsoConnectionPatch): Promise<PublicSsoConnection>;
  /**
   * Idempotent. Accounts that signed in through the connection are kept but can no longer sign in. If it was the
   * last enabled connection, `enforceSso` stops applying.
   */
  remove(id: string): Promise<void>;
  /**
   * Starts a login: the identity provider's authorization URL (PKCE S256, state and nonce) and the state to keep for
   * the callback. `redirectUri` is the absolute callback URL registered with the provider. Throws
   * SSO_CONNECTION_NOT_FOUND for an unknown, other-tenant or disabled connection.
   */
  authorizationUrl(connectionId: string, opts: { redirectUri: string }): Promise<{ url: string; state: SsoAuthorizationState }>;
  /**
   * Finishes a login: validates the response (state, PKCE, nonce, issuer, audience, signature), then signs in the
   * user bound to the identity, links it to the tenant user with the same verified email, or provisions one just in
   * time. Everything stays inside this tenant. Throws SSO_EMAIL_REQUIRED when the provider returns no email.
   */
  callback(connectionId: string, input: SsoCallbackInput, ctx?: RequestContext): Promise<SsoCallbackResult>;
}

/** Everything that operates inside one tenant. */
export interface AuthloomTenant {
  readonly tenantId: string;
  /** Issuer used for this tenant's tokens. */
  readonly issuer: string | null;

  signUp(input: { email: string; password: string; name?: string }, ctx?: RequestContext): Promise<SignUpResult>;
  /** Returns an MfaChallenge instead of a session when the user has MFA on. */
  signIn(input: { email: string; password: string }, ctx?: RequestContext): Promise<SignInResult>;
  /** Validates and (if due) extends the session. `extended` tells adapters to re-set the cookie. */
  validateSession(sessionToken: string): Promise<{ user: PublicUser; session: Session; extended: boolean } | null>;
  /** Deletes the session and revokes the refresh families minted from it (issueTokens with its sessionId). */
  signOut(sessionToken: string): Promise<void>;
  signOutEverywhere(userId: string): Promise<void>;
  /**
   * Finish a sign-in for a user authenticated another way (OAuth, magic link, passkey).
   * Applies disabled-user checks and, unless amr includes "hwk", the MFA gate.
   */
  completeSignIn(userId: string, amr: AuthMethod[], ctx?: RequestContext): Promise<SignInResult>;
  /** Create a session directly, skipping the MFA gate. For trusted server-side flows only. */
  createSession(userId: string, ctx?: RequestContext, opts?: { amr?: AuthMethod[] }): Promise<SessionResult>;

  /**
   * Issue an access + refresh token pair. extraClaims cannot set iss, aud, sub, iat, exp, jti, nbf, tid, amr, azp, nonce, at_hash, client_id, al_rt, al_sid or al_con.
   * With sessionId, signing that session out revokes the refresh family (the http `/token` route passes it); it must be a live
   * session of this user, else INVALID_TOKEN. LOGIN_REQUIRED when `authTime` is older than refreshToken.absoluteTtlSeconds.
   */
  issueTokens(userId: string, extraClaims?: Record<string, unknown>, opts?: { amr?: AuthMethod[]; authTime?: Date | null; sessionId?: string }): Promise<TokenPair>;
  /** Rotates the refresh token. Reuse of a used token (outside refreshToken.reuseIntervalSeconds) revokes the family and throws TOKEN_REUSED. */
  refresh(refreshToken: string): Promise<TokenPair>;
  revokeRefreshToken(refreshToken: string): Promise<void>;
  /**
   * Rejects tokens from other tenants (tid and iss must match). `checkRevocation` overrides `jwt.checkRevocation` for this
   * call; with the check on, a revoked token, a disabled user or a sign-in that enforced SSO no longer accepts is INVALID_TOKEN.
   */
  verifyAccessToken(accessToken: string, opts?: { audience?: string | string[]; checkRevocation?: boolean }): Promise<AccessTokenClaims>;

  requestEmailVerification(userId: string): Promise<void>;
  /**
   * Resends the verification email without a session (a user whose first email was lost). Resolves the same way for unknown,
   * verified and unverified emails; mail goes only to an existing unverified user. Rate limited per email and per `ctx.ip`.
   */
  requestEmailVerificationByEmail(email: string, ctx?: RequestContext): Promise<void>;
  /**
   * Marks the email verified. The first verification ends the user's sessions and refresh tokens, except
   * `keepSessionId` (the session of the browser or app that opened the link, when it is this user's) and the family of
   * `keepRefreshToken` (the current refresh token of an app that opened the link). A refresh token that is unknown, used,
   * revoked, expired, an OAuth client's or another user's keeps nothing: the email is still verified, and nothing says so.
   */
  verifyEmail(token: string, opts?: { keepSessionId?: string; keepRefreshToken?: string }): Promise<PublicUser>;
  /** Always resolves (no user enumeration), even for unknown emails. */
  requestPasswordReset(email: string, ctx?: RequestContext): Promise<void>;
  /** Resets the password, revokes all sessions and refresh tokens. */
  resetPassword(token: string, newPassword: string): Promise<PublicUser>;
  /** Verifies the current password; revokes other sessions (keeps `keepSessionId` if given). */
  changePassword(userId: string, currentPassword: string, newPassword: string, opts?: { keepSessionId?: string }): Promise<void>;
  /** Sets a password for a user who has none (OAuth/passkey/magic-link users). Requires a recent session in your app. */
  setPassword(userId: string, newPassword: string): Promise<void>;

  /** Users from other tenants resolve to null. */
  getUser(userId: string): Promise<PublicUser | null>;
  getUserByEmail(email: string): Promise<PublicUser | null>;
  listUsers(opts?: { limit?: number; after?: string }): Promise<PublicUser[]>;
  updateUser(userId: string, patch: { name?: string | null; image?: string | null; metadata?: Record<string, Json> }): Promise<PublicUser>;
  /** Clears the password sign-in lock and attempt count (see `signIn.onMaxAttempts`). */
  unlockSignIn(userId: string): Promise<void>;
  disableUser(userId: string): Promise<void>;
  enableUser(userId: string): Promise<void>;
  deleteUser(userId: string): Promise<void>;

  rbac: Rbac;
  mfa: Mfa;
  magicLinks: MagicLinks;
  passkeys: Passkeys;
  apiKeys: ApiKeys;
  invitations: Invitations;
  domains: Domains;
  sso: Sso;
}

/** A partial update of TenantSettings; `autoJoin` is merged field by field. */
export interface TenantSettingsPatch {
  signUpPolicy?: SignUpPolicy;
  allowedDomains?: string[];
  enforceSso?: boolean;
  autoJoin?: { enabled?: boolean; roles?: string[] };
}

export interface Discovery {
  tenantId: string;
  /** The tenant's first enabled SSO connection, or null when it has none. */
  ssoConnectionId: string | null;
}

export interface TenantAdmin {
  create(input: { id: string; name: string; metadata?: Record<string, Json> }): Promise<Tenant>;
  get(id: string): Promise<Tenant | null>;
  list(): Promise<Tenant[]>;
  update(id: string, patch: { name?: string; metadata?: Record<string, Json> }): Promise<Tenant>;
  /**
   * Merges and validates settings: domains are lowercased hostnames, autoJoin roles must exist in the tenant,
   * unknown keys are rejected (INVALID_REQUEST). `enforceSso` is enforced while the tenant has an enabled SSO connection.
   */
  updateSettings(id: string, patch: TenantSettingsPatch): Promise<Tenant>;
  /** Deletes the tenant and everything in it. The default tenant cannot be deleted. */
  delete(id: string): Promise<void>;
}

/** Points at a TOTP factor. Never carries its secret. */
export interface TotpFactorRef {
  tenantId: string;
  userId: string;
  factorId: string;
}

export interface BindTotpSecretsResult {
  /** True: nothing was written. */
  dryRun: boolean;
  /** TOTP factors read, unconfirmed ones included. */
  checked: number;
  /** Factors whose secret this run bound; on a dry run, the ones it would bind. */
  bound: TotpFactorRef[];
  /**
   * Groups of factors that hold the same secret. Secrets are random, so one was copied; none of these was changed.
   * `bound` says whether a factor already was: that one keeps working without `mfa.unboundSecrets: "accept"`.
   */
  duplicates: Array<Array<TotpFactorRef & { bound: boolean }>>;
  /**
   * Factors whose secret no configured `secret` or `kms` key opens. Any of them may be the original of a copy that does
   * open, so while this list is not empty nothing is bound. Fix the config or the KMS, or remove these factors, and run again.
   */
  unreadable: TotpFactorRef[];
  /**
   * Unbound factors this run did not bind: something is `unreadable`, the stored secret was replaced while this ran, or
   * writing it failed (the error is on the console). Run it again.
   */
  skipped: TotpFactorRef[];
}

/** The root instance. Top-level AuthloomTenant methods act on the default tenant. */
export interface Authloom extends AuthloomTenant {
  readonly adapter: DatabaseAdapter;
  /** Scoped API for a tenant. Throws TENANT_NOT_FOUND lazily (on first call) if it doesn't exist. */
  tenant(tenantId: string): AuthloomTenant;
  tenants: TenantAdmin;
  /**
   * Which tenant owns the domain of this email? Only verified domains count. Resolves null for an unknown
   * domain or an invalid email. Not tenant scoped, so a login page can route the user before they pick a tenant.
   */
  discover(email: string, ctx?: RequestContext): Promise<Discovery | null>;
  /**
   * One-off admin operation after upgrading from 0.8.0: binds the TOTP secrets 0.8.0 wrote to their factor, in every tenant.
   * Can run while users sign in. It trusts a secret found on one factor only. Repeat it until `duplicates`, `unreadable` and
   * `skipped` are dealt with and `bound` is empty, then remove `mfa.unboundSecrets: "accept"`. It queries every user one by
   * one: on a large install, run it in a separate process. Never expose it to end users.
   *
   * `dryRun` only reads and reports. Default: false with `mfa.unboundSecrets: "accept"`, else true: after the steps above nothing writes
   * unbound values any more, so one that shows up then was put there by someone, and binding it would make it work.
   * Remove that factor and have the user enrol again.
   */
  bindTotpSecrets(opts?: { dryRun?: boolean }): Promise<BindTotpSecretsResult>;
  /** Public JWKS for asymmetric algs (empty keys array for HS256). Shared by all tenants. */
  getJwks(): Promise<{ keys: Record<string, unknown>[] }>;
}
