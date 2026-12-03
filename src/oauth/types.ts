import type { AuthloomTenant, SignInResult } from "../config.js";
import type { RequestContext } from "../types.js";

/** Normalized profile every provider maps its user info into. */
export interface OAuthProfile {
  /** Stable provider-side user id (OIDC `sub`, GitHub numeric id as string). */
  id: string;
  email: string | null;
  /** True only when the provider asserts the email is verified. */
  emailVerified: boolean;
  name: string | null;
  image: string | null;
  raw: Record<string, unknown>;
}

export interface OAuthTokens {
  accessToken: string;
  refreshToken: string | null;
  idToken: string | null;
  expiresAt: Date | null;
  scope: string | null;
}

export interface OAuthProviderConfig {
  clientId: string;
  clientSecret?: string;
  /** Absolute callback URL registered with the provider. */
  redirectUri: string;
  /** Extra scopes on top of the provider defaults. */
  scopes?: string[];
  /**
   * How `clientSecret` is sent to the token endpoint. Default "client_secret_post" (accepted by Google, GitHub,
   * Microsoft). Use "client_secret_basic" for clients registered with that method, the OIDC default.
   */
  tokenEndpointAuthMethod?: "client_secret_basic" | "client_secret_post";
}

/**
 * A provider definition. Built-ins: google(), github(), microsoft(), oidc().
 * OIDC providers set `issuer` and are discovered via /.well-known/openid-configuration.
 * Plain OAuth 2.0 providers (GitHub) set explicit endpoints and implement getProfile.
 */
export interface OAuthProvider {
  id: string;
  name: string;
  type: "oidc" | "oauth2";
  config: OAuthProviderConfig;
  /** OIDC issuer URL (type "oidc"). */
  issuer?: string;
  /** Explicit endpoints (type "oauth2"). */
  authorizationEndpoint?: string;
  tokenEndpoint?: string;
  defaultScopes: string[];
  /** Extra authorization request params (e.g. prompt, access_type). */
  authorizationParams?: Record<string, string>;
  /** Fetch/normalize the user profile. OIDC providers default to ID token claims (+ userinfo if needed). */
  getProfile?(tokens: OAuthTokens, ctx: { fetch: typeof fetch }): Promise<OAuthProfile>;
}

export interface AuthorizationRequest {
  url: string;
  state: string;
  codeVerifier: string;
  /** Present for OIDC providers. */
  nonce: string | null;
}

export interface OAuthCallbackInput {
  /** Full callback URL as received (including ?code=&state= or ?error=). */
  callbackUrl: string | URL;
  /** Values the caller stored when creating the authorization request. */
  expectedState: string;
  codeVerifier: string;
  nonce: string | null;
}

/** A session, or an MfaChallenge when the user has MFA on (see SignInResult), plus what the provider said. */
export type OAuthCallbackResult = SignInResult & {
  isNewUser: boolean;
  profile: OAuthProfile;
};

export interface OAuthOptions {
  providers: OAuthProvider[];
  /**
   * How to treat an OAuth identity whose verified email matches an existing user.
   * "verified-email" (default): link when the provider says the email is verified.
   * "never": reject with ACCOUNT_LINK_DENIED.
   */
  accountLinking?: "verified-email" | "never";
  /**
   * Persist provider access/refresh tokens on the account row, encrypted at rest with a key derived from
   * `config.secret` (required, >= 32 chars, when this is on). Default false. The ID token is never stored.
   */
  storeTokens?: boolean;
  /** Custom fetch (tests, proxies). */
  fetch?: typeof fetch;
  /** Allow http:// issuers and endpoints. Tests and local dev only. Default false. */
  allowInsecureRequests?: boolean;
}

export interface OAuth {
  getProvider(id: string): OAuthProvider;
  createAuthorizationRequest(providerId: string): Promise<AuthorizationRequest>;
  handleCallback(providerId: string, input: OAuthCallbackInput, ctx?: RequestContext): Promise<OAuthCallbackResult>;
  /** Link a provider identity to an already signed-in user (e.g. "connect GitHub" in settings). */
  linkAccount(userId: string, providerId: string, input: OAuthCallbackInput): Promise<OAuthProfile>;
  unlinkAccount(userId: string, providerId: string): Promise<void>;
  /**
   * Decrypted provider tokens stored for this user's account with `providerId` in this tenant, or null when
   * there is no such account or no tokens were stored. `idToken` is always null (it is not persisted).
   * Throws CONFIG_ERROR if the stored ciphertext is corrupted or was encrypted with another secret.
   */
  getAccountTokens(userId: string, providerId: string): Promise<OAuthTokens | null>;
}

/**
 * `auth` is the root Authloom (default tenant) or `auth.tenant(id)`: the OAuth client is bound to that
 * tenant, so identities, users and sessions it creates all live there.
 */
export type CreateOAuth = (auth: AuthloomTenant, options: OAuthOptions) => OAuth;
