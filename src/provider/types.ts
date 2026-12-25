/**
 * Phase 4: Authloom as an OAuth 2.1 / OpenID Connect provider, so your other apps sign in through it.
 *
 * Endpoint layout (what framework adapters mount and what discovery advertises), per tenant issuer
 * `iss = issuerFor(tenantId)` (default tenant: config.jwt.issuer; others: `${issuer}/t/${tenantId}`):
 *   {iss}/.well-known/openid-configuration   discovery
 *   {iss}/.well-known/jwks.json              JWKS
 *   {iss}/oauth2/authorize                   authorization endpoint (GET)
 *   {iss}/oauth2/token                       token endpoint (POST, form-encoded)
 *   {iss}/oauth2/userinfo                    userinfo (GET/POST, Bearer)
 *   {iss}/oauth2/revoke                      RFC 7009 (POST)
 *   {iss}/oauth2/introspect                  RFC 7662 (POST, client auth required)
 *   {iss}/oauth2/logout                      RP-initiated logout (GET)
 *
 * Interaction model: the authorize endpoint is stateless. When the user must sign in or consent,
 * authorize() tells the framework adapter where to send the browser (your login/consent pages) with a
 * `returnTo` URL; after your page signs the user in (session cookie) or records consent, the browser
 * goes back to `returnTo` and authorize() runs again with the session.
 */
import type { AuthMethod, ClientAuthMethod, GrantType, Json, OAuthClient } from "../types.js";

export interface ProviderOptions {
  /** Your login page. Receives `returnTo` (absolute authorize URL to come back to) and `tenantId`. */
  loginUrl: (args: { tenantId: string; returnTo: string; loginHint: string | null; prompt: string | null }) => string;
  /** Your consent page. Receives a signed `consentToken` describing the request. */
  consentUrl: (args: { tenantId: string; consentToken: string; returnTo: string }) => string;
  /** Default 60 s. */
  authorizationCodeTtlSeconds?: number;
  /** Default 3600 s. */
  idTokenTtlSeconds?: number;
  /** Access token lifetime for client tokens. Default: config.jwt.accessTokenTtlSeconds (900 s). */
  accessTokenTtlSeconds?: number;
  /** Refresh tokens for clients with offline_access. Default: config.refreshToken.ttlSeconds (30 days). */
  refreshTokenTtlSeconds?: number;
  /** Scopes beyond the OIDC ones that clients may be allowed to request (e.g. "api:read"). */
  extraScopes?: string[];
  /**
   * Tie each client refresh token to the session that authorized it, so signing that session out (`signOut`, the sign-out
   * and logout routes) revokes it, and a code whose session has ended gives no tokens. A session that expires on its own
   * revokes nothing, and signing out of a newer session does not reach tokens from an earlier one. Default false: OpenID Connect
   * Back-Channel Logout 1.0 section 2.7 says refresh tokens granted with offline_access normally survive a logout. Applies
   * to refresh tokens issued while it is on. Needs `ProviderSessionInfo.sessionId` and an adapter that stores
   * `AuthorizationCode.sessionId` (authloom's own do); without either, sign-ins of clients fail. Deploy this version to
   * every instance before you turn it on: codes issued by an older one name no session.
   */
  revokeOnSignOut?: boolean;
  /** Audience of access tokens issued to clients. Default: config.jwt.audience. */
  accessTokenAudience?: string | string[];
  /** Add custom claims to ID tokens and userinfo (e.g. roles). Return only JSON values. */
  extraClaims?: (args: { tenantId: string; userId: string; clientId: string; scopes: string[] }) => Promise<Record<string, Json>> | Record<string, Json>;
}

export interface CreateClientInput {
  name: string;
  redirectUris: string[];
  postLogoutRedirectUris?: string[];
  /** Default ["authorization_code", "refresh_token"]. */
  grantTypes?: GrantType[];
  /** Default ["openid", "profile", "email"]. */
  scopes?: string[];
  /** "none" makes a public client (PKCE only, no secret). Default "client_secret_basic". */
  tokenEndpointAuthMethod?: ClientAuthMethod;
  /**
   * Skip the consent screen: only for apps you own. Default false. Changed from true to false, users are asked at their next
   * sign-in to the app; until then its unredeemed codes and refresh tokens are refused. With `jwt.checkRevocation`,
   * access tokens it already holds are refused for good.
   */
  firstParty?: boolean;
  metadata?: Record<string, Json>;
}

export type PublicOAuthClient = Omit<OAuthClient, "secretHash">;

export interface ClientAdmin {
  /** Returns the client and, for confidential clients, the secret (shown once). */
  create(input: CreateClientInput): Promise<{ client: PublicOAuthClient; clientSecret: string | null }>;
  get(clientId: string): Promise<PublicOAuthClient | null>;
  list(): Promise<PublicOAuthClient[]>;
  update(clientId: string, patch: Partial<CreateClientInput>): Promise<PublicOAuthClient>;
  rotateSecret(clientId: string): Promise<{ clientSecret: string }>;
  /** Deletes the client and revokes everything issued to it. */
  delete(clientId: string): Promise<void>;
}

/** The signed-in user as the framework adapter sees them (from the Authloom session cookie). */
export interface ProviderSessionInfo {
  userId: string;
  /** When the user authenticated (session.createdAt). */
  authTime: Date;
  amr: AuthMethod[];
  /**
   * session.id. The framework adapters always set it. `revokeOnSignOut` requires it; unless `jwt.checkRevocation` is false, userinfo
   * and introspection refuse access tokens of a sign-in without it, unless a refresh token was issued too.
   */
  sessionId?: string;
}

export type AuthorizeResult =
  /** Send the browser here (302). Either the client's redirect_uri with code/error, or nothing else. */
  | { type: "redirect"; url: string }
  /** Send the browser to your login page (already built with loginUrl). */
  | { type: "login"; url: string }
  /** Send the browser to your consent page (already built with consentUrl). */
  | { type: "consent"; url: string }
  /** The request can't be redirected safely (unknown client, bad redirect_uri). Show an error page. */
  | { type: "error"; status: number; error: string; errorDescription: string };

export interface ConsentRequest {
  clientId: string;
  clientName: string;
  userId: string;
  /** Scopes the client asked for that the user hasn't granted yet. */
  scopes: string[];
  /** Absolute authorize URL to return to after consent. */
  returnTo: string;
  expiresAt: Date;
}

/** Generic HTTP-ish result so every framework adapter maps it the same way. */
export interface EndpointResponse {
  status: number;
  headers: Record<string, string>;
  /** JSON body (already an object) or null for empty. */
  body: Record<string, unknown> | null;
}

export interface EndpointRequest {
  /** Form or query parameters. */
  params: Record<string, string | undefined>;
  /** Raw Authorization header, if any. */
  authorization?: string | null;
  /** Client IP, used to throttle client authentication at token/revoke/introspect. */
  ip?: string | null;
}

export interface ProviderTenant {
  readonly tenantId: string;
  readonly issuer: string;
  clients: ClientAdmin;
  discovery(): Record<string, unknown>;
  /**
   * Handle GET {iss}/oauth2/authorize. `requestUrl` is the full URL as received; `session` is the current
   * Authloom session for this tenant or null.
   */
  authorize(requestUrl: string | URL, session: ProviderSessionInfo | null): Promise<AuthorizeResult>;
  /** Decode and verify a consentToken from your consent page. */
  getConsentRequest(consentToken: string): Promise<ConsentRequest>;
  /** Record the user's approval (or denial) and get the URL to send the browser to next. */
  submitConsent(consentToken: string, decision: { approved: boolean; userId: string }): Promise<{ url: string }>;
  token(req: EndpointRequest): Promise<EndpointResponse>;
  /** params is the POST form body only: never pass URL query parameters (a token in the URL leaks into logs). */
  userinfo(req: EndpointRequest): Promise<EndpointResponse>;
  revoke(req: EndpointRequest): Promise<EndpointResponse>;
  introspect(req: EndpointRequest): Promise<EndpointResponse>;
  /**
   * RP-initiated logout. Validates id_token_hint and post_logout_redirect_uri. The framework adapter
   * then clears the Authloom session cookie (`signOutUserId` tells it whose) and redirects to `url`.
   */
  endSession(req: EndpointRequest): Promise<{ url: string | null; signOutUserId: string | null }>;
  /** Users can revoke an app's access from your account settings. */
  listConsents(userId: string): Promise<Array<{ clientId: string; clientName: string; scopes: string[]; updatedAt: Date }>>;
  /** Ends the app's consent and refresh tokens. Codes of this user not redeemed yet (they live a minute) stop working for every app. */
  revokeConsent(userId: string, clientId: string): Promise<void>;
}

export interface Provider extends ProviderTenant {
  /** Same API for another tenant. */
  tenant(tenantId: string): ProviderTenant;
}
