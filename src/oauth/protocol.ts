/**
 * The OIDC / OAuth 2.0 client protocol steps shared by `createOAuth` (providers configured in code) and
 * enterprise SSO (connections stored per tenant): discovery, PKCE + state + nonce, the code exchange, ID token
 * validation and the profile. It knows nothing about users, accounts or tenants, so who may sign in is decided
 * by each caller.
 */
import * as o from "oauth4webapi";
import { createRemoteJWKSet, customFetch as joseCustomFetch, decodeJwt, jwtVerify } from "jose";
import { AuthloomError } from "../errors.js";
import { isMultiTenantMicrosoftIssuer, MICROSOFT_LOGIN_HOST } from "./providers.js";
import type { AuthorizationRequest, OAuthCallbackInput, OAuthProfile, OAuthProvider, OAuthTokens } from "./types.js";

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISS_PARAM = new RegExp(`^${MICROSOFT_LOGIN_HOST.replace(/\./g, "\\.")}/[0-9a-f-]{36}/v2\\.0$`, "i");
const MS_TEMPLATE_ISSUER = `${MICROSOFT_LOGIN_HOST}/{tenantid}/v2.0`;
const ASYMMETRIC_ALGS = /^(RS|PS|ES)(256|384|512)$|^EdDSA$|^ML-DSA-(44|65|87)$/;

export interface Exchange {
  profile: OAuthProfile;
  tokens: OAuthTokens;
  /** The validated ID token claims (OIDC providers only). */
  claims: o.IDToken | null;
}

export interface OidcProtocolOptions {
  /** Custom fetch (tests, proxies). */
  fetch?: typeof fetch | undefined;
  /** Allow http:// issuers and endpoints. Tests and local dev only. */
  allowInsecureRequests?: boolean | undefined;
  now: () => Date;
  /** How long a discovery document is reused. Default: for the life of the process. */
  discoveryTtlMs?: number;
}

export interface OidcProtocol {
  doFetch: typeof fetch;
  getServer(p: OAuthProvider): Promise<o.AuthorizationServer>;
  createAuthorizationRequest(p: OAuthProvider): Promise<AuthorizationRequest>;
  /** Completes the code exchange and returns the validated profile + tokens. Throws OAUTH_ERROR for every protocol failure. */
  exchange(p: OAuthProvider, input: OAuthCallbackInput): Promise<Exchange>;
}

const FAILED_DISCOVERY_TTL_MS = 30_000;
const truthy = (v: unknown): boolean => v === true || v === "true" || v === 1 || v === "1";
const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);

export function createOidcProtocol(options: OidcProtocolOptions): OidcProtocol {
  const fetchImpl = options.fetch;
  const allowInsecure = options.allowInsecureRequests === true;
  const now = options.now;
  const ttl = options.discoveryTtlMs;

  const httpOptions = () => {
    const opts: Record<symbol, unknown> = {};
    if (fetchImpl) opts[o.customFetch] = fetchImpl;
    if (allowInsecure) opts[o.allowInsecureRequests] = true;
    return opts as never;
  };
  const doFetch: typeof fetch = (input, init) => (fetchImpl ?? fetch)(input, init);

  /** Never leak secrets or provider-supplied free text; keep messages short and actionable. */
  function toError(err: unknown, provider: OAuthProvider): AuthloomError {
    if (err instanceof AuthloomError) return err;
    let msg = "OAuth request failed";
    if (err instanceof o.AuthorizationResponseError) {
      msg = `Authorization failed: ${str(err.error) ?? "unknown_error"}`;
    } else if (err instanceof o.ResponseBodyError) {
      msg = `Token endpoint error: ${str(err.error) ?? "unknown_error"}`;
    } else if (err instanceof o.OperationProcessingError) {
      msg = `OAuth validation failed: ${err.message}`;
    } else if (err instanceof Error && /^JOSE|^JWT|^JWS|^JWK/.test(err.name + (err as { code?: string }).code)) {
      msg = `ID token validation failed: ${err.message}`;
    } else if (err instanceof o.WWWAuthenticateChallengeError) {
      msg = "Provider rejected the access token";
    }
    const secret = provider.config.clientSecret;
    if (secret) msg = msg.split(secret).join("[redacted]");
    return new AuthloomError("OAUTH_ERROR", msg);
  }

  // Caches are keyed by id AND issuer, so a provider definition that points somewhere else never reuses stale metadata.
  const cacheKey = (p: OAuthProvider): string => `${p.id}\0${p.issuer ?? p.tokenEndpoint ?? ""}`;

  // ── discovery (cached per provider) ──
  const asCache = new Map<string, { at: number; failed?: boolean; promise: Promise<o.AuthorizationServer> }>();
  function getServer(p: OAuthProvider): Promise<o.AuthorizationServer> {
    const key = cacheKey(p);
    const cached = asCache.get(key);
    const limit = cached?.failed ? FAILED_DISCOVERY_TTL_MS : ttl;
    if (cached && (limit === undefined || now().getTime() - cached.at < limit)) return cached.promise;
    const entry: { at: number; failed?: boolean; promise: Promise<o.AuthorizationServer> } = { at: now().getTime(), promise: discover(p) };
    asCache.set(key, entry);
    // A failed discovery is remembered briefly so a broken or hostile issuer cannot make every request fetch again.
    entry.promise.catch(() => {
      entry.failed = true;
      entry.at = now().getTime();
    });
    return entry.promise;
  }
  async function discover(p: OAuthProvider): Promise<o.AuthorizationServer> {
    if (p.type === "oauth2") {
      return {
        issuer: new URL(p.tokenEndpoint!).origin,
        authorization_endpoint: p.authorizationEndpoint!,
        token_endpoint: p.tokenEndpoint!,
      };
    }
    const issuer = new URL(p.issuer!);
    const res = await o.discoveryRequest(issuer, { algorithm: "oidc", ...(httpOptions() as object) });
    if (isMultiTenantMicrosoftIssuer(p.issuer)) {
      // Discovery for the multi-tenant endpoints advertises a literal "{tenantid}" template issuer.
      // Require exactly that template; the real issuer is derived per token (see tenantServer).
      if (res.status !== 200) throw new AuthloomError("OAUTH_ERROR", "OIDC discovery failed");
      const doc = (await res.json()) as o.AuthorizationServer;
      if (doc.issuer !== MS_TEMPLATE_ISSUER) throw new AuthloomError("OAUTH_ERROR", "Unexpected issuer in discovery document");
      return doc;
    }
    return o.processDiscoveryResponse(issuer, res);
  }

  /** Multi-tenant Entra only: pin the expected issuer to the tenant in the token, which must be a GUID. */
  function tenantServer(as: o.AuthorizationServer, tid: unknown): o.AuthorizationServer {
    if (typeof tid !== "string" || !GUID.test(tid)) throw new AuthloomError("OAUTH_ERROR", "ID token has no valid tenant id");
    return { ...as, issuer: `${MICROSOFT_LOGIN_HOST}/${tid.toLowerCase()}/v2.0` };
  }

  const jwksCache = new Map<string, ReturnType<typeof createRemoteJWKSet>>();
  function jwksFor(p: OAuthProvider, as: o.AuthorizationServer) {
    if (!as.jwks_uri) throw new AuthloomError("OAUTH_ERROR", "Provider has no jwks_uri");
    const uri = new URL(as.jwks_uri);
    if (uri.protocol !== "https:" && !(allowInsecure && uri.protocol === "http:")) throw new AuthloomError("OAUTH_ERROR", "jwks_uri must use https");
    const key = `${cacheKey(p)}\0${as.jwks_uri}`;
    let jwks = jwksCache.get(key);
    if (!jwks) {
      jwks = createRemoteJWKSet(uri, { [joseCustomFetch]: doFetch as never });
      jwksCache.set(key, jwks);
    }
    return jwks;
  }

  const clientFor = (p: OAuthProvider): o.Client => ({ client_id: p.config.clientId });
  const clientAuthFor = (p: OAuthProvider): o.ClientAuth =>
    !p.config.clientSecret
      ? o.None()
      : p.config.tokenEndpointAuthMethod === "client_secret_basic"
        ? o.ClientSecretBasic(p.config.clientSecret)
        : o.ClientSecretPost(p.config.clientSecret);

  function scopesFor(p: OAuthProvider): string {
    return [...new Set([...p.defaultScopes, ...(p.config.scopes ?? [])])].join(" ");
  }

  async function createAuthorizationRequest(p: OAuthProvider): Promise<AuthorizationRequest> {
    try {
      const as = await getServer(p);
      if (!as.authorization_endpoint) throw new AuthloomError("OAUTH_ERROR", "Provider has no authorization endpoint");
      const codeVerifier = o.generateRandomCodeVerifier();
      const state = o.generateRandomState();
      const nonce = p.type === "oidc" ? o.generateRandomNonce() : null;
      const url = new URL(as.authorization_endpoint);
      // Provider-specific extras go first so they can never override the security parameters.
      for (const [k, v] of Object.entries(p.authorizationParams ?? {})) url.searchParams.set(k, v);
      url.searchParams.set("client_id", p.config.clientId);
      url.searchParams.set("redirect_uri", p.config.redirectUri);
      url.searchParams.set("response_type", "code");
      url.searchParams.set("scope", scopesFor(p));
      url.searchParams.set("state", state);
      url.searchParams.set("code_challenge", await o.calculatePKCECodeChallenge(codeVerifier));
      url.searchParams.set("code_challenge_method", "S256");
      if (nonce) url.searchParams.set("nonce", nonce);
      return { url: url.toString(), state, codeVerifier, nonce };
    } catch (err) {
      throw toError(err, p);
    }
  }

  async function claimsToProfile(
    p: OAuthProvider,
    as: o.AuthorizationServer,
    claims: o.IDToken,
    tokens: o.TokenEndpointResponse,
  ): Promise<OAuthProfile> {
    let data: Record<string, unknown> = { ...claims };
    if (!str(data.email) && as.userinfo_endpoint && tokens.access_token) {
      const res = await o.userInfoRequest(as, clientFor(p), tokens.access_token, httpOptions());
      const info = await o.processUserInfoResponse(as, clientFor(p), claims.sub, res);
      data = { ...info, ...data, email: info.email, email_verified: info.email_verified };
    }
    const fromMicrosoft = !!as.issuer.startsWith(`${MICROSOFT_LOGIN_HOST}/`);
    const email = str(data.email);
    return {
      id: claims.sub,
      email,
      // Entra's `email` claim is not proof of ownership: only xms_edov (or an explicit email_verified) counts.
      emailVerified: !!email && (truthy(data.email_verified) || (fromMicrosoft && truthy(data.xms_edov))),
      name: str(data.name),
      image: str(data.picture),
      raw: data,
    };
  }

  async function exchange(p: OAuthProvider, input: OAuthCallbackInput): Promise<Exchange> {
    try {
      if (!input || typeof input.expectedState !== "string" || !input.expectedState) {
        throw new AuthloomError("OAUTH_ERROR", "Missing expected state");
      }
      if (typeof input.codeVerifier !== "string" || !input.codeVerifier) {
        throw new AuthloomError("OAUTH_ERROR", "Missing code verifier");
      }
      const isOidc = p.type === "oidc";
      if (isOidc && !input.nonce) throw new AuthloomError("OAUTH_ERROR", "Missing nonce");

      let as = await getServer(p);
      const client = clientFor(p);
      let callback: URL;
      try {
        callback = new URL(input.callbackUrl);
      } catch {
        throw new AuthloomError("OAUTH_ERROR", "Invalid callback URL");
      }

      const multiTenant = isMultiTenantMicrosoftIssuer(p.issuer);
      if (multiTenant) {
        const iss = callback.searchParams.get("iss");
        if (iss !== null) {
          if (!ISS_PARAM.test(iss)) throw new AuthloomError("OAUTH_ERROR", "Unexpected issuer in callback");
          as = { ...as, issuer: iss.toLowerCase() };
        }
      }
      const params = o.validateAuthResponse(as, client, callback, input.expectedState);

      const response = await o.authorizationCodeGrantRequest(
        as,
        client,
        clientAuthFor(p),
        params,
        p.config.redirectUri,
        input.codeVerifier,
        httpOptions(),
      );

      if (multiTenant) {
        let tid: unknown;
        try {
          const body = (await response.clone().json()) as { id_token?: unknown };
          // Unverified peek, used only to pick the expected issuer. The signed iss must equal it.
          tid = typeof body.id_token === "string" ? decodeJwt(body.id_token).tid : undefined;
        } catch {
          tid = undefined;
        }
        as = tenantServer(await getServer(p), tid);
      }

      const result = await o.processAuthorizationCodeResponse(as, client, response, {
        expectedNonce: isOidc ? input.nonce! : o.expectNoNonce,
        requireIdToken: isOidc,
      });

      const tokens: OAuthTokens = {
        accessToken: result.access_token,
        refreshToken: result.refresh_token ?? null,
        idToken: result.id_token ?? null,
        expiresAt: typeof result.expires_in === "number" ? new Date(now().getTime() + result.expires_in * 1000) : null,
        scope: result.scope ?? null,
      };

      let profile: OAuthProfile;
      let validated: o.IDToken | null = null;
      if (isOidc) {
        const claims = o.getValidatedIdTokenClaims(result);
        if (!claims || !claims.sub || !tokens.idToken) throw new AuthloomError("OAUTH_ERROR", "ID token missing");
        validated = claims;
        // oauth4webapi trusts the TLS channel for the ID token signature; verify it against the JWKS as well.
        const algs = (as.id_token_signing_alg_values_supported ?? ["RS256"]).filter((a) => ASYMMETRIC_ALGS.test(a));
        await jwtVerify(tokens.idToken, jwksFor(p, as), {
          issuer: as.issuer,
          audience: p.config.clientId,
          algorithms: algs,
        });
        profile = p.getProfile ? await p.getProfile(tokens, { fetch: doFetch }) : await claimsToProfile(p, as, claims, result);
      } else {
        profile = await p.getProfile!(tokens, { fetch: doFetch });
      }
      if (!profile || typeof profile.id !== "string" || !profile.id) throw new AuthloomError("OAUTH_ERROR", "Provider returned no user id");
      return { profile, tokens, claims: validated };
    } catch (err) {
      throw toError(err, p);
    }
  }

  return { doFetch, getServer, createAuthorizationRequest, exchange };
}
