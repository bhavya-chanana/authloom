import * as o from "oauth4webapi";
import { AdapterConflictError } from "../adapter.js";
import type { AuthloomTenant } from "../config.js";
import { getInternals } from "../core/context.js";
import { generateId } from "../core/crypto.js";
import { createSecretBox } from "../core/secret-box.js";
import { normalizeEmail, isValidEmail } from "../core/email.js";
import { applyAutoJoin, assertSignUpAllowed } from "../core/org.js";
import { AuthloomError } from "../errors.js";
import type { Account, RequestContext, User } from "../types.js";
import { jwtVerify, createRemoteJWKSet, customFetch as joseCustomFetch, decodeJwt } from "jose";
import { isMultiTenantMicrosoftIssuer, MICROSOFT_LOGIN_HOST } from "./providers.js";
import type {
  AuthorizationRequest,
  CreateOAuth,
  OAuth,
  OAuthCallbackInput,
  OAuthCallbackResult,
  OAuthProfile,
  OAuthProvider,
  OAuthTokens,
} from "./types.js";

const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const ISS_PARAM = new RegExp(`^${MICROSOFT_LOGIN_HOST.replace(/\./g, "\\.")}/[0-9a-f-]{36}/v2\\.0$`, "i");
const MS_TEMPLATE_ISSUER = `${MICROSOFT_LOGIN_HOST}/{tenantid}/v2.0`;
const ASYMMETRIC_ALGS = /^(RS|PS|ES)(256|384|512)$|^EdDSA$/;

interface Exchange {
  profile: OAuthProfile;
  tokens: OAuthTokens;
}

const truthy = (v: unknown): boolean => v === true || v === "true" || v === 1 || v === "1";
const str = (v: unknown): string | null => (typeof v === "string" && v.length > 0 ? v : null);

export const createOAuth: CreateOAuth = (auth: AuthloomTenant, options) => {
  const internals = getInternals(auth);
  const adapter = internals.adapter;
  const tenantId = auth.tenantId;
  const now = internals.now;
  const fetchImpl = options.fetch;
  const allowInsecure = options.allowInsecureRequests === true;
  const linking = options.accountLinking ?? "verified-email";
  const storeTokens = options.storeTokens === true;
  // Fail fast on a missing/short secret; distinct HKDF label so TOTP and OAuth ciphertexts aren't interchangeable.
  const box = storeTokens ? createSecretBox(internals.config.secret, "oauth-tokens", internals.config.kms) : null;

  const providers = new Map<string, OAuthProvider>();
  for (const p of options.providers) {
    if (providers.has(p.id)) throw new AuthloomError("CONFIG_ERROR", `Duplicate OAuth provider id "${p.id}"`);
    if (p.type === "oidc" && !p.issuer) throw new AuthloomError("CONFIG_ERROR", `OIDC provider "${p.id}" needs an issuer`);
    if (p.type === "oauth2" && (!p.authorizationEndpoint || !p.tokenEndpoint || !p.getProfile)) {
      throw new AuthloomError("CONFIG_ERROR", `OAuth2 provider "${p.id}" needs authorizationEndpoint, tokenEndpoint and getProfile`);
    }
    providers.set(p.id, p);
  }

  const httpOptions = () => {
    const opts: Record<symbol, unknown> = {};
    if (fetchImpl) opts[o.customFetch] = fetchImpl;
    if (allowInsecure) opts[o.allowInsecureRequests] = true;
    return opts as never;
  };
  const doFetch: typeof fetch = (input, init) => (fetchImpl ?? fetch)(input, init);

  function getProvider(id: string): OAuthProvider {
    const p = typeof id === "string" ? providers.get(id) : undefined;
    if (!p) throw new AuthloomError("OAUTH_ERROR", "Unknown OAuth provider");
    return p;
  }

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

  // ── discovery (cached per provider) ──
  const asCache = new Map<string, Promise<o.AuthorizationServer>>();
  function getServer(p: OAuthProvider): Promise<o.AuthorizationServer> {
    let cached = asCache.get(p.id);
    if (!cached) {
      cached = discover(p);
      asCache.set(p.id, cached);
      cached.catch(() => asCache.delete(p.id));
    }
    return cached;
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
    let jwks = jwksCache.get(p.id);
    if (!jwks) {
      if (!as.jwks_uri) throw new AuthloomError("OAUTH_ERROR", "Provider has no jwks_uri");
      jwks = createRemoteJWKSet(new URL(as.jwks_uri), fetchImpl ? { [joseCustomFetch]: fetchImpl as never } : {});
      jwksCache.set(p.id, jwks);
    }
    return jwks;
  }

  const clientFor = (p: OAuthProvider): o.Client => ({ client_id: p.config.clientId });
  const clientAuthFor = (p: OAuthProvider): o.ClientAuth =>
    p.config.clientSecret ? o.ClientSecretPost(p.config.clientSecret) : o.None();

  function scopesFor(p: OAuthProvider): string {
    return [...new Set([...p.defaultScopes, ...(p.config.scopes ?? [])])].join(" ");
  }

  async function createAuthorizationRequest(providerId: string): Promise<AuthorizationRequest> {
    const p = getProvider(providerId);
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

  /** Completes the code exchange and returns the validated profile + tokens. */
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
      if (isOidc) {
        const claims = o.getValidatedIdTokenClaims(result);
        if (!claims || !claims.sub || !tokens.idToken) throw new AuthloomError("OAUTH_ERROR", "ID token missing");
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
      return { profile, tokens };
    } catch (err) {
      throw toError(err, p);
    }
  }

  // Provider tokens are encrypted at rest (versioned AES-256-GCM tokens, optionally envelope-encrypted via `kms`). The ID token is not persisted.
  // Each ciphertext is bound (AAD) to its tenant, provider identity and field, so a row's ciphertext can't be
  // moved to another account or swapped between the access and refresh columns.
  const tokenAad = (provider: string, providerAccountId: string, field: "access" | "refresh") =>
    JSON.stringify([tenantId, provider, providerAccountId, field]);
  const tokenFields = async (t: OAuthTokens, provider: string, providerAccountId: string) => ({
    accessToken: await box!.encrypt(t.accessToken, tokenAad(provider, providerAccountId, "access")),
    refreshToken: t.refreshToken === null ? null : await box!.encrypt(t.refreshToken, tokenAad(provider, providerAccountId, "refresh")),
    expiresAt: t.expiresAt,
    scope: t.scope,
  });

  async function createAccountRow(userId: string, p: OAuthProvider, x: Exchange): Promise<Account> {
    const t = now();
    try {
      return await adapter.createAccount({
        id: generateId(t.getTime()),
        userId,
        tenantId,
        provider: p.id,
        providerAccountId: x.profile.id,
        accessToken: null,
        refreshToken: null,
        expiresAt: null,
        scope: null,
        ...(storeTokens ? await tokenFields(x.tokens, p.id, x.profile.id) : {}),
        createdAt: t,
      });
    } catch (err) {
      if (err instanceof AdapterConflictError) throw new AuthloomError("ACCOUNT_LINK_DENIED", "Identity is already linked");
      throw err;
    }
  }

  /**
   * The stored refresh token to keep when the provider didn't send a new one: only if it decrypts for this
   * account. Anything else (plaintext from before encryption, or a ciphertext that isn't this row's) is
   * dropped rather than left in the database. A token encrypted with an older key or KMS key is re-encrypted
   * with the current one.
   */
  async function keepableRefreshToken(acc: Account): Promise<string | null> {
    if (acc.refreshToken === null) return null;
    const aad = tokenAad(acc.provider, acc.providerAccountId, "refresh");
    let plain: string;
    try {
      plain = await box!.decrypt(acc.refreshToken, aad);
    } catch {
      // An envelope value may fail only because the KMS is briefly unreachable: keep it rather than lose the token.
      // Anything else that can't be decrypted (a legacy plaintext value, a dropped secret) is discarded.
      return acc.refreshToken.startsWith("e1.") ? acc.refreshToken : null;
    }
    if (!box!.needsReencrypt(acc.refreshToken)) return acc.refreshToken;
    try {
      return await box!.encrypt(plain, aad);
    } catch {
      // Re-encryption is opportunistic: if the KMS can't wrap right now, keep the value that still decrypts.
      return acc.refreshToken;
    }
  }

  async function refreshStoredTokens(acc: Account, x: Exchange): Promise<void> {
    if (!storeTokens) return;
    await adapter.updateAccount(acc.id, {
      ...(await tokenFields(x.tokens, acc.provider, acc.providerAccountId)),
      refreshToken:
        x.tokens.refreshToken === null
          ? await keepableRefreshToken(acc)
          : await box!.encrypt(x.tokens.refreshToken, tokenAad(acc.provider, acc.providerAccountId, "refresh")),
    });
  }

  async function handleCallback(providerId: string, input: OAuthCallbackInput, ctx?: RequestContext): Promise<OAuthCallbackResult> {
    const p = getProvider(providerId);
    await internals.ensureTenant(tenantId);
    const x = await exchange(p, input);
    const { profile } = x;

    // a) known identity
    const existing = await adapter.getAccount(tenantId, p.id, profile.id);
    if (existing) {
      const user = await adapter.getUserById(existing.userId);
      if (!user || user.tenantId !== tenantId) throw new AuthloomError("USER_NOT_FOUND", "User not found");
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      await refreshStoredTokens(existing, x);
      const r = await auth.completeSignIn(user.id, ["oauth"], ctx);
      return { ...r, isNewUser: false, profile };
    }

    // b/c) new identity: needs a usable email
    const email = profile.email ? normalizeEmail(profile.email) : null;
    if (!email || !isValidEmail(email)) throw new AuthloomError("OAUTH_ERROR", "email required: the provider returned no usable email address");

    const byEmail = await adapter.getUserByEmail(tenantId, email);
    if (byEmail) {
      if (linking === "never" || !profile.emailVerified) {
        throw new AuthloomError("ACCOUNT_LINK_DENIED", "An account with this email already exists; sign in and link this provider from settings");
      }
      if (byEmail.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      if (!byEmail.emailVerifiedAt) {
        // Pre-hijack defence: someone may have registered this address with a password before its owner
        // proved control of it. The provider has now verified the address, so mark it verified, but drop the
        // unverified password, MFA factors, passkeys and every existing credential so the registrant loses access.
        await adapter.updateUser(byEmail.id, { emailVerifiedAt: now(), passwordHash: null, mfaEnabled: false, updatedAt: now() });
        for (const f of await adapter.listMfaFactors(byEmail.id)) await adapter.deleteMfaFactor(f.id);
        await adapter.replaceRecoveryCodes(byEmail.id, []);
        for (const k of await adapter.listPasskeysByUser(byEmail.id)) await adapter.deletePasskey(k.id);
        await auth.signOutEverywhere(byEmail.id);
        const verified = await adapter.getUserById(byEmail.id);
        if (verified) await applyAutoJoin(internals, tenantId, verified);
      }
      await createAccountRow(byEmail.id, p, x);
      const r = await auth.completeSignIn(byEmail.id, ["oauth"], ctx);
      return { ...r, isNewUser: false, profile };
    }

    // Only creating an account is gated: existing identities and users above keep signing in.
    await assertSignUpAllowed(internals, tenantId, email, "oauth", { emailVerified: profile.emailVerified });
    const t = now();
    let user: User;
    try {
      user = await adapter.createUser({
        id: generateId(t.getTime()),
        tenantId,
        email,
        emailVerifiedAt: profile.emailVerified ? t : null,
        passwordHash: null,
        name: profile.name,
        image: profile.image,
        metadata: {},
        mfaEnabled: false,
        disabledAt: null,
        externalId: null,
        createdAt: t,
        updatedAt: t,
      });
    } catch (err) {
      if (err instanceof AdapterConflictError) throw new AuthloomError("ACCOUNT_LINK_DENIED", "An account with this email already exists");
      throw err;
    }
    await createAccountRow(user.id, p, x);
    await internals.emit({ type: "user.signed_up", tenantId, userId: user.id, method: "oauth", ctx: ctx ?? {} });
    await applyAutoJoin(internals, tenantId, user); // no-op unless the provider verified the email
    const r = await auth.completeSignIn(user.id, ["oauth"], ctx);
    return { ...r, isNewUser: true, profile };
  }

  async function linkAccount(userId: string, providerId: string, input: OAuthCallbackInput): Promise<OAuthProfile> {
    const p = getProvider(providerId);
    await internals.ensureTenant(tenantId);
    const user = await adapter.getUserById(userId);
    if (!user || user.tenantId !== tenantId) throw new AuthloomError("USER_NOT_FOUND", "User not found");
    const x = await exchange(p, input);
    const existing = await adapter.getAccount(tenantId, p.id, x.profile.id);
    if (existing) {
      if (existing.userId !== userId) throw new AuthloomError("ACCOUNT_LINK_DENIED", "This identity is linked to another user");
      await refreshStoredTokens(existing, x);
      return x.profile;
    }
    const mine = (await adapter.listAccountsByUser(userId)).filter((a) => a.provider === p.id);
    if (mine.length > 0) throw new AuthloomError("ACCOUNT_LINK_DENIED", `A different ${p.name} account is already linked; unlink it first`);
    await createAccountRow(userId, p, x);
    return x.profile;
  }

  async function unlinkAccount(userId: string, providerId: string): Promise<void> {
    const p = getProvider(providerId);
    await internals.ensureTenant(tenantId);
    const user = await adapter.getUserById(userId);
    if (!user || user.tenantId !== tenantId) throw new AuthloomError("USER_NOT_FOUND", "User not found");
    const accounts = await adapter.listAccountsByUser(userId);
    const targets = accounts.filter((a) => a.provider === p.id);
    if (targets.length === 0) return;
    if (!user.passwordHash && accounts.length === targets.length) {
      throw new AuthloomError("ACCOUNT_LINK_DENIED", "Cannot unlink the only way to sign in; set a password or link another provider first");
    }
    for (const a of targets) await adapter.deleteAccount(a.id);
  }

  async function getAccountTokens(userId: string, providerId: string): Promise<OAuthTokens | null> {
    if (!box) return null;
    const p = getProvider(providerId);
    const accounts = await adapter.listAccountsByUser(userId);
    const acc = accounts.find((a) => a.tenantId === tenantId && a.provider === p.id && a.accessToken !== null);
    if (!acc || acc.accessToken === null) return null;
    return {
      accessToken: await box.decrypt(acc.accessToken, tokenAad(acc.provider, acc.providerAccountId, "access")),
      refreshToken:
        acc.refreshToken === null ? null : await box.decrypt(acc.refreshToken, tokenAad(acc.provider, acc.providerAccountId, "refresh")),
      idToken: null,
      expiresAt: acc.expiresAt,
      scope: acc.scope,
    };
  }

  const api: OAuth = { getAccountTokens, getProvider, createAuthorizationRequest, handleCallback, linkAccount, unlinkAccount };
  return api;
};
