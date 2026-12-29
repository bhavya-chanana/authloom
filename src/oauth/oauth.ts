import { AdapterConflictError } from "../adapter.js";
import type { AuthloomTenant } from "../config.js";
import { getInternals } from "../core/context.js";
import { generateId } from "../core/crypto.js";
import { createSecretBox } from "../core/secret-box.js";
import { normalizeEmail, isValidEmail } from "../core/email.js";
import { applyAutoJoin, assertSignUpAllowed, assertSsoNotRequired, scrubUnverifiedCredentials } from "../core/org.js";
import { AuthloomError } from "../errors.js";
import type { Account, RequestContext, User } from "../types.js";
import { createOidcProtocol, type Exchange } from "./protocol.js";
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

export const createOAuth: CreateOAuth = (auth: AuthloomTenant, options) => {
  const internals = getInternals(auth);
  internals.cnsa2?.assertAllowed("social-login");
  const adapter = internals.adapter;
  const tenantId = auth.tenantId;
  const now = internals.now;
  const linking = options.accountLinking ?? "verified-email";
  const storeTokens = options.storeTokens === true;
  // Fail fast on a missing/short secret; distinct HKDF label so TOTP and OAuth ciphertexts aren't interchangeable.
  const box = storeTokens ? createSecretBox(internals.config.secret, "oauth-tokens", internals.config.kms, internals.cnsa2?.existingData) : null;
  // Discovery, PKCE/state/nonce, code exchange and ID token validation are shared with enterprise SSO.
  const protocol = createOidcProtocol({ fetch: options.fetch, allowInsecureRequests: options.allowInsecureRequests, now });

  const providers = new Map<string, OAuthProvider>();
  for (const p of options.providers) {
    if (providers.has(p.id)) throw new AuthloomError("CONFIG_ERROR", `Duplicate OAuth provider id "${p.id}"`);
    if (p.type === "oidc" && !p.issuer) throw new AuthloomError("CONFIG_ERROR", `OIDC provider "${p.id}" needs an issuer`);
    if (p.type === "oauth2" && (!p.authorizationEndpoint || !p.tokenEndpoint || !p.getProfile)) {
      throw new AuthloomError("CONFIG_ERROR", `OAuth2 provider "${p.id}" needs authorizationEndpoint, tokenEndpoint and getProfile`);
    }
    providers.set(p.id, p);
  }

  function getProvider(id: string): OAuthProvider {
    const p = typeof id === "string" ? providers.get(id) : undefined;
    if (!p) throw new AuthloomError("OAUTH_ERROR", "Unknown OAuth provider");
    return p;
  }

  async function createAuthorizationRequest(providerId: string): Promise<AuthorizationRequest> {
    return protocol.createAuthorizationRequest(getProvider(providerId));
  }

  /** Completes the code exchange and returns the validated profile + tokens. */
  async function exchange(p: OAuthProvider, input: OAuthCallbackInput): Promise<Exchange> {
    return protocol.exchange(p, input);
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

    // Before linking, scrubbing or creating anything: a blocked login must leave no trace.
    await assertSsoNotRequired(internals, tenantId, email);
    const byEmail = await adapter.getUserByEmail(tenantId, email);
    if (byEmail) {
      if (linking === "never" || !profile.emailVerified) {
        throw new AuthloomError("ACCOUNT_LINK_DENIED", "An account with this email already exists; sign in and link this provider from settings");
      }
      if (byEmail.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      if (!byEmail.emailVerifiedAt) {
        // Pre-hijack defence: someone may have registered this address with a password before its owner
        // proved control of it. The provider has now verified the address, so mark it verified, but drop the
        // unverified password, MFA factors, passkeys, linked identities and every existing credential so the registrant loses access.
        await adapter.updateUser(byEmail.id, { emailVerifiedAt: now(), passwordHash: null, mfaEnabled: false, updatedAt: now() });
        await scrubUnverifiedCredentials(internals, byEmail.id);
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
        failedSignIns: 0,
        signInLockedAt: null,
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
