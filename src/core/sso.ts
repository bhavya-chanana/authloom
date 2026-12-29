/**
 * Enterprise SSO: each tenant's own OIDC identity providers.
 *
 * The protocol steps (discovery, PKCE, state, nonce, code exchange, ID token validation) are the ones `createOAuth`
 * uses (src/oauth/protocol.ts). What differs is who the identity belongs to: a connection belongs to one tenant, its
 * identities are stored as accounts with provider `sso:<connectionId>` (unique per tenant, provider and `sub`), and
 * an identity is only ever matched against users of that same tenant.
 */
import { AdapterConflictError } from "../adapter.js";
import type { Sso, SsoAuthorizationState, SsoCallbackInput, SsoCallbackResult, SsoConnectionInput, SsoConnectionPatch } from "../config.js";
import { AuthloomError } from "../errors.js";
import { isMultiTenantMicrosoftIssuer, MICROSOFT_LOGIN_HOST } from "../oauth/providers.js";
import type { OAuthProvider } from "../oauth/types.js";
import type { OidcProtocol } from "../oauth/protocol.js";
import type { PublicSsoConnection, RequestContext, SsoConnection, SsoTokenEndpointAuthMethod, User } from "../types.js";
import type { AuthloomInternals } from "./context.js";
import { isValidEmail, normalizeEmail } from "./email.js";
import { applyAutoJoin, assertSignUpAllowed, emailDomain, scrubUnverifiedCredentials } from "./org.js";
import { createSecretBox, type SecretBox } from "./secret-box.js";

const DEFAULT_SCOPES = ["openid", "email", "profile"];
const MAX_NAME = 200;
const MAX_ID = 512;
const MAX_SECRET = 4096;
const MAX_URL = 2048;
const MAX_SCOPES = 50;
const MAX_CONNECTIONS = 50;
/** Discovery documents are refreshed this often, so an identity provider that moves its endpoints is picked up. */
const DISCOVERY_TTL_MS = 3_600_000;
/** RFC 6749 scope-token: visible ASCII without space, double quote and backslash. */
const SCOPE_TOKEN = /^[\x21\x23-\x5B\x5D-\x7E]+$/;
const UPDATE_KEYS = new Set(["name", "clientId", "clientSecret", "tokenEndpointAuthMethod", "scopes", "enabled"]);

const bad = (message: string): AuthloomError => new AuthloomError("INVALID_REQUEST", message);
const notFound = (): AuthloomError => new AuthloomError("SSO_CONNECTION_NOT_FOUND", "SSO connection not found");
const invalidState = (): AuthloomError => new AuthloomError("OAUTH_ERROR", "Invalid SSO state");

const isLoopbackHost = (host: string): boolean => host === "localhost" || host === "[::1]" || /^127(\.\d{1,3}){3}$/.test(host);

/** The tenant's single protocol client per `createAuthloom`, loaded on first use so core never pulls in oauth4webapi otherwise. */
const protocols = new WeakMap<AuthloomInternals, Promise<OidcProtocol>>();
function protocolFor(internals: AuthloomInternals): Promise<OidcProtocol> {
  let p = protocols.get(internals);
  if (!p) {
    p = Promise.all([import("../oauth/protocol.js"), import("../oauth/safe-fetch.js")]).then(([m, s]) =>
      m.createOidcProtocol({
        // A custom fetch is the integrator's own and bypasses the egress guard.
        fetch: internals.config.sso?.fetch ?? s.createSafeFetch({ allowPrivate: internals.config.sso?.allowPrivateNetwork === true }),
        allowInsecureRequests: internals.config.sso?.allowInsecureRequests,
        now: internals.now,
        discoveryTtlMs: DISCOVERY_TTL_MS,
      }),
    );
    protocols.set(internals, p);
  }
  return p;
}

/**
 * https, or http only for a loopback host. No credentials, query or fragment. Multi-tenant Microsoft endpoints
 * (common, organizations, consumers) are refused: any Entra tenant could then sign in. Used when a connection is
 * saved and again before every login, so a row written by other means fails closed too.
 */
function assertIssuer(raw: unknown): string {
  if (typeof raw !== "string" || raw.trim().length === 0 || raw.length > MAX_URL) throw bad("issuer must be a URL");
  const issuer = raw.trim();
  let u: URL;
  try {
    u = new URL(issuer);
  } catch {
    throw bad("issuer must be a URL");
  }
  if (u.username || u.password || u.search || u.hash) throw bad("issuer must not contain credentials, a query or a fragment");
  if (u.protocol === "http:") {
    if (!isLoopbackHost(u.hostname)) throw bad("issuer must use https (http is only allowed for localhost)");
  } else if (u.protocol !== "https:") {
    throw bad("issuer must use https");
  }
  if (u.origin === MICROSOFT_LOGIN_HOST && /^\/(common|organizations|consumers)(\/|$)/i.test(u.pathname)) {
    throw bad("Multi-tenant Microsoft issuers are not allowed; use your Entra tenant's own issuer");
  }
  if (isMultiTenantMicrosoftIssuer(issuer)) throw bad("Multi-tenant Microsoft issuers are not allowed; use your Entra tenant's own issuer");
  return issuer;
}

/** The absolute callback URL registered with the identity provider: https, or http for loopback; no credentials or fragment. */
function assertRedirectUri(raw: unknown): string {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > MAX_URL) throw bad("redirectUri must be an absolute URL");
  let u: URL;
  try {
    u = new URL(raw);
  } catch {
    throw bad("redirectUri must be an absolute URL");
  }
  if (u.username || u.password || u.hash) throw bad("redirectUri must not contain credentials or a fragment");
  if (u.protocol === "http:" ? !isLoopbackHost(u.hostname) : u.protocol !== "https:") throw bad("redirectUri must use https (http is only allowed for localhost)");
  return raw;
}

const sameIssuer = (a: unknown, b: string): boolean => {
  if (typeof a !== "string") return false;
  try {
    return new URL(a).href === new URL(b).href;
  } catch {
    return false;
  }
};

function name(v: unknown): string {
  if (typeof v !== "string" || v.trim().length === 0 || v.trim().length > MAX_NAME) throw bad(`name must be a non-empty string of at most ${MAX_NAME} characters`);
  return v.trim();
}
function clientId(v: unknown): string {
  if (typeof v !== "string" || v.trim().length === 0 || v.length > MAX_ID) throw bad(`clientId must be a non-empty string of at most ${MAX_ID} characters`);
  return v;
}
function clientSecret(v: unknown): string {
  if (typeof v !== "string" || v.length === 0 || v.length > MAX_SECRET) throw bad(`clientSecret must be a non-empty string of at most ${MAX_SECRET} characters`);
  return v;
}
function authMethod(v: unknown): SsoTokenEndpointAuthMethod {
  if (v !== "client_secret_basic" && v !== "client_secret_post") throw bad('tokenEndpointAuthMethod must be "client_secret_basic" or "client_secret_post"');
  return v;
}
function enabled(v: unknown): boolean {
  if (typeof v !== "boolean") throw bad("enabled must be a boolean");
  return v;
}
/** Deduplicated scope tokens, always starting with `openid`. */
function scopes(v: unknown): string[] {
  if (!Array.isArray(v) || v.length > MAX_SCOPES) throw bad(`scopes must be an array of at most ${MAX_SCOPES} scope names`);
  const out = ["openid"];
  for (const s of v) {
    if (typeof s !== "string" || !SCOPE_TOKEN.test(s) || s.length > 200) throw bad("scopes must be an array of scope names without spaces");
    if (!out.includes(s)) out.push(s);
  }
  return out;
}

export function toPublicSsoConnection(c: SsoConnection): PublicSsoConnection {
  const { clientSecret: secret, ...rest } = c;
  return { ...rest, scopes: [...rest.scopes], hasClientSecret: secret !== null };
}

export function createSso(internals: AuthloomInternals, tenantId: string): Sso {
  const { adapter, config, now, emit, crypto } = internals;

  let boxMemo: SecretBox | null = null;
  /** Built on first use: needs `secret` or `kms`, which only connections with a client secret require. */
  const box = (): SecretBox => (boxMemo ??= createSecretBox(config.secret, "sso-client", config.kms, internals.cnsa2?.existingData));

  /** The connection, or null when missing or in another tenant. */
  async function own(id: string): Promise<SsoConnection | null> {
    if (typeof id !== "string" || !id) return null;
    const c = await adapter.getSsoConnection(id);
    return c && c.tenantId === tenantId ? c : null;
  }
  /** A connection people may sign in through: it exists in this tenant and is enabled. */
  async function forLogin(id: string): Promise<SsoConnection> {
    const c = await own(id);
    if (!c || !c.enabled || c.type !== "oidc") throw notFound();
    return c;
  }

  async function providerFor(c: SsoConnection, redirectUri: string): Promise<OAuthProvider> {
    assertIssuer(c.issuer);
    // Decrypting needs the key the secret was written with; a wrong or dropped key fails here, with a generic error.
    const secret = c.clientSecret === null ? undefined : await box().decrypt(c.clientSecret, c.id);
    return {
      id: `sso:${c.id}`,
      name: c.name,
      type: "oidc",
      issuer: c.issuer,
      defaultScopes: ["openid"],
      config: {
        clientId: c.clientId,
        ...(secret === undefined ? {} : { clientSecret: secret, tokenEndpointAuthMethod: c.tokenEndpointAuthMethod }),
        redirectUri,
        scopes: c.scopes,
      },
    };
  }

  async function linkAccount(userId: string, c: SsoConnection, sub: string): Promise<void> {
    const t = now();
    try {
      await adapter.createAccount({
        id: crypto.generateId(t.getTime()),
        userId,
        tenantId,
        provider: `sso:${c.id}`,
        providerAccountId: sub,
        accessToken: null,
        refreshToken: null,
        expiresAt: null,
        scope: null,
        createdAt: t,
      });
    } catch (err) {
      if (err instanceof AdapterConflictError) throw new AuthloomError("ACCOUNT_LINK_DENIED", "Identity is already linked");
      throw err;
    }
  }

  return {
    async create(input: SsoConnectionInput) {
      internals.cnsa2?.assertAllowed("sso");
      if (!input || typeof input !== "object") throw bad("SSO connection input is required");
      const issuer = assertIssuer(input.issuer);
      const row = {
        name: name(input.name),
        clientId: clientId(input.clientId),
        secret: input.clientSecret === undefined ? undefined : clientSecret(input.clientSecret),
        scopes: input.scopes === undefined ? [...DEFAULT_SCOPES] : scopes(input.scopes),
        authMethod: input.tokenEndpointAuthMethod === undefined ? ("client_secret_basic" as const) : authMethod(input.tokenEndpointAuthMethod),
        enabled: input.enabled === undefined ? true : enabled(input.enabled),
      };
      if ((await adapter.listSsoConnections(tenantId)).length >= MAX_CONNECTIONS) throw bad(`A tenant may have at most ${MAX_CONNECTIONS} SSO connections`);
      const t = now();
      const id = crypto.generateId(t.getTime());
      const created = await adapter.createSsoConnection({
        id,
        tenantId,
        type: "oidc",
        name: row.name,
        issuer,
        clientId: row.clientId,
        clientSecret: row.secret === undefined ? null : await box().encrypt(row.secret, id),
        scopes: row.scopes,
        tokenEndpointAuthMethod: row.authMethod,
        enabled: row.enabled,
        createdAt: t,
        updatedAt: t,
      });
      await emit({ type: "sso.connection_created", tenantId, connectionId: id });
      return toPublicSsoConnection(created);
    },

    async list() {
      return (await adapter.listSsoConnections(tenantId)).map(toPublicSsoConnection);
    },

    async get(id) {
      const c = await own(id);
      return c ? toPublicSsoConnection(c) : null;
    },

    async update(id, patch: SsoConnectionPatch) {
      const before = await own(id);
      if (!before) throw notFound();
      if (!patch || typeof patch !== "object" || Array.isArray(patch)) throw bad("Patch must be an object");
      for (const k of Object.keys(patch)) {
        if (k === "issuer") throw bad("The issuer cannot be changed: subject ids are only unique per issuer. Create a new connection instead");
        if (!UPDATE_KEYS.has(k)) throw bad(`Unknown SSO connection field: ${k}`);
      }
      const next: Parameters<typeof adapter.updateSsoConnection>[1] = { updatedAt: now() };
      if (patch.name !== undefined) next.name = name(patch.name);
      if (patch.clientId !== undefined) next.clientId = clientId(patch.clientId);
      if (patch.scopes !== undefined) next.scopes = scopes(patch.scopes);
      if (patch.tokenEndpointAuthMethod !== undefined) next.tokenEndpointAuthMethod = authMethod(patch.tokenEndpointAuthMethod);
      if (patch.enabled !== undefined) next.enabled = enabled(patch.enabled);
      if (patch.clientSecret !== undefined) {
        next.clientSecret = patch.clientSecret === null ? null : await box().encrypt(clientSecret(patch.clientSecret), before.id);
      }
      const updated = await adapter.updateSsoConnection(before.id, next);
      if (!updated) throw notFound();
      await emit({ type: "sso.connection_updated", tenantId, connectionId: before.id });
      return toPublicSsoConnection(updated);
    },

    async remove(id) {
      const c = await own(id);
      if (!c) return;
      await adapter.deleteSsoConnection(c.id);
      await emit({ type: "sso.connection_removed", tenantId, connectionId: c.id });
    },

    async authorizationUrl(connectionId, opts) {
      internals.cnsa2?.assertAllowed("sso");
      const c = await forLogin(connectionId);
      const redirectUri = assertRedirectUri(opts?.redirectUri);
      const protocol = await protocolFor(internals);
      const req = await protocol.createAuthorizationRequest(await providerFor(c, redirectUri));
      if (!req.nonce) throw new AuthloomError("OAUTH_ERROR", "Missing nonce");
      const state: SsoAuthorizationState = { connectionId: c.id, state: req.state, codeVerifier: req.codeVerifier, nonce: req.nonce, redirectUri };
      return { url: req.url, state };
    },

    async callback(connectionId, input: SsoCallbackInput, ctx: RequestContext = {}): Promise<SsoCallbackResult> {
      internals.cnsa2?.assertAllowed("sso");
      const c = await forLogin(connectionId);
      const st = input?.state as Partial<SsoAuthorizationState> | undefined;
      if (
        !st ||
        typeof st !== "object" ||
        st.connectionId !== c.id ||
        typeof st.state !== "string" || !st.state ||
        typeof st.codeVerifier !== "string" || !st.codeVerifier ||
        typeof st.nonce !== "string" || !st.nonce
      ) {
        throw invalidState();
      }
      const redirectUri = assertRedirectUri(st.redirectUri);
      const protocol = await protocolFor(internals);
      const x = await protocol.exchange(await providerFor(c, redirectUri), {
        callbackUrl: input.callbackUrl,
        expectedState: st.state,
        codeVerifier: st.codeVerifier,
        nonce: st.nonce,
      });
      const { profile } = x;
      // The signature, audience and nonce are checked by the protocol client; the issuer must also be the configured one.
      if (!x.claims || !sameIssuer(x.claims.iss, c.issuer)) throw new AuthloomError("OAUTH_ERROR", "ID token issuer does not match the SSO connection");

      const provider = `sso:${c.id}`;
      const done = async (userId: string, isNewUser: boolean): Promise<SsoCallbackResult> => ({
        ...(await internals.completeSignIn(tenantId, userId, ["sso"], ctx)),
        isNewUser,
        profile,
      });

      // a) a known identity of this connection
      const existing = await adapter.getAccount(tenantId, provider, profile.id);
      if (existing) {
        const user = await adapter.getUserById(existing.userId);
        if (!user || user.tenantId !== tenantId) throw new AuthloomError("USER_NOT_FOUND", "User not found");
        if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
        return done(user.id, false);
      }

      // b) a new identity needs a usable email
      const email = typeof profile.email === "string" ? normalizeEmail(profile.email) : null;
      if (!email || !isValidEmail(email)) throw new AuthloomError("SSO_EMAIL_REQUIRED", "The identity provider returned no usable email address");

      const byEmail = await adapter.getUserByEmail(tenantId, email);
      if (byEmail) {
        // Link only on the provider's word that the address is verified, and only at a domain this tenant proved it
        // owns: the user having verified the address says nothing about whether this identity provider is authoritative for it.
        const domainClaim = await adapter.getVerifiedTenantDomain(emailDomain(email));
        const tenantOwnsDomain = domainClaim?.tenantId === tenantId;
        if (!profile.emailVerified || !tenantOwnsDomain) {
          throw new AuthloomError("ACCOUNT_LINK_DENIED", "An account with this email already exists and cannot be linked to this identity");
        }
        if (byEmail.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
        if (!byEmail.emailVerifiedAt) {
          // Someone may have registered this address with a password before its owner proved control of it. The identity
          // provider has now verified it, so the unverified registrant loses the password, MFA, passkeys and sessions.
          await scrubUnverifiedCredentials(internals, byEmail.id);
          const t = now();
          const verified = await adapter.updateUser(byEmail.id, { emailVerifiedAt: t, passwordHash: null, mfaEnabled: false, updatedAt: t });
          await emit({ type: "user.email_verified", tenantId, userId: byEmail.id });
          if (verified) await applyAutoJoin(internals, tenantId, verified);
        }
        await linkAccount(byEmail.id, c, profile.id);
        return done(byEmail.id, false);
      }

      // c) just-in-time provisioning into this tenant. Only creating an account is gated by the sign-up policy.
      await assertSignUpAllowed(internals, tenantId, email, "sso", { emailVerified: profile.emailVerified });
      const t = now();
      let user: User;
      try {
        user = await adapter.createUser({
          id: crypto.generateId(t.getTime()),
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
      await linkAccount(user.id, c, profile.id);
      await emit({ type: "user.signed_up", tenantId, userId: user.id, method: "sso", ctx });
      await applyAutoJoin(internals, tenantId, user); // no-op unless the provider verified the email
      return done(user.id, true);
    },
  };
}
