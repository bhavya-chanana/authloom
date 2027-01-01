import { createHash } from "node:crypto";
import type { JWTPayload } from "jose";
import type { Authloom } from "../config.js";
import { getInternals, addSeconds, claimRefreshToken, hasLiveSession, refreshAbsoluteTtl, refreshTokenStands, type AuthloomInternals } from "../core/context.js";
import { timingSafeEqualStr } from "../core/crypto.js";
import type { JwtService } from "../core/jwt.js";
import { ssoConnectionRequiredFor } from "../core/org.js";
import { isAuthloomError, AuthloomError } from "../errors.js";
import type { AuthMethod, Json, OAuthClient, User } from "../types.js";
import { createClientAdmin, supportedScopes } from "./clients.js";
import type {
  AuthorizeResult,
  ConsentRequest,
  EndpointRequest,
  EndpointResponse,
  ProviderOptions,
  ProviderSessionInfo,
  ProviderTenant,
} from "./types.js";
import {
  BASIC_CHALLENGE,
  bearerChallenge,
  jsonResponse,
  oauthError,
  parseBasic,
  parseBearer,
  parseScope,
  signKwAfter,
  USER_SCOPES,
  withParams,
} from "./util.js";

const DAY = 86_400;
const CONSENT_AUD = "authloom:consent";
const CONSENT_TYP = "al-consent+jwt";
const AT_TYP = "at+jwt";
const AL_AFTER_MAX_AGE = 600;
const RESERVED_CLAIMS = new Set(["iss", "sub", "aud", "exp", "iat", "nbf", "jti", "nonce", "at_hash", "auth_time", "azp", "amr", "tid", "scope", "client_id", "acr", "sid", "al_rt", "al_sid", "al_con"]);
const ACR_MFA = "urn:authloom:acr:mfa";
const ACR_SFA = "urn:authloom:acr:sfa";
// Passkey sign-ins require user verification (src/core/passkeys.ts), so "hwk" means possession plus
// PIN/biometric, which is multi-factor.
const acrFor = (amr: AuthMethod[]) => (amr.includes("otp") || amr.includes("hwk") ? ACR_MFA : ACR_SFA);

const sec = (d: Date) => Math.floor(d.getTime() / 1000);

type ClientAuth = { ok: true; client: OAuthClient } | { ok: false; response: EndpointResponse };

export function createProviderTenant(auth: Authloom, options: ProviderOptions, tenantId: string): ProviderTenant {
  const internals: AuthloomInternals = getInternals(auth);
  const { adapter, crypto } = internals;
  const config = internals.config;
  const issuer = internals.issuerFor(tenantId)!;
  // With a rotated secret list the current (first) secret signs short-lived provider state.
  const secret = Array.isArray(config.secret) ? config.secret[0]! : config.secret!;
  // The marker lives 10 minutes; with "migrate" one signed just before `cnsa2` was turned on is still good.
  const cnsa2 = internals.cnsa2?.existingData;
  const afterHashes = cnsa2 === "migrate" ? (["sha384", "sha256"] as const) : cnsa2 ? (["sha384"] as const) : (["sha256"] as const);
  const signAfter = (clientId: string, ts: number, hash: "sha256" | "sha384" = afterHashes[0]) => signKwAfter(hash, secret, tenantId, clientId, ts);
  const now = () => internals.now();
  const accessAudience = options.accessTokenAudience ?? config.jwt!.audience;
  const accessTtl = options.accessTokenTtlSeconds ?? config.jwt!.accessTokenTtlSeconds ?? 900;
  const idTtl = options.idTokenTtlSeconds ?? 3600;
  const refreshTtl = options.refreshTokenTtlSeconds ?? config.refreshToken?.ttlSeconds ?? 30 * DAY;
  const refreshAbsolute = refreshAbsoluteTtl(config, refreshTtl);
  const refreshEnd = (start: Date): number => addSeconds(start, refreshAbsolute).getTime();
  const codeTtl = options.authorizationCodeTtlSeconds ?? 60;
  const supported = new Set(supportedScopes(options.extraScopes));
  const base = issuer.replace(/\/+$/, "");
  const endpoints = {
    authorization_endpoint: `${base}/oauth2/authorize`,
    token_endpoint: `${base}/oauth2/token`,
    userinfo_endpoint: `${base}/oauth2/userinfo`,
    revocation_endpoint: `${base}/oauth2/revoke`,
    introspection_endpoint: `${base}/oauth2/introspect`,
    end_session_endpoint: `${base}/oauth2/logout`,
    jwks_uri: `${base}/.well-known/jwks.json`,
  };

  const clients = createClientAdmin(internals, tenantId, options.extraScopes);
  const jwt = (): Promise<JwtService> => internals.jwtService();

  const loadClient = async (id: string | undefined | null): Promise<OAuthClient | null> => {
    if (!id) return null;
    const c = await adapter.getClient(id);
    return c && c.tenantId === tenantId ? c : null;
  };
  const loadUser = async (id: string): Promise<User | null> => {
    const u = await adapter.getUserById(id);
    return u && u.tenantId === tenantId && !u.disabledAt ? u : null;
  };
  // A tenant that enforces SSO honours only SSO-minted credentials for its verified-domain users.
  const ssoBlocked = (user: User, amr: readonly AuthMethod[]) => ssoConnectionRequiredFor(internals, tenantId, user.email, amr).then(Boolean);

  // ── claims ──
  async function userClaims(user: User, clientId: string, scopes: string[]): Promise<Record<string, Json>> {
    const out: Record<string, Json> = {};
    if (options.extraClaims) {
      const extra = await options.extraClaims({ tenantId, userId: user.id, clientId, scopes: [...scopes] });
      for (const [k, v] of Object.entries(extra ?? {})) if (!RESERVED_CLAIMS.has(k)) out[k] = v;
    }
    if (scopes.includes("profile")) {
      if (user.name) out.name = user.name;
      if (user.image) out.picture = user.image;
      out.updated_at = sec(user.updatedAt);
    }
    if (scopes.includes("email")) {
      out.email = user.email;
      out.email_verified = !!user.emailVerifiedAt;
    }
    return out;
  }

  // ── discovery ──
  function discovery() {
    // discovery() is sync, so derive svc.alg from config: the active key's alg signs.
    const jc = config.jwt!;
    const alg = jc.keys?.find((k) => (k.status ?? "active") === "active")?.alg ?? jc.alg ?? "ES256";
    return {
      issuer,
      ...endpoints,
      response_types_supported: ["code"],
      response_modes_supported: ["query"],
      grant_types_supported: ["authorization_code", "refresh_token", "client_credentials"],
      subject_types_supported: ["public"],
      id_token_signing_alg_values_supported: [alg],
      scopes_supported: [...supported],
      token_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
      revocation_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post", "none"],
      introspection_endpoint_auth_methods_supported: ["client_secret_basic", "client_secret_post"],
      code_challenge_methods_supported: ["S256"],
      claims_supported: ["sub", "iss", "aud", "exp", "iat", "auth_time", "nonce", "amr", "at_hash", "azp", "tid", "acr", "name", "picture", "updated_at", "email", "email_verified"],
      acr_values_supported: [ACR_SFA, ACR_MFA],
      prompt_values_supported: ["none", "login", "consent"],
      request_parameter_supported: false,
      request_uri_parameter_supported: false,
      authorization_response_iss_parameter_supported: true,
    };
  }

  // ── authorize ──
  async function authorize(requestUrl: string | URL, session: ProviderSessionInfo | null): Promise<AuthorizeResult> {
    await internals.ensureTenant(tenantId);
    const url = new URL(requestUrl.toString());
    const q = url.searchParams;
    const fatal = (error: string, errorDescription: string): AuthorizeResult => ({ type: "error", status: 400, error, errorDescription });

    const client = await loadClient(q.get("client_id"));
    if (!q.get("client_id")) return fatal("invalid_request", "client_id is required");
    if (!client) return fatal("invalid_client", "Unknown client");
    const redirectUri = q.get("redirect_uri");
    if (!redirectUri) return fatal("invalid_request", "redirect_uri is required");
    if (!client.redirectUris.includes(redirectUri)) return fatal("invalid_request", "redirect_uri is not registered for this client");

    const state = q.get("state");
    const fail = (error: string, description: string): AuthorizeResult => ({
      type: "redirect",
      url: withParams(redirectUri, { error, error_description: description, state, iss: issuer }),
    });

    // Parameter validation (redirectable errors).
    const seen = new Set<string>();
    for (const k of q.keys()) {
      if (seen.has(k)) return fail("invalid_request", `Duplicate parameter: ${k}`);
      seen.add(k);
    }
    if (q.has("request")) return fail("request_not_supported", "request objects are not supported");
    if (q.has("request_uri")) return fail("request_uri_not_supported", "request_uri is not supported");
    if (q.get("response_type") !== "code") return fail("unsupported_response_type", "response_type must be code");
    if (!client.grantTypes.includes("authorization_code")) return fail("unauthorized_client", "Client may not use the authorization_code grant");
    if (q.has("response_mode") && q.get("response_mode") !== "query") return fail("invalid_request", "Only response_mode=query is supported");
    const codeChallenge = q.get("code_challenge");
    if (!codeChallenge) return fail("invalid_request", "code_challenge is required (PKCE)");
    if (q.get("code_challenge_method") !== "S256") return fail("invalid_request", "code_challenge_method must be S256");
    if (!/^[A-Za-z0-9_-]{43}$/.test(codeChallenge)) return fail("invalid_request", "Invalid code_challenge");
    const scopes = parseScope(q.get("scope"));
    if (scopes.length === 0) return fail("invalid_scope", "scope is required");
    const unknown = scopes.filter((s) => !client.scopes.includes(s) || !supported.has(s));
    if (unknown.length) return fail("invalid_scope", `Scope not allowed for this client: ${unknown.join(" ")}`);
    // acr_values is a voluntary request (OIDC Core 3.1.2.1): accepted and ignored; the ID token reports the achieved acr.
    const nonce = q.get("nonce");
    if (nonce && nonce.length > 1024) return fail("invalid_request", "nonce too long");

    const prompts = parseScope(q.get("prompt"));
    if (prompts.some((p) => !["none", "login", "consent"].includes(p))) return fail("invalid_request", "Unsupported prompt value");
    if (prompts.includes("none") && prompts.length > 1) return fail("invalid_request", "prompt=none cannot be combined with other values");
    const maxAgeRaw = q.get("max_age");
    let maxAge: number | null = null;
    if (maxAgeRaw !== null) {
      if (!/^\d{1,10}$/.test(maxAgeRaw)) return fail("invalid_request", "Invalid max_age");
      maxAge = Number(maxAgeRaw);
    }
    const none = prompts.includes("none");
    const nowTs = sec(now());

    // ── authentication ──
    let user: User | null = null;
    if (session) {
      const u = await loadUser(session.userId);
      if (u && !(await ssoBlocked(u, session.amr))) user = u;
    }
    let needLogin = !user;
    if (user && session) {
      if (maxAge !== null && (now().getTime() - session.authTime.getTime()) / 1000 > maxAge) needLogin = true;
      // A refresh token counts from the sign-in: past its absolute lifetime it would be expired at birth, so ask for a new sign-in.
      if (scopes.includes("offline_access") && client.grantTypes.includes("refresh_token") && refreshEnd(session.authTime) <= now().getTime()) needLogin = true;
      if (prompts.includes("login") || q.has("al_after")) {
        // Re-authentication must be proven by a session created after the marker; the marker is signed.
        const raw = q.get("al_after") ?? "";
        const dot = raw.indexOf(".");
        const ts = Number(raw.slice(0, dot));
        const valid =
          dot > 0 &&
          Number.isInteger(ts) &&
          afterHashes.some((h) => timingSafeEqualStr(raw.slice(dot + 1), signAfter(client.id, ts, h))) &&
          nowTs - ts <= AL_AFTER_MAX_AGE &&
          ts <= nowTs + 5;
        if (!valid || sec(session.authTime) < ts || prompts.includes("login")) needLogin = true;
      }
    }
    if (needLogin) {
      if (none) return fail("login_required", "User is not signed in");
      const ret = new URL(url);
      if (prompts.includes("login") || q.has("al_after")) {
        const rest = prompts.filter((p) => p !== "login");
        if (rest.length) ret.searchParams.set("prompt", rest.join(" "));
        else ret.searchParams.delete("prompt");
        ret.searchParams.set("al_after", `${nowTs}.${signAfter(client.id, nowTs)}`);
      }
      return {
        type: "login",
        url: options.loginUrl({ tenantId, returnTo: ret.toString(), loginHint: q.get("login_hint"), prompt: q.get("prompt") }),
      };
    }
    const u = user!;
    const s = session!;

    // ── consent ──
    if (!client.firstParty) {
      const existing = await adapter.getConsent(u.id, client.id);
      const granted = new Set(existing?.scopes ?? []);
      const forced = prompts.includes("consent");
      const missing = forced ? scopes : scopes.filter((x) => !granted.has(x));
      if (missing.length) {
        if (none) return fail("consent_required", "User consent is required");
        const ret = new URL(url);
        if (forced) {
          const rest = prompts.filter((p) => p !== "consent");
          if (rest.length) ret.searchParams.set("prompt", rest.join(" "));
          else ret.searchParams.delete("prompt");
        }
        const returnTo = ret.toString();
        const consentToken = await (await jwt()).signJwt(
          { cid: client.id, scopes: missing, returnTo, tid: tenantId, redirect_uri: redirectUri, ...(state ? { state } : {}) },
          { issuer, audience: CONSENT_AUD, expiresInSeconds: 600, typ: CONSENT_TYP, subject: u.id },
        );
        return { type: "consent", url: options.consentUrl({ tenantId, consentToken, returnTo }) };
      }
    }

    // ── issue code ──
    if (options.revokeOnSignOut && !s.sessionId) throw new AuthloomError("CONFIG_ERROR", "revokeOnSignOut needs the session's id: pass sessionId in ProviderSessionInfo");
    const code = crypto.newToken();
    const t = now();
    await adapter.createAuthorizationCode({
      codeHash: crypto.hashToken(code),
      clientId: client.id,
      userId: u.id,
      tenantId,
      redirectUri,
      scope: scopes.join(" "),
      codeChallenge,
      codeChallengeMethod: "S256",
      nonce: nonce || null,
      authTime: s.authTime,
      amr: [...s.amr],
      sessionId: s.sessionId ?? null,
      expiresAt: addSeconds(t, codeTtl),
      usedAt: null,
      familyId: null,
      createdAt: t,
    });
    return { type: "redirect", url: withParams(redirectUri, { code, state, iss: issuer }) };
  }

  // ── consent ──
  async function readConsentToken(token: string) {
    const svc = await jwt();
    let p: JWTPayload;
    try {
      p = await svc.verifyJwt(token, { issuer, audience: CONSENT_AUD, typ: CONSENT_TYP });
    } catch (e) {
      throw isAuthloomError(e) ? e : new AuthloomError("INVALID_TOKEN", "Invalid consent token");
    }
    if (p.tid !== tenantId || typeof p.sub !== "string" || typeof p.cid !== "string" || !Array.isArray(p.scopes) || typeof p.returnTo !== "string") {
      throw new AuthloomError("INVALID_TOKEN", "Invalid consent token");
    }
    const client = await loadClient(p.cid);
    if (!client) throw new AuthloomError("INVALID_CLIENT", "Client no longer exists");
    return {
      client,
      userId: p.sub,
      scopes: (p.scopes as unknown[]).filter((x): x is string => typeof x === "string"),
      returnTo: p.returnTo,
      redirectUri: typeof p.redirect_uri === "string" ? p.redirect_uri : null,
      state: typeof p.state === "string" ? p.state : null,
      expiresAt: new Date((p.exp ?? 0) * 1000),
    };
  }

  async function getConsentRequest(consentToken: string): Promise<ConsentRequest> {
    await internals.ensureTenant(tenantId);
    const c = await readConsentToken(consentToken);
    return { clientId: c.client.id, clientName: c.client.name, userId: c.userId, scopes: c.scopes, returnTo: c.returnTo, expiresAt: c.expiresAt };
  }

  async function submitConsent(consentToken: string, decision: { approved: boolean; userId: string }): Promise<{ url: string }> {
    await internals.ensureTenant(tenantId);
    const c = await readConsentToken(consentToken);
    if (decision.userId !== c.userId) throw new AuthloomError("FORBIDDEN", "Consent request belongs to a different user");
    if (!decision.approved) {
      if (!c.redirectUri || !c.client.redirectUris.includes(c.redirectUri)) throw new AuthloomError("INVALID_REQUEST", "Cannot redirect denial");
      return { url: withParams(c.redirectUri, { error: "access_denied", error_description: "The user denied the request", state: c.state, iss: issuer }) };
    }
    const user = await loadUser(c.userId);
    if (!user) throw new AuthloomError("USER_NOT_FOUND", "User not found");
    const existing = await adapter.getConsent(c.userId, c.client.id);
    const t = now();
    await adapter.upsertConsent({
      userId: c.userId,
      clientId: c.client.id,
      scopes: [...new Set([...(existing?.scopes ?? []), ...c.scopes])],
      createdAt: t, // the stored consent keeps its own; one withdrawn since the read must not come back with its old time (al_con)
      updatedAt: t,
    });
    return { url: c.returnTo };
  }

  // ── client authentication ──
  /**
   * Client authentication throttling (clientAuth budget):
   * - per IP, consumed on every attempt before the secret is checked, so one source can't guess secrets;
   * - per client, consumed only by failed attempts, so someone who knows a client_id but not its secret
   *   can't lock the real client out (its correct requests never touch this budget).
   * Returns a 429 response when a budget is exhausted.
   */
  async function throttle(keys: Array<string | null>): Promise<EndpointResponse | null> {
    try {
      await internals.rateLimit("clientAuth", keys, tenantId);
      return null;
    } catch (e) {
      if (isAuthloomError(e) && e.code === "RATE_LIMITED") {
        const retry = e.details?.retryAfterSeconds ?? 1;
        return oauthError(429, "temporarily_unavailable", "Too many client authentication attempts; retry later", { "Retry-After": String(retry) });
      }
      throw e;
    }
  }

  async function authenticateClient(req: EndpointRequest): Promise<ClientAuth> {
    const fail = (description: string, status = 401): ClientAuth => ({
      ok: false,
      response: oauthError(status, "invalid_client", description, status === 401 ? BASIC_CHALLENGE : {}),
    });
    const basic = parseBasic(req.authorization);
    let id: string | undefined;
    let presented: string | null = null;
    let method: "client_secret_basic" | "client_secret_post" | "none";
    if (basic === "malformed") return fail("Malformed Authorization header");
    if (basic) {
      if (req.params.client_secret !== undefined) return { ok: false, response: oauthError(400, "invalid_request", "Multiple client authentication methods") };
      if (req.params.client_id && req.params.client_id !== basic.id) return fail("client_id mismatch");
      id = basic.id;
      presented = basic.secret;
      method = "client_secret_basic";
    } else if (req.params.client_secret !== undefined) {
      id = req.params.client_id;
      presented = req.params.client_secret;
      method = "client_secret_post";
    } else {
      id = req.params.client_id;
      method = "none";
    }
    if (!id) return fail("Client authentication required");
    if (id.length > 128) return fail("Client authentication failed");
    if (req.ip) {
      const throttled = await throttle([`clientAuth:${tenantId}:ip:${req.ip}`]);
      if (throttled) return { ok: false, response: throttled };
    }
    const client = await loadClient(id);
    // Always do a comparison so unknown clients and wrong secrets cost the same.
    const secretOk = method === "none" ? true : crypto.matchesHash(presented ?? "", client?.secretHash ?? null);
    if (!client || !secretOk || client.tokenEndpointAuthMethod !== method) {
      const throttled = await throttle([`clientAuth:${tenantId}:client:${id}`]);
      if (throttled) return { ok: false, response: throttled };
      return fail("Client authentication failed");
    }
    return { ok: true, client };
  }

  // ── token issuing ──
  /** `backing` names what must still stand for a user's token under jwt.checkRevocation: its refresh token, else its session (hashed: the id is not the client's to know). */
  async function accessToken(sub: string, client: OAuthClient, scopes: string[], amr: AuthMethod[] | null, backing: { al_rt?: string; al_sid?: string; al_con?: number } = {}) {
    const token = await (await jwt()).signJwt(
      { scope: scopes.join(" "), client_id: client.id, tid: tenantId, ...(amr ? { amr } : {}), ...backing },
      { issuer, audience: accessAudience, expiresInSeconds: accessTtl, typ: AT_TYP, subject: sub },
    );
    return token;
  }

  /** OIDC Core 3.1.3.6: the hash of the ID token's own alg (Ed25519 signs with SHA-512). */
  function atHash(token: string, alg: string): string {
    const h = createHash(alg === "EdDSA" ? "sha512" : alg === "ES384" ? "sha384" : "sha256").update(token).digest();
    return h.subarray(0, h.length / 2).toString("base64url");
  }

  async function idToken(user: User, client: OAuthClient, scopes: string[], access: string, amr: AuthMethod[], authTime: Date | null, nonce: string | null) {
    const svc = await jwt();
    const claims = await userClaims(user, client.id, scopes);
    return svc.signJwt(
      {
        ...claims,
        azp: client.id,
        tid: tenantId,
        amr,
        acr: acrFor(amr),
        ...(svc.alg.startsWith("ML-DSA") ? {} : { at_hash: atHash(access, svc.alg) }), // OIDC defines no at_hash for ML-DSA
        ...(authTime ? { auth_time: sec(authTime) } : {}),
        ...(nonce ? { nonce } : {}),
      },
      { issuer, audience: client.id, expiresInSeconds: idTtl, subject: user.id },
    );
  }

  async function storeRefresh(tokenHash: string, user: User, client: OAuthClient, scope: string, amr: AuthMethod[], authTime: Date | null, familyId: string, parentId: string | null, familyCreatedAt: Date | null, sessionId: string | null) {
    const t = now();
    const end = refreshEnd(authTime ?? familyCreatedAt ?? t);
    await adapter.createRefreshToken({
      id: crypto.generateId(t.getTime()),
      userId: user.id,
      tenantId,
      clientId: client.id,
      scope,
      amr: [...amr],
      authTime: authTime ? new Date(authTime) : null,
      familyCreatedAt: new Date(familyCreatedAt ?? t),
      sessionId,
      familyId,
      tokenHash,
      parentId,
      expiresAt: new Date(Math.min(addSeconds(t, refreshTtl).getTime(), end)),
      usedAt: null,
      revokedAt: null,
      createdAt: t,
    });
  }

  async function issueForUser(p: {
    user: User;
    client: OAuthClient;
    scopes: string[];
    refreshScope: string;
    amr: AuthMethod[];
    authTime: Date | null;
    nonce: string | null;
    familyId: string;
    parentId: string | null;
    familyCreatedAt: Date | null;
    forceRefresh: boolean;
    /** The session that authorized this, if known. */
    sessionId: string | null;
    /** The session whose sign-out revokes the refresh token, if any. */
    refreshSessionId: string | null;
  }) {
    const wantsRefresh = p.client.grantTypes.includes("refresh_token") && (p.forceRefresh || p.scopes.includes("offline_access")) && (!p.authTime || refreshEnd(p.authTime) > now().getTime());
    const refresh = wantsRefresh ? crypto.newToken() : null;
    const refreshHash = refresh && crypto.hashToken(refresh);
    const consent = p.client.firstParty ? null : await adapter.getConsent(p.user.id, p.client.id);
    const access = await accessToken(p.user.id, p.client, p.scopes, p.amr, {
      ...(refreshHash ? { al_rt: refreshHash } : p.sessionId ? { al_sid: crypto.hash(p.sessionId) } : {}),
      ...(consent ? { al_con: consent.createdAt.getTime() } : {}),
    });
    const body: Record<string, unknown> = { access_token: access, token_type: "Bearer", expires_in: accessTtl, scope: p.scopes.join(" ") };
    if (p.scopes.includes("openid")) body.id_token = await idToken(p.user, p.client, p.scopes, access, p.amr, p.authTime, p.nonce);
    if (refreshHash) {
      await storeRefresh(refreshHash, p.user, p.client, p.refreshScope, p.amr, p.authTime, p.familyId, p.parentId, p.familyCreatedAt, p.refreshSessionId);
      body.refresh_token = refresh;
    }
    return body;
  }

  /**
   * First-party clients need no consent; any other needs one on record that covers these scopes. authorize() records it before
   * it issues a code. `since`: it must be the consent given at that time (a token's `al_con`), not one given again after a
   * withdrawal: withdrawing deletes the record, and widening it keeps `createdAt`.
   */
  async function hasConsent(userId: string, client: OAuthClient, scopes: string[], since?: { al_con: unknown }): Promise<boolean> {
    if (client.firstParty) return true;
    const c = await adapter.getConsent(userId, client.id);
    return !!c && scopes.every((s) => c.scopes.includes(s)) && (!since || c.createdAt.getTime() === since.al_con);
  }

  const issued = (clientId: string, userId: string | null, grantType: string) =>
    internals.emit({ type: "client.token_issued", tenantId, clientId, userId, grantType });

  // ── grants ──
  async function codeGrant(client: OAuthClient, p: EndpointRequest["params"]): Promise<EndpointResponse> {
    const invalid = (d: string) => oauthError(400, "invalid_grant", d);
    if (!p.code) return oauthError(400, "invalid_request", "code is required");
    const row = await adapter.getAuthorizationCode(crypto.hashToken(p.code));
    if (!row || row.clientId !== client.id || row.tenantId !== tenantId) return invalid("Invalid authorization code");
    const reuse = async (familyId: string | null) => {
      if (familyId) {
        await adapter.revokeRefreshTokenFamily(familyId, now());
        await internals.emit({ type: "token.reuse_detected", tenantId, userId: row.userId, familyId });
      }
      return invalid("Authorization code already used");
    };
    if (row.usedAt) return reuse(row.familyId);
    if (row.expiresAt.getTime() <= now().getTime()) return invalid("Authorization code expired");
    if (!p.redirect_uri || p.redirect_uri !== row.redirectUri) return invalid("redirect_uri mismatch");
    const verifier = p.code_verifier;
    if (!verifier || !/^[A-Za-z0-9._~-]{43,128}$/.test(verifier)) return invalid("Invalid code_verifier");
    if (!timingSafeEqualStr(createHash("sha256").update(verifier).digest("base64url"), row.codeChallenge)) return invalid("PKCE verification failed");
    const user = await loadUser(row.userId);
    if (!user) return invalid("User is no longer valid");
    if (await ssoBlocked(user, row.amr)) return invalid("Single sign-on is required");
    const familyId = crypto.generateId();
    const sessionId = row.sessionId ?? null; // an adapter that does not know the field gives undefined
    if (options.revokeOnSignOut && !sessionId) return invalid("The code names no session (issued before this server was updated, or the adapter does not store it): sign in again");
    // Store the refresh token before consuming the code, so a concurrent replay that sees the code used always revokes it.
    const body = await issueForUser({
      user, client, scopes: parseScope(row.scope), refreshScope: row.scope, amr: row.amr, authTime: row.authTime, nonce: row.nonce, familyId, parentId: null, familyCreatedAt: null, forceRefresh: false,
      sessionId, refreshSessionId: options.revokeOnSignOut ? sessionId : null,
    });
    const marked = await adapter.markAuthorizationCodeUsed(row.codeHash, now(), familyId);
    if (!marked) {
      await adapter.revokeRefreshTokenFamily(familyId, now());
      const again = await adapter.getAuthorizationCode(row.codeHash);
      return reuse(again?.familyId ?? null);
    }
    const undo = async (d: string) => {
      await adapter.revokeRefreshTokenFamily(familyId, now());
      return invalid(d);
    };
    // Checked after the refresh token is stored: a sign-out deletes the session, then revokes, so one of the two always sees
    // the other. Withdrawing consent deletes the consent, then revokes: the same.
    if (options.revokeOnSignOut && !(await hasLiveSession(internals, user.id, (s) => s.id === sessionId))) return undo("The session that authorized this code has ended");
    if (!(await hasConsent(user.id, client, parseScope(row.scope)))) return undo("The user has not consented to this app, or no longer does");
    await issued(client.id, user.id, "authorization_code");
    return jsonResponse(200, body);
  }

  async function refreshGrant(client: OAuthClient, p: EndpointRequest["params"]): Promise<EndpointResponse> {
    const invalid = (d: string) => oauthError(400, "invalid_grant", d);
    if (!p.refresh_token) return oauthError(400, "invalid_request", "refresh_token is required");
    const row = await adapter.getRefreshTokenByHash(crypto.hashToken(p.refresh_token));
    if (!row || row.tenantId !== tenantId || row.clientId !== client.id) return invalid("Invalid refresh token");
    if (row.revokedAt) return invalid("Refresh token revoked");
    if (row.expiresAt.getTime() <= now().getTime()) return invalid("Refresh token expired");
    // A 0.8.0 row has no familyCreatedAt: its own createdAt starts the family, so it cannot be rotated forever.
    const familyCreatedAt = row.familyCreatedAt ?? row.createdAt;
    if (refreshEnd(row.authTime ?? familyCreatedAt) <= now().getTime()) return invalid("Refresh token expired");
    const reuse = async () => {
      await adapter.revokeRefreshTokenFamily(row.familyId, now());
      await internals.emit({ type: "token.reuse_detected", tenantId, userId: row.userId, familyId: row.familyId });
      return invalid("Refresh token reuse detected");
    };
    const original = parseScope(row.scope);
    let scopes = original;
    if (p.scope !== undefined) {
      scopes = parseScope(p.scope);
      if (scopes.length === 0 || scopes.some((s) => !original.includes(s))) return oauthError(400, "invalid_scope", "Requested scope exceeds the original grant");
    }
    if (!(await claimRefreshToken(internals, row))) return reuse();
    const user = await loadUser(row.userId);
    if (!user) return invalid("User is no longer valid");
    if (await ssoBlocked(user, row.amr)) {
      await adapter.revokeRefreshTokenFamily(row.familyId, now());
      return invalid("Single sign-on is required");
    }
    const body = await issueForUser({
      user, client, scopes, refreshScope: row.scope ?? "", amr: row.amr, authTime: row.authTime, nonce: null, familyId: row.familyId, parentId: row.id, familyCreatedAt, forceRefresh: true,
      sessionId: null, refreshSessionId: row.sessionId ?? null,
    });
    // Close the rotation race: a concurrent reuse may have revoked the family while the child was issued.
    const after = await adapter.getRefreshTokenByHash(row.tokenHash);
    if (after?.revokedAt) {
      await adapter.revokeRefreshTokenFamily(row.familyId, now());
      return invalid("Refresh token reuse detected");
    }
    // A family with no consent behind it (the client was first-party when it was issued) ends here: the app has to ask the user.
    if (!(await hasConsent(user.id, client, scopes))) {
      await adapter.revokeRefreshTokenFamily(row.familyId, now());
      return invalid("The user has not consented to this app, or no longer does");
    }
    await issued(client.id, user.id, "refresh_token");
    return jsonResponse(200, body);
  }

  async function clientCredentialsGrant(client: OAuthClient, p: EndpointRequest["params"]): Promise<EndpointResponse> {
    if (client.tokenEndpointAuthMethod === "none") return oauthError(401, "invalid_client", "Public clients cannot use client_credentials", BASIC_CHALLENGE);
    const machine = client.scopes.filter((s) => !USER_SCOPES.has(s));
    const scopes = p.scope === undefined ? machine : parseScope(p.scope);
    if (scopes.some((s) => !machine.includes(s))) return oauthError(400, "invalid_scope", "Scope not allowed for client_credentials");
    const access = await accessToken(client.id, client, scopes, null);
    await issued(client.id, null, "client_credentials");
    return jsonResponse(200, { access_token: access, token_type: "Bearer", expires_in: accessTtl, scope: scopes.join(" ") });
  }

  async function token(req: EndpointRequest): Promise<EndpointResponse> {
    await internals.ensureTenant(tenantId);
    const a = await authenticateClient(req);
    if (!a.ok) return a.response;
    const { client } = a;
    const grant = req.params.grant_type;
    if (!grant) return oauthError(400, "invalid_request", "grant_type is required");
    if (grant !== "authorization_code" && grant !== "refresh_token" && grant !== "client_credentials") {
      return oauthError(400, "unsupported_grant_type", `Unsupported grant_type: ${grant}`);
    }
    if (!client.grantTypes.includes(grant)) return oauthError(400, "unauthorized_client", "Client may not use this grant type");
    if (grant === "authorization_code") return codeGrant(client, req.params);
    if (grant === "refresh_token") return refreshGrant(client, req.params);
    return clientCredentialsGrant(client, req.params);
  }

  // ── access token verification (userinfo, introspection) ──
  /** jwt.checkRevocation for a user's token: what it was issued with (see accessToken) and the consent for its scopes still stand, and SSO enforcement still accepts the sign-in. */
  async function stillStands(p: JWTPayload, user: User, client: OAuthClient, scopes: string[]): Promise<boolean> {
    if (await ssoBlocked(user, Array.isArray(p.amr) ? (p.amr as AuthMethod[]) : [])) return false;
    if (!(await hasConsent(user.id, client, scopes, { al_con: p.al_con }))) return false;
    if (p.al_rt !== undefined) return refreshTokenStands(internals, tenantId, user.id, p.al_rt);
    const sid = p.al_sid;
    return typeof sid === "string" && hasLiveSession(internals, user.id, (s) => crypto.matchesHash(s.id, sid));
  }

  async function verifyAccess(tokenStr: string): Promise<{ payload: JWTPayload; client: OAuthClient; user: User | null; scopes: string[] } | null> {
    const svc = await jwt();
    let p: JWTPayload;
    try {
      p = await svc.verifyJwt(tokenStr, { issuer, audience: accessAudience, typ: AT_TYP });
    } catch {
      return null;
    }
    // Past the signature, a failure is the database's: it must not read as "this token is invalid".
    if (p.tid !== tenantId || typeof p.sub !== "string" || typeof p.client_id !== "string") return null;
    const client = await loadClient(p.client_id);
    if (!client) return null;
    const scopes = parseScope(typeof p.scope === "string" ? p.scope : "");
    let user: User | null = null;
    if (p.sub !== client.id) {
      user = await loadUser(p.sub);
      if (!user) return null;
      if (config.jwt!.checkRevocation !== false && !(await stillStands(p, user, client, scopes))) return null;
    }
    return { payload: p, client, user, scopes };
  }

  async function userinfo(req: EndpointRequest): Promise<EndpointResponse> {
    await internals.ensureTenant(tenantId);
    const fromHeader = parseBearer(req.authorization);
    const tokenStr = fromHeader ?? req.params.access_token;
    if (!tokenStr) return jsonResponse(401, null, bearerChallenge());
    const v = await verifyAccess(tokenStr);
    if (!v || !v.user) return jsonResponse(401, { error: "invalid_token" }, bearerChallenge("invalid_token", "The access token is invalid or expired"));
    if (!v.scopes.includes("openid")) {
      return jsonResponse(403, { error: "insufficient_scope" }, bearerChallenge("insufficient_scope", "openid scope required", "openid"));
    }
    return jsonResponse(200, { sub: v.user.id, ...(await userClaims(v.user, v.client.id, v.scopes)) });
  }

  // ── revocation / introspection ──
  async function revoke(req: EndpointRequest): Promise<EndpointResponse> {
    await internals.ensureTenant(tenantId);
    const a = await authenticateClient(req);
    if (!a.ok) return a.response;
    const tokenStr = req.params.token;
    if (!tokenStr) return oauthError(400, "invalid_request", "token is required");
    // Access tokens are self-contained JWTs and cannot be revoked individually; RFC 7009 still says 200.
    // token_type_hint is only a hint (RFC 7009 §2.1): always look the token up as a refresh token.
    const row = await adapter.getRefreshTokenByHash(crypto.hashToken(tokenStr));
    if (row && row.tenantId === tenantId && row.clientId === a.client.id) await adapter.revokeRefreshTokenFamily(row.familyId, now());
    return jsonResponse(200, null);
  }

  async function introspect(req: EndpointRequest): Promise<EndpointResponse> {
    await internals.ensureTenant(tenantId);
    const a = await authenticateClient(req);
    if (!a.ok) return a.response;
    if (a.client.tokenEndpointAuthMethod === "none") return oauthError(401, "invalid_client", "Introspection requires a confidential client", BASIC_CHALLENGE);
    const tokenStr = req.params.token;
    if (!tokenStr) return oauthError(400, "invalid_request", "token is required");
    const inactive = jsonResponse(200, { active: false });
    if (tokenStr.split(".").length === 3) {
      const v = await verifyAccess(tokenStr);
      // Only the client the token was issued to may introspect it (RFC 7662 §4).
      if (!v || v.client.id !== a.client.id) return inactive;
      const p = v.payload;
      return jsonResponse(200, {
        active: true,
        scope: v.scopes.join(" "),
        client_id: v.client.id,
        sub: p.sub,
        exp: p.exp,
        iat: p.iat,
        iss: p.iss,
        aud: p.aud,
        jti: p.jti,
        tid: tenantId,
        token_type: "Bearer",
      });
    }
    const row = await adapter.getRefreshTokenByHash(crypto.hashToken(tokenStr));
    if (!row || row.tenantId !== tenantId || row.clientId !== a.client.id || row.usedAt || row.revokedAt || row.expiresAt.getTime() <= now().getTime()) return inactive;
    const owner = await loadUser(row.userId);
    if (!owner || (await ssoBlocked(owner, row.amr)) || !(await hasConsent(owner.id, a.client, parseScope(row.scope)))) return inactive;
    return jsonResponse(200, {
      active: true,
      scope: row.scope ?? "",
      client_id: row.clientId,
      sub: row.userId,
      exp: sec(row.expiresAt),
      iat: sec(row.createdAt),
      iss: issuer,
      tid: tenantId,
    });
  }

  // ── end session ──
  async function endSession(req: EndpointRequest): Promise<{ url: string | null; signOutUserId: string | null }> {
    await internals.ensureTenant(tenantId);
    const p = req.params;
    let hintClientId: string | null = null;
    let signOutUserId: string | null = null;
    if (p.id_token_hint) {
      try {
        const claims = await (await jwt()).verifyJwt(p.id_token_hint, { issuer, typ: "JWT", ignoreExpiration: true });
        const aud = Array.isArray(claims.aud) ? claims.aud[0] : claims.aud;
        if (claims.tid === tenantId && typeof claims.sub === "string" && typeof aud === "string" && (await loadClient(aud))) {
          hintClientId = aud;
          signOutUserId = claims.sub;
        }
      } catch {
        // an unverifiable hint is ignored
      }
    }
    if (hintClientId && p.client_id && p.client_id !== hintClientId) {
      hintClientId = null;
      signOutUserId = null;
    }
    const client = await loadClient(hintClientId ?? p.client_id);
    let url: string | null = null;
    const target = p.post_logout_redirect_uri;
    if (client && target && client.postLogoutRedirectUris.includes(target)) url = withParams(target, { state: p.state });
    return { url, signOutUserId };
  }

  // ── consents ──
  async function listConsents(userId: string) {
    await internals.ensureTenant(tenantId);
    const u = await adapter.getUserById(userId);
    if (!u || u.tenantId !== tenantId) return [];
    const out: Array<{ clientId: string; clientName: string; scopes: string[]; updatedAt: Date }> = [];
    for (const c of await adapter.listConsentsByUser(userId)) {
      const client = await loadClient(c.clientId);
      if (client) out.push({ clientId: c.clientId, clientName: client.name, scopes: c.scopes, updatedAt: c.updatedAt });
    }
    return out;
  }

  async function revokeConsent(userId: string, clientId: string): Promise<void> {
    await internals.ensureTenant(tenantId);
    const u = await adapter.getUserById(userId);
    if (!u || u.tenantId !== tenantId || !(await loadClient(clientId))) return;
    await adapter.deleteConsent(userId, clientId);
    // A code issued under this consent must not work under a later one. Codes live a minute; other apps' sign-ins in progress start again.
    await adapter.invalidateAuthorizationCodesByUser(userId, now());
    await adapter.revokeRefreshTokensByUser(userId, now(), { clientId });
  }

  return {
    tenantId,
    issuer,
    clients,
    discovery,
    authorize,
    getConsentRequest,
    submitConsent,
    token,
    userinfo,
    revoke,
    introspect,
    endSession,
    listConsents,
    revokeConsent,
  };
}


