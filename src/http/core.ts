/**
 * Framework-neutral request handling shared by the Express and Fetch (Next.js) adapters.
 *
 * An adapter converts its native request into an `HttpRequest`, calls `core.handle()` and writes the
 * returned `HttpResult` (status, headers, Set-Cookie list, JSON / HTML body) back. All routing, CSRF,
 * cookie, MFA, passkey and OIDC-provider logic lives here once.
 */
import type { AccessTokenClaims, Authloom, AuthloomTenant, SignInResult, SsoAuthorizationState } from "../config.js";
import { AuthloomError, isAuthloomError } from "../errors.js";
import type { OAuth } from "../oauth/types.js";
import type { EndpointRequest, EndpointResponse, Provider, ProviderSessionInfo, ProviderTenant } from "../provider/types.js";
import type { PublicApiKey, PublicUser, Session } from "../types.js";
import { findInternals } from "../core/accessor.js";
import { looksLikeApiKey } from "../core/api-keys.js";
import { permissionMatches } from "../core/rbac.js";
import { bearerToken, parseCookies, resolveCookieConfig, serializeCookie } from "./cookies.js";
import type { CookieAttrs, SessionCookieOptions } from "./cookies.js";
import { checkOrigin } from "./csrf.js";
import { BEARER_CHALLENGE, HttpError, errorResponse } from "./errors.js";
import type { ErrorResponse } from "./errors.js";
import { signJson, verifyJson, type SignedHash } from "./signed.js";

export interface HttpRequest {
  method: string;
  /** Absolute URL as received (public origin). Used for the CSRF own-origin check, OAuth callbacks and authorize. */
  url: string;
  /** Path relative to where the adapter is mounted, e.g. "/sign-in" or "/t/acme/oauth2/authorize". */
  path: string;
  header(name: string): string | null;
  /** Parsed JSON or form body (empty object when none). */
  body: Record<string, unknown>;
  ip: string | null;
}

export interface HttpResult {
  status: number;
  headers: Record<string, string>;
  /** Set-Cookie header values, one per cookie. */
  cookies: string[];
  json?: unknown;
  html?: string;
}

export interface Identity {
  userId: string;
  /** Present for Bearer access-token auth. */
  claims?: AccessTokenClaims;
  /** Present for session-cookie auth. */
  user?: PublicUser;
  session?: Session;
}

/** Result of a successful API-key authentication. */
export interface ApiKeyIdentity {
  apiKey: PublicApiKey;
  /** Owner of the key; null for service keys. */
  userId: string | null;
  tenantId: string;
  scopes: string[];
}

/** Result of requireApiKey / requireApiAuth style authentication. Exactly one of `apiKey` / `token` is set. */
export interface ApiAuthResult {
  /** Set when the caller presented an API key. */
  apiKey?: ApiKeyIdentity;
  /** Set when the caller presented an access token (or an owned API key: then it carries the owner's id). */
  identity?: Identity;
}

export interface CoreOptions {
  secret: string;
  oauth?: OAuth | ((tenantId: string | undefined) => OAuth);
  provider?: Provider;
  cookie?: SessionCookieOptions;
  allowedOrigins?: string[];
  routes?: { tokens?: boolean };
  /** Where to send the browser after OAuth and SSO logins (SSO shares this with OAuth). */
  oauthRedirect?: { success: string; failure: string };
  /**
   * Enterprise SSO routes (`GET /sso/:connectionId` and `/sso/:connectionId/callback`) are always available.
   * `baseUrl` is the public URL where this handler is mounted, e.g. "https://app.example.com/api/auth": the
   * callback registered with each identity provider is `${baseUrl}/sso/<connectionId>/callback`. Without it the
   * callback is derived from the request URL (so behind a proxy make sure the adapter sees the public origin).
   */
  sso?: { baseUrl?: string };
  /**
   * Called for every unexpected (5xx) error, including one inside an OAuth/SSO callback (which redirects), and every request rejected by the Origin (CSRF) check. Default:
   * `console.error` of method, path, status, code and (5xx only) the error. Request bodies, cookies and headers are never passed.
   */
  onError?: (report: ErrorReport) => void;
}

export interface ErrorReport {
  status: number;
  code: string;
  method: string;
  /** Path relative to the mount point, without the query string. */
  path: string;
  error: unknown;
}

const logError = (r: ErrorReport): void =>
  console.error(`[authloom] ${r.method} ${r.path} -> ${r.status} ${r.code}`, ...(r.status >= 500 ? [r.error] : []));

export interface Core {
  readonly cookieName: string;
  authFor(tenantId: string | undefined): AuthloomTenant;
  /** Handle a request. null = no route matched (let the framework continue). */
  handle(req: HttpRequest, tenantOf: () => string | undefined): Promise<HttpResult | null>;
  /**
   * Resolve credentials (Bearer, then session cookie). Cookie changes (clear / re-set on extension) are
   * pushed to `cookies`. strict: throws 401 when absent. Cookie-authenticated requests are CSRF-checked.
   */
  authenticate(req: HttpRequest, tenantId: string | undefined, strict: boolean, cookies: string[]): Promise<Identity | null>;
  /**
   * Authenticate machine callers. Credentials: `X-API-Key: alk_...`, or `Authorization: Bearer alk_...`
   * (and, when `allowToken`, a Bearer access token). Never reads cookies, so it is not CSRF-relevant.
   * Always strict: throws INVALID_API_KEY / INVALID_TOKEN (401 with WWW-Authenticate), INSUFFICIENT_SCOPE (403) or RATE_LIMITED.
   * When scopes are required, an access token must carry a `scope` claim that grants all of them; tokens without one get 403.
   */
  authenticateApi(req: HttpRequest, tenantId: string | undefined, opts: { scopes?: string[]; allowToken: boolean }): Promise<ApiAuthResult>;
  /** Read-only session lookup by token (no cookie side effects). */
  validate(tenantId: string | undefined, token: string): Promise<{ user: PublicUser; session: Session } | null>;
  readSessionToken(cookieHeader: string | null | undefined): string | null;
  /** errorResponse() that also reports 5xx errors to `onError`. For the adapters' own catch sites. */
  fail(err: unknown, req: { method: string; path: string }): ErrorResponse;
}

const OAUTH_COOKIE = "authloom.oauth";
const OAUTH_COOKIE_TTL = 600;
const SSO_COOKIE = "authloom.sso";
const MFA_COOKIE = "authloom.mfa";
/** Step-up window: sessions younger than this may manage MFA factors without a strong factor. */
export const RECENT_SESSION_SECONDS = 600;

interface Ctx {
  req: HttpRequest;
  query: URLSearchParams;
  params: Record<string, string>;
  /** Tenant for app routes (resolved by the adapter). */
  tenantId: string | undefined;
  /** Tenant taken from /t/:tenantId for provider routes. */
  urlTenant: string | undefined;
  auth: AuthloomTenant;
  cookies: string[];
  headers: Record<string, string>;
}

type Handler = (c: Ctx) => Promise<HttpResult>;
interface Route {
  method: string;
  segs: string[];
  handler: Handler;
  /** app: only at the mount root; provider: also at /t/:tenantId; both: root, and /t/:tenantId when a provider is configured. */
  scope: "app" | "provider" | "both";
  cors?: boolean;
  csrfExempt?: boolean;
  /** Errors are rendered in the OAuth `{error: "server_error"}` shape. */
  oauthEndpoint?: boolean;
}

const mk = (status: number, extra: Partial<HttpResult> = {}): HttpResult => ({ status, headers: {}, cookies: [], ...extra });
const json = (status: number, data: unknown): HttpResult => mk(status, { json: data });
const empty = (status = 204): HttpResult => mk(status);
const redirect = (url: string): HttpResult => mk(302, { headers: { Location: url } });

function isObj(v: unknown): v is Record<string, unknown> {
  return !!v && typeof v === "object" && !Array.isArray(v);
}

function esc(s: string): string {
  return s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");
}

function htmlPage(status: number, title: string, message: string): HttpResult {
  return mk(status, {
    headers: {
      "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; frame-ancestors 'none'",
      "X-Content-Type-Options": "nosniff",
    },
    html: `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)}</title><style>body{font:16px system-ui,sans-serif;max-width:32rem;margin:4rem auto;padding:0 1rem}</style></head><body><h1>${esc(title)}</h1><p>${esc(message)}</p></body></html>`,
  });
}

/** A page with one button that POSTs to `action` (same origin). */
function confirmPage(title: string, message: string, action: string, button: string): HttpResult {
  const r = htmlPage(200, title, message);
  r.html = r.html!.replace("</body>", `<form method="post" action="${esc(action)}"><button type="submit">${esc(button)}</button></form></body>`);
  return r;
}

function strParams(o: Record<string, unknown>): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [k, v] of Object.entries(o)) {
    if (typeof v === "string") out[k] = v;
    else if (Array.isArray(v) && typeof v[0] === "string") out[k] = v[0];
  }
  return out;
}

function queryParams(q: URLSearchParams): Record<string, string | undefined> {
  const out: Record<string, string | undefined> = {};
  for (const [k, v] of q) if (!(k in out)) out[k] = v;
  return out;
}

const CORS: Record<string, string> = { "Access-Control-Allow-Origin": "*", "Access-Control-Expose-Headers": "WWW-Authenticate, Retry-After" };
const PREFLIGHT: Record<string, string> = {
  ...CORS,
  "Access-Control-Allow-Methods": "GET, POST, OPTIONS",
  "Access-Control-Allow-Headers": "Authorization, Content-Type",
  "Access-Control-Max-Age": "86400",
};

function relOrAbs(target: string, mutate?: (u: URL) => void): string {
  const u = new URL(target, "http://placeholder.invalid");
  mutate?.(u);
  const rel = target.startsWith("/") || !/^[a-z][a-z0-9+.-]*:/i.test(target);
  return rel ? `${u.pathname}${u.search}${u.hash}` : u.toString();
}

export function createCore(auth: Authloom, options: CoreOptions): Core {
  if (typeof options?.secret !== "string" || options.secret.length < 32) {
    throw new AuthloomError("CONFIG_ERROR", "authloom: `secret` must be at least 32 characters");
  }
  const secret = options.secret;
  // The state cookies live 10 minutes; with "migrate" one set just before `cnsa2` was turned on is still good.
  // A copy ({ ...auth }) does not carry the internals, but it holds the same `sso` object, which does.
  const cnsa2 = (findInternals(auth) ?? findInternals(auth?.sso))?.cnsa2?.existingData;
  const stateHashes: SignedHash[] = cnsa2 === "migrate" ? ["SHA-384", "SHA-256"] : cnsa2 ? ["SHA-384"] : ["SHA-256"];
  // Fail closed: Secure unless NODE_ENV says development or test (browsers accept Secure cookies on http://localhost).
  const ck = resolveCookieConfig(options.cookie, !["development", "test"].includes(process.env.NODE_ENV ?? ""));
  const allowedOrigins = new Set((options.allowedOrigins ?? []).map((o) => o.replace(/\/$/, "")));
  const oauthOpt = options.oauth;
  const provider = options.provider;
  const successUrl = options.oauthRedirect?.success ?? "/";
  const failureUrl = options.oauthRedirect?.failure ?? "/?error=oauth";
  const tokensEnabled = options.routes?.tokens ?? true;
  const onError = options.onError ?? logError;
  const report = (error: unknown, req: { method: string; path: string }, status: number, code: string): void => {
    try {
      // An async hook may reject: neither that nor a throw may change the response or crash the process.
      Promise.resolve(onError({ status, code, method: req.method, path: req.path, error }) as unknown).catch(() => undefined);
    } catch {
      // a throwing hook must not change the response
    }
  };
  const fail = (err: unknown, req: { method: string; path: string }): ErrorResponse => {
    const er = errorResponse(err);
    if (er.status >= 500) report(err, req, er.status, isAuthloomError(err) ? err.code : er.body.error.code);
    return er;
  };
  let ssoBaseUrl: string | null = null;
  if (options.sso?.baseUrl !== undefined) {
    try {
      const u = new URL(options.sso.baseUrl);
      if (!/^https?:$/.test(u.protocol) || u.search || u.hash || u.username || u.password) throw new Error("bad");
      ssoBaseUrl = u.href.replace(/\/+$/, "");
    } catch {
      throw new AuthloomError("CONFIG_ERROR", "authloom: `sso.baseUrl` must be an absolute http(s) URL without credentials, query or fragment");
    }
  }

  const authFor = (tenantId: string | undefined): AuthloomTenant => (tenantId ? auth.tenant(tenantId) : auth);
  const sessAttrs = (maxAge: number): CookieAttrs => ({
    maxAge,
    secure: ck.secure,
    sameSite: ck.sameSite,
    path: ck.path,
    ...(ck.domain ? { domain: ck.domain } : {}),
  });
  const oauthAttrs = (maxAge: number): CookieAttrs => ({ maxAge, secure: ck.secure, sameSite: "Lax", path: "/" });
  // __Host- whenever Secure (these are always Path=/ without Domain), so a sibling subdomain cannot plant one.
  const flowCookie = (name: string): string => (ck.secure ? `__Host-${name}` : name);
  // Only this name is read: a sibling subdomain can plant the unprefixed one, so it is never a fallback.
  const readFlowCookie = (req: HttpRequest, name: string): string | undefined => parseCookies(req.header("cookie"))[flowCookie(name)];
  const setSession = (cookies: string[], token: string, session: Session): void => {
    // Max-Age from the session's own timestamps so it is independent of the server clock.
    const maxAge = (session.expiresAt.getTime() - session.lastUsedAt.getTime()) / 1000;
    cookies.push(serializeCookie(ck.name, token, sessAttrs(maxAge)));
  };
  const clearSession = (cookies: string[]): void => void cookies.push(serializeCookie(ck.name, "", sessAttrs(0)));
  const sessionToken = (req: HttpRequest): string | null => parseCookies(req.header("cookie"))[ck.name] || null;

  const csrf = (req: HttpRequest): void => {
    try {
      checkOrigin({ method: req.method, origin: req.header("origin"), ownOrigin: new URL(req.url).origin, allowed: allowedOrigins });
    } catch (e) {
      report(e, req, 403, "FORBIDDEN");
      throw e;
    }
  };

  async function authenticate(req: HttpRequest, tenantId: string | undefined, strict: boolean, cookies: string[]): Promise<Identity | null> {
    const a = authFor(tenantId);
    const bt = bearerToken(req.header("authorization"));
    if (bt) {
      try {
        const claims = await a.verifyAccessToken(bt);
        return { userId: claims.sub, claims };
      } catch (e) {
        if (strict || !isAuthloomError(e)) throw e;
        return null;
      }
    }
    const token = sessionToken(req);
    if (token) {
      const r = await a.validateSession(token);
      if (!r) clearSession(cookies);
      else {
        try {
          csrf(req);
        } catch (e) {
          if (strict) throw e;
          return null;
        }
        if (r.extended) setSession(cookies, token, r.session);
        return { userId: r.user.id, user: r.user, session: r.session };
      }
    }
    if (strict) throw new HttpError(401, "UNAUTHENTICATED", "Authentication required", { "WWW-Authenticate": "Bearer" });
    return null;
  }

  const unauthenticated = (): HttpError =>
    new HttpError(401, "UNAUTHENTICATED", "Authentication required", { "WWW-Authenticate": BEARER_CHALLENGE });

  async function authenticateApi(
    req: HttpRequest,
    tenantId: string | undefined,
    opts: { scopes?: string[]; allowToken: boolean },
  ): Promise<ApiAuthResult> {
    const a = authFor(tenantId);
    const headerKey = req.header("x-api-key")?.trim() || null;
    const bt = bearerToken(req.header("authorization"));
    const scopes = opts.scopes ?? [];

    // An API key is whatever X-API-Key carries, or a Bearer value that looks like one (any Bearer value when tokens are not accepted).
    const presented = headerKey ?? (bt && (!opts.allowToken || looksLikeApiKey(bt)) ? bt : null);
    if (presented) {
      const r = await a.apiKeys.verify(presented, { scopes, ip: req.ip });
      const apiKey: ApiKeyIdentity = { apiKey: r.apiKey, userId: r.userId, tenantId: r.tenantId, scopes: r.scopes };
      return r.userId ? { apiKey, identity: { userId: r.userId } } : { apiKey };
    }
    if (opts.allowToken && bt) {
      let claims;
      try {
        claims = await a.verifyAccessToken(bt);
      } catch (e) {
        if (isAuthloomError(e) && e.status === 401) throw new HttpError(401, e.code, e.message, { "WWW-Authenticate": BEARER_CHALLENGE });
        throw e;
      }
      // Fail closed: a route that requires scopes rejects tokens without a scope claim (e.g. first-party user tokens).
      const raw = claims["scope"];
      if (scopes.length > 0) {
        const granted = typeof raw === "string" ? raw.split(/\s+/).filter(Boolean) : [];
        if (!scopes.every((s) => granted.some((g) => permissionMatches(g, s)))) {
          throw new AuthloomError("INSUFFICIENT_SCOPE", "Insufficient scope");
        }
      }
      return { identity: { userId: claims.sub, claims } };
    }
    throw unauthenticated();
  }

  async function needSession(c: Ctx): Promise<Identity & { user: PublicUser; session: Session }> {
    const token = sessionToken(c.req);
    const r = token ? await c.auth.validateSession(token) : null;
    if (!r) {
      if (token) clearSession(c.cookies);
      throw new HttpError(401, "UNAUTHENTICATED", "Authentication required");
    }
    if (r.extended && token) setSession(c.cookies, token, r.session);
    return { userId: r.user.id, user: r.user, session: r.session };
  }
  const needAuth = async (c: Ctx): Promise<Identity> => (await authenticate(c.req, c.urlTenant ?? c.tenantId, true, c.cookies))!;

  /** Step-up: a session cookie created (i.e. fully authenticated) less than RECENT_SESSION_SECONDS ago. A strong amr alone is not enough: sessions slide. */
  async function stepUp(c: Ctx): Promise<Identity & { user: PublicUser; session: Session }> {
    const k = await needSession(c);
    if (Date.now() - k.session.createdAt.getTime() >= RECENT_SESSION_SECONDS * 1000) throw new HttpError(403, "REAUTH_REQUIRED", "Recent authentication required");
    return k;
  }

  const bodyOf = (c: Ctx): Record<string, unknown> => c.req.body;
  function str(c: Ctx, key: string): string {
    const v = bodyOf(c)[key];
    if (typeof v === "string" && v.length > 0) return v;
    throw new HttpError(400, "BAD_REQUEST", `Missing or invalid field: ${key}`);
  }
  const optStr = (c: Ctx, key: string): string | undefined => {
    const v = bodyOf(c)[key];
    return typeof v === "string" && v.length > 0 ? v : undefined;
  };
  const rctx = (c: Ctx) => ({ ip: c.req.ip, userAgent: c.req.header("user-agent") });

  function respondSignIn(c: Ctx, r: SignInResult, status: number): HttpResult {
    if (r.mfaRequired) return json(200, { mfaRequired: true, mfaToken: r.mfaToken, methods: r.methods, expiresAt: r.expiresAt });
    setSession(c.cookies, r.sessionToken, r.session);
    return json(status, { mfaRequired: false, user: r.user });
  }

  // ---- route table ----
  const routes: Route[] = [];
  const on = (method: string, path: string, handler: Handler, o: Partial<Route> = {}): void => {
    routes.push({ method, segs: path.split("/").filter(Boolean), handler, scope: "app", ...o });
  };
  const get = (p: string, h: Handler, o?: Partial<Route>): void => on("GET", p, h, o);
  const post = (p: string, h: Handler, o?: Partial<Route>): void => on("POST", p, h, o);

  post("/sign-up", async (c) => {
    const name = bodyOf(c).name;
    const r = await c.auth.signUp({ email: str(c, "email"), password: str(c, "password"), ...(typeof name === "string" ? { name } : {}) }, rctx(c));
    if (r.verificationRequired) return json(202, { verificationRequired: true });
    setSession(c.cookies, r.sessionToken, r.session);
    return json(201, { user: r.user });
  });
  post("/sign-in", async (c) => {
    const captchaToken = bodyOf(c).captchaToken;
    const r = await c.auth.signIn({ email: str(c, "email"), password: str(c, "password") }, { ...rctx(c), ...(typeof captchaToken === "string" ? { captchaToken } : {}) });
    return respondSignIn(c, r, 200);
  });
  post("/mfa/verify", async (c) => {
    const rc = optStr(c, "recoveryCode");
    const proof = rc ? { recoveryCode: rc } : { code: str(c, "code") };
    // OAuth/SSO logins leave the mfaToken in an HttpOnly cookie; an explicit body token wins.
    const fromCookie = parseCookies(c.req.header("cookie"))[flowCookie(MFA_COOKIE)];
    const r = await c.auth.mfa.verifySignIn(optStr(c, "mfaToken") ?? fromCookie ?? str(c, "mfaToken"), proof, rctx(c));
    if (fromCookie) c.cookies.push(serializeCookie(flowCookie(MFA_COOKIE), "", oauthAttrs(0)));
    setSession(c.cookies, r.sessionToken, r.session);
    return json(200, { mfaRequired: false, user: r.user });
  });
  post("/magic-link/request", async (c) => {
    await c.auth.magicLinks.request(str(c, "email"), rctx(c));
    return empty();
  });
  post("/magic-link/verify", async (c) => respondSignIn(c, await c.auth.magicLinks.verify(str(c, "token"), rctx(c)), 200));
  post("/invitations/accept", async (c) => {
    const name = optStr(c, "name");
    const password = optStr(c, "password");
    const r = await c.auth.invitations.accept(str(c, "token"), { ...(password ? { password } : {}), ...(name ? { name } : {}) }, rctx(c));
    if (r.signInRequired) return json(200, { created: false, signInRequired: true, user: r.user });
    if (r.mfaRequired) return json(200, { created: r.created, mfaRequired: true, mfaToken: r.mfaToken, methods: r.methods, expiresAt: r.expiresAt });
    setSession(c.cookies, r.sessionToken, r.session);
    return json(r.created ? 201 : 200, { created: r.created, mfaRequired: false, user: r.user });
  });
  // Not tenant scoped: lets a login page route an email to its tenant before the user picks one.
  post("/discover", async (c) => json(200, { discovery: await auth.discover(str(c, "email"), rctx(c)) }));
  post("/sign-out", async (c) => {
    const token = sessionToken(c.req);
    if (token) await c.auth.signOut(token);
    clearSession(c.cookies);
    return empty();
  });
  post("/sign-out-everywhere", async (c) => {
    const id = await needAuth(c);
    await c.auth.signOutEverywhere(id.userId);
    clearSession(c.cookies);
    return empty();
  });
  get("/session", async (c) => {
    const k = await needSession(c);
    return json(200, { user: k.user, session: { id: k.session.id, expiresAt: k.session.expiresAt } });
  });

  if (tokensEnabled) {
    post("/token", async (c) => {
      const k = await needSession(c);
      try {
        return json(200, await c.auth.issueTokens(k.userId, undefined, { amr: k.session.amr, authTime: k.session.createdAt, sessionId: k.session.id }));
      } catch (e) {
        if (isAuthloomError(e) && e.code === "LOGIN_REQUIRED") throw new HttpError(403, "REAUTH_REQUIRED", "Recent authentication required");
        throw e;
      }
    });
    post("/token/refresh", async (c) => json(200, await c.auth.refresh(str(c, "refreshToken"))));
    post("/token/revoke", async (c) => {
      await c.auth.revokeRefreshToken(str(c, "refreshToken"));
      return empty();
    });
    get(
      "/.well-known/jwks.json",
      async () => {
        const r = json(200, await auth.getJwks());
        r.headers["Cache-Control"] = "public, max-age=300";
        return r;
      },
      { scope: "both", cors: true },
    );
  }

  post("/email/verify-request", async (c) => {
    // Signed in: resend to that user. Otherwise `{ email }` resends by address, with the same answer whatever the account.
    const id = await authenticate(c.req, c.urlTenant ?? c.tenantId, false, c.cookies);
    if (id) await c.auth.requestEmailVerification(id.userId);
    else if (typeof bodyOf(c).email === "string") await c.auth.requestEmailVerificationByEmail(str(c, "email"), rctx(c));
    else await needAuth(c); // neither: the usual 401
    return empty();
  });
  post("/email/verify", async (c) => {
    // Same browser that is signed in: keep that session (verifyEmail ignores it unless it is this user's).
    const id = await authenticate(c.req, c.urlTenant ?? c.tenantId, false, c.cookies);
    const keep = id?.session?.id;
    // An app has no cookie: it sends its refresh token instead, which verifyEmail ignores unless it is this user's live one.
    const rt = optStr(c, "refreshToken");
    return json(200, { user: await c.auth.verifyEmail(str(c, "token"), { ...(keep ? { keepSessionId: keep } : {}), ...(rt ? { keepRefreshToken: rt } : {}) }) });
  });

  post("/password/reset-request", async (c) => {
    await c.auth.requestPasswordReset(str(c, "email"), rctx(c));
    return empty();
  });
  post("/password/reset", async (c) => {
    await c.auth.resetPassword(str(c, "token"), str(c, "password"));
    clearSession(c.cookies);
    return empty();
  });
  post("/password/change", async (c) => {
    const id = await needAuth(c);
    const keep = id.session?.id;
    await c.auth.changePassword(id.userId, str(c, "currentPassword"), str(c, "newPassword"), keep ? { keepSessionId: keep } : {});
    return empty();
  });
  // For users without a password (OAuth / passkey / magic-link). Needs a session that passes the step-up rule.
  post("/password/set", async (c) => {
    const k = await stepUp(c);
    await c.auth.setPassword(k.userId, str(c, "password"));
    return empty();
  });

  // ---- MFA management (session cookie required; enroll/remove/regenerate need step-up) ----
  post("/mfa/totp/enroll", async (c) => {
    const k = await stepUp(c);
    const label = optStr(c, "label");
    return json(200, await c.auth.mfa.enrollTotp(k.userId, label ? { label } : {}));
  });
  post("/mfa/totp/confirm", async (c) => {
    const k = await needSession(c);
    return json(200, { recoveryCodes: (await c.auth.mfa.confirmTotp(k.userId, str(c, "factorId"), str(c, "code"), { keepSessionId: k.session.id })).recoveryCodes });
  });
  get("/mfa/factors", async (c) => json(200, { factors: await c.auth.mfa.listFactors((await needSession(c)).userId) }));
  const removeFactor: Handler = async (c) => {
    const k = await stepUp(c);
    await c.auth.mfa.removeFactor(k.userId, c.params.id!, { keepSessionId: k.session.id });
    return empty();
  };
  on("DELETE", "/mfa/factors/:id", removeFactor);
  post("/mfa/factors/:id/delete", removeFactor);
  post("/mfa/recovery-codes", async (c) => {
    const k = await stepUp(c);
    return json(200, { recoveryCodes: await c.auth.mfa.regenerateRecoveryCodes(k.userId) });
  });

  // ---- passkeys (register/remove: session + step-up; list/rename: session or bearer) ----
  post("/passkeys/register/options", async (c) => json(200, await c.auth.passkeys.startRegistration((await stepUp(c)).userId)));
  post("/passkeys/register/verify", async (c) => {
    const id = await needSession(c); // options needed step-up; the challenge is bound to this user
    const response = bodyOf(c).response;
    if (!isObj(response)) throw new HttpError(400, "BAD_REQUEST", "Missing or invalid field: response");
    const name = optStr(c, "name");
    const passkey = await c.auth.passkeys.finishRegistration(id.userId, str(c, "challengeId"), response as never, name ? { name } : {});
    return json(201, { passkey });
  });
  post("/passkeys/authenticate/options", async (c) => {
    const email = optStr(c, "email");
    return json(200, await c.auth.passkeys.startAuthentication(email ? { email } : {}, rctx(c)));
  });
  post("/passkeys/authenticate/verify", async (c) => {
    const response = bodyOf(c).response;
    if (!isObj(response)) throw new HttpError(400, "BAD_REQUEST", "Missing or invalid field: response");
    const r = await c.auth.passkeys.finishAuthentication(str(c, "challengeId"), response as never, rctx(c));
    setSession(c.cookies, r.sessionToken, r.session);
    return json(200, { mfaRequired: false, user: r.user });
  });
  get("/passkeys", async (c) => json(200, { passkeys: await c.auth.passkeys.list((await needAuth(c)).userId) }));
  on("PATCH", "/passkeys/:id", async (c) => {
    await c.auth.passkeys.rename((await needAuth(c)).userId, c.params.id!, str(c, "name"));
    return empty();
  });
  on("DELETE", "/passkeys/:id", async (c) => {
    const k = await stepUp(c);
    await c.auth.passkeys.remove(k.userId, c.params.id!, { keepSessionId: k.session.id });
    return empty();
  });

  /** MFA after an OAuth/SSO login: the mfaToken goes in a short-lived HttpOnly cookie, the URL only gets `mfa=1`. */
  const mfaRedirect = (c: Ctx, r: { mfaToken: string; expiresAt: Date }): HttpResult => {
    // As long as the challenge itself lives (mfa.pendingTtlSeconds).
    const maxAge = Math.max(1, Math.ceil((r.expiresAt.getTime() - Date.now()) / 1000));
    c.cookies.push(serializeCookie(flowCookie(MFA_COOKIE), r.mfaToken, oauthAttrs(maxAge)));
    return redirect(relOrAbs(successUrl, (u) => u.searchParams.set("mfa", "1")));
  };

  // ---- OAuth client (sign in with Google / GitHub / ...) ----
  if (oauthOpt) {
    const oauthFor = (c: Ctx): OAuth => (typeof oauthOpt === "function" ? oauthOpt(c.tenantId) : oauthOpt);
    const failRedirect = (c: Ctx, code: string): HttpResult => {
      c.cookies.push(serializeCookie(flowCookie(OAUTH_COOKIE), "", oauthAttrs(0)));
      return redirect(relOrAbs(failureUrl, (u) => u.searchParams.set("error", code)));
    };

    get("/oauth/:provider", async (c) => {
      const provider = c.params.provider!;
      const oauth = oauthFor(c);
      try {
        oauth.getProvider(provider);
      } catch {
        throw new HttpError(404, "NOT_FOUND", "Unknown provider");
      }
      const r = await oauth.createAuthorizationRequest(provider);
      const value = await signJson(secret, {
        provider,
        state: r.state,
        codeVerifier: r.codeVerifier,
        nonce: r.nonce,
        exp: Date.now() + OAUTH_COOKIE_TTL * 1000,
      }, stateHashes[0]);
      c.cookies.push(serializeCookie(flowCookie(OAUTH_COOKIE), value, oauthAttrs(OAUTH_COOKIE_TTL)));
      return redirect(r.url);
    });

    get("/oauth/:provider/callback", async (c) => {
      const provider = c.params.provider!;
      try {
        const oauth = oauthFor(c);
        const raw = readFlowCookie(c.req, OAUTH_COOKIE);
        if (!raw) throw new AuthloomError("OAUTH_ERROR", "Missing OAuth state");
        const data = (await verifyJson(secret, raw, stateHashes)) as Record<string, unknown> | null;
        if (!isObj(data)) throw new AuthloomError("OAUTH_ERROR", "Bad OAuth state signature");
        if (
          data.provider !== provider ||
          typeof data.state !== "string" ||
          typeof data.codeVerifier !== "string" ||
          (data.nonce !== null && typeof data.nonce !== "string") ||
          typeof data.exp !== "number" ||
          data.exp < Date.now()
        ) {
          throw new AuthloomError("OAUTH_ERROR", "Invalid or expired OAuth state");
        }
        const r = await oauth.handleCallback(
          provider,
          { callbackUrl: c.req.url, expectedState: data.state, codeVerifier: data.codeVerifier, nonce: data.nonce },
          rctx(c),
        );
        c.cookies.push(serializeCookie(flowCookie(OAUTH_COOKIE), "", oauthAttrs(0)));
        if (r.mfaRequired) return mfaRedirect(c, r);
        setSession(c.cookies, r.sessionToken, r.session);
        return redirect(successUrl);
      } catch (e) {
        fail(e, c.req); // the browser is redirected, so an unexpected error would otherwise go unseen
        return failRedirect(c, isAuthloomError(e) ? e.code : "OAUTH_ERROR");
      }
    });
  }

  // ---- Enterprise SSO (per tenant OIDC connections) ----
  {
    /** The callback registered with the identity provider: `${baseUrl}/sso/:id/callback`, or this request's URL plus `/callback`. */
    const ssoRedirectUri = (c: Ctx, connectionId: string): string => {
      if (ssoBaseUrl) return `${ssoBaseUrl}/sso/${encodeURIComponent(connectionId)}/callback`;
      const u = new URL(c.req.url);
      u.search = "";
      u.hash = "";
      u.pathname = `${u.pathname.replace(/\/+$/, "")}/callback`;
      return u.toString();
    };
    const ssoFail = (c: Ctx, code: string): HttpResult => {
      c.cookies.push(serializeCookie(flowCookie(SSO_COOKIE), "", oauthAttrs(0)));
      return redirect(relOrAbs(failureUrl, (u) => u.searchParams.set("error", code)));
    };

    get("/sso/:connectionId", async (c) => {
      const connectionId = c.params.connectionId!;
      // An unknown, other-tenant or disabled connection answers 404 SSO_CONNECTION_NOT_FOUND.
      const r = await c.auth.sso.authorizationUrl(connectionId, { redirectUri: ssoRedirectUri(c, connectionId) });
      const value = await signJson(secret, {
        tid: c.auth.tenantId,
        connectionId,
        state: r.state,
        exp: Date.now() + OAUTH_COOKIE_TTL * 1000,
      }, stateHashes[0]);
      c.cookies.push(serializeCookie(flowCookie(SSO_COOKIE), value, oauthAttrs(OAUTH_COOKIE_TTL)));
      return redirect(r.url);
    });

    get("/sso/:connectionId/callback", async (c) => {
      const connectionId = c.params.connectionId!;
      try {
        const raw = readFlowCookie(c.req, SSO_COOKIE);
        if (!raw) throw new AuthloomError("OAUTH_ERROR", "Missing SSO state");
        const data = (await verifyJson(secret, raw, stateHashes)) as Record<string, unknown> | null;
        if (!isObj(data)) throw new AuthloomError("OAUTH_ERROR", "Bad SSO state signature");
        // The cookie is bound to the tenant and connection that started the login.
        if (data.tid !== c.auth.tenantId || data.connectionId !== connectionId || !isObj(data.state) || typeof data.exp !== "number" || data.exp < Date.now()) {
          throw new AuthloomError("OAUTH_ERROR", "Invalid or expired SSO state");
        }
        const r = await c.auth.sso.callback(connectionId, { callbackUrl: c.req.url, state: data.state as unknown as SsoAuthorizationState }, rctx(c));
        c.cookies.push(serializeCookie(flowCookie(SSO_COOKIE), "", oauthAttrs(0)));
        if (r.mfaRequired) return mfaRedirect(c, r);
        setSession(c.cookies, r.sessionToken, r.session);
        return redirect(successUrl);
      } catch (e) {
        fail(e, c.req); // the browser is redirected, so an unexpected error would otherwise go unseen
        return ssoFail(c, isAuthloomError(e) ? e.code : "OAUTH_ERROR");
      }
    });
  }

  // ---- OIDC provider ----
  if (provider) {
    const pt = (c: Ctx): ProviderTenant => (c.urlTenant ? provider.tenant(c.urlTenant) : provider);
    const P = { scope: "provider" } as const;
    const epReq = (c: Ctx, params: Record<string, string | undefined>): EndpointRequest => ({ params, authorization: c.req.header("authorization") });
    /** Token, revoke and introspect also get the client IP for authentication throttling. */
    const epReqIp = (c: Ctx, params: Record<string, string | undefined>): EndpointRequest => ({ ...epReq(c, params), ...(c.req.ip ? { ip: c.req.ip } : {}) });
    const fromEndpoint = (r: EndpointResponse): HttpResult => mk(r.status, { headers: { ...r.headers }, ...(r.body ? { json: r.body } : {}) });
    const oauthEp = { ...P, oauthEndpoint: true, csrfExempt: true } as const;

    /** The Authloom session of the URL tenant, with cookie hygiene (clear invalid, re-set when extended). */
    async function readSession(c: Ctx): Promise<{ token: string; info: ProviderSessionInfo } | null> {
      const token = sessionToken(c.req);
      if (!token) return null;
      const r = await c.auth.validateSession(token);
      if (!r) {
        clearSession(c.cookies);
        return null;
      }
      if (r.extended) setSession(c.cookies, token, r.session);
      return { token, info: { userId: r.user.id, authTime: r.session.createdAt, amr: r.session.amr, sessionId: r.session.id } };
    }

    get("/.well-known/openid-configuration", async (c) => {
      const r = json(200, pt(c).discovery());
      r.headers["Cache-Control"] = "public, max-age=300";
      return r;
    }, { ...P, cors: true });

    get("/oauth2/authorize", async (c) => {
      const s = await readSession(c);
      const r = await pt(c).authorize(c.req.url, s?.info ?? null);
      if (r.type === "error") {
        const status = r.status >= 400 && r.status <= 599 ? r.status : 400;
        return htmlPage(status, "Authorization error", `${r.error}: ${r.errorDescription}`);
      }
      return redirect(r.url);
    }, P);

    post("/oauth2/token", async (c) => fromEndpoint(await pt(c).token(epReqIp(c, strParams(bodyOf(c))))), { ...oauthEp, cors: true });
    // GET reads the token from the Authorization header only: never ?access_token= (OAuth 2.1 §5.2, RFC 9700 §4.3.2).
    const userinfo: Handler = async (c) =>
      fromEndpoint(await pt(c).userinfo(epReq(c, c.req.method === "GET" ? {} : strParams(bodyOf(c)))));
    get("/oauth2/userinfo", userinfo, { ...oauthEp, cors: true });
    post("/oauth2/userinfo", userinfo, { ...oauthEp, cors: true });
    post("/oauth2/revoke", async (c) => fromEndpoint(await pt(c).revoke(epReqIp(c, strParams(bodyOf(c))))), oauthEp);
    post("/oauth2/introspect", async (c) => fromEndpoint(await pt(c).introspect(epReqIp(c, strParams(bodyOf(c))))), oauthEp);

    const signedOut = (url: string | null): HttpResult => (url ? redirect(url) : htmlPage(200, "Signed out", "You have been signed out."));
    get("/oauth2/logout", async (c) => {
      const r = await pt(c).endSession(epReq(c, queryParams(c.query)));
      const token = sessionToken(c.req);
      const cur = token ? await c.auth.validateSession(token) : null;
      if (!token || !cur) return signedOut(r.url);
      if (r.signOutUserId === cur.user.id) {
        await c.auth.signOut(token);
        clearSession(c.cookies);
        return signedOut(r.url);
      }
      // No id_token_hint for this session: a third party may have sent the user here, so ask (OIDC RP-Initiated Logout 1.0, section 2).
      const u = new URL(c.req.url);
      return confirmPage("Sign out?", "An application asked to sign you out. Do you want to sign out?", `${u.pathname}${u.search}`, "Sign out");
    }, P);
    // The confirmation form posts here; the Origin check applies, so another site cannot submit it.
    post("/oauth2/logout", async (c) => {
      const token = sessionToken(c.req);
      if (token) {
        await c.auth.signOut(token);
        clearSession(c.cookies);
      }
      return signedOut((await pt(c).endSession(epReq(c, queryParams(c.query)))).url);
    }, P);

    // Helpers for your consent page.
    get("/oauth2/consent", async (c) => {
      const k = await needSession(c);
      const token = c.query.get("consent_token");
      if (!token) throw new HttpError(400, "BAD_REQUEST", "Missing consent_token");
      const req = await pt(c).getConsentRequest(token);
      if (req.userId !== k.userId) throw new AuthloomError("FORBIDDEN", "Consent request belongs to another user");
      return json(200, req);
    }, P);
    post("/oauth2/consent", async (c) => {
      const k = await needSession(c);
      const token = str(c, "consentToken");
      const approved = bodyOf(c).approved;
      if (typeof approved !== "boolean") throw new HttpError(400, "BAD_REQUEST", "Missing or invalid field: approved");
      const p = pt(c);
      const req = await p.getConsentRequest(token);
      if (req.userId !== k.userId) throw new AuthloomError("FORBIDDEN", "Consent request belongs to another user");
      const r = await p.submitConsent(token, { approved, userId: k.userId });
      return json(200, { redirectTo: r.url });
    }, P);
  }

  // ---- matching ----
  function matchSegs(pattern: string[], segs: string[]): Record<string, string> | null {
    if (pattern.length !== segs.length) return null;
    const params: Record<string, string> = {};
    for (let i = 0; i < pattern.length; i++) {
      const p = pattern[i]!;
      const s = segs[i]!;
      if (p.startsWith(":")) {
        try {
          params[p.slice(1)] = decodeURIComponent(s);
        } catch {
          return null;
        }
      } else if (p !== s) return null;
    }
    return params;
  }

  interface Match {
    route: Route;
    params: Record<string, string>;
    urlTenant: string | undefined;
  }
  function findRoutes(path: string): Match[] {
    const segs = path.split("/").filter(Boolean);
    const out: Match[] = [];
    let tenantSegs: string[] | null = null;
    let urlTenant: string | undefined;
    if (provider && segs[0] === "t" && segs.length >= 2) {
      try {
        urlTenant = decodeURIComponent(segs[1]!);
        tenantSegs = segs.slice(2);
      } catch {
        return out;
      }
    }
    for (const route of routes) {
      if (tenantSegs) {
        if (route.scope === "app") continue;
        const p = matchSegs(route.segs, tenantSegs);
        if (p) out.push({ route, params: p, urlTenant });
      } else {
        const p = matchSegs(route.segs, segs);
        if (p) out.push({ route, params: p, urlTenant: undefined });
      }
    }
    return out;
  }

  async function handle(req: HttpRequest, tenantOf: () => string | undefined): Promise<HttpResult | null> {
    const matches = findRoutes(req.path);
    if (matches.length === 0) return null;
    const method = req.method.toUpperCase();
    if (method === "OPTIONS") {
      const m = matches.find((x) => x.route.cors);
      return m ? mk(204, { headers: { ...PREFLIGHT } }) : null;
    }
    const m = matches.find((x) => x.route.method === method);
    if (!m) return null;
    const cookies: string[] = [];
    const finish = (r: HttpResult): HttpResult => {
      if (m.route.cors) r.headers = { ...CORS, ...r.headers };
      if (!Object.keys(r.headers).some((h) => h.toLowerCase() === "cache-control")) r.headers["Cache-Control"] = "no-store";
      r.cookies = [...cookies, ...r.cookies];
      return r;
    };
    try {
      // A Bearer request skips the Origin check only when it carries no session cookie: the cookie is what CSRF abuses.
      if (!m.route.csrfExempt && (!bearerToken(req.header("authorization")) || sessionToken(req))) csrf(req);
      const urlTenant = m.urlTenant;
      const tenantId = urlTenant ? undefined : tenantOf() || undefined;
      const c: Ctx = {
        req,
        query: new URL(req.url).searchParams,
        params: m.params,
        tenantId,
        urlTenant,
        auth: authFor(urlTenant ?? tenantId),
        cookies,
        headers: {},
      };
      const r = await m.route.handler(c);
      return finish(r);
    } catch (e) {
      const er = fail(e, req);
      if (m.route.oauthEndpoint) {
        const rl = er.status === 429;
        const body = rl ? { error: "temporarily_unavailable" } : er.status >= 500 || !isAuthloomError(e) ? { error: "server_error" } : { error: "invalid_request", error_description: er.body.error.message };
        return finish(mk(er.status, { headers: er.headers, json: body }));
      }
      return finish(mk(er.status, { headers: er.headers, json: er.body }));
    }
  }

  return {
    cookieName: ck.name,
    authFor,
    handle,
    authenticate,
    authenticateApi,
    validate: async (tenantId, token) => {
      const r = await authFor(tenantId).validateSession(token);
      return r ? { user: r.user, session: r.session } : null;
    },
    readSessionToken: (h) => parseCookies(h)[ck.name] || null,
    fail,
  };
}
