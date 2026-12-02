/**
 * Express adapter for keyward.
 *
 * Express is an optional peer dependency: it is imported for `Router`/`json` and types only.
 *
 * Deployment notes
 * - Behind a reverse proxy set `app.set("trust proxy", ...)` so `req.ip`, `req.protocol` and the
 *   Secure-cookie / CSRF origin checks see the public values. keyward never reads X-Forwarded-*
 *   itself.
 * - CSRF: state-changing requests that are not Bearer-authenticated are rejected (403 FORBIDDEN)
 *   when they carry an `Origin` header that is neither in `allowedOrigins` nor the request's own
 *   origin. Requests WITHOUT an Origin header are allowed (non-browser clients such as curl or
 *   server-to-server calls send none). Browsers always send Origin on cross-site POSTs, and the
 *   session cookie is SameSite=Lax by default, so this is defence in depth, not the only layer.
 *
 * Multi-tenancy
 * - `tenant: (req) => string | undefined` picks the tenant per request (subdomain, header, path...).
 *   Returning an id uses `auth.tenant(id)`; returning undefined uses the default tenant. Sessions,
 *   access tokens and magic links are tenant-bound, so a cookie from another tenant simply fails
 *   validation (and is cleared). Keep the cookie host-only (no `cookie.domain`) when tenants live on
 *   different subdomains, otherwise each tenant would clear the other's cookie.
 * - `oauth` may be a function `(tenantId) => OAuth` so every tenant gets an OAuth client bound to it.
 *
 * MFA
 * - POST /sign-in, POST /magic-link/verify answer 200 `{ mfaRequired: true, mfaToken, methods, expiresAt }`
 *   (and set no cookie) when the user has MFA on. Finish with POST /mfa/verify `{ mfaToken, code }` or
 *   `{ mfaToken, recoveryCode }`, which sets the cookie.
 * - OAuth callbacks that hit MFA redirect to `oauthRedirect.success` with `?mfa=<mfaToken>` and no cookie;
 *   your page then collects the code and calls POST /mfa/verify.
 */
import { createHmac, timingSafeEqual } from "node:crypto";
import { json, Router } from "express";
import type { Request, RequestHandler, Response, ErrorRequestHandler } from "express";
import type { AccessTokenClaims, Keyward, KeywardTenant, SignInResult } from "../config.js";
import { KeywardError, errorStatus, isKeywardError } from "../errors.js";
import type { OAuth } from "../oauth/types.js";
import type { PublicUser, RequestContext, Session } from "../types.js";

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      keyward?: {
        userId: string;
        /** Present for Bearer access-token auth. */
        claims?: AccessTokenClaims;
        /** Present for session-cookie auth. */
        user?: PublicUser;
        session?: Session;
      };
    }
  }
}

export interface KeywardExpressOptions {
  /** HMAC secret for the OAuth state cookie. At least 32 characters. */
  secret: string;
  /** An OAuth client, or a factory returning one per tenant id (undefined = default tenant). */
  oauth?: OAuth | ((tenantId: string | undefined) => OAuth);
  /** Resolve the tenant for a request. Undefined means the default tenant. */
  tenant?: (req: Request) => string | undefined;
  cookie?: {
    name?: string;
    secure?: boolean;
    sameSite?: "lax" | "strict";
    domain?: string;
    path?: string;
  };
  allowedOrigins?: string[];
  routes?: { tokens?: boolean };
  oauthRedirect?: { success: string; failure: string };
}

export interface KeywardExpress {
  router: Router;
  requireAuth: () => RequestHandler;
  optionalAuth: () => RequestHandler;
  requirePermission: (
    permission: string,
    opts?: { scope?: (req: Request) => string | null | undefined },
  ) => RequestHandler;
  errorHandler: () => ErrorRequestHandler;
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

const OAUTH_COOKIE = "keyward.oauth";
const OAUTH_COOKIE_TTL = 600;

function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const name = part.slice(0, i).trim();
    let value = part.slice(i + 1).trim();
    if (!name || name in out) continue;
    if (value.startsWith('"') && value.endsWith('"') && value.length >= 2) value = value.slice(1, -1);
    try {
      out[name] = decodeURIComponent(value);
    } catch {
      out[name] = value;
    }
  }
  return out;
}

interface CookieAttrs {
  maxAge: number;
  secure: boolean;
  sameSite: "Lax" | "Strict";
  path: string;
  domain?: string;
}

function serializeCookie(name: string, value: string, a: CookieAttrs): string {
  let s = `${name}=${encodeURIComponent(value)}; Path=${a.path}; Max-Age=${Math.max(0, Math.floor(a.maxAge))}; HttpOnly; SameSite=${a.sameSite}`;
  if (a.maxAge <= 0) s += "; Expires=Thu, 01 Jan 1970 00:00:00 GMT";
  if (a.domain) s += `; Domain=${a.domain}`;
  if (a.secure) s += "; Secure";
  return s;
}

function appendSetCookie(res: Response, cookie: string): void {
  const prev = res.getHeader("Set-Cookie");
  if (!prev) res.setHeader("Set-Cookie", [cookie]);
  else res.setHeader("Set-Cookie", [...(Array.isArray(prev) ? prev : [String(prev)]), cookie]);
}

function b64u(buf: Buffer | string): string {
  return Buffer.from(buf).toString("base64url");
}

function sign(secret: string, payload: string): string {
  return createHmac("sha256", secret).update(payload).digest("base64url");
}

function bearerToken(req: Request): string | null {
  const h = req.headers.authorization;
  if (typeof h !== "string") return null;
  const m = /^Bearer\s+(\S+)\s*$/i.exec(h);
  return m ? (m[1] ?? null) : null;
}

function body(req: Request): Record<string, unknown> {
  const b: unknown = req.body;
  return b && typeof b === "object" && !Array.isArray(b) ? (b as Record<string, unknown>) : {};
}

function str(req: Request, key: string, optional = false): string {
  const v = body(req)[key];
  if (typeof v === "string" && v.length > 0) return v;
  if (optional && v === undefined) return "";
  throw new HttpError(400, "BAD_REQUEST", `Missing or invalid field: ${key}`);
}

function ctxOf(req: Request): RequestContext {
  return { ip: req.ip ?? null, userAgent: req.get("user-agent") ?? null };
}

export function keywardExpress(auth: Keyward, options: KeywardExpressOptions): KeywardExpress {
  if (typeof options?.secret !== "string" || options.secret.length < 32) {
    throw new KeywardError("CONFIG_ERROR", "keywardExpress: `secret` must be at least 32 characters");
  }
  const secret = options.secret;
  const secure = options.cookie?.secure ?? process.env.NODE_ENV === "production";
  const path = options.cookie?.path ?? "/";
  const domain = options.cookie?.domain;
  const sameSite = options.cookie?.sameSite === "strict" ? "Strict" : "Lax";
  const hostPrefixOk = secure && !domain && path === "/";
  const cookieName =
    options.cookie?.name ?? (hostPrefixOk ? "__Host-keyward.session" : secure ? "__Secure-keyward.session" : "keyward.session");
  const allowedOrigins = new Set((options.allowedOrigins ?? []).map((o) => o.replace(/\/$/, "")));
  const oauthOpt = options.oauth;
  const successUrl = options.oauthRedirect?.success ?? "/";
  const failureUrl = options.oauthRedirect?.failure ?? "/?error=oauth";
  const tokensEnabled = options.routes?.tokens ?? true;

  /** The tenant-scoped API for this request. */
  const tenantOf = (req: Request): string | undefined => options.tenant?.(req) || undefined;
  const authFor = (req: Request): KeywardTenant => {
    const id = tenantOf(req);
    return id ? auth.tenant(id) : auth;
  };
  const oauthFor = (req: Request): OAuth => (typeof oauthOpt === "function" ? oauthOpt(tenantOf(req)) : oauthOpt!);

  const base = (maxAge: number): CookieAttrs => ({ maxAge, secure, sameSite, path, ...(domain ? { domain } : {}) });

  function setSessionCookie(res: Response, token: string, session: Session): void {
    // Max-Age from the session's own timestamps so it is independent of the server clock.
    const maxAge = (session.expiresAt.getTime() - session.lastUsedAt.getTime()) / 1000;
    appendSetCookie(res, serializeCookie(cookieName, token, base(maxAge)));
  }
  function clearSessionCookie(res: Response): void {
    appendSetCookie(res, serializeCookie(cookieName, "", base(0)));
  }
  function oauthCookieAttrs(maxAge: number): CookieAttrs {
    return { maxAge, secure, sameSite: "Lax", path: "/" };
  }

  function csrfCheck(req: Request): void {
    const m = req.method.toUpperCase();
    if (m === "GET" || m === "HEAD" || m === "OPTIONS") return;
    const origin = req.get("origin");
    if (origin === undefined) return;
    const own = `${req.protocol}://${req.get("host") ?? ""}`;
    if (origin === own || allowedOrigins.has(origin)) return;
    throw new HttpError(403, "FORBIDDEN", "Cross-origin request rejected");
  }

  const wrap =
    (fn: (req: Request, res: Response) => Promise<void>): RequestHandler =>
    (req, res, next) => {
      fn(req, res).catch(next);
    };

  /** Session-cookie auth. Returns null when absent/invalid. Re-sets the cookie if the session was extended. */
  async function cookieAuth(req: Request, res: Response): Promise<Request["keyward"] | null> {
    const token = parseCookies(req.headers.cookie)[cookieName];
    if (!token) return null;
    const r = await authFor(req).validateSession(token);
    if (!r) {
      clearSessionCookie(res);
      return null;
    }
    if (r.extended) setSessionCookie(res, token, r.session);
    return { userId: r.user.id, user: r.user, session: r.session };
  }

  async function resolve(req: Request, res: Response, strict: boolean): Promise<void> {
    const bt = bearerToken(req);
    if (bt) {
      try {
        const claims = await authFor(req).verifyAccessToken(bt);
        req.keyward = { userId: claims.sub, claims };
        return;
      } catch (e) {
        if (strict) throw e;
        return;
      }
    }
    const k = await cookieAuth(req, res);
    if (k) {
      // Cookie-authenticated: guard against cross-site state changes.
      try {
        csrfCheck(req);
      } catch (e) {
        if (strict) throw e;
        return;
      }
      req.keyward = k;
      return;
    }
    if (strict) {
      res.setHeader("WWW-Authenticate", "Bearer");
      throw new HttpError(401, "UNAUTHENTICATED", "Authentication required");
    }
  }

  const requireAuth = (): RequestHandler => (req, res, next) => {
    resolve(req, res, true).then(() => next(), next);
  };
  const optionalAuth = (): RequestHandler => (req, res, next) => {
    resolve(req, res, false).then(() => next(), next);
  };
  const requirePermission =
    (permission: string, opts?: { scope?: (req: Request) => string | null | undefined }): RequestHandler =>
    (req, res, next) => {
      (async () => {
        await resolve(req, res, true);
        const userId = req.keyward?.userId;
        const scope = opts?.scope?.(req);
        const ok = userId ? await authFor(req).rbac.can(userId, permission, scope === undefined ? {} : { scope }) : false;
        if (!ok) throw new KeywardError("FORBIDDEN", "Permission denied");
      })().then(() => next(), next);
    };

  const errorHandler = (): ErrorRequestHandler => (err, _req, res, next) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    if (isKeywardError(err)) {
      const ra = err.details?.retryAfterSeconds;
      if (err.code === "RATE_LIMITED" && typeof ra === "number") res.setHeader("Retry-After", String(Math.ceil(ra)));
      res.status(errorStatus[err.code]).json({ error: { code: err.code, message: err.message } });
      return;
    }
    if (err instanceof HttpError) {
      res.status(err.status).json({ error: { code: err.code, message: err.message } });
      return;
    }
    const e = err as { type?: string; status?: number } | null;
    if (e && e.type === "entity.parse.failed") {
      res.status(400).json({ error: { code: "BAD_REQUEST", message: "Invalid JSON body" } });
      return;
    }
    if (e && e.type === "entity.too.large") {
      res.status(413).json({ error: { code: "BAD_REQUEST", message: "Payload too large" } });
      return;
    }
    res.status(500).json({ error: { code: "INTERNAL", message: "Internal server error" } });
  };

  // ---- router ----
  const router = Router();
  router.use(json({ limit: "100kb" }));
  router.use((req, _res, next) => {
    try {
      if (!bearerToken(req)) csrfCheck(req);
      next();
    } catch (e) {
      next(e);
    }
  });

  /** Requires a valid session cookie (no Bearer). */
  async function needSession(req: Request, res: Response): Promise<NonNullable<Request["keyward"]>> {
    const k = await cookieAuth(req, res);
    if (!k) throw new HttpError(401, "UNAUTHENTICATED", "Authentication required");
    return k;
  }
  const authed = requireAuth();

  /** Cookie + user, or the MFA challenge body when a second factor is still needed. */
  function respondSignIn(res: Response, r: SignInResult, status: number): void {
    if (r.mfaRequired) {
      res.status(200).json({ mfaRequired: true, mfaToken: r.mfaToken, methods: r.methods, expiresAt: r.expiresAt });
      return;
    }
    setSessionCookie(res, r.sessionToken, r.session);
    res.status(status).json({ mfaRequired: false, user: r.user });
  }

  router.post("/sign-up", wrap(async (req, res) => {
    const name = body(req).name;
    const r = await authFor(req).signUp(
      { email: str(req, "email"), password: str(req, "password"), ...(typeof name === "string" ? { name } : {}) },
      ctxOf(req),
    );
    setSessionCookie(res, r.sessionToken, r.session);
    res.status(201).json({ user: r.user });
  }));

  router.post("/sign-in", wrap(async (req, res) => {
    const r = await authFor(req).signIn({ email: str(req, "email"), password: str(req, "password") }, ctxOf(req));
    respondSignIn(res, r, 200);
  }));

  router.post("/mfa/verify", wrap(async (req, res) => {
    const b = body(req);
    const proof =
      typeof b.recoveryCode === "string" && b.recoveryCode ? { recoveryCode: b.recoveryCode } : { code: str(req, "code") };
    const r = await authFor(req).mfa.verifySignIn(str(req, "mfaToken"), proof, ctxOf(req));
    setSessionCookie(res, r.sessionToken, r.session);
    res.status(200).json({ mfaRequired: false, user: r.user });
  }));

  router.post("/magic-link/request", wrap(async (req, res) => {
    await authFor(req).magicLinks.request(str(req, "email"), ctxOf(req));
    res.status(204).end();
  }));
  router.post("/magic-link/verify", wrap(async (req, res) => {
    respondSignIn(res, await authFor(req).magicLinks.verify(str(req, "token"), ctxOf(req)), 200);
  }));

  router.post("/sign-out", wrap(async (req, res) => {
    const token = parseCookies(req.headers.cookie)[cookieName];
    if (token) await authFor(req).signOut(token);
    clearSessionCookie(res);
    res.status(204).end();
  }));

  router.post("/sign-out-everywhere", authed, wrap(async (req, res) => {
    await authFor(req).signOutEverywhere(req.keyward!.userId);
    clearSessionCookie(res);
    res.status(204).end();
  }));

  router.get("/session", wrap(async (req, res) => {
    const k = await needSession(req, res);
    res.status(200).json({ user: k.user, session: { id: k.session!.id, expiresAt: k.session!.expiresAt } });
  }));

  if (tokensEnabled) {
    router.post("/token", wrap(async (req, res) => {
      const k = await needSession(req, res);
      res.status(200).json(await authFor(req).issueTokens(k.userId, undefined, { amr: k.session?.amr ?? [] }));
    }));
    router.post("/token/refresh", wrap(async (req, res) => {
      res.status(200).json(await authFor(req).refresh(str(req, "refreshToken")));
    }));
    router.post("/token/revoke", wrap(async (req, res) => {
      await authFor(req).revokeRefreshToken(str(req, "refreshToken"));
      res.status(204).end();
    }));
    router.get("/.well-known/jwks.json", wrap(async (_req, res) => {
      const jwks = await auth.getJwks();
      res.setHeader("Cache-Control", "public, max-age=300");
      res.status(200).json(jwks);
    }));
  }

  router.post("/email/verify-request", authed, wrap(async (req, res) => {
    await authFor(req).requestEmailVerification(req.keyward!.userId);
    res.status(204).end();
  }));
  router.post("/email/verify", wrap(async (req, res) => {
    res.status(200).json({ user: await authFor(req).verifyEmail(str(req, "token")) });
  }));

  router.post("/password/reset-request", wrap(async (req, res) => {
    await authFor(req).requestPasswordReset(str(req, "email"), ctxOf(req));
    res.status(204).end();
  }));
  router.post("/password/reset", wrap(async (req, res) => {
    await authFor(req).resetPassword(str(req, "token"), str(req, "password"));
    clearSessionCookie(res);
    res.status(204).end();
  }));
  router.post("/password/change", authed, wrap(async (req, res) => {
    const keep = req.keyward!.session?.id;
    await authFor(req).changePassword(req.keyward!.userId, str(req, "currentPassword"), str(req, "newPassword"), keep ? { keepSessionId: keep } : {});
    res.status(204).end();
  }));

  if (oauthOpt) {
    const failRedirect = (res: Response, code: string): void => {
      appendSetCookie(res, serializeCookie(OAUTH_COOKIE, "", oauthCookieAttrs(0)));
      const u = new URL(failureUrl, "http://placeholder.invalid");
      u.searchParams.set("error", code);
      const rel = failureUrl.startsWith("/") || !/^[a-z][a-z0-9+.-]*:/i.test(failureUrl);
      res.redirect(302, rel ? `${u.pathname}${u.search}${u.hash}` : u.toString());
    };

    router.get("/oauth/:provider", wrap(async (req, res) => {
      const provider = String(req.params.provider);
      const oauth = oauthFor(req);
      try {
        oauth.getProvider(provider);
      } catch {
        throw new HttpError(404, "NOT_FOUND", "Unknown provider");
      }
      const r = await oauth.createAuthorizationRequest(provider);
      const payload = b64u(
        JSON.stringify({
          provider,
          state: r.state,
          codeVerifier: r.codeVerifier,
          nonce: r.nonce,
          exp: Date.now() + OAUTH_COOKIE_TTL * 1000,
        }),
      );
      appendSetCookie(res, serializeCookie(OAUTH_COOKIE, `${payload}.${sign(secret, payload)}`, oauthCookieAttrs(OAUTH_COOKIE_TTL)));
      res.redirect(302, r.url);
    }));

    router.get("/oauth/:provider/callback", async (req, res) => {
      const provider = String(req.params.provider);
      try {
        const oauth = oauthFor(req);
        const raw = parseCookies(req.headers.cookie)[OAUTH_COOKIE];
        if (!raw) throw new KeywardError("OAUTH_ERROR", "Missing OAuth state");
        const dot = raw.indexOf(".");
        const payload = dot > 0 ? raw.slice(0, dot) : "";
        const sig = dot > 0 ? raw.slice(dot + 1) : "";
        const expected = Buffer.from(sign(secret, payload));
        const given = Buffer.from(sig);
        if (given.length !== expected.length || !timingSafeEqual(given, expected)) {
          throw new KeywardError("OAUTH_ERROR", "Bad OAuth state signature");
        }
        let data: { provider?: unknown; state?: unknown; codeVerifier?: unknown; nonce?: unknown; exp?: unknown };
        try {
          data = JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as typeof data;
        } catch {
          throw new KeywardError("OAUTH_ERROR", "Bad OAuth state");
        }
        if (
          data.provider !== provider ||
          typeof data.state !== "string" ||
          typeof data.codeVerifier !== "string" ||
          (data.nonce !== null && typeof data.nonce !== "string") ||
          typeof data.exp !== "number" ||
          data.exp < Date.now()
        ) {
          throw new KeywardError("OAUTH_ERROR", "Invalid or expired OAuth state");
        }
        const r = await oauth.handleCallback(
          provider,
          {
            callbackUrl: `${req.protocol}://${req.get("host") ?? ""}${req.originalUrl}`,
            expectedState: data.state,
            codeVerifier: data.codeVerifier,
            nonce: data.nonce,
          },
          ctxOf(req),
        );
        appendSetCookie(res, serializeCookie(OAUTH_COOKIE, "", oauthCookieAttrs(0)));
        if (r.mfaRequired) {
          // No cookie yet: hand the mfaToken to the app, which finishes with POST /mfa/verify.
          const u = new URL(successUrl, "http://placeholder.invalid");
          u.searchParams.set("mfa", r.mfaToken);
          const rel = successUrl.startsWith("/") || !/^[a-z][a-z0-9+.-]*:/i.test(successUrl);
          res.redirect(302, rel ? `${u.pathname}${u.search}${u.hash}` : u.toString());
          return;
        }
        setSessionCookie(res, r.sessionToken, r.session);
        res.redirect(302, successUrl);
      } catch (e) {
        failRedirect(res, isKeywardError(e) ? e.code : "OAUTH_ERROR");
      }
    });
  }

  router.use(errorHandler());

  return { router, requireAuth, optionalAuth, requirePermission, errorHandler };
}
