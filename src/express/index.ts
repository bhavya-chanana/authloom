/**
 * Express adapter for authloom.
 *
 * Express is an optional peer dependency: it is imported for `Router`/`json` and types only.
 *
 * Deployment notes
 * - Behind a reverse proxy set `app.set("trust proxy", ...)` so `req.ip`, `req.protocol` and the
 *   Secure-cookie / CSRF origin checks see the public values. authloom never reads X-Forwarded-*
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
 * Step-up (MFA management, POST /password/set)
 * - /mfa/totp/enroll, DELETE /mfa/factors/:id (or POST /mfa/factors/:id/delete), /mfa/recovery-codes and
 *   /password/set need a session cookie created less than 10 minutes ago (a second factor of any age no longer
 *   counts). So do passkey register and DELETE /passkeys/:id, which no longer accept Bearer tokens.
 *   Otherwise they answer 403 `{ error: { code: "REAUTH_REQUIRED" } }`; re-authenticate and retry.
 *
 * OIDC provider (`provider` option)
 * - Mount the router at the issuer's path. Default tenant at `/`, other tenants at `/t/:tenantId`:
 *   /.well-known/openid-configuration, /oauth2/{authorize,token,userinfo,revoke,introspect,logout,consent}.
 *   token/userinfo/revoke/introspect are exempt from the Origin check and token/userinfo/jwks/discovery send
 *   CORS `Access-Control-Allow-Origin: *` (no credentials), including OPTIONS preflight.
 *
 * MFA
 * - POST /sign-in, POST /magic-link/verify answer 200 `{ mfaRequired: true, mfaToken, methods, expiresAt }`
 *   (and set no cookie) when the user has MFA on. Finish with POST /mfa/verify `{ mfaToken, code }` or
 *   `{ mfaToken, recoveryCode }`, which sets the cookie.
 * - OAuth callbacks that hit MFA redirect to `oauthRedirect.success` with `?mfa=1` and no session cookie; the
 *   mfaToken is in a short-lived HttpOnly cookie (`__Host-authloom.mfa` when Secure). Your page collects the code
 *   and calls POST /mfa/verify `{ code }` (no mfaToken needed). SSO callbacks do the same.
 *
 * Enterprise SSO
 * - GET /sso/:connectionId and GET /sso/:connectionId/callback (see the `sso` option). A tenant that enforces SSO
 *   answers password sign-in, sign-up and password reset with 403 `{ error: { code: "SSO_REQUIRED", connectionId } }`
 *   for emails at its verified domains, so the login page can send the user to /sso/<connectionId>.
 */
import { json, Router, urlencoded } from "express";
import type { Request, RequestHandler, Response, ErrorRequestHandler } from "express";
import type { Authloom } from "../config.js";
import { AuthloomError } from "../errors.js";
import { createCore } from "../http/core.js";
import type { ApiKeyIdentity, ErrorReport, HttpRequest, HttpResult, Identity } from "../http/core.js";
import type { SessionCookieOptions } from "../http/cookies.js";
import type { OAuth } from "../oauth/types.js";
import type { Provider } from "../provider/types.js";
import type { AccessTokenClaims } from "../config.js";
import type { PublicUser, Session } from "../types.js";
import { createScimHandler, MAX_BODY_BYTES } from "../scim/index.js";
import type { ScimOptions } from "../scim/index.js";
import { ResourceServerError } from "../resource/index.js";
import type { ResourceServer, VerifiedToken, VerifyOptions } from "../resource/index.js";

declare global {
  // eslint-disable-next-line @typescript-eslint/no-namespace
  namespace Express {
    interface Request {
      /** Set by `requireToken()`: the verified access token. */
      authloomToken?: VerifiedToken;
      authloom?: {
        userId: string;
        /** Present for Bearer access-token auth. */
        claims?: AccessTokenClaims;
        /** Present for session-cookie auth. */
        user?: PublicUser;
        session?: Session;
        /** Present when the request was authenticated with an owned API key (requireApiKey / requireApiAuth). */
        apiKey?: ApiKeyIdentity;
      };
      /**
       * Set by requireApiKey / requireApiAuth when an API key authenticated the request, including
       * service keys (userId null), which have no `req.authloom`.
       */
      authloomApiKey?: ApiKeyIdentity;
    }
  }
}

export interface AuthloomExpressOptions {
  /** HMAC secret for the OAuth state cookie. At least 32 characters. */
  secret: string;
  /** An OAuth client, or a factory returning one per tenant id (undefined = default tenant). */
  oauth?: OAuth | ((tenantId: string | undefined) => OAuth);
  /** Make Authloom an OIDC provider (see src/provider). Routes are mounted relative to the router. */
  provider?: Provider;
  /** Resolve the tenant for a request. Undefined means the default tenant. */
  tenant?: (req: Request) => string | undefined;
  cookie?: SessionCookieOptions;
  allowedOrigins?: string[];
  routes?: { tokens?: boolean };
  /** Where OAuth and SSO logins send the browser afterwards. */
  oauthRedirect?: { success: string; failure: string };
  /**
   * Enterprise SSO: `GET /sso/:connectionId` starts a login with the tenant's connection and `GET
   * /sso/:connectionId/callback` finishes it (state in a short-lived signed cookie, then `oauthRedirect`).
   * `baseUrl` is where this router is publicly mounted (e.g. "https://app.example.com/api/auth"); the callback to
   * register with each identity provider is `${baseUrl}/sso/<connectionId>/callback`. Without it the callback is
   * derived from the request URL, so set `trust proxy` correctly.
   */
  sso?: { baseUrl?: string };
  /** Unexpected (5xx) errors and Origin (CSRF) rejections. Default: console.error. No bodies, cookies or headers. */
  onError?: (report: ErrorReport) => void;
}

export type { ErrorReport } from "../http/core.js";

export interface AuthloomExpress {
  router: Router;
  requireAuth: () => RequestHandler;
  optionalAuth: () => RequestHandler;
  /**
   * Machine auth: `Authorization: Bearer alk_...` or `X-API-Key`. Sets `req.authloomApiKey` (always) and, for
   * user-owned keys, `req.authloom = { userId, apiKey }`. 401 (`WWW-Authenticate: Bearer realm="authloom"`) on any
   * invalid key, 403 on missing scopes, 429 when the caller's IP has too many failed attempts.
   */
  requireApiKey: (opts?: { scopes?: string[] }) => RequestHandler;
  /**
   * Accepts an API key (as requireApiKey) or an authloom access token in `Authorization: Bearer`. Cookies are not
   * read. `scopes` are checked against the key's scopes, or against the token's `scope` claim when it has one
   * (tokens without a `scope` claim are not scope-restricted).
   */
  requireApiAuth: (opts?: { scopes?: string[] }) => RequestHandler;
  requirePermission: (
    permission: string,
    opts?: { scope?: (req: Request) => string | null | undefined },
  ) => RequestHandler;
  errorHandler: () => ErrorRequestHandler;
}

function appendSetCookie(res: Response, cookies: string[]): void {
  if (cookies.length === 0) return;
  const prev = res.getHeader("Set-Cookie");
  const old = !prev ? [] : Array.isArray(prev) ? prev : [String(prev)];
  res.setHeader("Set-Cookie", [...old, ...cookies]);
}

function toHttp(req: Request): HttpRequest {
  const b: unknown = req.body;
  return {
    method: req.method,
    url: `${req.protocol}://${req.get("host") ?? ""}${req.originalUrl}`,
    path: req.path,
    header: (n) => req.get(n) ?? null,
    body: b && typeof b === "object" && !Array.isArray(b) ? (b as Record<string, unknown>) : {},
    ip: req.ip ?? null,
  };
}

function write(res: Response, r: HttpResult): void {
  appendSetCookie(res, r.cookies);
  for (const [k, v] of Object.entries(r.headers)) {
    if (k.toLowerCase() === "location") continue;
    res.setHeader(k, v);
  }
  const loc = r.headers.Location;
  if (loc) {
    res.redirect(r.status, loc);
    return;
  }
  if (r.json !== undefined) res.status(r.status).json(r.json);
  else if (r.html !== undefined) res.status(r.status).type("html").send(r.html);
  else res.status(r.status).end();
}

export function authloomExpress(auth: Authloom, options: AuthloomExpressOptions): AuthloomExpress {
  if (typeof options?.secret !== "string" || options.secret.length < 32) {
    throw new AuthloomError("CONFIG_ERROR", "authloomExpress: `secret` must be at least 32 characters");
  }
  const core = createCore(auth, options);
  const tenantOf = (req: Request): string | undefined => options.tenant?.(req) || undefined;

  async function resolve(req: Request, res: Response, strict: boolean): Promise<void> {
    const cookies: string[] = [];
    try {
      const id: Identity | null = await core.authenticate(toHttp(req), tenantOf(req), strict, cookies);
      if (id) req.authloom = id;
    } finally {
      appendSetCookie(res, cookies);
    }
  }

  const requireAuth = (): RequestHandler => (req, res, next) => {
    resolve(req, res, true).then(() => next(), next);
  };
  const optionalAuth = (): RequestHandler => (req, res, next) => {
    resolve(req, res, false).then(() => next(), next);
  };
  const apiAuth =
    (allowToken: boolean) =>
    (opts?: { scopes?: string[] }): RequestHandler =>
    (req, _res, next) => {
      core
        .authenticateApi(toHttp(req), tenantOf(req), { allowToken, ...(opts?.scopes ? { scopes: opts.scopes } : {}) })
        .then((r) => {
          // Never leave stale identity from an earlier middleware.
          delete req.authloom;
          delete req.authloomApiKey;
          if (r.apiKey) req.authloomApiKey = r.apiKey;
          if (r.identity) req.authloom = r.apiKey ? { ...r.identity, apiKey: r.apiKey } : r.identity;
          next();
        }, next);
    };
  const requireApiKey = apiAuth(false);
  const requireApiAuth = apiAuth(true);
  const requirePermission =
    (permission: string, opts?: { scope?: (req: Request) => string | null | undefined }): RequestHandler =>
    (req, res, next) => {
      (async () => {
        await resolve(req, res, true);
        const userId = req.authloom?.userId;
        const scope = opts?.scope?.(req);
        const ok = userId ? await core.authFor(tenantOf(req)).rbac.can(userId, permission, scope === undefined ? {} : { scope }) : false;
        if (!ok) throw new AuthloomError("FORBIDDEN", "Permission denied");
      })().then(() => next(), next);
    };

  const errorHandler = (): ErrorRequestHandler => (err, req, res, next) => {
    if (res.headersSent) {
      next(err);
      return;
    }
    const e = err as { type?: string } | null;
    if (e && e.type === "entity.parse.failed") {
      res.status(400).json({ error: { code: "BAD_REQUEST", message: "Invalid JSON body" } });
      return;
    }
    if (e && e.type === "entity.too.large") {
      res.status(413).json({ error: { code: "BAD_REQUEST", message: "Payload too large" } });
      return;
    }
    const r = core.fail(err, req);
    for (const [k, v] of Object.entries(r.headers)) res.setHeader(k, v);
    res.status(r.status).json(r.body);
  };

  const router = Router();
  router.use(json({ limit: "100kb" }));
  router.use(urlencoded({ extended: false, limit: "100kb" }));
  router.use((req, res, next) => {
    core.handle(toHttp(req), () => tenantOf(req)).then((r) => {
      if (!r) next();
      else write(res, r);
    }, next);
  });
  router.use(errorHandler());

  return { router, requireAuth, optionalAuth, requireApiKey, requireApiAuth, requirePermission, errorHandler };
}

/**
 * Protects an API route with a Bearer access token verified by a resource server (`authloom/resource`).
 * Sets `req.authloomToken`. Answers 401 `invalid_token` / 403 `insufficient_scope` with an RFC 6750
 * `WWW-Authenticate` header and a JSON body `{ error, error_description }`. Unexpected failures (such as an
 * unreachable JWKS endpoint) go to `next(err)` and never let the request through.
 */
export function requireToken(rs: ResourceServer, opts?: VerifyOptions): RequestHandler {
  if (opts?.anyScopes && opts.anyScopes.length === 0) throw new Error("requireToken: `anyScopes` must not be empty");
  return (req, res, next) => {
    (async () => {
      req.authloomToken = await rs.verify(rs.fromRequest(req), opts);
    })().then(
      () => next(),
      (err: unknown) => {
        if (err instanceof ResourceServerError) {
          res.setHeader("WWW-Authenticate", err.wwwAuthenticate);
          res.setHeader("Cache-Control", "no-store");
          res.status(err.status).json(err.body);
          return;
        }
        next(err);
      },
    );
  };
}

class ScimBodyTooLarge extends Error {}

export interface ScimExpressOptions extends Omit<ScimOptions, "ip" | "origin"> {
  /** Client address for rate limiting failed key attempts. Default `req.ip` (set `trust proxy` behind a proxy). */
  ip?: (req: Request) => string | null | undefined;
  /** Public origin for `meta.location`. Default: `req.protocol` + `req.get("host")`. */
  origin?: string;
}

/**
 * SCIM 2.0 provisioning (`authloom/scim`) as Express middleware. Mount it at the app root or at `basePath`:
 *
 *   app.use(authloomScimExpress(auth, { basePath: "/api", exposeRole: (r) => r !== "owner" }));   // /api/t/:tenant/scim/v2/...
 *
 * `basePath` must be the full path prefix (it is matched against `req.originalUrl`), so it also works when mounted
 * with `app.use("/api", ...)`. Requests outside the SCIM routes go on to `next()`. Mount it BEFORE any body parser
 * for those paths (a parsed body is accepted too, but the 1 MiB cap is then the parser's job).
 */
export function authloomScimExpress(auth: Authloom, options: ScimExpressOptions): RequestHandler {
  const handler = createScimHandler(auth, {
    ...(options.basePath !== undefined ? { basePath: options.basePath } : {}),
    exposeRole: options.exposeRole,
    ...(options.origin ? { origin: options.origin } : {}),
    // The Fetch request carries no socket; the Express request is looked up through a WeakMap below.
    ip: (fetchReq) => {
      const r = reqs.get(fetchReq);
      return r ? (options.ip ? options.ip(r) : r.ip) : null;
    },
  });
  const reqs = new WeakMap<globalThis.Request, Request>();

  async function toFetch(req: Request): Promise<globalThis.Request> {
    const origin = options.origin ?? `${req.protocol}://${req.get("host") ?? "localhost"}`;
    const url = new URL(req.originalUrl, origin).toString();
    const headers = new Headers();
    for (const [k, v] of Object.entries(req.headers)) {
      if (v === undefined) continue;
      if (Array.isArray(v)) for (const x of v) headers.append(k, x);
      else headers.set(k, v);
    }
    const method = req.method.toUpperCase();
    let body: Uint8Array | string | undefined;
    if (method !== "GET" && method !== "HEAD") {
      if (req.readableEnded && req.body !== undefined) {
        body = typeof req.body === "string" ? req.body : Buffer.isBuffer(req.body) ? new Uint8Array(req.body) : JSON.stringify(req.body);
      } else {
        const chunks: Buffer[] = [];
        let total = 0;
        for await (const c of req) {
          const b = c as Buffer;
          total += b.length;
          if (total > MAX_BODY_BYTES) {
            req.resume();
            throw new ScimBodyTooLarge();
          }
          chunks.push(b);
        }
        body = new Uint8Array(Buffer.concat(chunks));
      }
      headers.delete("content-length");
      headers.delete("transfer-encoding");
    }
    const f = new globalThis.Request(url, { method, headers, ...(body !== undefined && body.length !== 0 ? { body } : {}) });
    reqs.set(f, req);
    return f;
  }

  return (req, res, next) => {
    if (!handler.matches(req.originalUrl)) return next();
    (async () => {
      const out = await handler(await toFetch(req));
      res.status(out.status);
      out.headers.forEach((v, k) => res.setHeader(k, v));
      res.end(Buffer.from(await out.arrayBuffer()));
    })().catch((e: unknown) => {
      if (e instanceof ScimBodyTooLarge) {
        res
          .status(413)
          .set({ "Content-Type": "application/scim+json", "Cache-Control": "no-store" })
          .end(JSON.stringify({ schemas: ["urn:ietf:params:scim:api:messages:2.0:Error"], status: "413", detail: "Request body is too large" }));
        return;
      }
      next(e);
    });
  };
}
