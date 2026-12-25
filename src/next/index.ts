/**
 * Next.js (App Router) adapter for authloom, built purely on the Web Fetch API (Request / Response /
 * Headers / URL). It has no dependency on `next`, so it also works with Hono, Remix, Bun, Deno, etc.
 *
 * Setup
 *   // lib/auth.ts
 *   export const authHttp = authloomNext(auth, { secret: process.env.AUTHLOOM_SECRET! });
 *   // app/api/auth/[...authloom]/route.ts
 *   import { authHttp } from "@/lib/auth";
 *   const { handler } = authHttp;
 *   export { handler as GET, handler as POST, handler as PATCH, handler as DELETE, handler as OPTIONS };
 *
 * Server Components / actions
 *   const s = await authHttp.getSession({ cookies: (await cookies()).toString() });
 *
 * Middleware
 *   const mw = authHttp.middleware({ protect: (p) => p.startsWith("/dashboard"), redirectTo: "/login" });
 *   export async function middleware(req: NextRequest) { return (await mw(req)) ?? NextResponse.next(); }
 *   Next middleware runs on the Edge runtime by default, where argon2 and DB drivers usually do not run.
 *   Either set `export const runtime = "nodejs"` in middleware.ts (Next 15.2+), or use `mode: "cookie"`,
 *   which only checks that a session cookie / Bearer header is present (no DB call, edge-safe; NOT a
 *   security boundary: validate again with getSession / withAuth in the page or route handler).
 *
 * Notes
 * - Client IP: Fetch requests carry no IP. Pass `ip: (req) => req.headers.get("x-real-ip")` (or your
 *   platform's trusted header) so rate limiting sees it. authloom never reads X-Forwarded-* itself.
 *   Without it per-IP limits are off and authloomNext warns once. IPv6 clients are counted per /64.
 * - CSRF: same rule as the Express adapter (Origin must be same-origin or in allowedOrigins; no Origin or a
 *   Bearer token without a session cookie passes). The own origin comes from `req.url`.
 * - Step-up: MFA enroll/remove/regenerate and /password/set need a session cookie created less than 10 minutes
 *   ago (a second factor of any age no longer counts), else 403 REAUTH_REQUIRED; so do passkey register and
 *   DELETE /passkeys/:id, which no longer accept Bearer tokens.
 * - Enterprise SSO: `GET {basePath}/sso/:connectionId` and `.../callback` (set `sso.baseUrl` to your public origin plus
 *   basePath, or the callback is derived from the request URL). Results go to `oauthRedirect` like OAuth logins.
 * - OIDC provider: with `provider`, the endpoints live under basePath at `/` (default tenant) and
 *   `/t/:tenantId`; the issuer URL must therefore be your origin + basePath. OAuth2 token/userinfo/revoke/
 *   introspect skip the Origin check; token/userinfo/jwks/discovery send `Access-Control-Allow-Origin: *`.
 */
import type { AccessTokenClaims, Authloom } from "../config.js";
import { createCore } from "../http/core.js";
import type { ApiKeyIdentity, CoreOptions, HttpRequest, HttpResult, Identity } from "../http/core.js";
import { bearerToken } from "../http/cookies.js";
import { HttpError } from "../http/errors.js";
import type { ErrorResponse } from "../http/errors.js";
import { AuthloomError, isAuthloomError } from "../errors.js";
import type { OAuth } from "../oauth/types.js";
import type { PublicUser, Session } from "../types.js";
import { createScimHandler } from "../scim/index.js";
import type { ScimHandler, ScimOptions } from "../scim/index.js";
import { ResourceServerError } from "../resource/index.js";
import type { ResourceServer, VerifiedToken, VerifyOptions } from "../resource/index.js";

export interface AuthloomNextOptions extends Omit<CoreOptions, "oauth"> {
  oauth?: OAuth | ((tenantId: string | undefined) => OAuth);
  /** Resolve the tenant for app routes. Undefined means the default tenant. */
  tenant?: (req: Request) => string | undefined;
  /** Where the catch-all route is mounted. Default "/api/auth". */
  basePath?: string;
  /** Client IP for rate limiting / audit. Default: none. */
  ip?: (req: Request) => string | null | undefined;
}

export type AuthloomIdentity = Identity;
export type { ErrorReport } from "../http/core.js";

/** Cookie string (e.g. `cookies().toString()`) and optional headers, for contexts without a Request. */
export interface SessionInput {
  cookies: string | null;
  headers?: Headers;
  authorization?: string | null;
  /** Explicit tenant; otherwise `options.tenant` is called with a synthetic Request built from `headers`. */
  tenantId?: string;
}

export interface WithAuthOptions<C> {
  permission?: string;
  scope?: (req: Request, ctx: C) => string | null | undefined;
}

export interface WithApiOptions {
  /** Scopes the caller must hold (API key scopes, or the access token's `scope` claim when present). */
  scopes?: string[];
}

/** What withApiKey / withApiAuth hand to the handler. `apiKey` is set for API-key callers; `authloom` for any caller with a user. */
export interface ApiContext {
  apiKey?: ApiKeyIdentity;
  authloom?: AuthloomIdentity;
}

export interface MiddlewareOptions {
  /** Which paths need a signed-in user. Default: everything except the auth API itself. */
  protect?: (pathname: string) => boolean;
  /** Where to send unauthenticated page requests. Default "/login" (`?next=` is appended). */
  redirectTo?: string;
  /** "validate" (default) checks the session in the DB; "cookie" only checks a cookie/Bearer is present (edge-safe). */
  mode?: "validate" | "cookie";
}

export interface AuthloomNext {
  handler: (req: Request) => Promise<Response>;
  getSession: (input: Request | SessionInput) => Promise<{ user: PublicUser; session: Session } | null>;
  getAuth: (input: Request | SessionInput) => Promise<AuthloomIdentity | null>;
  /** Route wrapper for machine callers authenticating with an API key (`Authorization: Bearer alk_...` or `X-API-Key`). */
  withApiKey: <C = unknown>(
    handler: (req: Request, ctx: C & ApiContext) => Response | Promise<Response>,
    opts?: WithApiOptions,
  ) => (req: Request, ctx: C) => Promise<Response>;
  /** Like withApiKey but also accepts an authloom access token in `Authorization: Bearer`. */
  withApiAuth: <C = unknown>(
    handler: (req: Request, ctx: C & ApiContext) => Response | Promise<Response>,
    opts?: WithApiOptions,
  ) => (req: Request, ctx: C) => Promise<Response>;
  middleware: (opts?: MiddlewareOptions) => (req: Request) => Promise<Response | undefined>;
  withAuth: <C = unknown>(
    handler: (req: Request, ctx: C & { authloom: AuthloomIdentity }) => Response | Promise<Response>,
    opts?: WithAuthOptions<C>,
  ) => (req: Request, ctx: C) => Promise<Response>;
}

const MAX_BODY = 100_000;

function toResponse(r: HttpResult): Response {
  const headers = new Headers();
  for (const [k, v] of Object.entries(r.headers)) headers.set(k, v);
  for (const c of r.cookies) headers.append("Set-Cookie", c);
  let body: string | null = null;
  if (r.json !== undefined) {
    body = JSON.stringify(r.json);
    headers.set("Content-Type", "application/json; charset=utf-8");
  } else if (r.html !== undefined) {
    body = r.html;
    headers.set("Content-Type", "text/html; charset=utf-8");
  }
  return new Response(r.status === 204 || r.status === 304 ? null : body, { status: r.status, headers });
}

function errResponse(er: ErrorResponse, cookies: string[] = []): Response {
  return toResponse({ status: er.status, headers: { ...er.headers, "Cache-Control": "no-store" }, cookies, json: er.body });
}

/** Reads the body as text, stopping at MAX_BODY bytes: Content-Length can be absent (chunked) or wrong. */
async function readCapped(req: Request): Promise<string> {
  if (!req.body) return "";
  const reader = req.body.getReader();
  const dec = new TextDecoder();
  let text = "";
  let size = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    size += value.byteLength;
    if (size > MAX_BODY) {
      await reader.cancel().catch(() => {});
      throw new HttpError(413, "BAD_REQUEST", "Payload too large");
    }
    text += dec.decode(value, { stream: true });
  }
  return text + dec.decode();
}

async function readBody(req: Request): Promise<Record<string, unknown>> {
  const m = req.method.toUpperCase();
  if (m === "GET" || m === "HEAD" || m === "OPTIONS") return {};
  const ct = (req.headers.get("content-type") ?? "").toLowerCase();
  const isJson = ct.includes("json");
  const isForm = ct.includes("application/x-www-form-urlencoded");
  if (!isJson && !isForm) return {};
  const len = Number(req.headers.get("content-length") ?? "0");
  if (len > MAX_BODY) throw new HttpError(413, "BAD_REQUEST", "Payload too large");
  const text = await readCapped(req);
  if (!text) return {};
  if (isForm) {
    const out: Record<string, unknown> = {};
    for (const [k, v] of new URLSearchParams(text)) if (!(k in out)) out[k] = v;
    return out;
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    throw new HttpError(400, "BAD_REQUEST", "Invalid JSON body");
  }
  return parsed && typeof parsed === "object" && !Array.isArray(parsed) ? (parsed as Record<string, unknown>) : {};
}

export function authloomNext(auth: Authloom, options: AuthloomNextOptions): AuthloomNext {
  if (typeof options?.secret !== "string" || options.secret.length < 32) {
    throw new AuthloomError("CONFIG_ERROR", "authloomNext: `secret` must be at least 32 characters");
  }
  if (!options.ip) {
    console.warn(
      "[authloom] authloomNext: no `ip` option, so per-IP rate limits are off (sign-up has no other limit). " +
        'Pass e.g. `ip: (req) => req.headers.get("x-real-ip")` set by your proxy.',
    );
  }
  const core = createCore(auth, options);
  const basePath = ("/" + (options.basePath ?? "/api/auth").replace(/^\/+|\/+$/g, "")).replace(/^\/$/, "");
  const tenantOf = (req: Request): string | undefined => options.tenant?.(req) || undefined;
  const failed = (e: unknown, req: Request, cookies: string[] = []): Response =>
    errResponse(core.fail(e, { method: req.method, path: new URL(req.url).pathname }), cookies);

  function relPath(pathname: string): string | null {
    if (basePath === "") return pathname;
    if (pathname === basePath) return "/";
    return pathname.startsWith(basePath + "/") ? pathname.slice(basePath.length) : null;
  }

  function toHttp(req: Request, body: Record<string, unknown>, path: string): HttpRequest {
    return {
      method: req.method,
      url: req.url,
      path,
      header: (n) => req.headers.get(n),
      body,
      ip: options.ip?.(req) ?? null,
    };
  }

  async function handler(req: Request): Promise<Response> {
    try {
      const url = new URL(req.url);
      const path = relPath(url.pathname);
      if (path === null) return failed(new HttpError(404, "NOT_FOUND", "Not found"), req);
      const body = await readBody(req);
      const r = await core.handle(toHttp(req, body, path), () => tenantOf(req));
      return r ? toResponse(r) : failed(new HttpError(404, "NOT_FOUND", "Not found"), req);
    } catch (e) {
      return failed(e, req);
    }
  }

  /** Normalize a Request or SessionInput to the pieces the core needs. */
  function inputOf(input: Request | SessionInput): { cookie: string | null; authorization: string | null; tenantId: string | undefined; req: Request | null } {
    if (typeof Request !== "undefined" && input instanceof Request) {
      return { cookie: input.headers.get("cookie"), authorization: input.headers.get("authorization"), tenantId: tenantOf(input), req: input };
    }
    const i = input as SessionInput;
    let tenantId = i.tenantId;
    if (tenantId === undefined && options.tenant) {
      const host = i.headers?.get("host") ?? "localhost";
      tenantId = tenantOf(new Request(`http://${host}/`, i.headers ? { headers: i.headers } : {}));
    }
    return { cookie: i.cookies ?? i.headers?.get("cookie") ?? null, authorization: i.authorization ?? i.headers?.get("authorization") ?? null, tenantId, req: null };
  }

  async function getSession(input: Request | SessionInput): Promise<{ user: PublicUser; session: Session } | null> {
    const i = inputOf(input);
    const token = core.readSessionToken(i.cookie);
    return token ? core.validate(i.tenantId, token) : null;
  }

  async function getAuth(input: Request | SessionInput): Promise<AuthloomIdentity | null> {
    const i = inputOf(input);
    const bt = bearerToken(i.authorization);
    if (bt) {
      try {
        const claims: AccessTokenClaims = await core.authFor(i.tenantId).verifyAccessToken(bt);
        return { userId: claims.sub, claims };
      } catch (e) {
        if (isAuthloomError(e)) return null;
        throw e; // the database failed: not the same as "signed out"
      }
    }
    const s = await getSession(input);
    return s ? { userId: s.user.id, user: s.user, session: s.session } : null;
  }

  function middleware(opts: MiddlewareOptions = {}): (req: Request) => Promise<Response | undefined> {
    const protect = opts.protect ?? ((p: string) => relPath(p) === null);
    const redirectTo = opts.redirectTo ?? "/login";
    return async (req) => {
      const url = new URL(req.url);
      if (!protect(url.pathname)) return undefined;
      let ok: boolean;
      if (opts.mode === "cookie") {
        ok = !!core.readSessionToken(req.headers.get("cookie")) || !!bearerToken(req.headers.get("authorization"));
      } else {
        try {
          ok = (await getAuth(req)) !== null;
        } catch {
          ok = false;
        }
      }
      if (ok) return undefined;
      if (url.pathname === "/api" || url.pathname.startsWith("/api/")) {
        return toResponse({
          status: 401,
          headers: { "WWW-Authenticate": "Bearer", "Cache-Control": "no-store" },
          cookies: [],
          json: { error: { code: "UNAUTHENTICATED", message: "Authentication required" } },
        });
      }
      const target = new URL(redirectTo, url);
      target.searchParams.set("next", url.pathname + url.search);
      return new Response(null, { status: 302, headers: { Location: target.toString(), "Cache-Control": "no-store" } });
    };
  }

  function withAuth<C = unknown>(
    fn: (req: Request, ctx: C & { authloom: AuthloomIdentity }) => Response | Promise<Response>,
    opts: WithAuthOptions<C> = {},
  ): (req: Request, ctx: C) => Promise<Response> {
    return async (req, ctx) => {
      const cookies: string[] = [];
      try {
        const tenantId = tenantOf(req);
        const id = await core.authenticate(toHttp(req, {}, new URL(req.url).pathname), tenantId, true, cookies);
        if (!id) throw new HttpError(401, "UNAUTHENTICATED", "Authentication required");
        if (opts.permission) {
          const scope = opts.scope?.(req, ctx);
          const ok = await core.authFor(tenantId).rbac.can(id.userId, opts.permission, scope === undefined ? {} : { scope });
          if (!ok) throw new AuthloomError("FORBIDDEN", "Permission denied");
        }
        const res = await fn(req, { ...(ctx as object), authloom: id } as C & { authloom: AuthloomIdentity });
        if (cookies.length === 0) return res;
        const out = new Response(res.body, { status: res.status, statusText: res.statusText, headers: new Headers(res.headers) });
        for (const c of cookies) out.headers.append("Set-Cookie", c);
        return out;
      } catch (e) {
        return failed(e, req, cookies);
      }
    };
  }

  const withApi =
    (allowToken: boolean) =>
    <C = unknown>(
      fn: (req: Request, ctx: C & ApiContext) => Response | Promise<Response>,
      opts: WithApiOptions = {},
    ): ((req: Request, ctx: C) => Promise<Response>) =>
    async (req, ctx) => {
      try {
        const r = await core.authenticateApi(toHttp(req, {}, new URL(req.url).pathname), tenantOf(req), { allowToken, ...(opts.scopes ? { scopes: opts.scopes } : {}) });
        const apiCtx: ApiContext = {};
        if (r.apiKey) apiCtx.apiKey = r.apiKey;
        if (r.identity) apiCtx.authloom = r.identity;
        return await fn(req, { ...(ctx as object), ...apiCtx } as C & ApiContext);
      } catch (e) {
        return failed(e, req);
      }
    };

  return { handler, getSession, getAuth, middleware, withAuth, withApiKey: withApi(false), withApiAuth: withApi(true) };
}

/**
 * Protects a route handler with a Bearer access token verified by a resource server (`authloom/resource`).
 * The handler receives the verified token as its second argument (the route context follows as the third).
 * Answers 401 `invalid_token` / 403 `insufficient_scope` with an RFC 6750 `WWW-Authenticate` header and a JSON
 * body `{ error, error_description }`. Unexpected failures (such as an unreachable JWKS endpoint) are rethrown
 * and never let the request through.
 */
export function withToken<C = unknown>(
  rs: ResourceServer,
  handler: (req: Request, token: VerifiedToken, ctx: C) => Response | Promise<Response>,
  opts?: VerifyOptions,
): (req: Request, ctx: C) => Promise<Response> {
  if (opts?.anyScopes && opts.anyScopes.length === 0) throw new Error("withToken: `anyScopes` must not be empty");
  return async (req, ctx) => {
    let token: VerifiedToken;
    try {
      token = await rs.verify(rs.fromRequest(req), opts);
    } catch (e) {
      if (e instanceof ResourceServerError) {
        return new Response(JSON.stringify(e.body), {
          status: e.status,
          headers: { "Content-Type": "application/json; charset=utf-8", "WWW-Authenticate": e.wwwAuthenticate, "Cache-Control": "no-store" },
        });
      }
      throw e;
    }
    return handler(req, token, ctx);
  };
}

/**
 * SCIM 2.0 provisioning (`authloom/scim`) for a Next.js route handler:
 *
 *   // app/api/t/[tenantId]/scim/v2/[[...path]]/route.ts
 *   export const { GET, POST, PUT, PATCH, DELETE } = authloomScimNext(auth, { basePath: "/api", exposeRole: (r) => r !== "owner", ip: (r) => r.headers.get("x-real-ip") });
 *
 * The tenant comes from the path; `basePath` is the part of the URL before `/t/`.
 */
export function authloomScimNext(auth: Authloom, options: ScimOptions) {
  const handler: ScimHandler = createScimHandler(auth, options);
  const h = (req: Request): Promise<Response> => handler(req);
  return { handler, GET: h, POST: h, PUT: h, PATCH: h, DELETE: h };
}
