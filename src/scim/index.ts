/**
 * SCIM 2.0 provisioning (RFC 7643 / 7644) for authloom tenants, as a Fetch API handler.
 *
 *   const scim = createScimHandler(auth, { basePath: "/api" });
 *   // answers   {basePath}/t/{tenantId}/scim/v2/{ServiceProviderConfig|ResourceTypes|Schemas|Users|Groups}[/{id}]
 *
 * Point the identity provider at `https://your.app/api/t/acme/scim/v2` with `Authorization: Bearer alk_...`: an API
 * key of THAT tenant that carries the `scim` scope (`auth.tenant("acme").apiKeys.create({ name, scopes: ["scim"] })`).
 *
 * Security
 * - The tenant is in the path and the key must verify against exactly that tenant. A key of tenant A therefore can
 *   never see or change tenant B. Every authentication failure (no key, malformed, unknown, wrong secret, wrong
 *   tenant, revoked, expired, owner disabled, missing `scim` scope, unknown tenant) is the same 401. Only a
 *   rate-limited caller sees something else (429 with Retry-After).
 * - Pass `ip` so failed key attempts are counted per client address; without it brute-forcing is not rate limited.
 *   authloom never reads X-Forwarded-For itself.
 * - Request bodies are capped at 1 MiB, lists at 200 per page, PATCH at 500 operations, members at 5000 per request.
 * - Responses are `Cache-Control: no-store`. No credential ever appears in a response or an event.
 *
 * A key with the `scim` scope can change every user of its tenant and the members of every role. Use a dedicated key
 * for the provisioning client, and `exposeRole` to keep sensitive roles out of SCIM.
 *
 * Runtime: this module itself uses only Web APIs (Request, Response, URL, TextDecoder). It runs wherever your database
 * adapter and `authloom` run; it is not tied to Node.
 */
import { isAuthloomError, AuthloomError } from "../errors.js";
import type { Authloom } from "../config.js";
import { bearerToken } from "../http/cookies.js";
import { BEARER_CHALLENGE } from "../http/errors.js";
import { getInternals, isValidTenantId } from "../core/context.js";
import type { ScimCtx, ScimReply } from "./ctx.js";
import { discovery, serviceProviderConfig } from "./discovery.js";
import { createGroup, deleteGroup, getGroup, listGroups, patchGroup, replaceGroup } from "./groups.js";
import { createUser, deleteUser, getUser, listUsers, patchUser, replaceUser } from "./users.js";
import { SCIM_CONTENT_TYPE, ScimError, URN, invalidSyntax, notFound, parseJsonObject } from "./util.js";

export { ScimError } from "./util.js";

export const SCIM_SCOPE = "scim";
export const MAX_BODY_BYTES = 1024 * 1024;

export interface ScimOptions {
  /**
   * Path prefix the handler is reachable under, e.g. "/api" when the full SCIM base URL is
   * `https://host/api/t/{tenantId}/scim/v2`. Default "" (root). Must start with "/" and not end with one.
   */
  basePath?: string;
  /** Client address for rate limiting failed key attempts. Default: none (no per-address limiting). */
  ip?: (req: Request) => string | null | undefined;
  /**
   * Public origin used in `meta.location` (e.g. "https://auth.example.com"), for deployments behind a proxy that
   * rewrites the host. Default: the origin of the request URL.
   */
  origin?: string;
  /**
   * Required. Return false to hide a role from SCIM: it is not listed, cannot be read, changed or deleted, no group
   * can take its name, and a user who holds it cannot be changed, re-enabled or deleted through SCIM.
   * Pass `() => true` to expose every role.
   */
  exposeRole: (roleName: string) => boolean;
}

/** The Fetch handler, plus `matches(url)` to let framework adapters pass non-SCIM requests on. */
export interface ScimHandler {
  (req: Request): Promise<Response>;
  /** Does this URL (absolute, or path with optional query) belong to the SCIM routes? Does no authentication. */
  matches(url: string): boolean;
}

const ROUTE = /^\/t\/([^/]+)\/scim\/v2(?:\/([^/]+)(?:\/([^/]+))?)?\/?$/;

interface Route {
  tenantId: string;
  resource: string | undefined;
  id: string | undefined;
}

function normalizeBase(basePath: unknown): string {
  if (basePath === undefined) return "";
  if (typeof basePath !== "string" || (basePath !== "" && (!basePath.startsWith("/") || basePath.endsWith("/")))) {
    throw new AuthloomError("CONFIG_ERROR", 'createScimHandler: `basePath` must be "" or start with "/" and not end with one');
  }
  return basePath;
}

function normalizeOrigin(origin: unknown): string | null {
  if (origin === undefined) return null;
  let u: URL | null = null;
  try {
    u = typeof origin === "string" ? new URL(origin) : null;
  } catch {
    u = null;
  }
  if (!u || (u.protocol !== "https:" && u.protocol !== "http:")) {
    throw new AuthloomError("CONFIG_ERROR", "createScimHandler: `origin` must be an http(s) origin such as https://auth.example.com");
  }
  return u.origin;
}

const decode = (s: string | undefined): string | undefined => {
  if (s === undefined) return undefined;
  try {
    return decodeURIComponent(s);
  } catch {
    return "\u0000"; // never matches anything; becomes a 404
  }
};

function json(status: number, body: unknown, headers: Record<string, string> = {}): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": SCIM_CONTENT_TYPE, "Cache-Control": "no-store", ...headers },
  });
}

function errorResponse(e: ScimError): Response {
  return json(
    e.status,
    { schemas: [URN.error], status: String(e.status), detail: e.detail, ...(e.scimType ? { scimType: e.scimType } : {}) },
    e.headers,
  );
}

const unauthorized = (): ScimError => new ScimError(401, "Authentication required", undefined, { "WWW-Authenticate": BEARER_CHALLENGE });

/** Reads the body, refusing more than MAX_BODY_BYTES (checked while streaming, not only via Content-Length). */
async function readBody(req: Request): Promise<string> {
  const declared = req.headers.get("content-length");
  if (declared !== null && Number(declared) > MAX_BODY_BYTES) throw new ScimError(413, "Request body is too large");
  if (!req.body) return "";
  const reader = req.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.byteLength;
    if (total > MAX_BODY_BYTES) {
      await reader.cancel().catch(() => undefined);
      throw new ScimError(413, "Request body is too large");
    }
    chunks.push(value);
  }
  const all = new Uint8Array(total);
  let at = 0;
  for (const c of chunks) {
    all.set(c, at);
    at += c.byteLength;
  }
  try {
    return new TextDecoder("utf-8", { fatal: true }).decode(all);
  } catch {
    throw invalidSyntax("Request body is not valid UTF-8");
  }
}

function requireJson(req: Request): void {
  const type = (req.headers.get("content-type") ?? "").split(";")[0]!.trim().toLowerCase();
  if (type !== SCIM_CONTENT_TYPE && type !== "application/json") {
    throw new ScimError(415, `Content-Type must be ${SCIM_CONTENT_TYPE} or application/json`);
  }
}

export function createScimHandler(auth: Authloom, options: ScimOptions): ScimHandler {
  if (typeof options?.exposeRole !== "function") {
    throw new AuthloomError("CONFIG_ERROR", "createScimHandler requires exposeRole: (roleName) => boolean; pass () => true to expose every role");
  }
  const internals = getInternals(auth);
  const basePath = normalizeBase(options.basePath);
  const fixedOrigin = normalizeOrigin(options.origin);
  const exposeRole = options.exposeRole;

  function route(url: string): Route | null {
    let path: string;
    try {
      path = new URL(url, "http://scim.invalid").pathname;
    } catch {
      return null;
    }
    if (basePath !== "") {
      if (!path.startsWith(basePath) || (path.length > basePath.length && path[basePath.length] !== "/")) return null;
      path = path.slice(basePath.length);
    }
    const m = ROUTE.exec(path);
    return m ? { tenantId: m[1]!, resource: decode(m[2]), id: decode(m[3]) } : null;
  }

  /** Verifies the key against the path's tenant with the `scim` scope. Anything but success is the same 401 (429 when rate limited). */
  async function authenticate(req: Request, tenantId: string, origin: string): Promise<ScimCtx> {
    const token = bearerToken(req.headers.get("authorization"));
    if (!token || !isValidTenantId(tenantId)) throw unauthorized();
    try {
      // Only existing tenants reach auth.tenant(): it caches one entry per id, which a flood of made-up ids must not grow.
      await internals.ensureTenant(tenantId);
    } catch (e) {
      if (isAuthloomError(e) && e.code === "TENANT_NOT_FOUND") throw unauthorized();
      throw e;
    }
    const tenant = auth.tenant(tenantId);
    let verified;
    try {
      verified = await tenant.apiKeys.verify(token, { scopes: [SCIM_SCOPE], ip: options.ip?.(req) ?? null });
    } catch (e) {
      if (isAuthloomError(e)) {
        if (e.code === "RATE_LIMITED") {
          const ra = e.details?.retryAfterSeconds;
          throw new ScimError(429, "Too many requests", undefined, typeof ra === "number" ? { "Retry-After": String(Math.ceil(ra)) } : {});
        }
        throw unauthorized();
      }
      throw e;
    }
    if (verified.tenantId !== tenantId) throw unauthorized();
    if (!verified.scopes.includes(SCIM_SCOPE)) throw unauthorized(); // a "*" key matches the check above but is not a SCIM key
    return {
      tenantId,
      tenant,
      internals,
      adapter: internals.adapter,
      base: `${origin}${basePath}/t/${tenantId}/scim/v2`,
      apiKeyPublicId: verified.apiKey.publicId,
      exposeRole,
    };
  }

  const methodNotAllowed = (allow: string): ScimError => new ScimError(405, "Method not allowed", undefined, { Allow: allow });

  async function dispatch(ctx: ScimCtx, req: Request, r: Route, params: URLSearchParams): Promise<ScimReply> {
    const method = req.method.toUpperCase();
    const ifMatch = req.headers.get("if-match");
    const body = async (): Promise<Record<string, unknown>> => {
      requireJson(req);
      return parseJsonObject(await readBody(req));
    };
    switch (r.resource?.toLowerCase()) {
      case "serviceproviderconfig":
        if (r.id !== undefined) throw notFound();
        if (method !== "GET") throw methodNotAllowed("GET");
        return { status: 200, body: serviceProviderConfig(ctx.base) };
      case "resourcetypes":
      case "schemas":
        if (method !== "GET") throw methodNotAllowed("GET");
        return { status: 200, body: discovery(r.resource!.toLowerCase() === "schemas" ? "Schemas" : "ResourceTypes", r.id, ctx.base) };
      case "users":
        if (r.id === undefined) {
          if (method === "GET") return listUsers(ctx, params);
          if (method === "POST") return createUser(ctx, await body());
          throw methodNotAllowed("GET, POST");
        }
        if (method === "GET") return getUser(ctx, r.id);
        if (method === "PUT") return replaceUser(ctx, r.id, await body(), ifMatch);
        if (method === "PATCH") return patchUser(ctx, r.id, await body(), ifMatch);
        if (method === "DELETE") return deleteUser(ctx, r.id, ifMatch);
        throw methodNotAllowed("GET, PUT, PATCH, DELETE");
      case "groups":
        if (r.id === undefined) {
          if (method === "GET") return listGroups(ctx, params);
          if (method === "POST") return createGroup(ctx, await body());
          throw methodNotAllowed("GET, POST");
        }
        if (method === "GET") return getGroup(ctx, r.id, params);
        if (method === "PUT") return replaceGroup(ctx, r.id, await body(), ifMatch);
        if (method === "PATCH") return patchGroup(ctx, r.id, await body(), ifMatch);
        if (method === "DELETE") return deleteGroup(ctx, r.id, ifMatch);
        throw methodNotAllowed("GET, PUT, PATCH, DELETE");
      default:
        throw notFound();
    }
  }

  const handler = (async (req: Request): Promise<Response> => {
    try {
      const url = new URL(req.url);
      const r = route(req.url);
      if (!r) throw notFound();
      const ctx = await authenticate(req, r.tenantId, fixedOrigin ?? url.origin);
      const out = await dispatch(ctx, req, r, url.searchParams);
      if (out.status === 204) return new Response(null, { status: 204, headers: { "Cache-Control": "no-store", ...out.headers } });
      return json(out.status, out.body, out.headers);
    } catch (e) {
      if (e instanceof ScimError) return errorResponse(e);
      if (isAuthloomError(e)) {
        if (e.code === "RATE_LIMITED") {
          const ra = e.details?.retryAfterSeconds;
          return errorResponse(new ScimError(429, "Too many requests", undefined, typeof ra === "number" ? { "Retry-After": String(Math.ceil(ra)) } : {}));
        }
        if (e.status < 500) return errorResponse(new ScimError(e.status, e.message));
      }
      console.error("[authloom] SCIM request failed:", e);
      return errorResponse(new ScimError(500, "Internal server error"));
    }
  }) as ScimHandler;
  handler.matches = (url) => route(url) !== null;
  return handler;
}
