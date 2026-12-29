/**
 * Resource server: verifies authloom access tokens in any API, including APIs that don't run authloom.
 *
 * Edge-safe: depends on `jose` only (no `node:` imports), so it runs on Node, Deno, Bun and edge runtimes.
 * Framework wrappers live in `authloom/express` (`requireToken`) and `authloom/next` (`withToken`).
 *
 * Checks: signature (algorithms pinned to asymmetric ones, taken from the JWKS keys when they declare `alg`, or from the `algorithms` option),
 * `iss`, `aud`, `exp`, `nbf`, and header `typ` (`at+jwt` for provider tokens; `JWT` for first-party tokens only
 * with `acceptFirstPartyTokens`). Fails closed: anything unexpected is `invalid_token`, never a pass.
 */
import { createLocalJWKSet, createRemoteJWKSet, decodeProtectedHeader, errors, jwtVerify } from "jose";
import type { JWK, JWTPayload } from "jose";

export type { JWK };

export interface ResourceServerOptions {
  /** Accepted `iss` value(s). Per-tenant issuers are separate values, e.g. `["https://auth.example.com", "https://auth.example.com/t/acme"]`. */
  issuer: string | string[];
  /** Accepted `aud` value(s): the identifier(s) of this API. */
  audience: string | string[];
  /** Static public JWKS (e.g. fetched at deploy time). Give exactly one of `jwks` and `jwksUri`. */
  jwks?: { keys: JWK[] };
  /** URL of the issuer's JWKS (`/.well-known/jwks.json`), fetched and cached by jose. https only (http for loopback). */
  jwksUri?: string;
  /**
   * Pin the accepted signature algorithms, e.g. `["ML-DSA-65"]` to run post-quantum only. Must be asymmetric.
   * Default: the algs declared in `jwks`, or every asymmetric alg with `jwksUri`. With `jwks`, algs the keys
   * do not declare are dropped, and an empty result is a configuration error.
   */
  algorithms?: string[];
  /**
   * Accept only ML-DSA-87, for an issuer that runs with `cnsa2`. Then `algorithms` and the keys in `jwks` may not name another
   * alg, and other keys behind `jwksUri` are never used. Needs a runtime with ML-DSA (Node.js 24.7+ or Bun 1.5+).
   */
  cnsa2?: boolean;
  /** Allowed clock skew in seconds. Default 30, at most 300. */
  clockToleranceSeconds?: number;
  /**
   * Also accept authloom's own first-party access tokens (header typ `JWT`, from `auth.issueTokens`).
   * Default true. Provider access tokens (`at+jwt`) are always accepted.
   */
  acceptFirstPartyTokens?: boolean;
  /** Clock override, mainly for tests. */
  now?: () => Date;
}

export interface VerifyOptions {
  /** The token must carry all of these scopes. */
  scopes?: string[];
  /** The token must carry at least one of these scopes. */
  anyScopes?: string[];
}

export interface VerifiedToken {
  sub: string;
  /** Tenant id (`tid` claim), or null. */
  tid: string | null;
  /** OAuth client (`client_id` claim, falling back to `azp`), or null for first-party tokens. */
  clientId: string | null;
  scopes: string[];
  amr: string[];
  claims: JWTPayload;
}

export interface ResourceServer {
  verify(token: string, opts?: VerifyOptions): Promise<VerifiedToken>;
  /** Extracts the Bearer token from a Fetch `Request` or any `{ headers }` (Fetch `Headers` or a Node header object). */
  fromRequest(req: Request | { headers: unknown }): string;
}

const REALM = "authloom";
const MAX_TOKEN_LENGTH = 16_384;
/** RFC 6750 b64token. */
const B64TOKEN = /^[A-Za-z0-9\-._~+/]+=*$/;

/**
 * Thrown for a missing, invalid or under-privileged token. Answer with `status`, the `wwwAuthenticate` header
 * and a body of `{ error: code, error_description: description }`.
 */
export class ResourceServerError extends Error {
  readonly status: 401 | 403;
  /** Value for the `WWW-Authenticate` response header (RFC 6750 section 3). */
  readonly wwwAuthenticate: string;
  readonly description: string;
  constructor(
    readonly code: "invalid_token" | "insufficient_scope",
    description: string,
    opts: { requiredScopes?: string[]; omitErrorParam?: boolean } = {},
  ) {
    super(description);
    this.name = "ResourceServerError";
    this.description = description;
    this.status = code === "insufficient_scope" ? 403 : 401;
    // Descriptions are fixed strings, never request data, so they are safe inside a quoted-string.
    const params = [`realm="${REALM}"`];
    if (!opts.omitErrorParam) {
      params.push(`error="${code}"`, `error_description="${description}"`);
      if (code === "insufficient_scope" && opts.requiredScopes?.length) params.push(`scope="${opts.requiredScopes.join(" ")}"`);
    }
    this.wwwAuthenticate = `Bearer ${params.join(", ")}`;
  }
  /** JSON body for the response. */
  get body(): { error: string; error_description: string } {
    return { error: this.code, error_description: this.description };
  }
}

const ASYMMETRIC_ALGS = ["ES256", "ES384", "ES512", "EdDSA", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512", "ML-DSA-44", "ML-DSA-65", "ML-DSA-87"];
const CNSA2_ALG = "ML-DSA-87";
const AT_TYPES = new Set(["at+jwt", "application/at+jwt"]);

function normalizeTyp(typ: unknown): string | null {
  return typeof typ === "string" ? typ.toLowerCase() : null;
}

function cfgError(msg: string): Error {
  return new Error(`createResourceServer: ${msg}`);
}

function checkStringList(v: unknown, name: string): string[] {
  const list = Array.isArray(v) ? v : [v];
  if (list.length === 0 || list.some((x) => typeof x !== "string" || x === "")) throw cfgError(`\`${name}\` must be a non-empty string or array of non-empty strings`);
  return list as string[];
}

function algsFromJwks(keys: JWK[]): string[] {
  if (!Array.isArray(keys) || keys.length === 0) throw cfgError("`jwks.keys` must be a non-empty array");
  const algs = new Set<string>();
  let allDeclared = true;
  for (const k of keys) {
    if (!k || typeof k !== "object" || k.kty === "oct" || "k" in k || "d" in k) {
      throw cfgError("`jwks` must contain public asymmetric keys only (no oct keys or private parameters)");
    }
    if (typeof k.alg === "string") {
      if (!ASYMMETRIC_ALGS.includes(k.alg)) throw cfgError(`unsupported or non-asymmetric alg "${k.alg}" in jwks`);
      algs.add(k.alg);
    } else {
      allDeclared = false;
    }
  }
  return allDeclared ? [...algs] : ASYMMETRIC_ALGS;
}

function parseScopes(v: unknown): string[] {
  if (typeof v === "string") return v.split(" ").filter(Boolean);
  if (Array.isArray(v)) return v.filter((x): x is string => typeof x === "string" && x !== "");
  return [];
}

function isLoopback(host: string): boolean {
  return host === "localhost" || host === "127.0.0.1" || host === "[::1]" || host.endsWith(".localhost");
}

export function createResourceServer(options: ResourceServerOptions): ResourceServer {
  if (!options || typeof options !== "object") throw cfgError("options are required");
  const issuer = checkStringList(options.issuer, "issuer");
  const audience = checkStringList(options.audience, "audience");
  if ((options.jwks === undefined) === (options.jwksUri === undefined)) throw cfgError("give exactly one of `jwks` and `jwksUri`");
  const tolerance = options.clockToleranceSeconds ?? 30;
  // RFC 8725 3.10: a small leeway, a few minutes at most.
  if (typeof tolerance !== "number" || !(tolerance >= 0 && tolerance <= 300)) throw cfgError("`clockToleranceSeconds` must be a number from 0 to 300");
  const firstParty = options.acceptFirstPartyTokens !== false;
  const now = options.now ?? (() => new Date());

  const pinned = options.algorithms === undefined ? undefined : checkStringList(options.algorithms, "algorithms");
  if (pinned?.some((a) => !ASYMMETRIC_ALGS.includes(a))) throw cfgError("`algorithms` may only list asymmetric algs: " + ASYMMETRIC_ALGS.join(", "));

  if (options.cnsa2 !== undefined && typeof options.cnsa2 !== "boolean") throw cfgError("`cnsa2` must be true or false");
  if (options.cnsa2) {
    if (pinned?.some((a) => a !== CNSA2_ALG)) throw cfgError(`with \`cnsa2\`, \`algorithms\` may only list ${CNSA2_ALG}`);
    if (options.jwks?.keys?.some((k) => k?.alg !== CNSA2_ALG)) throw cfgError(`with \`cnsa2\`, every key in \`jwks\` must have alg ${CNSA2_ALG}`);
  }

  let getKey: ReturnType<typeof createLocalJWKSet> | ReturnType<typeof createRemoteJWKSet>;
  let algorithms: string[];
  if (options.jwks) {
    algorithms = algsFromJwks(options.jwks.keys);
    if (pinned) {
      algorithms = algorithms.filter((a) => pinned.includes(a));
      if (algorithms.length === 0) throw cfgError("`algorithms` matches none of the algs in `jwks`");
    }
    getKey = createLocalJWKSet(options.jwks as { keys: JWK[] });
  } else {
    let url: URL;
    try {
      url = new URL(options.jwksUri!);
    } catch {
      throw cfgError("`jwksUri` is not a valid URL");
    }
    if (url.protocol !== "https:" && !(url.protocol === "http:" && isLoopback(url.hostname))) {
      throw cfgError("`jwksUri` must use https (http is only allowed for localhost)");
    }
    algorithms = options.cnsa2 ? [CNSA2_ALG] : (pinned ?? ASYMMETRIC_ALGS);
    getKey = createRemoteJWKSet(url);
  }

  function checkScopes(have: string[], opts: VerifyOptions | undefined) {
    if (!opts) return;
    const all = opts.scopes ?? [];
    const any = opts.anyScopes;
    if (any !== undefined && any.length === 0) throw new Error("verify: `anyScopes` must not be empty");
    const set = new Set(have);
    const missingAll = all.some((s) => !set.has(s));
    const missingAny = any !== undefined && !any.some((s) => set.has(s));
    if (missingAll || missingAny) {
      throw new ResourceServerError("insufficient_scope", "The token does not carry the required scope", {
        requiredScopes: [...new Set([...all, ...(any ?? [])])],
      });
    }
  }

  const invalid = (description = "The access token is invalid") => new ResourceServerError("invalid_token", description);

  async function verify(token: string, opts?: VerifyOptions): Promise<VerifiedToken> {
    if (typeof token !== "string" || token === "" || token.length > MAX_TOKEN_LENGTH) throw invalid();
    let typ: string | null;
    try {
      typ = normalizeTyp(decodeProtectedHeader(token).typ);
    } catch {
      throw invalid();
    }
    const isAt = typ !== null && AT_TYPES.has(typ);
    const isFirstParty = typ === "jwt";
    if (!isAt && !(firstParty && isFirstParty)) throw invalid();

    let payload: JWTPayload;
    try {
      ({ payload } = await jwtVerify(token, getKey as ReturnType<typeof createLocalJWKSet>, {
        issuer,
        audience,
        algorithms,
        clockTolerance: tolerance,
        currentDate: now(),
        requiredClaims: ["exp", "iat", "sub"],
      }));
    } catch (e) {
      if (e instanceof errors.JWTExpired) throw invalid("The access token expired");
      // Infrastructure failures (JWKS unreachable, timeout, non-JOSE errors) are not the caller's fault and
      // must not look like a bad token; they still fail closed because the error propagates.
      if (!(e instanceof errors.JOSEError) || e instanceof errors.JWKSTimeout || e.code === "ERR_JOSE_GENERIC") throw e;
      throw invalid();
    }
    if (typeof payload.sub !== "string" || payload.sub === "") throw invalid();
    // First-party `JWT` tokens share a header typ with OIDC ID tokens; never let an ID token act as an access token.
    // `azp` is on every authloom ID token and reserved out of first-party tokens; nonce and at_hash are optional.
    if (isFirstParty && ("azp" in payload || "nonce" in payload || "at_hash" in payload)) throw invalid();

    const scopes = parseScopes(payload.scope);
    checkScopes(scopes, opts);
    const clientId = typeof payload.client_id === "string" ? payload.client_id : typeof payload.azp === "string" ? payload.azp : null;
    return {
      sub: payload.sub,
      tid: typeof payload.tid === "string" ? payload.tid : null,
      clientId,
      scopes,
      amr: Array.isArray(payload.amr) ? payload.amr.filter((x): x is string => typeof x === "string") : [],
      claims: payload,
    };
  }

  function headerValue(headers: unknown): string | null {
    if (headers && typeof (headers as Headers).get === "function") return (headers as Headers).get("authorization");
    if (headers && typeof headers === "object") {
      const h = headers as Record<string, unknown>;
      let found: unknown;
      for (const k of Object.keys(h)) if (k.toLowerCase() === "authorization") found = h[k];
      if (Array.isArray(found)) {
        if (found.length !== 1) throw invalid("Multiple Authorization headers");
        found = found[0];
      }
      return typeof found === "string" ? found : null;
    }
    return null;
  }

  function fromRequest(req: Request | { headers: unknown }): string {
    const value = headerValue((req as { headers: unknown })?.headers);
    const missing = () => new ResourceServerError("invalid_token", "Bearer token required", { omitErrorParam: true });
    if (!value) throw missing();
    const m = /^([^\s]+)\s+(.*)$/s.exec(value.trim());
    if (!m || m[1]!.toLowerCase() !== "bearer") throw missing(); // another scheme (Basic, ...) is not a token attempt
    const token = m[2]!;
    if (!token || token.length > MAX_TOKEN_LENGTH || !B64TOKEN.test(token)) throw invalid("Malformed bearer token");
    return token;
  }

  return { verify, fromRequest };
}
