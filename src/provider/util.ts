import { createHmac } from "node:crypto";
import { AuthloomError } from "../errors.js";
import type { EndpointResponse } from "./types.js";

export const OIDC_SCOPES = ["openid", "profile", "email", "offline_access"] as const;
/** Scopes that only make sense for a user (never granted to client_credentials). */
export const USER_SCOPES: ReadonlySet<string> = new Set(OIDC_SCOPES);

export const NO_STORE = { "Cache-Control": "no-store", Pragma: "no-cache" } as const;

export function parseScope(scope: string | undefined | null): string[] {
  if (!scope) return [];
  return [...new Set(scope.split(" ").filter(Boolean))];
}

export function jsonResponse(status: number, body: Record<string, unknown> | null, headers: Record<string, string> = {}): EndpointResponse {
  return { status, headers: { ...NO_STORE, ...(body ? { "Content-Type": "application/json" } : {}), ...headers }, body };
}

/** RFC 6749 section 5.2 error response. */
export function oauthError(status: number, error: string, description?: string, headers: Record<string, string> = {}): EndpointResponse {
  return jsonResponse(status, { error, ...(description ? { error_description: description } : {}) }, headers);
}

export const BASIC_CHALLENGE = { "WWW-Authenticate": 'Basic realm="authloom", charset="UTF-8"' };

export function bearerChallenge(error?: string, description?: string, scope?: string): Record<string, string> {
  const parts = ['realm="authloom"'];
  if (error) parts.push(`error="${error}"`);
  if (description) parts.push(`error_description="${description.replace(/"/g, "'")}"`);
  if (scope) parts.push(`scope="${scope}"`);
  return { "WWW-Authenticate": `Bearer ${parts.join(", ")}` };
}

const formDecode = (s: string): string => decodeURIComponent(s.replace(/\+/g, "%20"));

/** Parses `Authorization: Basic` per RFC 6749 section 2.3.1 (credentials are form-urlencoded before base64). */
export function parseBasic(header: string | null | undefined): { id: string; secret: string } | "malformed" | null {
  if (!header) return null;
  const m = /^basic\s+(\S+)\s*$/i.exec(header);
  if (!m) return null;
  try {
    const decoded = Buffer.from(m[1]!, "base64").toString("utf8");
    const i = decoded.indexOf(":");
    if (i < 0) return "malformed";
    return { id: formDecode(decoded.slice(0, i)), secret: formDecode(decoded.slice(i + 1)) };
  } catch {
    return "malformed";
  }
}

export function parseBearer(header: string | null | undefined): string | null {
  if (!header) return null;
  const m = /^bearer\s+(\S+)\s*$/i.exec(header);
  return m ? m[1]! : null;
}

/** Throws INVALID_REQUEST unless the URI is absolute, https (or http on loopback), fragment-free and credential-free. */
export function assertValidRedirectUri(uri: unknown, what = "redirect URI"): string {
  if (typeof uri !== "string" || !uri || uri.length > 2048) throw new AuthloomError("INVALID_REQUEST", `Invalid ${what}`);
  let u: URL;
  try {
    u = new URL(uri);
  } catch {
    throw new AuthloomError("INVALID_REQUEST", `Invalid ${what}: must be an absolute URL`);
  }
  if (uri.includes("#") || u.hash) throw new AuthloomError("INVALID_REQUEST", `Invalid ${what}: fragments are not allowed`);
  if (u.username || u.password) throw new AuthloomError("INVALID_REQUEST", `Invalid ${what}: credentials are not allowed`);
  if (u.hostname.includes("*")) throw new AuthloomError("INVALID_REQUEST", `Invalid ${what}: wildcards are not allowed`);
  const loopback = u.hostname === "localhost" || u.hostname === "127.0.0.1" || u.hostname === "[::1]";
  if (!(u.protocol === "https:" || (u.protocol === "http:" && loopback))) {
    throw new AuthloomError("INVALID_REQUEST", `Invalid ${what}: must be https (http only for localhost)`);
  }
  return uri;
}

/** Appends query parameters to a redirect URI (keeps any query it already has). */
export function withParams(uri: string, params: Record<string, string | undefined | null>): string {
  const u = new URL(uri);
  for (const [k, v] of Object.entries(params)) if (v !== undefined && v !== null) u.searchParams.append(k, v);
  return u.toString();
}

/** HMAC derived from config.secret, used to sign the `al_after` re-authentication marker. SHA-384 with `cnsa2`. */
export function signKwAfter(hash: "sha256" | "sha384", secret: string, tenantId: string, clientId: string, ts: number): string {
  const key = createHmac(hash, "authloom/provider/al_after/v1").update(secret).digest();
  return createHmac(hash, key).update(`${tenantId}|${clientId}|${ts}`).digest("base64url");
}
