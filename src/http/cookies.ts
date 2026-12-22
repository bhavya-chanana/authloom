/** Framework-neutral cookie helpers shared by the Express and Fetch (Next.js) adapters. */

export function parseCookies(header: string | null | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  if (!header) return out;
  for (const part of header.split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    // Only space and tab, as browsers do: trim() would also strip e.g. U+00A0, so a cookie a browser does not treat as
    // `__Host-` (and lets a sibling subdomain set) would be read as one.
    const name = part.slice(0, i).replace(/^[ \t]+|[ \t]+$/g, "");
    let value = part.slice(i + 1).replace(/^[ \t]+|[ \t]+$/g, "");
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

export interface CookieAttrs {
  maxAge: number;
  secure: boolean;
  sameSite: "Lax" | "Strict";
  path: string;
  domain?: string;
}

export function serializeCookie(name: string, value: string, a: CookieAttrs): string {
  let s = `${name}=${encodeURIComponent(value)}; Path=${a.path}; Max-Age=${Math.max(0, Math.floor(a.maxAge))}; HttpOnly; SameSite=${a.sameSite}`;
  if (a.maxAge <= 0) s += "; Expires=Thu, 01 Jan 1970 00:00:00 GMT";
  if (a.domain) s += `; Domain=${a.domain}`;
  if (a.secure) s += "; Secure";
  return s;
}

export interface SessionCookieOptions {
  name?: string;
  secure?: boolean;
  sameSite?: "lax" | "strict";
  domain?: string;
  path?: string;
}

export interface ResolvedCookieConfig {
  name: string;
  secure: boolean;
  sameSite: "Lax" | "Strict";
  path: string;
  domain: string | undefined;
}

/**
 * Cookie naming rules: `__Host-` when Secure, host-only (no Domain) and Path=/; `__Secure-` when Secure
 * with a Domain or another path; plain otherwise. An explicit `name` always wins.
 */
export function resolveCookieConfig(opts: SessionCookieOptions | undefined, defaultSecure: boolean): ResolvedCookieConfig {
  const secure = opts?.secure ?? defaultSecure;
  const path = opts?.path ?? "/";
  const domain = opts?.domain;
  const hostPrefixOk = secure && !domain && path === "/";
  const name = opts?.name ?? (hostPrefixOk ? "__Host-authloom.session" : secure ? "__Secure-authloom.session" : "authloom.session");
  return { name, secure, path, domain, sameSite: opts?.sameSite === "strict" ? "Strict" : "Lax" };
}

export function bearerToken(authorization: string | null | undefined): string | null {
  if (typeof authorization !== "string") return null;
  const m = /^Bearer\s+(\S+)\s*$/i.exec(authorization);
  return m ? (m[1] ?? null) : null;
}
