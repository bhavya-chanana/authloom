import { createHmac, hkdfSync, randomBytes, timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, Response } from "express";

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    // Only space and tab: trim() would also strip characters browsers keep, and so let a planted name pass as `__Host-`.
    const name = part.slice(0, i).replace(/^[ \t]+|[ \t]+$/g, "");
    if (!name || name in out) continue;
    try {
      out[name] = decodeURIComponent(part.slice(i + 1).trim());
    } catch {
      // ignore malformed cookies
    }
  }
  return out;
}

/**
 * Headers for every response. The CSP has no form-action because browsers apply it to the redirect after a POST.
 * The referrer policy keeps the tokens in our URLs from other sites. Not "no-referrer": under it browsers send
 * `Origin: null` with form posts, even to our own origin, and sameOriginPosts() rightly refuses that.
 */
export function securityHeaders(secure: boolean) {
  return (_req: Request, res: Response, next: NextFunction): void => {
    res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'");
    res.setHeader("X-Content-Type-Options", "nosniff");
    res.setHeader("Referrer-Policy", "same-origin");
    res.setHeader("Cache-Control", "no-store");
    // Only when served over https: the Azure ingress adds no HSTS of its own.
    if (secure) res.setHeader("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    next();
  };
}

/** Clears a cookie with the attributes it was set with: browsers ignore a __Host- Set-Cookie that lacks Secure. */
export function clearCookie(res: Response, name: string, secure: boolean): void {
  res.clearCookie(name, { path: "/", secure, httpOnly: true, sameSite: "lax" });
}

/** HMAC key for one purpose, derived from the server secret, which is also the root of authloom's own keys: never key with it directly. */
const deriveKey = (secret: string, info: string) => Buffer.from(hkdfSync("sha256", secret, "auth-server:kdf-salt:v1", info, 32));

/** Client-controlled text for a log line: printable ASCII only (no line breaks or terminal escapes) and capped. */
const printable = (s: string, max: number) => (s.length > max ? `${s.slice(0, max)}...` : s).replace(/[^\x20-\x7e]/g, "?");

/** One line per rejected form or sign-in state. `reason` is ours: never put a token, cookie or form field in it. */
export function logRejected(req: Request, status: number, reason: string): void {
  // baseUrl, because routers are mounted under /t/<id>. Never originalUrl: its query string can hold tokens, and an
  // absolute-form request target (http://user:pass@host/path) credentials.
  const path = printable(req.baseUrl + req.path, 200);
  console.warn(`[auth-server] ${req.method} ${path} -> ${status} ${reason}`);
}

/** Rejects cross-origin POSTs. Browsers always send Origin on them. */
export function sameOriginPosts(origin: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.method === "POST" && req.headers.origin !== undefined && req.headers.origin !== origin) {
      // The origin tells a wrong ISSUER or proxy setup from a foreign site.
      logRejected(req, 403, `cross-origin request, origin ${JSON.stringify(printable(req.headers.origin, 100))}`);
      res.status(403).type("text/plain").send(`Cross-origin request rejected. Use ${origin}.`);
      return;
    }
    next();
  };
}

/**
 * CSRF protection for the forms: signed double-submit. A random id lives in an httpOnly cookie, and each form
 * carries HMAC(key derived from the secret, id) as a hidden field. An attacker who can plant a cookie still cannot compute the token.
 * (On top of this, the session cookie is SameSite=Lax and POSTs are checked for a same-origin Origin header.)
 */
export function csrf(opts: { secret: string; cookieName: string; secure: boolean }) {
  const key = deriveKey(opts.secret, "auth-server:csrf:v1");
  const sign = (id: string) => createHmac("sha256", key).update(`csrf:${id}`).digest("base64url");
  const idOf = (req: Request) => {
    const id = parseCookies(req.headers.cookie)[opts.cookieName];
    return id && /^[\w-]{43}$/.test(id) ? id : null;
  };
  return {
    /** The token to embed in a form. Sets the cookie on first use. */
    token(req: Request, res: Response): string {
      let id = idOf(req);
      if (!id) {
        id = randomBytes(32).toString("base64url");
        res.cookie(opts.cookieName, id, { httpOnly: true, sameSite: "lax", secure: opts.secure, path: "/" });
      }
      return sign(id);
    },
    /** Express middleware for POST routes (the body must already be parsed). */
    check(req: Request, res: Response, next: NextFunction): void {
      const id = idOf(req);
      const sent = typeof req.body?._csrf === "string" ? Buffer.from(req.body._csrf) : null;
      const expected = id ? Buffer.from(sign(id)) : null;
      if (!sent || !expected || sent.length !== expected.length || !timingSafeEqual(sent, expected)) {
        logRejected(req, 403, !expected ? "csrf cookie missing" : !sent ? "csrf token missing" : "csrf token invalid");
        res.status(403).type("text/plain").send("Invalid or missing CSRF token. Go back, reload the page and try again.");
        return;
      }
      next();
    },
  };
}

/**
 * Only an OIDC authorize URL on this server, or one of the organization admin pages (after "sign in again"), may be
 * resumed after sign-in. Anything else (other hosts, other paths, junk) becomes null, so `returnTo` cannot be used as
 * an open redirect. The result is relative.
 */
export function safeReturnTo(raw: unknown): string | null {
  if (typeof raw !== "string" || raw.length > 4096) return null;
  try {
    const u = new URL(raw, "http://placeholder.invalid");
    if (/^(\/t\/[\w.-]+)?\/oauth2\/authorize$/.test(u.pathname)) return u.pathname + u.search;
    if (/^\/t\/[\w.-]+\/admin(\/[a-z]+)?$/.test(u.pathname)) return u.pathname;
    return null;
  } catch {
    return null;
  }
}

/** A tamper-proof value for a short-lived cookie (HMAC-SHA-256 over the JSON, with a key derived from the server secret for this purpose). */
export function signedValue(secret: string, purpose: string) {
  const key = deriveKey(secret, `auth-server:signed-value:${purpose}:v1`);
  const mac = (payload: string) => createHmac("sha256", key).update(`${purpose}:${payload}`).digest("base64url");
  return {
    sign(value: unknown): string {
      const payload = Buffer.from(JSON.stringify(value)).toString("base64url");
      return `${payload}.${mac(payload)}`;
    },
    verify(raw: string | undefined): unknown {
      if (!raw) return null;
      const [payload, tag, extra] = raw.split(".");
      if (!payload || !tag || extra !== undefined) return null;
      const expected = Buffer.from(mac(payload));
      const given = Buffer.from(tag);
      if (given.length !== expected.length || !timingSafeEqual(given, expected)) return null;
      try {
        return JSON.parse(Buffer.from(payload, "base64url").toString("utf8")) as unknown;
      } catch {
        return null;
      }
    },
  };
}

/** First string value of each query or body field. */
export function strings(o: unknown): Record<string, string> {
  const out: Record<string, string> = {};
  if (o && typeof o === "object") {
    for (const [k, v] of Object.entries(o)) {
      const s = Array.isArray(v) ? v[0] : v;
      if (typeof s === "string") out[k] = s;
    }
  }
  return out;
}
