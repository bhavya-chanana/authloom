import { createHmac, randomBytes, timingSafeEqual } from "node:crypto";
import type { NextFunction, Request, Response } from "express";

export function parseCookies(header: string | undefined): Record<string, string> {
  const out: Record<string, string> = {};
  for (const part of (header ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i < 0) continue;
    const name = part.slice(0, i).trim();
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
 * Referrer policy: not "no-referrer", because under it browsers send `Origin: null` with form posts, even to our own
 * origin, and sameOriginPosts() rightly refuses that.
 */
export function securityHeaders(_req: Request, res: Response, next: NextFunction): void {
  res.setHeader("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "same-origin");
  res.setHeader("Cache-Control", "no-store");
  next();
}

/** Rejects cross-origin POSTs. Browsers always send Origin on them. */
export function sameOriginPosts(origin: string) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (req.method === "POST" && req.headers.origin !== undefined && req.headers.origin !== origin) {
      res.status(403).type("text/plain").send(`Cross-origin request rejected. Use ${origin}.`);
      return;
    }
    next();
  };
}

/**
 * CSRF protection for the forms: signed double-submit. A random id lives in an httpOnly cookie, and each form
 * carries HMAC(secret, id) as a hidden field. An attacker who can plant a cookie still cannot compute the token.
 * (On top of this, the session cookie is SameSite=Lax and POSTs are checked for a same-origin Origin header.)
 */
export function csrf(opts: { secret: string; cookieName: string; secure: boolean }) {
  const sign = (id: string) => createHmac("sha256", opts.secret).update(`csrf:${id}`).digest("base64url");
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
        res.status(403).type("text/plain").send("Invalid or missing CSRF token. Go back, reload the page and try again.");
        return;
      }
      next();
    },
  };
}

/** A tamper-proof value for a short-lived cookie (HMAC-SHA-256 over the JSON, keyed by the server secret and a purpose label). */
export function signedValue(secret: string, purpose: string) {
  const mac = (payload: string) => createHmac("sha256", secret).update(`${purpose}:${payload}`).digest("base64url");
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
