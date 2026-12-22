import type { Request, Response } from "express";
import { describe, expect, it } from "vitest";
import { clearCookie, parseCookies, securityHeaders } from "../../examples/auth-server/src/http.js";

function fakeRes() {
  const headers: Record<string, string> = {};
  const cleared: { name: string; opts: Record<string, unknown> }[] = [];
  const res = {
    setHeader: (k: string, v: string) => void (headers[k] = v),
    clearCookie: (name: string, opts: Record<string, unknown>) => void cleared.push({ name, opts }),
  } as unknown as Response;
  return { res, headers, cleared };
}

describe("auth-server security headers", () => {
  it("sends HSTS when cookies are secure (https issuer)", () => {
    const { res, headers } = fakeRes();
    securityHeaders(true)({} as Request, res, () => {});
    expect(headers["Strict-Transport-Security"]).toBe("max-age=31536000; includeSubDomains");
  });

  it("sends no HSTS over plain-http dev", () => {
    const { res, headers } = fakeRes();
    securityHeaders(false)({} as Request, res, () => {});
    expect(headers["Strict-Transport-Security"]).toBeUndefined();
    expect(headers["X-Content-Type-Options"]).toBe("nosniff");
  });
});

describe("auth-server parseCookies", () => {
  it("does not read a name padded with a character browsers keep as the real cookie", () => {
    expect(parseCookies(" a=1;\t__Host-idp.session=real")).toEqual({ a: "1", "__Host-idp.session": "real" });
    expect(parseCookies("\u00a0__Host-idp.session=planted")["__Host-idp.session"]).toBeUndefined();
  });
});

describe("auth-server clearCookie", () => {
  // A browser ignores a __Host- Set-Cookie without Secure, so the clear must carry the attributes used to set it.
  it("clears with the same attributes the cookie was set with", () => {
    const { res, cleared } = fakeRes();
    clearCookie(res, "__Host-idp.session", true);
    expect(cleared).toEqual([{ name: "__Host-idp.session", opts: { path: "/", secure: true, httpOnly: true, sameSite: "lax" } }]);
  });

  it("omits Secure for plain-http dev", () => {
    const { res, cleared } = fakeRes();
    clearCookie(res, "idp.session", false);
    expect(cleared[0]!.opts.secure).toBe(false);
  });
});
