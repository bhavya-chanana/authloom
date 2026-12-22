import { readFileSync } from "node:fs";
import type { Request, Response } from "express";
import { describe, expect, it } from "vitest";
import { securityHeaders as authServer } from "../../examples/auth-server/src/http.js";
import { securityHeaders as b2bExpress } from "../../examples/b2b-express/src/http.js";

// Under "no-referrer" browsers send `Origin: null` with every form post, even to the page's own origin, and
// sameOriginPosts() refuses that: nobody could sign in. "same-origin" still sends no referrer to other sites.
describe("sample apps' referrer policy", () => {
  const policyOf = (middleware: (req: Request, res: Response, next: () => void) => void) => {
    const headers: Record<string, string> = {};
    middleware({} as Request, { setHeader: (k: string, v: string) => void (headers[k] = v) } as unknown as Response, () => {});
    return headers["Referrer-Policy"];
  };

  it("lets browsers send the real Origin with form posts", () => {
    expect(policyOf(authServer(true))).toBe("same-origin");
    expect(policyOf(b2bExpress)).toBe("same-origin");
  });

  it("is the same in the Caddyfile, which overrides the auth server's header", () => {
    const caddyfile = readFileSync(new URL("../../deploy/Caddyfile", import.meta.url), "utf8");
    expect(/^\s*Referrer-Policy "(.*)"$/m.exec(caddyfile)?.[1]).toBe("same-origin");
  });
});
