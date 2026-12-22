import { createHmac, hkdfSync } from "node:crypto";
import express from "express";
import type { Request, Response } from "express";
import request from "supertest";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { clearCookie, csrf, parseCookies, sameOriginPosts, securityHeaders, signedValue } from "../../examples/auth-server/src/http.js";
import { bootAuthServer } from "./auth-server.js";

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

const SECRET = "test-secret-".padEnd(48, "s");
const ID = "i".repeat(43);
const ORIGIN = "https://login.example";
const hmac = (key: string | Buffer, data: string) => createHmac("sha256", key).update(data).digest("base64url");
const derived = (label: string) => Buffer.from(hkdfSync("sha256", SECRET, "auth-server:kdf-salt:v1", label, 32));

/** The middleware chain every form of the server uses, mounted under /t/:tenant like an organization's pages. */
function formApp() {
  const guard = csrf({ secret: SECRET, cookieName: "idp.csrf", secure: false });
  const router = express.Router();
  router.get("/form", (req, res) => void res.send(guard.token(req, res)));
  router.post("/form", sameOriginPosts(ORIGIN), express.urlencoded({ extended: false }), guard.check, (_req, res) => void res.send("accepted"));
  return express().use("/t/:tenant", router);
}
const post = (path = "/t/acme/form") => request(formApp()).post(path).type("form");
const tokenFor = async (id: string) => (await request(formApp()).get("/t/acme/form").set("Cookie", `idp.csrf=${id}`)).text;

describe("auth-server form and state keys", () => {
  beforeEach(() => void vi.spyOn(console, "warn").mockImplementation(() => undefined));
  afterEach(() => void vi.restoreAllMocks());

  it("rejects a CSRF token computed with the raw secret", async () => {
    const send = (token: string) => post().set("Cookie", `idp.csrf=${ID}`).send({ _csrf: token });
    expect((await send(hmac(SECRET, `csrf:${ID}`))).status).toBe(403);
    expect((await send(await tokenFor(ID))).status).toBe(200);
  });

  it("rejects a signed value computed with the raw secret", () => {
    const state = signedValue(SECRET, "idp-sso");
    const payload = Buffer.from(JSON.stringify({ tid: "acme" })).toString("base64url");
    expect(state.verify(`${payload}.${hmac(SECRET, `idp-sso:${payload}`)}`)).toBeNull();
    expect(state.verify(state.sign({ tid: "acme" }))).toEqual({ tid: "acme" });
  });

  it("keys every purpose separately", async () => {
    const labels = ["auth-server:csrf:v1", "auth-server:signed-value:idp-sso:v1", "auth-server:signed-value:csrf:v1"];
    expect(new Set([SECRET, ...labels.map((l) => derived(l).toString("latin1"))]).size).toBe(4);
    expect(await tokenFor(ID)).toBe(hmac(derived(labels[0]!), `csrf:${ID}`));
    const [payload, tag] = signedValue(SECRET, "idp-sso").sign(1).split(".");
    expect(tag).toBe(hmac(derived(labels[1]!), `idp-sso:${payload}`));
    const [p2, t2] = signedValue(SECRET, "csrf").sign(1).split(".");
    expect(t2).toBe(hmac(derived(labels[2]!), `csrf:${p2}`)); // a purpose named "csrf" does not share the forms' key
    expect(signedValue(SECRET, "other").verify(`${payload}.${tag}`)).toBeNull();
  });
});

describe("auth-server rejected form logging", () => {
  let lines: unknown[][];
  beforeEach(() => {
    lines = [];
    for (const m of ["log", "info", "warn", "error"] as const) vi.spyOn(console, m).mockImplementation((...a: unknown[]) => void lines.push([m, ...a]));
  });
  afterEach(() => void vi.restoreAllMocks());

  it("logs a cross-origin POST once, with the mounted path and the origin", async () => {
    const r = await post("/t/acme/form?token=query-secret").set("Origin", "https://evil.example").set("Cookie", `idp.csrf=${ID}`).send({ _csrf: "form-secret" });
    expect(r.status).toBe(403);
    expect(lines).toEqual([["warn", '[auth-server] POST /t/acme/form -> 403 cross-origin request, origin "https://evil.example"']]);
  });

  it("logs which part of the CSRF check failed, and none of the values", async () => {
    const good = await tokenFor(ID);
    const cases: [string, string | null, Record<string, string>][] = [
      ["csrf cookie missing", null, { _csrf: good }],
      ["csrf token missing", `idp.csrf=${ID}`, { password: "form-secret" }],
      ["csrf token invalid", `idp.csrf=${ID}`, { _csrf: "wrong-token", password: "form-secret" }],
    ];
    for (const [reason, cookie, body] of cases) {
      lines = [];
      const req = post("/t/acme/form?token=query-secret").set("Origin", ORIGIN);
      if (cookie) req.set("Cookie", cookie);
      expect((await req.send(body)).status).toBe(403);
      expect(lines).toEqual([["warn", `[auth-server] POST /t/acme/form -> 403 ${reason}`]]);
      for (const secret of [good, ID, "wrong-token", "form-secret", "query-secret", SECRET]) expect(JSON.stringify(lines)).not.toContain(secret);
    }
  });

  it("logs nothing for an accepted form", async () => {
    const r = await post().set("Origin", ORIGIN).set("Cookie", `idp.csrf=${ID}`).send({ _csrf: await tokenFor(ID) });
    expect([r.status, r.text]).toEqual([200, "accepted"]);
    expect(lines).toEqual([]);
  });

  it("keeps a hostile path and origin on one short printable line", () => {
    const res = { status: () => res, type: () => res, send: () => res } as unknown as Response;
    const bad = "\r\n[auth-server] forged\u001b[2J\u009b\u2028\u0000";
    const send = (originalUrl: string, origin: string) =>
      sameOriginPosts(ORIGIN)({ method: "POST", originalUrl, headers: { origin } } as unknown as Request, res, () => expect.unreachable());
    send(`/a${bad}?q=query-secret`, `https://evil${bad}"`);
    send(`/${"p".repeat(20_000)}`, `https://${"o".repeat(20_000)}`);
    send("/a#frag-secret", "null");
    expect(lines).toHaveLength(3);
    for (const [method, line, ...rest] of lines as [string, string][]) {
      expect([method, rest]).toEqual(["warn", []]);
      expect(line).toMatch(/^\[auth-server\] POST \/[\x20-\x7e]+$/);
      expect(line.length).toBeLessThan(500);
      expect(line).not.toMatch(/query-secret|frag-secret/);
    }
  });

  it("logs an SSO callback whose state cookie is missing, without the code or state", async () => {
    const { auth, browser } = await bootAuthServer();
    await auth.tenants.create({ id: "globex", name: "Globex" });
    lines = [];
    const r = await browser.get("/t/globex/sso/conn1/callback?code=query-secret&state=state-secret");
    expect(r.status).toBe(400);
    expect(lines).toEqual([["warn", "[auth-server] GET /t/globex/sso/conn1/callback -> 400 sso state cookie missing or invalid"]]);
  });
});
