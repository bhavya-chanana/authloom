import { createHash, createHmac, randomBytes } from "node:crypto";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Browser, hiddenFields, href, textOf } from "./support/browser.js";
import type { Page } from "./support/browser.js";
import { outboxLink } from "./support/outbox.js";
import { startStack } from "./support/servers.js";
import type { Stack } from "./support/servers.js";

let stack: Stack;
beforeAll(async () => {
  stack = await startStack();
});
afterAll(async () => {
  await stack?.stop();
});

const PASSWORD = "correct horse battery";
const uniqueEmail = (tag: string) => `${tag}-${randomBytes(4).toString("hex")}@example.com`;

// ── helpers ──

/** RFC 6238 code (SHA-1, 6 digits, 30 s) for the step `offset` steps from now. */
function totp(base32Secret: string, offset = 0): string {
  const alphabet = "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
  let bits = "";
  for (const ch of base32Secret.replace(/=+$/, "").toUpperCase()) bits += alphabet.indexOf(ch).toString(2).padStart(5, "0");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
  const h = createHmac("sha1", key).update(counter).digest();
  const o = h[h.length - 1]! & 15;
  return String((h.readUInt32BE(o) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** Signs up at `start` (a page that links to /sign-up), then returns the page the flow ends on. */
async function signUp(b: Browser, page: Page, user: { name: string; email: string }): Promise<Page> {
  const form = await b.get(new URL(href(page.text, "/sign-up"), page.url));
  return b.submit(form, { name: user.name, email: user.email, password: PASSWORD });
}

/** Runs an OIDC authorization-code + PKCE flow as the probe client, using the browser's single sign-on session. */
async function probeAccessToken(b: Browser, scope: string): Promise<{ accessToken: string; scope: string }> {
  const verifier = randomBytes(32).toString("base64url");
  const state = randomBytes(16).toString("base64url");
  const authorize = new URL("/oauth2/authorize", stack.idp);
  authorize.search = new URLSearchParams({
    client_id: stack.probeClientId,
    redirect_uri: stack.probeRedirectUri,
    response_type: "code",
    scope,
    state,
    nonce: randomBytes(16).toString("base64url"),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  }).toString();
  const atRedirectUri = (u: URL) => u.href.startsWith(stack.probeRedirectUri);

  let page = await b.get(authorize, { stopAt: atRedirectUri });
  if (page.status === 200 && page.url.pathname === "/consent") page = await b.submit(page, { decision: "allow" }, { stopAt: atRedirectUri });
  expect(page.url.href.startsWith(stack.probeRedirectUri), page.text).toBe(true);
  expect(page.url.searchParams.get("state")).toBe(state);
  expect(page.url.searchParams.get("iss")).toBe(stack.idp);

  const res = await fetch(`${stack.idp}/oauth2/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: stack.probeClientId,
      code: page.url.searchParams.get("code")!,
      redirect_uri: stack.probeRedirectUri,
      code_verifier: verifier,
    }),
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { access_token: string; scope: string };
  return { accessToken: body.access_token, scope: body.scope };
}

const getOrders = (token?: string) => fetch(`${stack.app}/api/orders`, { headers: token ? { authorization: `Bearer ${token}` } : {} });

// ── the main journey: one user, one browser ──

describe("signing in to B2C Shop through the auth server", () => {
  const b = new Browser();
  const user = { name: "Sam Shopper", email: uniqueEmail("sam") };

  it("shows a Sign in button to a signed-out visitor", async () => {
    const home = await b.get(stack.app);
    expect(home.status).toBe(200);
    expect(home.text).toContain("Sign in");
    expect(href(home.text, "/api/auth/oauth/shop")).toBe("/api/auth/oauth/shop");
  });

  it("sends the visitor to the auth server, where they sign up, consent, and land back signed in", async () => {
    // Starting the login in the app redirects to the auth server's authorize endpoint, then to its sign-in page.
    const login = await b.get(`${stack.app}/api/auth/oauth/shop`);
    expect(login.chain[1]?.origin).toBe(stack.idp);
    expect(login.chain[1]?.pathname).toBe("/oauth2/authorize");
    expect(login.chain[1]?.searchParams.get("code_challenge_method")).toBe("S256");
    expect(login.chain[1]?.searchParams.get("state")).toBeTruthy();
    expect(login.chain[1]?.searchParams.get("nonce")).toBeTruthy();
    expect(login.url.origin).toBe(stack.idp);
    expect(login.url.pathname).toBe("/sign-in");

    // Sign up (the link keeps the pending authorization request), then the consent screen for a third-party app.
    const consent = await signUp(b, login, user);
    expect(consent.url.origin).toBe(stack.idp);
    expect(consent.url.pathname).toBe("/consent");
    expect(consent.text).toContain("B2C Shop");
    expect(consent.text).toContain("View your orders");

    // Approving resumes the flow: authorize issues a code, the app exchanges it, and lands on /profile signed in.
    const profile = await b.submit(consent, { decision: "allow" });
    expect(profile.url.origin).toBe(stack.app);
    expect(profile.url.pathname).toBe("/profile");
    expect(profile.status).toBe(200);
    expect(profile.text).toContain(user.email); // claims from the userinfo endpoint
    expect(profile.text).toContain("Sam Shopper");
  });

  it("calls the protected API from the server with the user's access token", async () => {
    const profile = await b.get(`${stack.app}/profile`);
    const text = textOf(profile.text);
    expect(text).toContain("ord_1001: Linen shirt ($48.00)");
    expect(text).toContain("ord_1002: Canvas tote ($22.50)");
  });

  it("keeps the session cookies of the two apps apart, httpOnly, and the token out of the browser", async () => {
    expect(b.cookie("localhost", "shop.session")).toBeTruthy();
    expect(b.cookie("localhost", "idp.session")).toBeTruthy();
    for (const name of ["shop.session", "idp.session", "authloom.oauth", "idp.csrf"]) {
      const line = b.setCookies.find((c) => c.startsWith(`${name}=`));
      expect(line, name).toMatch(/HttpOnly/);
      expect(line, name).toMatch(/SameSite=Lax/);
    }
    // The home page and profile never contain an access token (three dot-separated base64url parts).
    const profile = await b.get(`${stack.app}/profile`);
    expect(profile.text).not.toMatch(/eyJ[\w-]+\.[\w-]+\.[\w-]+/);
  });

  it("protects /api/orders: no token or a bad token is 401, a token with orders:read is 200, without it 403", async () => {
    const none = await getOrders();
    expect(none.status).toBe(401);
    expect(none.headers.get("www-authenticate")).toMatch(/^Bearer/);
    expect((await getOrders("not.a.jwt")).status).toBe(401);

    // Same signed-in browser, so the auth server signs the probe client in without asking for a password.
    const withScope = await probeAccessToken(b, "openid orders:read");
    expect(withScope.scope.split(" ")).toContain("orders:read");
    const ok = await getOrders(withScope.accessToken);
    expect(ok.status).toBe(200);
    expect(((await ok.json()) as { orders: unknown[] }).orders).toHaveLength(2);

    const withoutScope = await probeAccessToken(b, "openid profile");
    expect(withoutScope.scope.split(" ")).not.toContain("orders:read");
    const forbidden = await getOrders(withoutScope.accessToken);
    expect(forbidden.status).toBe(403);
    expect(forbidden.headers.get("www-authenticate")).toContain("insufficient_scope");
    expect(((await forbidden.json()) as { error: string }).error).toBe("insufficient_scope");
  });

  it("signs out of the app and, after confirming, out of the auth server too", async () => {
    const home = await b.get(stack.app);
    expect(home.text).toContain("Welcome back");

    // POST /logout ends the app session, then redirects to the auth server's end-session endpoint.
    const confirm = await b.submit(home);
    expect(confirm.url.origin).toBe(stack.idp);
    expect(confirm.url.pathname).toBe("/oauth2/logout");
    expect(b.cookie("localhost", "shop.session")).toBeUndefined();
    expect(b.cookie("localhost", "idp.session")).toBeDefined(); // not signed out of the auth server yet

    // The auth server asks first, then sends the browser back to the app's registered post-logout URI.
    const back = await b.submit(confirm);
    expect(back.url.origin).toBe(stack.app);
    expect(back.url.pathname).toBe("/");
    expect(back.text).toContain("Sign in");
    expect(b.cookie("localhost", "idp.session")).toBeUndefined();

    // The app no longer shows the profile, and a new login has to start from the sign-in form again.
    expect((await b.get(`${stack.app}/profile`)).url.pathname).toBe("/");
    const again = await b.get(`${stack.app}/api/auth/oauth/shop`);
    expect(again.url.origin).toBe(stack.idp);
    expect(again.url.pathname).toBe("/sign-in");
  });

  it("signs back in with the password and finds consent remembered", async () => {
    const login = await b.get(`${stack.app}/api/auth/oauth/shop`);
    const profile = await b.submit(login, { email: user.email, password: PASSWORD });
    expect(profile.url.origin).toBe(stack.app); // no consent page this time
    expect(profile.url.pathname).toBe("/profile");
    expect(textOf(profile.text)).toContain("ord_1001");
  });
});

// ── two-step verification ──

describe("two-step verification on the auth server", () => {
  const b = new Browser();
  const user = { name: "Tess Totp", email: uniqueEmail("tess") };
  let secret = "";

  it("turns on TOTP from the account page", async () => {
    const home = await signUp(b, await b.get(`${stack.idp}/sign-in`), user);
    expect(home.url.pathname).toBe("/");
    expect(home.text).toContain(user.email);
    // The email has to be confirmed first: the page offers the link again, and opening it keeps this browser signed in.
    const locked = await b.get(`${stack.idp}/account`);
    expect(locked.text).toContain("Confirm your email address first");
    expect((await b.submit(locked)).text).toContain("We sent you a confirmation link");
    const confirmed = await b.submit(await b.get(outboxLink(stack.outboxDir, "verification", user.email)));
    expect(confirmed.text).toContain("Your email address is confirmed");
    const account = await b.get(`${stack.idp}/account`);
    const setup = await b.submit(account);
    secret = /Key: <code>([A-Z2-7]+)<\/code>/.exec(setup.text)![1]!;
    const done = await b.submit(setup, { code: totp(secret) });
    expect(done.text).toContain("Two-step verification is on");
    expect(done.text).toMatch(/<code>[\w-]{6,}<\/code>/); // recovery codes
  });

  it("asks for a code after the password, and rejects a wrong one", async () => {
    const home = await b.get(`${stack.idp}/`);
    await b.submit(home); // sign out
    expect(b.cookie("localhost", "idp.session")).toBeUndefined();

    const signIn = await b.get(`${stack.idp}/sign-in`);
    const step = await b.submit(signIn, { email: user.email, password: PASSWORD });
    expect(step.text).toContain("Two-step verification");
    expect(b.cookie("localhost", "idp.session")).toBeUndefined(); // no session until the second step

    const wrong = await b.submit(step, { code: "000000" });
    expect(wrong.status).toBe(401);
    expect(wrong.text).toContain("That code is not valid");

    // The step used to turn TOTP on is spent (replay protection), so use the next one, which is within the allowed window.
    const ok = await b.submit(wrong, { code: totp(secret, 1) });
    expect(ok.url.pathname).toBe("/");
    expect(ok.text).toContain(user.email);
    expect(b.cookie("localhost", "idp.session")).toBeTruthy();
  });
});

// ── hardening ──

describe("hardening", () => {
  it("rejects form posts without a valid CSRF token or from another origin", async () => {
    const b = new Browser();
    const page = await b.get(`${stack.idp}/sign-in`);
    const fields = { email: "x@example.com", password: PASSWORD };

    expect((await b.request(`${stack.idp}/sign-in`, { form: fields })).status).toBe(403); // no token
    expect((await b.request(`${stack.idp}/sign-in`, { form: { ...fields, _csrf: "forged" } })).status).toBe(403);
    for (const origin of ["https://evil.example", "null"]) {
      const evil = await b.request(`${stack.idp}/sign-in`, { form: { ...hiddenFields(page.text), ...fields }, headers: { origin } });
      expect(evil.status, origin).toBe(403);
    }
    // Sanity check: the genuine form is accepted (unknown account: 401, not 403).
    expect((await b.submit(page, fields)).status).toBe(401);
  });

  it("does not turn returnTo into an open redirect", async () => {
    const b = new Browser();
    const email = uniqueEmail("open");
    const signUpPage = await b.get(`${stack.idp}/sign-up?returnTo=${encodeURIComponent("https://evil.example/steal")}`);
    const landed = await b.submit(signUpPage, { name: "Olive", email, password: PASSWORD });
    expect(landed.url.origin).toBe(stack.idp);
    expect(landed.url.pathname).toBe("/");
  });

  it("shows an error for a wrong password and sets no session", async () => {
    const b = new Browser();
    const page = await b.get(`${stack.idp}/sign-in`);
    const res = await b.submit(page, { email: "nobody@example.com", password: "wrong-password-1" });
    expect(res.status).toBe(401);
    expect(res.text).toContain('role="alert"');
    expect(b.cookie("localhost", "idp.session")).toBeUndefined();
  });

  it("refuses an authorization response with the wrong state", async () => {
    const b = new Browser();
    await b.get(`${stack.app}/api/auth/oauth/shop`, { stopAt: (u) => u.origin === stack.idp }); // sets the state cookie
    const res = await b.get(`${stack.app}/api/auth/oauth/shop/callback?code=abc&state=forged&iss=${encodeURIComponent(stack.idp)}`);
    expect(res.url.pathname).toBe("/");
    expect(res.url.searchParams.get("error")).toBe("OAUTH_ERROR");
    expect(res.text).toContain("Sign-in failed");
    expect(b.cookie("localhost", "shop.session")).toBeUndefined();
  });

  it("serves only the OIDC routes of authloom's handler in the app", async () => {
    expect((await fetch(`${stack.app}/api/auth/sign-up`, { method: "POST" })).status).toBe(405);
    expect((await fetch(`${stack.app}/api/auth/session`)).status).toBe(404);
  });

  it("exposes only the OIDC endpoints on the auth server, not authloom's JSON auth API", async () => {
    expect((await fetch(`${stack.idp}/session`)).status).toBe(404);
    expect((await fetch(`${stack.idp}/token/refresh`, { method: "POST" })).status).toBe(404);
    expect((await fetch(`${stack.idp}/oauth2/consent`)).status).toBe(404);
    const jwks = (await (await fetch(`${stack.idp}/.well-known/jwks.json`)).json()) as { keys: Array<Record<string, unknown>> };
    expect(jwks.keys[0]).not.toHaveProperty("d"); // public keys only
  });
});
