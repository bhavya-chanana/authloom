import express from "express";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { isAuthloomError, isValidTenantId, normalizeEmail } from "authloom";
import type { AuthloomTenant, PublicUser, Session, SignInResult } from "authloom";
import { authloomExpress, authloomScimExpress } from "authloom/express";
import type { ProviderTenant } from "authloom/provider";
import { DEFAULT_TENANT, type Config } from "./config.js";
import { clearCookie, csrf as makeCsrf, logRejected, parseCookies, safeReturnTo, sameOriginPosts, securityHeaders, signedValue, strings } from "./http.js";
import type { Services } from "./services.js";
import * as v from "./views.js";
import * as o from "./views-org.js";

/** How recent a sign-in must be to change two-step verification or organization settings without a second factor (same as authloom's HTTP API). */
const RECENT_SESSION_SECONDS = 600;
const SSO_STATE_SECONDS = 600;

/**
 * The endpoints the authloom router serves: OIDC for the default tenant and, under /t/<id>, for each organization,
 * plus discovery of an email's organization. Its JSON auth API (sign-in, sign-up, ...) is deliberately not exposed.
 */
const PROTOCOL_PATHS =
  /^(\/t\/[a-z0-9][a-z0-9_-]{0,62})?\/(\.well-known\/(openid-configuration|jwks\.json)|oauth2\/(authorize|token|userinfo|revoke|introspect|logout))$|^\/discover$/;

/** What the pages of one tenant need: the default tenant at the root, or an organization under /t/<id>. */
interface Scope {
  id: string;
  auth: AuthloomTenant;
  provider: ProviderTenant;
  /** "" or "/t/<id>": prefix of every link and form action. */
  base: string;
  /** Organizations use the work-email sign-in and have an admin console. */
  org: boolean;
  /** Shown as the heading of the pages. */
  company: string;
}

const NOTICES: Record<string, string> = {
  invited: "Invitation sent.",
  revoked: "Done.",
  domain: "Domain added. Publish the TXT record, then verify it.",
  verified: "Domain verified.",
  "not-yet": "The TXT record was not found yet. DNS changes can take a while: try again later.",
  removed: "Removed.",
  saved: "Saved.",
  connected: "Connection added.",
};

export function createApp(config: Config, { auth, provider }: Services): express.Express {
  const { company, secureCookies } = config;
  const prefix = secureCookies ? "__Host-" : "";
  // Cookies ignore ports, so on localhost every app shares them: these names must not collide with the apps' own.
  // One session cookie serves every tenant of this server. A session only works in the tenant it was made in, so signing
  // in to another organization replaces it (authloom's router reads a single cookie name).
  const sessionCookie = `${prefix}idp.session`;
  const ssoCookie = `${prefix}idp.sso`;
  const csrf = makeCsrf({ secret: config.secret, cookieName: `${prefix}idp.csrf`, secure: secureCookies });
  const ssoState = signedValue(config.secret, "idp-sso");

  const app = express();
  app.disable("x-powered-by");
  if (config.trustProxy) app.set("trust proxy", /^\d+$/.test(config.trustProxy) ? Number(config.trustProxy) : config.trustProxy);
  app.use(securityHeaders(secureCookies));

  // Liveness for load balancers and Docker: 200 when the database answers. Nothing else in the body.
  app.get("/healthz", async (_req, res) => {
    try {
      await auth.tenants.get(DEFAULT_TENANT);
      res.status(200).type("text/plain").send("ok");
    } catch {
      res.status(503).type("text/plain").send("unavailable");
    }
  });

  // SCIM 2.0 for every organization: /t/<id>/scim/v2/... with that organization's API key (scope "scim"). Mounted before
  // any body parser: the handler reads the raw body itself and caps it.
  // "admin" opens the admin pages, so an identity provider cannot grant or change it.
  app.use(authloomScimExpress(auth, { origin: config.issuer, ip: (req) => req.ip, exposeRole: (name) => name !== "admin" }));

  // authloom's Express router: discovery, JWKS, authorize, token, userinfo, revoke, introspect, logout.
  const oidc = authloomExpress(auth, {
    secret: config.secret,
    provider,
    cookie: { name: sessionCookie, secure: secureCookies },
  });

  const ctx = (req: Request) => ({ ip: req.ip ?? null, userAgent: req.get("user-agent") ?? null });
  const html = (res: Response, status: number, body: string) => void res.status(status).type("html").send(body);
  // Every form POST: same-origin Origin header, parsed body, CSRF token. (Token, revoke and introspect are not forms, so they skip this.)
  const form: RequestHandler[] = [sameOriginPosts(new URL(config.issuer).origin), express.urlencoded({ extended: false, limit: "10kb" }), csrf.check];
  const field = (req: Request, name: string) => strings(req.body)[name] ?? "";
  const scope = (res: Response) => res.locals.scope as Scope;

  // ── session cookie (same cookie the router reads for /oauth2/authorize) ──
  const setSession = (res: Response, token: string, session: Session) =>
    res.cookie(sessionCookie, token, {
      httpOnly: true,
      sameSite: "lax",
      secure: secureCookies,
      path: "/",
      maxAge: session.expiresAt.getTime() - session.lastUsedAt.getTime(),
    });

  const recentlyAuthenticated = (session: Session) =>
    Date.now() - session.createdAt.getTime() < RECENT_SESSION_SECONDS * 1000;

  type Current = { token: string; user: PublicUser; session: Session };
  async function currentSession(req: Request, res: Response): Promise<Current | null> {
    const token = parseCookies(req.headers.cookie)[sessionCookie];
    if (!token) return null;
    const r = await scope(res).auth.validateSession(token);
    if (!r) {
      clearCookie(res, sessionCookie, secureCookies);
      return null;
    }
    if (r.extended) setSession(res, token, r.session);
    return { token, user: r.user, session: r.session };
  }

  /** Starts the new session, ending the one it replaces, then resumes the OIDC flow (or goes home). */
  async function finishSignIn(req: Request, res: Response, r: Extract<SignInResult, { mfaRequired: false }>, returnTo: string | null) {
    const old = parseCookies(req.headers.cookie)[sessionCookie];
    if (old) await scope(res).auth.signOut(old);
    setSession(res, r.sessionToken, r.session);
    res.redirect(303, returnTo ?? `${scope(res).base}/`);
  }

  /** Authloom error messages for 4xx are written to be shown to users; anything else is logged and hidden. */
  const messageOf = (e: unknown): string => {
    if (isAuthloomError(e) && e.status < 500) return e.code === "RATE_LIMITED" ? "Too many attempts. Try again in a few minutes." : e.message;
    console.error("[auth-server]", e instanceof Error ? `${e.name}: ${e.message}` : "unknown error");
    return "Something went wrong. Try again.";
  };
  const statusOf = (e: unknown) => (isAuthloomError(e) && e.status < 500 ? e.status : 500);
  const ssoConnectionOf = (e: unknown): string | null => {
    const id = isAuthloomError(e) && e.code === "SSO_REQUIRED" ? e.details?.connectionId : null;
    return typeof id === "string" ? id : null;
  };

  /** What every page of the current tenant shares. */
  const base = (req: Request, res: Response) => ({ company: scope(res).company, base: scope(res).base, csrf: csrf.token(req, res) });
  const formCtx = (req: Request, res: Response, returnTo: string | null) => ({ ...base(req, res), returnTo });
  const message = (res: Response, status: number, title: string, text: string) => {
    const sc = scope(res);
    html(res, status, v.messagePage(sc.company, title, text, `${sc.base}/`));
  };

  // ── tenants: the default tenant at the root, each organization under /t/<id> ──
  const pages = express.Router();
  const orgOnly: RequestHandler = (_req, res, next) => (scope(res).org ? next() : message(res, 404, "Not found", "There is nothing here."));

  // ── home and account ──
  pages.get("/", async (req, res) => {
    const sc = scope(res);
    const s = await currentSession(req, res);
    if (!sc.org) return html(res, 200, v.homePage({ ...base(req, res), email: s?.user.email ?? null }));
    const isAdmin = s ? (await sc.auth.rbac.getUserRoles(s.user.id)).includes("admin") : false;
    html(res, 200, o.orgHomePage({ ...base(req, res), email: s?.user.email ?? null, isAdmin }));
  });

  pages.get("/account", async (req, res) => {
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, `${scope(res).base}/sign-in`);
    await accountPage(req, res, s);
  });
  async function accountPage(req: Request, res: Response, s: Current, extra: { error?: string; notice?: string } = {}, status = 200) {
    const factors = await scope(res).auth.mfa.listFactors(s.user.id);
    html(res, status, v.accountPage({ ...base(req, res), ...extra, email: s.user.email, emailConfirmed: !!s.user.emailVerifiedAt, totpOn: factors.some((f) => f.confirmedAt) }));
  }
  /** Sends the confirmation link again (the first one goes out at sign-up). */
  pages.post("/account/verify-email", ...form, async (req, res) => {
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, `${scope(res).base}/sign-in`);
    if (s.user.emailVerifiedAt) return accountPage(req, res, s, { notice: "Your email address is already confirmed." });
    try {
      await scope(res).auth.requestEmailVerification(s.user.id);
      await accountPage(req, res, s, { notice: "We sent you a confirmation link." });
    } catch (e) {
      await accountPage(req, res, s, { error: messageOf(e) }, statusOf(e));
    }
  });

  // ── sign up (the tenant's sign-up policy decides) ──
  pages.get("/sign-up", (req, res) => {
    html(res, 200, v.signUpPage(formCtx(req, res, safeReturnTo(req.query.returnTo))));
  });
  pages.post("/sign-up", ...form, async (req, res) => {
    const email = field(req, "email");
    const name = field(req, "name").trim();
    const returnTo = safeReturnTo(req.body?.returnTo);
    try {
      const r = await scope(res).auth.signUp({ email, password: field(req, "password"), ...(name ? { name } : {}) }, ctx(req));
      if (r.verificationRequired) return message(res, 200, "Check your email", "If this address can be used, we sent a confirmation link. Confirm it, then sign in.");
      await finishSignIn(req, res, { ...r, mfaRequired: false }, returnTo);
    } catch (e) {
      html(res, statusOf(e), v.signUpPage({ ...formCtx(req, res, returnTo), email, name, error: messageOf(e) }));
    }
  });

  // ── sign in ──
  /**
   * An organization's first step: the work email. authloom's discovery says which organization owns the address's domain,
   * and whether it has single sign-on. SSO goes to the identity provider; a password goes to the password form; an unknown
   * domain gets "ask your admin" (with a way in for people invited under an address at another domain).
   */
  async function routeByEmail(req: Request, res: Response, rawEmail: string, returnTo: string | null) {
    const sc = scope(res);
    const email = normalizeEmail(rawEmail);
    if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) {
      return html(res, 400, o.orgSignInPage({ ...formCtx(req, res, returnTo), email: rawEmail.slice(0, 254), error: "Enter your work email address." }));
    }
    const found = await auth.discover(email);
    if (!found) return html(res, 200, o.askAdminPage({ company: sc.company, base: sc.base, email, domain: email.slice(email.lastIndexOf("@") + 1), returnTo }));
    if (found.tenantId !== sc.id) {
      const other = await auth.tenants.get(found.tenantId);
      return html(res, 200, o.wrongOrgPage({ company: sc.company, base: sc.base, email, otherName: other?.name ?? found.tenantId, otherBase: `/t/${found.tenantId}`, returnTo }));
    }
    if (found.ssoConnectionId) {
      const q = returnTo ? `?${new URLSearchParams({ returnTo })}` : "";
      return res.redirect(303, `${sc.base}/sso/${encodeURIComponent(found.ssoConnectionId)}${q}`);
    }
    html(res, 200, v.signInPage({ ...formCtx(req, res, returnTo), email }));
  }

  pages.get("/sign-in", async (req, res) => {
    const sc = scope(res);
    const returnTo = safeReturnTo(req.query.returnTo);
    const hint = typeof req.query.login_hint === "string" ? req.query.login_hint : "";
    if (!sc.org) return html(res, 200, v.signInPage({ ...formCtx(req, res, returnTo), email: hint }));
    if (hint) return routeByEmail(req, res, hint, returnTo); // an app passed login_hint: skip the typing
    html(res, 200, o.orgSignInPage(formCtx(req, res, returnTo)));
  });
  pages.post("/sign-in/email", orgOnly, ...form, (req, res) => routeByEmail(req, res, field(req, "email"), safeReturnTo(req.body?.returnTo)));
  pages.get("/sign-in/password", orgOnly, (req, res) => {
    const email = typeof req.query.email === "string" ? req.query.email.slice(0, 254) : "";
    html(res, 200, v.signInPage({ ...formCtx(req, res, safeReturnTo(req.query.returnTo)), email }));
  });
  pages.post("/sign-in", ...form, async (req, res) => {
    const sc = scope(res);
    const email = field(req, "email");
    const returnTo = safeReturnTo(req.body?.returnTo);
    try {
      const r = await sc.auth.signIn({ email, password: field(req, "password") }, ctx(req));
      if (r.mfaRequired) return html(res, 200, v.totpPage({ ...formCtx(req, res, returnTo), mfaToken: r.mfaToken }));
      await finishSignIn(req, res, r, returnTo);
    } catch (e) {
      const connectionId = ssoConnectionOf(e);
      if (connectionId) return html(res, 403, o.ssoRequiredPage({ company: sc.company, base: sc.base, connectionId, returnTo }));
      html(res, statusOf(e), v.signInPage({ ...formCtx(req, res, returnTo), email, error: messageOf(e) }));
    }
  });
  pages.post("/sign-in/totp", ...form, async (req, res) => {
    const mfaToken = field(req, "mfaToken");
    const returnTo = safeReturnTo(req.body?.returnTo);
    const code = field(req, "code").trim();
    try {
      const proof = /^\d{6}$/.test(code) ? { code } : { recoveryCode: code };
      const r = await scope(res).auth.mfa.verifySignIn(mfaToken, proof, ctx(req));
      await finishSignIn(req, res, { ...r, mfaRequired: false }, returnTo);
    } catch (e) {
      if (isAuthloomError(e) && e.code === "INVALID_MFA_CODE") {
        return html(res, 401, v.totpPage({ ...formCtx(req, res, returnTo), mfaToken, error: "That code is not valid." }));
      }
      html(res, statusOf(e), v.signInPage({ ...formCtx(req, res, returnTo), error: messageOf(e) }));
    }
  });

  pages.post("/sign-out", ...form, async (req, res) => {
    const s = await currentSession(req, res);
    if (s) await scope(res).auth.signOut(s.token);
    clearCookie(res, sessionCookie, secureCookies);
    res.redirect(303, `${scope(res).base}/`);
  });

  // ── enterprise SSO: the organization's own OIDC identity provider ──
  // authloom does PKCE, state, nonce and the ID token checks; we keep its state in a short-lived signed cookie, along
  // with where to resume afterwards (so the original authorize request survives the round trip).
  pages.get("/sso/:connectionId", orgOnly, async (req, res) => {
    const sc = scope(res);
    const connectionId = String(req.params.connectionId);
    try {
      const redirectUri = `${config.issuer}${sc.base}/sso/${encodeURIComponent(connectionId)}/callback`;
      const r = await sc.auth.sso.authorizationUrl(connectionId, { redirectUri });
      const value = ssoState.sign({ tid: sc.id, connectionId, state: r.state, returnTo: safeReturnTo(req.query.returnTo), exp: Date.now() + SSO_STATE_SECONDS * 1000 });
      res.cookie(ssoCookie, value, { httpOnly: true, sameSite: "lax", secure: secureCookies, path: "/", maxAge: SSO_STATE_SECONDS * 1000 });
      res.redirect(303, r.url);
    } catch (e) {
      html(res, statusOf(e), o.orgSignInPage({ ...formCtx(req, res, null), error: messageOf(e) }));
    }
  });
  pages.get("/sso/:connectionId/callback", orgOnly, async (req, res) => {
    const sc = scope(res);
    const connectionId = String(req.params.connectionId);
    const data = ssoState.verify(parseCookies(req.headers.cookie)[ssoCookie]) as { tid?: unknown; connectionId?: unknown; state?: unknown; returnTo?: unknown; exp?: unknown } | null;
    clearCookie(res, ssoCookie, secureCookies);
    try {
      if (!data || data.tid !== sc.id || data.connectionId !== connectionId || typeof data.exp !== "number" || data.exp < Date.now() || !data.state || typeof data.state !== "object") {
        logRejected(req, 400, data ? "sso state expired or for another sign-in" : "sso state cookie missing or invalid");
        return html(res, 400, o.orgSignInPage({ ...formCtx(req, res, null), error: "That sign-in expired. Start again." }));
      }
      const returnTo = safeReturnTo(data.returnTo);
      // The callback URL is rebuilt from our own origin, never from the Host header.
      const callbackUrl = `${config.issuer}${req.originalUrl}`;
      const r = await sc.auth.sso.callback(connectionId, { callbackUrl, state: data.state as never }, ctx(req));
      if (r.mfaRequired) return html(res, 200, v.totpPage({ ...formCtx(req, res, returnTo), mfaToken: r.mfaToken }));
      await finishSignIn(req, res, r, returnTo);
    } catch (e) {
      if (isAuthloomError(e) && e.status < 500) logRejected(req, e.status, `sso callback refused: ${e.code}`); // messageOf logs the rest
      html(res, statusOf(e), o.orgSignInPage({ ...formCtx(req, res, null), error: messageOf(e) }));
    }
  });

  // ── invitations and email confirmation ──
  pages.get("/invitations/accept", orgOnly, (req, res) => {
    const token = typeof req.query.token === "string" ? req.query.token : "";
    if (!token) return message(res, 400, "Invitation", "This invitation link is incomplete.");
    html(res, 200, o.acceptInvitationPage({ ...base(req, res), token }));
  });
  pages.post("/invitations/accept", orgOnly, ...form, async (req, res) => {
    const sc = scope(res);
    const token = field(req, "token");
    const name = field(req, "name").trim();
    const password = field(req, "password");
    // A passwordless accept is only for invitees whose address requires single sign-on, and that is decided here from the
    // organization's policy, never from the form (the "sso" field the SSO page posts is a UI hint and decides nothing).
    // The library cannot tell us the invitee's address from the token without using the invitation, so before using it we
    // refuse a passwordless accept at an organization that enforces SSO nowhere.
    const passwordless = !password;
    try {
      if (passwordless && !(await auth.tenants.get(sc.id))?.settings.enforceSso) {
        return html(res, 400, o.acceptInvitationPage({ ...base(req, res), token, error: "Choose a password to accept your invitation." }));
      }
      const r = await sc.auth.invitations.accept(token, { ...(password ? { password } : {}), ...(name ? { name } : {}) }, ctx(req));
      if (r.signInRequired) {
        // An account that already existed joined. Where its address requires single sign-on, that is how it signs in.
        const found = passwordless ? await auth.discover(r.user.email) : null;
        if (found?.tenantId === sc.id && found.ssoConnectionId) return res.redirect(303, `${sc.base}/sso/${encodeURIComponent(found.ssoConnectionId)}`);
        return html(res, 200, o.joinedPage(base(req, res)));
      }
      if (passwordless) {
        // The invitation is used and its roles are granted. Proving the inbox is not signing in: when single sign-on is
        // required for this address, the session accepting created is ended and the person goes to their identity provider.
        // Otherwise there is no password and no SSO to sign in with, so no session either (the form never offers this).
        if (!r.mfaRequired) await sc.auth.signOut(r.sessionToken);
        const found = await auth.discover(r.user.email);
        if (found?.tenantId === sc.id && found.ssoConnectionId) return res.redirect(303, `${sc.base}/sso/${encodeURIComponent(found.ssoConnectionId)}`);
        return message(res, 200, "Invitation accepted", "Your invitation was accepted, but no password was set and single sign-on does not apply to your address. Ask an admin for help signing in.");
      }
      if (r.mfaRequired) return html(res, 200, v.totpPage({ ...formCtx(req, res, null), mfaToken: r.mfaToken }));
      await finishSignIn(req, res, r, null);
    } catch (e) {
      const connectionId = ssoConnectionOf(e);
      // Without a password the invitation has been used and its roles granted (nobody is signed in): on to the identity provider.
      if (connectionId && passwordless) return res.redirect(303, `${sc.base}/sso/${encodeURIComponent(connectionId)}`);
      // With one, it was refused before the invitation was used: offer the passwordless way.
      if (connectionId) return html(res, 403, o.ssoInvitationPage({ ...formCtx(req, res, null), token, name }));
      html(res, statusOf(e), o.acceptInvitationPage({ ...base(req, res), token, error: messageOf(e) }));
    }
  });

  // ── set a new password ──
  pages.get("/forgot-password", orgOnly, (req, res) => html(res, 200, o.forgotPasswordPage(base(req, res))));
  pages.post("/forgot-password", orgOnly, ...form, async (req, res) => {
    try {
      await scope(res).auth.requestPasswordReset(field(req, "email"), ctx(req));
      // The same answer whether or not the address has an account.
      message(res, 200, "Check your email", "If this address can be used, we sent a link to set a new password.");
    } catch (e) {
      html(res, statusOf(e), o.forgotPasswordPage({ ...base(req, res), error: messageOf(e) }));
    }
  });
  pages.get("/reset-password", orgOnly, (req, res) => {
    const token = typeof req.query.token === "string" ? req.query.token : "";
    if (!token) return message(res, 400, "Set a new password", "This link is incomplete.");
    html(res, 200, o.resetPasswordPage({ ...base(req, res), token }));
  });
  pages.post("/reset-password", orgOnly, ...form, async (req, res) => {
    const token = field(req, "token");
    try {
      await scope(res).auth.resetPassword(token, field(req, "password"));
      message(res, 200, "Password set", "Your new password is set. You can sign in with it now.");
    } catch (e) {
      html(res, statusOf(e), o.resetPasswordPage({ ...base(req, res), token, error: messageOf(e) }));
    }
  });

  // A GET that only shows a button: mail scanners that open links must not confirm addresses.
  pages.get("/verify-email", (req, res) => {
    const token = typeof req.query.token === "string" ? req.query.token : "";
    if (!token) return message(res, 400, "Confirm your email", "This link is incomplete.");
    html(res, 200, o.verifyEmailPage({ ...base(req, res), token }));
  });
  pages.post("/verify-email", ...form, async (req, res) => {
    const token = field(req, "token");
    // The first confirmation ends the account's other sessions; keep this browser's (ignored unless it is the same user's).
    const s = await currentSession(req, res);
    try {
      await scope(res).auth.verifyEmail(token, s ? { keepSessionId: s.session.id } : {}); // also applies the organization's auto-join
      message(res, 200, "Email confirmed", "Your email address is confirmed.");
    } catch (e) {
      html(res, statusOf(e), o.verifyEmailPage({ ...base(req, res), token, error: messageOf(e) }));
    }
  });

  // ── consent: the OIDC provider tells us what the client wants; we show it and record the answer ──
  pages.get("/consent", async (req, res) => {
    const sc = scope(res);
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, `${sc.base}/sign-in`);
    try {
      const c = await sc.provider.getConsentRequest(String(req.query.token ?? ""));
      if (c.userId !== s.user.id) return message(res, 403, "Not allowed", "This request belongs to another account.");
      html(res, 200, v.consentPage({ ...base(req, res), token: String(req.query.token), clientName: c.clientName, scopes: c.scopes, email: s.user.email }));
    } catch (e) {
      message(res, 400, "Request expired", messageOf(e));
    }
  });
  pages.post("/consent", ...form, async (req, res) => {
    const sc = scope(res);
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, `${sc.base}/sign-in`);
    try {
      // submitConsent checks that the signed token was issued for this user, then returns where to go next:
      // back to /oauth2/authorize (approved) or to the client's redirect_uri with access_denied (denied).
      const { url } = await sc.provider.submitConsent(field(req, "token"), { approved: field(req, "decision") === "allow", userId: s.user.id });
      res.redirect(303, url);
    } catch (e) {
      message(res, 400, "Request expired", messageOf(e));
    }
  });

  // ── two-step verification setup ──
  pages.post("/account/totp/start", ...form, async (req, res) => {
    const sc = scope(res);
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, `${sc.base}/sign-in`);
    // Like authloom's own /mfa/totp/enroll: a session cookie alone is not enough to add a factor. Ask for the
    // password again unless the session is under ten minutes old.
    if (!recentlyAuthenticated(s.session)) {
      return html(res, 403, v.signInPage({ ...formCtx(req, res, null), email: s.user.email, error: "For your security, sign in again to set up two-step verification." }));
    }
    try {
      const e = await sc.auth.mfa.enrollTotp(s.user.id, { label: s.user.email });
      html(res, 200, v.totpSetupPage({ ...base(req, res), factorId: e.factorId, secret: e.secret, otpauthUrl: e.otpauthUrl }));
    } catch (e) {
      await accountPage(req, res, s, { error: messageOf(e) }, statusOf(e)); // e.g. EMAIL_NOT_VERIFIED: the page offers the link again
    }
  });
  pages.post("/account/totp/confirm", ...form, async (req, res) => {
    const sc = scope(res);
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, `${sc.base}/sign-in`);
    try {
      const { recoveryCodes } = await sc.auth.mfa.confirmTotp(s.user.id, field(req, "factorId"), field(req, "code").trim(), { keepSessionId: s.session.id });
      html(res, 200, v.recoveryCodesPage({ company: sc.company, base: sc.base, codes: recoveryCodes }));
    } catch (e) {
      message(res, statusOf(e), "Could not turn on two-step verification", messageOf(e));
    }
  });

  // ── RP-initiated logout (OIDC RP-Initiated Logout 1.0) ──
  // With a valid id_token_hint the router signs the user out and redirects. Without one (authloom's OIDC client
  // does not keep the ID token) we ask the user to confirm, as the spec allows, then sign out and redirect to
  // the client's registered post_logout_redirect_uri.
  pages.get("/oauth2/logout", async (req: Request, res: Response, next: NextFunction) => {
    const sc = scope(res);
    const params = strings(req.query);
    const r = await sc.provider.endSession({ params });
    if (r.signOutUserId) return next();
    if (!(await currentSession(req, res))) return res.redirect(303, r.url ?? `${sc.base}/`);
    const { client_id, post_logout_redirect_uri, state } = params;
    html(res, 200, v.logoutPage({ ...base(req, res), params: { client_id, post_logout_redirect_uri, state } as Record<string, string> }));
  });
  pages.post("/oauth2/logout", ...form, async (req, res) => {
    const sc = scope(res);
    const { client_id, post_logout_redirect_uri, state } = strings(req.body);
    // endSession only returns a redirect URL the client registered, so this is not an open redirect.
    const { url } = await sc.provider.endSession({ params: { client_id, post_logout_redirect_uri, state } });
    const s = await currentSession(req, res);
    if (s) await sc.auth.signOut(s.token);
    clearCookie(res, sessionCookie, secureCookies);
    res.redirect(303, url ?? `${sc.base}/`);
  });

  // ── organization admin console ──
  // Admins only (role "admin" in this organization). Changes also need a recent sign-in, like the two-step setup above.
  type AdminCtx = Current & { roles: string[] };
  const adminOf = (res: Response) => res.locals.admin as AdminCtx;
  const requireAdmin: RequestHandler = async (req, res, next) => {
    const sc = scope(res);
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, `${sc.base}/sign-in?${new URLSearchParams({ returnTo: `${sc.base}/admin` })}`);
    const roles = await sc.auth.rbac.getUserRoles(s.user.id);
    if (!roles.includes("admin")) return message(res, 403, "Admins only", "You need the admin role in this organization.");
    res.locals.admin = { ...s, roles } satisfies AdminCtx;
    next();
  };
  const recentSignIn: RequestHandler = (req, res, next) => {
    const a = adminOf(res);
    if (recentlyAuthenticated(a.session)) return next();
    // Not a password form: this admin may have no password (SSO or SCIM). The organization's normal sign-in start routes the
    // work email to a password or to SSO, and the fresh session it creates counts as recent. The change is not made.
    const sc = scope(res);
    html(res, 403, o.reauthPage({ company: sc.company, base: sc.base, email: a.user.email }));
  };
  /** Admin POST: same-origin, CSRF, admin role, recent sign-in. */
  const change = (...handlers: RequestHandler[]): RequestHandler[] => [orgOnly, ...form, requireAdmin, recentSignIn, ...handlers];
  const noticeOf = (req: Request) => NOTICES[String(req.query.done ?? "")];
  const done = (res: Response, path: string, key: string) => res.redirect(303, `${scope(res).base}/admin${path}?${new URLSearchParams({ done: key })}`);
  const shared = (req: Request, res: Response) => ({ ...base(req, res), ...(noticeOf(req) ? { notice: noticeOf(req)! } : {}) });

  async function membersPage(req: Request, res: Response, error?: string, status = 200) {
    const sc = scope(res);
    const [users, invitations, roles] = await Promise.all([sc.auth.listUsers({ limit: 200 }), sc.auth.invitations.list(), sc.auth.rbac.listRoles()]);
    const members = await Promise.all(users.map(async (user) => ({ user, roles: await sc.auth.rbac.getUserRoles(user.id) })));
    html(res, status, o.adminMembersPage({ ...shared(req, res), ...(error ? { error } : {}), members, invitations, roles: roles.map((r) => r.name) }));
  }
  async function domainsPage(req: Request, res: Response, error?: string, status = 200) {
    const sc = scope(res);
    const list = await sc.auth.domains.list();
    // `add` is idempotent and returns the TXT record for a claim, so the page can show it for every pending one.
    const domains = await Promise.all(list.map(async (domain) => ({ domain, txt: (await sc.auth.domains.add(domain.domain)).txtRecord })));
    html(res, status, o.adminDomainsPage({ ...shared(req, res), ...(error ? { error } : {}), domains }));
  }
  async function ssoPage(req: Request, res: Response, error?: string, status = 200) {
    const sc = scope(res);
    const [connections, tenant, roles] = await Promise.all([sc.auth.sso.list(), auth.tenants.get(sc.id), sc.auth.rbac.listRoles()]);
    const settings = tenant?.settings ?? { signUpPolicy: "open" as const, allowedDomains: [], enforceSso: false, autoJoin: { enabled: false, roles: [] } };
    html(res, status, o.adminSsoPage({ ...shared(req, res), ...(error ? { error } : {}), connections, settings, roles: roles.map((r) => r.name), callbackBase: `${config.issuer}${sc.base}/sso` }));
  }
  async function scimPage(req: Request, res: Response, extra: { error?: string; newKey?: string } = {}, status = 200) {
    const sc = scope(res);
    const keys = (await sc.auth.apiKeys.list()).filter((k) => k.scopes.includes("scim"));
    html(res, status, o.adminScimPage({ ...shared(req, res), ...extra, baseUrl: `${config.issuer}${sc.base}/scim/v2`, keys }));
  }
  /** Runs an admin change; a refused one (bad input, policy) shows its message on the page it came from. */
  const attempt = (render: (req: Request, res: Response, error?: string, status?: number) => Promise<void>, successPath: string, successKey: string, run: (req: Request, res: Response) => Promise<string | void>): RequestHandler =>
    async (req, res) => {
      try {
        const key = await run(req, res);
        done(res, successPath, key ?? successKey);
      } catch (e) {
        await render(req, res, messageOf(e), statusOf(e));
      }
    };

  pages.get("/admin", orgOnly, requireAdmin, (req, res) => membersPage(req, res));
  pages.get("/admin/domains", orgOnly, requireAdmin, (req, res) => domainsPage(req, res));
  pages.get("/admin/sso", orgOnly, requireAdmin, (req, res) => ssoPage(req, res));
  pages.get("/admin/scim", orgOnly, requireAdmin, (req, res) => scimPage(req, res));

  pages.post("/admin/invitations", ...change(attempt(membersPage, "", "invited", async (req, res) => {
    await scope(res).auth.invitations.create({ email: field(req, "email"), roles: [field(req, "role")], invitedBy: adminOf(res).user.id });
  })));
  pages.post("/admin/invitations/:id/revoke", ...change(attempt(membersPage, "", "revoked", async (req, res) => {
    await scope(res).auth.invitations.revoke(String(req.params.id));
  })));

  pages.post("/admin/domains", ...change(attempt(domainsPage, "/domains", "domain", async (req, res) => {
    await scope(res).auth.domains.add(field(req, "domain"));
  })));
  pages.post("/admin/domains/:id/verify", ...change(attempt(domainsPage, "/domains", "verified", async (req, res) => {
    const r = await scope(res).auth.domains.verify(String(req.params.id));
    return r.verified ? "verified" : "not-yet";
  })));
  pages.post("/admin/domains/:id/remove", ...change(attempt(domainsPage, "/domains", "removed", async (req, res) => {
    await scope(res).auth.domains.remove(String(req.params.id));
  })));

  pages.post("/admin/settings", ...change(attempt(ssoPage, "/sso", "saved", async (req, res) => {
    const signUpPolicy = field(req, "signUpPolicy");
    if (signUpPolicy !== "open" && signUpPolicy !== "invite-only" && signUpPolicy !== "domain") throw new Error("bad policy");
    await auth.tenants.updateSettings(scope(res).id, {
      signUpPolicy,
      autoJoin: { enabled: field(req, "autoJoin") === "1", roles: [field(req, "autoJoinRole")] },
      enforceSso: field(req, "enforceSso") === "1",
    });
  })));
  pages.post("/admin/sso", ...change(attempt(ssoPage, "/sso", "connected", async (req, res) => {
    const method = field(req, "authMethod");
    const secret = field(req, "clientSecret");
    await scope(res).auth.sso.create({
      name: field(req, "name").trim(),
      issuer: field(req, "issuer").trim(),
      clientId: field(req, "clientId").trim(),
      ...(secret ? { clientSecret: secret } : {}),
      tokenEndpointAuthMethod: method === "client_secret_post" ? "client_secret_post" : "client_secret_basic",
    });
  })));
  for (const [action, enabled] of [["enable", true], ["disable", false]] as const) {
    pages.post(`/admin/sso/:id/${action}`, ...change(attempt(ssoPage, "/sso", "saved", async (req, res) => {
      await scope(res).auth.sso.update(String(req.params.id), { enabled });
    })));
  }
  pages.post("/admin/sso/:id/remove", ...change(attempt(ssoPage, "/sso", "removed", async (req, res) => {
    await scope(res).auth.sso.remove(String(req.params.id));
  })));

  // The SCIM key is a service key (no owner, so it survives its creator) with only the "scim" scope. It is shown once, in
  // the response to this POST, and is never stored or logged in the clear.
  pages.post("/admin/scim", ...change(async (req, res) => {
    try {
      const { key } = await scope(res).auth.apiKeys.create({ name: field(req, "name").trim(), scopes: ["scim"] });
      await scimPage(req, res, { newKey: key });
    } catch (e) {
      await scimPage(req, res, { error: messageOf(e) }, statusOf(e));
    }
  }));
  pages.post("/admin/scim/:id/revoke", ...change(attempt((req, res, error, status) => scimPage(req, res, error ? { error } : {}, status), "/scim", "revoked", async (req, res) => {
    await scope(res).auth.apiKeys.revoke(String(req.params.id));
  })));

  // Mount the pages: the default tenant at the root, an organization under /t/<id>.
  app.use((_req, res, next) => {
    res.locals.scope = { id: DEFAULT_TENANT, auth, provider, base: "", org: false, company } satisfies Scope;
    next();
  }, pages);
  app.use(
    "/t/:tenant",
    async (req, res, next) => {
      const id = String(req.params.tenant);
      const tenant = isValidTenantId(id) && id !== DEFAULT_TENANT ? await auth.tenants.get(id) : null;
      if (!tenant) return html(res, 404, v.messagePage(company, "Not found", "There is no such organization."));
      res.locals.scope = { id, auth: auth.tenant(id), provider: provider.tenant(id), base: `/t/${id}`, org: true, company: tenant.name } satisfies Scope;
      next();
    },
    pages,
  );

  app.use((req, res, next) => (PROTOCOL_PATHS.test(req.path) ? oidc.router(req, res, next) : next()));

  app.use((_req, res) => html(res, 404, v.messagePage(company, "Not found", "There is nothing here.")));
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error("[auth-server]", err instanceof Error ? `${err.name}: ${err.message}` : "unknown error");
    html(res, 500, v.messagePage(company, "Error", "Something went wrong."));
  });
  return app;
}
