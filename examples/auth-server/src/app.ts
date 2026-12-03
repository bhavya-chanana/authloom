import express from "express";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { isAuthloomError } from "authloom";
import type { PublicUser, Session, SignInResult } from "authloom";
import { authloomExpress } from "authloom/express";
import type { Config } from "./config.js";
import { csrf as makeCsrf, parseCookies, safeReturnTo, sameOriginPosts, securityHeaders, strings } from "./http.js";
import type { Services } from "./services.js";
import * as v from "./views.js";

/** How recent a sign-in must be to change two-step verification without a second factor (same as authloom's HTTP API). */
const RECENT_SESSION_SECONDS = 600;

/** The OIDC endpoints the router serves. Its JSON auth API (sign-in, sign-up, ...) is deliberately not exposed. */
const PROTOCOL_PATHS = /^\/(\.well-known\/(openid-configuration|jwks\.json)|oauth2\/(authorize|token|userinfo|revoke|introspect|logout))$/;

export function createApp(config: Config, { auth, provider }: Services): express.Express {
  const { company, secureCookies } = config;
  const prefix = secureCookies ? "__Host-" : "";
  // Cookies ignore ports, so on localhost every app shares them: these names must not collide with the apps' own.
  const sessionCookie = `${prefix}idp.session`;
  const csrf = makeCsrf({ secret: config.secret, cookieName: `${prefix}idp.csrf`, secure: secureCookies });

  const app = express();
  app.disable("x-powered-by");
  if (config.trustProxy) app.set("trust proxy", /^\d+$/.test(config.trustProxy) ? Number(config.trustProxy) : config.trustProxy);
  app.use(securityHeaders);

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
    session.amr.includes("otp") || session.amr.includes("hwk") || Date.now() - session.createdAt.getTime() < RECENT_SESSION_SECONDS * 1000;

  type Current = { token: string; user: PublicUser; session: Session };
  async function currentSession(req: Request, res: Response): Promise<Current | null> {
    const token = parseCookies(req.headers.cookie)[sessionCookie];
    if (!token) return null;
    const r = await auth.validateSession(token);
    if (!r) {
      res.clearCookie(sessionCookie, { path: "/" });
      return null;
    }
    if (r.extended) setSession(res, token, r.session);
    return { token, user: r.user, session: r.session };
  }

  /** Starts the new session, ending the one it replaces, then resumes the OIDC flow (or goes home). */
  async function finishSignIn(req: Request, res: Response, r: Extract<SignInResult, { mfaRequired: false }>) {
    const old = parseCookies(req.headers.cookie)[sessionCookie];
    if (old) await auth.signOut(old);
    setSession(res, r.sessionToken, r.session);
    res.redirect(303, safeReturnTo(req.body?.returnTo) ?? "/");
  }

  /** Authloom error messages for 4xx are written to be shown to users; anything else is logged and hidden. */
  const messageOf = (e: unknown): string => {
    if (isAuthloomError(e) && e.status < 500) return e.code === "RATE_LIMITED" ? "Too many attempts. Try again in a few minutes." : e.message;
    console.error("[auth-server]", e instanceof Error ? `${e.name}: ${e.message}` : "unknown error");
    return "Something went wrong. Try again.";
  };
  const statusOf = (e: unknown) => (isAuthloomError(e) && e.status < 500 ? e.status : 500);

  // ── home and account ──
  app.get("/", async (req, res) => {
    const s = await currentSession(req, res);
    html(res, 200, v.homePage({ company, csrf: csrf.token(req, res), email: s?.user.email ?? null }));
  });

  app.get("/account", async (req, res) => {
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, "/sign-in");
    const factors = await auth.mfa.listFactors(s.user.id);
    html(res, 200, v.accountPage({ company, csrf: csrf.token(req, res), email: s.user.email, totpOn: factors.some((f) => f.confirmedAt) }));
  });

  // ── sign up ──
  app.get("/sign-up", (req, res) => {
    html(res, 200, v.signUpPage({ company, csrf: csrf.token(req, res), returnTo: safeReturnTo(req.query.returnTo) }));
  });
  app.post("/sign-up", ...form, async (req, res) => {
    const email = field(req, "email");
    const name = field(req, "name").trim();
    try {
      const r = await auth.signUp({ email, password: field(req, "password"), ...(name ? { name } : {}) }, ctx(req));
      await finishSignIn(req, res, { ...r, mfaRequired: false });
    } catch (e) {
      html(res, statusOf(e), v.signUpPage({ company, csrf: csrf.token(req, res), returnTo: safeReturnTo(req.body?.returnTo), email, name, error: messageOf(e) }));
    }
  });

  // ── sign in (+ optional TOTP step) ──
  app.get("/sign-in", (req, res) => {
    const email = typeof req.query.login_hint === "string" ? req.query.login_hint : "";
    html(res, 200, v.signInPage({ company, csrf: csrf.token(req, res), returnTo: safeReturnTo(req.query.returnTo), email }));
  });
  app.post("/sign-in", ...form, async (req, res) => {
    const email = field(req, "email");
    const returnTo = safeReturnTo(req.body?.returnTo);
    try {
      const r = await auth.signIn({ email, password: field(req, "password") }, ctx(req));
      if (r.mfaRequired) return html(res, 200, v.totpPage({ company, csrf: csrf.token(req, res), returnTo, mfaToken: r.mfaToken }));
      await finishSignIn(req, res, r);
    } catch (e) {
      html(res, statusOf(e), v.signInPage({ company, csrf: csrf.token(req, res), returnTo, email, error: messageOf(e) }));
    }
  });
  app.post("/sign-in/totp", ...form, async (req, res) => {
    const mfaToken = field(req, "mfaToken");
    const returnTo = safeReturnTo(req.body?.returnTo);
    const code = field(req, "code").trim();
    try {
      const proof = /^\d{6}$/.test(code) ? { code } : { recoveryCode: code };
      const r = await auth.mfa.verifySignIn(mfaToken, proof, ctx(req));
      await finishSignIn(req, res, { ...r, mfaRequired: false });
    } catch (e) {
      if (isAuthloomError(e) && e.code === "INVALID_MFA_CODE") {
        return html(res, 401, v.totpPage({ company, csrf: csrf.token(req, res), returnTo, mfaToken, error: "That code is not valid." }));
      }
      html(res, statusOf(e), v.signInPage({ company, csrf: csrf.token(req, res), returnTo, error: messageOf(e) }));
    }
  });

  app.post("/sign-out", ...form, async (req, res) => {
    const s = await currentSession(req, res);
    if (s) await auth.signOut(s.token);
    res.clearCookie(sessionCookie, { path: "/" });
    res.redirect(303, "/");
  });

  // ── consent: the OIDC provider tells us what the client wants; we show it and record the answer ──
  app.get("/consent", async (req, res) => {
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, "/sign-in");
    try {
      const c = await provider.getConsentRequest(String(req.query.token ?? ""));
      if (c.userId !== s.user.id) return html(res, 403, v.messagePage(company, "Not allowed", "This request belongs to another account."));
      html(res, 200, v.consentPage({ company, csrf: csrf.token(req, res), token: String(req.query.token), clientName: c.clientName, scopes: c.scopes, email: s.user.email }));
    } catch (e) {
      html(res, 400, v.messagePage(company, "Request expired", messageOf(e)));
    }
  });
  app.post("/consent", ...form, async (req, res) => {
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, "/sign-in");
    try {
      // submitConsent checks that the signed token was issued for this user, then returns where to go next:
      // back to /oauth2/authorize (approved) or to the client's redirect_uri with access_denied (denied).
      const { url } = await provider.submitConsent(field(req, "token"), { approved: field(req, "decision") === "allow", userId: s.user.id });
      res.redirect(303, url);
    } catch (e) {
      html(res, 400, v.messagePage(company, "Request expired", messageOf(e)));
    }
  });

  // ── two-step verification setup ──
  app.post("/account/totp/start", ...form, async (req, res) => {
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, "/sign-in");
    // Like authloom's own /mfa/totp/enroll: a session cookie alone is not enough to add a factor. Ask for the
    // password again unless the session is under ten minutes old or was made with a second factor.
    if (!recentlyAuthenticated(s.session)) {
      return html(res, 403, v.signInPage({ company, csrf: csrf.token(req, res), returnTo: null, email: s.user.email, error: "For your security, sign in again to set up two-step verification." }));
    }
    const e = await auth.mfa.enrollTotp(s.user.id, { label: s.user.email });
    html(res, 200, v.totpSetupPage({ company, csrf: csrf.token(req, res), factorId: e.factorId, secret: e.secret, otpauthUrl: e.otpauthUrl }));
  });
  app.post("/account/totp/confirm", ...form, async (req, res) => {
    const s = await currentSession(req, res);
    if (!s) return res.redirect(303, "/sign-in");
    try {
      const { recoveryCodes } = await auth.mfa.confirmTotp(s.user.id, field(req, "factorId"), field(req, "code").trim());
      html(res, 200, v.recoveryCodesPage({ company, codes: recoveryCodes }));
    } catch (e) {
      html(res, statusOf(e), v.messagePage(company, "Could not turn on two-step verification", messageOf(e)));
    }
  });

  // ── RP-initiated logout (OIDC RP-Initiated Logout 1.0) ──
  // With a valid id_token_hint the router signs the user out and redirects. Without one (authloom's OIDC client
  // does not keep the ID token) we ask the user to confirm, as the spec allows, then sign out and redirect to
  // the client's registered post_logout_redirect_uri.
  app.get("/oauth2/logout", async (req: Request, res: Response, next: NextFunction) => {
    const params = strings(req.query);
    const r = await provider.endSession({ params });
    if (r.signOutUserId) return next();
    if (!(await currentSession(req, res))) return res.redirect(303, r.url ?? "/");
    const { client_id, post_logout_redirect_uri, state } = params;
    html(res, 200, v.logoutPage({ company, csrf: csrf.token(req, res), params: { client_id, post_logout_redirect_uri, state } as Record<string, string> }));
  });
  app.post("/oauth2/logout", ...form, async (req, res) => {
    const { client_id, post_logout_redirect_uri, state } = strings(req.body);
    // endSession only returns a redirect URL the client registered, so this is not an open redirect.
    const { url } = await provider.endSession({ params: { client_id, post_logout_redirect_uri, state } });
    const s = await currentSession(req, res);
    if (s) await auth.signOut(s.token);
    res.clearCookie(sessionCookie, { path: "/" });
    res.redirect(303, url ?? "/");
  });

  app.use((req, res, next) => (PROTOCOL_PATHS.test(req.path) ? oidc.router(req, res, next) : next()));

  app.use((_req, res) => html(res, 404, v.messagePage(company, "Not found", "There is nothing here.")));
  app.use((err: unknown, _req: Request, res: Response, _next: NextFunction) => {
    console.error("[auth-server]", err instanceof Error ? `${err.name}: ${err.message}` : "unknown error");
    html(res, 500, v.messagePage(company, "Error", "Something went wrong."));
  });
  return app;
}
