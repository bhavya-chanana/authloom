import express from "express";
import type { NextFunction, Request, RequestHandler, Response } from "express";
import { isAuthloomError } from "authloom";
import type { PublicUser, Session } from "authloom";
import { requireToken } from "authloom/express";
import { ResourceServerError } from "authloom/resource";
import type { ResourceServer } from "authloom/resource";
import { AccessError, isAdmin, loadMember, requireAdmin } from "./access.js";
import type { Member } from "./access.js";
import { issuerFor, type Config } from "./config.js";
import { csrf as makeCsrf, parseCookies, sameOriginPosts, securityHeaders, signedValue, strings } from "./http.js";
import { cleanName } from "./projects.js";
import { PROVIDER_ID, type Services } from "./services.js";
import * as v from "./views.js";

const STATE_SECONDS = 600;
const ORG_ID = /^[a-z0-9][a-z0-9_-]{0,62}$/; // the shape config.ts accepts
const EMAIL = /^[^@\s]+@[^@\s]+\.[^@\s]+$/;

interface Org {
  id: string;
  name: string;
}

export function createApp(config: Config, { auth, oauthFor, resources, projects }: Services): express.Express {
  const { secureCookies } = config;
  const prefix = secureCookies ? "__Host-" : "";
  // Cookies ignore ports, so on localhost every app shares them: these names must not collide with the auth server's or
  // another app's. Each organization has its own session cookie, so one browser can be signed in to several.
  const sessionCookie = (org: string) => `${prefix}pm.session.${org}`;
  const oauthCookie = `${prefix}pm.oauth`;
  const csrf = makeCsrf({ secret: config.secret, cookieName: `${prefix}pm.csrf`, secure: secureCookies });
  const oauthState = signedValue(config.secret, "pm-oauth");

  const app = express();
  app.disable("x-powered-by");
  if (config.trustProxy) app.set("trust proxy", /^\d+$/.test(config.trustProxy) ? Number(config.trustProxy) : config.trustProxy);
  app.use(securityHeaders);

  const html = (res: Response, status: number, body: string) => void res.status(status).type("html").send(body);
  const form: RequestHandler[] = [sameOriginPosts(new URL(config.appUrl).origin), express.urlencoded({ extended: false, limit: "10kb" }), csrf.check];
  const field = (req: Request, name: string) => strings(req.body)[name] ?? "";
  const orgOf = (res: Response) => res.locals.org as Org;
  const hasOrg = (id: string) => Object.hasOwn(config.orgs, id);

  /** Authloom error messages for 4xx are written to be shown to users; anything else is logged and hidden. */
  const messageOf = (e: unknown): string => {
    if (isAuthloomError(e) && e.status < 500) return e.message;
    console.error("[b2b-express]", e instanceof Error ? `${e.name}: ${e.message}` : "unknown error");
    return "Something went wrong. Try again.";
  };

  // ── the local session: one per organization, kept in this app's database through a local authloom tenant ──
  const setSession = (res: Response, org: string, token: string, session: Session) =>
    res.cookie(sessionCookie(org), token, {
      httpOnly: true,
      sameSite: "lax",
      secure: secureCookies,
      path: "/",
      maxAge: session.expiresAt.getTime() - session.lastUsedAt.getTime(),
    });
  async function localSession(req: Request, res: Response, org: string): Promise<{ token: string; user: PublicUser } | null> {
    const token = parseCookies(req.headers.cookie)[sessionCookie(org)];
    if (!token) return null;
    const r = await auth.tenant(org).validateSession(token);
    if (!r) {
      res.clearCookie(sessionCookie(org), { path: "/" });
      return null;
    }
    if (r.extended) setSession(res, org, token, r.session);
    return { token, user: r.user };
  }
  async function endLocalSession(res: Response, org: string, token: string) {
    await auth.tenant(org).signOut(token);
    res.clearCookie(sessionCookie(org), { path: "/" });
  }

  // ── home: the work email ──
  app.get("/", async (req, res) => {
    for (const id of Object.keys(config.orgs)) {
      if (parseCookies(req.headers.cookie)[sessionCookie(id)] && (await localSession(req, res, id))) return res.redirect(303, `/t/${id}`);
    }
    html(res, 200, v.homePage({ csrf: csrf.token(req, res) }));
  });

  // The auth server's discovery says which organization owns an email's domain. It is called from here, server to server
  // (it has no CORS and rejects browser cross-site POSTs), so a page cannot probe it for other people's domains.
  async function discover(email: string): Promise<{ tenantId: string } | null | "unavailable"> {
    try {
      const res = await fetch(`${config.issuer}/discover`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ email }),
        signal: AbortSignal.timeout(5_000),
      });
      if (!res.ok) return "unavailable";
      const body = (await res.json()) as { discovery?: { tenantId?: unknown } | null };
      return typeof body.discovery?.tenantId === "string" ? { tenantId: body.discovery.tenantId } : null;
    } catch {
      return "unavailable";
    }
  }
  app.post("/sign-in", ...form, async (req, res) => {
    const email = field(req, "email").trim().toLowerCase();
    const csrfToken = csrf.token(req, res);
    if (!EMAIL.test(email) || email.length > 254) return html(res, 400, v.homePage({ csrf: csrfToken, email: email.slice(0, 254), error: "Enter your work email address." }));
    const found = await discover(email);
    if (found === "unavailable") return html(res, 502, v.homePage({ csrf: csrfToken, email, error: "The sign-in service is not reachable right now. Try again." }));
    if (!found) return html(res, 200, v.notFoundPage({ csrf: csrfToken, email }));
    if (!hasOrg(found.tenantId)) return html(res, 200, v.messagePage("Not available yet", "Your organization does not use Acme Projects yet. Ask your admin."));
    res.redirect(303, `/t/${found.tenantId}/auth/start?${new URLSearchParams({ login_hint: email })}`);
  });

  // "Enter your workspace": discovery only knows verified domains, so an invited guest at another domain names their
  // organization instead. The organizations are never listed (that would be the customer list); an unknown ID gets one
  // neutral answer.
  app.post("/sign-in/org", ...form, (req, res) => {
    const id = field(req, "org").trim().toLowerCase();
    const hint = field(req, "login_hint").trim().toLowerCase();
    const email = EMAIL.test(hint) && hint.length <= 254 ? hint : "";
    if (!ORG_ID.test(id) || !hasOrg(id)) {
      const error = "No organization with that ID uses Acme Projects.";
      const csrfToken = csrf.token(req, res);
      return html(res, 404, email ? v.notFoundPage({ csrf: csrfToken, email, orgError: error }) : v.homePage({ csrf: csrfToken, orgError: error }));
    }
    res.redirect(303, `/t/${id}/auth/start${email ? `?${new URLSearchParams({ login_hint: email })}` : ""}`);
  });

  // ── per-organization routes ──
  const org = express.Router();
  app.use(
    "/t/:org",
    (req, res, next) => {
      const id = String(req.params.org);
      if (!hasOrg(id)) return html(res, 404, v.messagePage("Not found", "There is no such organization."));
      res.locals.org = { id, name: config.orgs[id]!.name } satisfies Org;
      next();
    },
    org,
  );

  // Sign in: authloom's OIDC client with the organization's issuer. State, PKCE verifier and nonce live in a short-lived,
  // signed, httpOnly cookie that only this browser sends back.
  org.get("/auth/start", async (req, res) => {
    const { id } = orgOf(res);
    const hint = typeof req.query.login_hint === "string" && EMAIL.test(req.query.login_hint) && req.query.login_hint.length <= 254 ? req.query.login_hint : null;
    const r = await oauthFor(id).createAuthorizationRequest(PROVIDER_ID);
    const url = new URL(r.url);
    if (hint) url.searchParams.set("login_hint", hint); // lets the sign-in service skip asking for the email again
    res.cookie(oauthCookie, oauthState.sign({ org: id, state: r.state, codeVerifier: r.codeVerifier, nonce: r.nonce, exp: Date.now() + STATE_SECONDS * 1000 }), {
      httpOnly: true,
      sameSite: "lax", // the return from the auth server is a top-level GET navigation
      secure: secureCookies,
      path: "/",
      maxAge: STATE_SECONDS * 1000,
    });
    res.redirect(303, url.toString());
  });

  org.get("/auth/callback", async (req, res) => {
    const o = orgOf(res);
    const saved = oauthState.verify(parseCookies(req.headers.cookie)[oauthCookie]) as { org?: unknown; state?: unknown; codeVerifier?: unknown; nonce?: unknown; exp?: unknown } | null;
    res.clearCookie(oauthCookie, { path: "/" });
    const retry = { href: `/t/${o.id}/auth/start`, label: "Sign in again" };
    if (!saved || saved.org !== o.id || typeof saved.state !== "string" || typeof saved.codeVerifier !== "string" || typeof saved.nonce !== "string" || typeof saved.exp !== "number" || saved.exp < Date.now()) {
      return html(res, 400, v.messagePage("Sign-in expired", "That sign-in took too long or did not start here.", retry));
    }
    if (typeof req.query.error === "string") return html(res, 403, v.messagePage("Sign-in was not completed", "The sign-in service did not approve the request.", retry));
    try {
      const tenant = auth.tenant(o.id);
      const r = await oauthFor(o.id).handleCallback(
        PROVIDER_ID,
        // Rebuilt from our own origin, never from the Host header.
        { callbackUrl: `${config.appUrl}${req.originalUrl}`, expectedState: saved.state, codeVerifier: saved.codeVerifier, nonce: saved.nonce },
        { ip: req.ip ?? null, userAgent: req.get("user-agent") ?? null },
      );
      if (r.mfaRequired) throw new Error("local accounts have no second factor");
      // The ID token carries the member's roles (see the auth server's extraClaims). Keep them for the members page.
      const roles = Array.isArray(r.profile.raw.roles) ? r.profile.raw.roles.filter((x): x is string => typeof x === "string") : [];
      await tenant.updateUser(r.user.id, { metadata: { ...r.user.metadata, roles, lastSignInAt: new Date().toISOString() } });
      const old = parseCookies(req.headers.cookie)[sessionCookie(o.id)];
      if (old) await tenant.signOut(old);
      setSession(res, o.id, r.sessionToken, r.session);
      res.redirect(303, `/t/${o.id}`);
    } catch (e) {
      html(res, isAuthloomError(e) && e.status < 500 ? e.status : 500, v.messagePage("Sign-in failed", messageOf(e), retry));
    }
  });

  /**
   * The signed-in member of this organization, or null after answering. The local session says who they are; the access
   * token the auth server issued then proves it again on every page: verified like any API request (signature, issuer,
   * audience, expiry, scope), tied to this organization, and checked with the auth server so that a deactivated user
   * is cut off immediately instead of when the token expires.
   */
  async function member(req: Request, res: Response, write: boolean): Promise<{ member: Member; user: PublicUser } | null> {
    const o = orgOf(res);
    const s = await localSession(req, res, o.id);
    if (!s) { res.redirect(303, `/t/${o.id}/auth/start`); return null; }
    const tokens = await oauthFor(o.id).getAccountTokens(s.user.id, PROVIDER_ID);
    // No token, or one that has expired (they last 15 minutes): sign in again. The auth server session makes that silent.
    if (!tokens || (tokens.expiresAt && tokens.expiresAt.getTime() <= Date.now())) { res.redirect(303, `/t/${o.id}/auth/start`); return null; }
    try {
      const verified = await resources.only(o.id).verify(tokens.accessToken, { scopes: write ? ["projects:read", "projects:write"] : ["projects:read"] });
      return { member: await loadMember(config, verified, tokens.accessToken), user: s.user };
    } catch (e) {
      if (e instanceof ResourceServerError || e instanceof AccessError) {
        if (e.status === 401) await endLocalSession(res, o.id, s.token);
        const text = e instanceof AccessError ? e.description : e.description;
        html(res, e.status, v.messagePage(e.status === 401 ? "Your access has ended" : "Not allowed", text, { href: "/", label: "Sign in" }));
        return null;
      }
      throw e;
    }
  }

  org.get("/", async (req, res) => {
    const m = await member(req, res, false);
    if (!m) return;
    const o = orgOf(res);
    html(res, 200, v.dashboardPage({ org: o, csrf: csrf.token(req, res), email: m.member.email, roles: m.member.roles, projects: projects.list(m.member.tenant), canWrite: isAdmin(m.member) }));
  });

  /** Creating and deleting are for admins: the same rule as the API's, checked against the auth server's current roles. */
  const adminOnly = async (req: Request, res: Response): Promise<Member | null> => {
    const m = await member(req, res, true);
    if (!m) return null;
    try {
      requireAdmin(m.member);
    } catch {
      html(res, 403, v.messagePage("Not allowed", "Only admins can create or delete projects.", { href: `/t/${orgOf(res).id}`, label: "Back to projects" }));
      return null;
    }
    return m.member;
  };
  org.post("/projects", ...form, async (req, res) => {
    const m = await adminOnly(req, res);
    if (!m) return;
    const name = cleanName(field(req, "name"));
    if (!name) {
      return html(res, 400, v.dashboardPage({ org: orgOf(res), csrf: csrf.token(req, res), email: m.email, roles: m.roles, projects: projects.list(m.tenant), canWrite: true, error: "Give the project a name (up to 100 characters)." }));
    }
    projects.create(m.tenant, name, m.email ?? m.sub);
    res.redirect(303, `/t/${orgOf(res).id}`);
  });
  org.post("/projects/:id/delete", ...form, async (req, res) => {
    const m = await adminOnly(req, res);
    if (!m) return;
    projects.remove(m.tenant, String(req.params.id));
    res.redirect(303, `/t/${orgOf(res).id}`);
  });

  // Members: this app has no access to the customer's directory, so it lists the people who signed in here.
  org.get("/members", async (req, res) => {
    const m = await member(req, res, false);
    if (!m) return;
    const o = orgOf(res);
    const users = await auth.tenant(o.id).listUsers({ limit: 200 });
    const roster = users.map((u) => ({
      email: u.email,
      name: u.name,
      roles: Array.isArray(u.metadata.roles) ? u.metadata.roles.filter((x): x is string => typeof x === "string") : [],
    }));
    html(res, 200, v.membersPage({ org: o, me: m.member, roster }));
  });

  // Sign out: end the local session, then RP-initiated logout (OpenID Connect RP-Initiated Logout 1.0) at the auth server,
  // which ends the member's single sign-on session and sends the browser back to a registered address.
  org.post("/sign-out", ...form, async (req, res) => {
    const o = orgOf(res);
    const s = await localSession(req, res, o.id);
    if (s) await endLocalSession(res, o.id, s.token);
    const logout = new URL(`${issuerFor(config, o.id)}/oauth2/logout`);
    logout.searchParams.set("client_id", config.orgs[o.id]!.clientId);
    logout.searchParams.set("post_logout_redirect_uri", `${config.appUrl}/t/${o.id}/signed-out`);
    res.redirect(303, logout.toString());
  });
  org.get("/signed-out", (_req, res) => html(res, 200, v.signedOutPage(orgOf(res))));

  // ── the API: Bearer tokens only (no cookies are read, so there is nothing to forge from another site) ──
  const bearer = (req: Request): string => /^Bearer\s+(\S+)\s*$/i.exec(req.get("authorization") ?? "")?.[1] ?? "";
  const accessFail = (res: Response, e: AccessError) => {
    if (e.status === 401) res.setHeader("WWW-Authenticate", `Bearer realm="projects", error="${e.code}"`);
    res.status(e.status).json(e.body);
  };

  /** `/projects` for a resource server: the organization is whichever one the verified token belongs to. */
  function projectsApi(rsOf: (req: Request) => ResourceServer | null): express.Router {
    const r = express.Router({ mergeParams: true });
    // 1. Verify the bearer: signature, issuer, audience, expiry, and the projects:read scope.
    r.use((req, res, next) => {
      const rs = rsOf(req);
      if (!rs) return void res.status(404).json({ error: "not_found" });
      requireToken(rs, { scopes: ["projects:read"] })(req, res, next);
    });
    // 2. Who is that, right now, and with which roles (the auth server is asked; it fails closed).
    r.use(async (req, res, next) => {
      try {
        res.locals.member = await loadMember(config, req.authloomToken!, bearer(req));
        next();
      } catch (e) {
        if (e instanceof AccessError) return accessFail(res, e);
        next(e);
      }
    });
    const me = (res: Response) => res.locals.member as Member;
    /** Writes need the projects:write scope and an admin. Every query below uses the member's tenant, never a request value. */
    const write: RequestHandler = (req, res, next) => {
      if (!req.authloomToken!.scopes.includes("projects:write")) {
        res.setHeader("WWW-Authenticate", 'Bearer realm="projects", error="insufficient_scope", scope="projects:write"');
        return void res.status(403).json({ error: "insufficient_scope", error_description: "The projects:write scope is required" });
      }
      try {
        requireAdmin(me(res));
        next();
      } catch (e) {
        accessFail(res, e as AccessError);
      }
    };
    const out = (p: { id: string; name: string; createdBy: string; createdAt: Date }) => ({ id: p.id, name: p.name, createdBy: p.createdBy, createdAt: p.createdAt.toISOString() });

    r.get("/", (_req, res) => void res.json({ tenant: me(res).tenant, projects: projects.list(me(res).tenant).map(out) }));
    r.post("/", write, (req, res) => {
      const name = cleanName((req.body as { name?: unknown } | undefined)?.name);
      if (!name) return void res.status(400).json({ error: "invalid_request", error_description: "name is required (1 to 100 characters)" });
      const m = me(res);
      res.status(201).json({ project: out(projects.create(m.tenant, name, m.email ?? m.sub)) });
    });
    r.delete("/:id", write, (req, res) => {
      // An id from another organization is simply not found: the delete is scoped to the token's tenant.
      if (!projects.remove(me(res).tenant, String(req.params.id))) return void res.status(404).json({ error: "not_found" });
      res.status(204).end();
    });
    return r;
  }
  app.use("/api", express.json({ limit: "10kb" }));
  app.use("/api/projects", projectsApi(() => resources.any));
  // The same API for one named organization: a token of any other organization is rejected (401), not merely filtered.
  app.use("/api/orgs/:org/projects", projectsApi((req) => (hasOrg(String(req.params.org)) ? resources.only(String(req.params.org)) : null)));

  app.use((req, res) => {
    if (req.path.startsWith("/api/")) return void res.status(404).json({ error: "not_found" });
    html(res, 404, v.messagePage("Not found", "There is nothing here."));
  });
  app.use((err: unknown, req: Request, res: Response, _next: NextFunction) => {
    const e = err as { type?: string } | null;
    if (req.path.startsWith("/api/")) {
      if (e?.type === "entity.parse.failed") return void res.status(400).json({ error: "invalid_request", error_description: "Invalid JSON body" });
      console.error("[b2b-express]", err instanceof Error ? `${err.name}: ${err.message}` : "unknown error");
      return void res.status(500).json({ error: "server_error" });
    }
    console.error("[b2b-express]", err instanceof Error ? `${err.name}: ${err.message}` : "unknown error");
    html(res, 500, v.messagePage("Error", "Something went wrong."));
  });
  return app;
}
