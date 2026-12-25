import { createHash, randomBytes } from "node:crypto";
import { writeFileSync } from "node:fs";
import { DatabaseSync } from "node:sqlite";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { Browser, hiddenFields, submitForm, textOf } from "./support/browser.js";
import type { Page } from "./support/browser.js";
import { startFakeIdp } from "./support/fake-idp.js";
import type { FakeIdp } from "./support/fake-idp.js";
import { outboxLink as newestLink } from "./support/outbox.js";
import { startB2bStack } from "./support/servers.js";
import type { B2bStack } from "./support/servers.js";

let stack: B2bStack;
let fakeIdp: FakeIdp;
beforeAll(async () => {
  stack = await startB2bStack();
  fakeIdp = await startFakeIdp();
});
afterAll(async () => {
  await fakeIdp?.stop();
  await stack?.stop();
});

const PASSWORD = "correct horse battery";
const unique = (tag: string, domain: string) => `${tag}-${randomBytes(4).toString("hex")}@${domain}`;

// ── helpers ──

const outboxLink = (kind: "invitation" | "verification", to: string) => newestLink(stack.outboxDir, kind, to);

/** Starts at Acme Projects with a work email and follows the whole flow; signs in with `password` if the auth server asks. */
async function signInToApp(b: Browser, email: string, password?: string): Promise<Page> {
  const home = await b.get(stack.app);
  let page = await b.submit(home, { email });
  if (page.url.origin === stack.idp && page.url.pathname.endsWith("/sign-in") && password) page = await b.submit(page, { email, password });
  return page;
}

/** Loads `url` in a fresh browser and submits its first form (a form's CSRF cookie belongs to the browser that loaded it). */
async function fillIn(url: string, fields: Record<string, string>): Promise<Page> {
  const b = new Browser();
  return b.submit(await b.get(url), fields);
}

interface Probe {
  page: Page;
  verifier: string;
}
const probeRedirect = (u: URL) => u.href.startsWith(stack.probeRedirectUri);

/** Starts an authorization-code + PKCE flow as the organization's public probe client, using the browser's single sign-on session. */
async function authorizeProbe(b: Browser, org: "acme" | "globex", scope: string): Promise<Probe> {
  const verifier = randomBytes(32).toString("base64url");
  const authorize = new URL(`/t/${org}/oauth2/authorize`, stack.idp);
  authorize.search = new URLSearchParams({
    client_id: stack.probe[org],
    redirect_uri: stack.probeRedirectUri,
    response_type: "code",
    scope,
    state: randomBytes(16).toString("base64url"),
    nonce: randomBytes(16).toString("base64url"),
    code_challenge: createHash("sha256").update(verifier).digest("base64url"),
    code_challenge_method: "S256",
  }).toString();
  return { page: await b.get(authorize, { stopAt: probeRedirect }), verifier };
}

async function tokensFor(b: Browser, org: "acme" | "globex", scope = "openid profile email projects:read projects:write offline_access") {
  const { page, verifier } = await authorizeProbe(b, org, scope);
  expect(probeRedirect(page.url), `${page.url} ${textOf(page.text).slice(0, 200)}`).toBe(true);
  const res = await fetch(`${stack.idp}/t/${org}/oauth2/token`, {
    method: "POST",
    headers: { "content-type": "application/x-www-form-urlencoded" },
    body: new URLSearchParams({
      grant_type: "authorization_code",
      client_id: stack.probe[org],
      code: page.url.searchParams.get("code")!,
      redirect_uri: stack.probeRedirectUri,
      code_verifier: verifier,
    }),
  });
  expect(res.status).toBe(200);
  const body = (await res.json()) as { access_token: string; refresh_token?: string; scope: string };
  return { accessToken: body.access_token, refreshToken: body.refresh_token ?? "", scope: body.scope };
}

const api = (path: string, token?: string, init: { method?: string; body?: unknown } = {}) =>
  fetch(`${stack.app}${path}`, {
    method: init.method ?? "GET",
    headers: { ...(token ? { authorization: `Bearer ${token}` } : {}), ...(init.body ? { "content-type": "application/json" } : {}) },
    ...(init.body ? { body: JSON.stringify(init.body) } : {}),
  });
const projectNames = async (token: string, path = "/api/projects") =>
  ((await (await api(path, token)).json()) as { projects: Array<{ name: string }> }).projects.map((p) => p.name);

const userinfo = (org: string, token: string) => fetch(`${stack.idp}/t/${org}/oauth2/userinfo`, { headers: { authorization: `Bearer ${token}` } });

// Both admins stay signed in (one browser each) for the whole file.
const acmeAdmin = new Browser();
const globexAdmin = new Browser();

// ── the main journey: invite, accept, sign in, projects ──

describe("Acme: invitation, sign-in and the projects API", () => {
  const member = { email: unique("maya", "acme.example"), name: "Maya Member" };
  const memberBrowser = new Browser();
  let adminToken: string;
  let memberToken: string;

  it("signs the admin in from a work email, through the auth server's organization sign-in", async () => {
    const home = await acmeAdmin.get(stack.app);
    expect(home.text).toContain("Work email");
    const toAuth = await acmeAdmin.submit(home, { email: "admin@acme.example" });
    // The app found the organization (discovery), started the code flow at that organization's issuer, and the
    // auth server's organization page went straight to the password form because the app passed login_hint.
    expect(toAuth.chain.some((u) => u.origin === stack.idp && u.pathname === "/t/acme/oauth2/authorize")).toBe(true);
    const authorize = toAuth.chain.find((u) => u.pathname === "/t/acme/oauth2/authorize")!;
    expect(authorize.searchParams.get("code_challenge_method")).toBe("S256");
    expect(authorize.searchParams.get("state")).toBeTruthy();
    expect(authorize.searchParams.get("nonce")).toBeTruthy();
    expect(toAuth.url.origin).toBe(stack.idp);
    expect(toAuth.text).toContain('name="password"');

    const dashboard = await acmeAdmin.submit(toAuth, { email: "admin@acme.example", password: stack.adminPassword });
    expect(dashboard.url.href).toBe(`${stack.app}/t/acme`);
    expect(textOf(dashboard.text)).toContain("Signed in as admin@acme.example (admin)");
    expect(dashboard.text).toContain("New project");
    // The app's own cookies: httpOnly, SameSite=Lax, named per organization (no collision with the auth server's).
    const cookie = acmeAdmin.setCookies.find((c) => c.startsWith("pm.session.acme="))!;
    expect(cookie).toMatch(/HttpOnly/i);
    expect(cookie).toMatch(/SameSite=Lax/i);
  });

  it("lets an admin invite a member with a role, and lists the invitation", async () => {
    const page = await acmeAdmin.get(`${stack.idp}/t/acme/admin`);
    expect(page.status).toBe(200);
    const invited = await submitForm(acmeAdmin, page, "/admin/invitations", { email: member.email, role: "member" });
    expect(textOf(invited.text)).toContain("Invitation sent.");
    expect(textOf(invited.text)).toContain(member.email);
    expect(textOf(invited.text)).toContain("pending");
  });

  it("refuses the admin console to everyone else, and every admin change without CSRF", async () => {
    expect((await new Browser().get(`${stack.idp}/t/acme/admin`)).url.pathname).toBe("/t/acme/sign-in");
    const page = await acmeAdmin.get(`${stack.idp}/t/acme/admin`);
    const res = await acmeAdmin.request(`${stack.idp}/t/acme/admin/invitations`, { form: { email: unique("evil", "acme.example"), role: "admin" } });
    expect(res.status).toBe(403);
    expect(textOf((await acmeAdmin.get(`${stack.idp}/t/acme/admin`)).text)).not.toContain("evil-");
    expect(page.status).toBe(200);
  });

  it("does not let strangers create accounts in an invite-only organization", async () => {
    const b = new Browser();
    const form = await b.get(`${stack.idp}/t/acme/sign-up`);
    const res = await b.submit(form, { name: "Stranger", email: unique("stranger", "acme.example"), password: PASSWORD });
    expect(res.status).toBeGreaterThanOrEqual(400);
    expect(res.url.pathname).toBe("/t/acme/sign-up");
  });

  it("lets the invited person accept with a name and password, then sign in to the app as a member", async () => {
    const link = outboxLink("invitation", member.email);
    expect(link.startsWith(`${stack.idp}/t/acme/invitations/accept?token=`)).toBe(true);
    const accept = await memberBrowser.get(link);
    expect(accept.text).toContain("Accept invitation");
    const home = await memberBrowser.submit(accept, { name: member.name, password: PASSWORD });
    expect(textOf(home.text)).toContain(`Signed in as ${member.email}`);
    expect(home.text).not.toContain("Organization admin");

    // The auth server session already exists, so the app's sign-in completes without another password.
    const dashboard = await signInToApp(memberBrowser, member.email);
    expect(dashboard.url.href).toBe(`${stack.app}/t/acme`);
    expect(textOf(dashboard.text)).toContain(`Signed in as ${member.email} (member)`);
    expect(dashboard.text).not.toContain("New project");
    expect(textOf(dashboard.text)).toContain("Only admins can create or delete projects.");
  });

  it("shows the members page from the token and userinfo, not from the auth server's database", async () => {
    const page = await memberBrowser.get(`${stack.app}/t/acme/members`);
    expect(page.status).toBe(200);
    expect(textOf(page.text)).toContain("Maya Member");
    expect(textOf(page.text)).toContain("with the role member");
    expect(textOf(page.text)).toContain(member.email);
  });

  it("serves /api/projects only with a valid token: 401 without one", async () => {
    const none = await api("/api/projects");
    expect(none.status).toBe(401);
    expect(none.headers.get("www-authenticate")).toMatch(/^Bearer/);
    expect((await api("/api/projects", "not-a-token")).status).toBe(401);
  });

  it("lets an admin create and delete projects (201, 204) and refuses a member (403)", async () => {
    adminToken = (await tokensFor(acmeAdmin, "acme")).accessToken;
    memberToken = (await tokensFor(memberBrowser, "acme")).accessToken;

    const created = await api("/api/projects", adminToken, { method: "POST", body: { name: "Launch plan" } });
    expect(created.status).toBe(201);
    const { project } = (await created.json()) as { project: { id: string; name: string; createdBy: string } };
    expect(project.name).toBe("Launch plan");
    expect(project.createdBy).toBe("admin@acme.example");

    // Both can read.
    expect(await projectNames(adminToken)).toContain("Launch plan");
    expect(await projectNames(memberToken)).toContain("Launch plan");

    // The member holds the same scopes as the admin, so the admin role is what decides.
    const denied = await api("/api/projects", memberToken, { method: "POST", body: { name: "Sneaky" } });
    expect(denied.status).toBe(403);
    expect(((await denied.json()) as { error: string }).error).toBe("insufficient_role");
    expect((await api(`/api/projects/${project.id}`, memberToken, { method: "DELETE" })).status).toBe(403);
    expect(await projectNames(memberToken)).not.toContain("Sneaky");

    expect((await api("/api/projects", adminToken, { method: "POST", body: { name: "" } })).status).toBe(400);
    expect((await api(`/api/projects/${project.id}`, adminToken, { method: "DELETE" })).status).toBe(204);
    expect(await projectNames(adminToken)).not.toContain("Launch plan");
    expect((await api(`/api/projects/${project.id}`, adminToken, { method: "DELETE" })).status).toBe(404);
  });

  it("refuses a token without the projects:read scope", async () => {
    const t = await tokensFor(acmeAdmin, "acme", "openid email");
    const res = await api("/api/projects", t.accessToken);
    expect(res.status).toBe(403);
    expect(res.headers.get("www-authenticate")).toContain("insufficient_scope");
  });

  it("applies the same rules in the web pages: admins create and delete, members cannot, forms need CSRF", async () => {
    const dash = await acmeAdmin.get(`${stack.app}/t/acme`);
    const withProject = await submitForm(acmeAdmin, dash, "/t/acme/projects", { name: "Roadmap" });
    expect(textOf(withProject.text)).toContain("Roadmap");

    const noCsrf = await acmeAdmin.request(`${stack.app}/t/acme/projects`, { form: { name: "Forged" } });
    expect(noCsrf.status).toBe(403);
    const after = await acmeAdmin.get(`${stack.app}/t/acme`);
    expect(textOf(after.text)).not.toContain("Forged");

    // A member's cookie and a valid CSRF token still get a 403 on a write.
    const memberDash = await memberBrowser.get(`${stack.app}/t/acme`);
    const csrfField = /name="_csrf" value="([^"]+)"/.exec(memberDash.text)![1]!;
    const forged = await memberBrowser.request(`${stack.app}/t/acme/projects`, { form: { _csrf: csrfField, name: "Member write" } });
    expect(forged.status).toBe(403);

    const row = /action="(\/t\/acme\/projects\/[^"]+\/delete)"/.exec(after.text)![1]!;
    const deleted = await submitForm(acmeAdmin, after, row);
    expect(textOf(deleted.text)).not.toContain("Roadmap");
  });
});

// ── a verified domain routes and auto-joins ──

describe("Globex: verified-domain sign-up and auto-join", () => {
  const user = { email: unique("gina", "globex.example") };
  const b = new Browser();

  it("signs the Globex admin in", async () => {
    const dashboard = await signInToApp(globexAdmin, "admin@globex.example", stack.adminPassword);
    expect(dashboard.url.href).toBe(`${stack.app}/t/globex`);
    expect(textOf(dashboard.text)).toContain("Signed in as admin@globex.example (admin)");
  });

  it("refuses sign-up from outside the verified domain", async () => {
    const b2 = new Browser();
    const form = await b2.get(`${stack.idp}/t/globex/sign-up`);
    const res = await b2.submit(form, { name: "Outsider", email: unique("out", "elsewhere.example"), password: PASSWORD });
    expect(res.status).toBeGreaterThanOrEqual(400);
  });

  it("lets anyone at the domain sign up, confirm the email, and become a member automatically", async () => {
    const form = await b.get(`${stack.idp}/t/globex/sign-up`);
    const signedUp = await b.submit(form, { name: "Gina Globex", email: user.email, password: PASSWORD });
    expect(signedUp.status).toBeLessThan(400);

    const confirm = await b.get(outboxLink("verification", user.email));
    expect(confirm.text).toContain("Confirm my email address"); // a GET only shows a button
    const done = await b.submit(confirm);
    expect(textOf(done.text)).toContain("Email confirmed");

    const dashboard = await signInToApp(b, user.email, PASSWORD);
    expect(dashboard.url.href).toBe(`${stack.app}/t/globex`);
    expect(textOf(dashboard.text)).toContain(`Signed in as ${user.email} (member)`);
  });

  it("gives an unconfirmed sign-up no session and no way in until the email is confirmed, then membership", async () => {
    const email = unique("una", "globex.example");
    const ub = new Browser();
    const signedUp = await ub.submit(await ub.get(`${stack.idp}/t/globex/sign-up`), { name: "Una Unconfirmed", email, password: PASSWORD });
    expect(textOf(signedUp.text)).toContain("Check your email");
    expect(ub.cookie("localhost", "idp.session")).toBeUndefined();

    const refused = await signInToApp(ub, email, PASSWORD);
    expect(refused.status).toBe(403);
    expect(refused.url.origin).toBe(stack.idp);
    expect(ub.cookie("localhost", "idp.session")).toBeUndefined();

    const confirm = await ub.get(outboxLink("verification", email));
    expect(textOf((await ub.submit(confirm)).text)).toContain("Email confirmed");
    expect(textOf((await signInToApp(ub, email, PASSWORD)).text)).toContain(`Signed in as ${email} (member)`);
  });

  it("where sign-up is open, an unconfirmed account signs in but the app shows it nothing until the email is confirmed", async () => {
    const policy = async (signUpPolicy: string) => {
      const page = await globexAdmin.get(`${stack.idp}/t/globex/admin/sso`);
      expect(textOf((await submitForm(globexAdmin, page, "/admin/settings", { signUpPolicy, autoJoin: "1", autoJoinRole: "member" })).text)).toContain("Saved.");
    };
    await policy("open");
    const email = unique("oona", "globex.example");
    const ub = new Browser();
    expect((await ub.submit(await ub.get(`${stack.idp}/t/globex/sign-up`), { name: "Oona Open", email, password: PASSWORD })).status).toBeLessThan(400); // signed in already

    const dash = await signInToApp(ub, email);
    expect([dash.url.href, dash.status]).toEqual([`${stack.app}/t/globex`, 403]);
    expect(textOf(dash.text)).toContain("Confirm your email address");
    expect(textOf(dash.text)).not.toContain("Projects for");
    expect((await ub.get(`${stack.app}/t/globex/members`)).status).toBe(403);
    // A valid token: signature, issuer, audience and scope are all fine. The API still refuses it.
    const token = (await tokensFor(ub, "globex")).accessToken;
    const res = await api("/api/projects", token);
    expect([res.status, ((await res.json()) as { error: string }).error]).toEqual([403, "insufficient_role"]);
    expect((await api("/api/projects", token, { method: "POST", body: { name: "Nope" } })).status).toBe(403);

    // Confirming keeps this browser signed in and joins the organization. It ends the refresh tokens from before the
    // address was proven, and with them their access tokens (jwt.checkRevocation, on by default). A new one needs no new sign-in.
    expect(textOf((await ub.submit(await ub.get(outboxLink("verification", email)))).text)).toContain("Email confirmed");
    expect((await api("/api/projects", token)).status).toBe(401);
    expect((await api("/api/projects", (await tokensFor(ub, "globex")).accessToken)).status).toBe(200);
    expect(textOf((await ub.get(`${stack.app}/t/globex`)).text)).toContain(`Signed in as ${email} (member)`);
    await policy("domain");
  });

  it("tells an unknown domain to ask an admin, at the app and at the auth server", async () => {
    const res = await fillIn(stack.app, { email: unique("nobody", "unknown.example") });
    expect(textOf(res.text)).toContain("We could not find your organization");

    const askAdmin = await fillIn(`${stack.idp}/t/acme/sign-in`, { email: unique("nobody", "unknown.example") });
    expect(textOf(askAdmin.text)).toContain("Ask your admin");
  });

  it("sends an address of the other organization to that organization", async () => {
    const res = await fillIn(`${stack.idp}/t/acme/sign-in`, { email: "someone@globex.example" });
    expect(textOf(res.text)).toContain("belongs to Globex");
  });
});

// ── domains from the admin console ──

describe("Acme: adding and verifying a domain", () => {
  const domain = "acme-labs.example";

  it("shows the TXT record, verifies only once it is published, and then routes the domain", async () => {
    // Not yet an organization's domain.
    const stranger = unique("lee", domain);
    const unknown = await fillIn(stack.app, { email: stranger });
    expect(textOf(unknown.text)).toContain("We could not find your organization");

    const page = await acmeAdmin.get(`${stack.idp}/t/acme/admin/domains`);
    const added = await submitForm(acmeAdmin, page, "/admin/domains", { domain });
    expect(textOf(added.text)).toContain("Domain added");
    const [name, value] = [...added.text.matchAll(/<code>([^<]*)<\/code>/g)].map((m) => m[1]!);
    expect(name).toContain(domain);
    expect(value).toBeTruthy();

    const early = await submitForm(acmeAdmin, added, "/verify");
    expect(textOf(early.text)).toContain("TXT record was not found yet");

    writeFileSync(stack.dnsFile, JSON.stringify({ [name!]: [value!] }));
    const verified = await submitForm(acmeAdmin, early, "/verify");
    expect(textOf(verified.text)).toContain("Domain verified.");

    // Discovery now finds the organization, and the app sends the browser to Acme's password form.
    const routed = await fillIn(stack.app, { email: stranger });
    expect(routed.chain.some((u) => u.pathname === "/t/acme/oauth2/authorize")).toBe(true);
    expect(routed.url.pathname).toBe("/t/acme/sign-in");
    expect(routed.text).toContain('name="password"');
  });
});

// ── invited guests at other domains: "enter your organization's ID" ──

describe("Acme Projects: an invited guest outside the verified domains", () => {
  const guest = unique("gus", "outside.example");

  it("reaches the organization through its ID, then signs in with the password", async () => {
    const admin = await acmeAdmin.get(`${stack.idp}/t/acme/admin`);
    await submitForm(acmeAdmin, admin, "/admin/invitations", { email: guest, role: "member" });
    const ab = new Browser();
    const accept = await ab.get(outboxLink("invitation", guest));
    expect(textOf((await ab.submit(accept, { name: "Gus Guest", password: PASSWORD })).text)).toContain(`Signed in as ${guest}`);

    // A fresh browser: home, the work email (discovery only knows verified domains), then the organization ID.
    const b = new Browser();
    const home = await b.get(stack.app);
    const notFound = await b.submit(home, { email: guest });
    expect(textOf(notFound.text)).toContain("We could not find your organization");
    expect(textOf(notFound.text)).toContain("enter your organization's ID");
    expect(notFound.text).not.toMatch(/globex|<option|\/t\/acme/i); // the organizations are never listed

    const ask = await submitForm(b, notFound, "/sign-in/org", { org: " Acme " }); // trimmed and lowercased
    expect(ask.chain.some((u) => u.origin === stack.app && u.pathname === "/t/acme/auth/start" && u.searchParams.get("login_hint") === guest)).toBe(true);
    expect(ask.chain.some((u) => u.pathname === "/t/acme/oauth2/authorize")).toBe(true);
    // The auth server's own guest fallback: this address has no verified domain, so it offers the password sign-in.
    expect(ask.url.origin).toBe(stack.idp);
    const link = /href="(\/t\/acme\/sign-in\/password\?[^"]+)"/.exec(ask.text)![1]!.replace(/&amp;/g, "&");
    const form = await b.get(new URL(link, stack.idp));
    const dashboard = await b.submit(form, { email: guest, password: PASSWORD });
    expect(dashboard.url.href).toBe(`${stack.app}/t/acme`);
    expect(textOf(dashboard.text)).toContain(`Signed in as ${guest} (member)`);
  });

  it("reaches the organization through its ID when the address belongs to another organization's verified domain", async () => {
    const guestEmail = unique("gwen", "globex.example"); // Globex's domain, but Acme's invitation
    const admin = await acmeAdmin.get(`${stack.idp}/t/acme/admin`);
    await submitForm(acmeAdmin, admin, "/admin/invitations", { email: guestEmail, role: "member" });
    const ab = new Browser();
    const accept = await ab.get(outboxLink("invitation", guestEmail));
    expect(textOf((await ab.submit(accept, { name: "Gwen Guest", password: PASSWORD })).text)).toContain(`Signed in as ${guestEmail}`);

    const b = new Browser();
    const notFound = await b.submit(await b.get(stack.app), { email: guestEmail });
    // Discovery finds Globex for this domain, so the app starts there; the guest names Acme instead.
    expect(notFound.chain.some((u) => u.pathname.startsWith("/t/globex/"))).toBe(true);
    const home = await b.get(stack.app);
    const wrong = await submitForm(b, home, "/sign-in/org", { org: "acme", login_hint: guestEmail });
    expect(wrong.url.origin).toBe(stack.idp);
    expect(textOf(wrong.text)).toContain("belongs to Globex");
    // The other organization's link must not carry Acme's authorization request; the guest link must.
    const links = [...wrong.text.matchAll(/href="([^"]+)"/g)].map((m) => m[1]!.replace(/&amp;/g, "&"));
    expect(links.find((l) => l.startsWith("/t/globex/sign-in"))).not.toContain("returnTo");
    const guestLink = links.find((l) => l.startsWith("/t/acme/sign-in/password"))!;
    expect(new URL(guestLink, stack.idp).searchParams.get("returnTo")).toContain("/t/acme/oauth2/authorize");

    const form = await b.get(new URL(guestLink, stack.idp));
    const dashboard = await b.submit(form, { email: guestEmail, password: PASSWORD });
    expect(dashboard.chain.some((u) => u.pathname === "/t/acme/oauth2/authorize")).toBe(true); // the authorization flow resumed
    expect(dashboard.url.href).toBe(`${stack.app}/t/acme`);
    expect(textOf(dashboard.text)).toContain(`Signed in as ${guestEmail} (member)`);
  });

  it("refuses a passwordless invitation POST where single sign-on is not enforced, without using the invitation", async () => {
    const email = unique("pwless", "acme.example");
    const admin = await acmeAdmin.get(`${stack.idp}/t/acme/admin`);
    await submitForm(acmeAdmin, admin, "/admin/invitations", { email, role: "member" });
    const b = new Browser();
    const accept = await b.get(outboxLink("invitation", email));
    for (const extra of [{}, { sso: "1" }] as Array<Record<string, string>>) {
      const res = await b.request(new URL("/t/acme/invitations/accept", stack.idp), { form: { ...hiddenFields(accept.text), name: "Pw Less", ...extra } });
      expect(res.status).toBe(400);
      expect(textOf(res.text)).toContain("Choose a password");
      expect(b.cookie("localhost", "idp.session")).toBeUndefined();
    }
    // The invitation is still unused: the real form works.
    expect(textOf((await b.submit(accept, { name: "Pw Less", password: PASSWORD })).text)).toContain(`Signed in as ${email}`);
  });

  it("answers an unknown organization ID with one neutral error and no redirect", async () => {
    const b = new Browser();
    const home = await b.get(stack.app);
    const res = await b.request(new URL("/sign-in/org", stack.app), { form: { ...hiddenFields(home.text), org: "initech" } });
    expect(res.chain).toHaveLength(1);
    expect(res.status).toBe(404);
    expect(textOf(res.text)).toContain("No organization with that ID uses Acme Projects.");
    const odd = await b.request(new URL("/sign-in/org", stack.app), { form: { ...hiddenFields(home.text), org: "../admin?x" } });
    expect(odd.chain).toHaveLength(1);
    expect(textOf(odd.text)).toContain("No organization with that ID");
  });

  it("refuses the organization ID form without a CSRF token", async () => {
    const res = await new Browser().request(`${stack.app}/sign-in/org`, { form: { org: "acme" } });
    expect(res.status).toBe(403);
    expect(res.chain).toHaveLength(1);
  });
});

// ── re-authentication for admin changes ──

/** Runs SQL on the auth server's database (WAL, so a busy timeout rather than a lock error). */
function authSql(sql: string, ...params: Array<string | number>): void {
  const db = new DatabaseSync(stack.authDb);
  try {
    db.exec("PRAGMA busy_timeout = 5000");
    db.prepare(sql).run(...params);
  } finally {
    db.close();
  }
}
/** Makes every session of `email` look `minutes` old, as if the admin had signed in that long ago. */
const ageSessions = (email: string, minutes: number) =>
  authSql(`UPDATE authloom_sessions SET created_at = created_at - ? WHERE user_id IN (SELECT id FROM authloom_users WHERE email = ?)`, minutes * 60_000, email);

/** Invites `email` as an Acme admin, accepts with a password, and returns that admin's browser (signed in at the auth server). */
async function newAcmeAdmin(email: string): Promise<Browser> {
  const page = await acmeAdmin.get(`${stack.idp}/t/acme/admin`);
  await submitForm(acmeAdmin, page, "/admin/invitations", { email, role: "admin" });
  const b = new Browser();
  const accept = await b.get(outboxLink("invitation", email));
  const home = await b.submit(accept, { name: "Stale Admin", password: PASSWORD });
  expect(textOf(home.text)).toContain("Organization admin");
  return b;
}

/** An admin POST from a stale session: refused with a way to re-authenticate, and nothing is changed. */
async function staleAdminPost(b: Browser, domain: string): Promise<{ link: string }> {
  const page = await b.get(`${stack.idp}/t/acme/admin/domains`); // reading is allowed; changing needs a recent sign-in
  expect(page.status).toBe(200);
  const refused = await submitForm(b, page, "/admin/domains", { domain });
  expect(refused.status).toBe(403);
  expect(textOf(refused.text)).toContain("Your change was not saved");
  expect(refused.text).not.toContain('name="password"'); // not a password form: this admin may have none
  expect(textOf((await acmeAdmin.get(`${stack.idp}/t/acme/admin/domains`)).text)).not.toContain(domain);
  const link = /href="(\/t\/acme\/sign-in\?[^"]+)"/.exec(refused.text)![1]!.replace(/&amp;/g, "&");
  expect(new URL(link, stack.idp).searchParams.get("returnTo")).toBe("/t/acme/admin");
  return { link };
}

describe("Acme: an admin session older than ten minutes must sign in again to change settings", () => {
  it("sends a password admin through the work-email step, and the new session counts as recent", async () => {
    const email = unique("pw-admin", "acme.example");
    const b = await newAcmeAdmin(email);
    ageSessions(email, 20);
    const domain = `${randomBytes(3).toString("hex")}-stale.example`;
    const { link } = await staleAdminPost(b, domain);

    const form = await b.get(new URL(link, stack.idp)); // login_hint: straight to the password form, email prefilled
    expect(form.text).toContain('name="password"');
    expect(form.text).toContain(email);
    const back = await b.submit(form, { email, password: PASSWORD });
    expect(back.url.pathname).toBe("/t/acme/admin");
    const domains = await b.get(`${stack.idp}/t/acme/admin/domains`);
    const added = await submitForm(b, domains, "/admin/domains", { domain });
    expect(textOf(added.text)).toContain("Domain added");
  });
});

// ── isolation ──

describe("two organizations, one app and one auth server", () => {
  it("keeps tokens and projects apart", async () => {
    const acme = (await tokensFor(acmeAdmin, "acme")).accessToken;
    const globex = (await tokensFor(globexAdmin, "globex")).accessToken;

    const secret = await api("/api/projects", acme, { method: "POST", body: { name: "Acme secret" } });
    expect(secret.status).toBe(201);
    const { project } = (await secret.json()) as { project: { id: string } };
    expect(await projectNames(acme)).toContain("Acme secret");
    expect(await projectNames(globex)).not.toContain("Acme secret");
    expect(((await (await api("/api/projects", globex)).json()) as { tenant: string }).tenant).toBe("globex");

    // A token is only good for its own organization's API.
    expect((await api("/api/orgs/acme/projects", acme)).status).toBe(200);
    expect((await api("/api/orgs/globex/projects", acme)).status).toBe(401);
    expect((await api("/api/orgs/acme/projects", globex)).status).toBe(401);
    expect((await api("/api/orgs/globex/projects", acme, { method: "POST", body: { name: "Cross write" } })).status).toBe(401);
    expect(await projectNames(globex)).not.toContain("Cross write");
    expect((await api("/api/orgs/nope/projects", acme)).status).toBe(404);

    // Even an admin of another organization cannot delete it: the id does not exist there.
    expect((await api(`/api/projects/${project.id}`, globex, { method: "DELETE" })).status).toBe(404);
    expect(await projectNames(acme)).toContain("Acme secret");

    // And the auth server's userinfo is per organization too.
    expect((await userinfo("globex", acme)).status).toBe(401);
    expect((await userinfo("acme", globex)).status).toBe(401);
  });

  it("shows a Globex member nothing of Acme's, in the web app", async () => {
    // A second Globex browser: the auth server has one session cookie, and a session of another organization presented to
    // Acme is cleared, so the checks below must not use the admin's own browser.
    const globexAdmin = new Browser();
    await signInToApp(globexAdmin, "admin@globex.example", stack.adminPassword);
    const page = await globexAdmin.get(`${stack.app}/t/acme`);
    expect(page.url.origin).toBe(stack.idp);
    expect(page.url.pathname).toBe("/t/acme/sign-in");
    expect(textOf(page.text)).not.toContain("Acme secret");
    const members = await globexAdmin.get(`${stack.app}/t/acme/members`, { stopAt: (u) => u.origin === stack.idp });
    expect(members.status).toBe(303);
    expect(members.url.pathname).toBe("/t/acme/oauth2/authorize");

    // The Globex admin's own organization still works.
    const own = await globexAdmin.get(`${stack.app}/t/globex`);
    expect(own.url.href).toBe(`${stack.app}/t/globex`);
    expect(textOf(own.text)).not.toContain("Acme secret");
  });

  it("refuses an admin console that belongs to another organization", async () => {
    const res = await new Browser().get(`${stack.idp}/t/globex/admin`);
    expect(res.url.pathname).toBe("/t/globex/sign-in");
    // An Acme admin's session does not carry over to Globex (a second browser, for the same reason as above).
    const acme = new Browser();
    await signInToApp(acme, "admin@acme.example", stack.adminPassword);
    expect((await acme.get(`${stack.idp}/t/globex/admin`)).url.pathname).toBe("/t/globex/sign-in");
  });
});

// ── single sign-on and SCIM ──

/** Adds the fake enterprise IdP as an SSO connection of `org` through the admin console, and enables it. */
async function connectSso(b: Browser, org: string): Promise<{ connectionId: string; page: Page }> {
  const page = await b.get(`${stack.idp}/t/${org}/admin/sso`);
  let done = await submitForm(b, page, "/admin/sso", {
    name: "Fake IdP",
    issuer: fakeIdp.issuer,
    clientId: fakeIdp.clientId,
    clientSecret: fakeIdp.clientSecret,
    authMethod: "client_secret_basic",
  });
  expect(textOf(done.text), done.text).toContain("Connection added.");
  const connectionId = /Redirect URI: <code>[^<]*\/sso\/([^/]+)\/callback<\/code>/.exec(done.text)![1]!;
  if (/\/enable"/.test(done.text)) done = await submitForm(b, done, "/enable");
  expect(textOf(done.text)).toContain("enabled");
  return { connectionId, page: done };
}

describe("Acme: SSO and SCIM provisioning", () => {
  const scimUser = { email: unique("sam", "acme.example"), name: "Sam Scim" };
  const b = new Browser();
  let scimKey: string;
  let scimId: string;
  const scim = (path: string, init: { method?: string; body?: unknown; key?: string } = {}) =>
    fetch(`${stack.idp}/t/acme/scim/v2${path}`, {
      method: init.method ?? "GET",
      headers: { authorization: `Bearer ${init.key ?? scimKey}`, ...(init.body ? { "content-type": "application/scim+json" } : {}) },
      ...(init.body ? { body: JSON.stringify(init.body) } : {}),
    });

  it("creates a SCIM key that is shown once", async () => {
    const page = await acmeAdmin.get(`${stack.idp}/t/acme/admin/scim`);
    expect(textOf(page.text)).toContain(`${stack.idp}/t/acme/scim/v2`);
    const created = await submitForm(acmeAdmin, page, "/admin/scim", { name: "e2e-scim" });
    scimKey = /<code id="scim-key">([^<]+)<\/code>/.exec(created.text)![1]!;
    expect(scimKey).toMatch(/^alk_/);
    expect(textOf(created.text)).toContain("shown once");
    // Gone on the next view: only a prefix is listed.
    const again = await acmeAdmin.get(`${stack.idp}/t/acme/admin/scim`);
    expect(again.text).not.toContain(scimKey);
    expect(textOf(again.text)).toContain("e2e-scim");
  });

  it("accepts that key only for its own organization", async () => {
    expect((await scim("/Users")).status).toBe(200);
    expect((await scim("/Users", { key: "alk_nope_nothing" })).status).toBe(401);
    const other = await fetch(`${stack.idp}/t/globex/scim/v2/Users`, { headers: { authorization: `Bearer ${scimKey}` } });
    expect(other.status).toBe(401);
  });

  it("provisions a user through SCIM", async () => {
    const res = await scim("/Users", {
      method: "POST",
      body: {
        schemas: ["urn:ietf:params:scim:schemas:core:2.0:User"],
        userName: scimUser.email,
        name: { formatted: scimUser.name },
        emails: [{ value: scimUser.email, primary: true }],
        active: true,
      },
    });
    expect(res.status, await res.clone().text()).toBe(201);
    const body = (await res.json()) as { id: string; active: boolean };
    scimId = body.id;
    expect(body.active).toBe(true);
    // SCIM gives the account, a SCIM group gives the role (a group is an RBAC role): without one the user is not a member.
    const groups = (await (await scim(`/Groups?filter=${encodeURIComponent('displayName eq "member"')}`)).json()) as { Resources: Array<{ id: string }> };
    const grant = await scim(`/Groups/${groups.Resources[0]!.id}`, {
      method: "PATCH",
      body: { schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "add", path: "members", value: [{ value: scimId }] }] },
    });
    expect(grant.status, await grant.clone().text()).toBeLessThan(300);
    // Not a member of the other organization.
    const inGlobex = await fetch(`${stack.idp}/t/globex/scim/v2/Users/${scimId}`, { headers: { authorization: `Bearer ${scimKey}` } });
    expect(inGlobex.status).toBe(401);
  });

  it("signs the provisioned user in through the organization's SSO, and in the app", async () => {
    await connectSso(acmeAdmin, "acme");
    fakeIdp.signInAs({ email: scimUser.email, name: scimUser.name });
    const dashboard = await signInToApp(b, scimUser.email);
    // Discovery sent the work email to the SSO connection, not to a password form.
    expect(dashboard.chain.some((u) => /^\/t\/acme\/sso\/[^/]+$/.test(u.pathname))).toBe(true);
    expect(dashboard.chain.some((u) => u.href.startsWith(fakeIdp.issuer))).toBe(true);
    expect(dashboard.url.href).toBe(`${stack.app}/t/acme`);
    expect(textOf(dashboard.text)).toContain(`Signed in as ${scimUser.email}`);
    expect(fakeIdp.redirects.some((u) => u.startsWith(`${stack.idp}/t/acme/sso/`))).toBe(true);
  });

  let refreshToken: string;
  let accessToken: string;
  it("deactivation in SCIM stops refresh, userinfo, the API, sessions and new sign-ins", async () => {
    const t = await tokensFor(b, "acme");
    refreshToken = t.refreshToken;
    accessToken = t.accessToken;
    expect(refreshToken).toBeTruthy();
    expect((await api("/api/projects", accessToken)).status).toBe(200);
    expect((await userinfo("acme", accessToken)).status).toBe(200);
    const refresh = (token: string) =>
      fetch(`${stack.idp}/t/acme/oauth2/token`, {
        method: "POST",
        headers: { "content-type": "application/x-www-form-urlencoded" },
        body: new URLSearchParams({ grant_type: "refresh_token", client_id: stack.probe.acme, refresh_token: token }),
      });
    // A refresh works while the user is active (and rotates the token).
    const first = await refresh(refreshToken);
    expect(first.status).toBe(200);
    refreshToken = ((await first.json()) as { refresh_token: string }).refresh_token;

    const off = await scim(`/Users/${scimId}`, {
      method: "PATCH",
      body: { schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "replace", path: "active", value: false }] },
    });
    expect(off.status, await off.clone().text()).toBe(200);
    expect(((await off.json()) as { active: boolean }).active).toBe(false);

    const refused = await refresh(refreshToken);
    expect(refused.status).toBe(400);
    expect(((await refused.json()) as { error: string }).error).toBe("invalid_grant");
    // The access token is still a valid JWT for minutes; the app and userinfo ask the auth server, which says no.
    expect((await userinfo("acme", accessToken)).status).toBe(401);
    expect((await api("/api/projects", accessToken)).status).toBe(401);
    // The web session at the app ends with it, and so does the one at the auth server.
    const dash = await b.get(`${stack.app}/t/acme`, { stopAt: (u) => u.origin === stack.idp });
    expect(dash.status).toBe(401);
    expect(textOf(dash.text)).toContain("Your access has ended");
    const { page } = await authorizeProbe(b, "acme", "openid");
    expect(probeRedirect(page.url)).toBe(false);
    expect(page.url.origin).toBe(stack.idp);
    expect(page.url.pathname).toBe("/t/acme/sign-in");
    // Signing in again, through the IdP, is refused too.
    const again = await signInToApp(new Browser(), scimUser.email);
    expect(again.url.href).not.toBe(`${stack.app}/t/acme`);
    expect(again.status).toBeGreaterThanOrEqual(400);
  });

  it("reactivation lets the user in again, and revoking the SCIM key stops the provisioning", async () => {
    const on = await scim(`/Users/${scimId}`, {
      method: "PATCH",
      body: { schemas: ["urn:ietf:params:scim:api:messages:2.0:PatchOp"], Operations: [{ op: "replace", path: "active", value: true }] },
    });
    expect(on.status).toBe(200);
    const dashboard = await signInToApp(new Browser(), scimUser.email);
    expect(dashboard.url.href).toBe(`${stack.app}/t/acme`);

    const page = await acmeAdmin.get(`${stack.idp}/t/acme/admin/scim`);
    const revoked = await submitForm(acmeAdmin, page, "/revoke");
    expect(textOf(revoked.text)).toContain("revoked");
    expect((await scim("/Users")).status).toBe(401);
  });
});

describe("Acme: an admin with no password re-authenticates through SSO", () => {
  it("is routed to the identity provider, returns to the console, and can then make the change", async () => {
    const email = unique("sso-admin", "acme.example");
    const b = await newAcmeAdmin(email);
    // An SSO-only or SCIM-provisioned admin has no password: a password form could never succeed for them.
    authSql(`UPDATE authloom_users SET password_hash = NULL WHERE email = ?`, email);
    ageSessions(email, 20);
    const domain = `${randomBytes(3).toString("hex")}-sso-stale.example`;
    const { link } = await staleAdminPost(b, domain);

    fakeIdp.signInAs({ email, name: "Stale Admin" });
    const back = await b.get(new URL(link, stack.idp));
    expect(back.chain.some((u) => /^\/t\/acme\/sso\/[^/]+$/.test(u.pathname))).toBe(true);
    expect(back.chain.some((u) => u.href.startsWith(fakeIdp.issuer))).toBe(true);
    expect(back.url.pathname).toBe("/t/acme/admin");
    const domains = await b.get(`${stack.idp}/t/acme/admin/domains`);
    const added = await submitForm(b, domains, "/admin/domains", { domain });
    expect(textOf(added.text)).toContain("Domain added");
  });
});

describe("Globex: SSO required", () => {
  const b = new Browser();
  const newcomer = { email: unique("jit", "globex.example"), name: "Jit Newcomer" };

  it("enforces single sign-on for the organization's verified domains", async () => {
    await connectSso(globexAdmin, "globex");
    const page = await globexAdmin.get(`${stack.idp}/t/globex/admin/sso`);
    const saved = await submitForm(globexAdmin, page, "/admin/settings", { signUpPolicy: "domain", autoJoin: "1", autoJoinRole: "member", enforceSso: "1" });
    // From now on only single sign-on counts, for the admin who switched it on too: their password session is over.
    expect(saved.url.pathname).toBe("/t/globex/sign-in");
    fakeIdp.signInAs({ email: "admin@globex.example", name: "Globex Admin" });
    const back = await submitForm(globexAdmin, saved, "/sign-in/email", { email: "admin@globex.example" });
    expect(back.chain.some((u) => u.href.startsWith(fakeIdp.issuer))).toBe(true);
    expect(back.url.pathname).toBe("/t/globex/admin");
    expect((await globexAdmin.get(`${stack.idp}/t/globex/admin/sso`)).text).toMatch(/name="enforceSso"[^>]*checked/);
  });

  it("refuses a password for an address under enforcement", async () => {
    const res = await fillIn(`${stack.idp}/t/globex/sign-in/password?email=admin%40globex.example`, { email: "admin@globex.example", password: stack.adminPassword });
    expect(res.status).toBe(403);
    expect(textOf(res.text)).toContain("requires single sign-on");
    expect(res.text).toContain("/t/globex/sso/");
    // Nor can anyone sign up with a password.
    const up = await fillIn(`${stack.idp}/t/globex/sign-up`, { name: "Pw", email: unique("pw", "globex.example"), password: PASSWORD });
    expect(up.status).toBeGreaterThanOrEqual(400);
  });

  it("lets an invitee accept without a password under enforced SSO: roles granted, then sign-in at the IdP", async () => {
    const email = unique("invited", "globex.example");
    const page = await globexAdmin.get(`${stack.idp}/t/globex/admin`);
    await submitForm(globexAdmin, page, "/admin/invitations", { email, role: "admin" });
    const ib = new Browser();
    const accept = await ib.get(outboxLink("invitation", email));
    // A password is refused up front (before the invitation is used); the page offers the passwordless path.
    const refused = await ib.submit(accept, { name: "Ivy Invited", password: PASSWORD });
    expect(refused.status).toBe(403);
    expect(textOf(refused.text)).toContain("Accept and continue with single sign-on");
    expect(refused.text).not.toContain('name="password"');

    fakeIdp.signInAs({ email, name: "Ivy Invited" });
    const done = await ib.submit(refused);
    expect(done.chain.some((u) => /^\/t\/globex\/sso\/[^/]+$/.test(u.pathname))).toBe(true);
    expect(done.chain.some((u) => u.href.startsWith(fakeIdp.issuer))).toBe(true);
    expect(textOf(done.text)).toContain(`Signed in as ${email}`);
    expect(done.text).toContain("Organization admin"); // the invitation's role was granted

    const invitations = await globexAdmin.get(`${stack.idp}/t/globex/admin`);
    expect(textOf(invitations.text)).toMatch(new RegExp(`${email}\\s*admin\\s*accepted`));
    const dashboard = await signInToApp(ib, email);
    expect(dashboard.url.href).toBe(`${stack.app}/t/globex`);
    expect(textOf(dashboard.text)).toMatch(new RegExp(`Signed in as ${email} \\(admin(, member)?\\)`)); // Globex auto-join adds member
    expect(dashboard.text).toContain("New project"); // admin: may create
    // The link is single use.
    const again = await fillIn(outboxLink("invitation", email), { name: "Ivy", password: PASSWORD });
    expect(again.status).toBeGreaterThanOrEqual(400);
  });

  it("sends a hand-made passwordless invitation POST to SSO, whatever the form said, and never signs it in", async () => {
    const email = unique("forged", "globex.example");
    const page = await globexAdmin.get(`${stack.idp}/t/globex/admin`);
    await submitForm(globexAdmin, page, "/admin/invitations", { email, role: "member" });
    const b = new Browser();
    const accept = await b.get(outboxLink("invitation", email));
    // Neither a password nor the "sso" field: the server decides from the organization's policy.
    const res = await b.request(new URL("/t/globex/invitations/accept", stack.idp), {
      form: { ...hiddenFields(accept.text), name: "Forged" },
      stopAt: (u) => /^\/t\/globex\/sso\/[^/]+$/.test(u.pathname),
    });
    expect(res.status).toBe(303);
    expect(res.url.pathname).toMatch(/^\/t\/globex\/sso\//);
    expect(b.cookie("localhost", "idp.session")).toBeUndefined();
    expect(textOf((await b.get(`${stack.idp}/t/globex/`)).text)).not.toContain("Signed in as");
    // The invitation was used (roles granted), and the account is only reachable through the IdP.
    expect(textOf((await globexAdmin.get(`${stack.idp}/t/globex/admin`)).text)).toMatch(new RegExp(`${email}\\s*member\\s*accepted`));
  });

  it("signs a new person in just in time through the enterprise IdP, and into the app", async () => {
    fakeIdp.signInAs(newcomer);
    const dashboard = await signInToApp(b, newcomer.email);
    expect(dashboard.chain.some((u) => /^\/t\/globex\/sso\/[^/]+$/.test(u.pathname))).toBe(true);
    expect(dashboard.url.href).toBe(`${stack.app}/t/globex`);
    expect(textOf(dashboard.text)).toContain(`Signed in as ${newcomer.email} (member)`);
    expect(fakeIdp.redirects.some((u) => u.startsWith(`${stack.idp}/t/globex/sso/`))).toBe(true);
  });

  it("does not let the IdP vouch for an address outside the organization's domains", async () => {
    // The work-email step never routes such an address to this connection, and the callback refuses what it did not expect.
    fakeIdp.signInAs({ email: unique("mallory", "elsewhere.example") });
    const connectionPath = fakeIdp.redirects.find((u) => u.startsWith(`${stack.idp}/t/globex/sso/`))!.replace(stack.idp, "");
    const start = connectionPath.replace(/\/callback$/, "");
    const res = await new Browser().get(`${stack.idp}${start}`);
    expect(res.url.origin).toBe(stack.idp);
    expect(res.url.pathname).not.toBe("/t/globex");
    expect(textOf(res.text)).not.toContain("Welcome");
    expect(res.status).toBeGreaterThanOrEqual(400);
  });

  it("lets Acme's password sign-in carry on (enforcement is per organization)", async () => {
    // Acme has a connection but does not enforce it: a password still works for its admin, who is routed to the form.
    const res = await fillIn(`${stack.idp}/t/acme/sign-in/password?email=admin%40acme.example`, { email: "admin@acme.example", password: stack.adminPassword });
    expect(res.status).toBeLessThan(400);
  });
});
