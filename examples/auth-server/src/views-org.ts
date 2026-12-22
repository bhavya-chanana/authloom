/** Pages for organizations (tenants under /t/<id>): the work-email sign-in step, invitations, email confirmation and the admin console. */
import type { PublicApiKey, PublicInvitation, PublicSsoConnection, PublicUser, TenantDomain, TenantSettings } from "authloom";
import { errorBox, esc, hidden, layout } from "./views.js";

interface Base {
  company: string;
  /** "/t/<id>" */
  base: string;
}
interface Form extends Base {
  csrf: string;
  error?: string;
  notice?: string;
}

const day = (d: Date | null | undefined): string => (d ? d.toISOString().slice(0, 10) : "-");
const noticeBox = (notice?: string): string => (notice ? `<p class="notice" role="status">${esc(notice)}</p>` : "");
const query = (params: Record<string, string | null | undefined>): string => {
  const q = new URLSearchParams();
  for (const [k, v] of Object.entries(params)) if (v) q.set(k, v);
  const s = q.toString();
  return s ? `?${s}` : "";
};

// ── sign-in ──

/** Step 1: the work email. The server looks the domain up (authloom's discovery) and routes: password, SSO, or "ask your admin". */
export function orgSignInPage(c: Form & { returnTo: string | null; email?: string }): string {
  return layout(c.company, "Sign in", `${errorBox(c.error)}
<form method="post" action="${c.base}/sign-in/email">
  ${hidden("_csrf", c.csrf)}${hidden("returnTo", c.returnTo)}
  <label for="email">Work email</label>
  <input id="email" name="email" type="email" autocomplete="username" required autofocus value="${esc(c.email ?? "")}">
  <button type="submit">Continue</button>
</form>
<p class="muted">New here? <a href="${c.base}/sign-up${esc(query({ returnTo: c.returnTo }))}">Create an account</a></p>`);
}

export function askAdminPage(c: Base & { email: string; domain: string; returnTo: string | null }): string {
  return layout(c.company, "We could not find your organization", `<p>The domain <strong>${esc(c.domain)}</strong> is not verified for ${esc(c.company)}, and it has no single sign-on.</p>
<p>Ask your admin to invite you, or to add and verify your domain.</p>
<p class="muted">If an admin already invited you with this address, <a href="${c.base}/sign-in/password${esc(query({ email: c.email, returnTo: c.returnTo }))}">sign in with your password</a>.</p>`);
}

export function wrongOrgPage(c: Base & { email: string; otherName: string; otherBase: string; returnTo: string | null }): string {
  // returnTo belongs to THIS organization's authorization request, so only the guest link carries it, never the link to the other organization.
  return layout(c.company, "Another organization", `<p>That email address belongs to <strong>${esc(c.otherName)}</strong>, not ${esc(c.company)}.</p>
<p><a href="${esc(c.otherBase)}/sign-in${esc(query({ login_hint: c.email }))}">Sign in to ${esc(c.otherName)}</a></p>
<p class="muted">If an admin of ${esc(c.company)} invited you with this address, <a href="${c.base}/sign-in/password${esc(query({ email: c.email, returnTo: c.returnTo }))}">sign in with your password</a>.</p>`);
}

export function ssoRequiredPage(c: Base & { connectionId: string; returnTo: string | null }): string {
  return layout(c.company, "Single sign-on required", `<p class="error" role="alert">${esc(c.company)} requires single sign-on for this email address. Passwords are not accepted.</p>
<p><a href="${c.base}/sso/${encodeURIComponent(c.connectionId)}${esc(query({ returnTo: c.returnTo }))}">Continue with single sign-on</a></p>`);
}

// ── invitations and email confirmation ──

export function acceptInvitationPage(c: Form & { token: string }): string {
  return layout(c.company, "Join the organization", `${errorBox(c.error)}
<p>Choose a name and a password to accept your invitation to ${esc(c.company)}.</p>
<form method="post" action="${c.base}/invitations/accept">
  ${hidden("_csrf", c.csrf)}${hidden("token", c.token)}
  <label for="name">Name</label>
  <input id="name" name="name" autocomplete="name" maxlength="100">
  <label for="password">Password (at least 8 characters)</label>
  <input id="password" name="password" type="password" autocomplete="new-password" minlength="8" required>
  <button type="submit">Accept invitation</button>
</form>`);
}

/** The organization requires single sign-on for the invitee's address: accept the invitation without a password, then sign in at the identity provider. */
export function ssoInvitationPage(c: Form & { token: string; name: string }): string {
  return layout(c.company, "Single sign-on required", `<p>${esc(c.company)} requires single sign-on for your address, so you do not choose a password. Accepting uses your invitation and gives you your role; you then sign in with your organization's identity provider.</p>
<form method="post" action="${c.base}/invitations/accept">
  ${hidden("_csrf", c.csrf)}${hidden("token", c.token)}${hidden("name", c.name)}${hidden("sso", "1")}
  <button type="submit">Accept and continue with single sign-on</button>
</form>`);
}

/** An existing account joined: the invitation does not sign it in. Someone who never confirmed their address has no password now. */
export function joinedPage(c: Base): string {
  return layout(c.company, "Invitation accepted", `<p>You already had an account, and it is now part of ${esc(c.company)}. Sign in to continue.</p>
<p><a href="${c.base}/sign-in">Sign in</a></p>
<p class="muted">Never confirmed your email, or no password? <a href="${c.base}/forgot-password">Set a new password</a></p>`);
}

export function forgotPasswordPage(c: Form): string {
  return layout(c.company, "Set a new password", `${errorBox(c.error)}
<p>Enter your email address and we send you a link to set a new password.</p>
<form method="post" action="${c.base}/forgot-password">
  ${hidden("_csrf", c.csrf)}
  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="username" required>
  <button type="submit">Send the link</button>
</form>`);
}

export function resetPasswordPage(c: Form & { token: string }): string {
  return layout(c.company, "Set a new password", `${errorBox(c.error)}
<form method="post" action="${c.base}/reset-password">
  ${hidden("_csrf", c.csrf)}${hidden("token", c.token)}
  <label for="password">New password (at least 8 characters)</label>
  <input id="password" name="password" type="password" autocomplete="new-password" minlength="8" required>
  <button type="submit">Set password</button>
</form>`);
}

export function verifyEmailPage(c: Form & { token: string }): string {
  return layout(c.company, "Confirm your email", `${errorBox(c.error)}
<form method="post" action="${c.base}/verify-email">
  ${hidden("_csrf", c.csrf)}${hidden("token", c.token)}
  <button type="submit">Confirm my email address</button>
</form>`);
}

export function orgHomePage(c: Form & { email: string | null; isAdmin: boolean }): string {
  if (!c.email) {
    return layout(c.company, "Welcome", `<p><a href="${c.base}/sign-in">Sign in</a> or <a href="${c.base}/sign-up">create an account</a>.</p>`);
  }
  return layout(c.company, "Your account", `<p>Signed in as <strong>${esc(c.email)}</strong>.</p>
${c.isAdmin ? `<p><a href="${c.base}/admin">Organization admin</a></p>` : ""}
<form method="post" action="${c.base}/sign-out">${hidden("_csrf", c.csrf)}<button type="submit">Sign out</button></form>`);
}

/** An admin change was refused because the sign-in is too old. Nothing was changed; the link re-authenticates and returns to the console. */
export function reauthPage(c: Base & { email: string }): string {
  const href = `${c.base}/sign-in${query({ returnTo: `${c.base}/admin`, login_hint: c.email })}`;
  return layout(c.company, "Sign in again", `<p class="error" role="alert">For your security, sign in again to change organization settings. Your change was not saved.</p>
<p><a href="${esc(href)}">Sign in again</a></p>`);
}

// ── admin console ──

type Section = "members" | "domains" | "sso" | "scim";
const NAV: Array<[Section, string, string]> = [
  ["members", "", "Members and invitations"],
  ["domains", "/domains", "Domains"],
  ["sso", "/sso", "Sign-in policy and SSO"],
  ["scim", "/scim", "SCIM"],
];

function admin(c: Base, active: Section, title: string, body: string): string {
  const nav = NAV.map(([id, path, label]) => (id === active ? `<strong>${esc(label)}</strong>` : `<a href="${c.base}/admin${path}">${esc(label)}</a>`)).join(" ");
  return layout(c.company, title, `<nav>${nav}<a href="${c.base}/">Account</a></nav>${body}`, true);
}

const post = (c: Form, path: string, fields: Record<string, string>, label: string, cls = ""): string =>
  `<form method="post" action="${c.base}${path}" class="inline">${hidden("_csrf", c.csrf)}${Object.entries(fields).map(([k, v]) => hidden(k, v)).join("")}<button type="submit"${cls ? ` class="${cls}"` : ""}>${esc(label)}</button></form>`;

const roleSelect = (name: string, roles: string[], selected?: string): string =>
  `<select name="${esc(name)}">${roles.map((r) => `<option value="${esc(r)}"${r === selected ? " selected" : ""}>${esc(r)}</option>`).join("")}</select>`;

export function adminMembersPage(c: Form & { members: Array<{ user: PublicUser; roles: string[] }>; invitations: PublicInvitation[]; roles: string[] }): string {
  const members = c.members
    .map(({ user, roles }) => `<tr><td>${esc(user.email)}</td><td>${esc(user.name ?? "")}</td><td>${esc(roles.join(", ") || "-")}</td><td>${user.disabledAt ? "deactivated" : user.emailVerifiedAt ? "verified" : "unverified"}</td></tr>`)
    .join("");
  const invitations = c.invitations
    .map(
      (i) => `<tr><td>${esc(i.email)}</td><td>${esc(i.roles.join(", ") || "-")}</td><td>${esc(i.status)}</td><td>${day(i.expiresAt)}</td><td>${
        i.status === "pending" ? post(c, `/admin/invitations/${encodeURIComponent(i.id)}/revoke`, {}, "Revoke", "secondary") : ""
      }</td></tr>`,
    )
    .join("");
  return admin(c, "members", "Members and invitations", `${errorBox(c.error)}${noticeBox(c.notice)}
<h2>Invite someone</h2>
<form method="post" action="${c.base}/admin/invitations">
  ${hidden("_csrf", c.csrf)}
  <label for="email">Email</label>
  <input id="email" name="email" type="email" required>
  <label for="role">Role</label>
  ${roleSelect("role", c.roles, "member")}
  <p><button type="submit">Send invitation</button></p>
</form>
<h2>Invitations</h2>
<table><thead><tr><th>Email</th><th>Roles</th><th>Status</th><th>Expires</th><th></th></tr></thead><tbody>${invitations || '<tr><td colspan="5">None yet.</td></tr>'}</tbody></table>
<h2>Members</h2>
<table><thead><tr><th>Email</th><th>Name</th><th>Roles</th><th>Status</th></tr></thead><tbody>${members}</tbody></table>`);
}

export function adminDomainsPage(c: Form & { domains: Array<{ domain: TenantDomain; txt: { name: string; value: string } }> }): string {
  const rows = c.domains
    .map(({ domain, txt }) =>
      domain.verifiedAt
        ? `<tr><td>${esc(domain.domain)}</td><td>verified ${day(domain.verifiedAt)}</td><td>${post(c, `/admin/domains/${encodeURIComponent(domain.id)}/remove`, {}, "Remove", "secondary")}</td></tr>`
        : `<tr><td>${esc(domain.domain)}</td><td>Add a <strong>TXT</strong> record at <code>${esc(txt.name)}</code> with the value <code>${esc(txt.value)}</code>, then verify.</td><td>${post(
            c,
            `/admin/domains/${encodeURIComponent(domain.id)}/verify`,
            {},
            "Verify",
          )} ${post(c, `/admin/domains/${encodeURIComponent(domain.id)}/remove`, {}, "Remove", "secondary")}</td></tr>`,
    )
    .join("");
  return admin(c, "domains", "Domains", `${errorBox(c.error)}${noticeBox(c.notice)}
<p>A verified domain routes its users to this organization, lets the sign-up policy and auto-join apply, and is what single sign-on enforcement covers.</p>
<form method="post" action="${c.base}/admin/domains">
  ${hidden("_csrf", c.csrf)}
  <label for="domain">Domain</label>
  <input id="domain" name="domain" placeholder="example.com" required>
  <p><button type="submit">Add domain</button></p>
</form>
<table><thead><tr><th>Domain</th><th>Status</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="3">No domains yet.</td></tr>'}</tbody></table>`);
}

export function adminSsoPage(c: Form & { connections: PublicSsoConnection[]; settings: TenantSettings; roles: string[]; callbackBase: string }): string {
  const s = c.settings;
  const conns = c.connections
    .map(
      (k) => `<tr><td>${esc(k.name)}</td><td>${esc(k.issuer)}<br><span class="muted">client ${esc(k.clientId)}, ${esc(k.tokenEndpointAuthMethod)}${k.hasClientSecret ? ", secret set" : ", no secret"}</span><br><span class="muted">Redirect URI: <code>${esc(
        `${c.callbackBase}/${k.id}/callback`,
      )}</code></span></td><td>${k.enabled ? "enabled" : "disabled"}</td><td>${post(c, `/admin/sso/${encodeURIComponent(k.id)}/${k.enabled ? "disable" : "enable"}`, {}, k.enabled ? "Disable" : "Enable")} ${post(
        c,
        `/admin/sso/${encodeURIComponent(k.id)}/remove`,
        {},
        "Remove",
        "secondary",
      )}</td></tr>`,
    )
    .join("");
  const policy = (v: string, label: string) => `<option value="${v}"${s.signUpPolicy === v ? " selected" : ""}>${esc(label)}</option>`;
  return admin(c, "sso", "Sign-in policy and SSO", `${errorBox(c.error)}${noticeBox(c.notice)}
<h2>Sign-in policy</h2>
<form method="post" action="${c.base}/admin/settings">
  ${hidden("_csrf", c.csrf)}
  <label for="signUpPolicy">Who may create an account</label>
  <select id="signUpPolicy" name="signUpPolicy">${policy("invite-only", "Invited people only")}${policy("domain", "Anyone with an address at a verified domain")}${policy("open", "Anyone")}</select>
  <label class="check"><input type="checkbox" name="autoJoin" value="1"${s.autoJoin.enabled ? " checked" : ""}> Give new members at a verified domain the role ${roleSelect("autoJoinRole", c.roles, s.autoJoin.roles[0] ?? "member")} automatically</label>
  <label class="check"><input type="checkbox" name="enforceSso" value="1"${s.enforceSso ? " checked" : ""}> Require single sign-on for verified domains (needs an enabled connection)</label>
  <p><button type="submit">Save policy</button></p>
</form>
<h2>Single sign-on (OpenID Connect)</h2>
<table><thead><tr><th>Name</th><th>Identity provider</th><th>Status</th><th></th></tr></thead><tbody>${conns || '<tr><td colspan="4">No connection yet.</td></tr>'}</tbody></table>
<form method="post" action="${c.base}/admin/sso">
  ${hidden("_csrf", c.csrf)}
  <label for="name">Name</label>
  <input id="name" name="name" placeholder="Okta" required maxlength="100">
  <label for="issuer">Issuer</label>
  <input id="issuer" name="issuer" type="url" placeholder="https://example.okta.com" required>
  <label for="clientId">Client ID</label>
  <input id="clientId" name="clientId" required autocomplete="off">
  <label for="clientSecret">Client secret</label>
  <input id="clientSecret" name="clientSecret" type="password" autocomplete="off">
  <label for="authMethod">Client authentication at the token endpoint</label>
  <select id="authMethod" name="authMethod"><option value="client_secret_basic">client_secret_basic</option><option value="client_secret_post">client_secret_post</option></select>
  <p><button type="submit">Add connection</button></p>
</form>`);
}

export function adminScimPage(c: Form & { baseUrl: string; keys: PublicApiKey[]; newKey?: string }): string {
  const rows = c.keys
    .map(
      (k) => `<tr><td>${esc(k.name)}</td><td><code>alk_${esc(k.publicId)}_…</code></td><td>${day(k.createdAt)}</td><td>${day(k.lastUsedAt)}</td><td>${
        k.revokedAt ? "revoked" : post(c, `/admin/scim/${encodeURIComponent(k.id)}/revoke`, {}, "Revoke", "secondary")
      }</td></tr>`,
    )
    .join("");
  const created = c.newKey
    ? `<p class="notice" role="status">Copy this key now. It is shown once and cannot be recovered:</p><p><code id="scim-key">${esc(c.newKey)}</code></p>`
    : "";
  return admin(c, "scim", "SCIM provisioning", `${errorBox(c.error)}${noticeBox(c.notice)}${created}
<p>Point your identity provider's SCIM client at <code>${esc(c.baseUrl)}</code> and authenticate with a key below as a Bearer token. A key can change every user of this organization: use one per provider, and revoke it when you stop using it.</p>
<form method="post" action="${c.base}/admin/scim">
  ${hidden("_csrf", c.csrf)}
  <label for="name">Key name</label>
  <input id="name" name="name" placeholder="okta-scim" required maxlength="100">
  <p><button type="submit">Create SCIM key</button></p>
</form>
<table><thead><tr><th>Name</th><th>Key</th><th>Created</th><th>Last used</th><th></th></tr></thead><tbody>${rows || '<tr><td colspan="5">No keys yet.</td></tr>'}</tbody></table>`);
}
