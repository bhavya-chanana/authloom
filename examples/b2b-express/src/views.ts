/** Server-rendered pages: plain HTML strings with a little inline CSS and no scripts. Everything dynamic goes through esc(). */
import type { Project } from "./projects.js";

export const esc = (s: unknown): string =>
  String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const CSS = `
  body{font:16px/1.5 system-ui,sans-serif;max-width:44rem;margin:3rem auto;padding:0 1rem;color:#1a1a1a}
  h1{font-size:1.4rem} h2{font-size:1.1rem;margin-top:2rem} label{display:block;margin:.8rem 0 .2rem;font-size:.9rem}
  input{width:100%;box-sizing:border-box;padding:.5rem;font:inherit;border:1px solid #888;border-radius:6px}
  button{margin-top:1rem;padding:.55rem 1rem;font:inherit;border:0;border-radius:6px;background:#0b7a5a;color:#fff;cursor:pointer}
  button.secondary{background:#e6e6e6;color:#1a1a1a;margin:0;padding:.25rem .6rem;font-size:.85rem}
  .error{background:#fde8e8;border:1px solid #e0a0a0;padding:.5rem .75rem;border-radius:6px}
  .muted{color:#555;font-size:.9rem} nav a{margin-right:1rem} nav{margin-bottom:1rem}
  table{border-collapse:collapse;width:100%} th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #ddd;font-size:.9rem}
  form.inline{display:inline}
`;

function layout(title: string, body: string, org?: { id: string; name: string }): string {
  const nav = org
    ? `<nav><a href="/t/${esc(org.id)}">Projects</a><a href="/t/${esc(org.id)}/members">Members</a></nav>`
    : "";
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} · Acme Projects</title><style>${CSS}</style></head><body><p class="muted">Acme Projects${org ? ` · ${esc(org.name)}` : ""}</p><h1>${esc(title)}</h1>${nav}${body}</body></html>`;
}

const hidden = (name: string, value: string): string => `<input type="hidden" name="${esc(name)}" value="${esc(value)}">`;
const errorBox = (error?: string): string => (error ? `<p class="error" role="alert">${esc(error)}</p>` : "");

/** "Enter your workspace": for people whose address is not at a verified domain of their organization (invited guests). The organizations are never listed. */
function orgForm(csrf: string, email?: string, error?: string): string {
  return `<h2>Sign in to a specific organization</h2>
${errorBox(error)}<form method="post" action="/sign-in/org">
  ${hidden("_csrf", csrf)}${email ? hidden("login_hint", email) : ""}
  <label for="org">Organization ID</label>
  <input id="org" name="org" autocomplete="off" required maxlength="63">
  <p class="muted">Invited with an address at another domain? Enter your organization's ID. Your admin can tell you.</p>
  <button type="submit">Continue</button>
</form>`;
}

export function homePage(c: { csrf: string; email?: string; error?: string; orgError?: string; orgHint?: string }): string {
  return layout("Sign in", `${errorBox(c.error)}
<p>Projects for your whole team. Enter your work email and we will find your organization.</p>
<form method="post" action="/sign-in">
  ${hidden("_csrf", c.csrf)}
  <label for="email">Work email</label>
  <input id="email" name="email" type="email" autocomplete="username" required autofocus value="${esc(c.email ?? "")}">
  <button type="submit">Continue</button>
</form>
${orgForm(c.csrf, c.orgHint, c.orgError)}`);
}

export function notFoundPage(c: { csrf: string; email: string; orgError?: string }): string {
  const domain = c.email.slice(c.email.lastIndexOf("@") + 1);
  return layout("We could not find your organization", `<p>${esc(domain)} is not linked to an organization. Ask your admin to verify your domain. If you were invited with this address, enter your organization's ID below (your admin can tell you).</p>
${orgForm(c.csrf, c.email, c.orgError)}`);
}

export function messagePage(title: string, message: string, link: { href: string; label: string } = { href: "/", label: "Home" }): string {
  return layout(title, `<p>${esc(message)}</p><p><a href="${esc(link.href)}">${esc(link.label)}</a></p>`);
}

export function dashboardPage(c: {
  org: { id: string; name: string };
  csrf: string;
  email: string | null;
  roles: string[];
  projects: Project[];
  canWrite: boolean;
  error?: string;
}): string {
  const base = `/t/${encodeURIComponent(c.org.id)}`;
  const rows = c.projects
    .map(
      (p) => `<tr><td>${esc(p.name)}</td><td>${esc(p.createdBy)}</td><td>${esc(p.createdAt.toISOString().slice(0, 10))}</td>${
        c.canWrite ? `<td><form method="post" action="${base}/projects/${encodeURIComponent(p.id)}/delete" class="inline">${hidden("_csrf", c.csrf)}<button type="submit" class="secondary">Delete</button></form></td>` : ""
      }</tr>`,
    )
    .join("");
  const create = c.canWrite
    ? `<h2>New project</h2>
<form method="post" action="${base}/projects">
  ${hidden("_csrf", c.csrf)}
  <label for="name">Name</label>
  <input id="name" name="name" required maxlength="100">
  <button type="submit">Create project</button>
</form>`
    : `<p class="muted">Only admins can create or delete projects.</p>`;
  return layout(
    `${c.org.name} projects`,
    `${errorBox(c.error)}<p class="muted">Signed in as ${esc(c.email ?? "unknown")} (${esc(c.roles.join(", ") || "no role")}).</p>
<table><thead><tr><th>Project</th><th>Created by</th><th>Created</th>${c.canWrite ? "<th></th>" : ""}</tr></thead><tbody>${rows || `<tr><td colspan="${c.canWrite ? 4 : 3}">No projects yet.</td></tr>`}</tbody></table>
${create}
<form method="post" action="${base}/sign-out">${hidden("_csrf", c.csrf)}<button type="submit" class="secondary">Sign out</button></form>`,
    c.org,
  );
}

export function membersPage(c: {
  org: { id: string; name: string };
  me: { email: string | null; name: string | null; roles: string[] };
  roster: Array<{ email: string; name: string | null; roles: string[] }>;
}): string {
  const rows = c.roster.map((m) => `<tr><td>${esc(m.email)}</td><td>${esc(m.name ?? "")}</td><td>${esc(m.roles.join(", ") || "-")}</td></tr>`).join("");
  return layout(
    "Members",
    `<p>You are <strong>${esc(c.me.name ?? c.me.email ?? "unknown")}</strong> with the role ${esc(c.me.roles.join(", ") || "none")}, as ${esc(c.org.name)}'s sign-in service reports it.</p>
<h2>Members who have signed in to Acme Projects</h2>
<table><thead><tr><th>Email</th><th>Name</th><th>Role at last sign-in</th></tr></thead><tbody>${rows}</tbody></table>
<p class="muted">This app has no access to ${esc(c.org.name)}'s directory. It only knows the people who signed in here; their roles come from the ID token, so they can be out of date until the next sign-in.</p>`,
    c.org,
  );
}

export function signedOutPage(org: { id: string; name: string }): string {
  return layout("Signed out", `<p>You have been signed out of ${esc(org.name)}.</p><p><a href="/t/${esc(org.id)}/auth/start">Sign in again</a> or <a href="/">use another organization</a>.</p>`);
}
