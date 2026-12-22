/** Server-rendered pages: plain HTML strings with a little inline CSS and no scripts. Everything dynamic goes through esc(). */

export const esc = (s: unknown): string =>
  String(s).replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const CSS = `
  body{font:16px/1.5 system-ui,sans-serif;max-width:26rem;margin:3rem auto;padding:0 1rem;color:#1a1a1a}
  h1{font-size:1.4rem} label{display:block;margin:.8rem 0 .2rem;font-size:.9rem}
  input{width:100%;box-sizing:border-box;padding:.5rem;font:inherit;border:1px solid #888;border-radius:6px}
  button{margin-top:1rem;padding:.55rem 1rem;font:inherit;border:0;border-radius:6px;background:#2347d6;color:#fff;cursor:pointer}
  button.secondary{background:#e6e6e6;color:#1a1a1a;margin-left:.5rem}
  .error{background:#fde8e8;border:1px solid #e0a0a0;padding:.5rem .75rem;border-radius:6px}
  .muted{color:#555;font-size:.9rem} code{background:#f0f0f0;padding:.1rem .3rem;border-radius:4px;word-break:break-all}
  body.wide{max-width:56rem} table{border-collapse:collapse;width:100%;margin:.5rem 0 1rem} th,td{text-align:left;padding:.35rem .5rem;border-bottom:1px solid #ddd;font-size:.9rem;vertical-align:top}
  nav a{margin-right:1rem} select{padding:.4rem;font:inherit;border:1px solid #888;border-radius:6px} h2{font-size:1.1rem;margin-top:2rem}
  form.inline{display:inline} form.inline button{margin:0;padding:.25rem .6rem;font-size:.85rem} .check{display:flex;gap:.5rem;align-items:center;margin:.6rem 0} .check input{width:auto}
  .notice{background:#e8f5e9;border:1px solid #9ccc9f;padding:.5rem .75rem;border-radius:6px}
`;

export function layout(company: string, title: string, body: string, wide = false): string {
  return `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${esc(title)} · ${esc(company)}</title><style>${CSS}</style></head><body${wide ? ' class="wide"' : ""}><p class="muted">${esc(company)}</p><h1>${esc(title)}</h1>${body}</body></html>`;
}

export const hidden = (name: string, value: string | null | undefined): string =>
  value ? `<input type="hidden" name="${esc(name)}" value="${esc(value)}">` : "";
export const errorBox = (error?: string): string => (error ? `<p class="error" role="alert">${esc(error)}</p>` : "");
export const noticeBox = (notice?: string): string => (notice ? `<p class="notice" role="status">${esc(notice)}</p>` : "");

export interface FormContext {
  company: string;
  /** "" for the default tenant, "/t/<id>" for an organization: every link and form action starts with it. */
  base: string;
  csrf: string;
  returnTo: string | null;
  error?: string;
}

export function signInPage(c: FormContext & { email?: string; reauth?: boolean }): string {
  const q = c.returnTo ? `?${new URLSearchParams({ returnTo: c.returnTo })}` : "";
  return layout(c.company, "Sign in", `${errorBox(c.error)}
<form method="post" action="${c.base}/sign-in">
  ${hidden("_csrf", c.csrf)}${hidden("returnTo", c.returnTo)}
  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="username" required autofocus value="${esc(c.email ?? "")}">
  <label for="password">Password</label>
  <input id="password" name="password" type="password" autocomplete="current-password" required>
  <button type="submit">Sign in</button>
</form>
<p class="muted">New here? <a href="${c.base}/sign-up${esc(q)}">Create an account</a></p>${c.base ? `
<p class="muted"><a href="${c.base}/forgot-password">Forgot your password?</a></p>` : ""}`);
}

export function signUpPage(c: FormContext & { email?: string; name?: string }): string {
  const q = c.returnTo ? `?${new URLSearchParams({ returnTo: c.returnTo })}` : "";
  return layout(c.company, "Create account", `${errorBox(c.error)}
<form method="post" action="${c.base}/sign-up">
  ${hidden("_csrf", c.csrf)}${hidden("returnTo", c.returnTo)}
  <label for="name">Name</label>
  <input id="name" name="name" autocomplete="name" maxlength="100" value="${esc(c.name ?? "")}">
  <label for="email">Email</label>
  <input id="email" name="email" type="email" autocomplete="username" required value="${esc(c.email ?? "")}">
  <label for="password">Password (at least 15 characters)</label>
  <input id="password" name="password" type="password" autocomplete="new-password" minlength="15" required>
  <button type="submit">Create account</button>
</form>
<p class="muted">Already have an account? <a href="${c.base}/sign-in${esc(q)}">Sign in</a></p>`);
}

export function totpPage(c: FormContext & { mfaToken: string }): string {
  return layout(c.company, "Two-step verification", `${errorBox(c.error)}
<p>Enter the 6-digit code from your authenticator app, or a recovery code.</p>
<form method="post" action="${c.base}/sign-in/totp">
  ${hidden("_csrf", c.csrf)}${hidden("returnTo", c.returnTo)}${hidden("mfaToken", c.mfaToken)}
  <label for="code">Code</label>
  <input id="code" name="code" autocomplete="one-time-code" required autofocus>
  <button type="submit">Verify</button>
</form>`);
}

const SCOPE_LABELS: Record<string, string> = {
  openid: "Know who you are (sign you in)",
  profile: "See your name and picture",
  email: "See your email address",
  offline_access: "Stay signed in while you are away",
  "orders:read": "View your orders",
};

export function consentPage(c: { company: string; base: string; csrf: string; token: string; clientName: string; scopes: string[]; email: string }): string {
  const items = c.scopes.map((s) => `<li>${esc(SCOPE_LABELS[s] ?? s)}</li>`).join("");
  return layout(c.company, "Allow access?", `<p><strong>${esc(c.clientName)}</strong> wants to:</p><ul>${items}</ul>
<p class="muted">Signed in as ${esc(c.email)}.</p>
<form method="post" action="${c.base}/consent">
  ${hidden("_csrf", c.csrf)}${hidden("token", c.token)}
  <button type="submit" name="decision" value="allow">Allow</button>
  <button type="submit" name="decision" value="deny" class="secondary">Deny</button>
</form>`);
}

export function homePage(c: { company: string; base: string; csrf: string; email: string | null }): string {
  if (!c.email) {
    return layout(c.company, "Welcome", `<p>One account for all our apps.</p><p><a href="${c.base}/sign-in">Sign in</a> or <a href="${c.base}/sign-up">create an account</a>.</p>`);
  }
  return layout(c.company, "Your account", `<p>Signed in as <strong>${esc(c.email)}</strong>.</p>
<p><a href="${c.base}/account">Security settings</a></p>
<form method="post" action="${c.base}/sign-out">${hidden("_csrf", c.csrf)}<button type="submit">Sign out</button></form>`);
}

export function accountPage(c: { company: string; base: string; csrf: string; email: string; emailConfirmed: boolean; totpOn: boolean; error?: string; notice?: string }): string {
  const totp = c.totpOn
    ? `<p>Two-step verification is <strong>on</strong>.</p>`
    : !c.emailConfirmed
      ? `<p>Two-step verification is <strong>off</strong>. Confirm your email address first: open the link we sent you.</p>
<form method="post" action="${c.base}/account/verify-email">${hidden("_csrf", c.csrf)}<button type="submit">Send the link again</button></form>`
      : `<p>Two-step verification is <strong>off</strong>.</p>
<form method="post" action="${c.base}/account/totp/start">${hidden("_csrf", c.csrf)}<button type="submit">Set up an authenticator app</button></form>`;
  return layout(c.company, "Security settings", `${errorBox(c.error)}${noticeBox(c.notice)}<p class="muted">${esc(c.email)}</p>${totp}<p><a href="${c.base}/">Back</a></p>`);
}

export function totpSetupPage(c: { company: string; base: string; csrf: string; factorId: string; secret: string; otpauthUrl: string; error?: string }): string {
  return layout(c.company, "Set up two-step verification", `${errorBox(c.error)}
<p>Add this key to your authenticator app, then enter the code it shows.</p>
<p>Key: <code>${esc(c.secret)}</code></p>
<p class="muted">Or open <code>${esc(c.otpauthUrl)}</code> on a device with an authenticator.</p>
<form method="post" action="${c.base}/account/totp/confirm">
  ${hidden("_csrf", c.csrf)}${hidden("factorId", c.factorId)}
  <label for="code">Code</label>
  <input id="code" name="code" autocomplete="one-time-code" inputmode="numeric" required autofocus>
  <button type="submit">Turn on</button>
</form>`);
}

export function recoveryCodesPage(c: { company: string; base: string; codes: string[] }): string {
  return layout(c.company, "Two-step verification is on", `<p>Save these recovery codes somewhere safe. Each works once, and they are not shown again.</p>
<p>${c.codes.map((x) => `<code>${esc(x)}</code>`).join("<br>")}</p><p><a href="${c.base}/account">Done</a></p>`);
}

export function logoutPage(c: { company: string; base: string; csrf: string; params: Record<string, string> }): string {
  const fields = Object.entries(c.params).map(([k, v]) => hidden(k, v)).join("");
  return layout(c.company, "Sign out?", `<p>An app asked to sign you out of ${esc(c.company)}.</p>
<form method="post" action="${c.base}/oauth2/logout">${hidden("_csrf", c.csrf)}${fields}<button type="submit">Sign out</button></form>`);
}

export function messagePage(company: string, title: string, message: string, home = "/"): string {
  return layout(company, title, `<p>${esc(message)}</p><p><a href="${esc(home)}">Home</a></p>`);
}
