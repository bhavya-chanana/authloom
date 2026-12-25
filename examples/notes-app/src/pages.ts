const STYLE = "body{font:16px system-ui,sans-serif;max-width:34rem;margin:2rem auto;padding:0 1rem}label{display:block;margin:.6rem 0}input{font:inherit;width:100%;box-sizing:border-box}[hidden]{display:none}#message{min-height:1.5em}";

export const PAGE = `<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Notes</title><style>${STYLE}</style></head><body>
<h1>Notes</h1><p id="message" role="status"></p>
<section id="out" hidden>
  <form id="credentials"><label>Email <input name="email" type="email" autocomplete="username" required></label><label>Password <input name="password" type="password" autocomplete="current-password"></label>
  <button value="sign-in">Sign in</button> <button value="sign-up">Create account</button> <button type="button" id="magic">Email me a link</button> <button type="button" id="passkey-in">Sign in with a passkey</button></form>
</section>
<section id="second" hidden><form id="code"><label>Authenticator or recovery code <input name="code" autocomplete="one-time-code" required></label><button>Verify</button></form></section>
<section id="consent" hidden><p id="consent-text"></p><button id="allow">Allow</button> <button id="deny">Deny</button></section>
<section id="in" hidden>
  <p>Signed in as <strong id="who"></strong></p><ul id="notes"></ul>
  <form id="write"><label>New note <input name="text" required></label><button>Add</button></form>
  <p><button id="totp">Set up two-step verification</button> <button id="passkey-add">Add a passkey</button> <button id="sign-out">Sign out</button></p>
  <form id="totp-form" hidden><p>Secret: <code id="secret"></code></p><label>First code <input name="code" required></label><button>Turn on</button></form>
</section><script src="/webauthn.js"></script><script src="/app.js"></script></body></html>`;

/** The page's script: it talks to authloom's JSON routes with fetch. */
export const SCRIPT = String.raw`
const $ = (id) => document.getElementById(id), q = new URLSearchParams(location.search);
const say = (t) => { $("message").textContent = t; };
const show = (id) => { for (const s of ["out", "second", "consent", "in"]) $(s).hidden = s !== id; };
async function call(path, body, method) {
  const r = await fetch(path, body === undefined ? {} : { method: method ?? "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  const j = r.status === 204 ? {} : await r.json().catch(() => ({}));
  if (!r.ok) throw new Error(j.error?.code ?? "HTTP " + r.status);
  return j;
}
const act = (f) => async (e) => { e?.preventDefault?.(); say(""); try { await f(e); } catch (err) { say("Error: " + err.message); } };
let mfaToken, factorId;
async function entered() { if (q.get("returnTo")) return void location.assign(q.get("returnTo")); await refresh(); }
async function refresh() {
  const s = await call("/session").catch(() => null);
  if (!s?.user) return show("out");
  if (q.get("consent")) {
    const c = await call("/oauth2/consent?consent_token=" + encodeURIComponent(q.get("consent")));
    $("consent-text").textContent = c.clientName + " wants: " + c.scopes.join(", ");
    return show("consent");
  }
  const n = await call("/notes");
  $("who").textContent = s.user.email; $("write").hidden = !n.canWrite;
  $("notes").replaceChildren(...n.notes.map((t) => Object.assign(document.createElement("li"), { textContent: t })));
  show("in");
}
const form = (e) => Object.fromEntries(new FormData(e.target));
$("credentials").onsubmit = act(async (e) => {
  const r = await call("/" + e.submitter.value, form(e));
  const mail = e.submitter.value === "sign-up" && (await call("/demo/mail").catch(() => null));
  if (mail?.token) await call("/email/verify", mail);
  if (r.mfaRequired) { mfaToken = r.mfaToken; return show("second"); }
  await entered();
});
$("code").onsubmit = act(async (e) => { const { code } = form(e); await call("/mfa/verify", { mfaToken, ...(/^\d{6}$/.test(code) ? { code } : { recoveryCode: code }) }); await entered(); });
$("magic").onclick = act(async () => { await call("/magic-link/request", { email: document.querySelector("[name=email]").value }); say("Link sent."); });
$("write").onsubmit = act(async (e) => { await call("/notes", form(e)); e.target.reset(); await refresh(); });
$("sign-out").onclick = act(async () => { await call("/sign-out", {}); await refresh(); say("Signed out."); });
$("totp").onclick = act(async () => { const e = await call("/mfa/totp/enroll", {}); factorId = e.factorId; $("secret").textContent = e.secret; $("totp-form").hidden = false; });
$("totp-form").onsubmit = act(async (e) => { const r = await call("/mfa/totp/confirm", { factorId, code: form(e).code }); $("totp-form").hidden = true; say("Two-step verification is on. Recovery code: " + r.recoveryCodes[0]); });
$("passkey-add").onclick = act(async () => {
  const { challengeId, options } = await call("/passkeys/register/options", {});
  const response = await SimpleWebAuthnBrowser.startRegistration({ optionsJSON: options });
  await call("/passkeys/register/verify", { challengeId, response, name: "This browser" }); say("Passkey added.");
});
$("passkey-in").onclick = act(async () => {
  const { challengeId, options } = await call("/passkeys/authenticate/options", {});
  const response = await SimpleWebAuthnBrowser.startAuthentication({ optionsJSON: options });
  await call("/passkeys/authenticate/verify", { challengeId, response }); await entered();
});
const decide = (approved) => act(async () => { location.assign((await call("/oauth2/consent", { consentToken: q.get("consent"), approved })).redirectTo); });
$("allow").onclick = decide(true); $("deny").onclick = decide(false);
act(async () => {
  for (const [name, path] of [["verify", "/email/verify"], ["magic", "/magic-link/verify"]]) {
    if (q.get(name)) { await call(path, { token: q.get(name) }); history.replaceState(null, "", "/"); q.delete(name); await refresh(); say(name === "verify" ? "Email confirmed." : "Signed in with your link."); return; }
  }
  await refresh();
})();
`;

const esc = (s: string) => s.replace(/[&<>"]/g, (c) => `&#${c.charCodeAt(0)};`);
export const readerPage = (email: string | null, alg: string | null) =>
  `<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Reader</title></head><body><h1>Reader</h1>${
    email ? `<p>Reading as <strong>${esc(email)}</strong></p><p>Access token signed with <code>${esc(alg ?? "")}</code></p>` : `<p><a href="/auth/oauth/notes">Sign in with Notes</a></p>`
  }</body></html>`;
