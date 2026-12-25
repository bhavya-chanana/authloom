// Passkeys in the browsers people use, through each browser's own WebDriver and its virtual authenticator.
// Usage: tsx test/passkeys.ts <firefox|safari|chrome|edge> [internal|usb]
import { spawn } from "node:child_process";
import { createServer } from "node:http";
import { start } from "../src/server.js";

const browser = process.argv[2] as "firefox" | "safari" | "chrome" | "edge";
const PORT = 4500;
const PW = "violet kettle marble 42";
const headless = { args: ["--headless=new", "--no-sandbox"] };
// Firefox asks every kind of authenticator at once and waits for a USB key: leave it only the virtual one, as Mozilla's own tests do.
const SOFT_TOKEN = { "security.webauth.webauthn_enable_softtoken": true, "security.webauth.webauthn_enable_usbtoken": false };
const DRIVERS = {
  firefox: { cmd: [`${process.env.GECKOWEBDRIVER ?? "/usr/local/share/gecko_driver"}/geckodriver`, "--port"], caps: { browserName: "firefox", "moz:firefoxOptions": { args: ["-headless"], prefs: SOFT_TOKEN } } },
  safari: { cmd: ["safaridriver", "-p"], caps: { browserName: "safari" } },
  chrome: { cmd: [`${process.env.CHROMEWEBDRIVER}/chromedriver`, "--port"], caps: { browserName: "chrome", "goog:chromeOptions": headless } },
  edge: { cmd: [`${process.env.EDGEWEBDRIVER}/msedgedriver`, "--port"], caps: { browserName: "MicrosoftEdge", "ms:edgeOptions": headless } },
} as const;
const { cmd, caps } = DRIVERS[browser];
// chromedriver only takes --port=N
const args = browser === "chrome" || browser === "edge" ? ["--port=4600"] : [cmd[1]!, "4600"];
const driver = spawn(cmd[0]!, args, { stdio: "inherit" });
driver.on("error", (e) => console.log("driver:", e.message));

const sleep = (ms: number) => new Promise((r) => setTimeout(r, ms));
async function wd(method: string, path: string, body?: unknown): Promise<any> {
  const res = await fetch(`http://localhost:4600${path}`, { method, headers: { "content-type": "application/json" }, body: body === undefined ? (method === "POST" ? "{}" : undefined) : JSON.stringify(body) });
  const { value } = (await res.json()) as { value: any };
  if (!res.ok) throw new Error(`${method} ${path.replace(/[0-9A-Fa-f-]{36}/g, "…")}: ${value?.error}: ${String(value?.message).slice(0, 300)}`);
  return value;
}
for (let i = 0; i < 50; i++) if (await wd("GET", "/status").then(() => true, () => false)) break; else await sleep(200);

const app = await start({ port: PORT, dbName: "passkeys" });
const open = async (extra: object = {}) => await wd("POST", "/session", { capabilities: { alwaysMatch: { ...caps, ...extra } } });
let session: any;
try {
  session = await open({ "webauthn:virtualAuthenticators": true });
} catch (e) {
  console.log("with webauthn:virtualAuthenticators:", (e as Error).message);
  session = await open();
}
const S = `/session/${session.sessionId}`;
console.log(`${session.capabilities.browserName} ${session.capabilities.browserVersion} on ${session.capabilities.platformName}`);

const EL = "element-6066-11e4-a52e-4f735466cecf";
const find = async (css: string) => (await wd("POST", `${S}/element`, { using: "css selector", value: css }))[EL] as string;
// Safari's virtual authenticator never answers when a page asks for user verification (see the probe). PAGE_UV asks for less in
// the page only; authloom's server still insists on the "user verified" flag.
const PAGE_UV = process.env.PAGE_UV;
const click = async (css: string) => {
  if (PAGE_UV && css.startsWith("#passkey"))
    await js(`if (!window.plainFetch) { window.plainFetch = window.fetch; window.fetch = async (...a) => { const r = await window.plainFetch(...a); if (!/passkeys.*options/.test(a[0]) || !r.ok) return r; const j = await r.json(); (j.options.authenticatorSelection ?? j.options).userVerification = "${PAGE_UV}"; return new Response(JSON.stringify(j), { status: 200, headers: { "content-type": "application/json" } }); }; }`);
  return wd("POST", `${S}/element/${await find(css)}/click`);
};
const type = async (css: string, text: string) => {
  const id = await find(css);
  for (let i = 0; i < 5; i++) {
    await wd("POST", `${S}/element/${id}/clear`);
    await wd("POST", `${S}/element/${id}/value`, { text });
    if ((await wd("GET", `${S}/element/${id}/property/value`)) === text) return; // Safari's driver can drop a key
  }
  throw new Error(`could not type into ${css}`);
};
const js = (script: string) => wd("POST", `${S}/execute/sync`, { script, args: [] });
const go = (url: string) => wd("POST", `${S}/url`, { url });
const status = () => js('return document.getElementById("message").textContent');
const who = () => js('return document.getElementById("in").hidden ? null : document.getElementById("who").textContent');
async function until(what: string, f: () => Promise<unknown>) {
  let last: unknown;
  for (let i = 0; i < (browser === "safari" ? 35 : 75); i++) {
    if ((last = await f().catch((e) => void (last = e)))) return last;
    await sleep(200);
  }
  throw new Error(`waited for ${what}; message: ${await status().catch(String)}; signed in as: ${await who().catch(String)}`);
}
const authenticator = (over: object = {}) =>
  wd("POST", `${S}/webauthn/authenticator`, { protocol: "ctap2", transport: process.argv[3] ?? "internal", hasResidentKey: true, hasUserVerification: true, isUserConsenting: true, isUserVerified: true, ...over });
const signUp = async (email: string) => {
  await go(app.origin);
  await until("the sign-in form", () => js('return !document.getElementById("out").hidden'));
  await type("[name=email]", email);
  await type("[name=password]", PW);
  await click("button[value=sign-up]");
  await until("sign-up", async () => (await who()) === email);
  await go(`${app.origin}/?verify=${app.mail("verify", email)}`);
  await until("the email to be confirmed", async () => (await status()) === "Email confirmed.");
};
const signOut = async () => {
  await click("#sign-out");
  await until("sign-out", async () => (await status()) === "Signed out.");
};
const passkeysOf = async (email: string) => app.auth.passkeys.list((await app.auth.getUserByEmail(email))!.id);

/** What this browser's virtual authenticator can do on its own, without authloom: tells a test-tool limit from a bug. */
if (process.argv[4] === "probe") {
  const probe = createServer((_req, res) => res.writeHead(200, { "content-type": "text/html" }).end("<!doctype html><button id=go>go</button><p id=out></p>"));
  await new Promise<void>((r) => probe.listen(4590, r));
  for (const rk of ["discouraged", "required"]) {
    for (const uv of ["discouraged", "required"]) {
      const id = await authenticator();
      const authenticatorSelection = JSON.stringify({ residentKey: rk, requireResidentKey: rk === "required", userVerification: uv });
      const allow = rk === "required" ? "[]" : '[{ type: "public-key", id: window.made }]';
      await go("http://localhost:4590/");
      for (const [step, code] of [
        ["create", `navigator.credentials.create({ publicKey: { challenge: new Uint8Array(32), rp: { name: "p", id: "localhost" }, user: { id: new Uint8Array([1, 2, 3]), name: "p", displayName: "p" }, pubKeyCredParams: [{ type: "public-key", alg: -7 }], authenticatorSelection: ${authenticatorSelection}, timeout: 10000 } }).then((c) => { window.made = c.rawId; return "ok"; })`],
        ["get", `navigator.credentials.get({ publicKey: { challenge: new Uint8Array(32), rpId: "localhost", userVerification: "${uv}", allowCredentials: ${allow}, timeout: 10000 } }).then(() => "ok")`],
      ] as const) {
        await js(`const o = document.getElementById("out"); o.textContent = ""; document.getElementById("go").onclick = () => { ${code}.catch((e) => e.name).then((t) => { o.textContent = t; }); };`);
        await click("#go");
        let out = "";
        for (let i = 0; i < 40 && !out; i++) out = (await js('return document.getElementById("out").textContent')) || (await sleep(200), "");
        console.log(`INFO probe residentKey=${rk} userVerification=${uv} ${step}: ${out || "no answer"}`);
        if (out !== "ok") break;
      }
      await wd("DELETE", `${S}/webauthn/authenticator/${id}`);
    }
  }
  probe.close();
}

let failed = 0;
async function check(name: string, f: () => Promise<void>) {
  try {
    await f();
    console.log(`PASS ${name}`);
  } catch (e) {
    failed++;
    console.log(`FAIL ${name}: ${(e as Error).message}`);
  }
}
const [ana, ben] = ["ana@example.com", "ben@example.com"];
let key: string;
await check("the browser offers a virtual authenticator", async () => void (key = await authenticator()));
await check("add a passkey", async () => {
  await signUp(ana);
  await click("#passkey-add");
  await until("the passkey", async () => (await status()) === "Passkey added.");
  if ((await passkeysOf(ana)).length !== 1) throw new Error("not stored");
});
await check("the same device can't be added twice", async () => {
  await click("#passkey-add");
  await until("an error", async () => String(await status()).startsWith("Error:"));
  const n = (await passkeysOf(ana)).length;
  if (n !== 1) throw new Error(`${n} passkeys stored; message: ${await status()}`);
});
await check("sign in with only the passkey, twice", async () => {
  for (let i = 0; i < 2; i++) {
    await signOut();
    await click("#passkey-in");
    await until("sign-in", async () => (await who()) === ana);
  }
});
await check("a device that did not verify the person is refused", async () => {
  await signOut();
  await wd("POST", `${S}/webauthn/authenticator/${key}/uv`, { isUserVerified: false });
  await click("#passkey-in");
  await until("an error", async () => String(await status()).startsWith("Error:"));
  if (await who()) throw new Error("signed in");
  await wd("POST", `${S}/webauthn/authenticator/${key}/uv`, { isUserVerified: true });
});
await check("a second person's passkey signs in that person", async () => {
  await wd("DELETE", `${S}/webauthn/authenticator/${key}`);
  key = await authenticator();
  await signUp(ben);
  await click("#passkey-add");
  await until("the passkey", async () => (await status()) === "Passkey added.");
  await signOut();
  await click("#passkey-in");
  await until("sign-in", async () => (await who()) === ben);
});
await check("a removed passkey no longer signs in", async () => {
  const user = (await app.auth.getUserByEmail(ben))!;
  await app.auth.passkeys.remove(user.id, (await passkeysOf(ben))[0]!.id);
  await go(app.origin); // removing it also ended the session
  await until("the sign-in form", () => js('return !document.getElementById("out").hidden'));
  await click("#passkey-in");
  await until("an error", async () => String(await status()).startsWith("Error:"));
  if (await who()) throw new Error("signed in");
});
await wd("DELETE", S).catch(() => {});
await app.stop();
driver.kill();
console.log(failed ? `${failed} FAILED` : "ALL PASS");
process.exit(failed ? 1 : 0);
