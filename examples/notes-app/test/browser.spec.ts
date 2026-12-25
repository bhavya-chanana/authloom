import { createHmac, randomBytes } from "node:crypto";
import { createServer } from "node:http";
import { writeFileSync } from "node:fs";
import { expect, test, type Browser, type BrowserContext, type Page } from "@playwright/test";
import { start } from "../src/server.js";
import { startB2bStack, startStack, type B2bStack, type Stack } from "../../e2e/support/servers.js";
import { startFakeIdp, type FakeIdp } from "../../e2e/support/fake-idp.js";
import { outboxLink } from "../../e2e/support/outbox.js";

const PW = "violet kettle marble 42";
const unique = (tag: string, domain = "example.com") => `${tag}-${randomBytes(4).toString("hex")}@${domain}`;
const MONGO = process.env.MONGODB_URL ?? "mongodb://localhost:27017";

/** RFC 6238 code, `offset` steps from now. */
function totp(secret: string, offset = 0): string {
  const bits = [...secret].map((c) => "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567".indexOf(c).toString(2).padStart(5, "0")).join("");
  const key = Buffer.from(bits.match(/.{8}/g)!.map((b) => parseInt(b, 2)));
  const counter = Buffer.alloc(8);
  counter.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000) + offset));
  const h = createHmac("sha1", key).update(counter).digest();
  return String((h.readUInt32BE(h[19]! & 15) & 0x7fffffff) % 1_000_000).padStart(6, "0");
}

/** Fails the test on script errors and CSP violations. */
function watch(page: Page): string[] {
  const problems: string[] = [];
  page.on("pageerror", (e) => problems.push(`page error: ${e.message}`));
  page.on("console", (m) => /Content Security Policy|Refused to/i.test(m.text()) && problems.push(m.text()));
  return problems;
}

test("what browsers send as Origin with a form post, by referrer policy", async ({ page, browserName }) => {
  const seen: Record<string, string> = {};
  const server = createServer((req, res) => {
    const policy = new URL(req.url!, "http://x").searchParams.get("p")!;
    if (req.method === "POST") {
      seen[policy] = req.headers.origin ?? "(none)";
      return void res.end("ok");
    }
    res.writeHead(200, { "content-type": "text/html", "referrer-policy": policy }).end(`<form method="post" action="/?p=${policy}"><button>Go</button></form>`);
  });
  await new Promise<void>((r) => server.listen(4390, r));
  for (const p of ["no-referrer", "same-origin"]) {
    await page.goto(`http://localhost:4390/?p=${p}`);
    await page.getByRole("button", { name: "Go" }).click();
    await expect(page.getByText("ok")).toBeVisible();
  }
  server.close();
  console.log(`[${browserName}] Origin with a form post: ${JSON.stringify(seen)}`);
  expect(seen["same-origin"]).toBe("http://localhost:4390");
});

test.describe("notes app: MongoDB and ML-DSA-65", () => {
  let app: Awaited<ReturnType<typeof start>>;
  test.beforeAll(async ({ browserName }) => {
    app = await start({ port: 4300, mongodbUrl: MONGO, dbName: `notes_${browserName}_${randomBytes(3).toString("hex")}` });
  });
  test.afterAll(() => app.stop());

  const signUp = async (page: Page, email: string) => {
    await page.goto(app.origin);
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(PW);
    await page.getByRole("button", { name: "Create account" }).click();
    await expect(page.locator("#who")).toHaveText(email);
    await page.goto(`${app.origin}/?verify=${app.mail("verify", email)}`);
    await expect(page.getByRole("status")).toHaveText("Email confirmed.");
    await expect(page.locator("#who")).toHaveText(email); // confirming keeps this browser signed in
  };

  test("sign-up, email link, notes with a role, two-step verification, recovery code, sign-out", async ({ page, context }) => {
    const problems = watch(page);
    const email = unique("nina");
    await signUp(page, email);
    await expect(page.locator("#write")).toBeHidden(); // no role yet
    await app.auth.rbac.assignRole((await app.auth.getUserByEmail(email))!.id, "writer");
    await page.reload();
    await page.getByLabel("New note").fill("<b>first</b> note");
    await page.getByRole("button", { name: "Add" }).first().click();
    await expect(page.getByRole("listitem")).toHaveText(["<b>first</b> note"]);
    const cookie = (await context.cookies(app.origin)).find((c) => c.name.includes("session"))!;
    expect([cookie.httpOnly, cookie.sameSite]).toEqual([true, "Lax"]);
    expect(await page.evaluate(() => document.cookie)).toBe("");

    await page.getByRole("button", { name: "Set up two-step verification" }).click();
    const secret = (await page.locator("#secret").textContent({ timeout: 10_000 }))!;
    await expect(page.locator("#secret")).not.toBeEmpty();
    const shown = (await page.locator("#secret").textContent())!;
    await page.getByLabel("First code").fill(totp(shown || secret, -1));
    await page.getByRole("button", { name: "Turn on" }).click();
    await expect(page.getByRole("status")).toContainText("Two-step verification is on.");
    const recovery = (await page.getByRole("status").textContent())!.split("Recovery code: ")[1]!;

    for (const code of [totp(shown), recovery]) {
      await page.getByRole("button", { name: "Sign out" }).click();
      await expect(page.getByRole("status")).toHaveText("Signed out.");
      await page.getByLabel("Email").fill(email);
      await page.getByLabel("Password").fill(PW);
      await page.getByRole("button", { name: "Sign in", exact: true }).click();
      await page.getByLabel("Authenticator or recovery code").fill("000000");
      await page.getByRole("button", { name: "Verify" }).click();
      await expect(page.getByRole("status")).toHaveText("Error: INVALID_MFA_CODE");
      await page.getByLabel("Authenticator or recovery code").fill(code);
      await page.getByRole("button", { name: "Verify" }).click();
      await expect(page.locator("#who")).toHaveText(email);
    }
    expect(problems).toEqual([]);
  });

  test("magic link signs in, in another browser too", async ({ page, browser }) => {
    const email = unique("mag");
    await signUp(page, email);
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.getByLabel("Email").fill(email);
    await page.getByRole("button", { name: "Email me a link" }).click();
    await expect(page.getByRole("status")).toHaveText("Link sent.");
    await expect.poll(() => app.mail("magic", email)).toBeTruthy();
    const other = await (await browser.newContext()).newPage();
    await other.goto(`${app.origin}/?magic=${app.mail("magic", email)}`);
    await expect(other.locator("#who")).toHaveText(email);
    await page.goto(`${app.origin}/?magic=${app.mail("magic", email)}`);
    await expect(page.locator("#who")).toBeHidden(); // single use
  });

  test("passkey: add, sign in without a password, refused after removal", async ({ page, context, browserName }) => {
    test.skip(browserName !== "chromium", "only Chromium offers a virtual authenticator");
    const cdp = await context.newCDPSession(page);
    await cdp.send("WebAuthn.enable");
    await cdp.send("WebAuthn.addVirtualAuthenticator", { options: { protocol: "ctap2", transport: "internal", hasResidentKey: true, hasUserVerification: true, isUserVerified: true, automaticPresenceSimulation: true } });
    const email = unique("pat");
    await signUp(page, email);
    await page.getByRole("button", { name: "Add a passkey" }).click();
    await expect(page.getByRole("status")).toHaveText("Passkey added.");
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("status")).toHaveText("Signed out.");
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    await expect(page.locator("#who")).toHaveText(email);
    const user = (await app.auth.getUserByEmail(email))!;
    const [key] = await app.auth.passkeys.list(user.id);
    expect(key!.name).toBe("This browser");
    await app.auth.passkeys.remove(user.id, key!.id);
    await page.reload(); // removing a passkey ended the session
    await page.getByRole("button", { name: "Sign in with a passkey" }).click();
    await expect(page.getByRole("status")).toContainText("Error:");
  });

  test("Reader signs in through the notes app: consent, ML-DSA token, denied consent, single sign-on", async ({ page }) => {
    const email = unique("rita");
    await signUp(page, email);
    await page.getByRole("button", { name: "Sign out" }).click();
    await expect(page.getByRole("status")).toHaveText("Signed out.");
    await page.goto(app.readerOrigin);
    await page.getByRole("link", { name: "Sign in with Notes" }).click();
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(PW);
    await page.getByRole("button", { name: "Sign in", exact: true }).click();
    await expect(page.locator("#consent-text")).toContainText("Reader wants: openid");
    await page.getByRole("button", { name: "Deny" }).click();
    await expect(page).toHaveURL(new RegExp(`^${app.readerOrigin}/\\?failed=1`));
    await page.getByRole("link", { name: "Sign in with Notes" }).click();
    await page.getByRole("button", { name: "Allow" }).click();
    await expect(page.getByText(`Reading as ${email}`)).toBeVisible();
    await expect(page.locator("code")).toHaveText("ML-DSA-65");
  });
});

test.describe("sample login service and shop", () => {
  let stack: Stack;
  test.beforeAll(async () => {
    test.setTimeout(300_000);
    stack = await startStack();
  });
  test.afterAll(() => stack?.stop());

  test("sign-up, consent, profile, email confirmation, two-step sign-in, sign-out", async ({ page }) => {
    const problems = watch(page);
    const email = unique("sam");
    await page.goto(stack.app);
    await page.getByRole("link", { name: "Sign in" }).click();
    await page.getByRole("link", { name: "Create an account" }).click();
    await page.getByLabel("Name").fill("Sam Shopper");
    await page.getByLabel("Email").fill(email);
    await page.getByLabel(/^Password/).fill(PW);
    await page.getByRole("button", { name: "Create account" }).click();
    await page.getByRole("button", { name: "Allow" }).click();
    await expect(page).toHaveURL(`${stack.app}/profile`);
    await expect(page.getByText(email).first()).toBeVisible();

    await page.goto(outboxLink(stack.outboxDir, "verification", email));
    await page.getByRole("button", { name: "Confirm my email address" }).click();
    await expect(page.getByText("Email confirmed").first()).toBeVisible();

    await page.goto(`${stack.idp}/account`);
    await page.getByRole("button", { name: "Set up an authenticator app" }).click();
    const secret = /\b[A-Z2-7]{32,}\b/.exec(await page.locator("body").innerText())![0];
    await page.getByLabel("Code").fill(totp(secret, -1));
    await page.getByRole("button", { name: "Turn on" }).click();
    await page.goto(`${stack.idp}/`);
    await page.getByRole("button", { name: "Sign out" }).click();

    await page.goto(`${stack.idp}/sign-in`);
    await page.getByLabel("Email").fill(email);
    await page.getByLabel("Password").fill(PW);
    await page.getByRole("button", { name: "Sign in" }).click();
    await page.getByLabel("Code").fill(totp(secret));
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page.getByText(email).first()).toBeVisible();

    await page.goto(stack.app); // the shop's own session is still there
    await page.getByRole("button", { name: "Sign out" }).click();
    await page.goto(stack.app);
    await expect(page.getByRole("link", { name: "Sign in" })).toBeVisible();
    expect(problems).toEqual([]);
  });
});

test.describe("sample organizations: work email, invitation, single sign-on", () => {
  let stack: B2bStack;
  let idp: FakeIdp;
  test.beforeAll(async () => {
    test.setTimeout(120_000);
    idp = await startFakeIdp();
    stack = await startB2bStack();
  });
  test.afterAll(async () => {
    await stack?.stop();
    await idp?.stop();
  });

  const adminIn = async (page: Page, org: string) => {
    await page.goto(stack.app);
    await page.getByLabel("Work email").fill(`admin@${org}.example`);
    await page.getByRole("button", { name: "Continue" }).first().click();
    await page.getByLabel("Password").fill(stack.adminPassword);
    await page.getByRole("button", { name: "Sign in" }).click();
    await expect(page).toHaveURL(`${stack.app}/t/${org}`);
  };
  const invite = async (page: Page, org: string, email: string, role: string) => {
    await page.goto(`${stack.idp}/t/${org}/admin`);
    await page.getByLabel("Email").fill(email);
    await page.locator("select[name=role]").selectOption(role);
    await page.getByRole("button", { name: "Send invitation" }).click();
    await expect(page.getByText("Invitation sent.")).toBeVisible();
    return outboxLink(stack.outboxDir, "invitation", email);
  };
  const fresh = async (browser: Browser): Promise<[BrowserContext, Page]> => {
    const c = await browser.newContext();
    return [c, await c.newPage()];
  };

  test("admin signs in, creates a project and invites a member, who accepts with a password", async ({ page, browser }) => {
    const problems = watch(page);
    await adminIn(page, "acme");
    await page.getByLabel("Name").fill("Launch");
    await page.getByRole("button", { name: "Create project" }).click();
    await expect(page.getByText("Launch").first()).toBeVisible();
    // A domain counts only once its TXT record is published.
    await page.goto(`${stack.idp}/t/acme/admin/domains`);
    await page.getByLabel("Domain").fill("acme-labs.example");
    await page.getByRole("button", { name: "Add domain" }).click();
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page.getByText("TXT record was not found yet")).toBeVisible();
    const [name, value] = await page.locator("td code").allTextContents();
    writeFileSync(stack.dnsFile, JSON.stringify({ [name!]: [value!] }));
    await page.getByRole("button", { name: "Verify" }).click();
    await expect(page.getByText("Domain verified.")).toBeVisible();

    const email = unique("maya", "guest.example");
    const link = await invite(page, "acme", email, "member");
    const [context, guest] = await fresh(browser);
    await guest.goto(link);
    await guest.getByLabel("Name").fill("Maya");
    await guest.getByLabel(/^Password/).fill(PW);
    await guest.getByRole("button", { name: "Accept invitation" }).click();
    await expect(guest.getByText(email).first()).toBeVisible();
    await context.close();
    expect(problems).toEqual([]);
  });

  test("single sign-on required: an invited person accepts without a password and signs in at the company's provider", async ({ page, browser }) => {
    await adminIn(page, "globex");
    await page.goto(`${stack.idp}/t/globex/admin/sso`);
    await page.getByLabel("Name").fill("Company login");
    await page.getByLabel("Issuer").fill(idp.issuer);
    await page.getByLabel("Client ID").fill(idp.clientId);
    await page.getByLabel("Client secret").fill(idp.clientSecret);
    await page.getByRole("button", { name: "Add connection" }).click();
    await expect(page.getByText("Connection added.")).toBeVisible();
    const enable = page.getByRole("button", { name: "Enable" });
    if (await enable.count()) await enable.click();
    await expect(page.getByRole("cell", { name: "enabled", exact: true })).toBeVisible();
    const email = unique("ivy", "globex.example");
    const link = await invite(page, "globex", email, "member");
    await page.goto(`${stack.idp}/t/globex/admin/sso`);
    await page.getByLabel(/Require single sign-on/).check();
    await page.getByRole("button", { name: "Save policy" }).click();
    await expect(page).toHaveURL(/\/t\/globex\/sign-in/); // the admin's password session ends too

    idp.signInAs({ email, name: "Ivy Invited" });
    const [context, guest] = await fresh(browser);
    await guest.goto(link);
    await guest.getByLabel("Name").fill("Ivy Invited");
    await guest.getByLabel(/^Password/).fill(PW);
    await guest.getByRole("button", { name: "Accept invitation" }).click(); // refused: the company requires single sign-on
    await guest.getByRole("button", { name: "Accept and continue with single sign-on" }).click();
    await expect(guest.getByText(`Signed in as ${email}`)).toBeVisible();
    await context.close();
  });
});
