import { expect, it } from "vitest";
import { bootAuthServer } from "./auth-server.js";

const PW = "correct horse battery 1";

it("a new sign-up confirms their email from the account page, stays signed in, and can then set up two-step verification", async () => {
  const { browser, submit, mails } = await bootAuthServer();
  await submit("/sign-up", "/sign-up", { email: "a@b.co", password: PW });
  const early = await submit("/account", "/account/totp/start", {});
  expect(early.status).toBe(403);
  expect(early.text).toContain("Confirm your email address first");

  expect((await submit("/account", "/account/verify-email", {})).text).toContain("We sent you a confirmation link");
  const token = mails.filter((m) => m.kind === "verification").at(-1)!.token;
  expect((await submit(`/verify-email?token=${token}`, "/verify-email", { token })).text).toContain("Email confirmed");
  expect((await browser.get("/account")).status).toBe(200); // still signed in
  const sent = mails.length; // the button in a stale tab
  expect((await submit("/account", "/account/verify-email", {})).text).toContain("already confirmed");
  expect(mails.length).toBe(sent);
  expect((await submit("/account", "/account/totp/start", {})).text).toContain('name="factorId"');
  expect((await submit(`/verify-email?token=${token}`, "/verify-email", { token })).status).toBeGreaterThanOrEqual(400); // single use
});
