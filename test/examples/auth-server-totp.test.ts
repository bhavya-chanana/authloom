import { expect, it } from "vitest";
import { base32Decode, hotp, totpStep } from "../../src/core/totp.js";
import { bootAuthServer } from "./auth-server.js";

it("turning on two-step verification keeps the person signed in", async () => {
  const { auth, browser, submit } = await bootAuthServer();
  await submit("/sign-up", "/sign-up", { email: "a@b.co", password: "correct horse battery 1" });
  await auth.adapter.updateUser((await auth.getUserByEmail("a@b.co"))!.id, { emailVerifiedAt: new Date() });
  const setup = (await submit("/account", "/account/totp/start", {})).text;
  const factorId = /name="factorId" value="([^"]+)"/.exec(setup)![1]!;
  const secret = /\b([A-Z2-7]{32})\b/.exec(setup)![1]!;
  const done = await submit("/account", "/account/totp/confirm", { factorId, code: hotp(base32Decode(secret), totpStep(new Date())) });
  expect(done.status).toBe(200);
  expect((await browser.get("/account")).status).toBe(200);
});
