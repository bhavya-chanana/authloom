import { expect, it } from "vitest";
import { bootAuthServer } from "./auth-server.js";

const PW = "correct horse battery 1";

it("an invited person whose account was never confirmed can set a password and sign in", async () => {
  const { auth, submit, mails } = await bootAuthServer();
  await auth.tenants.create({ id: "globex", name: "Globex" });
  const org = auth.tenant("globex");
  const email = "new@globex.example";
  await submit("/t/globex/sign-up", "/t/globex/sign-up", { email, password: "someone else typed this 1" });
  await org.signOutEverywhere((await org.getUserByEmail(email))!.id);
  await org.invitations.create({ email });
  const invite = mails.find((m) => m.kind === "invitation")!.token;

  const accepted = await submit(`/t/globex/invitations/accept?token=${invite}`, "/t/globex/invitations/accept", { token: invite, password: PW, name: "N" });
  expect(accepted.status).toBe(200);
  expect(accepted.text).toContain("/t/globex/forgot-password");
  const signIn = (password: string) => submit("/t/globex/sign-in/password", "/t/globex/sign-in", { email, password });
  expect((await signIn(PW)).status).toBe(401); // the link does not choose the password

  expect((await submit("/t/globex/forgot-password", "/t/globex/forgot-password", { email })).status).toBe(200);
  const reset = mails.find((m) => m.kind === "password-reset")!.token;
  const page = `/t/globex/reset-password?token=${reset}`;
  expect((await submit(page, "/t/globex/reset-password", { token: reset, password: "short" })).status).toBe(400);
  expect((await submit(page, "/t/globex/reset-password", { token: reset, password: PW })).status).toBe(200);
  const done = await signIn(PW);
  expect([done.status, done.headers.location]).toEqual([303, "/t/globex/"]);
});

it("asking for a new password answers the same for an unknown address", async () => {
  const { auth, submit, mails } = await bootAuthServer();
  await auth.tenants.create({ id: "globex", name: "Globex" });
  const r = await submit("/t/globex/forgot-password", "/t/globex/forgot-password", { email: "nobody@globex.example" });
  expect(r.status).toBe(200);
  expect(r.text).toContain("If this address can be used");
  expect(mails).toEqual([]);
});
