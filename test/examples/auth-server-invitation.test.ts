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

/** An organization that enforces single sign-on for its verified domain. */
async function bootSsoOrg() {
  const { auth, submit, mails, txt } = await bootAuthServer();
  await auth.tenants.create({ id: "globex", name: "Globex" });
  const org = auth.tenant("globex");
  const { domain, txtRecord } = await org.domains.add("globex.example");
  txt[txtRecord.name] = [[txtRecord.value]];
  await org.domains.verify(domain.id);
  const { id } = await org.sso.create({ name: "IdP", issuer: "https://idp.example", clientId: "c" });
  await auth.tenants.updateSettings("globex", { enforceSso: true });
  await org.rbac.createRole("member");
  return { auth, org, id, submit, mails };
}

it("where single sign-on is enforced, one press accepts the invitation and goes on to the identity provider", async () => {
  const { org, id, submit, mails } = await bootSsoOrg();
  await org.invitations.create({ email: "ivy@globex.example", roles: ["member"] });
  const token = mails.at(-1)!.token;
  const page = `/t/globex/invitations/accept?token=${token}`;

  // A password is refused before the invitation is used; the page offers the way without one.
  const refused = await submit(page, "/t/globex/invitations/accept", { token, password: PW });
  expect([refused.status, await org.getUserByEmail("ivy@globex.example")]).toEqual([403, null]);
  expect(refused.text).toContain("Accept and continue with single sign-on");

  const accepted = await submit(page, "/t/globex/invitations/accept", { token, sso: "1" });
  expect([accepted.status, accepted.headers.location]).toEqual([303, `/t/globex/sso/${id}`]);
  expect(String(accepted.headers["set-cookie"] ?? "")).not.toContain("idp.session=");
  expect(await org.rbac.getUserRoles((await org.getUserByEmail("ivy@globex.example"))!.id)).toEqual(["member"]);
});

it("where single sign-on is enforced, someone who already had an account also goes on to the identity provider", async () => {
  const { auth, org, id, submit, mails } = await bootSsoOrg();
  const email = "old@globex.example";
  await auth.tenants.updateSettings("globex", { enforceSso: false });
  await org.signUp({ email, password: "someone else typed this 1" });
  await auth.tenants.updateSettings("globex", { enforceSso: true });
  await org.invitations.create({ email, roles: ["member"] });
  const token = mails.at(-1)!.token;
  const accepted = await submit(`/t/globex/invitations/accept?token=${token}`, "/t/globex/invitations/accept", { token, sso: "1" });
  expect([accepted.status, accepted.headers.location]).toEqual([303, `/t/globex/sso/${id}`]);
  expect(await org.rbac.getUserRoles((await org.getUserByEmail(email))!.id)).toEqual(["member"]);
});
