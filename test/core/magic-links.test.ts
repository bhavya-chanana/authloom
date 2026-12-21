import { describe, expect, it } from "vitest";
import { sha256Hex } from "../../src/core/crypto.js";
import { code, ok, PW, setup, signUpOk } from "./helpers.js";

describe("magic links", () => {
  it("signs in an existing user, verifies the email, and is single-use", async () => {
    const s = setup();
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    expect(u.emailVerifiedAt).toBeNull();
    await s.auth.magicLinks.request(" A@B.co ", { ip: "1.1.1.1" });
    expect(s.magic).toHaveLength(1);
    expect(s.magic[0]).toMatchObject({ tenantId: "default", email: "a@b.co", hasUser: true });
    const row = await s.adapter.getVerificationToken(sha256Hex(s.magic[0]!.token), "magic_link");
    expect(row).toMatchObject({ identifier: u.id, data: null, tenantId: "default" });
    expect(row!.expiresAt.getTime()).toBe(s.clock.now().getTime() + 900_000);
    const r = await ok(s.auth.magicLinks.verify(s.magic[0]!.token));
    expect(r.user.id).toBe(u.id);
    expect(r.user.emailVerifiedAt).not.toBeNull();
    expect(r.session.amr).toEqual(["email"]);
    expect((await s.adapter.getUserById(u.id))?.emailVerifiedAt).not.toBeNull();
    expect(s.events.map((e) => e.type)).toContain("user.email_verified");
    expect(await code(s.auth.magicLinks.verify(s.magic[0]!.token))).toBe("INVALID_TOKEN");
  });

  it("clears credentials set on an unverified account before its owner proved the inbox", async () => {
    const s = setup();
    // someone registers the address with their own password and keeps a session
    const pre = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.magicLinks.request("a@b.co");
    await ok(s.auth.magicLinks.verify(s.magic[0]!.token));
    expect((await s.adapter.getUserById(pre.user.id))?.passwordHash).toBeNull();
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("INVALID_CREDENTIALS");
    if (pre.sessionToken) expect(await s.auth.validateSession(pre.sessionToken)).toBeNull();
  });

  it("a newer request invalidates the older link", async () => {
    const s = setup();
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.magicLinks.request("a@b.co");
    await s.auth.magicLinks.request("a@b.co");
    expect(await code(s.auth.magicLinks.verify(s.magic[0]!.token))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.magicLinks.verify(s.magic[1]!.token))).toBe("ok");
  });

  it("unknown email: silent without allowSignUp", async () => {
    const s = setup();
    await s.auth.magicLinks.request("nobody@b.co");
    await s.auth.magicLinks.request("not-an-email");
    expect(s.magic).toHaveLength(0);
  });

  it("unknown email with allowSignUp creates a verified password-less user on verify", async () => {
    const s = setup({ magicLink: { allowSignUp: true } });
    await s.auth.magicLinks.request("New@B.co");
    expect(s.magic[0]).toMatchObject({ email: "new@b.co", hasUser: false });
    const row = await s.adapter.getVerificationToken(sha256Hex(s.magic[0]!.token), "magic_link");
    expect(row).toMatchObject({ identifier: "new@b.co", data: { signUp: true } });
    expect(await s.auth.getUserByEmail("new@b.co")).toBeNull();
    const r = await ok(s.auth.magicLinks.verify(s.magic[0]!.token));
    expect(r.user).toMatchObject({ email: "new@b.co", tenantId: "default" });
    expect(r.user.emailVerifiedAt).not.toBeNull();
    expect((await s.adapter.getUserById(r.user.id))?.passwordHash).toBeNull();
    expect(s.events.find((e) => e.type === "user.signed_up")).toMatchObject({ method: "magic_link", userId: r.user.id });
    expect(r.session.amr).toEqual(["email"]);
  });

  it("sign-up links use the user registered meanwhile", async () => {
    const s = setup({ magicLink: { allowSignUp: true } });
    await s.auth.magicLinks.request("new@b.co");
    const other = (await signUpOk(s.auth.signUp({ email: "new@b.co", password: PW }))).user;
    const r = await ok(s.auth.magicLinks.verify(s.magic[0]!.token));
    expect(r.user.id).toBe(other.id);
    expect(r.user.emailVerifiedAt).not.toBeNull();
  });

  it("expires", async () => {
    const s = setup();
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.magicLinks.request("a@b.co");
    s.clock.advance(901_000);
    expect(await code(s.auth.magicLinks.verify(s.magic[0]!.token))).toBe("TOKEN_EXPIRED");
    expect(await code(s.auth.magicLinks.verify(s.magic[0]!.token))).toBe("INVALID_TOKEN");
    const s2 = setup({ magicLink: { tokenTtlSeconds: 60 } });
    await signUpOk(s2.auth.signUp({ email: "a@b.co", password: PW }));
    await s2.auth.magicLinks.request("a@b.co");
    s2.clock.advance(61_000);
    expect(await code(s2.auth.magicLinks.verify(s2.magic[0]!.token))).toBe("TOKEN_EXPIRED");
  });

  it("rejects garbage tokens, tokens of another tenant, disabled users", async () => {
    const s = setup();
    await s.auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = s.auth.tenant("acme");
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    expect(await code(s.auth.magicLinks.verify("nope"))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.magicLinks.verify(""))).toBe("INVALID_TOKEN");
    await s.auth.magicLinks.request("a@b.co");
    expect(await code(acme.magicLinks.verify(s.magic[0]!.token))).toBe("INVALID_TOKEN");
    // not burned by the wrong tenant
    expect(await code(s.auth.magicLinks.verify(s.magic[0]!.token))).toBe("ok");
    // the same email in another tenant is a different (here: unknown) user
    await acme.magicLinks.request("a@b.co");
    expect(s.magic).toHaveLength(1);
    await s.auth.magicLinks.request("a@b.co");
    await s.auth.disableUser(u.id);
    expect(await code(s.auth.magicLinks.verify(s.magic[1]!.token))).toBe("INVALID_TOKEN"); // disabling now deletes pending links
    await s.auth.magicLinks.request("a@b.co"); // disabled: silently nothing
    expect(s.magic).toHaveLength(2);
  });

  it("applies the MFA gate", async () => {
    const s = setup();
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    // a verified account keeps its factors (an unverified one is scrubbed, see above)
    await s.adapter.updateUser(u.id, { mfaEnabled: true, emailVerifiedAt: s.clock.now() });
    await s.auth.magicLinks.request("a@b.co");
    const r = await s.auth.magicLinks.verify(s.magic[0]!.token);
    expect(r.mfaRequired).toBe(true);
    if (r.mfaRequired) {
      const row = await s.adapter.getVerificationToken(sha256Hex(r.mfaToken), "mfa_pending");
      expect(row?.data).toEqual({ amr: ["email"] });
    }
  });

  it("is rate limited per ip and per email, and needs the hook", async () => {
    const s = setup({ rateLimit: { limits: { magicLink: { limit: 2, windowSeconds: 60 } } } });
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.magicLinks.request("a@b.co", { ip: "1.1.1.1" });
    await s.auth.magicLinks.request("a@b.co", { ip: "2.2.2.2" });
    expect(await code(s.auth.magicLinks.request("a@b.co", { ip: "3.3.3.3" }))).toBe("RATE_LIMITED");
    await s.auth.magicLinks.request("c@b.co", { ip: "1.1.1.1" }); // second use of that ip
    expect(await code(s.auth.magicLinks.request("d@b.co", { ip: "1.1.1.1" }))).toBe("RATE_LIMITED");
    const none = setup({ hooks: {} });
    expect(await code(none.auth.magicLinks.request("a@b.co"))).toBe("CONFIG_ERROR");
  });
});
