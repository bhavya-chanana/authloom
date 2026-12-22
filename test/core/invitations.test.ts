import { describe, expect, it } from "vitest";
import { sha256Hex } from "../../src/core/crypto.js";
import type { AcceptInvitationResult } from "../../src/index.js";
import { code, DAY, ok, PW, setup, signUpOk, markVerified } from "./helpers.js";

async function withTenant(over: Parameters<typeof setup>[0] = {}) {
  const s = setup(over);
  await s.auth.tenants.create({ id: "acme", name: "Acme" });
  const acme = s.auth.tenant("acme");
  await acme.rbac.createRole("member", { permissions: ["docs:read"] });
  await acme.rbac.createRole("admin", { permissions: ["*"] });
  return { ...s, acme };
}

/** Narrows an accept result to the session variant. */
function session(r: AcceptInvitationResult) {
  if (r.mfaRequired || r.signInRequired) throw new Error("unexpected MFA challenge or signInRequired");
  return r;
}

describe("invitations.create", () => {
  it("sends the token to the hook only, stores a hash, and returns the public invitation", async () => {
    const { acme, adapter, invites, events, clock } = await withTenant();
    const inviter = (await signUpOk(acme.signUp({ email: "boss@acme.com", password: PW }))).user;
    const inv = await acme.invitations.create({ email: "  New@Acme.com ", roles: ["member", "member", "admin"], invitedBy: inviter.id });

    expect(inv).toMatchObject({
      tenantId: "acme",
      email: "new@acme.com",
      roles: ["member", "admin"],
      invitedBy: inviter.id,
      status: "pending",
      acceptedAt: null,
      acceptedUserId: null,
      revokedAt: null,
    });
    expect(inv).not.toHaveProperty("tokenHash");
    expect(inv).not.toHaveProperty("token");
    expect(inv.expiresAt.getTime()).toBe(clock.now().getTime() + 7 * DAY);

    expect(invites).toHaveLength(1);
    const { token, invitation, tenantId } = invites[0]!;
    expect(tenantId).toBe("acme");
    expect(invitation).toEqual(inv);
    expect(invitation).not.toHaveProperty("tokenHash");
    expect(token).toMatch(/^[A-Za-z0-9_-]{43}$/);

    const row = (await adapter.getInvitation(inv.id))!;
    expect(row.tokenHash).toBe(sha256Hex(token));
    expect(JSON.stringify(row)).not.toContain(token);
    expect(JSON.stringify(events)).not.toContain(token);
    expect(events.find((e) => e.type === "invitation.created")).toEqual({
      type: "invitation.created",
      tenantId: "acme",
      invitationId: inv.id,
      email: "new@acme.com",
      roles: ["member", "admin"],
      invitedBy: inviter.id,
    });
  });

  it("honours expiresInSeconds and makes a fresh token each time", async () => {
    const { acme, invites, clock } = await withTenant();
    const a = await acme.invitations.create({ email: "a@acme.com", expiresInSeconds: 60 });
    expect(a.expiresAt.getTime()).toBe(clock.now().getTime() + 60_000);
    expect(a.roles).toEqual([]);
    expect(a.invitedBy).toBeNull();
    await acme.invitations.create({ email: "b@acme.com" });
    expect(invites[0]!.token).not.toBe(invites[1]!.token);
  });

  it("throws CONFIG_ERROR without hooks.sendInvitation and creates nothing", async () => {
    const { acme, adapter } = await withTenant({ hooks: {} });
    expect(await code(acme.invitations.create({ email: "a@acme.com" }))).toBe("CONFIG_ERROR");
    expect(await adapter.listInvitations("acme")).toEqual([]);
  });

  it("validates its input", async () => {
    const { auth, acme } = await withTenant();
    const other = (await signUpOk(auth.signUp({ email: "x@default.com", password: PW }))).user;
    expect(await code(acme.invitations.create({ email: "nope" }))).toBe("INVALID_EMAIL");
    expect(await code(acme.invitations.create({ email: "a@acme.com", roles: ["ghost"] }))).toBe("ROLE_NOT_FOUND");
    expect(await code(acme.invitations.create({ email: "a@acme.com", roles: "member" as unknown as string[] }))).toBe("INVALID_REQUEST");
    expect(await code(acme.invitations.create({ email: "a@acme.com", roles: [""] }))).toBe("INVALID_REQUEST");
    for (const bad of [0, -5, 1.5, NaN, 91 * 86_400, "60" as unknown as number]) {
      expect(await code(acme.invitations.create({ email: "a@acme.com", expiresInSeconds: bad }))).toBe("INVALID_REQUEST");
    }
    expect(await code(acme.invitations.create({ email: "a@acme.com", invitedBy: "nobody" }))).toBe("USER_NOT_FOUND");
    // an inviter from another tenant is not an inviter here
    expect(await code(acme.invitations.create({ email: "a@acme.com", invitedBy: other.id }))).toBe("USER_NOT_FOUND");
    expect(await acme.invitations.list()).toEqual([]);
  });

  it("rejects a second pending invitation for the same email, but allows one after revoke, expiry or acceptance", async () => {
    const { acme, clock, invites } = await withTenant();
    const first = await acme.invitations.create({ email: "dup@acme.com" });
    expect(await code(acme.invitations.create({ email: "DUP@acme.com" }))).toBe("INVITATION_EXISTS");
    await acme.invitations.revoke(first.id);
    const second = await acme.invitations.create({ email: "dup@acme.com", expiresInSeconds: 60 });
    expect(await code(acme.invitations.create({ email: "dup@acme.com" }))).toBe("INVITATION_EXISTS");
    clock.advance(61_000); // expired
    const third = await acme.invitations.create({ email: "dup@acme.com" });
    await acme.invitations.accept(invites.at(-1)!.token);
    const fourth = await acme.invitations.create({ email: "dup@acme.com" });
    expect(new Set([first.id, second.id, third.id, fourth.id]).size).toBe(4);
  });

  it("of two concurrent invitations for one email, exactly one is created and sent", async () => {
    const { acme, invites } = await withTenant();
    const results = await Promise.all([1, 2, 3].map(() => code(acme.invitations.create({ email: "race@acme.com" }))));
    expect(results.sort()).toEqual(["INVITATION_EXISTS", "INVITATION_EXISTS", "ok"]);
    expect(invites).toHaveLength(1);
    expect(await acme.invitations.list({ status: "pending" })).toHaveLength(1);
  });

  it("an expired invitation replaced by a new one still lists as expired and cannot be revived", async () => {
    const { acme, clock } = await withTenant();
    const old = await acme.invitations.create({ email: "x@acme.com", expiresInSeconds: 10 });
    clock.advance(11_000);
    await acme.invitations.create({ email: "x@acme.com" });
    expect((await acme.invitations.list()).find((i) => i.id === old.id)!.status).toBe("expired");
    expect(await code(acme.invitations.resend(old.id))).toBe("INVALID_REQUEST");
  });

  it("the same email can be invited to two tenants", async () => {
    const { auth, acme } = await withTenant();
    await auth.tenants.create({ id: "globex", name: "Globex" });
    await acme.invitations.create({ email: "shared@x.com" });
    expect(await code(auth.tenant("globex").invitations.create({ email: "shared@x.com" }))).toBe("ok");
  });

  it("does not leave a pending invitation behind when the hook fails, so a retry works", async () => {
    let fail = true;
    const sent: string[] = [];
    const { acme } = await withTenant({
      hooks: {
        sendInvitation: ({ token }) => {
          if (fail) throw new Error("smtp down");
          sent.push(token);
        },
      },
    });
    await expect(acme.invitations.create({ email: "a@acme.com" })).rejects.toThrow("smtp down");
    expect((await acme.invitations.list()).map((i) => i.status)).toEqual(["revoked"]);
    fail = false;
    await acme.invitations.create({ email: "a@acme.com" });
    expect(sent).toHaveLength(1);
  });
});

describe("invitations.list / revoke / resend", () => {
  it("lists every invitation with its status and filters by status", async () => {
    const { acme, clock, invites } = await withTenant();
    const pending = await acme.invitations.create({ email: "p@acme.com" });
    const revoked = await acme.invitations.create({ email: "r@acme.com" });
    const accepted = await acme.invitations.create({ email: "a@acme.com" });
    const expiring = await acme.invitations.create({ email: "e@acme.com", expiresInSeconds: 10 });
    await acme.invitations.revoke(revoked.id);
    await acme.invitations.accept(invites[2]!.token);
    clock.advance(11_000);
    const all = await acme.invitations.list();
    // ids within one millisecond have no defined order, so compare as a map
    expect(Object.fromEntries(all.map((i) => [i.id, i.status]))).toEqual({
      [pending.id]: "pending",
      [revoked.id]: "revoked",
      [accepted.id]: "accepted",
      [expiring.id]: "expired",
    });
    expect((await acme.invitations.list({ status: "expired" })).map((i) => i.id)).toEqual([expiring.id]);
    expect((await acme.invitations.list({ status: "pending" })).map((i) => i.id)).toEqual([pending.id]);
    expect(await code(acme.invitations.list({ status: "bogus" as never }))).toBe("INVALID_REQUEST");
    for (const i of all) expect(i).not.toHaveProperty("tokenHash");
  });

  it("never lists another tenant's invitations", async () => {
    const { auth, acme } = await withTenant();
    await acme.invitations.create({ email: "a@acme.com" });
    expect(await auth.invitations.list()).toEqual([]);
  });

  it("revoke is idempotent, emits once and kills the token", async () => {
    const { acme, invites, events } = await withTenant();
    const inv = await acme.invitations.create({ email: "a@acme.com" });
    const r1 = await acme.invitations.revoke(inv.id);
    expect(r1.status).toBe("revoked");
    const r2 = await acme.invitations.revoke(inv.id);
    expect(r2.revokedAt).toEqual(r1.revokedAt);
    expect(events.filter((e) => e.type === "invitation.revoked")).toEqual([{ type: "invitation.revoked", tenantId: "acme", invitationId: inv.id }]);
    expect(await code(acme.invitations.accept(invites[0]!.token))).toBe("INVALID_TOKEN");
  });

  it("revoke refuses an accepted invitation and unknown or foreign ids", async () => {
    const { auth, acme, invites } = await withTenant();
    const inv = await acme.invitations.create({ email: "a@acme.com" });
    await acme.invitations.accept(invites[0]!.token);
    expect(await code(acme.invitations.revoke(inv.id))).toBe("INVALID_REQUEST");
    expect(await code(acme.invitations.revoke("nope"))).toBe("INVITATION_NOT_FOUND");
    const pending = await acme.invitations.create({ email: "b@acme.com" });
    expect(await code(auth.invitations.revoke(pending.id))).toBe("INVITATION_NOT_FOUND"); // another tenant's id
    expect((await acme.invitations.list({ status: "pending" })).map((i) => i.id)).toEqual([pending.id]);
  });

  it("resend rotates the token and expiry: the old token dies, the new one works", async () => {
    const { acme, invites, clock } = await withTenant();
    const inv = await acme.invitations.create({ email: "a@acme.com", expiresInSeconds: 100 });
    clock.advance(50_000);
    const again = await acme.invitations.resend(inv.id, { expiresInSeconds: 3600 });
    expect(again.id).toBe(inv.id);
    expect(again.expiresAt.getTime()).toBe(clock.now().getTime() + 3_600_000);
    expect(invites).toHaveLength(2);
    expect(invites[1]!.token).not.toBe(invites[0]!.token);
    expect(invites[1]!.invitation.id).toBe(inv.id);
    expect(await code(acme.invitations.accept(invites[0]!.token))).toBe("INVALID_TOKEN");
    expect(await code(acme.invitations.accept(invites[1]!.token))).toBe("ok");
  });

  it("resend revives an expired invitation but not an accepted or revoked one", async () => {
    const { acme, invites, clock } = await withTenant();
    const expired = await acme.invitations.create({ email: "e@acme.com", expiresInSeconds: 10 });
    clock.advance(11_000);
    expect(await code(acme.invitations.accept(invites[0]!.token))).toBe("INVALID_TOKEN");
    expect((await acme.invitations.resend(expired.id)).status).toBe("pending");
    expect(await code(acme.invitations.accept(invites[1]!.token))).toBe("ok");
    expect(await code(acme.invitations.resend(expired.id))).toBe("INVALID_REQUEST"); // accepted now
    const revoked = await acme.invitations.create({ email: "r@acme.com" });
    await acme.invitations.revoke(revoked.id);
    expect(await code(acme.invitations.resend(revoked.id))).toBe("INVALID_REQUEST");
  });

  it("resend needs the hook, a valid ttl and an invitation of this tenant", async () => {
    const { auth, acme } = await withTenant();
    const inv = await acme.invitations.create({ email: "a@acme.com" });
    expect(await code(acme.invitations.resend(inv.id, { expiresInSeconds: -1 }))).toBe("INVALID_REQUEST");
    expect(await code(acme.invitations.resend("nope"))).toBe("INVITATION_NOT_FOUND");
    expect(await code(auth.invitations.resend(inv.id))).toBe("INVITATION_NOT_FOUND");
    const noHook = await withTenant({ hooks: {} });
    expect(await code(noHook.acme.invitations.resend("x"))).toBe("CONFIG_ERROR");
  });
});

describe("invitations.accept: new user", () => {
  it("creates a verified user with the roles, signs them in and marks the invitation accepted", async () => {
    const { acme, adapter, invites, events } = await withTenant();
    const inv = await acme.invitations.create({ email: "new@acme.com", roles: ["member", "admin"] });
    const r = session(await acme.invitations.accept(invites[0]!.token, { password: PW, name: "  Nina " }, { ip: "1.1.1.1" }));

    expect(r.created).toBe(true);
    expect(r.user).toMatchObject({ email: "new@acme.com", tenantId: "acme", name: "Nina", mfaEnabled: false });
    expect(r.user.emailVerifiedAt).toBeInstanceOf(Date);
    expect(r.user).not.toHaveProperty("passwordHash");
    expect(r.sessionToken).toBeTruthy();
    expect(r.session).toMatchObject({ userId: r.user.id, tenantId: "acme", amr: ["email"] });
    expect((await acme.validateSession(r.sessionToken))!.user.id).toBe(r.user.id);
    expect((await acme.rbac.getUserRoles(r.user.id)).sort()).toEqual(["admin", "member"]);
    expect(await acme.rbac.can(r.user.id, "docs:read")).toBe(true);

    const row = (await adapter.getInvitation(inv.id))!;
    expect(row.acceptedAt).not.toBeNull();
    expect(row.acceptedUserId).toBe(r.user.id);
    expect((await acme.invitations.list())[0]).toMatchObject({ status: "accepted", acceptedUserId: r.user.id });

    expect(events.map((e) => e.type)).toEqual(expect.arrayContaining(["invitation.created", "user.signed_up", "invitation.accepted", "user.signed_in"]));
    expect(events.find((e) => e.type === "user.signed_up")).toMatchObject({ method: "invitation", userId: r.user.id });
    expect(events.find((e) => e.type === "invitation.accepted")).toEqual({ type: "invitation.accepted", tenantId: "acme", invitationId: inv.id, userId: r.user.id, created: true });
    expect(JSON.stringify(events)).not.toContain(invites[0]!.token);
    // the password they chose works
    expect((await ok(acme.signIn({ email: "new@acme.com", password: PW }))).user.id).toBe(r.user.id);
  });

  it("works without a password (the user has none) and without a name", async () => {
    const { acme, invites } = await withTenant();
    await acme.invitations.create({ email: "nopw@acme.com" });
    const r = session(await acme.invitations.accept(invites[0]!.token));
    expect(r.user.name).toBeNull();
    expect(await code(acme.signIn({ email: "nopw@acme.com", password: PW }))).toBe("INVALID_CREDENTIALS");
  });

  it("checks the password policy before consuming, so a weak password does not burn the token", async () => {
    const { acme, invites } = await withTenant();
    await acme.invitations.create({ email: "a@acme.com" });
    const token = invites[0]!.token;
    expect(await code(acme.invitations.accept(token, { password: "short" }))).toBe("WEAK_PASSWORD");
    expect(await code(acme.invitations.accept(token, { password: 12345 as unknown as string }))).toBe("INVALID_REQUEST");
    expect(await code(acme.invitations.accept(token, { name: "x".repeat(201) }))).toBe("INVALID_REQUEST");
    expect((await acme.invitations.list())[0]!.status).toBe("pending");
    expect(await code(acme.invitations.accept(token, { password: PW }))).toBe("ok");
  });

  it("applies the configured password validator", async () => {
    const { acme, invites } = await withTenant({ password: { validate: (p) => (p.includes("password") ? "too common" : null) } });
    await acme.invitations.create({ email: "a@acme.com" });
    expect(await code(acme.invitations.accept(invites[0]!.token, { password: "my password is long" }))).toBe("WEAK_PASSWORD");
  });

  it("skips roles that were deleted after the invitation was sent", async () => {
    const { acme, invites } = await withTenant();
    await acme.invitations.create({ email: "a@acme.com", roles: ["member", "admin"] });
    await acme.rbac.deleteRole("admin");
    const r = session(await acme.invitations.accept(invites[0]!.token));
    expect(await acme.rbac.getUserRoles(r.user.id)).toEqual(["member"]);
  });
});

describe("invitations.accept: existing user", () => {
  it("adds the roles, verifies the email and ignores the profile fields", async () => {
    const { acme, invites, events } = await withTenant();
    const u = (await signUpOk(acme.signUp({ email: "me@acme.com", password: PW }))).user;
    await acme.invitations.create({ email: "me@acme.com", roles: ["member"] });
    const r = await acme.invitations.accept(invites[0]!.token, { password: "another long password", name: "Ignored" });
    expect(r.created).toBe(false);
    expect(r.user.id).toBe(u.id);
    expect(r.user.emailVerifiedAt).toBeInstanceOf(Date);
    expect(r.user.name).toBeNull(); // existing profile untouched
    expect(await acme.rbac.getUserRoles(u.id)).toEqual(["member"]);
    expect(events.some((e) => e.type === "invitation.accepted" && e.created === false)).toBe(true);
    expect(events.some((e) => e.type === "user.signed_up" && e.method === "invitation")).toBe(false);
  });

  it("does not touch the password of an already verified user", async () => {
    const { acme, adapter, invites } = await withTenant();
    const u = (await signUpOk(acme.signUp({ email: "me@acme.com", password: PW }))).user;
    await adapter.updateUser(u.id, { emailVerifiedAt: new Date() });
    const before = (await adapter.getUserById(u.id))!.passwordHash;
    await acme.invitations.create({ email: "me@acme.com", roles: ["member"] });
    await acme.invitations.accept(invites[0]!.token, { password: "another long password" });
    expect((await adapter.getUserById(u.id))!.passwordHash).toBe(before);
    expect((await ok(acme.signIn({ email: "me@acme.com", password: PW }))).user.id).toBe(u.id);
    expect(await code(acme.signIn({ email: "me@acme.com", password: "another long password" }))).toBe("INVALID_CREDENTIALS");
  });

  it("an unverified registrant of the address loses their password, factors and sessions (pre-hijack defence)", async () => {
    const { acme, adapter, invites } = await withTenant();
    const attacker = await signUpOk(acme.signUp({ email: "victim@acme.com", password: "attacker password 1" }));
    await adapter.updateUser(attacker.user.id, { mfaEnabled: true });
    await acme.invitations.create({ email: "victim@acme.com", roles: ["member"] });
    const r = await acme.invitations.accept(invites[0]!.token);
    expect(r).toMatchObject({ signInRequired: true, created: false });
    expect(r.user.id).toBe(attacker.user.id);
    expect(r.user.mfaEnabled).toBe(false);
    expect(await code(acme.signIn({ email: "victim@acme.com", password: "attacker password 1" }))).toBe("INVALID_CREDENTIALS");
    expect(await acme.validateSession(attacker.sessionToken)).toBeNull();
    expect(await adapter.listSessionsByUser(attacker.user.id)).toEqual([]);
    expect((await adapter.getUserById(r.user.id))!.passwordHash).toBeNull();
  });

  it("a password sign-in racing the acceptance does not keep its session", async () => {
    const { acme, adapter, invites } = await withTenant();
    const attacker = await signUpOk(acme.signUp({ email: "victim@acme.com", password: "attacker password 1" }));
    await acme.invitations.create({ email: "victim@acme.com", roles: ["member"] });
    // Run the whole acceptance after the sign-in has verified the password but before it writes its session.
    const create = adapter.createSession.bind(adapter);
    let accepted = false;
    adapter.createSession = async (sess) => {
      if (!accepted && sess.userId === attacker.user.id) {
        accepted = true;
        await acme.invitations.accept(invites[0]!.token);
      }
      return create(sess);
    };
    expect(await code(acme.signIn({ email: "victim@acme.com", password: "attacker password 1" }))).toBe("INVALID_CREDENTIALS");
    adapter.createSession = create;
    const left = await adapter.listSessionsByUser(attacker.user.id);
    expect(left).toEqual([]); // the acceptance creates none and the racing sign-in's is revoked
  });

  it("removes OAuth identities the unverified registrant linked before acceptance", async () => {
    const { acme, adapter, invites } = await withTenant();
    const attacker = await signUpOk(acme.signUp({ email: "victim@acme.com", password: "attacker password 1" }));
    const t = new Date();
    await adapter.createAccount({
      id: "acct-1",
      userId: attacker.user.id,
      tenantId: "acme",
      provider: "github",
      providerAccountId: "attacker-gh",
      accessToken: null,
      refreshToken: null,
      expiresAt: null,
      scope: null,
      createdAt: t,
    });
    await acme.invitations.create({ email: "victim@acme.com", roles: ["member"] });
    await acme.invitations.accept(invites[0]!.token);
    expect(await adapter.getAccount("acme", "github", "attacker-gh")).toBeNull();
    expect(await adapter.listAccountsByUser(attacker.user.id)).toEqual([]);
  });

  it("revokes user-bound API keys and unused authorization codes of the unverified registrant", async () => {
    const { acme, adapter, invites } = await withTenant();
    const attacker = await signUpOk(acme.signUp({ email: "victim@acme.com", password: "attacker password 1" }));
    // Seeded the way pre-existing data looks: creating a key for an unverified user is refused now.
    await markVerified(adapter, attacker.user.id);
    const { key } = await acme.apiKeys.create({ name: "mine", userId: attacker.user.id });
    await adapter.updateUser(attacker.user.id, { emailVerifiedAt: null });
    const svc = await acme.apiKeys.create({ name: "service" });
    const t = new Date();
    await adapter.createAuthorizationCode({
      codeHash: "h1",
      clientId: "c1",
      userId: attacker.user.id,
      tenantId: "acme",
      redirectUri: "https://app.example/cb",
      scope: "openid",
      codeChallenge: "x",
      codeChallengeMethod: "S256",
      nonce: null,
      authTime: t,
      amr: ["pwd"],
      sessionId: null,
      expiresAt: new Date(t.getTime() + 60_000),
      usedAt: null,
      familyId: null,
      createdAt: t,
    });
    await acme.invitations.create({ email: "victim@acme.com", roles: ["member"] });
    await acme.invitations.accept(invites[0]!.token);
    expect(await code(acme.apiKeys.verify(key))).toBe("INVALID_API_KEY");
    expect(await code(acme.apiKeys.verify(svc.key))).toBe("ok"); // service keys are not the user's
    expect((await adapter.getAuthorizationCode("h1"))!.usedAt).not.toBeNull();
  });

  it("an unverified existing user gets no password from the link and signs in after a reset", async () => {
    const { acme, invites, mails } = await withTenant();
    await signUpOk(acme.signUp({ email: "u@acme.com", password: "attacker password 1" }));
    await acme.invitations.create({ email: "u@acme.com" });
    await acme.invitations.accept(invites[0]!.token, { password: PW });
    expect(await code(acme.signIn({ email: "u@acme.com", password: "attacker password 1" }))).toBe("INVALID_CREDENTIALS");
    expect(await code(acme.signIn({ email: "u@acme.com", password: PW }))).toBe("INVALID_CREDENTIALS");
    await acme.requestPasswordReset("u@acme.com");
    await acme.resetPassword(mails.at(-1)!.token, "a password I chose 1");
    expect(await code(acme.signIn({ email: "u@acme.com", password: "a password I chose 1" }))).toBe("ok");
  });

  it("rejects a disabled user without consuming the invitation", async () => {
    const { acme, invites } = await withTenant();
    const u = (await signUpOk(acme.signUp({ email: "d@acme.com", password: PW }))).user;
    await acme.disableUser(u.id);
    await acme.invitations.create({ email: "d@acme.com", roles: ["member"] });
    expect(await code(acme.invitations.accept(invites[0]!.token))).toBe("USER_DISABLED");
    expect(await acme.rbac.getUserRoles(u.id)).toEqual([]);
    expect((await acme.invitations.list())[0]!.status).toBe("pending");
    await acme.enableUser(u.id);
    expect(await code(acme.invitations.accept(invites[0]!.token))).toBe("ok");
  });

  it("an existing unverified user joins and is asked to sign in: no session, and a password sent along is ignored", async () => {
    const { acme, adapter, invites } = await withTenant();
    const a = (await signUpOk(acme.signUp({ email: "a@acme.com", password: "attacker password 1" }))).user;
    const b = (await signUpOk(acme.signUp({ email: "b@acme.com", password: "attacker password 1" }))).user;
    await acme.invitations.create({ email: "a@acme.com", roles: ["member"] });
    await acme.invitations.create({ email: "b@acme.com", roles: ["member"] });
    for (const [u, opts] of [[a, undefined], [b, { password: PW }]] as const) {
      const r = await acme.invitations.accept(invites.find((i) => i.invitation.email === u.email)!.token, opts);
      expect(r).toMatchObject({ signInRequired: true, mfaRequired: false, created: false, user: { id: u.id } });
      expect(r).not.toHaveProperty("sessionToken");
      expect(r).not.toHaveProperty("mfaToken");
      expect(await acme.rbac.getUserRoles(u.id)).toEqual(["member"]);
      expect((await adapter.getUserById(u.id))!.emailVerifiedAt).toBeInstanceOf(Date);
      expect(await adapter.listSessionsByUser(u.id)).toEqual([]);
    }
    // The holder of the link must not be able to choose a password for an account that already existed.
    expect((await adapter.getUserById(b.id))!.passwordHash).toBeNull();
    expect(await code(acme.signIn({ email: "b@acme.com", password: PW }))).toBe("INVALID_CREDENTIALS");
  });

  it("a user who registers while the invitation is being accepted does not get the password sent with it", async () => {
    const { acme, adapter, invites } = await withTenant();
    await acme.invitations.create({ email: "race@acme.com" });
    const consume = adapter.consumeInvitation.bind(adapter);
    adapter.consumeInvitation = async (...a) => {
      await signUpOk(acme.signUp({ email: "race@acme.com", password: "registrant password 1" }));
      return consume(...a);
    };
    expect(await acme.invitations.accept(invites[0]!.token, { password: PW })).toMatchObject({ signInRequired: true, created: false });
    expect(await code(acme.signIn({ email: "race@acme.com", password: PW }))).toBe("INVALID_CREDENTIALS");
  });

  it("accepting clears a sign-in lock left on the unverified account", async () => {
    const { acme, adapter, invites } = await withTenant();
    const u = (await signUpOk(acme.signUp({ email: "l@acme.com", password: PW }))).user;
    await adapter.updateUser(u.id, { failedSignIns: 12, signInLockedAt: new Date() });
    await acme.invitations.create({ email: "l@acme.com" });
    await acme.invitations.accept(invites[0]!.token);
    expect(await adapter.getUserById(u.id)).toMatchObject({ failedSignIns: 0, signInLockedAt: null });
    await acme.setPassword(u.id, "a brand new password 1");
    expect((await ok(acme.signIn({ email: "l@acme.com", password: "a brand new password 1" }))).user.id).toBe(u.id);
  });

  it("an existing verified user joins and is asked to sign in: no session, no MFA challenge", async () => {
    const { acme, adapter, invites } = await withTenant();
    const u = (await signUpOk(acme.signUp({ email: "m@acme.com", password: PW }))).user;
    await adapter.updateUser(u.id, { emailVerifiedAt: new Date(), mfaEnabled: true });
    await acme.invitations.create({ email: "m@acme.com", roles: ["member"] });
    const r = await acme.invitations.accept(invites[0]!.token);
    expect(r).toMatchObject({ signInRequired: true, mfaRequired: false, created: false, user: { id: u.id } });
    expect(r).not.toHaveProperty("sessionToken");
    expect(r).not.toHaveProperty("mfaToken");
    expect(await acme.rbac.getUserRoles(u.id)).toEqual(["member"]);
  });
});

describe("invitations.accept: tokens", () => {
  it("is single use: the second accept fails", async () => {
    const { acme, invites } = await withTenant();
    await acme.invitations.create({ email: "a@acme.com" });
    await acme.invitations.accept(invites[0]!.token);
    expect(await code(acme.invitations.accept(invites[0]!.token))).toBe("INVALID_TOKEN");
  });

  it("is atomic: of 8 concurrent accepts exactly one wins and one user exists", async () => {
    const { acme, invites } = await withTenant();
    await acme.invitations.create({ email: "race@acme.com", roles: ["member"] });
    const results = await Promise.all(
      Array.from({ length: 8 }, () => acme.invitations.accept(invites[0]!.token).then((r) => r, (e: { code: string }) => e.code)),
    );
    expect(results.filter((r) => typeof r !== "string")).toHaveLength(1);
    expect(results.filter((r) => r === "INVALID_TOKEN")).toHaveLength(7);
    expect((await acme.listUsers()).filter((u) => u.email === "race@acme.com")).toHaveLength(1);
  });

  it("gives the same INVALID_TOKEN for unknown, malformed, expired, revoked and used tokens", async () => {
    const { acme, invites, clock } = await withTenant();
    const used = await acme.invitations.create({ email: "used@acme.com" });
    await acme.invitations.accept(invites[0]!.token);
    const revoked = await acme.invitations.create({ email: "revoked@acme.com" });
    await acme.invitations.revoke(revoked.id);
    await acme.invitations.create({ email: "old@acme.com", expiresInSeconds: 5 });
    clock.advance(6_000);
    const failures: unknown[] = [];
    for (const token of ["nope", "", invites[0]!.token, invites[1]!.token, invites[2]!.token, undefined as unknown as string, 42 as unknown as string]) {
      failures.push(await acme.invitations.accept(token).catch((e: unknown) => e));
    }
    for (const f of failures) {
      expect(f).toMatchObject({ code: "INVALID_TOKEN", message: "Invalid token", status: 401 });
    }
    expect(used.id).toBeTruthy();
  });

  it("a token of one tenant cannot be used in another, and is not burned by the attempt", async () => {
    const { auth, acme, invites } = await withTenant();
    await acme.invitations.create({ email: "a@acme.com", roles: ["member"] });
    expect(await code(auth.invitations.accept(invites[0]!.token))).toBe("INVALID_TOKEN");
    await auth.tenants.create({ id: "globex", name: "Globex" });
    expect(await code(auth.tenant("globex").invitations.accept(invites[0]!.token))).toBe("INVALID_TOKEN");
    expect((await acme.invitations.list())[0]!.status).toBe("pending");
    expect(await auth.listUsers()).toEqual([]);
    expect(await code(acme.invitations.accept(invites[0]!.token))).toBe("ok");
  });

  it("rate limits attempts per IP (the invitation action)", async () => {
    const { acme } = await withTenant({ rateLimit: { limits: { invitation: { limit: 3, windowSeconds: 60 } } } });
    for (let i = 0; i < 3; i++) expect(await code(acme.invitations.accept("bad", {}, { ip: "9.9.9.9" }))).toBe("INVALID_TOKEN");
    expect(await code(acme.invitations.accept("bad", {}, { ip: "9.9.9.9" }))).toBe("RATE_LIMITED");
    expect(await code(acme.invitations.accept("bad", {}, { ip: "8.8.8.8" }))).toBe("INVALID_TOKEN");
    expect(await code(acme.invitations.accept("bad"))).toBe("INVALID_TOKEN"); // no ip: nothing to key on
  });

  it("a deleted tenant takes its invitations with it", async () => {
    const { auth, acme, invites, adapter } = await withTenant();
    await acme.invitations.create({ email: "a@acme.com" });
    await auth.tenants.delete("acme");
    expect(await adapter.getInvitationByTokenHash(sha256Hex(invites[0]!.token))).toBeNull();
  });
});
