import { describe, expect, it } from "vitest";
import { decodeJwt } from "jose";
import { sha256Hex } from "../../src/core/crypto.js";
import { defaultTenantSettings } from "../../src/settings.js";
import { code, ok, PW, setup, signUpOk } from "./helpers.js";

async function twoTenants() {
  const s = setup();
  await s.auth.tenants.create({ id: "acme", name: "Acme" });
  return { ...s, acme: s.auth.tenant("acme") };
}

describe("tenant isolation", () => {
  it("the same email in two tenants is two unrelated users", async () => {
    const { auth, acme } = await twoTenants();
    const a = await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    const b = await signUpOk(acme.signUp({ email: "x@b.co", password: "another password" }));
    expect(a.user.id).not.toBe(b.user.id);
    expect(a.user.tenantId).toBe("default");
    expect(b.user.tenantId).toBe("acme");
    expect(await code(signUpOk(auth.signUp({ email: "x@b.co", password: PW })))).toBe("EMAIL_TAKEN");
    // passwords are per tenant user
    expect(await code(acme.signIn({ email: "x@b.co", password: PW }))).toBe("INVALID_CREDENTIALS");
    expect(await code(acme.signIn({ email: "x@b.co", password: "another password" }))).toBe("ok");
    expect((await auth.getUserByEmail("X@b.co"))?.id).toBe(a.user.id);
    expect((await acme.getUserByEmail("x@b.co"))?.id).toBe(b.user.id);
    expect((await acme.listUsers()).map((u) => u.id)).toEqual([b.user.id]);
  });

  it("getUser and user operations across tenants fail closed", async () => {
    const { auth, acme } = await twoTenants();
    const a = await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    expect(await acme.getUser(a.user.id)).toBeNull();
    expect(await code(acme.disableUser(a.user.id))).toBe("USER_NOT_FOUND");
    expect(await code(acme.deleteUser(a.user.id))).toBe("USER_NOT_FOUND");
    expect(await code(acme.updateUser(a.user.id, { name: "x" }))).toBe("USER_NOT_FOUND");
    expect(await code(acme.signOutEverywhere(a.user.id))).toBe("USER_NOT_FOUND");
    expect(await code(acme.createSession(a.user.id))).toBe("USER_NOT_FOUND");
    expect(await code(acme.issueTokens(a.user.id))).toBe("USER_NOT_FOUND");
    expect(await code(acme.completeSignIn(a.user.id, ["pwd"]))).toBe("USER_NOT_FOUND");
    expect(await code(acme.changePassword(a.user.id, PW, "brand new password"))).toBe("USER_NOT_FOUND");
    expect(await auth.getUser(a.user.id)).not.toBeNull();
  });

  it("sessions are tenant-bound", async () => {
    const { auth, acme } = await twoTenants();
    const a = await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    expect(a.session.tenantId).toBe("default");
    expect(await acme.validateSession(a.sessionToken)).toBeNull();
    await acme.signOut(a.sessionToken); // must not delete another tenant's session
    expect(await auth.validateSession(a.sessionToken)).not.toBeNull();
  });

  it("refresh tokens are tenant-bound and a cross-tenant attempt does not revoke the family", async () => {
    const { auth, acme } = await twoTenants();
    const a = await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    const t = await auth.issueTokens(a.user.id);
    expect(await code(acme.refresh(t.refreshToken))).toBe("INVALID_TOKEN");
    await acme.revokeRefreshToken(t.refreshToken);
    const next = await auth.refresh(t.refreshToken);
    expect(next.refreshToken).not.toBe(t.refreshToken);
  });

  it("access tokens carry tid/amr, use a per-tenant issuer, and are rejected elsewhere", async () => {
    const { auth, acme } = await twoTenants();
    const a = await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    const b = await signUpOk(acme.signUp({ email: "x@b.co", password: PW }));
    const ta = await auth.issueTokens(a.user.id, { role: "x", tid: "forged", amr: ["hwk"] }, { amr: ["pwd"] });
    const tb = await acme.issueTokens(b.user.id, undefined, { amr: ["pwd", "otp"] });
    const ca = decodeJwt(ta.accessToken);
    const cb = decodeJwt(tb.accessToken);
    expect(ca).toMatchObject({ iss: "https://auth.test", tid: "default", amr: ["pwd"], role: "x" });
    expect(cb).toMatchObject({ iss: "https://auth.test/t/acme", tid: "acme", amr: ["pwd", "otp"] });
    expect(auth.issuer).toBe("https://auth.test");
    expect(acme.issuer).toBe("https://auth.test/t/acme");
    expect((await auth.verifyAccessToken(ta.accessToken)).tid).toBe("default");
    expect((await acme.verifyAccessToken(tb.accessToken)).tid).toBe("acme");
    expect(await code(acme.verifyAccessToken(ta.accessToken))).toBe("INVALID_TOKEN");
    expect(await code(auth.verifyAccessToken(tb.accessToken))).toBe("INVALID_TOKEN");
  });

  it("amr is carried through refresh rotation", async () => {
    const { auth } = await twoTenants();
    const a = await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    const t1 = await auth.issueTokens(a.user.id, undefined, { amr: ["pwd", "otp"] });
    const t2 = await auth.refresh(t1.refreshToken);
    expect(decodeJwt(t2.accessToken).amr).toEqual(["pwd", "otp"]);
    const row = await auth.adapter.getRefreshTokenByHash(sha256Hex(t2.refreshToken));
    expect(row).toMatchObject({ tenantId: "default", clientId: null, scope: null, amr: ["pwd", "otp"] });
  });

  it("verification and reset tokens do not work in another tenant (and are not burned by the attempt)", async () => {
    const { auth, acme, mails } = await twoTenants();
    await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    expect(mails[0]).toMatchObject({ kind: "verify", tenantId: "default" });
    const token = mails[0]!.token;
    expect(await code(acme.verifyEmail(token))).toBe("INVALID_TOKEN");
    expect(await code(auth.verifyEmail(token))).toBe("ok");
    await auth.requestPasswordReset("x@b.co");
    const reset = mails.find((m) => m.kind === "reset")!.token;
    expect(await code(acme.resetPassword(reset, "brand new password"))).toBe("INVALID_TOKEN");
    expect(await code(auth.resetPassword(reset, "brand new password"))).toBe("ok");
  });

  it("rate-limit keys and events include the tenant", async () => {
    const s = setup({ rateLimit: { limits: { signIn: { limit: 1, windowSeconds: 60 } } } });
    await s.auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = s.auth.tenant("acme");
    await code(s.auth.signIn({ email: "x@b.co", password: "whatever-pw" }));
    expect(await code(s.auth.signIn({ email: "x@b.co", password: "whatever-pw" }))).toBe("RATE_LIMITED");
    // the same email in another tenant has its own budget
    expect(await code(acme.signIn({ email: "x@b.co", password: "whatever-pw" }))).toBe("INVALID_CREDENTIALS");
    expect(s.events.find((e) => e.type === "rate_limited")).toMatchObject({ tenantId: "default", key: "signIn:default:email:x@b.co:ip:-" });
    expect(s.events.find((e) => e.type === "user.sign_in_failed" && e.tenantId === "acme")).toBeTruthy();
  });
});

describe("tenant admin", () => {
  it("creates the default tenant on first use", async () => {
    const s = setup();
    expect((await s.auth.tenants.list()).map((t) => t.id)).toEqual(["default"]);
    expect(await s.auth.tenants.get("default")).toMatchObject({ id: "default", name: "Default" });
    // idempotent with a pre-existing default tenant
    const s2 = setup();
    await s2.adapter.createTenant({ id: "default", name: "Mine", metadata: {}, settings: defaultTenantSettings(), createdAt: new Date(), updatedAt: new Date() });
    await signUpOk(s2.auth.signUp({ email: "a@b.co", password: PW }));
    expect((await s2.auth.tenants.get("default"))?.name).toBe("Mine");
  });

  it("CRUD, validation and duplicates", async () => {
    const { auth } = setup();
    const t = await auth.tenants.create({ id: "acme", name: "Acme", metadata: { plan: "pro" } });
    expect(t).toMatchObject({ id: "acme", name: "Acme", metadata: { plan: "pro" } });
    expect(await code(auth.tenants.create({ id: "acme", name: "again" }))).toBe("TENANT_EXISTS");
    expect(await code(auth.tenants.create({ id: "default", name: "again" }))).toBe("TENANT_EXISTS");
    for (const bad of ["", "Acme", "-x", "a b", "a/b", "x".repeat(64)]) {
      expect(await code(auth.tenants.create({ id: bad, name: "n" }))).toBe("CONFIG_ERROR");
    }
    expect(await auth.tenants.get("nope")).toBeNull();
    const up = await auth.tenants.update("acme", { name: "Acme Inc" });
    expect(up.name).toBe("Acme Inc");
    expect(up.metadata).toEqual({ plan: "pro" });
    expect(await code(auth.tenants.update("nope", { name: "x" }))).toBe("TENANT_NOT_FOUND");
    expect((await auth.tenants.list()).map((x) => x.id).sort()).toEqual(["acme", "default"]);
  });

  it("tenant(id) fails lazily with TENANT_NOT_FOUND", async () => {
    const { auth } = setup();
    const ghost = auth.tenant("ghost"); // no throw yet
    expect(await code(ghost.signIn({ email: "a@b.co", password: PW }))).toBe("TENANT_NOT_FOUND");
    expect(await code(ghost.rbac.listRoles())).toBe("TENANT_NOT_FOUND");
    expect(await code(auth.tenant("Not Valid!").getUser("x"))).toBe("TENANT_NOT_FOUND");
    await auth.tenants.create({ id: "ghost", name: "Ghost" });
    expect(await ghost.getUser("x")).toBeNull();
    expect(auth.tenant("ghost")).toBe(ghost);
  });

  it("delete cascades and protects the default tenant", async () => {
    const { auth, adapter } = setup();
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = auth.tenant("acme");
    const u = await signUpOk(acme.signUp({ email: "x@b.co", password: PW }));
    await acme.rbac.createRole("admin", { permissions: ["*"] });
    await acme.rbac.assignRole(u.user.id, "admin");
    const tokens = await acme.issueTokens(u.user.id);
    const keep = await signUpOk(auth.signUp({ email: "x@b.co", password: PW }));
    await auth.tenants.delete("acme");
    expect(await auth.tenants.get("acme")).toBeNull();
    expect(await adapter.getUserById(u.user.id)).toBeNull();
    expect(await adapter.getSessionByTokenHash(sha256Hex(u.sessionToken))).toBeNull();
    expect(await adapter.getRefreshTokenByHash(sha256Hex(tokens.refreshToken))).toBeNull();
    expect(await adapter.listRoles("acme")).toEqual([]);
    expect(await code(acme.signIn({ email: "x@b.co", password: PW }))).toBe("TENANT_NOT_FOUND");
    expect(await auth.validateSession(keep.sessionToken)).not.toBeNull();
    expect(await code(auth.tenants.delete("default"))).toBe("CONFIG_ERROR");
    expect(await code(auth.tenants.delete("acme"))).toBe("TENANT_NOT_FOUND");
  });

  it("honours a custom defaultTenantId", async () => {
    const s = setup({ defaultTenantId: "main" });
    const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    expect(r.user.tenantId).toBe("main");
    expect(s.auth.tenantId).toBe("main");
    expect(await code(s.auth.tenants.delete("main"))).toBe("CONFIG_ERROR");
    expect(() => setup({ defaultTenantId: "Bad Id" })).toThrow();
  });
});

describe("MFA gate", () => {
  async function mfaUser() {
    const s = setup();
    const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.adapter.updateUser(r.user.id, { mfaEnabled: true });
    s.events.length = 0;
    return { ...s, userId: r.user.id };
  }

  it("password sign-in returns a challenge and a pending token, not a session", async () => {
    const s = await mfaUser();
    const r = await s.auth.signIn({ email: "a@b.co", password: PW });
    if (!r.mfaRequired) throw new Error("expected challenge");
    expect(r).not.toHaveProperty("sessionToken");
    expect(r).toMatchObject({ userId: s.userId, methods: ["totp", "recovery_code"] });
    expect(r.expiresAt.getTime()).toBe(s.clock.now().getTime() + 300_000);
    const row = await s.adapter.getVerificationToken(sha256Hex(r.mfaToken), "mfa_pending");
    expect(row).toMatchObject({ tenantId: "default", identifier: s.userId, data: { amr: ["pwd"] } });
    expect(await s.adapter.listSessionsByUser(s.userId)).toHaveLength(1); // only the sign-up session
    expect(s.events.map((e) => e.type)).toEqual(["user.mfa_challenged"]);
  });

  it("offers passkey as a method when the user has one, and honours pendingTtlSeconds", async () => {
    const s = setup({ mfa: { pendingTtlSeconds: 60 } });
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    await s.adapter.updateUser(u.id, { mfaEnabled: true });
    await s.adapter.createPasskey({
      id: "cred", userId: u.id, tenantId: "default", publicKey: "k", counter: 0, transports: [], deviceType: "singleDevice",
      backedUp: false, name: null, createdAt: new Date(), lastUsedAt: null,
    });
    const r = await s.auth.signIn({ email: "a@b.co", password: PW });
    if (!r.mfaRequired) throw new Error("expected challenge");
    expect(r.methods).toEqual(["totp", "recovery_code", "passkey"]);
    expect(r.expiresAt.getTime()).toBe(s.clock.now().getTime() + 60_000);
  });

  it("completeSignIn with hwk skips MFA; other methods are gated", async () => {
    const s = await mfaUser();
    const hw = await ok(s.auth.completeSignIn(s.userId, ["hwk"]));
    expect(hw.session.amr).toEqual(["hwk"]);
    expect(s.events.find((e) => e.type === "user.signed_in")).toMatchObject({ amr: ["hwk"], tenantId: "default" });
    for (const m of ["email", "oauth", "pwd"] as const) {
      expect((await s.auth.completeSignIn(s.userId, [m])).mfaRequired).toBe(true);
    }
  });

  it("without MFA, sign-in yields a session with amr and a signed_in event", async () => {
    const s = setup();
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const r = await ok(s.auth.signIn({ email: "a@b.co", password: PW }));
    expect(r.session.amr).toEqual(["pwd"]);
    expect(s.events.find((e) => e.type === "user.signed_in")).toMatchObject({ amr: ["pwd"] });
  });

  it("completeSignIn rejects disabled users", async () => {
    const s = await mfaUser();
    await s.auth.disableUser(s.userId);
    expect(await code(s.auth.completeSignIn(s.userId, ["hwk"]))).toBe("USER_DISABLED");
  });

});

describe("user admin", () => {
  it("setPassword only works for users without a password and applies the policy", async () => {
    const s = setup();
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    expect(await code(s.auth.setPassword(u.id, "brand new password"))).toBe("INVALID_REQUEST");
    await s.adapter.updateUser(u.id, { passwordHash: null });
    expect(await code(s.auth.setPassword(u.id, "short"))).toBe("WEAK_PASSWORD");
    await s.auth.setPassword(u.id, "brand new password");
    expect(await code(s.auth.signIn({ email: "a@b.co", password: "brand new password" }))).toBe("ok");
    expect(await code(s.auth.setPassword("missing", "brand new password"))).toBe("USER_NOT_FOUND");
  });

  it("updateUser, getUserByEmail and listUsers", async () => {
    const s = setup();
    const a = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    await signUpOk(s.auth.signUp({ email: "b@b.co", password: PW }));
    const up = await s.auth.updateUser(a.id, { name: "Ann", image: "http://i", metadata: { k: 1 } });
    expect(up).toMatchObject({ name: "Ann", image: "http://i", metadata: { k: 1 } });
    expect(up).not.toHaveProperty("passwordHash");
    expect(await s.auth.getUserByEmail("not an email")).toBeNull();
    expect((await s.auth.listUsers()).map((u) => u.email).sort()).toEqual(["a@b.co", "b@b.co"]);
    expect(await s.auth.listUsers({ limit: 1 })).toHaveLength(1);
  });

  it("disableUser kills sessions and refresh tokens; enableUser restores sign-in", async () => {
    const s = setup();
    const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    const t = await s.auth.issueTokens(r.user.id);
    await s.auth.disableUser(r.user.id);
    expect((await s.auth.getUser(r.user.id))?.disabledAt).not.toBeNull();
    expect(await s.auth.validateSession(r.sessionToken)).toBeNull();
    expect(await s.adapter.listSessionsByUser(r.user.id)).toHaveLength(0);
    expect(await code(s.auth.refresh(t.refreshToken))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("USER_DISABLED");
    await s.auth.enableUser(r.user.id);
    expect((await s.auth.getUser(r.user.id))?.disabledAt).toBeNull();
    expect(await code(s.auth.signIn({ email: "a@b.co", password: PW }))).toBe("ok");
  });

  it("deleteUser removes the user and everything hanging off it", async () => {
    const s = setup();
    const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    await s.auth.deleteUser(r.user.id);
    expect(await s.auth.getUser(r.user.id)).toBeNull();
    expect(await s.auth.validateSession(r.sessionToken)).toBeNull();
    expect(await code(s.auth.deleteUser(r.user.id))).toBe("USER_NOT_FOUND");
    await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW })); // email is free again
  });
});

describe("validateSession.extended", () => {
  it("is false until the session is due for extension, then true once", async () => {
    const s = setup({ session: { absoluteTtlSeconds: 90 * 86400 } }); // the default 30-day absolute end leaves nothing to extend
    const r = await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }));
    s.clock.advance(DAYMS / 2);
    expect((await s.auth.validateSession(r.sessionToken))?.extended).toBe(false);
    s.clock.advance(DAYMS);
    expect((await s.auth.validateSession(r.sessionToken))?.extended).toBe(true);
    expect((await s.auth.validateSession(r.sessionToken))?.extended).toBe(false);
  });
});
const DAYMS = 86_400_000;
