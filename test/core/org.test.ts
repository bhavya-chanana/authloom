import { describe, expect, it } from "vitest";
import { emailDomain, normalizeDomain } from "../../src/core/org.js";
import { defaultTenantSettings, resolveTenantSettings } from "../../src/settings.js";
import { code, PW, setup, signUpOk } from "./helpers.js";

/** A fake DNS that serves one TXT answer per name. */
const fakeDns = (records: Record<string, string[][]>) => ({
  resolveTxt: async (name: string) => {
    const r = records[name];
    if (!r) throw Object.assign(new Error("ENOTFOUND"), { code: "ENOTFOUND" });
    return r;
  },
});

async function withTenant(over: Parameters<typeof setup>[0] = {}) {
  const s = setup(over);
  await s.auth.tenants.create({ id: "acme", name: "Acme" });
  const acme = s.auth.tenant("acme");
  await acme.rbac.createRole("member", { permissions: ["docs:read"] });
  return { ...s, acme };
}

/** Claims and verifies `domain` for the tenant using a fake DNS. */
async function verifyDomain(s: Awaited<ReturnType<typeof withTenant>>, records: Record<string, string[][]>, domain: string) {
  const { domain: d, txtRecord } = await s.acme.domains.add(domain);
  records[txtRecord.name] = [[txtRecord.value]];
  const r = await s.acme.domains.verify(d.id);
  expect(r.verified).toBe(true);
}

describe("settings helpers", () => {
  it("defaults are open / no domains / no sso enforcement / auto-join off", () => {
    expect(defaultTenantSettings()).toEqual({ signUpPolicy: "open", allowedDomains: [], enforceSso: false, autoJoin: { enabled: false, roles: [] } });
    const a = defaultTenantSettings();
    a.allowedDomains.push("x.com");
    expect(defaultTenantSettings().allowedDomains).toEqual([]); // a fresh copy each time
  });

  it("resolveTenantSettings never throws and fills gaps with defaults", () => {
    for (const raw of [null, undefined, 5, "x", [], {}, { signUpPolicy: "bogus" }, { allowedDomains: "x" }, { autoJoin: 3 }, { autoJoin: { roles: [1] } }]) {
      expect(resolveTenantSettings(raw as never)).toEqual(defaultTenantSettings());
    }
    expect(resolveTenantSettings({ signUpPolicy: "invite-only", allowedDomains: ["a.com", 7], enforceSso: true, autoJoin: { enabled: true, roles: ["r", 1] } } as never)).toEqual({
      signUpPolicy: "invite-only",
      allowedDomains: ["a.com"],
      enforceSso: true,
      autoJoin: { enabled: true, roles: ["r"] },
    });
  });

  it("normalizeDomain accepts hostnames only", () => {
    expect(normalizeDomain(" Acme.COM. ")).toBe("acme.com");
    expect(normalizeDomain("sub.acme.co.uk")).toBe("sub.acme.co.uk");
    expect(normalizeDomain("xn--bcher-kva.example")).toBe("xn--bcher-kva.example");
    for (const bad of ["", "localhost", "acme", "1.2.3.4", "a..com", "-a.com", "a-.com", "a b.com", "a.com/x", "a@b.com", "*.a.com", "bücher.example", `${"a".repeat(64)}.com`, `${"a.".repeat(130)}com`, 5, null, undefined]) {
      expect(normalizeDomain(bad)).toBeNull();
    }
    expect(emailDomain("a@b.acme.com")).toBe("b.acme.com");
  });
});

describe("tenants.updateSettings", () => {
  it("new tenants get the defaults, and a patch changes only the given keys", async () => {
    const { auth } = await withTenant();
    expect((await auth.tenants.get("acme"))!.settings).toEqual(defaultTenantSettings());
    const t = await auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    expect(t.settings).toEqual({ ...defaultTenantSettings(), signUpPolicy: "invite-only" });
    const t2 = await auth.tenants.updateSettings("acme", { allowedDomains: ["Acme.com", "acme.com", "corp.acme.com"], enforceSso: true });
    expect(t2.settings).toEqual({ signUpPolicy: "invite-only", allowedDomains: ["acme.com", "corp.acme.com"], enforceSso: true, autoJoin: { enabled: false, roles: [] } });
    const t3 = await auth.tenants.updateSettings("acme", { autoJoin: { enabled: true, roles: ["member"] } });
    expect(t3.settings.autoJoin).toEqual({ enabled: true, roles: ["member"] });
    const t4 = await auth.tenants.updateSettings("acme", { autoJoin: { enabled: false } }); // roles kept
    expect(t4.settings.autoJoin).toEqual({ enabled: false, roles: ["member"] });
    expect((await auth.tenants.get("acme"))!.settings).toEqual(t4.settings);
  });

  it("validates everything and changes nothing on failure", async () => {
    const { auth } = await withTenant();
    const bads: [unknown, string][] = [
      [{ signUpPolicy: "closed" }, "INVALID_REQUEST"],
      [{ allowedDomains: "acme.com" }, "INVALID_REQUEST"],
      [{ allowedDomains: ["not a domain"] }, "INVALID_REQUEST"],
      [{ allowedDomains: Array.from({ length: 101 }, (_, i) => `d${i}.com`) }, "INVALID_REQUEST"],
      [{ enforceSso: "yes" }, "INVALID_REQUEST"],
      [{ autoJoin: [] }, "INVALID_REQUEST"],
      [{ autoJoin: { enabled: 1 } }, "INVALID_REQUEST"],
      [{ autoJoin: { roles: "member" } }, "INVALID_REQUEST"],
      [{ autoJoin: { roles: ["ghost"] } }, "ROLE_NOT_FOUND"],
      [{ autoJoin: { extra: true } }, "INVALID_REQUEST"],
      [{ unknownKey: 1 }, "INVALID_REQUEST"],
      [null, "INVALID_REQUEST"],
      [[], "INVALID_REQUEST"],
    ];
    for (const [patch, c] of bads) expect(await code(auth.tenants.updateSettings("acme", patch as never))).toBe(c);
    expect(await code(auth.tenants.updateSettings("nope", { signUpPolicy: "open" }))).toBe("TENANT_NOT_FOUND");
    expect((await auth.tenants.get("acme"))!.settings).toEqual(defaultTenantSettings());
  });

  it("auto-join roles are checked against the tenant's own roles", async () => {
    const { auth } = await withTenant();
    await auth.tenants.create({ id: "globex", name: "Globex" });
    await auth.tenant("globex").rbac.createRole("only-globex", { permissions: [] });
    expect(await code(auth.tenants.updateSettings("acme", { autoJoin: { roles: ["only-globex"] } }))).toBe("ROLE_NOT_FOUND");
  });
});

describe("sign-up policy: password", () => {
  it("invite-only rejects sign-up with SIGNUP_NOT_ALLOWED (403), existing address or not", async () => {
    const s = await withTenant();
    const existing = await signUpOk(s.acme.signUp({ email: "have@acme.com", password: PW }));
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    const e = await signUpOk(s.acme.signUp({ email: "new@acme.com", password: PW })).catch((x: unknown) => x);
    expect(e).toMatchObject({ code: "SIGNUP_NOT_ALLOWED", status: 403 });
    // the same answer for an existing address, so sign-up cannot probe accounts
    expect(await code(signUpOk(s.acme.signUp({ email: "have@acme.com", password: PW })))).toBe("SIGNUP_NOT_ALLOWED");
    expect((await s.acme.listUsers()).map((u) => u.id)).toEqual([existing.user.id]);
    expect(await code(s.acme.signIn({ email: "have@acme.com", password: PW }))).toBe("ok"); // existing users keep signing in
  });

  it("does not leak into another tenant", async () => {
    const s = await withTenant();
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    expect(await code(signUpOk(s.auth.signUp({ email: "a@acme.com", password: PW })))).toBe("ok"); // the default tenant stays open
  });

  it("domain policy accepts allowedDomains and verified domains only", async () => {
    const records: Record<string, string[][]> = {};
    const s = await withTenant({ dns: fakeDns(records) });
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "domain", allowedDomains: ["listed.com"] });
    expect(await code(s.acme.signUp({ email: "a@listed.com", password: PW }))).toBe("ok"); // no session: the address is unproven
    expect(await code(signUpOk(s.acme.signUp({ email: "a@other.com", password: PW })))).toBe("SIGNUP_NOT_ALLOWED");
    expect(await code(signUpOk(s.acme.signUp({ email: "a@sub.listed.com", password: PW })))).toBe("SIGNUP_NOT_ALLOWED"); // exact match only
    await verifyDomain(s, records, "verified.com");
    expect(await code(s.acme.signUp({ email: "a@verified.com", password: PW }))).toBe("ok");
    expect(await s.acme.signUp({ email: "a@Verified.com", password: PW })).toEqual({ verificationRequired: true }); // same answer as a new address
  });

  it("domain policy ignores a pending claim and another tenant's verified domain", async () => {
    const records: Record<string, string[][]> = {};
    const s = await withTenant({ dns: fakeDns(records) });
    await s.auth.tenants.create({ id: "globex", name: "Globex" });
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "domain" });
    await s.acme.domains.add("pending.com");
    expect(await code(signUpOk(s.acme.signUp({ email: "a@pending.com", password: PW })))).toBe("SIGNUP_NOT_ALLOWED");
    const globex = s.auth.tenant("globex");
    const { domain, txtRecord } = await globex.domains.add("theirs.com");
    records[txtRecord.name] = [[txtRecord.value]];
    await globex.domains.verify(domain.id);
    expect(await code(signUpOk(s.acme.signUp({ email: "a@theirs.com", password: PW })))).toBe("SIGNUP_NOT_ALLOWED");
  });

  it("removing a verified domain closes the door again", async () => {
    const records: Record<string, string[][]> = {};
    const s = await withTenant({ dns: fakeDns(records) });
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "domain" });
    await verifyDomain(s, records, "verified.com");
    const [d] = await s.acme.domains.list();
    await s.acme.domains.remove(d!.id);
    expect(await code(signUpOk(s.acme.signUp({ email: "a@verified.com", password: PW })))).toBe("SIGNUP_NOT_ALLOWED");
  });

  it("an invitation works under the domain policy even for an outside address", async () => {
    const s = await withTenant();
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "domain" });
    await s.acme.invitations.create({ email: "guest@elsewhere.org", roles: ["member"] });
    const r = await s.acme.invitations.accept(s.invites[0]!.token, { password: PW });
    expect(r.mfaRequired).toBe(false);
  });
});

describe("sign-up policy: magic links", () => {
  const cfg = { magicLink: { allowSignUp: true } };

  it("request is silent for a forbidden email and sends nothing", async () => {
    const s = await withTenant(cfg);
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    await expect(s.acme.magicLinks.request("new@acme.com")).resolves.toBeUndefined();
    expect(s.magic).toHaveLength(0);
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "open" });
    await s.acme.magicLinks.request("new@acme.com");
    expect(s.magic).toHaveLength(1);
  });

  it("verify re-checks the policy: a link sent while open fails once the tenant closes", async () => {
    const s = await withTenant(cfg);
    await s.acme.magicLinks.request("late@acme.com");
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    expect(await code(s.acme.magicLinks.verify(s.magic[0]!.token))).toBe("SIGNUP_NOT_ALLOWED");
    expect(await s.acme.listUsers()).toEqual([]);
  });

  it("existing users keep using magic links under invite-only", async () => {
    const s = await withTenant(cfg);
    await signUpOk(s.acme.signUp({ email: "have@acme.com", password: PW }));
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    await s.acme.magicLinks.request("have@acme.com");
    expect(s.magic).toHaveLength(1);
    expect(await code(s.acme.magicLinks.verify(s.magic[0]!.token))).toBe("ok");
  });

  it("domain policy lets an allowed domain create an account", async () => {
    const s = await withTenant(cfg);
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "domain", allowedDomains: ["acme.com"] });
    await s.acme.magicLinks.request("x@other.com");
    expect(s.magic).toHaveLength(0);
    await s.acme.magicLinks.request("x@acme.com");
    expect(await code(s.acme.magicLinks.verify(s.magic[0]!.token))).toBe("ok");
  });
});

describe("auto-join", () => {
  async function autoJoinTenant() {
    const records: Record<string, string[][]> = {};
    const s = await withTenant({ dns: fakeDns(records), magicLink: { allowSignUp: true } });
    await verifyDomain(s, records, "acme.com");
    await s.auth.tenants.updateSettings("acme", { autoJoin: { enabled: true, roles: ["member"] } });
    return s;
  }
  const lastToken = (s: Awaited<ReturnType<typeof autoJoinTenant>>, kind: string) => s.mails.filter((m) => m.kind === kind).at(-1)!.token;

  it("password sign-up gets the roles when the email is verified, not before", async () => {
    const s = await autoJoinTenant();
    const { user } = await signUpOk(s.acme.signUp({ email: "n@acme.com", password: PW }));
    expect(await s.acme.rbac.getUserRoles(user.id)).toEqual([]); // unproven address: no access
    await s.acme.verifyEmail(lastToken(s, "verify"));
    expect(await s.acme.rbac.getUserRoles(user.id)).toEqual(["member"]);
  });

  it("password reset proves the inbox too", async () => {
    const s = await autoJoinTenant();
    const { user } = await signUpOk(s.acme.signUp({ email: "n@acme.com", password: PW }));
    await s.acme.requestPasswordReset("n@acme.com");
    await s.acme.resetPassword(lastToken(s, "reset"), "another long password");
    expect(await s.acme.rbac.getUserRoles(user.id)).toEqual(["member"]);
  });

  it("magic-link sign-up is verified at creation, so the roles arrive at once", async () => {
    const s = await autoJoinTenant();
    await s.acme.magicLinks.request("m@acme.com");
    const r = await s.acme.magicLinks.verify(s.magic[0]!.token);
    if (r.mfaRequired) throw new Error("unexpected challenge");
    expect(await s.acme.rbac.getUserRoles(r.user.id)).toEqual(["member"]);
  });

  it("an existing unverified user is joined when a magic link verifies them", async () => {
    const s = await autoJoinTenant();
    const { user } = await signUpOk(s.acme.signUp({ email: "e@acme.com", password: PW }));
    await s.acme.magicLinks.request("e@acme.com");
    await s.acme.magicLinks.verify(s.magic[0]!.token);
    expect(await s.acme.rbac.getUserRoles(user.id)).toEqual(["member"]);
  });

  it("an invitation gives the auto-join roles too, to a new user and to an unverified one it verifies", async () => {
    const s = await autoJoinTenant();
    await s.acme.rbac.createRole("admin", { permissions: ["*"] });
    await s.acme.invitations.create({ email: "new@acme.com", roles: ["admin"] });
    const a = await s.acme.invitations.accept(s.invites.at(-1)!.token, { password: PW });
    expect((await s.acme.rbac.getUserRoles(a.user.id)).sort()).toEqual(["admin", "member"]);

    const { user } = await signUpOk(s.acme.signUp({ email: "old@acme.com", password: PW }));
    await s.acme.invitations.create({ email: "old@acme.com", roles: [] });
    await s.acme.invitations.accept(s.invites.at(-1)!.token);
    expect(await s.acme.rbac.getUserRoles(user.id)).toEqual(["member"]);
  });

  it("does nothing when disabled, or when the domain is only in allowedDomains and not verified", async () => {
    const s = await autoJoinTenant();
    await s.auth.tenants.updateSettings("acme", { autoJoin: { enabled: false } });
    const a = await signUpOk(s.acme.signUp({ email: "a@acme.com", password: PW }));
    await s.acme.verifyEmail(lastToken(s, "verify"));
    expect(await s.acme.rbac.getUserRoles(a.user.id)).toEqual([]);

    await s.auth.tenants.updateSettings("acme", { autoJoin: { enabled: true }, allowedDomains: ["listed.com"] });
    const b = await signUpOk(s.acme.signUp({ email: "b@listed.com", password: PW }));
    await s.acme.verifyEmail(lastToken(s, "verify"));
    expect(await s.acme.rbac.getUserRoles(b.user.id)).toEqual([]); // allowed to sign up is not proven ownership
  });

  it("skips roles deleted since, and never joins a user of another tenant", async () => {
    const s = await autoJoinTenant();
    await s.acme.rbac.createRole("temp", { permissions: [] });
    await s.auth.tenants.updateSettings("acme", { autoJoin: { roles: ["member", "temp"] } });
    await s.acme.rbac.deleteRole("temp");
    const { user } = await signUpOk(s.acme.signUp({ email: "n@acme.com", password: PW }));
    await s.acme.verifyEmail(lastToken(s, "verify"));
    expect(await s.acme.rbac.getUserRoles(user.id)).toEqual(["member"]);
    // the same domain in the default tenant: no claim there, so no roles
    const other = await signUpOk(s.auth.signUp({ email: "n@acme.com", password: PW }));
    await s.auth.verifyEmail(lastToken(s, "verify"));
    expect(await s.auth.rbac.getUserRoles(other.user.id)).toEqual([]);
  });
});
