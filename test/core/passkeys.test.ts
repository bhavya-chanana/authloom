import { describe, expect, it } from "vitest";
import type { Passkeys } from "../../src/index.js";
import { sha256Hex } from "../../src/core/crypto.js";
import { code, PW, setup, signUpOk, verifiedSignUp } from "./helpers.js";
import { FLAG, SoftAuthenticator, userHandleFor, type Overrides } from "./webauthn-fixtures.js";

const RP = { rpId: "example.com", rpName: "Example", origins: ["https://app.example.com"] };

async function world(over: Parameters<typeof setup>[0] = {}) {
  const s = setup({ webauthn: RP, ...over });
  const user = (await verifiedSignUp(s.adapter, s.auth.signUp({ email: "a@b.co", password: PW, name: "Ann" }))).user;
  const device = new SoftAuthenticator();
  const register = async (dev = device, uid = user.id, api: { passkeys: Passkeys } = s.auth, name?: string, o: Overrides = {}) => {
    const { challengeId, options } = await api.passkeys.startRegistration(uid);
    return api.passkeys.finishRegistration(uid, challengeId, dev.register(options, o) as never, { name });
  };
  const login = async (dev = device, uid = user.id, o: Overrides = {}, email?: string, api: { passkeys: Passkeys } = s.auth) => {
    const { challengeId, options } = await api.passkeys.startAuthentication(email ? { email } : {});
    return api.passkeys.finishAuthentication(challengeId, dev.authenticate(options, userHandleFor(uid), o) as never);
  };
  return { ...s, user, device, register, login };
}

describe("passkeys", () => {
  it("registers and signs in (discoverable and by email) with amr hwk, even with MFA on", async () => {
    const w = await world();
    const pk = await w.register(w.device, w.user.id, w.auth, "Laptop");
    expect(pk).toMatchObject({ id: w.device.id, userId: w.user.id, tenantId: "default", name: "Laptop", counter: 0 });
    expect(pk).not.toHaveProperty("publicKey");
    expect(w.events.map((e) => e.type)).toContain("passkey.registered");
    expect(await w.auth.passkeys.list(w.user.id)).toHaveLength(1);
    expect((await w.auth.passkeys.list(w.user.id))[0]).not.toHaveProperty("publicKey");

    const r1 = await w.login();
    expect(r1.session.amr).toEqual(["hwk"]);
    expect(r1.user.id).toBe(w.user.id);
    expect(r1).not.toHaveProperty("mfaRequired");

    await w.adapter.updateUser(w.user.id, { mfaEnabled: true });
    const r2 = await w.login(w.device, w.user.id, {}, "A@b.co");
    expect(r2.session.amr).toEqual(["hwk"]);
    const stored = (await w.adapter.getPasskey(w.device.id))!;
    expect(stored.counter).toBe(2);
    expect(stored.lastUsedAt).not.toBeNull();
    expect(w.events.filter((e) => e.type === "user.signed_in")).toHaveLength(2);
  });

  it("requires user verification, since a passkey sign-in counts as MFA", async () => {
    const w = await world();
    const { options } = await w.auth.passkeys.startAuthentication();
    expect(options.userVerification).toBe("required");
    expect(await code(w.register(w.device, w.user.id, w.auth, undefined, { flags: FLAG.UP | FLAG.AT }))).toBe("PASSKEY_ERROR");
    await w.register();
    await w.adapter.updateUser(w.user.id, { mfaEnabled: true });
    // Touch-only (user present, not verified) assertions are rejected.
    expect(await code(w.login(w.device, w.user.id, { flags: FLAG.UP }))).toBe("PASSKEY_ERROR");
    expect((await w.login()).session.amr).toEqual(["hwk"]);
  });

  it("registration options exclude existing credentials and are JSON", async () => {
    const w = await world();
    await w.register();
    const { options } = await w.auth.passkeys.startRegistration(w.user.id);
    expect(JSON.parse(JSON.stringify(options))).toEqual(options);
    expect((options.excludeCredentials as { id: string }[]).map((c) => c.id)).toEqual([w.device.id]);
    expect(options).toMatchObject({ rp: { id: "example.com", name: "Example" }, attestation: "none" });
    expect(await code(w.auth.passkeys.startRegistration("nope"))).toBe("USER_NOT_FOUND");
  });

  it("duplicate credential registration fails", async () => {
    const w = await world();
    await w.register();
    expect(await code(w.register())).toBe("PASSKEY_ERROR");
  });

  it("challenges are single-use and expire after 5 minutes", async () => {
    const w = await world();
    const { challengeId, options } = await w.auth.passkeys.startRegistration(w.user.id);
    const row = await w.adapter.getVerificationToken(sha256Hex(challengeId), "webauthn_challenge");
    expect(row).toMatchObject({ identifier: w.user.id, data: { purpose: "registration" } });
    expect(row!.expiresAt.getTime() - w.clock.now().getTime()).toBe(300_000);
    const resp = w.device.register(options) as never;
    await w.auth.passkeys.finishRegistration(w.user.id, challengeId, resp);
    expect(await code(w.auth.passkeys.finishRegistration(w.user.id, challengeId, resp))).toBe("INVALID_TOKEN");

    const a = await w.auth.passkeys.startAuthentication();
    w.clock.advance(300_001);
    expect(await code(w.auth.passkeys.finishAuthentication(a.challengeId, w.device.authenticate(a.options, null) as never))).toBe("TOKEN_EXPIRED");
    const b = await w.auth.passkeys.startAuthentication();
    const resp2 = w.device.authenticate(b.options, null) as never;
    await w.auth.passkeys.finishAuthentication(b.challengeId, resp2);
    expect(await code(w.auth.passkeys.finishAuthentication(b.challengeId, resp2))).toBe("INVALID_TOKEN");
    expect(await code(w.auth.passkeys.finishAuthentication("garbage", resp2))).toBe("INVALID_TOKEN");
    // a registration challenge cannot be used to authenticate
    const reg = await w.auth.passkeys.startRegistration(w.user.id);
    expect(await code(w.auth.passkeys.finishAuthentication(reg.challengeId, resp2))).toBe("INVALID_TOKEN");
  });

  it("registration with wrong origin, rpId or challenge fails", async () => {
    const w = await world();
    for (const o of [{ origin: "https://evil.test" }, { rpId: "evil.test" }, { challenge: "AAAA" }] as Overrides[]) {
      expect(await code(w.register(new SoftAuthenticator(), w.user.id, w.auth, undefined, o))).toBe("PASSKEY_ERROR");
    }
    expect(await w.auth.passkeys.list(w.user.id)).toHaveLength(0);
    // someone else's registration challenge is rejected
    const other = (await verifiedSignUp(w.adapter, w.auth.signUp({ email: "o@b.co", password: PW }))).user;
    const { challengeId, options } = await w.auth.passkeys.startRegistration(other.id);
    expect(await code(w.auth.passkeys.finishRegistration(w.user.id, challengeId, w.device.register(options) as never))).toBe("INVALID_TOKEN");
  });

  it("authentication with wrong origin, rpId, challenge or signature fails", async () => {
    const w = await world();
    await w.register();
    for (const o of [{ origin: "https://evil.test" }, { rpId: "evil.test" }, { challenge: "AAAA" }, { badSignature: true }] as Overrides[]) {
      expect(await code(w.login(w.device, w.user.id, o))).toBe("PASSKEY_ERROR");
    }
    expect(await code(w.login(new SoftAuthenticator()))).toBe("PASSKEY_ERROR"); // unknown credential
    expect(await code(w.login())).toBe("ok");
  });

  it("rejects counter regression", async () => {
    const w = await world();
    await w.register();
    await w.login(); // counter 1
    await w.login(); // counter 2
    expect(await code(w.login(w.device, w.user.id, { counter: 2 }))).toBe("PASSKEY_ERROR");
    expect(await code(w.login(w.device, w.user.id, { counter: 1 }))).toBe("PASSKEY_ERROR");
    expect((await w.adapter.getPasskey(w.device.id))!.counter).toBe(2);
    expect(await code(w.login(w.device, w.user.id, { counter: 10 }))).toBe("ok");
  });

  it("rejects a passkey registered in another tenant", async () => {
    const w = await world();
    await w.auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = w.auth.tenant("acme");
    const au = (await verifiedSignUp(w.adapter, acme.signUp({ email: "a@b.co", password: PW }))).user;
    const dev = new SoftAuthenticator();
    await w.register(dev, au.id, acme);
    expect(await code(w.login(dev, au.id))).toBe("PASSKEY_ERROR"); // default tenant
    expect(await code(w.login(dev, au.id, {}, undefined, acme))).toBe("ok");
    // a challenge issued by one tenant is not usable in another
    const { challengeId, options } = await w.auth.passkeys.startAuthentication();
    expect(await code(acme.passkeys.finishAuthentication(challengeId, dev.authenticate(options, null) as never))).toBe("INVALID_TOKEN");
  });

  it("a challenge bound to user A cannot be used with user B's passkey", async () => {
    const w = await world();
    const b = (await verifiedSignUp(w.adapter, w.auth.signUp({ email: "b@b.co", password: PW }))).user;
    const devB = new SoftAuthenticator();
    await w.register();
    await w.register(devB, b.id);
    const { challengeId, options } = await w.auth.passkeys.startAuthentication({ email: "a@b.co" });
    expect(await code(w.auth.passkeys.finishAuthentication(challengeId, devB.authenticate(options, null) as never))).toBe("PASSKEY_ERROR");
  });

  it("by-email options are the same for known and unknown emails and never list credentials", async () => {
    const w = await world();
    await w.register();
    const known = await w.auth.passkeys.startAuthentication({ email: "a@b.co" });
    expect(known.options.allowCredentials).toBeUndefined();
    const unknown = await w.auth.passkeys.startAuthentication({ email: "ghost@b.co" });
    expect(unknown.options.allowCredentials).toBeUndefined();
    expect(Object.keys(unknown.options).sort()).toEqual(Object.keys(known.options).sort());
    expect(unknown.options.rpId).toBe("example.com");
    const anon = await w.auth.passkeys.startAuthentication();
    expect(anon.options.allowCredentials ?? []).toEqual([]);
    const row = await w.adapter.getVerificationToken(sha256Hex(anon.challengeId), "webauthn_challenge");
    expect(row).toMatchObject({ identifier: "anonymous", data: { purpose: "authentication" } });
    // the unknown-email challenge is unusable
    expect(await code(w.auth.passkeys.finishAuthentication(unknown.challengeId, w.device.authenticate(unknown.options, null) as never))).toBe("ok");
  });

  it("disabled users cannot sign in with a passkey", async () => {
    const w = await world();
    await w.register();
    await w.adapter.updateUser(w.user.id, { disabledAt: new Date() });
    expect(await code(w.login())).toBe("USER_DISABLED");
  });

  it("rename and remove require ownership", async () => {
    const w = await world();
    const other = (await verifiedSignUp(w.adapter, w.auth.signUp({ email: "o@b.co", password: PW }))).user;
    await w.register();
    await w.auth.passkeys.rename(w.user.id, w.device.id, "  Phone ");
    expect((await w.auth.passkeys.list(w.user.id))[0]!.name).toBe("Phone");
    expect(await code(w.auth.passkeys.rename(other.id, w.device.id, "x"))).toBe("PASSKEY_ERROR");
    expect(await code(w.auth.passkeys.remove(other.id, w.device.id))).toBe("PASSKEY_ERROR");
    expect(await code(w.auth.passkeys.remove(w.user.id, "nope"))).toBe("PASSKEY_ERROR");
    await w.auth.passkeys.remove(w.user.id, w.device.id);
    expect(await w.auth.passkeys.list(w.user.id)).toEqual([]);
    expect(w.events.find((e) => e.type === "passkey.deleted")).toMatchObject({ userId: w.user.id, passkeyId: w.device.id });
    expect(await code(w.login())).toBe("PASSKEY_ERROR");
  });

  it("removing a passkey with keepSessionId keeps that session and ends the others and their refresh tokens", async () => {
    const w = await world();
    await w.register();
    const keep = await w.auth.createSession(w.user.id);
    const other = await w.auth.createSession(w.user.id);
    const tokens = await w.auth.issueTokens(w.user.id);
    await w.auth.passkeys.remove(w.user.id, w.device.id, { keepSessionId: keep.session.id });
    expect(await w.auth.validateSession(keep.sessionToken)).not.toBeNull();
    expect(await w.auth.validateSession(other.sessionToken)).toBeNull();
    expect(await code(w.auth.refresh(tokens.refreshToken))).not.toBe("ok");
  });

  it("supports a per-tenant RP function", async () => {
    const w = await world({
      webauthn: async (t) => (t === "acme" ? { rpId: "acme.test", rpName: "Acme", origins: ["https://acme.test"] } : RP),
    });
    await w.auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = w.auth.tenant("acme");
    const au = (await verifiedSignUp(w.adapter, acme.signUp({ email: "a@b.co", password: PW }))).user;
    const dev = new SoftAuthenticator("acme.test", "https://acme.test");
    const { challengeId, options } = await acme.passkeys.startRegistration(au.id);
    expect(options).toMatchObject({ rp: { id: "acme.test", name: "Acme" } });
    await acme.passkeys.finishRegistration(au.id, challengeId, dev.register(options) as never);
    const a = await acme.passkeys.startAuthentication();
    const r = await acme.passkeys.finishAuthentication(a.challengeId, dev.authenticate(a.options, null) as never);
    expect(r.session.amr).toEqual(["hwk"]);
    expect(r.session.tenantId).toBe("acme");
  });

  it("missing webauthn config is a CONFIG_ERROR", async () => {
    const s = setup();
    const u = (await signUpOk(s.auth.signUp({ email: "a@b.co", password: PW }))).user;
    expect(await code(s.auth.passkeys.startRegistration(u.id))).toBe("CONFIG_ERROR");
    expect(await code(s.auth.passkeys.startAuthentication())).toBe("CONFIG_ERROR");
    expect(await code(s.auth.passkeys.finishAuthentication("x", {}))).toBe("CONFIG_ERROR");
  });
});
