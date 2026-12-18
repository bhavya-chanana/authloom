import { afterAll, beforeAll, describe, expect, it } from "vitest";
import type { AuthloomEvent, PublicSsoConnection, SsoCallbackResult } from "../../src/index.js";
import { sha256Hex } from "../../src/core/crypto.js";
import { createSecretBox } from "../../src/core/secret-box.js";
import { startFakeProvider, type CodeOptions, type FakeProvider } from "../oauth/fake-provider.js";
import { code, PW, setup as baseSetup, signUpOk } from "../core/helpers.js";
import { base32Decode, hotp, totpStep } from "../../src/core/totp.js";
import { SoftAuthenticator, userHandleFor } from "../core/webauthn-fixtures.js";

const REDIRECT = "https://app.test/auth/sso/callback";

let fake: FakeProvider;
beforeAll(async () => void (fake = await startFakeProvider("ES256")));
afterAll(async () => fake.close());

async function setup(over: Parameters<typeof baseSetup>[0] = {}) {
  const records: Record<string, string[][]> = {};
  const s = baseSetup({
    secret: "sso-test-secret-0123456789abcdef-xyz",
    rateLimit: { limiter: false },
    sso: { fetch: fake.fetch, allowInsecureRequests: true },
    dns: { resolveTxt: async (n: string) => records[n] ?? Promise.reject(new Error("ENOTFOUND")) },
    ...over,
  });
  const acme = s.auth.tenant("acme");
  const globex = s.auth.tenant("globex");
  if (!over.adapter) {
    await s.auth.tenants.create({ id: "acme", name: "Acme" });
    await s.auth.tenants.create({ id: "globex", name: "Globex" });
    await acme.rbac.createRole("member", { permissions: ["docs:read"] });
  }
  const verifyDomain = async (tenantId: string, domain: string) => {
    const t = s.auth.tenant(tenantId);
    const { domain: d, txtRecord } = await t.domains.add(domain);
    records[txtRecord.name] = [[txtRecord.value]];
    expect((await t.domains.verify(d.id)).verified).toBe(true);
  };
  const connect = (tenantId = "acme", extra: Record<string, unknown> = {}) =>
    s.auth.tenant(tenantId).sso.create({ name: "Fake IdP", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret, ...extra });
  /** Runs the whole login up to the callback input. */
  async function begin(tenantId: string, connectionId: string, opts?: CodeOptions) {
    const t = s.auth.tenant(tenantId);
    const req = await t.sso.authorizationUrl(connectionId, { redirectUri: REDIRECT });
    const c = fake.issueCode(req.url, opts);
    return { req, input: { callbackUrl: `${REDIRECT}?code=${c}&state=${req.state.state}`, state: req.state } };
  }
  const loginRaw = async (tenantId: string, connectionId: string, opts?: CodeOptions) =>
    s.auth.tenant(tenantId).sso.callback(connectionId, (await begin(tenantId, connectionId, opts)).input);
  const login = async (tenantId: string, connectionId: string, opts?: CodeOptions) => {
    const r = await loginRaw(tenantId, connectionId, opts);
    if (r.mfaRequired) throw new Error("unexpected MFA challenge");
    return r;
  };
  return { ...s, records, acme, globex, verifyDomain, connect, begin, loginRaw, login };
}
const ident = (email: string, sub = "u-1", extra: Record<string, unknown> = {}): CodeOptions => ({
  claims: { sub, email, email_verified: true, name: "Pat", ...extra },
});
const msg = (p: Promise<unknown>) => p.then(() => "", (e: Error) => e.message);

describe("connection management", () => {
  it("creates with defaults, never returns the secret, and lists/gets within the tenant only", async () => {
    const { acme, globex, connect, events } = await setup();
    const c = await connect();
    expect(c).toMatchObject({ tenantId: "acme", type: "oidc", name: "Fake IdP", issuer: fake.issuer, clientId: fake.clientId, scopes: ["openid", "email", "profile"], enabled: true, hasClientSecret: true });
    expect(JSON.stringify(c)).not.toContain(fake.clientSecret);
    expect("clientSecret" in c).toBe(false);
    expect(await acme.sso.get(c.id)).toEqual(c);
    expect(await acme.sso.list()).toEqual([c]);
    expect(await globex.sso.get(c.id)).toBeNull();
    expect(await globex.sso.list()).toEqual([]);
    expect(JSON.stringify(events)).not.toContain(fake.clientSecret);
    expect(events.filter((e) => e.type.startsWith("sso."))).toEqual([{ type: "sso.connection_created", tenantId: "acme", connectionId: c.id }]);
  });

  it("validates the issuer: https only (http for loopback), no credentials/query/fragment, no multi-tenant Microsoft", async () => {
    const { acme } = await setup();
    const mk = (issuer: unknown) => code(acme.sso.create({ name: "x", issuer: issuer as string, clientId: "c" }));
    for (const bad of [
      "http://idp.example.com",
      "ftp://idp.example.com",
      "not a url",
      "",
      undefined,
      5,
      "https://user:pw@idp.example.com",
      "https://idp.example.com?x=1",
      "https://idp.example.com#frag",
      "https://login.microsoftonline.com/common/v2.0",
      "https://login.microsoftonline.com/organizations/v2.0",
      "https://login.microsoftonline.com/consumers/v2.0",
    ]) {
      expect(await mk(bad), String(bad)).toBe("INVALID_REQUEST");
    }
    expect(await mk("https://idp.example.com/oauth2/default")).toBe("ok");
    expect(await mk("http://localhost:8080/realms/x")).toBe("ok");
    expect(await mk("http://127.0.0.1:9000")).toBe("ok");
    expect(await mk("https://login.microsoftonline.com/11111111-2222-3333-4444-555555555555/v2.0")).toBe("ok");
  });

  it("validates the other fields and normalises scopes (openid first, deduplicated)", async () => {
    const { acme } = await setup();
    const base = { name: "x", issuer: "https://idp.example.com", clientId: "c" };
    expect(await code(acme.sso.create({ ...base, name: " " }))).toBe("INVALID_REQUEST");
    expect(await code(acme.sso.create({ ...base, clientId: "" }))).toBe("INVALID_REQUEST");
    expect(await code(acme.sso.create({ ...base, clientSecret: "" }))).toBe("INVALID_REQUEST");
    expect(await code(acme.sso.create({ ...base, scopes: ["a b"] }))).toBe("INVALID_REQUEST");
    expect(await code(acme.sso.create({ ...base, scopes: "openid" as unknown as string[] }))).toBe("INVALID_REQUEST");
    const c = await acme.sso.create({ ...base, scopes: ["email", "openid", "groups", "email"] });
    expect(c.scopes).toEqual(["openid", "email", "groups"]);
    expect(c.hasClientSecret).toBe(false);
  });

  it("update changes name, clientId, secret, scopes and enabled; the issuer is immutable; unknown fields are refused", async () => {
    const { acme, globex, connect, events } = await setup();
    const c = await connect();
    const u = await acme.sso.update(c.id, { name: "Renamed", enabled: false, scopes: ["groups"], clientId: "c2" });
    expect(u).toMatchObject({ name: "Renamed", enabled: false, scopes: ["openid", "groups"], clientId: "c2", issuer: fake.issuer, hasClientSecret: true });
    expect((await acme.sso.update(c.id, { clientSecret: null })).hasClientSecret).toBe(false);
    expect(await code(acme.sso.update(c.id, { issuer: "https://evil.example.com" } as never))).toBe("INVALID_REQUEST");
    expect(await code(acme.sso.update(c.id, { tenantId: "globex" } as never))).toBe("INVALID_REQUEST");
    expect(await code(acme.sso.update(c.id, { enabled: "yes" } as never))).toBe("INVALID_REQUEST");
    expect(await code(acme.sso.update("missing", { name: "x" }))).toBe("SSO_CONNECTION_NOT_FOUND");
    expect(await code(globex.sso.update(c.id, { name: "stolen" }))).toBe("SSO_CONNECTION_NOT_FOUND");
    expect((await acme.sso.get(c.id))!.issuer).toBe(fake.issuer);
    expect(events.some((e) => e.type === "sso.connection_updated")).toBe(true);
  });

  it("remove is idempotent, tenant-scoped, and keeps the accounts (they just cannot sign in any more)", async () => {
    const { acme, globex, connect, login, adapter, events } = await setup();
    const c = await connect();
    const first = await login("acme", c.id, ident("a@acme.com"));
    await globex.sso.remove(c.id); // another tenant's remove is a no-op
    expect(await acme.sso.get(c.id)).not.toBeNull();
    await acme.sso.remove(c.id);
    await acme.sso.remove(c.id);
    expect(await acme.sso.get(c.id)).toBeNull();
    expect(events.filter((e) => e.type === "sso.connection_removed")).toHaveLength(1);
    expect((await adapter.listAccountsByUser(first.user.id)).map((a) => a.provider)).toEqual([`sso:${c.id}`]);
    expect(await code(acme.sso.authorizationUrl(c.id, { redirectUri: REDIRECT }))).toBe("SSO_CONNECTION_NOT_FOUND");
  });

  it("caps the number of connections per tenant", async () => {
    const { acme } = await setup();
    for (let i = 0; i < 50; i++) await acme.sso.create({ name: `c${i}`, issuer: "https://idp.example.com", clientId: "c" });
    expect(await code(acme.sso.create({ name: "one more", issuer: "https://idp.example.com", clientId: "c" }))).toBe("INVALID_REQUEST");
  });

  it("deleting the tenant removes its connections", async () => {
    const { auth, adapter, connect } = await setup();
    const c = await connect();
    await auth.tenants.delete("acme");
    expect(await adapter.getSsoConnection(c.id)).toBeNull();
  });
});

describe("secret at rest", () => {
  const SECRET = "sso-test-secret-0123456789abcdef-xyz";
  it("stores only ciphertext bound to the connection (purpose sso-client), and the plain secret reaches the token endpoint", async () => {
    const { connect, adapter, login } = await setup();
    const c = await connect();
    const row = (await adapter.getSsoConnection(c.id))!;
    expect(row.clientSecret).not.toBeNull();
    expect(row.clientSecret).not.toContain(fake.clientSecret);
    const box = createSecretBox(SECRET, "sso-client");
    expect(await box.decrypt(row.clientSecret!, c.id)).toBe(fake.clientSecret);
    await expect(box.decrypt(row.clientSecret!, "another-connection")).rejects.toThrow(); // AAD = connection id
    await expect(createSecretBox(SECRET, "oauth-tokens").decrypt(row.clientSecret!, c.id)).rejects.toThrow(); // purpose
    await login("acme", c.id, ident("a@acme.com"));
    expect(fake.tokenRequests.at(-1)).toMatchObject({ client_secret: fake.clientSecret, auth_method: "client_secret_basic" });
  });

  it("sends the secret the way the connection says: basic by default, post when configured", async () => {
    const { acme, connect, login } = await setup();
    const c = await connect();
    expect(c.tokenEndpointAuthMethod).toBe("client_secret_basic");
    await login("acme", c.id, ident("basic@acme.com", "b1"));
    expect(fake.tokenRequests.at(-1)!.auth_method).toBe("client_secret_basic");
    const p = await acme.sso.update(c.id, { tokenEndpointAuthMethod: "client_secret_post" });
    expect(p.tokenEndpointAuthMethod).toBe("client_secret_post");
    await login("acme", c.id, ident("post@acme.com", "p1"));
    expect(fake.tokenRequests.at(-1)).toMatchObject({ client_secret: fake.clientSecret, auth_method: "client_secret_post" });
    expect(await code(acme.sso.update(c.id, { tokenEndpointAuthMethod: "private_key_jwt" as never }))).toBe("INVALID_REQUEST");
    expect(await code(acme.sso.create({ name: "x", issuer: fake.issuer, clientId: "c", tokenEndpointAuthMethod: "none" as never }))).toBe("INVALID_REQUEST");
  });

  it("still decrypts after the app secret is rotated, and fails closed without the old key", async () => {
    const OLD = SECRET;
    const NEW = "brand-new-secret-0123456789abcdef-zzz";
    const first = await setup();
    const c = await first.connect();
    const row = (await first.adapter.getSsoConnection(c.id))!;
    // A second instance over the same data with the key rotated: [current, ...previous].
    const rotated = await setup({ secret: [NEW, OLD], adapter: first.adapter });
    const r = await rotated.login("acme", c.id, ident("rot@acme.com", "rot-1"));
    expect(r.user.email).toBe("rot@acme.com");
    // Without the old key the secret cannot be read, so the login fails (generically, with no secret in the message).
    const lost = await setup({ secret: NEW, adapter: first.adapter });
    const m = await msg(lost.loginRaw("acme", c.id, ident("lost@acme.com", "lost-1")));
    expect(m).not.toBe("");
    expect(m).not.toContain(fake.clientSecret);
    expect(row.clientSecret).not.toContain(fake.clientSecret);
  });

  it("a public client (no secret) works with PKCE only", async () => {
    const { acme, login } = await setup();
    const c = await acme.sso.create({ name: "Public", issuer: fake.issuer, clientId: fake.clientId });
    await login("acme", c.id, ident("p@acme.com"));
    expect(fake.tokenRequests.at(-1)).toMatchObject({ auth_method: "none" });
    expect(fake.tokenRequests.at(-1)!.client_secret).toBeUndefined();
  });
});

describe("authorization request", () => {
  it("builds a PKCE S256 + state + nonce request from the connection", async () => {
    const { acme, connect } = await setup();
    const c = await connect("acme", { scopes: ["offline_access"] });
    const r = await acme.sso.authorizationUrl(c.id, { redirectUri: REDIRECT });
    const u = new URL(r.url);
    expect(u.origin + u.pathname).toBe(`${fake.base}/authorize`);
    const p = u.searchParams;
    expect(p.get("response_type")).toBe("code");
    expect(p.get("client_id")).toBe(fake.clientId);
    expect(p.get("redirect_uri")).toBe(REDIRECT);
    expect(p.get("scope")).toBe("openid offline_access");
    expect(p.get("code_challenge_method")).toBe("S256");
    expect(p.get("code_challenge")).not.toBe(r.state.codeVerifier);
    expect(p.get("state")).toBe(r.state.state);
    expect(p.get("nonce")).toBe(r.state.nonce);
    expect(r.state).toMatchObject({ connectionId: c.id, redirectUri: REDIRECT });
    const r2 = await acme.sso.authorizationUrl(c.id, { redirectUri: REDIRECT });
    expect(r2.state.state).not.toBe(r.state.state);
    expect(r2.state.nonce).not.toBe(r.state.nonce);
  });

  it("refuses unknown, other-tenant and disabled connections and bad redirect URIs", async () => {
    const { acme, globex, connect } = await setup();
    const c = await connect();
    expect(await code(acme.sso.authorizationUrl("nope", { redirectUri: REDIRECT }))).toBe("SSO_CONNECTION_NOT_FOUND");
    expect(await code(globex.sso.authorizationUrl(c.id, { redirectUri: REDIRECT }))).toBe("SSO_CONNECTION_NOT_FOUND");
    for (const bad of ["http://app.test/cb", "/relative", "https://u:p@app.test/cb", "https://app.test/cb#x", "", undefined]) {
      expect(await code(acme.sso.authorizationUrl(c.id, { redirectUri: bad as string })), String(bad)).toBe("INVALID_REQUEST");
    }
    expect(await code(acme.sso.authorizationUrl(c.id, { redirectUri: "http://localhost:3000/cb" }))).toBe("ok");
    await acme.sso.update(c.id, { enabled: false });
    expect(await code(acme.sso.authorizationUrl(c.id, { redirectUri: REDIRECT }))).toBe("SSO_CONNECTION_NOT_FOUND");
  });
});

describe("login: just-in-time provisioning", () => {
  it("creates a verified user in the tenant with an sso:<id> account, amr sso, and signs the same user in next time", async () => {
    const { acme, connect, login, adapter, events } = await setup();
    const c = await connect();
    const a = await login("acme", c.id, ident("Pat@Acme.com", "sub-77", { picture: "https://img.test/p.png" }));
    expect(a.isNewUser).toBe(true);
    expect(a.user).toMatchObject({ email: "pat@acme.com", tenantId: "acme", name: "Pat", emailVerifiedAt: expect.any(Date) });
    expect(a.session.amr).toEqual(["sso"]);
    expect(a.profile).toMatchObject({ id: "sub-77", emailVerified: true });
    const accounts = await adapter.listAccountsByUser(a.user.id);
    expect(accounts).toHaveLength(1);
    expect(accounts[0]).toMatchObject({ tenantId: "acme", provider: `sso:${c.id}`, providerAccountId: "sub-77", accessToken: null, refreshToken: null });
    expect((await acme.validateSession(a.sessionToken))!.user.id).toBe(a.user.id);
    expect(events.find((e) => e.type === "user.signed_up")).toMatchObject({ method: "sso", tenantId: "acme", userId: a.user.id });
    // Same identity again: the same user, even if the IdP now reports a different email.
    const b = await login("acme", c.id, ident("renamed@acme.com", "sub-77"));
    expect(b.isNewUser).toBe(false);
    expect(b.user.id).toBe(a.user.id);
  });

  it("works with an RS256 identity provider too and passes issuer, audience and nonce through the shared checks", async () => {
    const rs = await startFakeProvider("RS256");
    try {
      const { acme } = await setup({ sso: { fetch: rs.fetch, allowInsecureRequests: true } });
      const c = await acme.sso.create({ name: "RS", issuer: rs.issuer, clientId: rs.clientId, clientSecret: rs.clientSecret });
      const req = await acme.sso.authorizationUrl(c.id, { redirectUri: REDIRECT });
      const cd = rs.issueCode(req.url, ident("rs@acme.com"));
      const r = await acme.sso.callback(c.id, { callbackUrl: `${REDIRECT}?code=${cd}&state=${req.state.state}`, state: req.state });
      expect(r.mfaRequired).toBe(false);
    } finally {
      await rs.close();
    }
  });

  it("falls back to /userinfo when the ID token has no email claims", async () => {
    const { connect, login } = await setup();
    const c = await connect();
    const r = await login("acme", c.id, { claims: { sub: "ui-1" }, userinfo: { email: "ui@acme.com", email_verified: true } });
    expect(r.user.email).toBe("ui@acme.com");
  });

  it("an IdP that returns no email fails with SSO_EMAIL_REQUIRED (400) and creates nothing", async () => {
    const { connect, loginRaw, adapter } = await setup();
    const c = await connect();
    expect(await code(loginRaw("acme", c.id, { claims: { sub: "no-mail" } }))).toBe("SSO_EMAIL_REQUIRED");
    expect(await adapter.getAccount("acme", `sso:${c.id}`, "no-mail")).toBeNull();
    expect(await code(loginRaw("acme", c.id, { claims: { sub: "bad-mail", email: "not-an-email", email_verified: true } }))).toBe("SSO_EMAIL_REQUIRED");
  });

  it("an unverified IdP email creates an unverified user, and the sign-up policy applies", async () => {
    const { auth, connect, login, loginRaw, verifyDomain } = await setup();
    const c = await connect();
    const r = await login("acme", c.id, ident("u@acme.com", "unv", { email_verified: false }));
    expect(r.user.emailVerifiedAt).toBeNull();
    await auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    expect(await code(loginRaw("acme", c.id, ident("new@acme.com", "x1")))).toBe("SIGNUP_NOT_ALLOWED");
    expect((await login("acme", c.id, ident("u@acme.com", "unv", { email_verified: false }))).user.id).toBe(r.user.id); // existing users keep signing in
    await auth.tenants.updateSettings("acme", { signUpPolicy: "domain" });
    await verifyDomain("acme", "acme.com");
    expect(await code(loginRaw("acme", c.id, ident("dom@acme.com", "x2", { email_verified: false })))).toBe("SIGNUP_NOT_ALLOWED"); // unverified email proves nothing
    expect((await login("acme", c.id, ident("dom@acme.com", "x3"))).isNewUser).toBe(true);
    expect(await code(loginRaw("acme", c.id, ident("out@elsewhere.com", "x4")))).toBe("SIGNUP_NOT_ALLOWED");
  });

  it("auto-join gives the new user the tenant's roles when the domain is verified", async () => {
    const { acme, auth, connect, login, verifyDomain } = await setup();
    await verifyDomain("acme", "acme.com");
    await auth.tenants.updateSettings("acme", { autoJoin: { enabled: true, roles: ["member"] } });
    const c = await connect();
    const r = await login("acme", c.id, ident("joiner@acme.com"));
    expect(await acme.rbac.getUserRoles(r.user.id)).toEqual(["member"]);
    const other = await login("acme", c.id, ident("joiner@gmail-like.com", "o-1"));
    expect(await acme.rbac.getUserRoles(other.user.id)).toEqual([]);
  });

  it("a disabled user cannot sign in, and MFA users get a challenge instead of a session", async () => {
    const { acme, connect, login, loginRaw, adapter } = await setup();
    const c = await connect();
    const r = await login("acme", c.id, ident("m@acme.com"));
    await adapter.createMfaFactor({ id: "f1", userId: r.user.id, type: "totp", secret: "x", label: null, confirmedAt: new Date(), lastUsedStep: null, createdAt: new Date() });
    await adapter.updateUser(r.user.id, { mfaEnabled: true });
    const m = await loginRaw("acme", c.id, ident("m@acme.com"));
    expect(m.mfaRequired).toBe(true);
    expect("sessionToken" in m).toBe(false);
    await adapter.updateUser(r.user.id, { mfaEnabled: false });
    await acme.disableUser(r.user.id);
    expect(await code(loginRaw("acme", c.id, ident("m@acme.com")))).toBe("USER_DISABLED");
  });
});

describe("login: linking an existing user", () => {
  it("links to a verified user by email when the IdP verified it, and keeps their password", async () => {
    const { acme, connect, login, adapter, verifyDomain } = await setup();
    await verifyDomain("acme", "acme.com");
    const u = await signUpOk(acme.signUp({ email: "have@acme.com", password: PW }));
    await adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const c = await connect();
    const r = await login("acme", c.id, ident("HAVE@acme.com", "link-1"));
    expect(r.isNewUser).toBe(false);
    expect(r.user.id).toBe(u.user.id);
    expect((await adapter.getUserById(u.user.id))!.passwordHash).not.toBeNull();
    expect((await adapter.getAccount("acme", `sso:${c.id}`, "link-1"))!.userId).toBe(u.user.id);
  });

  it("refuses to link when the IdP did not verify the email", async () => {
    const { acme, connect, loginRaw, adapter } = await setup();
    const u = await signUpOk(acme.signUp({ email: "have@acme.com", password: PW }));
    await adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const c = await connect();
    expect(await code(loginRaw("acme", c.id, ident("have@acme.com", "x", { email_verified: false })))).toBe("ACCOUNT_LINK_DENIED");
    expect(await code(loginRaw("acme", c.id, { claims: { sub: "y", email: "have@acme.com" } }))).toBe("ACCOUNT_LINK_DENIED"); // claim absent
    expect(await adapter.getAccount("acme", `sso:${c.id}`, "x")).toBeNull();
  });

  it("refuses an unverified existing user at an unverified domain: the IdP cannot vouch for an address the tenant does not own", async () => {
    const { acme, connect, loginRaw, adapter } = await setup();
    const u = await signUpOk(acme.signUp({ email: "squat@acme.com", password: PW }));
    const c = await connect();
    expect(await code(loginRaw("acme", c.id, ident("squat@acme.com", "s1")))).toBe("ACCOUNT_LINK_DENIED");
    const row = (await adapter.getUserById(u.user.id))!;
    expect(row.passwordHash).not.toBeNull(); // untouched
    expect(row.emailVerifiedAt).toBeNull();
  });

  it("links an unverified user at a verified domain and scrubs what a squatter set up first", async () => {
    const { acme, connect, login, adapter, verifyDomain } = await setup();
    await verifyDomain("acme", "acme.com");
    const squatter = await signUpOk(acme.signUp({ email: "victim@acme.com", password: PW }));
    const old = squatter.sessionToken;
    await adapter.createMfaFactor({ id: "f1", userId: squatter.user.id, type: "totp", secret: "x", label: null, confirmedAt: new Date(), lastUsedStep: null, createdAt: new Date() });
    await adapter.createAccount({ id: "pre", userId: squatter.user.id, tenantId: "acme", provider: "github", providerAccountId: "attacker", accessToken: null, refreshToken: null, expiresAt: null, scope: null, createdAt: new Date() });
    const c = await connect();
    const r = await login("acme", c.id, ident("victim@acme.com", "real-owner"));
    expect(r.user.id).toBe(squatter.user.id);
    expect(r.isNewUser).toBe(false);
    const row = (await adapter.getUserById(squatter.user.id))!;
    expect(row.passwordHash).toBeNull();
    expect(row.emailVerifiedAt).not.toBeNull();
    expect(row.mfaEnabled).toBe(false);
    expect(await adapter.listMfaFactors(squatter.user.id)).toEqual([]);
    expect((await adapter.listAccountsByUser(squatter.user.id)).map((a) => a.provider)).toEqual([`sso:${c.id}`]); // the attacker's github link is gone
    expect(await acme.validateSession(old)).toBeNull();
    expect(await code(acme.signIn({ email: "victim@acme.com", password: PW }))).toBe("INVALID_CREDENTIALS");
  });

  it("a second subject of the same connection with the same verified email links to the same user (same tenant, same IdP)", async () => {
    const { connect, login, adapter, verifyDomain } = await setup();
    await verifyDomain("acme", "acme.com");
    const c = await connect();
    const first = await login("acme", c.id, ident("one@acme.com", "sub-a"));
    const second = await login("acme", c.id, ident("one@acme.com", "sub-b"));
    expect(second.user.id).toBe(first.user.id);
    expect(await adapter.listAccountsByUser(first.user.id)).toHaveLength(2);
  });
});

describe("link policy and egress guard", () => {
  it("does not link a verified user at a domain this tenant has not verified, even when the IdP asserts the email", async () => {
    const { acme, connect, loginRaw, adapter } = await setup();
    const u = await signUpOk(acme.signUp({ email: "victim@gmail.com", password: PW }));
    await adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const c = await connect();
    expect(await code(loginRaw("acme", c.id, ident("victim@gmail.com", "partner-1")))).toBe("ACCOUNT_LINK_DENIED");
    expect(await adapter.getAccount("acme", `sso:${c.id}`, "partner-1")).toBeNull();
    expect(await adapter.listAccountsByUser(u.user.id)).toEqual([]);
  });

  it("still links a verified user at a domain the tenant owns", async () => {
    const { acme, connect, login, adapter, verifyDomain } = await setup();
    await verifyDomain("acme", "acme.com");
    const u = await signUpOk(acme.signUp({ email: "own@acme.com", password: PW }));
    await adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const c = await connect();
    expect((await login("acme", c.id, ident("own@acme.com", "o-1"))).user.id).toBe(u.user.id);
  });

  it("refuses a jwks_uri on a private address and never requests it", async () => {
    const seen: string[] = [];
    const IDP = "https://idp.test";
    const spy = (async (input: string | URL | Request, init?: RequestInit) => {
      const url = String(input instanceof Request ? input.url : input);
      seen.push(url);
      if (url.startsWith("http://169.254.169.254")) return Response.json({ keys: [] });
      const res = await fake.fetch(url.replace(IDP, fake.base), init);
      if (!url.endsWith("/.well-known/openid-configuration")) return res;
      const doc = (await res.json()) as Record<string, string>;
      return Response.json({ ...doc, issuer: IDP, authorization_endpoint: `${IDP}/authorize`, token_endpoint: `${IDP}/token`, userinfo_endpoint: `${IDP}/userinfo`, jwks_uri: "http://169.254.169.254/keys" });
    }) as typeof fetch;
    const { connect, loginRaw } = await setup({ sso: { fetch: spy, allowInsecureRequests: false } });
    const c = await connect("acme", { issuer: IDP });
    expect(await code(loginRaw("acme", c.id, ident("a@acme.com", "u-1", { iss: IDP })))).toBe("OAUTH_ERROR");
    expect(seen.some((u) => u.includes("169.254.169.254"))).toBe(false);
  });

  it("does not refetch a failed discovery within 30 seconds", async () => {
    let discoveryCalls = 0;
    const failing = (async (input: string | URL | Request) => {
      if (String(input instanceof Request ? input.url : input).endsWith("/.well-known/openid-configuration")) discoveryCalls++;
      return new Response("nope", { status: 500 });
    }) as typeof fetch;
    const { acme, connect } = await setup({ sso: { fetch: failing, allowInsecureRequests: true } });
    const c = await connect();
    for (let i = 0; i < 3; i++) await code(acme.sso.authorizationUrl(c.id, { redirectUri: REDIRECT }));
    expect(discoveryCalls).toBe(1);
  });
});

describe("tenant isolation", () => {
  it("a connection of tenant A cannot be used from tenant B, and a user in B is never linked or created from A's connection", async () => {
    const { acme, globex, connect, login, begin, adapter, verifyDomain } = await setup();
    await verifyDomain("globex", "corp.com");
    const a = await connect("acme");
    const g = await connect("globex");
    const gUser = await signUpOk(globex.signUp({ email: "same@corp.com", password: PW }));
    await adapter.updateUser(gUser.user.id, { emailVerifiedAt: new Date() });
    // Tenant B's connection id on tenant A's API and vice versa.
    expect(await code(acme.sso.authorizationUrl(g.id, { redirectUri: REDIRECT }))).toBe("SSO_CONNECTION_NOT_FOUND");
    const { input } = await begin("acme", a.id, ident("same@corp.com", "iso-1"));
    expect(await code(globex.sso.callback(a.id, input))).toBe("SSO_CONNECTION_NOT_FOUND");
    // Logging in through A creates a *separate* user in A, even though B has the same email.
    const viaA = await login("acme", a.id, ident("same@corp.com", "iso-1"));
    expect(viaA.isNewUser).toBe(true);
    expect(viaA.user.tenantId).toBe("acme");
    expect(viaA.user.id).not.toBe(gUser.user.id);
    expect(await adapter.listAccountsByUser(gUser.user.id)).toEqual([]);
    // Same sub at B's own connection is its own identity.
    const viaB = await login("globex", g.id, ident("same@corp.com", "iso-1"));
    expect(viaB.user.id).toBe(gUser.user.id);
    expect(viaB.user.tenantId).toBe("globex");
  });

  it("a state started for one connection cannot finish another connection of the same tenant", async () => {
    const { connect, begin, acme } = await setup();
    const c1 = await connect();
    const c2 = await connect();
    const { input } = await begin("acme", c1.id, ident("x@acme.com"));
    expect(await code(acme.sso.callback(c2.id, input))).toBe("OAUTH_ERROR");
  });
});

describe("login: protocol checks", () => {
  it("rejects a tampered or wrong state, a wrong nonce, a bad code verifier, replayed codes and missing state", async () => {
    const { connect, begin, acme } = await setup();
    const c = await connect();
    const fresh = async () => begin("acme", c.id, ident("t@acme.com"));
    const f1 = await fresh();
    expect(await code(acme.sso.callback(c.id, { ...f1.input, state: { ...f1.input.state, state: "tampered" } }))).toBe("OAUTH_ERROR");
    const f2 = await fresh();
    expect(await code(acme.sso.callback(c.id, { ...f2.input, state: { ...f2.input.state, codeVerifier: "x".repeat(43) } }))).toBe("OAUTH_ERROR");
    const f3 = await fresh();
    expect(await code(acme.sso.callback(c.id, { ...f3.input, state: { ...f3.input.state, nonce: "other-nonce" } }))).toBe("OAUTH_ERROR");
    for (const st of [undefined, null, {}, { connectionId: c.id }, "x"]) {
      expect(await code(acme.sso.callback(c.id, { callbackUrl: f3.input.callbackUrl, state: st as never }))).toBe("OAUTH_ERROR");
    }
    const f4 = await fresh();
    expect(await code(acme.sso.callback(c.id, f4.input))).toBe("ok");
    expect(await code(acme.sso.callback(c.id, f4.input))).toBe("OAUTH_ERROR"); // the code is single use
    const f5 = await fresh();
    const url = new URL(f5.input.callbackUrl as string);
    url.searchParams.set("state", "swapped");
    expect(await code(acme.sso.callback(c.id, { callbackUrl: url, state: f5.input.state }))).toBe("OAUTH_ERROR");
    const f6 = await fresh();
    expect(await code(acme.sso.callback(c.id, { callbackUrl: `${REDIRECT}?error=access_denied&state=${f6.input.state.state}`, state: f6.input.state }))).toBe("OAUTH_ERROR");
  });

  it("rejects ID tokens with the wrong nonce, audience, signature or an expired one", async () => {
    const { connect, loginRaw, adapter } = await setup();
    const c = await connect();
    for (const mode of ["wrong-nonce", "wrong-audience", "wrong-key", "expired"] as const) {
      expect(await code(loginRaw("acme", c.id, { ...ident(`${mode}@acme.com`, mode), mode })), mode).toBe("OAUTH_ERROR");
      expect(await adapter.getAccount("acme", `sso:${c.id}`, mode)).toBeNull();
    }
  });

  it("rejects an ID token whose iss is not the configured issuer", async () => {
    const { connect, loginRaw, adapter } = await setup();
    const c = await connect();
    expect(await code(loginRaw("acme", c.id, ident("iss@acme.com", "iss-1", { iss: "https://evil.example.com" })))).toBe("OAUTH_ERROR");
    expect(await adapter.getAccount("acme", `sso:${c.id}`, "iss-1")).toBeNull();
  });

  it("rejects a discovery document that names another issuer", async () => {
    const { connect, loginRaw } = await setup();
    const c = await connect();
    fake.setDiscoveryIssuer("https://evil.example.com");
    try {
      expect(await code(loginRaw("acme", c.id, ident("d@acme.com", "d1")))).toBe("OAUTH_ERROR");
    } finally {
      fake.setDiscoveryIssuer(null);
    }
  });

  it("refuses an http issuer stored by other means, and any non-loopback http issuer when insecure requests are off", async () => {
    const { adapter, acme } = await setup();
    const row = await adapter.createSsoConnection({
      id: "forged",
      tenantId: "acme",
      type: "oidc",
      name: "forged",
      issuer: "http://idp.example.com",
      clientId: "c",
      clientSecret: null,
      scopes: ["openid"],
      tokenEndpointAuthMethod: "client_secret_basic",
      enabled: true,
      createdAt: new Date(),
      updatedAt: new Date(),
    });
    expect(await code(acme.sso.authorizationUrl(row.id, { redirectUri: REDIRECT }))).toBe("INVALID_REQUEST");
  });

  it("without allowInsecureRequests a loopback http issuer cannot log in (fail closed)", async () => {
    const s = await setup({ sso: { fetch: fake.fetch } });
    const c = await s.connect();
    expect(await code(s.loginRaw("acme", c.id, ident("n@acme.com")))).toBe("OAUTH_ERROR");
  });

  it("never leaks the client secret in errors or events, even when the IdP echoes it", async () => {
    const { connect, begin, acme, events } = await setup();
    const c = await connect();
    // The fake echoes the posted client_secret in its invalid_grant body; a wrong code verifier makes it fail.
    const f = await begin("acme", c.id, ident("l@acme.com"));
    const m = await msg(acme.sso.callback(c.id, { ...f.input, state: { ...f.input.state, codeVerifier: "y".repeat(43) } }));
    expect(m).not.toBe("");
    expect(m).not.toContain(fake.clientSecret);
    expect(JSON.stringify(events satisfies AuthloomEvent[])).not.toContain(fake.clientSecret);
  });
});

describe("enforceSso", () => {
  async function enforced() {
    const s = await setup();
    await s.verifyDomain("acme", "acme.com");
    const c = await s.connect();
    // Existing password user, created before enforcement.
    const u = await signUpOk(s.acme.signUp({ email: "old@acme.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    await s.auth.tenants.updateSettings("acme", { enforceSso: true });
    return { ...s, c, u };
  }
  const sso = async (p: Promise<unknown>) => p.then(() => ({ code: "ok" }), (e: { code?: string; details?: Record<string, unknown> }) => ({ code: e.code, details: e.details }));

  it("password sign-in is refused with SSO_REQUIRED + connectionId for verified-domain emails, right password or not, user or not", async () => {
    const { acme, c } = await enforced();
    for (const email of ["old@acme.com", "ghost@acme.com", "OLD@ACME.COM"]) {
      expect(await sso(acme.signIn({ email, password: PW }))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
      expect((await sso(acme.signIn({ email, password: "wrong password" }))).code).toBe("SSO_REQUIRED");
    }
    // Other domains are unaffected.
    await signUpOk(acme.signUp({ email: "free@other.com", password: PW }));
    expect((await sso(acme.signIn({ email: "free@other.com", password: PW }))).code).toBe("ok");
  });

  it("password sign-up is refused for those domains and allowed elsewhere", async () => {
    const { acme, c } = await enforced();
    expect(await sso(signUpOk(acme.signUp({ email: "new@acme.com", password: PW })))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    expect((await sso(signUpOk(acme.signUp({ email: "new@other.com", password: PW })))).code).toBe("ok");
  });

  it("magic links: the request silently no-ops for those domains and still works elsewhere", async () => {
    const { acme, magic } = await enforced();
    await acme.magicLinks.request("old@acme.com");
    await acme.magicLinks.request("fresh@acme.com");
    expect(magic).toEqual([]);
    await signUpOk(acme.signUp({ email: "x@other.com", password: PW }));
    await acme.magicLinks.request("x@other.com");
    expect(magic.map((m) => m.email)).toEqual(["x@other.com"]);
  });

  it("a magic link and a password reset token issued before enforcement are refused afterwards", async () => {
    const s = await setup();
    await s.verifyDomain("acme", "acme.com");
    const c = await s.connect();
    const u = await signUpOk(s.acme.signUp({ email: "early@acme.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    await s.acme.magicLinks.request("early@acme.com");
    await s.acme.requestPasswordReset("early@acme.com");
    const link = s.magic.at(-1)!.token;
    const reset = s.mails.find((m) => m.kind === "reset")!.token;
    await s.auth.tenants.updateSettings("acme", { enforceSso: true });
    expect(await sso(s.acme.magicLinks.verify(link))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    expect(await sso(s.acme.resetPassword(reset, "another good password 1"))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
  });

  it("password reset requests send nothing for those users; changePassword/setPassword are refused", async () => {
    const { acme, mails, u } = await enforced();
    await acme.requestPasswordReset("old@acme.com");
    await acme.requestPasswordReset("ghost@acme.com");
    expect(mails.filter((m) => m.kind === "reset")).toEqual([]);
    expect((await sso(acme.changePassword(u.user.id, PW, "a different password 2"))).code).toBe("SSO_REQUIRED");
  });

  it("an invitation is accepted (membership kept) but cannot sign in; a password is refused up front", async () => {
    const { acme, invites, c, adapter } = await enforced();
    await acme.invitations.create({ email: "invitee@acme.com", roles: ["member"] });
    const token = invites.at(-1)!.token;
    expect(await sso(acme.invitations.accept(token, { password: PW }))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    // Without a password the token is consumed and the user joins, but no session is minted.
    expect(await sso(acme.invitations.accept(token))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    const user = await adapter.getUserByEmail("acme", "invitee@acme.com");
    expect(user?.emailVerifiedAt).not.toBeNull();
    expect(await acme.rbac.getUserRoles(user!.id)).toEqual(["member"]);
    expect(await adapter.listSessionsByUser(user!.id)).toEqual([]);
    expect((await acme.invitations.accept(token).catch((e) => e.code))).toBe("INVALID_TOKEN");
  });

  it("an existing verified user accepting an invitation is not signed in", async () => {
    const { acme, invites, c, adapter, u } = await enforced();
    const before = (await adapter.listSessionsByUser(u.user.id)).length; // the pre-enforcement sign-up session
    await acme.invitations.create({ email: "old@acme.com", roles: ["member"] });
    // Joining works, but the invitation link is no sign-in link: the user signs in afterwards, and that is where SSO is demanded.
    expect(await acme.invitations.accept(invites.at(-1)!.token)).toMatchObject({ signInRequired: true, created: false });
    expect(await sso(acme.signIn({ email: "old@acme.com", password: PW }))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    expect(await adapter.listSessionsByUser(u.user.id)).toHaveLength(before);
    expect(await acme.rbac.getUserRoles(u.user.id)).toEqual(["member"]);
    // The pre-existing non-SSO session is not honoured under enforcement (it ends on next use).
    expect(await acme.validateSession(u.sessionToken)).toBeNull();
  });

  it("existing non-SSO sessions end on next use and stay dead after enforcement is switched off", async () => {
    const s = await setup();
    await s.verifyDomain("acme", "acme.com");
    await s.connect();
    const u = await signUpOk(s.acme.signUp({ email: "old@acme.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    expect(await s.acme.validateSession(u.sessionToken)).not.toBeNull();
    await s.auth.tenants.updateSettings("acme", { enforceSso: true });
    expect(await s.acme.validateSession(u.sessionToken)).toBeNull();
    expect(await s.adapter.getSessionByTokenHash(sha256Hex(u.sessionToken))).toBeNull();
    await s.auth.tenants.updateSettings("acme", { enforceSso: false });
    expect(await s.acme.validateSession(u.sessionToken)).toBeNull();
  });

  it("refresh tokens: SSO_REQUIRED and the family is revoked", async () => {
    const s = await setup();
    await s.verifyDomain("acme", "acme.com");
    const c = await s.connect();
    const u = await signUpOk(s.acme.signUp({ email: "old@acme.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const pair = await s.acme.issueTokens(u.user.id, undefined, { amr: ["pwd"] });
    await s.auth.tenants.updateSettings("acme", { enforceSso: true });
    expect(await sso(s.acme.refresh(pair.refreshToken))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    await s.auth.tenants.updateSettings("acme", { enforceSso: false });
    expect((await sso(s.acme.refresh(pair.refreshToken))).code).toBe("INVALID_TOKEN"); // revoked for good
  });

  it("issueTokens and createSession without sso in amr are refused", async () => {
    const { acme, c, u } = await enforced();
    expect(await sso(acme.issueTokens(u.user.id, undefined, { amr: ["pwd"] }))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    expect(await sso(acme.issueTokens(u.user.id))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    expect(await sso(acme.createSession(u.user.id))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
    expect((await sso(acme.createSession(u.user.id, {}, { amr: ["sso"] }))).code).toBe("ok");
  });

  it("an MFA challenge issued before enforcement cannot be completed afterwards", async () => {
    const s = await setup({ secret: "sso-test-secret-0123456789abcdef-xyz" });
    await s.verifyDomain("acme", "acme.com");
    await s.connect();
    const u = await signUpOk(s.acme.signUp({ email: "old@acme.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const enr = await s.acme.mfa.enrollTotp(u.user.id);
    await s.acme.mfa.confirmTotp(u.user.id, enr.factorId, hotp(base32Decode(enr.secret), totpStep(s.clock.now())));
    s.clock.advance(31_000);
    const ch = await s.acme.signIn({ email: "old@acme.com", password: PW });
    if (!ch.mfaRequired) throw new Error("expected challenge");
    await s.auth.tenants.updateSettings("acme", { enforceSso: true });
    const c = (await s.acme.sso.list())[0]!;
    expect(await sso(s.acme.mfa.verifySignIn(ch.mfaToken, { code: hotp(base32Decode(enr.secret), totpStep(s.clock.now())) }))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: c.id } });
  });

  it("passkey sign-in is refused for verified enforced domains", async () => {
    const s = await setup({ webauthn: { rpId: "example.com", rpName: "Example", origins: ["https://app.example.com"] } });
    await s.verifyDomain("acme", "acme.com");
    const c = await s.connect();
    const u = await signUpOk(s.acme.signUp({ email: "old@acme.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const dev = new SoftAuthenticator();
    const reg = await s.acme.passkeys.startRegistration(u.user.id);
    await s.acme.passkeys.finishRegistration(u.user.id, reg.challengeId, dev.register(reg.options) as never, {});
    await s.auth.tenants.updateSettings("acme", { enforceSso: true });
    const a = await s.acme.passkeys.startAuthentication({});
    expect(await sso(s.acme.passkeys.finishAuthentication(a.challengeId, dev.authenticate(a.options, userHandleFor(u.user.id)) as never))).toEqual({
      code: "SSO_REQUIRED",
      details: { connectionId: c.id },
    });
  });

  it("regression: SSO-minted credentials (session, tokens, sso+otp) stay valid under enforcement", async () => {
    const { acme, c, login, adapter } = await enforced();
    const r = await login("acme", c.id, ident("fresh@acme.com", "f-1"));
    expect((await acme.validateSession(r.sessionToken))?.session.amr).toEqual(["sso"]);
    const pair = await acme.issueTokens(r.user.id, undefined, { amr: r.session.amr });
    expect((await acme.refresh(pair.refreshToken)).refreshToken).toBeTruthy();
    // an SSO session that also passed MFA is ["sso","otp"]
    const mfa = await acme.createSession(r.user.id, {}, { amr: ["sso", "otp"] });
    expect(await acme.validateSession(mfa.sessionToken)).not.toBeNull();
    expect(await adapter.getUserById(r.user.id)).not.toBeNull();
  });

  it("existing sessions stay valid for other domains and while no connection is enabled", async () => {
    const s = await setup();
    await s.verifyDomain("acme", "acme.com");
    const a = await signUpOk(s.acme.signUp({ email: "a@acme.com", password: PW }));
    const o = await signUpOk(s.acme.signUp({ email: "o@other.com", password: PW }));
    await s.auth.tenants.updateSettings("acme", { enforceSso: true });
    expect(await s.acme.validateSession(a.sessionToken)).not.toBeNull(); // no connection: no lock-out
    await s.connect();
    expect(await s.acme.validateSession(o.sessionToken)).not.toBeNull();
    expect(await s.acme.validateSession(a.sessionToken)).toBeNull();
  });

  it("is not enforced without an enabled connection, for unverified domains, or for another tenant's domain", async () => {
    const s = await setup();
    await s.verifyDomain("acme", "acme.com");
    await signUpOk(s.acme.signUp({ email: "a@acme.com", password: PW }));
    await s.auth.tenants.updateSettings("acme", { enforceSso: true });
    expect((await sso(s.acme.signIn({ email: "a@acme.com", password: PW }))).code).toBe("ok"); // no connection yet: no lock-out
    const c = await s.connect();
    expect((await sso(s.acme.signIn({ email: "a@acme.com", password: PW }))).code).toBe("SSO_REQUIRED");
    await s.acme.sso.update(c.id, { enabled: false });
    expect((await sso(s.acme.signIn({ email: "a@acme.com", password: PW }))).code).toBe("ok");
    await s.acme.sso.update(c.id, { enabled: true });
    await s.acme.sso.remove(c.id);
    expect((await sso(s.acme.signIn({ email: "a@acme.com", password: PW }))).code).toBe("ok");
    // globex enforces too but acme.com belongs to acme: globex's connection does not capture acme.com addresses.
    await s.connect("globex");
    await s.auth.tenants.updateSettings("globex", { enforceSso: true });
    await signUpOk(s.globex.signUp({ email: "g@acme.com", password: PW }));
    expect((await sso(s.globex.signIn({ email: "g@acme.com", password: PW }))).code).toBe("ok");
  });

  it("SSO sign-in itself keeps working under enforcement", async () => {
    const { c, login } = await enforced();
    const r = await login("acme", c.id, ident("fresh@acme.com", "f-1"));
    expect(r.isNewUser).toBe(true);
    expect((await login("acme", c.id, ident("old@acme.com", "o-1"))).user.email).toBe("old@acme.com");
  });
});

describe("auth.discover", () => {
  it("returns the first enabled connection of the tenant that verified the domain, else null", async () => {
    const { auth, acme, connect, verifyDomain, clock } = await setup();
    await verifyDomain("acme", "acme.com");
    expect(await auth.discover("bob@acme.com")).toEqual({ tenantId: "acme", ssoConnectionId: null });
    const first = await connect();
    clock.advance(1000);
    const second = await connect();
    expect(await auth.discover("bob@acme.com")).toEqual({ tenantId: "acme", ssoConnectionId: first.id });
    await acme.sso.update(first.id, { enabled: false });
    expect(await auth.discover("bob@acme.com")).toEqual({ tenantId: "acme", ssoConnectionId: second.id });
    await acme.sso.update(second.id, { enabled: false });
    expect(await auth.discover("bob@acme.com")).toEqual({ tenantId: "acme", ssoConnectionId: null });
    expect(await auth.discover("bob@unverified.com")).toBeNull();
  });
});

describe("exports", () => {
  it("types compile", () => {
    const a: PublicSsoConnection | null = null;
    const b: SsoCallbackResult | null = null;
    expect([a, b]).toEqual([null, null]);
  });
});
