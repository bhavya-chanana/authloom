import { generateKeyPair } from "jose";
import { afterAll, beforeAll, beforeEach, describe, expect, it } from "vitest";
import { memoryAdapter } from "../../src/adapters/memory/index.js";
import { createSecretBox } from "../../src/core/secret-box.js";
import { createAuthloom } from "../../src/index.js";
import type { Authloom, AuthloomConfig, SessionResult } from "../../src/index.js";
import { localKms } from "../../src/index.js";
import { createOAuth, github, microsoft, oidc } from "../../src/oauth/index.js";
import type { OAuth, OAuthCallbackInput, OAuthCallbackResult, OAuthOptions, OAuthProfile, OAuthProvider } from "../../src/oauth/index.js";
import { startFakeProvider, type CodeOptions, type FakeProvider } from "./fake-provider.js";
import { signUpOk } from "../core/helpers.js";

const REDIRECT = "https://app.test/auth/callback";
const PW = "correct horse battery";
const SECRET = "oauth-test-secret-0123456789abcdef-xyz";
const TID = "11111111-2222-3333-4444-555555555555";
const code = (p: Promise<unknown>) => p.then(() => "ok", (e: { code?: string }) => e.code);
type Done = SessionResult & { isNewUser: boolean; profile: OAuthProfile };
/** Asserts the callback finished with a session (no MFA challenge). */
async function done(p: Promise<OAuthCallbackResult>): Promise<Done> {
  const r = await p;
  if (r.mfaRequired) throw new Error("unexpected MFA challenge");
  return r;
}
const message = (p: Promise<unknown>) => p.then(() => "", (e: Error) => e.message);

let fake: FakeProvider;
beforeAll(async () => void (fake = await startFakeProvider("ES256")));
afterAll(async () => fake.close());

function setup(over: Partial<OAuthOptions> = {}, extraProviders: OAuthProvider[] = [], config: Partial<AuthloomConfig> = {}) {
  const adapter = memoryAdapter();
  const auth: Authloom = createAuthloom({ adapter, secret: SECRET, rateLimit: { limiter: false }, ...config });
  const providers = [
    oidc({ id: "fake", name: "Fake", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret, redirectUri: REDIRECT, scopes: ["offline"] }),
    ...extraProviders,
  ];
  const oauth: OAuth = createOAuth(auth, { providers, allowInsecureRequests: true, fetch: fake.fetch, ...over });
  /** Runs the whole dance up to a callback input. */
  async function begin(providerId: string, opts?: CodeOptions) {
    const req = await oauth.createAuthorizationRequest(providerId);
    const c = fake.issueCode(req.url, opts);
    const input: OAuthCallbackInput = {
      callbackUrl: `${REDIRECT}?code=${c}&state=${req.state}`,
      expectedState: req.state,
      codeVerifier: req.codeVerifier,
      nonce: req.nonce,
    };
    return { req, input, code: c };
  }
  const loginRaw = async (opts?: CodeOptions, providerId = "fake") => oauth.handleCallback(providerId, (await begin(providerId, opts)).input);
  const login = async (opts?: CodeOptions, providerId = "fake") => done(loginRaw(opts, providerId));
  return { auth, adapter, oauth, begin, login, loginRaw };
}

const alice = { sub: "g-1", email: "Alice@Example.com", email_verified: true, name: "Alice", picture: "https://img.test/a.png" };

describe("authorization request", () => {
  it("builds a PKCE S256 + state + nonce request with scopes and redirect_uri", async () => {
    const { oauth } = setup();
    const r = await oauth.createAuthorizationRequest("fake");
    const u = new URL(r.url);
    expect(u.origin + u.pathname).toBe(`${fake.base}/authorize`);
    const p = u.searchParams;
    expect(p.get("response_type")).toBe("code");
    expect(p.get("client_id")).toBe(fake.clientId);
    expect(p.get("redirect_uri")).toBe(REDIRECT);
    expect(p.get("scope")?.split(" ")).toEqual(["openid", "email", "profile", "offline"]);
    expect(p.get("code_challenge_method")).toBe("S256");
    expect(p.get("code_challenge")).toMatch(/^[\w-]{43}$/);
    expect(p.get("code_challenge")).not.toBe(r.codeVerifier);
    expect(p.get("state")).toBe(r.state);
    expect(p.get("nonce")).toBe(r.nonce);
    expect(r.nonce).toBeTruthy();
    const r2 = await oauth.createAuthorizationRequest("fake");
    expect(r2.state).not.toBe(r.state);
    expect(r2.codeVerifier).not.toBe(r.codeVerifier);
  });
  it("authorizationParams cannot override security params", async () => {
    const base = oidc({ id: "x", issuer: fake.issuer, clientId: "c", redirectUri: REDIRECT });
    const p = { ...base, authorizationParams: { prompt: "consent", state: "evil", code_challenge_method: "plain" } };
    const { oauth } = setup({}, [p]);
    const r = await oauth.createAuthorizationRequest("x");
    const sp = new URL(r.url).searchParams;
    expect(sp.get("prompt")).toBe("consent");
    expect(sp.get("state")).toBe(r.state);
    expect(sp.get("code_challenge_method")).toBe("S256");
  });
  it("rejects unknown providers and bad provider config", async () => {
    const { oauth, auth } = setup();
    expect(await code(oauth.createAuthorizationRequest("nope"))).toBe("OAUTH_ERROR");
    const bad = { ...github({ clientId: "c", redirectUri: REDIRECT }), getProfile: undefined };
    expect(() => createOAuth(auth, { providers: [bad] })).toThrow(/getProfile/);
    const dup = oidc({ id: "a", issuer: fake.issuer, clientId: "c", redirectUri: REDIRECT });
    expect(() => createOAuth(auth, { providers: [dup, dup] })).toThrow(/Duplicate/);
  });
  it("caches discovery per provider", async () => {
    const hits: string[] = [];
    const { oauth } = setup({ fetch: ((i: string | URL | Request, init?: RequestInit) => (hits.push(String(i)), fake.fetch(i, init))) as typeof fetch });
    await oauth.createAuthorizationRequest("fake");
    await oauth.createAuthorizationRequest("fake");
    expect(hits.filter((h) => h.includes("openid-configuration"))).toHaveLength(1);
  });
});

describe("handleCallback: sign-in and sign-up", () => {
  it("creates a new user from a verified email", async () => {
    const s = setup();
    const r = await done(s.oauth.handleCallback("fake", (await s.begin("fake", { claims: alice })).input, { ip: "9.9.9.9", userAgent: "ua" }));
    expect(r.isNewUser).toBe(true);
    expect(r.user).toMatchObject({ email: "alice@example.com", name: "Alice", image: "https://img.test/a.png" });
    expect(r.user.emailVerifiedAt).toBeInstanceOf(Date);
    expect(r.user).not.toHaveProperty("passwordHash");
    expect(r.profile).toMatchObject({ id: "g-1", emailVerified: true });
    expect(r.session).toMatchObject({ ip: "9.9.9.9", userAgent: "ua" });
    expect((await s.auth.validateSession(r.sessionToken))?.user.id).toBe(r.user.id);
    const stored = await s.adapter.getUserById(r.user.id);
    expect(stored?.passwordHash).toBeNull();
    const acc = await s.adapter.getAccount("default", "fake", "g-1");
    expect(acc).toMatchObject({ userId: r.user.id, provider: "fake" });
  });
  it("sends the client secret and PKCE verifier to the token endpoint", async () => {
    const s = setup();
    const before = fake.tokenRequests.length;
    const b = await s.begin("fake", { claims: alice });
    await s.oauth.handleCallback("fake", b.input);
    const t = fake.tokenRequests[before]!;
    expect(t).toMatchObject({ grant_type: "authorization_code", code_verifier: b.req.codeVerifier, client_secret: fake.clientSecret, redirect_uri: REDIRECT });
  });
  it("public clients (no secret) send none", async () => {
    const pub = oidc({ id: "pub", issuer: fake.issuer, clientId: fake.clientId, redirectUri: REDIRECT });
    const s = setup({}, [pub]);
    const before = fake.tokenRequests.length;
    await s.login({ claims: alice }, "pub");
    expect(fake.tokenRequests[before]).not.toHaveProperty("client_secret");
  });
  it("leaves emailVerifiedAt null when the provider does not verify the email", async () => {
    const r = await setup().login({ claims: { ...alice, email_verified: false } });
    expect(r.isNewUser).toBe(true);
    expect(r.user.emailVerifiedAt).toBeNull();
    expect(r.profile.emailVerified).toBe(false);
  });
  it("signs a returning identity into the same user", async () => {
    const s = setup();
    const first = await s.login({ claims: alice });
    const second = await s.login({ claims: { ...alice, email: "changed@example.com" } });
    expect(second.isNewUser).toBe(false);
    expect(second.user.id).toBe(first.user.id);
    expect(second.sessionToken).not.toBe(first.sessionToken);
  });
  it("rejects a disabled user", async () => {
    const s = setup();
    const first = await s.login({ claims: alice });
    await s.adapter.updateUser(first.user.id, { disabledAt: new Date() });
    expect(await code(s.login({ claims: alice }))).toBe("USER_DISABLED");
  });
  it("requires an email for a new user", async () => {
    const s = setup();
    const msg = await message(s.login({ claims: { sub: "no-email" } }));
    expect(msg).toMatch(/email required/);
    expect(await code(s.login({ claims: { sub: "no-email" } }))).toBe("OAUTH_ERROR");
    expect(await s.adapter.getAccount("default", "fake", "no-email")).toBeNull();
  });
  it("falls back to userinfo for a missing email", async () => {
    const r = await setup().login({ claims: { sub: "sub-1" }, userinfo: { email: "ui@example.com", email_verified: true } });
    expect(r.user.email).toBe("ui@example.com");
    expect(r.user.emailVerifiedAt).not.toBeNull();
  });
  it("an existing identity can sign in without an email", async () => {
    const s = setup();
    await s.login({ claims: alice });
    const r = await s.login({ claims: { sub: "g-1" }, userinfo: {} });
    expect(r.isNewUser).toBe(false);
  });
});

describe("account linking by email", () => {
  it("links to an existing verified-email user", async () => {
    const s = setup();
    const u = await signUpOk(s.auth.signUp({ email: "alice@example.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const r = await s.login({ claims: alice });
    expect(r.isNewUser).toBe(false);
    expect(r.user.id).toBe(u.user.id);
    expect((await s.adapter.getAccount("default", "fake", "g-1"))?.userId).toBe(u.user.id);
    // password still works
    await s.auth.signIn({ email: "alice@example.com", password: PW });
  });
  it("pre-hijack defence: unverified password registration loses its password and sessions on link", async () => {
    const s = setup();
    const squatter = await signUpOk(s.auth.signUp({ email: "alice@example.com", password: PW }));
    const r = await s.login({ claims: alice });
    expect(r.user.id).toBe(squatter.user.id);
    expect(r.user.emailVerifiedAt).not.toBeNull();
    expect((await s.adapter.getUserById(r.user.id))?.passwordHash).toBeNull();
    expect(await s.auth.validateSession(squatter.sessionToken)).toBeNull();
    expect(await code(s.auth.signIn({ email: "alice@example.com", password: PW }))).toBe("INVALID_CREDENTIALS");
    expect(await s.auth.validateSession(r.sessionToken)).not.toBeNull();
  });
  it("denies linking on an unverified provider email", async () => {
    const s = setup();
    await signUpOk(s.auth.signUp({ email: "alice@example.com", password: PW }));
    expect(await code(s.login({ claims: { ...alice, email_verified: false } }))).toBe("ACCOUNT_LINK_DENIED");
    expect(await s.adapter.getAccount("default", "fake", "g-1")).toBeNull();
  });
  it('accountLinking "never" denies even verified emails', async () => {
    const s = setup({ accountLinking: "never" });
    await signUpOk(s.auth.signUp({ email: "alice@example.com", password: PW }));
    expect(await code(s.login({ claims: alice }))).toBe("ACCOUNT_LINK_DENIED");
  });
  it("does not link to a disabled user", async () => {
    const s = setup();
    const u = await signUpOk(s.auth.signUp({ email: "alice@example.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { disabledAt: new Date() });
    expect(await code(s.login({ claims: alice }))).toBe("USER_DISABLED");
  });
});

const mldsa = await generateKeyPair("ML-DSA-65").then(() => true, () => false);
describe.skipIf(!mldsa)("ML-DSA upstream ID tokens", () => {
  let pq: FakeProvider;
  beforeAll(async () => void (pq = await startFakeProvider("ML-DSA-65")));
  afterAll(async () => pq.close());
  const login = (mode?: "wrong-key") => {
    const oauth = createOAuth(createAuthloom({ adapter: memoryAdapter(), secret: SECRET, rateLimit: { limiter: false } }), {
      providers: [oidc({ id: "pq", name: "PQ", issuer: pq.issuer, clientId: pq.clientId, clientSecret: pq.clientSecret, redirectUri: REDIRECT, scopes: ["offline"] })],
      allowInsecureRequests: true,
      fetch: pq.fetch,
    });
    return (async () => {
      const req = await oauth.createAuthorizationRequest("pq");
      const c = pq.issueCode(req.url, { claims: alice, ...(mode ? { mode } : {}) });
      return oauth.handleCallback("pq", { callbackUrl: `${REDIRECT}?code=${c}&state=${req.state}`, expectedState: req.state, codeVerifier: req.codeVerifier, nonce: req.nonce });
    })();
  };
  it("accepts a valid ML-DSA-65 ID token", async () => {
    expect((await done(login())).profile.email).toBe("Alice@Example.com");
  });
  it("rejects an ID token signed by the wrong ML-DSA key", async () => {
    expect(await message(login("wrong-key"))).toMatch(/ID token validation failed/);
  });
});

describe("callback validation failures", () => {
  it("rejects a state mismatch", async () => {
    const s = setup();
    const b = await s.begin("fake", { claims: alice });
    const bad = { ...b.input, expectedState: "something-else" };
    expect(await code(s.oauth.handleCallback("fake", bad))).toBe("OAUTH_ERROR");
  });
  it("rejects a missing state / verifier / nonce", async () => {
    const s = setup();
    const b = await s.begin("fake", { claims: alice });
    expect(await code(s.oauth.handleCallback("fake", { ...b.input, expectedState: "" }))).toBe("OAUTH_ERROR");
    expect(await code(s.oauth.handleCallback("fake", { ...b.input, codeVerifier: "" }))).toBe("OAUTH_ERROR");
    expect(await code(s.oauth.handleCallback("fake", { ...b.input, nonce: null }))).toBe("OAUTH_ERROR");
    expect(await code(s.oauth.handleCallback("fake", { ...b.input, callbackUrl: "not a url" }))).toBe("OAUTH_ERROR");
  });
  it("maps an error=access_denied callback to OAUTH_ERROR without echoing provider text", async () => {
    const s = setup();
    const b = await s.begin("fake");
    const input = { ...b.input, callbackUrl: `${REDIRECT}?error=access_denied&error_description=${encodeURIComponent("<script>")}&state=${b.req.state}` };
    const err = await s.oauth.handleCallback("fake", input).catch((e: Error & { code: string }) => e);
    expect((err as { code: string }).code).toBe("OAUTH_ERROR");
    expect((err as Error).message).toContain("access_denied");
    expect((err as Error).message).not.toContain("script");
  });
  it("rejects a wrong nonce (caller side and provider side)", async () => {
    const s = setup();
    const b = await s.begin("fake", { claims: alice });
    expect(await code(s.oauth.handleCallback("fake", { ...b.input, nonce: "other" }))).toBe("OAUTH_ERROR");
    expect(await code(s.login({ claims: alice, mode: "wrong-nonce" }))).toBe("OAUTH_ERROR");
  });
  it("rejects a bad code_verifier", async () => {
    const s = setup();
    const b = await s.begin("fake", { claims: alice });
    expect(await code(s.oauth.handleCallback("fake", { ...b.input, codeVerifier: "x".repeat(43) }))).toBe("OAUTH_ERROR");
  });
  it("rejects a replayed code", async () => {
    const s = setup();
    const b = await s.begin("fake", { claims: alice });
    await s.oauth.handleCallback("fake", b.input);
    expect(await code(s.oauth.handleCallback("fake", b.input))).toBe("OAUTH_ERROR");
  });
  it("rejects an ID token signed by an unknown key, an expired one, and the wrong audience", async () => {
    const s = setup();
    expect(await message(s.login({ claims: alice, mode: "wrong-key" }))).toMatch(/ID token validation failed/);
    expect(await code(s.login({ claims: alice, mode: "expired" }))).toBe("OAUTH_ERROR");
    expect(await code(s.login({ claims: alice, mode: "wrong-audience" }))).toBe("OAUTH_ERROR");
    expect(await code(s.login({ claims: { ...alice, iss: "https://evil.test" } }))).toBe("OAUTH_ERROR");
    expect(await s.adapter.getAccount("default", "fake", "g-1")).toBeNull();
  });
  it("rejects a token response without an ID token for an OIDC provider", async () => {
    expect(await code(setup().login({ claims: alice, noIdToken: true }))).toBe("OAUTH_ERROR");
  });
  it("never leaks the client secret in error messages", async () => {
    const wrong = oidc({ id: "wrong", issuer: fake.issuer, clientId: fake.clientId, clientSecret: "totally-wrong-secret", redirectUri: REDIRECT });
    const s = setup({}, [wrong]);
    const msg = await message(s.login({ claims: alice }, "wrong"));
    expect(msg).toMatch(/invalid_client/);
    expect(msg).not.toContain("totally-wrong-secret");
    expect(msg).not.toContain("bad request");
  });
});

describe("storeTokens", () => {
  it("stores nothing by default", async () => {
    const s = setup();
    await s.login({ claims: alice });
    expect(await s.adapter.getAccount("default", "fake", "g-1")).toMatchObject({ accessToken: null, refreshToken: null, expiresAt: null, scope: null });
  });
  it("stores and refreshes tokens when enabled", async () => {
    const s = setup({ storeTokens: true });
    await s.login({ claims: alice });
    const a1 = await s.adapter.getAccount("default", "fake", "g-1");
    expect(a1?.accessToken).toMatch(/^v2\./);
    expect(a1?.refreshToken).toMatch(/^v2\./);
    expect(a1?.scope).toBe("openid email profile");
    expect(a1?.expiresAt).toBeInstanceOf(Date);
    await s.login({ claims: alice });
    const a2 = await s.adapter.getAccount("default", "fake", "g-1");
    expect(a2?.id).toBe(a1?.id);
    expect(a2?.accessToken).not.toBe(a1?.accessToken);
    expect(a2?.accessToken).toMatch(/^v2\./);
    expect(a2?.refreshToken).toMatch(/^v2\./);
  });
});

describe("token encryption at rest", () => {
  it("never stores plaintext and round-trips through getAccountTokens", async () => {
    const s = setup({ storeTokens: true });
    const r = await s.login({ claims: alice });
    const a = await s.adapter.getAccount("default", "fake", "g-1");
    expect(a?.accessToken).not.toMatch(/^at-/);
    expect(a?.refreshToken).not.toMatch(/^rt-/);
    const t = await s.oauth.getAccountTokens(r.user.id, "fake");
    expect(t?.accessToken).toMatch(/^at-/);
    expect(t?.refreshToken).toMatch(/^rt-/);
    expect(t?.idToken).toBeNull();
    expect(t?.scope).toBe("openid email profile");
    expect(t?.expiresAt).toBeInstanceOf(Date);
  });
  it("throws on tampered ciphertext instead of returning garbage", async () => {
    const s = setup({ storeTokens: true });
    const r = await s.login({ claims: alice });
    const a = (await s.adapter.getAccount("default", "fake", "g-1"))!;
    const parts = a.accessToken!.split(".");
    parts[2] = (parts[2]![0] === "A" ? "B" : "A") + parts[2]!.slice(1);
    await s.adapter.updateAccount(a.id, { accessToken: parts.join(".") });
    expect(await code(s.oauth.getAccountTokens(r.user.id, "fake"))).toBe("CONFIG_ERROR");
    await s.adapter.updateAccount(a.id, { accessToken: "at-plaintext" });
    expect(await code(s.oauth.getAccountTokens(r.user.id, "fake"))).toBe("CONFIG_ERROR");
  });
  it("binds each ciphertext to its account and column", async () => {
    const s = setup({ storeTokens: true });
    const r = await s.login({ claims: alice });
    const a = (await s.adapter.getAccount("default", "fake", "g-1"))!;
    // Swapping the access and refresh ciphertexts must not decrypt.
    await s.adapter.updateAccount(a.id, { accessToken: a.refreshToken, refreshToken: a.accessToken });
    expect(await code(s.oauth.getAccountTokens(r.user.id, "fake"))).toBe("CONFIG_ERROR");
    // A ciphertext written for another identity must not decrypt here either.
    const box = createSecretBox(SECRET, "oauth-tokens");
    const forged = await box.encrypt("at-other", JSON.stringify(["default", "fake", "g-2", "access"]));
    await s.adapter.updateAccount(a.id, { accessToken: forged, refreshToken: null });
    expect(await code(s.oauth.getAccountTokens(r.user.id, "fake"))).toBe("CONFIG_ERROR");
    const genuine = await box.encrypt("at-mine", JSON.stringify(["default", "fake", "g-1", "access"]));
    await s.adapter.updateAccount(a.id, { accessToken: genuine });
    expect((await s.oauth.getAccountTokens(r.user.id, "fake"))?.accessToken).toBe("at-mine");
  });
  it("keeps the stored refresh token encrypted when a later sign-in returns a new one or none", async () => {
    const s = setup({ storeTokens: true });
    const r = await s.login({ claims: alice });
    await s.login({ claims: alice });
    const a = (await s.adapter.getAccount("default", "fake", "g-1"))!;
    expect(a.refreshToken).toMatch(/^v2\./);
    expect((await s.oauth.getAccountTokens(r.user.id, "fake"))?.refreshToken).toMatch(/^rt-/);
  });
  it("keeps a valid stored refresh token but drops a legacy plaintext one when the provider sends none", async () => {
    const s = setup({ storeTokens: true });
    const r = await s.login({ claims: alice });
    await s.login({ claims: alice, noRefreshToken: true });
    expect((await s.oauth.getAccountTokens(r.user.id, "fake"))?.refreshToken).toMatch(/^rt-/);
    const a = (await s.adapter.getAccount("default", "fake", "g-1"))!;
    await s.adapter.updateAccount(a.id, { refreshToken: "rt-legacy-plaintext" });
    await s.login({ claims: alice, noRefreshToken: true });
    const after = (await s.adapter.getAccount("default", "fake", "g-1"))!;
    expect(after.refreshToken).toBeNull();
    const t = await s.oauth.getAccountTokens(r.user.id, "fake");
    expect(t?.accessToken).toMatch(/^at-/);
    expect(t?.refreshToken).toBeNull();
  });
  it("keeps an envelope-encrypted refresh token when the KMS can't unwrap it", async () => {
    const base = localKms(SECRET, "k1");
    let down = false;
    const kms = { ...base, unwrapKey: (w: string, id: string) => (down ? Promise.reject(new Error("kms unavailable")) : base.unwrapKey(w, id)) };
    const s = setup({ storeTokens: true }, [], { kms });
    await s.login({ claims: alice });
    const stored = (await s.adapter.getAccount("default", "fake", "g-1"))!.refreshToken;
    expect(stored).toMatch(/^e1\./);
    down = true;
    await s.login({ claims: alice, noRefreshToken: true });
    expect((await s.adapter.getAccount("default", "fake", "g-1"))!.refreshToken).toBe(stored);
  });
  it("keeps a secret-encrypted refresh token when moving to a KMS that can't wrap yet", async () => {
    const s1 = setup({ storeTokens: true });
    await s1.login({ claims: alice });
    const stored = (await s1.adapter.getAccount("default", "fake", "g-1"))!.refreshToken;
    expect(stored).toMatch(/^v2\./);
    const base = localKms(SECRET, "k1");
    // the first wrap (the new access token) succeeds, the second (re-encrypting the kept refresh token) is throttled
    let wraps = 0;
    const kms = { ...base, wrapKey: (k: Uint8Array) => (++wraps > 1 ? Promise.reject(new Error("throttled")) : base.wrapKey(k)) };
    const s2 = setup({ storeTokens: true }, [], { kms, secret: SECRET, adapter: s1.adapter });
    await s2.login({ claims: alice, noRefreshToken: true });
    const after = (await s1.adapter.getAccount("default", "fake", "g-1"))!;
    expect(after.accessToken).toMatch(/^e1\./);
    expect(after.refreshToken).toBe(stored);
    expect((await s2.oauth.getAccountTokens(after.userId, "fake"))?.refreshToken).toMatch(/^rt-/);
  });
  it("domain-separates TOTP and OAuth keys", async () => {
    const s = setup({ storeTokens: true });
    const r = await s.login({ claims: alice });
    const a = (await s.adapter.getAccount("default", "fake", "g-1"))!;
    const totp = createSecretBox(SECRET, "totp");
    await expect(totp.decrypt(a.accessToken!)).rejects.toThrow();
    await s.adapter.updateAccount(a.id, { accessToken: await totp.encrypt("at-from-totp-box") });
    expect(await code(s.oauth.getAccountTokens(r.user.id, "fake"))).toBe("CONFIG_ERROR");
    await expect(createSecretBox(SECRET, "oauth-tokens").decrypt(await totp.encrypt("x"))).rejects.toThrow();
  });
  it("returns null with no account or when nothing is stored, and respects the tenant", async () => {
    const off = setup();
    const r = await off.login({ claims: alice });
    expect(await off.oauth.getAccountTokens(r.user.id, "fake")).toBeNull();
    const on = setup({ storeTokens: true });
    expect(await on.oauth.getAccountTokens("nobody", "fake")).toBeNull();
    const u = await on.login({ claims: alice });
    const acc = (await on.adapter.getAccount("default", "fake", "g-1"))!;
    await on.adapter.updateAccount(acc.id, {});
    const other = createOAuth(on.auth.tenant(TID), { providers: [on.oauth.getProvider("fake")], storeTokens: true });
    expect(await other.getAccountTokens(u.user.id, "fake")).toBeNull();
  });
  it("fails fast with CONFIG_ERROR when storeTokens is on without a usable secret", () => {
    for (const secret of [undefined, "short"]) {
      const auth = createAuthloom({ adapter: memoryAdapter(), secret, rateLimit: { limiter: false } });
      const mk = () => createOAuth(auth, { providers: [], storeTokens: true });
      expect(mk).toThrow(/32/);
      try { mk(); } catch (e) { expect((e as { code?: string }).code).toBe("CONFIG_ERROR"); }
      expect(() => createOAuth(auth, { providers: [] })).not.toThrow();
    }
  });
});

describe("linkAccount / unlinkAccount", () => {
  it("links to a signed-in user, idempotently, and denies other users' identities", async () => {
    const s = setup();
    const u = await signUpOk(s.auth.signUp({ email: "u@example.com", password: PW }));
    const v = await signUpOk(s.auth.signUp({ email: "v@example.com", password: PW }));
    const profile = await s.oauth.linkAccount(u.user.id, "fake", (await s.begin("fake", { claims: { ...alice, email: "other@example.com" } })).input);
    expect(profile.id).toBe("g-1");
    expect((await s.adapter.listAccountsByUser(u.user.id)).map((a) => a.provider)).toEqual(["fake"]);
    // idempotent
    await s.oauth.linkAccount(u.user.id, "fake", (await s.begin("fake", { claims: alice })).input);
    expect(await s.adapter.listAccountsByUser(u.user.id)).toHaveLength(1);
    // another user cannot claim the identity
    expect(await code(s.oauth.linkAccount(v.user.id, "fake", (await s.begin("fake", { claims: alice })).input))).toBe("ACCOUNT_LINK_DENIED");
    // the same user cannot attach a second identity at the same provider
    expect(await code(s.oauth.linkAccount(u.user.id, "fake", (await s.begin("fake", { claims: { ...alice, sub: "g-2" } })).input))).toBe("ACCOUNT_LINK_DENIED");
    expect(await code(s.oauth.linkAccount("missing", "fake", (await s.begin("fake", { claims: alice })).input))).toBe("USER_NOT_FOUND");
  });
  it("validates the callback when linking", async () => {
    const s = setup();
    const u = await signUpOk(s.auth.signUp({ email: "u@example.com", password: PW }));
    const b = await s.begin("fake", { claims: alice });
    expect(await code(s.oauth.linkAccount(u.user.id, "fake", { ...b.input, expectedState: "bad" }))).toBe("OAUTH_ERROR");
    expect(await s.adapter.listAccountsByUser(u.user.id)).toHaveLength(0);
  });
  it("unlink refuses to remove the only way to sign in", async () => {
    const s = setup();
    const r = await s.login({ claims: alice });
    expect(await code(s.oauth.unlinkAccount(r.user.id, "fake"))).toBe("ACCOUNT_LINK_DENIED");
    expect(await s.adapter.getAccount("default", "fake", "g-1")).not.toBeNull();
  });
  it("unlink works when the user has a password", async () => {
    const s = setup();
    const u = await signUpOk(s.auth.signUp({ email: "u@example.com", password: PW }));
    await s.oauth.linkAccount(u.user.id, "fake", (await s.begin("fake", { claims: alice })).input);
    await s.oauth.unlinkAccount(u.user.id, "fake");
    expect(await s.adapter.listAccountsByUser(u.user.id)).toHaveLength(0);
    await s.oauth.unlinkAccount(u.user.id, "fake"); // no-op
  });
  it("unlink works when another provider remains", async () => {
    const second = oidc({ id: "second", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret, redirectUri: REDIRECT });
    const s = setup({}, [second]);
    const r = await s.login({ claims: alice });
    await s.oauth.linkAccount(r.user.id, "second", (await s.begin("second", { claims: { ...alice, sub: "s-1" } })).input);
    await s.oauth.unlinkAccount(r.user.id, "fake");
    expect((await s.adapter.listAccountsByUser(r.user.id)).map((a) => a.provider)).toEqual(["second"]);
    expect(await code(s.oauth.unlinkAccount(r.user.id, "second"))).toBe("ACCOUNT_LINK_DENIED");
  });
});

describe("github (oauth2)", () => {
  function ghSetup(over: Partial<OAuthOptions> = {}) {
    const gh = {
      ...github({ clientId: fake.clientId, clientSecret: fake.clientSecret, redirectUri: REDIRECT }),
      authorizationEndpoint: `${fake.base}/authorize`,
      tokenEndpoint: `${fake.base}/token`,
    };
    const s = setup(over, [gh]);
    return { ...s, ghLogin: (opts: CodeOptions) => s.login({ noIdToken: true, ...opts }, "github") };
  }
  const emails = [
    { email: "old@example.com", primary: false, verified: true },
    { email: "Octo@Example.com", primary: true, verified: true },
    { email: "other@example.com", primary: false, verified: false },
  ];

  it("builds a plain OAuth2 request (PKCE and state, no nonce) with the github scopes", async () => {
    const { oauth } = ghSetup();
    const r = await oauth.createAuthorizationRequest("github");
    const p = new URL(r.url).searchParams;
    expect(r.nonce).toBeNull();
    expect(p.has("nonce")).toBe(false);
    expect(p.get("scope")).toBe("read:user user:email");
    expect(p.get("code_challenge_method")).toBe("S256");
    expect(p.get("state")).toBe(r.state);
  });
  it("uses the primary verified email and the numeric id", async () => {
    const s = ghSetup();
    const r = await s.ghLogin({ github: { user: { name: "Octo Cat", email: "public@example.com", avatar_url: "https://img.test/o" }, emails } });
    expect(r.isNewUser).toBe(true);
    expect(r.profile).toMatchObject({ id: "4242", email: "Octo@Example.com", emailVerified: true, name: "Octo Cat", image: "https://img.test/o" });
    expect(r.user.email).toBe("octo@example.com");
    expect(r.user.emailVerifiedAt).not.toBeNull();
    expect((await s.adapter.getAccount("default", "github", "4242"))?.userId).toBe(r.user.id);
  });
  it("links by the primary verified email", async () => {
    const s = ghSetup();
    const u = await signUpOk(s.auth.signUp({ email: "octo@example.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    expect((await s.ghLogin({ github: { emails } })).user.id).toBe(u.user.id);
  });
  it("without a verified primary email: unverified public email creates an unverified user and never links", async () => {
    const s = ghSetup();
    const unverified = [{ email: "octo@example.com", primary: true, verified: false }];
    const r = await s.ghLogin({ github: { user: { email: "public@example.com" }, emails: unverified } });
    expect(r.profile).toMatchObject({ email: "public@example.com", emailVerified: false });
    expect(r.user.emailVerifiedAt).toBeNull();
    const s2 = ghSetup();
    await signUpOk(s2.auth.signUp({ email: "public@example.com", password: PW }));
    expect(await code(s2.ghLogin({ github: { user: { email: "public@example.com" }, emails: unverified } }))).toBe("ACCOUNT_LINK_DENIED");
  });
  it("without any usable email the sign-up is rejected", async () => {
    const s = ghSetup();
    expect(await message(s.ghLogin({ github: { emails: [{ email: "a@b.co", primary: true, verified: false }] } }))).toMatch(/email required/);
    expect(await code(s.ghLogin({ github: { emails: null } }))).toBe("OAUTH_ERROR");
  });
});

describe("microsoft", () => {
  const msIss = `https://login.microsoftonline.com/${TID}/v2.0`;
  const claims = { ...alice, tid: TID, iss: msIss };
  function msSetup(tenant?: string) {
    const ms = microsoft({ clientId: fake.clientId, clientSecret: fake.clientSecret, redirectUri: REDIRECT, ...(tenant ? { tenant } : {}) });
    return setup({}, [ms]);
  }
  beforeEach(() => fake.setDiscoveryIssuer("https://login.microsoftonline.com/{tenantid}/v2.0"));
  afterAll(() => fake.setDiscoveryIssuer(null));

  it("defaults to the common tenant and validates tenant input", () => {
    expect(microsoft({ clientId: "c", redirectUri: REDIRECT }).issuer).toBe("https://login.microsoftonline.com/common/v2.0");
    expect(microsoft({ clientId: "c", redirectUri: REDIRECT, tenant: TID }).issuer).toBe(`https://login.microsoftonline.com/${TID}/v2.0`);
    expect(() => microsoft({ clientId: "c", redirectUri: REDIRECT, tenant: "contoso.com" })).toThrow(/tenant/);
    expect(() => microsoft({ clientId: "c", redirectUri: REDIRECT, tenant: "../evil" })).toThrow(/tenant/);
  });
  it("accepts a multi-tenant token whose iss matches its tid, without treating the email as verified", async () => {
    const s = msSetup();
    const r = await s.login({ claims: { ...claims, email_verified: undefined } }, "microsoft");
    expect(r.isNewUser).toBe(true);
    expect(r.profile.emailVerified).toBe(false);
    expect(r.user.emailVerifiedAt).toBeNull();
  });
  it("treats xms_edov as email verification", async () => {
    const r = await msSetup().login({ claims: { ...claims, email_verified: undefined, xms_edov: true } }, "microsoft");
    expect(r.profile.emailVerified).toBe(true);
    expect(r.user.emailVerifiedAt).not.toBeNull();
  });
  it("rejects an iss that does not match the tid, a non-GUID tid, a missing tid and foreign issuers", async () => {
    const s = msSetup();
    const other = "99999999-2222-3333-4444-555555555555";
    expect(await code(s.login({ claims: { ...claims, iss: `https://login.microsoftonline.com/${other}/v2.0` } }, "microsoft"))).toBe("OAUTH_ERROR");
    expect(await code(s.login({ claims: { ...claims, tid: "../x", iss: "https://login.microsoftonline.com/../x/v2.0" } }, "microsoft"))).toBe("OAUTH_ERROR");
    expect(await code(s.login({ claims: { ...claims, tid: undefined } }, "microsoft"))).toBe("OAUTH_ERROR");
    expect(await code(s.login({ claims: { ...claims, iss: "https://evil.test/v2.0" } }, "microsoft"))).toBe("OAUTH_ERROR");
    expect(await code(s.login({ claims, mode: "wrong-key" }, "microsoft"))).toBe("OAUTH_ERROR");
  });
  it("a single-tenant provider requires discovery to report that exact issuer", async () => {
    fake.setDiscoveryIssuer(null);
    const s = msSetup(TID);
    expect(await code(s.oauth.createAuthorizationRequest("microsoft"))).toBe("OAUTH_ERROR");
    fake.setDiscoveryIssuer(msIss);
    const s2 = msSetup(TID);
    const r = await s2.login({ claims }, "microsoft");
    expect(r.isNewUser).toBe(true);
    expect(await code(s2.login({ claims: { ...claims, iss: "https://login.microsoftonline.com/99999999-2222-3333-4444-555555555555/v2.0" } }, "microsoft"))).toBe("OAUTH_ERROR");
  });
  it("rejects a multi-tenant discovery document that does not use the template issuer", async () => {
    fake.setDiscoveryIssuer("https://login.microsoftonline.com/common/v2.0");
    expect(await code(msSetup().oauth.createAuthorizationRequest("microsoft"))).toBe("OAUTH_ERROR");
  });
  it("accepts an iss callback parameter only in Entra tenant form", async () => {
    const s = msSetup();
    const b = await s.begin("microsoft", { claims });
    const ok = { ...b.input, callbackUrl: `${b.input.callbackUrl}&iss=${encodeURIComponent(msIss)}` };
    expect((await done(s.oauth.handleCallback("microsoft", ok))).isNewUser).toBe(true);
    const b2 = await s.begin("microsoft", { claims });
    const bad = { ...b2.input, callbackUrl: `${b2.input.callbackUrl}&iss=${encodeURIComponent("https://evil.test")}` };
    expect(await code(s.oauth.handleCallback("microsoft", bad))).toBe("OAUTH_ERROR");
  });
});

describe("tenants, MFA and events", () => {
  const providerFor = () =>
    oidc({ id: "fake", name: "Fake", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret, redirectUri: REDIRECT });
  async function tenantSetup() {
    const adapter = memoryAdapter();
    const events: Array<{ type: string; tenantId: string; method?: string }> = [];
    const auth: Authloom = createAuthloom({ adapter, rateLimit: { limiter: false }, hooks: { onEvent: (e) => void events.push(e as never) } });
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = auth.tenant("acme");
    const opts = { providers: [providerFor()], allowInsecureRequests: true, fetch: fake.fetch };
    const oauthDefault = createOAuth(auth, opts);
    const oauthAcme = createOAuth(acme, opts);
    const run = async (oauth: OAuth, claims: Record<string, unknown>) => {
      const req = await oauth.createAuthorizationRequest("fake");
      const c = fake.issueCode(req.url, { claims });
      return oauth.handleCallback("fake", {
        callbackUrl: `${REDIRECT}?code=${c}&state=${req.state}`,
        expectedState: req.state,
        codeVerifier: req.codeVerifier,
        nonce: req.nonce,
      });
    };
    return { adapter, auth, acme, events, oauthDefault, oauthAcme, run };
  }

  it("is bound to the tenant it was created for: same identity, separate users", async () => {
    const s = await tenantSetup();
    const a = await done(s.run(s.oauthDefault, alice));
    const b = await done(s.run(s.oauthAcme, alice));
    expect(a.user.id).not.toBe(b.user.id);
    expect(a.user.tenantId).toBe("default");
    expect(b.user.tenantId).toBe("acme");
    expect((await s.adapter.getAccount("default", "fake", "g-1"))?.userId).toBe(a.user.id);
    expect((await s.adapter.getAccount("acme", "fake", "g-1"))).toMatchObject({ userId: b.user.id, tenantId: "acme" });
    expect(await s.acme.validateSession(b.sessionToken)).not.toBeNull();
    expect(await s.acme.validateSession(a.sessionToken)).toBeNull();
    expect(a.session.amr).toEqual(["oauth"]);
    // returning identity signs into the right tenant's user
    expect((await done(s.run(s.oauthAcme, alice))).user.id).toBe(b.user.id);
    // linking/unlinking across tenants is refused
    const input = (await (async () => {
      const req = await s.oauthAcme.createAuthorizationRequest("fake");
      const c = fake.issueCode(req.url, { claims: { ...alice, sub: "g-9" } });
      return { callbackUrl: `${REDIRECT}?code=${c}&state=${req.state}`, expectedState: req.state, codeVerifier: req.codeVerifier, nonce: req.nonce };
    })());
    expect(await code(s.oauthAcme.linkAccount(a.user.id, "fake", input))).toBe("USER_NOT_FOUND");
    expect(await code(s.oauthAcme.unlinkAccount(a.user.id, "fake"))).toBe("USER_NOT_FOUND");
  });

  it("does not link to a same-email user of another tenant", async () => {
    const s = await tenantSetup();
    const u = await signUpOk(s.auth.signUp({ email: "alice@example.com", password: PW }));
    await s.adapter.updateUser(u.user.id, { emailVerifiedAt: new Date() });
    const b = await done(s.run(s.oauthAcme, alice));
    expect(b.isNewUser).toBe(true);
    expect(b.user.id).not.toBe(u.user.id);
  });

  it("emits user.signed_up (oauth) with the tenant for new users only", async () => {
    const s = await tenantSetup();
    await s.run(s.oauthAcme, alice);
    await s.run(s.oauthAcme, alice);
    const ups = s.events.filter((e) => e.type === "user.signed_up");
    expect(ups).toEqual([expect.objectContaining({ tenantId: "acme", method: "oauth" })]);
    expect(s.events.filter((e) => e.type === "user.signed_in")).toHaveLength(2);
  });

  it("returns an MfaChallenge instead of a session when the user has MFA", async () => {
    const s = await tenantSetup();
    const first = await done(s.run(s.oauthDefault, alice));
    await s.adapter.updateUser(first.user.id, { mfaEnabled: true });
    const r = await s.run(s.oauthDefault, alice);
    expect(r.mfaRequired).toBe(true);
    if (!r.mfaRequired) return;
    expect(r).not.toHaveProperty("sessionToken");
    expect(r.userId).toBe(first.user.id);
    expect(r.profile.id).toBe("g-1");
    expect(r.isNewUser).toBe(false);
    const row = await s.adapter.getVerificationToken((await import("../../src/core/crypto.js")).sha256Hex(r.mfaToken), "mfa_pending");
    expect(row).toMatchObject({ tenantId: "default", identifier: first.user.id, data: { amr: ["oauth"] } });
  });

  it("pre-hijack defence also removes MFA factors and passkeys of the unverified registrant", async () => {
    const s = await tenantSetup();
    const squatter = await signUpOk(s.auth.signUp({ email: "alice@example.com", password: PW }));
    await s.adapter.updateUser(squatter.user.id, { mfaEnabled: true });
    const now = new Date();
    await s.adapter.createMfaFactor({ id: "f1", userId: squatter.user.id, type: "totp", secret: "x", label: null, confirmedAt: now, lastUsedStep: null, createdAt: now });
    await s.adapter.replaceRecoveryCodes(squatter.user.id, [{ id: "rc1", userId: squatter.user.id, codeHash: "h", usedAt: null, createdAt: now }]);
    await s.adapter.createPasskey({
      id: "pk1", userId: squatter.user.id, tenantId: "default", publicKey: "k", counter: 0, transports: [], deviceType: "singleDevice",
      backedUp: false, name: null, createdAt: now, lastUsedAt: null,
    });
    const r = await done(s.run(s.oauthDefault, alice)); // no MFA challenge: the squatter's second factors are gone
    expect(r.user.id).toBe(squatter.user.id);
    expect(await s.adapter.listMfaFactors(squatter.user.id)).toEqual([]);
    expect(await s.adapter.listRecoveryCodes(squatter.user.id)).toEqual([]);
    expect(await s.adapter.listPasskeysByUser(squatter.user.id)).toEqual([]);
    expect((await s.adapter.getUserById(squatter.user.id))?.mfaEnabled).toBe(false);
  });

  it("createOAuth needs an instance made by createAuthloom", () => {
    expect(() => createOAuth({} as never, { providers: [] })).toThrow(/createAuthloom/);
  });
});

describe("tenant sign-up policy", () => {
  async function policySetup() {
    const adapter = memoryAdapter();
    const auth: Authloom = createAuthloom({ adapter, rateLimit: { limiter: false } });
    await auth.tenants.create({ id: "acme", name: "Acme" });
    await auth.tenant("acme").rbac.createRole("member", { permissions: [] });
    const acme = auth.tenant("acme");
    const oauth = createOAuth(acme, {
      providers: [oidc({ id: "fake", name: "Fake", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret, redirectUri: REDIRECT })],
      allowInsecureRequests: true,
      fetch: fake.fetch,
    });
    const run = async (claims: Record<string, unknown>) => {
      const req = await oauth.createAuthorizationRequest("fake");
      const c = fake.issueCode(req.url, { claims });
      return oauth.handleCallback("fake", {
        callbackUrl: `${REDIRECT}?code=${c}&state=${req.state}`,
        expectedState: req.state,
        codeVerifier: req.codeVerifier,
        nonce: req.nonce,
      });
    };
    return { adapter, auth, acme, run };
  }

  it("invite-only refuses to create a user from a provider profile, and creates nothing", async () => {
    const s = await policySetup();
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    expect(await code(s.run(alice))).toBe("SIGNUP_NOT_ALLOWED");
    expect(await s.acme.listUsers()).toEqual([]);
    expect(await s.adapter.getAccount("acme", "fake", "g-1")).toBeNull();
  });

  it("invite-only still lets an existing user sign in with a linked account", async () => {
    const s = await policySetup();
    await s.run(alice); // open: creates and links
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });
    expect(await code(s.run(alice))).toBe("ok");
  });

  it("domain policy needs an allowed domain and a provider-verified email", async () => {
    const s = await policySetup();
    await s.auth.tenants.updateSettings("acme", { signUpPolicy: "domain", allowedDomains: ["example.com"] });
    expect(await code(s.run({ ...alice, sub: "g-2", email: "x@other.org" }))).toBe("SIGNUP_NOT_ALLOWED");
    // an unverified provider email proves nothing about the domain
    expect(await code(s.run({ ...alice, sub: "g-3", email_verified: false }))).toBe("SIGNUP_NOT_ALLOWED");
    expect(await code(s.run(alice))).toBe("ok");
    expect((await s.acme.listUsers()).map((u) => u.email)).toEqual(["alice@example.com"]);
  });

  it("auto-join gives a verified-domain user the roles on creation", async () => {
    const s = await policySetup();
    const records: Record<string, string[][]> = {};
    const auth2 = createAuthloom({
      adapter: s.adapter,
      rateLimit: { limiter: false },
      dns: { resolveTxt: async (n) => records[n] ?? Promise.reject(new Error("ENOTFOUND")) },
    });
    const acme = auth2.tenant("acme");
    const { domain, txtRecord } = await acme.domains.add("example.com");
    records[txtRecord.name] = [[txtRecord.value]];
    await acme.domains.verify(domain.id);
    await auth2.tenants.updateSettings("acme", { autoJoin: { enabled: true, roles: ["member"] } });
    const oauth = createOAuth(acme, {
      providers: [oidc({ id: "fake", name: "Fake", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret, redirectUri: REDIRECT })],
      allowInsecureRequests: true,
      fetch: fake.fetch,
    });
    const req = await oauth.createAuthorizationRequest("fake");
    const c = fake.issueCode(req.url, { claims: alice });
    const r = await done(oauth.handleCallback("fake", { callbackUrl: `${REDIRECT}?code=${c}&state=${req.state}`, expectedState: req.state, codeVerifier: req.codeVerifier, nonce: req.nonce }));
    expect(await acme.rbac.getUserRoles(r.user.id)).toEqual(["member"]);
    // an unverified provider email gets no roles
    const req2 = await oauth.createAuthorizationRequest("fake");
    const c2 = fake.issueCode(req2.url, { claims: { ...alice, sub: "g-9", email: "bob@example.com", email_verified: false } });
    const r2 = await done(oauth.handleCallback("fake", { callbackUrl: `${REDIRECT}?code=${c2}&state=${req2.state}`, expectedState: req2.state, codeVerifier: req2.codeVerifier, nonce: req2.nonce }));
    expect(await acme.rbac.getUserRoles(r2.user.id)).toEqual([]);
  });
});

describe("enforceSso", () => {
  async function enforcedSetup() {
    const adapter = memoryAdapter();
    const records: Record<string, string[][]> = {};
    const auth: Authloom = createAuthloom({
      adapter,
      secret: SECRET,
      rateLimit: { limiter: false },
      sso: { fetch: fake.fetch, allowInsecureRequests: true },
      dns: { resolveTxt: async (n) => records[n] ?? Promise.reject(new Error("ENOTFOUND")) },
    });
    await auth.tenants.create({ id: "acme", name: "Acme" });
    const acme = auth.tenant("acme");
    const { domain, txtRecord } = await acme.domains.add("acme.com");
    records[txtRecord.name] = [[txtRecord.value]];
    await acme.domains.verify(domain.id);
    const conn = await acme.sso.create({ name: "Fake IdP", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret });
    const oauth = createOAuth(acme, {
      providers: [oidc({ id: "fake", name: "Fake", issuer: fake.issuer, clientId: fake.clientId, clientSecret: fake.clientSecret, redirectUri: REDIRECT })],
      allowInsecureRequests: true,
      fetch: fake.fetch,
    });
    const run = async (claims: Record<string, unknown>) => {
      const req = await oauth.createAuthorizationRequest("fake");
      const c = fake.issueCode(req.url, { claims });
      return oauth.handleCallback("fake", { callbackUrl: `${REDIRECT}?code=${c}&state=${req.state}`, expectedState: req.state, codeVerifier: req.codeVerifier, nonce: req.nonce });
    };
    const enforce = () => auth.tenants.updateSettings("acme", { enforceSso: true });
    return { adapter, auth, acme, conn, run, enforce };
  }
  const bob = { sub: "b-1", email: "bob@acme.com", email_verified: true, name: "Bob" };
  const refused = async (p: Promise<unknown>) => p.then(() => ({ code: "ok" }), (e: { code?: string; details?: unknown }) => ({ code: e.code, details: e.details }));

  it("a known linked identity is refused with SSO_REQUIRED", async () => {
    const s = await enforcedSetup();
    await s.run(bob); // open policy: creates and links before enforcement
    await s.enforce();
    expect(await refused(s.run(bob))).toEqual({ code: "SSO_REQUIRED", details: { connectionId: s.conn.id } });
  });

  it("a verified email matching an unverified user is refused without scrubbing or linking", async () => {
    const s = await enforcedSetup();
    const squatter = await signUpOk(s.acme.signUp({ email: "bob@acme.com", password: PW }));
    await s.enforce();
    expect((await refused(s.run(bob))).code).toBe("SSO_REQUIRED");
    const after = await s.adapter.getUserById(squatter.user.id);
    expect(after?.passwordHash).not.toBeNull();
    expect(after?.emailVerifiedAt).toBeNull();
    expect(await s.acme.validateSession(squatter.sessionToken)).toBeNull(); // dead by enforcement, not by a scrub
    expect(await s.adapter.getAccount("acme", "fake", "b-1")).toBeNull();
  });

  it("an unknown email under open sign-up creates no user", async () => {
    const s = await enforcedSetup();
    await s.enforce();
    expect((await refused(s.run(bob))).code).toBe("SSO_REQUIRED");
    expect(await s.acme.listUsers()).toEqual([]);
    expect(await s.adapter.getAccount("acme", "fake", "b-1")).toBeNull();
  });
});
