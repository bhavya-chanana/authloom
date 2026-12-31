/** The `cnsa2` mode on every adapter: what it writes, and what happens to a database written before it was turned on. */
import { afterEach, beforeEach, describe, expect, it } from "vitest";
import type { DatabaseAdapter } from "../../src/adapter.js";
import { createSecretBox } from "../../src/core/secret-box.js";
import { base32Decode, totpAt, totpStep } from "../../src/core/totp.js";
import { createAuthloom, generateKeyPairPem } from "../../src/index.js";
import type { Authloom, AuthloomConfig, Cnsa2Config } from "../../src/index.js";
import { createOAuth, oidc } from "../../src/oauth/index.js";
import { createProvider } from "../../src/provider/index.js";
import { ok, signUpOk } from "../core/helpers.js";
import { authorizeUrl, basic, form, pkce, q, REDIRECT } from "../provider/helpers.js";
import { ADAPTERS, code, mlDsa, PW, SECRET, SHA256, SHA384 } from "./helpers.js";

const EMAIL = "ann@example.com";
const ISS = "https://auth.test";
const NEW_PW = "another long passphrase";
const EXCEPTIONS: NonNullable<Cnsa2Config["exceptions"]> = ["totp", "social-login", "sso", "pkce"];
const MIGRATE: Cnsa2Config = { existingData: "migrate", exceptions: EXCEPTIONS };
const REFUSE: Cnsa2Config = { existingData: "refuse", exceptions: EXCEPTIONS };
const es256 = generateKeyPairPem("ES256").privateKeyPem;
const pem87 = mlDsa ? generateKeyPairPem("ML-DSA-87").privateKeyPem : "";
const jwt = { issuer: ISS, audience: "api", alg: "ML-DSA-87" as const, privateKeyPem: pem87 };

for (const db of ADAPTERS) {
  describe.skipIf(!db.available)(`cnsa2 on ${db.name}`, () => {
    let adapter: DatabaseAdapter;
    let close: () => Promise<void>;
    beforeEach(async () => void ({ adapter, close } = await db.open()));
    afterEach(() => close());

    /** An app on the same database. `sent` collects the tokens it mails out. */
    function app(cnsa2?: Cnsa2Config, over: Partial<AuthloomConfig> = {}) {
      const sent: Record<string, string> = {};
      const auth = createAuthloom({
        adapter,
        secret: SECRET,
        rateLimit: { limiter: false },
        sso: { allowInsecureRequests: true, fetch: discovery },
        hooks: {
          sendMagicLink: ({ token }) => void (sent.magic = token),
          sendPasswordResetEmail: ({ token }) => void (sent.reset = token),
          sendInvitation: ({ token }) => void (sent.invite = token),
        },
        ...(cnsa2 ? { cnsa2 } : {}),
        ...over,
      });
      return { auth, sent };
    }
    const discovery: typeof fetch = async (input) => {
      const issuer = new URL(input instanceof Request ? input.url : String(input)).origin;
      return Response.json({ issuer, authorization_endpoint: `${issuer}/a`, token_endpoint: `${issuer}/t`, jwks_uri: `${issuer}/j`, code_challenge_methods_supported: ["S256"] });
    };
    const signUp = async (auth: Authloom, email = EMAIL) => {
      const r = await signUpOk(auth.signUp({ email, password: PW }));
      await adapter.updateUser(r.user.id, { emailVerifiedAt: new Date() });
      return r;
    };
    const user = async () => (await adapter.getUserByEmail("default", EMAIL))!;
    const totp = (secret: string, offset = 0) => totpAt(base32Decode(secret), totpStep(new Date()) + offset);
    const oauthOn = (auth: Authloom) =>
      createOAuth(auth, { storeTokens: true, providers: [oidc({ id: "idp", issuer: "https://idp.test", clientId: "c", redirectUri: REDIRECT })] });
    const account = async (userId: string) => (await adapter.listAccountsByUser(userId))[0]!;
    /** A linked account whose tokens were encrypted before the mode was on. */
    const linkOldAccount = async (userId: string) => {
      const box = createSecretBox(SECRET, "oauth-tokens");
      const aad = (field: string) => JSON.stringify(["default", "idp", "p-1", field]);
      return adapter.createAccount({
        id: `acc-${userId}`, userId, tenantId: "default", provider: "idp", providerAccountId: "p-1", expiresAt: null, scope: null, createdAt: new Date(),
        accessToken: await box.encrypt("old-access", aad("access")), refreshToken: await box.encrypt("old-refresh", aad("refresh")),
      });
    };

    it("writes only SHA-384 hashes of 48-byte tokens, Argon2id passwords and v4 values", async () => {
      const written: unknown[] = [];
      const inner = adapter;
      adapter = new Proxy(inner, {
        get: (t, k) => {
          const v = Reflect.get(t, k) as unknown;
          return typeof v === "function" ? (...args: unknown[]) => (written.push(args), (v as (...a: unknown[]) => unknown).apply(t, args)) : v;
        },
      });
      const { auth, sent } = app(REFUSE);
      const { user: u, sessionToken } = await signUp(auth);
      expect((await auth.validateSession(sessionToken))!.user.id).toBe(u.id);
      await auth.magicLinks.request(EMAIL);
      await auth.magicLinks.verify(sent.magic!);
      await auth.requestPasswordReset(EMAIL);
      await auth.resetPassword(sent.reset!, NEW_PW);
      await auth.invitations.create({ email: "bob@example.com" });
      await auth.invitations.accept(sent.invite!, { password: PW });
      const { key } = await auth.apiKeys.create({ name: "k" });
      await auth.apiKeys.verify(key);
      const sso = await auth.sso.create({ name: "IdP", issuer: "https://idp.test", clientId: "c", clientSecret: "client-secret" });
      await auth.sso.authorizationUrl(sso.id, { redirectUri: REDIRECT });
      const t = await auth.mfa.enrollTotp(u.id);
      const { recoveryCodes } = await auth.mfa.confirmTotp(u.id, t.factorId, totp(t.secret));
      const challenge = await auth.signIn({ email: EMAIL, password: NEW_PW });
      if (!challenge.mfaRequired) throw new Error("expected a challenge");
      expect(challenge.methods).toEqual(["totp", "recovery_code"]);
      await auth.mfa.verifySignIn(challenge.mfaToken, { recoveryCode: recoveryCodes[0]! });

      const strings: string[] = [];
      JSON.stringify(written, (_k, v: unknown) => (typeof v === "string" && strings.push(v), v));
      expect(strings.filter((s) => SHA256.test(s))).toEqual([]);
      expect(strings.filter((s) => SHA384.test(s)).length).toBeGreaterThan(10);
      expect(strings.filter((s) => /^v[123]\./.test(s))).toEqual([]);
      expect(strings.filter((s) => s.startsWith("v4.")).length).toBeGreaterThanOrEqual(2);
      expect((await inner.getUserById(u.id))!.passwordHash).toMatch(/^\$argon2id\$/);
      for (const token of [sessionToken, sent.magic!, sent.reset!, sent.invite!, key.split("_").slice(2).join("_"), challenge.mfaToken]) {
        expect(Buffer.from(token, "base64url")).toHaveLength(48);
      }
    });

    it.each([["migrate", MIGRATE], ["refuse", REFUSE]] as const)("%s: an Argon2id password from before keeps working and is not rewritten", async (_n, mode) => {
      await signUp(app().auth);
      const was = (await user()).passwordHash;
      const { auth } = app(mode);
      expect(await code(auth.signIn({ email: EMAIL, password: "wrong password here" }))).toBe("INVALID_CREDENTIALS");
      await ok(auth.signIn({ email: EMAIL, password: PW }));
      expect((await user()).passwordHash).toBe(was);
      expect(was).toMatch(/^\$argon2id\$/);
    });

    it("migrate: sessions, API keys, links and invitations from before keep working", async () => {
      const before = app();
      const { user: u, session, sessionToken } = await signUp(before.auth);
      const { key } = await before.auth.apiKeys.create({ name: "k", userId: u.id });
      await before.auth.magicLinks.request(EMAIL);
      await before.auth.requestPasswordReset(EMAIL);
      await before.auth.invitations.create({ email: "bob@example.com" });

      // One lookup each: the token's length says which hash it has.
      let lookups = 0;
      const inner = adapter;
      adapter = { ...inner, getSessionByTokenHash: (h) => (lookups++, inner.getSessionByTokenHash(h)) };
      const { auth } = app(MIGRATE);
      expect((await auth.validateSession(sessionToken))!.session.id).toBe(session.id);
      expect(lookups).toBe(1);
      expect(await auth.validateSession(`${sessionToken}x`)).toBeNull();
      expect(await code(auth.apiKeys.verify(`${key.slice(0, -4)}AAAA`))).toBe("INVALID_API_KEY");
      expect((await auth.apiKeys.verify(key)).userId).toBe(u.id);

      await ok(auth.magicLinks.verify(before.sent.magic!));
      expect(await code(auth.magicLinks.verify(before.sent.magic!))).toBe("INVALID_TOKEN");
      await auth.invitations.accept(before.sent.invite!, { password: PW });
      expect(await code(auth.invitations.accept(before.sent.invite!, { password: PW }))).toBe("INVALID_TOKEN");
      await auth.resetPassword(before.sent.reset!, NEW_PW);
      expect(await code(auth.resetPassword(before.sent.reset!, NEW_PW))).toBe("INVALID_TOKEN");
    });

    it("migrate: TOTP secrets and recovery codes keep working, and the secret moves", async () => {
      const before = app().auth;
      const { user: u } = await signUp(before);
      const t = await before.mfa.enrollTotp(u.id);
      const { recoveryCodes } = await before.mfa.confirmTotp(u.id, t.factorId, totp(t.secret, -1));
      const factor = async () => (await adapter.listMfaFactors(u.id))[0]!.secret;
      expect(await factor()).toMatch(/^v3\./);

      const { auth } = app(MIGRATE);
      const challenge = async () => {
        const r = await auth.signIn({ email: EMAIL, password: PW });
        if (!r.mfaRequired) throw new Error("expected a challenge");
        return r.mfaToken;
      };
      await auth.mfa.verifySignIn(await challenge(), { code: totp(t.secret) });
      expect(await factor()).toMatch(/^v4\./);
      await auth.mfa.verifySignIn(await challenge(), { recoveryCode: recoveryCodes[0]! });
      expect(await code(auth.mfa.verifySignIn(await challenge(), { recoveryCode: recoveryCodes[0]! }))).toBe("INVALID_MFA_CODE");
    });

    it("migrate: provider tokens and SSO client secrets from before still open; new values are v4", async () => {
      const before = app().auth;
      const { user: u } = await signUp(before);
      const c = await before.sso.create({ name: "IdP", issuer: "https://idp.test", clientId: "c", clientSecret: "client-secret" });
      await linkOldAccount(u.id);
      const { auth } = app(MIGRATE);
      expect(await oauthOn(auth).getAccountTokens(u.id, "idp")).toMatchObject({ accessToken: "old-access", refreshToken: "old-refresh" });
      const stored = async () => (await adapter.getSsoConnection(c.id))!.clientSecret!;
      expect(await stored()).toMatch(/^v3\./);
      await auth.sso.authorizationUrl(c.id, { redirectUri: REDIRECT });
      await auth.sso.update(c.id, { clientSecret: "client-secret" });
      expect(await stored()).toMatch(/^v4\./);
      await auth.sso.authorizationUrl(c.id, { redirectUri: REDIRECT });
    });

    it("refuse: no hash or encrypted value from before is accepted, and none is changed", async () => {
      const before = app();
      const { user: u, sessionToken } = await signUp(before.auth);
      const { key } = await before.auth.apiKeys.create({ name: "k" });
      await before.auth.invitations.create({ email: "bob@example.com" });
      await before.auth.magicLinks.request(EMAIL);
      const c = await before.auth.sso.create({ name: "IdP", issuer: "https://idp.test", clientId: "c", clientSecret: "client-secret" });
      await linkOldAccount(u.id);
      const snapshot = async () => JSON.stringify([await user(), await adapter.listSessionsByUser(u.id), await adapter.listApiKeys("default"), await account(u.id), await adapter.getSsoConnection(c.id)]);
      const was = await snapshot();

      const { auth, sent } = app(REFUSE);
      expect(await auth.validateSession(sessionToken)).toBeNull();
      expect(await code(auth.apiKeys.verify(key))).toBe("INVALID_API_KEY");
      expect(await code(auth.magicLinks.verify(before.sent.magic!))).toBe("INVALID_TOKEN");
      expect(await code(auth.invitations.accept(before.sent.invite!, { password: PW }))).toBe("INVALID_TOKEN");
      expect(await code(oauthOn(auth).getAccountTokens(u.id, "idp"))).toBe("CONFIG_ERROR");
      expect(await code(auth.sso.authorizationUrl(c.id, { redirectUri: REDIRECT }))).toBe("CONFIG_ERROR");
      expect(await snapshot()).toBe(was);

      await auth.requestPasswordReset(EMAIL);
      await auth.resetPassword(sent.reset!, NEW_PW);
      await ok(auth.signIn({ email: EMAIL, password: NEW_PW }));
    });

    it("refuse: an old TOTP secret and old recovery codes do not pass, and MFA is still asked for", async () => {
      const before = app().auth;
      const { user: u } = await signUp(before);
      const t = await before.mfa.enrollTotp(u.id);
      const { recoveryCodes } = await before.mfa.confirmTotp(u.id, t.factorId, totp(t.secret, -1));
      const { auth } = app(REFUSE);
      const r = await auth.signIn({ email: EMAIL, password: PW });
      if (!r.mfaRequired) throw new Error("MFA was skipped");
      expect(await code(auth.mfa.verifySignIn(r.mfaToken, { recoveryCode: recoveryCodes[0]! }))).toBe("INVALID_MFA_CODE");
      expect(await code(auth.mfa.verifySignIn(r.mfaToken, { code: totp(t.secret) }))).not.toBe("ok");
    });

    it("without the totp exception MFA fails closed: the code is refused and not counted, a recovery code works", async () => {
      const before = app().auth;
      const { user: u } = await signUp(before);
      const t = await before.mfa.enrollTotp(u.id);
      const { recoveryCodes } = await before.mfa.confirmTotp(u.id, t.factorId, totp(t.secret, -1));
      // One wrong code would lock the second factor.
      const { auth } = app({ existingData: "migrate", exceptions: ["sso"] }, { rateLimit: { limits: { mfaFailure: { limit: 1, windowSeconds: 600 } } } });
      const r = await auth.signIn({ email: EMAIL, password: PW });
      if (!r.mfaRequired) throw new Error("MFA was skipped");
      expect(r.methods).toEqual(["recovery_code"]);
      for (const c of [totp(t.secret), "000000"]) expect(await code(auth.mfa.verifySignIn(r.mfaToken, { code: c }))).toBe("CONFIG_ERROR");
      expect(await code(auth.mfa.verifyCode(u.id, totp(t.secret)))).toBe("CONFIG_ERROR");
      await auth.mfa.verifySignIn(r.mfaToken, { recoveryCode: recoveryCodes[0]! });
      expect((await user()).mfaEnabled).toBe(true);
      expect(await adapter.listMfaFactors(u.id)).toHaveLength(1);
      expect((await auth.signIn({ email: EMAIL, password: PW })).mfaRequired).toBe(true);
    });

    it("the mode can be turned off again: everything written with it still works", async () => {
      const on = app(MIGRATE);
      const { user: u, sessionToken } = await signUp(on.auth);
      const { key } = await on.auth.apiKeys.create({ name: "k" });
      const c = await on.auth.sso.create({ name: "IdP", issuer: "https://idp.test", clientId: "c", clientSecret: "client-secret" });
      const t = await on.auth.mfa.enrollTotp(u.id);
      const { recoveryCodes } = await on.auth.mfa.confirmTotp(u.id, t.factorId, totp(t.secret, -1), { keepSessionId: (await on.auth.validateSession(sessionToken))!.session.id });
      await on.auth.magicLinks.request(EMAIL);
      const { auth } = app();
      expect((await auth.validateSession(sessionToken))!.user.id).toBe(u.id);
      expect((await auth.apiKeys.verify(key)).tenantId).toBe(u.tenantId);
      await auth.sso.authorizationUrl(c.id, { redirectUri: REDIRECT });
      const challenge = async (r = auth.signIn({ email: EMAIL, password: PW })) => {
        const x = await r;
        if (!x.mfaRequired) throw new Error("expected a challenge");
        return x.mfaToken;
      };
      await auth.mfa.verifySignIn(await challenge(auth.magicLinks.verify(on.sent.magic!)), { code: totp(t.secret) });
      await auth.mfa.verifySignIn(await challenge(), { recoveryCode: recoveryCodes[0]! });
    });

    describe.skipIf(!mlDsa)("OIDC provider and refresh tokens", () => {
      const providerOn = (auth: Authloom) => createProvider(auth, { loginUrl: () => "https://auth.test/login", consentUrl: () => "https://auth.test/consent" });
      const oldApp = () => app(undefined, { jwt: { issuer: ISS, audience: "api", privateKeyPem: es256 } });
      const secretHash = async (id: string) => (await adapter.getClient(id))!.secretHash!;
      const creds = (id: string, secret: string) => form({ grant_type: "client_credentials" }, basic(id, secret));

      async function issue(auth: Authloom) {
        const p = providerOn(auth);
        const made = await p.clients.create({ name: "App", firstParty: true, redirectUris: [REDIRECT], grantTypes: ["authorization_code", "refresh_token", "client_credentials"], scopes: ["openid", "offline_access"] });
        const r = await signUp(auth);
        const session = { userId: r.user.id, authTime: r.session.createdAt, amr: r.session.amr, sessionId: r.session.id };
        const newCode = async () => {
          const { verifier, challenge } = pkce();
          const a = await p.authorize(authorizeUrl(made.client.id, { challenge, scope: "openid offline_access" }), session);
          if (a.type !== "redirect") throw new Error("expected a redirect");
          return form({ grant_type: "authorization_code", code: q(a.url).get("code")!, redirect_uri: REDIRECT, code_verifier: verifier }, basic(made.client.id, made.clientSecret!));
        };
        return { id: made.client.id, secret: made.clientSecret!, newCode };
      }
      const refreshForm = (id: string, secret: string, token: string) => form({ grant_type: "refresh_token", refresh_token: token }, basic(id, secret));

      it("migrate: client secrets, codes and refresh tokens from before keep working", async () => {
        const before = await issue(oldApp().auth);
        const rt = (await providerOn(oldApp().auth).token(await before.newCode())).body as { refresh_token: string };
        const pending = await before.newCode();
        expect(await secretHash(before.id)).toMatch(SHA256);

        const { auth } = app(MIGRATE, { jwt });
        const p = providerOn(auth);
        expect((await p.token(creds(before.id, "wrong"))).status).toBe(401);
        const ex = await p.token(pending);
        expect(ex.status).toBe(200);
        expect((await p.token(pending)).status).toBe(400); // single use
        const next = await p.token(refreshForm(before.id, before.secret, rt.refresh_token));
        expect(next.status).toBe(200);
        // Reuse of the old token is still detected, and ends the family.
        expect((await p.token(refreshForm(before.id, before.secret, rt.refresh_token))).status).toBe(400);
        expect((await p.token(refreshForm(before.id, before.secret, (next.body as { refresh_token: string }).refresh_token))).status).toBe(400);
        const { clientSecret } = await p.clients.rotateSecret(before.id);
        expect(await secretHash(before.id)).toMatch(SHA384);
        expect((await p.token(creds(before.id, clientSecret))).status).toBe(200);
        expect((await p.token(creds(before.id, before.secret))).status).toBe(401);
      });

      it("migrate: an old ES256 key verifies until its date, and the access tokens it signed stay tied to their session", async () => {
        const old = oldApp().auth;
        const r = await signUp(old);
        const { accessToken, refreshToken } = await old.issueTokens(r.user.id);
        const keys = [{ privateKeyPem: pem87, alg: "ML-DSA-87" as const }, { privateKeyPem: es256, alg: "ES256" as const, status: "verify-only" as const, verifyUntil: new Date(Date.now() + 900_000) }];
        const over = { jwt: { issuer: ISS, audience: "api", keys, checkRevocation: true } };
        const { auth } = app(MIGRATE, over);
        expect((await auth.verifyAccessToken(accessToken)).sub).toBe(r.user.id);
        await auth.revokeRefreshToken(refreshToken);
        expect(await code(auth.verifyAccessToken(accessToken))).toBe("INVALID_TOKEN");
        const second = (await old.issueTokens(r.user.id)).accessToken;
        const later = app(MIGRATE, { ...over, now: () => new Date(Date.now() + 900_000) }).auth;
        expect(await code(later.verifyAccessToken(second))).toBe("INVALID_TOKEN");
      });

      it("refuse: old client secrets and refresh tokens are rejected until the secret is rotated", async () => {
        const before = await issue(oldApp().auth);
        const rt = (await providerOn(oldApp().auth).token(await before.newCode())).body as { refresh_token: string };
        const p = providerOn(app(REFUSE, { jwt }).auth);
        expect((await p.token(creds(before.id, before.secret))).status).toBe(401);
        const { clientSecret } = await p.clients.rotateSecret(before.id);
        expect((await p.token(creds(before.id, clientSecret))).status).toBe(200);
        expect((await p.token(refreshForm(before.id, clientSecret, rt.refresh_token))).status).toBe(400);
      });

      it("first-party refresh tokens: migrate rotates an old one into a SHA-384 row, refuse rejects it", async () => {
        const old = oldApp().auth;
        const r = await signUp(old);
        const token = (await old.issueTokens(r.user.id)).refreshToken;
        expect(await code(app(REFUSE, { jwt }).auth.refresh(token))).toBe("INVALID_TOKEN");
        const { auth } = app(MIGRATE, { jwt });
        const next = await auth.refresh(token);
        expect((await auth.verifyAccessToken(next.accessToken)).sub).toBe(r.user.id);
        await auth.refresh(next.refreshToken);
        expect(await code(auth.refresh(token))).toBe("TOKEN_REUSED");
      });
    });
  });
}
