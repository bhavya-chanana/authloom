import { describe, expect, it } from "vitest";
import { decodeJwt } from "jose";
import { getInternals, hasLiveSession } from "../../src/core/context.js";
import { sha256Hex } from "../../src/core/crypto.js";
import { createJwtService } from "../../src/core/jwt.js";
import { generateKeyPairPem } from "../../src/index.js";
import { code, PW, setup, signUpOk } from "./helpers.js";

const jwt = { issuer: "https://auth.test", audience: "api", privateKeyPem: generateKeyPairPem().privateKeyPem };
const mk = (checkRevocation?: boolean) => setup({ secret: "k".repeat(40), rateLimit: { limiter: false }, jwt: { ...jwt, ...(checkRevocation === undefined ? {} : { checkRevocation }) } });
type S = ReturnType<typeof mk>;

async function signedIn(s: S) {
  const r = await signUpOk(s.auth.signUp({ email: "a@corp.example", password: PW }));
  await s.adapter.updateUser(r.user.id, { emailVerifiedAt: s.clock.now() });
  const tokens = await s.auth.issueTokens(r.user.id, undefined, { amr: ["pwd"], authTime: r.session.createdAt, sessionId: r.session.id });
  return { ...r, tokens };
}
type In = Awaited<ReturnType<typeof signedIn>>;

const enforceSso = async (s: S) => {
  const at = s.clock.now();
  await s.adapter.createTenantDomain({ id: "d1", tenantId: "default", domain: "corp.example", verificationToken: "v", verifiedAt: at, createdAt: at });
  await s.adapter.createSsoConnection({
    id: "c1", tenantId: "default", type: "oidc", name: "IdP", issuer: "https://idp.example", clientId: "x", clientSecret: null, scopes: ["openid"],
    tokenEndpointAuthMethod: "client_secret_basic", enabled: true, createdAt: at, updatedAt: at,
  });
  await s.auth.tenants.updateSettings("default", { enforceSso: true });
};

/** Everything that ends a user's access, each with the tokens it must cut off. */
const causes: Array<[string, (s: S, x: In) => Promise<unknown>]> = [
  ["signOut", (s, x) => s.auth.signOut(x.sessionToken)],
  ["signOutEverywhere", (s, x) => s.auth.signOutEverywhere(x.user.id)],
  ["revokeRefreshToken", (s, x) => s.auth.revokeRefreshToken(x.tokens.refreshToken)],
  ["disableUser", (s, x) => s.auth.disableUser(x.user.id)],
  ["deleteUser", (s, x) => s.auth.deleteUser(x.user.id)],
  ["a password reset", async (s, x) => {
    await s.auth.requestPasswordReset(x.user.email);
    await s.auth.resetPassword(s.mails.at(-1)!.token, "another long password 1");
  }],
  ["a password change", (s, x) => s.auth.changePassword(x.user.id, PW, "another long password 1")],
  ["refresh token reuse", async (s, x) => {
    await s.auth.refresh(x.tokens.refreshToken);
    expect(await code(s.auth.refresh(x.tokens.refreshToken))).toBe("TOKEN_REUSED");
  }],
  ["SSO enforcement", (s) => enforceSso(s)],
];

describe("jwt.checkRevocation: first-party access tokens", () => {
  it.each(causes)("by default, %s ends an access token already issued", async (_n, end) => {
    const s = mk();
    const x = await signedIn(s);
    expect((await s.auth.verifyAccessToken(x.tokens.accessToken)).sub).toBe(x.user.id);
    await end(s, x);
    expect(await code(s.auth.verifyAccessToken(x.tokens.accessToken))).toBe("INVALID_TOKEN");
  });
  it.each(causes.filter(([n]) => n !== "refresh token reuse"))("%s ends the access token of a rotated pair and of its parent", async (_n, end) => {
    const s = mk(true);
    const x = await signedIn(s);
    const next = await s.auth.refresh(x.tokens.refreshToken);
    // Rotation alone does not end the older access token.
    expect(await code(s.auth.verifyAccessToken(x.tokens.accessToken))).toBe("ok");
    expect(await code(s.auth.verifyAccessToken(next.accessToken))).toBe("ok");
    await end(s, { ...x, tokens: next });
    expect(await code(s.auth.verifyAccessToken(x.tokens.accessToken))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.verifyAccessToken(next.accessToken))).toBe("INVALID_TOKEN");
  });
  it.each(causes)("turned off: after %s the token is accepted until it expires", async (_n, end) => {
    const s = mk(false);
    const x = await signedIn(s);
    await end(s, x);
    expect(await code(s.auth.verifyAccessToken(x.tokens.accessToken))).toBe("ok");
    s.clock.advance(931_000);
    expect(await code(s.auth.verifyAccessToken(x.tokens.accessToken))).toBe("TOKEN_EXPIRED");
  });
  it("signing out one session leaves the tokens of another alone", async () => {
    const s = mk(true);
    const x = await signedIn(s);
    const other = await s.auth.createSession(x.user.id);
    const t = await s.auth.issueTokens(x.user.id, undefined, { sessionId: other.session.id });
    await s.auth.signOut(x.sessionToken);
    expect(await code(s.auth.verifyAccessToken(t.accessToken))).toBe("ok");
  });
  it("can be switched per call, both ways", async () => {
    const off = mk(false);
    const a = await signedIn(off);
    await off.auth.signOut(a.sessionToken);
    expect(await code(off.auth.verifyAccessToken(a.tokens.accessToken, { checkRevocation: true }))).toBe("INVALID_TOKEN");
    const on = mk(true);
    const b = await signedIn(on);
    await on.auth.signOut(b.sessionToken);
    expect(await code(on.auth.verifyAccessToken(b.tokens.accessToken, { checkRevocation: false }))).toBe("ok");
    expect(await code(on.auth.verifyAccessToken(b.tokens.accessToken, { audience: "api" }))).toBe("INVALID_TOKEN");
  });
  it("refuses a token that names no refresh token (issued by an earlier version)", async () => {
    const s = mk(true);
    const x = await signedIn(s);
    const svc = await createJwtService(jwt, s.clock.now);
    const old = (await svc.sign(x.user.id, undefined, { tid: "default", amr: ["pwd"] })).token;
    expect(await code(s.auth.verifyAccessToken(old))).toBe("INVALID_TOKEN");
    expect(await code(s.auth.verifyAccessToken(old, { checkRevocation: false }))).toBe("ok");
  });
  it("the named refresh token must belong to the same user", async () => {
    const s = mk(true);
    const x = await signedIn(s);
    const b = await signUpOk(s.auth.signUp({ email: "b@corp.example", password: PW }));
    const svc = await createJwtService(jwt, s.clock.now);
    const mixed = (await svc.sign(b.user.id, undefined, { tid: "default", refreshTokenHash: sha256Hex(x.tokens.refreshToken) })).token;
    expect(await code(s.auth.verifyAccessToken(mixed))).toBe("INVALID_TOKEN");
  });
  it("extraClaims cannot set the claims the check reads", async () => {
    const s = mk(true);
    const x = await signedIn(s);
    const live = sha256Hex((await s.auth.issueTokens(x.user.id)).refreshToken);
    const t = await s.auth.issueTokens(x.user.id, { al_rt: live, al_sid: "x", role: "r" }, { sessionId: x.session.id });
    expect(decodeJwt(t.accessToken)).toMatchObject({ al_rt: sha256Hex(t.refreshToken), role: "r" });
    expect(decodeJwt(t.accessToken)).not.toHaveProperty("al_sid");
    await s.auth.signOut(x.sessionToken);
    expect(await code(s.auth.verifyAccessToken(t.accessToken))).toBe("INVALID_TOKEN");
  });
  it("a disabled user is refused even when the refresh token row was stored after the revocation", async () => {
    const s = mk(true);
    const x = await signedIn(s);
    const create = s.adapter.createRefreshToken.bind(s.adapter);
    s.adapter.createRefreshToken = async (row) => {
      await s.auth.disableUser(x.user.id);
      return create(row);
    };
    const t = await s.auth.issueTokens(x.user.id);
    expect(await code(s.auth.verifyAccessToken(t.accessToken))).toBe("INVALID_TOKEN");
  });
  it("a sign-out during a refresh leaves no live access token", async () => {
    const s = mk(true);
    const x = await signedIn(s);
    const create = s.adapter.createRefreshToken.bind(s.adapter);
    let child: string | undefined;
    s.adapter.createRefreshToken = async (row) => {
      await s.auth.signOut(x.sessionToken);
      child = row.tokenHash;
      return create(row);
    };
    expect(await code(s.auth.refresh(x.tokens.refreshToken))).toBe("TOKEN_REUSED");
    expect((await s.adapter.getRefreshTokenByHash(child!))!.revokedAt).not.toBeNull();
    expect(await code(s.auth.verifyAccessToken(x.tokens.accessToken))).toBe("INVALID_TOKEN");
  });
  it("hasLiveSession compares only sessions that are still live", async () => {
    const s = mk();
    const x = await signedIn(s);
    for (let i = 0; i < 3; i++) await s.adapter.createSession({ ...x.session, id: `old-${i}`, tokenHash: `old-${i}`, expiresAt: s.clock.now() });
    const seen: string[] = [];
    expect(await hasLiveSession(getInternals(s.auth), x.user.id, (row) => seen.push(row.id) < 0)).toBe(false);
    expect(seen).toEqual([x.session.id]);
  });
  it("a value that is not a boolean is refused, never read as off", async () => {
    for (const bad of ["", 0, Number.NaN, "false", null]) {
      expect(() => mk(bad as unknown as boolean)).toThrow(/jwt\.checkRevocation must be true or false/);
    }
    const s = mk();
    const x = await signedIn(s);
    await s.auth.signOut(x.sessionToken);
    for (const bad of ["", 0, Number.NaN, null, undefined]) {
      expect(await code(s.auth.verifyAccessToken(x.tokens.accessToken, { checkRevocation: bad as unknown as boolean }))).toBe("INVALID_TOKEN");
    }
  });
  it("does not touch the database when off", async () => {
    const s = mk(false);
    const x = await signedIn(s);
    s.adapter.getRefreshTokenByHash = () => Promise.reject(new Error("no reads expected"));
    s.adapter.getUserById = () => Promise.reject(new Error("no reads expected"));
    expect(await code(s.auth.verifyAccessToken(x.tokens.accessToken))).toBe("ok");
  });
});
