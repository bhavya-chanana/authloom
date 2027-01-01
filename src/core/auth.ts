/** Password auth, sessions, token mode, verification/reset flows and user admin for one tenant. */
import { AdapterConflictError } from "../adapter.js";
import type { AccessTokenClaims, AuthloomTenant, SignUpResult, TokenPair } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { AuthMethod, Json, RefreshToken, RequestContext, Session, User, VerificationToken, VerificationTokenType } from "../types.js";
import { addSeconds, claimRefreshToken, DAY, hasLiveSession, refreshAbsoluteTtl, refreshTokenStands, revokeUserCredentials, sessionAbsoluteTtl, toPublicUser, type AuthloomInternals } from "./context.js";
import { normalizeEmail, parseEmail } from "./email.js";
import { applyAutoJoin, assertSignUpAllowed, assertSsoNotRequired, scrubUnverifiedCredentials, ssoConnectionRequiredFor, verificationRequired } from "./org.js";
import { checkPasswordPolicy, hashPassword, needsRehash, verifyDummy, verifyPassword } from "./password.js";

const MAX_SIGNIN_PASSWORD_LENGTH = 1024;

export type AuthApi = Omit<AuthloomTenant, "tenantId" | "issuer" | "rbac" | "mfa" | "magicLinks" | "passkeys" | "apiKeys" | "invitations" | "domains" | "sso">;

export function createAuth(internals: AuthloomInternals, tenantId: string): AuthApi {
  const { adapter, config, now, emit, crypto } = internals;
  const hooks = config.hooks ?? {};
  const sessionTtl = config.session?.ttlSeconds ?? 30 * DAY;
  const sessionUpdateAge = config.session?.updateAgeSeconds ?? DAY;
  const sessionAbsolute = sessionAbsoluteTtl(config);
  const refreshTtl = config.refreshToken?.ttlSeconds ?? 30 * DAY;
  const refreshAbsolute = refreshAbsoluteTtl(config, refreshTtl);
  const verifyTtl = config.emailVerification?.tokenTtlSeconds ?? DAY;
  const resetTtl = config.passwordReset?.tokenTtlSeconds ?? 3600;

  const ipKey = (action: string, ip?: string | null) => (ip ? `${action}:${tenantId}:ip:${ip}` : null);
  const emailKey = (action: string, email: string) => `${action}:${tenantId}:email:${email}`;
  const notFound = () => new AuthloomError("USER_NOT_FOUND", "User not found");

  /** The user, or null when missing or in another tenant. */
  async function findUser(userId: string): Promise<User | null> {
    if (typeof userId !== "string" || !userId) return null;
    const u = await adapter.getUserById(userId);
    return u && u.tenantId === tenantId ? u : null;
  }
  async function requireUser(userId: string): Promise<User> {
    const u = await findUser(userId);
    if (!u) throw notFound();
    return u;
  }

  /** Locks password sign-in. "reset" also sends one email (a password-reset link); "support" waits for unlockSignIn. */
  async function lockSignIn(user: User, ctx: RequestContext): Promise<void> {
    const onMax = config.signIn?.onMaxAttempts ?? "reset";
    if (onMax === "none") return;
    await adapter.updateUser(user.id, { signInLockedAt: now() });
    await emit({ type: "user.sign_in_locked", tenantId, userId: user.id, onMaxAttempts: onMax, ctx });
    const send = hooks.sendSignInLockedEmail ?? hooks.sendPasswordResetEmail;
    if (onMax !== "reset" || !send) return;
    try {
      const token = await createVerification(user.id, "password_reset", resetTtl);
      internals.sendDetached("sendSignInLockedEmail", () => send({ tenantId, user: toPublicUser(user), token }));
    } catch (err) {
      console.warn("[authloom] sign-in lock email failed:", err);
    }
  }

  // ── verification tokens ──
  async function createVerification(userId: string, type: VerificationTokenType, ttl: number): Promise<string> {
    await adapter.deleteVerificationTokens(tenantId, userId, type);
    const token = crypto.newToken();
    const t = now();
    await adapter.createVerificationToken({
      id: crypto.generateId(t.getTime()),
      tenantId,
      identifier: userId,
      type,
      tokenHash: crypto.hashToken(token),
      data: null,
      expiresAt: addSeconds(t, ttl),
      createdAt: t,
    });
    return token;
  }

  /** Reads a token without consuming it (null when unknown or of another tenant). */
  async function peekVerification(token: string, type: VerificationTokenType): Promise<VerificationToken | null> {
    if (typeof token !== "string" || !token) return null;
    const peek = await adapter.getVerificationToken(crypto.hashToken(token), type);
    return peek && peek.tenantId === tenantId ? peek : null;
  }

  async function consumeVerification(token: string, type: VerificationTokenType): Promise<VerificationToken> {
    // Look first so a token of another tenant is not burned by a request that cannot use it.
    if (!(await peekVerification(token, type))) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
    const hash = crypto.hashToken(token);
    const row = await adapter.consumeVerificationToken(hash, type);
    if (!row || row.tenantId !== tenantId) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
    if (row.expiresAt.getTime() <= now().getTime()) throw new AuthloomError("TOKEN_EXPIRED", "Token expired");
    return row;
  }

  async function sendVerification(user: User): Promise<void> {
    const token = await createVerification(user.id, "email_verification", verifyTtl);
    await hooks.sendVerificationEmail!({ tenantId, user: toPublicUser(user), token });
  }

  const revokeAllCredentials = (userId: string, exceptSessionId?: string, exceptFamilyId?: string) =>
    revokeUserCredentials(internals, tenantId, userId, exceptSessionId, exceptFamilyId);

  // ── refresh tokens ──
  interface Family {
    familyId: string;
    parentId: string | null;
    amr: AuthMethod[];
    authTime: Date | null;
    familyCreatedAt: Date;
    sessionId: string | null;
  }

  /** Past its sliding or absolute end? A 0.8.0 row has no familyCreatedAt: its own createdAt starts the family, so it cannot be rotated forever. */
  const refreshExpired = (row: RefreshToken): boolean => {
    const t = now().getTime();
    return row.expiresAt.getTime() <= t || addSeconds(row.authTime ?? row.familyCreatedAt ?? row.createdAt, refreshAbsolute).getTime() <= t;
  };

  /** The family of a refresh token when it is this user's, first-party and still good for its first use; otherwise undefined. */
  async function liveFamilyId(refreshToken: unknown, userId: string): Promise<string | undefined> {
    if (typeof refreshToken !== "string" || !refreshToken) return undefined;
    const row = await adapter.getRefreshTokenByHash(crypto.hashToken(refreshToken));
    if (!row || row.userId !== userId || row.tenantId !== tenantId || row.clientId !== null) return undefined;
    return row.usedAt || row.revokedAt || refreshExpired(row) ? undefined : row.familyId;
  }

  async function storeRefreshToken(userId: string, f: Family, tokenHash: string) {
    const t = now();
    const end = addSeconds(f.authTime ?? f.familyCreatedAt, refreshAbsolute);
    return adapter.createRefreshToken({
      id: crypto.generateId(t.getTime()),
      userId,
      tenantId,
      clientId: null,
      scope: null,
      amr: [...f.amr],
      authTime: f.authTime ? new Date(f.authTime) : null,
      familyCreatedAt: new Date(f.familyCreatedAt),
      sessionId: f.sessionId,
      familyId: f.familyId,
      tokenHash,
      parentId: f.parentId,
      expiresAt: new Date(Math.min(addSeconds(t, refreshTtl).getTime(), end.getTime())),
      usedAt: null,
      revokedAt: null,
      createdAt: t,
    });
  }

  async function pair(userId: string, f: Family, extra?: Record<string, unknown>): Promise<TokenPair> {
    const svc = await internals.jwtService();
    const refreshToken = crypto.newToken();
    const refreshTokenHash = crypto.hashToken(refreshToken);
    // The access token always names its refresh token, so jwt.checkRevocation can be turned off and on again without refusing tokens issued in between.
    const access = await svc.sign(userId, extra, { issuer: internals.issuerFor(tenantId)!, tid: tenantId, amr: f.amr, refreshTokenHash });
    const row = await storeRefreshToken(userId, f, refreshTokenHash);
    return {
      accessToken: access.token,
      expiresIn: access.expiresIn,
      refreshToken,
      refreshTokenExpiresAt: row.expiresAt,
      tokenType: "Bearer",
    };
  }

  const api: AuthApi = {
    async signUp(input, ctx = {}): Promise<SignUpResult> {
      await internals.rateLimit("signUp", [ipKey("signUp", ctx.ip)], tenantId);
      const email = parseEmail(input.email);
      // A password account at an SSO-enforced domain would be one the tenant never allows to sign in.
      await assertSsoNotRequired(internals, tenantId, email);
      // Before the EMAIL_TAKEN lookup, so a closed tenant answers the same whether or not the address is registered.
      await assertSignUpAllowed(internals, tenantId, email, "password");
      await checkPasswordPolicy(input.password, config.password, { email });
      const mustVerify = await verificationRequired(internals, tenantId);
      if (await adapter.getUserByEmail(tenantId, email)) {
        if (!mustVerify) throw new AuthloomError("EMAIL_TAKEN", "Email already registered");
        await hashPassword(input.password); // same work as a new address, so timing does not tell them apart
        return { verificationRequired: true };
      }
      const passwordHash = await hashPassword(input.password);
      const t = now();
      let user: User;
      try {
        user = await adapter.createUser({
          id: crypto.generateId(t.getTime()),
          tenantId,
          email,
          emailVerifiedAt: null,
          passwordHash,
          name: input.name ?? null,
          image: null,
          metadata: {},
          mfaEnabled: false,
          failedSignIns: 0,
          signInLockedAt: null,
          disabledAt: null,
          externalId: null,
          createdAt: t,
          updatedAt: t,
        });
      } catch (e) {
        if (e instanceof AdapterConflictError) {
          if (mustVerify) return { verificationRequired: true };
          throw new AuthloomError("EMAIL_TAKEN", "Email already registered");
        }
        throw e;
      }
      // A brand-new user cannot have MFA, so no gate. Where verification is required, no session until the inbox is proven.
      const result = mustVerify ? null : await internals.createSessionFor(tenantId, user, ["pwd"], ctx);
      await emit({ type: "user.signed_up", tenantId, userId: user.id, method: "password", ctx });
      if (hooks.sendVerificationEmail && config.emailVerification?.sendOnSignUp !== false) {
        // Token write awaited, mail hook not: a slow mailer must not tell new addresses from registered ones.
        try {
          const token = await createVerification(user.id, "email_verification", verifyTtl);
          internals.sendDetached("sendVerificationEmail", () => hooks.sendVerificationEmail!({ tenantId, user: toPublicUser(user), token }));
        } catch (err) {
          console.warn("[authloom] sendVerificationEmail failed:", err);
        }
      }
      return result ?? { verificationRequired: true };
    },

    async signIn(input, ctx = {}) {
      const email = normalizeEmail(typeof input.email === "string" ? input.email : "");
      // Request speed only: per IP, and per (email, IP) so a stranger's guesses cannot lock the owner out. The per-account attempt count is below.
      const si = config.signIn ?? {};
      const captchaAfter = si.captchaAfter ?? 5;
      const maxFailed = si.maxFailedAttempts ?? 10;
      // Default "reset" only when a reset link can be sent; otherwise a stranger could cause a lock nothing lifts.
      const onMax = si.onMaxAttempts ?? (hooks.sendSignInLockedEmail || hooks.sendPasswordResetEmail ? "reset" : "none");
      // With neither a lock nor a CAPTCHA the count stops nothing, so a per-email window caps guessing (a stranger can delay, not lock).
      const perEmail = onMax === "none" && !hooks.verifyCaptcha ? emailKey("signIn", email) : null;
      await internals.rateLimit("signIn", [ipKey("signIn", ctx.ip), `signIn:${tenantId}:email:${email}:ip:${ctx.ip ?? "-"}`, perEmail], tenantId);
      const captchaKey = emailKey("signInCaptcha", email);
      const captchaWindow = si.captchaWindowSeconds ?? DAY;
      const fail = async (reason: string): Promise<never> => {
        await emit({ type: "user.sign_in_failed", tenantId, email, reason, ctx });
        if (hooks.verifyCaptcha) await internals.captchaFailed(captchaKey, captchaAfter, captchaWindow); // same counter for every email
        throw new AuthloomError("INVALID_CREDENTIALS", "Invalid email or password");
      };
      const requireCaptcha = async (): Promise<void> => {
        let valid = false;
        if (typeof ctx.captchaToken === "string" && ctx.captchaToken) {
          try {
            valid = (await hooks.verifyCaptcha!({ tenantId, token: ctx.captchaToken, ip: ctx.ip ?? null, action: "signIn" })) === true;
          } catch (err) {
            console.warn("[authloom] verifyCaptcha hook threw:", err instanceof Error ? err.name : "error");
          }
        }
        if (!valid) throw new AuthloomError("CAPTCHA_REQUIRED", "CAPTCHA required");
      };
      // One CAPTCHA counter per email, the same for existing and unknown addresses; decided before any account work, and an attempt refused here is not counted toward the lock.
      if (hooks.verifyCaptcha && (await internals.captchaNeeded(captchaKey, captchaAfter, captchaWindow))) await requireCaptcha();
      // Before any password work, so the answer cannot depend on whether the account exists or the password was right.
      const ssoConnection = await ssoConnectionRequiredFor(internals, tenantId, email);
      if (ssoConnection) {
        await emit({ type: "user.sign_in_failed", tenantId, email, reason: "sso_required", ctx });
        throw new AuthloomError("SSO_REQUIRED", "Single sign-on is required for this email address", { connectionId: ssoConnection });
      }
      const password = input.password;
      if (typeof password !== "string" || password.length > MAX_SIGNIN_PASSWORD_LENGTH) {
        return fail("bad_input");
      }
      const user = await adapter.getUserByEmail(tenantId, email);
      if (!user || !user.passwordHash) {
        await verifyDummy(password);
        return fail(user ? "no_password" : "unknown_user");
      }
      // Reserve the attempt atomically BEFORE checking the password: parallel guesses each get their own number, so at most
      // maxFailedAttempts of them ever reach the password check.
      const n = await adapter.incrementFailedSignIns(user.id);
      // The count may run past the lock (the lock flag is written after the failing attempt): treat it as locked too.
      if (user.signInLockedAt || (onMax !== "none" && n > maxFailed)) {
        await verifyDummy(password); // same work as a wrong password
        return fail("bad_password");
      }
      if (!(await verifyPassword(user.passwordHash, password))) {
        if (onMax !== "none" && n === maxFailed) await lockSignIn(user, ctx);
        return fail("bad_password");
      }
      await adapter.updateUser(user.id, { failedSignIns: 0 });
      if (user.disabledAt) {
        await emit({ type: "user.sign_in_failed", tenantId, email, reason: "disabled", ctx });
        throw new AuthloomError("USER_DISABLED", "Account disabled");
      }
      if (!user.emailVerifiedAt && (await verificationRequired(internals, tenantId))) {
        await emit({ type: "user.sign_in_failed", tenantId, email, reason: "email_not_verified", ctx });
        throw new AuthloomError("EMAIL_NOT_VERIFIED", "Email not verified");
      }
      let verifiedHash = user.passwordHash;
      if (needsRehash(user.passwordHash)) {
        verifiedHash = await hashPassword(password);
        await adapter.updateUser(user.id, { passwordHash: verifiedHash, updatedAt: now() });
      }
      const result = await internals.completeSignIn(tenantId, user.id, ["pwd"], ctx);
      // The password may have been cleared or changed while this request was verifying it (an account reclaimed by
      // its inbox owner, a reset). Re-read after the session exists, so a change before or during its creation undoes it.
      const current = (await adapter.getUserById(user.id))?.passwordHash ?? null;
      if (current !== verifiedHash && !(current && (await verifyPassword(current, password)))) {
        if (!result.mfaRequired) await adapter.deleteSession(result.session.id);
        return fail("bad_password");
      }
      return result;
    },

    async validateSession(sessionToken) {
      if (typeof sessionToken !== "string" || !sessionToken) return null;
      const session = await adapter.getSessionByTokenHash(crypto.hashToken(sessionToken));
      if (!session || session.tenantId !== tenantId) return null;
      const t = now();
      const end = addSeconds(session.createdAt, sessionAbsolute).getTime();
      // min(): a 0.8.0 session may have been extended past the absolute end.
      if (Math.min(session.expiresAt.getTime(), end) <= t.getTime()) {
        await adapter.deleteSession(session.id);
        return null;
      }
      const user = await findUser(session.userId);
      if (!user || user.disabledAt) return null;
      if (await ssoConnectionRequiredFor(internals, tenantId, user.email, session.amr)) {
        await adapter.deleteSession(session.id); // enforcement came on after this session was made: end it for good
        return null;
      }
      let current: Session = session.expiresAt.getTime() > end ? { ...session, expiresAt: new Date(end) } : session;
      let extended = false;
      const lastExtended = session.expiresAt.getTime() - sessionTtl * 1000;
      if (t.getTime() - lastExtended > sessionUpdateAge * 1000 && session.expiresAt.getTime() < end) {
        const updated = await adapter.updateSession(session.id, { expiresAt: new Date(Math.min(addSeconds(t, sessionTtl).getTime(), end)), lastUsedAt: t });
        if (updated) {
          current = updated;
          extended = true;
        }
      } else if (t.getTime() - session.lastUsedAt.getTime() > sessionUpdateAge * 1000) {
        // Already at its absolute end: nothing to extend, but keep "last used" true.
        current = (await adapter.updateSession(session.id, { expiresAt: new Date(end), lastUsedAt: t })) ?? current;
      }
      return { user: toPublicUser(user), session: current, extended };
    },

    async signOut(sessionToken) {
      if (typeof sessionToken !== "string" || !sessionToken) return;
      const session = await adapter.getSessionByTokenHash(crypto.hashToken(sessionToken));
      if (!session || session.tenantId !== tenantId) return;
      await adapter.deleteSession(session.id);
      await adapter.revokeRefreshTokensByUser(session.userId, now(), { sessionId: session.id });
      await emit({ type: "user.signed_out", tenantId, userId: session.userId, everywhere: false });
    },

    async signOutEverywhere(userId) {
      await requireUser(userId);
      await revokeAllCredentials(userId);
      await emit({ type: "user.signed_out", tenantId, userId, everywhere: true });
    },

    completeSignIn: (userId, amr, ctx) => internals.completeSignIn(tenantId, userId, amr, ctx),

    async createSession(userId, ctx = {}, opts) {
      const user = await requireUser(userId);
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      return internals.createSessionFor(tenantId, user, opts?.amr ?? [], ctx);
    },

    async issueTokens(userId, extraClaims, opts) {
      await internals.jwtService();
      const user = await requireUser(userId);
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      await assertSsoNotRequired(internals, tenantId, user.email, opts?.amr ?? []);
      const f = { familyId: crypto.generateId(), parentId: null, amr: opts?.amr ?? [], authTime: opts?.authTime ?? null, familyCreatedAt: now(), sessionId: opts?.sessionId ?? null };
      // The sign-in is older than refreshToken.absoluteTtlSeconds: the refresh token would be expired at birth.
      if (addSeconds(f.authTime ?? f.familyCreatedAt, refreshAbsolute).getTime() <= now().getTime()) throw new AuthloomError("LOGIN_REQUIRED", "Sign in again to get tokens");
      const result = await pair(userId, f, extraClaims);
      // Close the race with a sign-out that ended the session before this family was stored (signOut deletes, then revokes).
      if (f.sessionId && !(await hasLiveSession(internals, userId, (s) => s.id === f.sessionId))) {
        await adapter.revokeRefreshTokenFamily(f.familyId, now());
        throw new AuthloomError("INVALID_TOKEN", "The session has ended");
      }
      return result;
    },

    async refresh(refreshToken) {
      await internals.jwtService();
      if (typeof refreshToken !== "string" || !refreshToken) throw new AuthloomError("INVALID_TOKEN", "Invalid refresh token");
      const row = await adapter.getRefreshTokenByHash(crypto.hashToken(refreshToken));
      // Other tenants' tokens and OAuth-client tokens (phase 4) are not ours to rotate or revoke.
      if (!row || row.tenantId !== tenantId || row.clientId !== null) throw new AuthloomError("INVALID_TOKEN", "Invalid refresh token");
      if (row.revokedAt) throw new AuthloomError("INVALID_TOKEN", "Refresh token revoked");
      if (refreshExpired(row)) throw new AuthloomError("TOKEN_EXPIRED", "Refresh token expired");
      const reuse = async (): Promise<never> => {
        await adapter.revokeRefreshTokenFamily(row.familyId, now());
        await emit({ type: "token.reuse_detected", tenantId, userId: row.userId, familyId: row.familyId });
        throw new AuthloomError("TOKEN_REUSED", "Refresh token reuse detected");
      };
      if (!(await claimRefreshToken(internals, row))) return reuse();
      const user = await findUser(row.userId);
      if (!user) throw new AuthloomError("INVALID_TOKEN", "Invalid refresh token");
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      const connectionId = await ssoConnectionRequiredFor(internals, tenantId, user.email, row.amr);
      if (connectionId) {
        await adapter.revokeRefreshTokenFamily(row.familyId, now());
        throw new AuthloomError("SSO_REQUIRED", "Single sign-on is required for this email address", { connectionId });
      }
      const result = await pair(row.userId, { familyId: row.familyId, parentId: row.id, amr: row.amr, authTime: row.authTime, familyCreatedAt: row.familyCreatedAt ?? row.createdAt, sessionId: row.sessionId });
      // Close the rotation race: if a concurrent reuse revoked the family while we were
      // issuing the child, the child must not survive.
      const after = await adapter.getRefreshTokenByHash(row.tokenHash);
      if (after?.revokedAt) {
        await adapter.revokeRefreshTokenFamily(row.familyId, now());
        throw new AuthloomError("TOKEN_REUSED", "Refresh token reuse detected");
      }
      return result;
    },

    async revokeRefreshToken(refreshToken) {
      if (typeof refreshToken !== "string" || !refreshToken) return;
      const row = await adapter.getRefreshTokenByHash(crypto.hashToken(refreshToken));
      if (row && row.tenantId === tenantId) await adapter.revokeRefreshTokenFamily(row.familyId, now());
    },

    async verifyAccessToken(accessToken, opts): Promise<AccessTokenClaims> {
      const svc = await internals.jwtService();
      const claims = await svc.verify(accessToken, { ...opts, issuer: internals.issuerFor(tenantId)! });
      const invalid = () => new AuthloomError("INVALID_TOKEN", "Invalid access token");
      if (claims.tid !== tenantId) throw invalid();
      if ((opts?.checkRevocation ?? config.jwt?.checkRevocation) !== false) {
        const [stands, user] = await Promise.all([refreshTokenStands(internals, tenantId, claims.sub, claims.al_rt), findUser(claims.sub)]);
        // The user and SSO checks match validateSession: neither a late-stored row nor newly enforced SSO shows on the row itself.
        if (!stands || !user || user.disabledAt || (await ssoConnectionRequiredFor(internals, tenantId, user.email, claims.amr))) throw invalid();
      }
      return claims;
    },

    async requestEmailVerification(userId) {
      if (!hooks.sendVerificationEmail) throw new AuthloomError("CONFIG_ERROR", "hooks.sendVerificationEmail is not configured");
      await internals.rateLimit("emailVerification", [`emailVerification:${tenantId}:user:${userId}`], tenantId);
      const user = await requireUser(userId);
      if (user.emailVerifiedAt) return;
      await sendVerification(user);
    },

    async requestEmailVerificationByEmail(email, ctx = {}) {
      if (!hooks.sendVerificationEmail) throw new AuthloomError("CONFIG_ERROR", "hooks.sendVerificationEmail is not configured");
      const normalized = normalizeEmail(typeof email === "string" ? email : "");
      await internals.rateLimit("emailVerification", [ipKey("emailVerification", ctx.ip), emailKey("emailVerification", normalized)], tenantId);
      const user = await adapter.getUserByEmail(tenantId, normalized);
      // Silent for unknown, verified and disabled accounts: the answer reveals nothing about them.
      if (!user || user.emailVerifiedAt || user.disabledAt) return;
      const token = await createVerification(user.id, "email_verification", verifyTtl);
      internals.sendDetached("sendVerificationEmail", () => hooks.sendVerificationEmail!({ tenantId, user: toPublicUser(user), token }));
    },

    async verifyEmail(token, opts) {
      const row = await consumeVerification(token, "email_verification");
      const user = await findUser(row.identifier);
      if (!user) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      // Read before the address counts as verified: a failed read then can't leave it verified with nothing ended.
      const keepFamilyId = user.emailVerifiedAt ? undefined : await liveFamilyId(opts?.keepRefreshToken, user.id);
      const t = now();
      const updated = user.emailVerifiedAt ? user : ((await adapter.updateUser(user.id, { emailVerifiedAt: t, updatedAt: t })) ?? user);
      await emit({ type: "user.email_verified", tenantId, userId: user.id });
      if (!user.emailVerifiedAt) {
        // Whatever signed in before the inbox was proven (a pre-registrant's session or tokens) ends here, except the
        // session and the refresh token that came with the link: whoever proved the inbox holds them. Only this user's are
        // ever matched, and a refresh token that keeps nothing is ignored without saying so.
        await revokeAllCredentials(user.id, opts?.keepSessionId, keepFamilyId);
        await applyAutoJoin(internals, tenantId, updated);
      }
      return toPublicUser(updated);
    },

    async requestPasswordReset(email, ctx = {}) {
      if (!hooks.sendPasswordResetEmail) throw new AuthloomError("CONFIG_ERROR", "hooks.sendPasswordResetEmail is not configured");
      const normalized = normalizeEmail(typeof email === "string" ? email : "");
      await internals.rateLimit("passwordReset", [ipKey("passwordReset", ctx.ip), emailKey("passwordReset", normalized)], tenantId);
      // Silent like every other no-op here: SSO users get no reset mail, because a password must not be (re)set for them.
      if (await ssoConnectionRequiredFor(internals, tenantId, normalized)) return;
      const user = await adapter.getUserByEmail(tenantId, normalized);
      if (!user || user.disabledAt) return;
      const token = await createVerification(user.id, "password_reset", resetTtl);
      internals.sendDetached("sendPasswordResetEmail", () => hooks.sendPasswordResetEmail!({ tenantId, user: toPublicUser(user), token }));
      await emit({ type: "user.password_reset_requested", tenantId, userId: user.id });
    },

    async resetPassword(token, newPassword) {
      // Full policy before the token is consumed, so a rejected password does not burn the single-use link.
      await checkPasswordPolicy(newPassword, config.password);
      const peek = await peekVerification(token, "password_reset");
      const peekUser = peek && (await findUser(peek.identifier));
      if (peekUser) await checkPasswordPolicy(newPassword, config.password, { email: peekUser.email }); // the email-context rule needs the user
      const row = await consumeVerification(token, "password_reset"); // still atomic: fails if used concurrently
      const user = await findUser(row.identifier);
      if (!user) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      // A reset token issued before SSO was enforced must not set a password afterwards.
      await assertSsoNotRequired(internals, tenantId, user.email);
      const passwordHash = await hashPassword(newPassword);
      const t = now();
      // Proving the inbox must not leave a pre-registrant's factors, passkeys, links or keys usable (as magic links do).
      if (!user.emailVerifiedAt) await scrubUnverifiedCredentials(internals, user.id);
      const updated = await adapter.updateUser(user.id, {
        passwordHash,
        // Completing a reset proves control of the inbox.
        emailVerifiedAt: user.emailVerifiedAt ?? t,
        ...(user.emailVerifiedAt ? {} : { mfaEnabled: false }),
        failedSignIns: 0,
        signInLockedAt: null,
        updatedAt: t,
      });
      await revokeAllCredentials(user.id);
      if (!user.emailVerifiedAt && updated) await applyAutoJoin(internals, tenantId, updated);
      if (user.signInLockedAt) await emit({ type: "user.sign_in_unlocked", tenantId, userId: user.id, via: "reset" });
      await emit({ type: "user.password_changed", tenantId, userId: user.id, via: "reset" });
      return toPublicUser(updated ?? user);
    },

    async changePassword(userId, currentPassword, newPassword, opts) {
      const user = await requireUser(userId);
      await internals.rateLimit("signIn", [`changePassword:${tenantId}:user:${userId}`], tenantId);
      await assertSsoNotRequired(internals, tenantId, user.email);
      if (
        !user.passwordHash ||
        typeof currentPassword !== "string" ||
        currentPassword.length > MAX_SIGNIN_PASSWORD_LENGTH ||
        !(await verifyPassword(user.passwordHash, currentPassword))
      ) {
        throw new AuthloomError("INVALID_CREDENTIALS", "Current password is incorrect");
      }
      await checkPasswordPolicy(newPassword, config.password, { email: user.email });
      await adapter.updateUser(userId, { passwordHash: await hashPassword(newPassword), updatedAt: now() });
      await revokeAllCredentials(userId, opts?.keepSessionId);
      await emit({ type: "user.password_changed", tenantId, userId, via: "change" });
    },

    async setPassword(userId, newPassword) {
      const user = await requireUser(userId);
      await assertSsoNotRequired(internals, tenantId, user.email);
      if (user.passwordHash) throw new AuthloomError("INVALID_REQUEST", "A password is already set; use changePassword");
      await checkPasswordPolicy(newPassword, config.password, { email: user.email });
      await adapter.updateUser(userId, { passwordHash: await hashPassword(newPassword), updatedAt: now() });
      await emit({ type: "user.password_changed", tenantId, userId, via: "change" });
    },

    async getUser(userId) {
      const user = await findUser(userId);
      return user ? toPublicUser(user) : null;
    },

    async getUserByEmail(email) {
      if (typeof email !== "string") return null;
      const user = await adapter.getUserByEmail(tenantId, normalizeEmail(email));
      return user ? toPublicUser(user) : null;
    },

    async listUsers(opts) {
      return (await adapter.listUsers(tenantId, opts)).map(toPublicUser);
    },

    async updateUser(userId, patch) {
      const current = await requireUser(userId);
      const next: Partial<Pick<User, "name" | "image" | "metadata">> = {};
      if (patch.name !== undefined) next.name = patch.name;
      if (patch.image !== undefined) next.image = patch.image;
      if (patch.metadata !== undefined) {
        // `scim` is reserved for SCIM state; apps cannot set or clear it.
        const { scim: _drop, ...rest } = patch.metadata as Record<string, Json>;
        const kept = current.metadata?.["scim"];
        next.metadata = kept === undefined ? rest : { ...rest, scim: kept };
      }
      const updated = await adapter.updateUser(userId, { ...next, updatedAt: now() });
      if (!updated) throw notFound();
      return toPublicUser(updated);
    },

    async unlockSignIn(userId) {
      const user = await requireUser(userId);
      await adapter.updateUser(userId, { failedSignIns: 0, signInLockedAt: null });
      if (user.signInLockedAt) await emit({ type: "user.sign_in_unlocked", tenantId, userId, via: "admin" });
    },

    async disableUser(userId) {
      const user = await requireUser(userId);
      const t = now();
      if (!user.disabledAt) await adapter.updateUser(userId, { disabledAt: t, updatedAt: t });
      await revokeAllCredentials(userId);
    },

    async enableUser(userId) {
      const user = await requireUser(userId);
      if (user.disabledAt) await adapter.updateUser(userId, { disabledAt: null, updatedAt: now() });
    },

    async deleteUser(userId) {
      await requireUser(userId);
      await adapter.deleteUser(userId);
    },
  };
  return api;
}
