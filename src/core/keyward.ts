import { AdapterConflictError } from "../adapter.js";
import type {
  AccessTokenClaims,
  Keyward,
  KeywardConfig,
  KeywardEvent,
  RateLimitAction,
  RateLimiter,
  SessionResult,
  TokenPair,
} from "../config.js";
import { KeywardError } from "../errors.js";
import type { PublicUser, RequestContext, Session, User, VerificationTokenType } from "../types.js";
import { generateId, randomToken, sha256Hex } from "./crypto.js";
import { normalizeEmail, parseEmail } from "./email.js";
import { createJwtService, type JwtService } from "./jwt.js";
import { checkPasswordPolicy, hashPassword, needsRehash, verifyDummy, verifyPassword } from "./password.js";
import { createRbac } from "./rbac.js";
import { DEFAULT_LIMITS, memoryRateLimiter } from "./rate-limit.js";

const DAY = 86_400;
const MAX_SIGNIN_PASSWORD_LENGTH = 1024;

export function toPublicUser(user: User): PublicUser {
  const { passwordHash: _passwordHash, ...rest } = user;
  return rest;
}

export function createKeyward(config: KeywardConfig): Keyward {
  const adapter = config.adapter;
  const now = config.now ?? (() => new Date());
  const hooks = config.hooks ?? {};
  const sessionTtl = config.session?.ttlSeconds ?? 30 * DAY;
  const sessionUpdateAge = config.session?.updateAgeSeconds ?? DAY;
  const refreshTtl = config.refreshToken?.ttlSeconds ?? 30 * DAY;
  const verifyTtl = config.emailVerification?.tokenTtlSeconds ?? DAY;
  const resetTtl = config.passwordReset?.tokenTtlSeconds ?? 3600;
  const addSeconds = (d: Date, s: number) => new Date(d.getTime() + s * 1000);

  // ── JWT (lazy errors so createKeyward stays synchronous) ──
  let jwtPromise: Promise<JwtService> | null = null;
  if (config.jwt) {
    jwtPromise = createJwtService(config.jwt, now);
    jwtPromise.catch(() => undefined);
  }
  const jwt = (): Promise<JwtService> => {
    if (!jwtPromise) throw new KeywardError("CONFIG_ERROR", "Token mode requires the `jwt` config option");
    return jwtPromise;
  };

  // ── events ──
  async function emit(event: KeywardEvent): Promise<void> {
    if (!hooks.onEvent) return;
    try {
      await hooks.onEvent(event);
    } catch (err) {
      console.warn("[keyward] onEvent hook threw:", err);
    }
  }

  // ── rate limiting ──
  const limiter: RateLimiter | null =
    config.rateLimit?.limiter === false ? null : (config.rateLimit?.limiter ?? memoryRateLimiter(now));
  async function rateLimit(action: RateLimitAction, keys: Array<string | null>): Promise<void> {
    if (!limiter) return;
    const opts = config.rateLimit?.limits?.[action] ?? DEFAULT_LIMITS[action];
    for (const key of keys) {
      if (!key) continue;
      const r = await limiter.consume(key, opts);
      if (!r.allowed) {
        await emit({ type: "rate_limited", action, key });
        throw new KeywardError("RATE_LIMITED", "Too many requests", { retryAfterSeconds: r.retryAfterSeconds });
      }
    }
  }
  const ipKey = (action: RateLimitAction, ctx?: RequestContext) => (ctx?.ip ? `${action}:ip:${ctx.ip}` : null);

  // ── sessions ──
  async function createSessionFor(user: User, ctx: RequestContext = {}): Promise<SessionResult> {
    const sessionToken = randomToken();
    const t = now();
    const session = await adapter.createSession({
      id: generateId(t.getTime()),
      userId: user.id,
      tokenHash: sha256Hex(sessionToken),
      expiresAt: addSeconds(t, sessionTtl),
      lastUsedAt: t,
      ip: ctx.ip ?? null,
      userAgent: ctx.userAgent ?? null,
      createdAt: t,
    });
    return { user: toPublicUser(user), session, sessionToken };
  }

  // ── verification tokens ──
  async function createVerification(userId: string, type: VerificationTokenType, ttl: number): Promise<string> {
    await adapter.deleteVerificationTokens(userId, type);
    const token = randomToken();
    const t = now();
    await adapter.createVerificationToken({
      id: generateId(t.getTime()),
      identifier: userId,
      type,
      tokenHash: sha256Hex(token),
      expiresAt: addSeconds(t, ttl),
      createdAt: t,
    });
    return token;
  }

  async function consumeVerification(token: string, type: VerificationTokenType) {
    if (typeof token !== "string" || !token) throw new KeywardError("INVALID_TOKEN", "Invalid token");
    const row = await adapter.consumeVerificationToken(sha256Hex(token), type);
    if (!row) throw new KeywardError("INVALID_TOKEN", "Invalid token");
    if (row.expiresAt.getTime() <= now().getTime()) throw new KeywardError("TOKEN_EXPIRED", "Token expired");
    return row;
  }

  async function sendVerification(user: User): Promise<void> {
    const token = await createVerification(user.id, "email_verification", verifyTtl);
    await hooks.sendVerificationEmail!({ user: toPublicUser(user), token });
  }

  async function revokeAllCredentials(userId: string, exceptSessionId?: string) {
    await adapter.deleteSessionsByUser(userId, exceptSessionId);
    await adapter.revokeRefreshTokensByUser(userId, now());
  }

  // ── refresh tokens ──
  async function newRefreshToken(userId: string, familyId: string, parentId: string | null) {
    const raw = randomToken();
    const t = now();
    const expiresAt = addSeconds(t, refreshTtl);
    const row = await adapter.createRefreshToken({
      id: generateId(t.getTime()),
      userId,
      familyId,
      tokenHash: sha256Hex(raw),
      parentId,
      expiresAt,
      usedAt: null,
      revokedAt: null,
      createdAt: t,
    });
    return { raw, row };
  }

  async function pair(userId: string, familyId: string, parentId: string | null, extra?: Record<string, unknown>): Promise<TokenPair> {
    const svc = await jwt();
    const access = await svc.sign(userId, extra);
    const rt = await newRefreshToken(userId, familyId, parentId);
    return {
      accessToken: access.token,
      expiresIn: access.expiresIn,
      refreshToken: rt.raw,
      refreshTokenExpiresAt: rt.row.expiresAt,
      tokenType: "Bearer",
    };
  }

  const rbac = createRbac(adapter, now);

  const kw: Keyward = {
    adapter,
    rbac,

    async signUp(input, ctx = {}) {
      await rateLimit("signUp", [ipKey("signUp", ctx)]);
      const email = parseEmail(input.email);
      await checkPasswordPolicy(input.password, config.password);
      if (await adapter.getUserByEmail(email)) throw new KeywardError("EMAIL_TAKEN", "Email already registered");
      const passwordHash = await hashPassword(input.password);
      const t = now();
      let user: User;
      try {
        user = await adapter.createUser({
          id: generateId(t.getTime()),
          email,
          emailVerifiedAt: null,
          passwordHash,
          name: input.name ?? null,
          image: null,
          metadata: {},
          disabledAt: null,
          createdAt: t,
          updatedAt: t,
        });
      } catch (e) {
        if (e instanceof AdapterConflictError) throw new KeywardError("EMAIL_TAKEN", "Email already registered");
        throw e;
      }
      const result = await createSessionFor(user, ctx);
      await emit({ type: "user.signed_up", userId: user.id, ctx });
      if (hooks.sendVerificationEmail && config.emailVerification?.sendOnSignUp !== false) {
        try {
          await sendVerification(user);
        } catch (err) {
          console.warn("[keyward] sendVerificationEmail failed:", err);
        }
      }
      return result;
    },

    async signIn(input, ctx = {}) {
      const email = normalizeEmail(typeof input.email === "string" ? input.email : "");
      await rateLimit("signIn", [ipKey("signIn", ctx), `signIn:email:${email}`]);
      const fail = async (reason: string): Promise<never> => {
        await emit({ type: "user.sign_in_failed", email, reason, ctx });
        throw new KeywardError("INVALID_CREDENTIALS", "Invalid email or password");
      };
      const password = input.password;
      if (typeof password !== "string" || password.length > MAX_SIGNIN_PASSWORD_LENGTH) {
        return fail("bad_input");
      }
      const user = await adapter.getUserByEmail(email);
      if (!user) {
        await verifyDummy(password);
        return fail("unknown_user");
      }
      if (!user.passwordHash) {
        await verifyDummy(password);
        return fail("no_password");
      }
      if (!(await verifyPassword(user.passwordHash, password))) return fail("bad_password");
      if (user.disabledAt) {
        await emit({ type: "user.sign_in_failed", email, reason: "disabled", ctx });
        throw new KeywardError("USER_DISABLED", "Account disabled");
      }
      if (config.emailVerification?.requireVerifiedEmail && !user.emailVerifiedAt) {
        await emit({ type: "user.sign_in_failed", email, reason: "email_not_verified", ctx });
        throw new KeywardError("EMAIL_NOT_VERIFIED", "Email not verified");
      }
      let current = user;
      if (needsRehash(user.passwordHash)) {
        const updated = await adapter.updateUser(user.id, { passwordHash: await hashPassword(password), updatedAt: now() });
        if (updated) current = updated;
      }
      const result = await createSessionFor(current, ctx);
      await emit({ type: "user.signed_in", userId: user.id, method: "password", ctx });
      return result;
    },

    async validateSession(sessionToken) {
      if (typeof sessionToken !== "string" || !sessionToken) return null;
      const session = await adapter.getSessionByTokenHash(sha256Hex(sessionToken));
      if (!session) return null;
      const t = now();
      if (session.expiresAt.getTime() <= t.getTime()) {
        await adapter.deleteSession(session.id);
        return null;
      }
      const user = await adapter.getUserById(session.userId);
      if (!user || user.disabledAt) return null;
      let current: Session = session;
      const lastExtended = session.expiresAt.getTime() - sessionTtl * 1000;
      if (t.getTime() - lastExtended > sessionUpdateAge * 1000) {
        const updated = await adapter.updateSession(session.id, { expiresAt: addSeconds(t, sessionTtl), lastUsedAt: t });
        if (updated) current = updated;
      }
      return { user: toPublicUser(user), session: current };
    },

    async signOut(sessionToken) {
      if (typeof sessionToken !== "string" || !sessionToken) return;
      const session = await adapter.getSessionByTokenHash(sha256Hex(sessionToken));
      if (!session) return;
      await adapter.deleteSession(session.id);
      await emit({ type: "user.signed_out", userId: session.userId, everywhere: false });
    },

    async signOutEverywhere(userId) {
      await revokeAllCredentials(userId);
      await emit({ type: "user.signed_out", userId, everywhere: true });
    },

    async createSession(userId, ctx = {}) {
      const user = await adapter.getUserById(userId);
      if (!user) throw new KeywardError("USER_NOT_FOUND", "User not found");
      if (user.disabledAt) throw new KeywardError("USER_DISABLED", "Account disabled");
      return createSessionFor(user, ctx);
    },

    async issueTokens(userId, extraClaims) {
      await jwt();
      const user = await adapter.getUserById(userId);
      if (!user) throw new KeywardError("USER_NOT_FOUND", "User not found");
      if (user.disabledAt) throw new KeywardError("USER_DISABLED", "Account disabled");
      return pair(userId, generateId(), null, extraClaims);
    },

    async refresh(refreshToken) {
      await jwt();
      if (typeof refreshToken !== "string" || !refreshToken) throw new KeywardError("INVALID_TOKEN", "Invalid refresh token");
      const row = await adapter.getRefreshTokenByHash(sha256Hex(refreshToken));
      if (!row) throw new KeywardError("INVALID_TOKEN", "Invalid refresh token");
      if (row.revokedAt) throw new KeywardError("INVALID_TOKEN", "Refresh token revoked");
      if (row.expiresAt.getTime() <= now().getTime()) throw new KeywardError("TOKEN_EXPIRED", "Refresh token expired");
      const reuse = async (): Promise<never> => {
        await adapter.revokeRefreshTokenFamily(row.familyId, now());
        await emit({ type: "token.reuse_detected", userId: row.userId, familyId: row.familyId });
        throw new KeywardError("TOKEN_REUSED", "Refresh token reuse detected");
      };
      if (row.usedAt) return reuse();
      const marked = await adapter.markRefreshTokenUsed(row.id, now());
      if (!marked) return reuse();
      const user = await adapter.getUserById(row.userId);
      if (!user) throw new KeywardError("INVALID_TOKEN", "Invalid refresh token");
      if (user.disabledAt) throw new KeywardError("USER_DISABLED", "Account disabled");
      const result = await pair(row.userId, row.familyId, row.id);
      // Close the rotation race: if a concurrent reuse revoked the family while we were
      // issuing the child, the child must not survive.
      const after = await adapter.getRefreshTokenByHash(row.tokenHash);
      if (after?.revokedAt) {
        await adapter.revokeRefreshTokenFamily(row.familyId, now());
        throw new KeywardError("TOKEN_REUSED", "Refresh token reuse detected");
      }
      return result;
    },

    async revokeRefreshToken(refreshToken) {
      if (typeof refreshToken !== "string" || !refreshToken) return;
      const row = await adapter.getRefreshTokenByHash(sha256Hex(refreshToken));
      if (row) await adapter.revokeRefreshTokenFamily(row.familyId, now());
    },

    async verifyAccessToken(accessToken, opts): Promise<AccessTokenClaims> {
      const svc = await jwt();
      return svc.verify(accessToken, opts);
    },

    async getJwks() {
      return (await jwt()).getJwks();
    },

    async requestEmailVerification(userId) {
      if (!hooks.sendVerificationEmail) throw new KeywardError("CONFIG_ERROR", "hooks.sendVerificationEmail is not configured");
      await rateLimit("emailVerification", [`emailVerification:user:${userId}`]);
      const user = await adapter.getUserById(userId);
      if (!user) throw new KeywardError("USER_NOT_FOUND", "User not found");
      if (user.emailVerifiedAt) return;
      await sendVerification(user);
    },

    async verifyEmail(token) {
      const row = await consumeVerification(token, "email_verification");
      const user = await adapter.getUserById(row.identifier);
      if (!user) throw new KeywardError("INVALID_TOKEN", "Invalid token");
      const updated = user.emailVerifiedAt ? user : ((await adapter.updateUser(user.id, { emailVerifiedAt: now(), updatedAt: now() })) ?? user);
      await emit({ type: "user.email_verified", userId: user.id });
      return toPublicUser(updated);
    },

    async requestPasswordReset(email, ctx = {}) {
      if (!hooks.sendPasswordResetEmail) throw new KeywardError("CONFIG_ERROR", "hooks.sendPasswordResetEmail is not configured");
      const normalized = normalizeEmail(typeof email === "string" ? email : "");
      await rateLimit("passwordReset", [ipKey("passwordReset", ctx), `passwordReset:email:${normalized}`]);
      const user = await adapter.getUserByEmail(normalized);
      if (!user || user.disabledAt) return;
      const token = await createVerification(user.id, "password_reset", resetTtl);
      await hooks.sendPasswordResetEmail({ user: toPublicUser(user), token });
      await emit({ type: "user.password_reset_requested", userId: user.id });
    },

    async resetPassword(token, newPassword) {
      // Policy first so a weak password does not burn the single-use token.
      await checkPasswordPolicy(newPassword, config.password);
      const row = await consumeVerification(token, "password_reset");
      const user = await adapter.getUserById(row.identifier);
      if (!user) throw new KeywardError("INVALID_TOKEN", "Invalid token");
      if (user.disabledAt) throw new KeywardError("USER_DISABLED", "Account disabled");
      const t = now();
      const updated = await adapter.updateUser(user.id, {
        passwordHash: await hashPassword(newPassword),
        // Completing a reset proves control of the inbox.
        emailVerifiedAt: user.emailVerifiedAt ?? t,
        updatedAt: t,
      });
      await revokeAllCredentials(user.id);
      await emit({ type: "user.password_changed", userId: user.id, via: "reset" });
      return toPublicUser(updated ?? user);
    },

    async changePassword(userId, currentPassword, newPassword, opts) {
      const user = await adapter.getUserById(userId);
      if (!user) throw new KeywardError("USER_NOT_FOUND", "User not found");
      if (
        !user.passwordHash ||
        typeof currentPassword !== "string" ||
        currentPassword.length > MAX_SIGNIN_PASSWORD_LENGTH ||
        !(await verifyPassword(user.passwordHash, currentPassword))
      ) {
        throw new KeywardError("INVALID_CREDENTIALS", "Current password is incorrect");
      }
      await checkPasswordPolicy(newPassword, config.password);
      await adapter.updateUser(userId, { passwordHash: await hashPassword(newPassword), updatedAt: now() });
      await revokeAllCredentials(userId, opts?.keepSessionId);
      await emit({ type: "user.password_changed", userId, via: "change" });
    },

    async getUser(userId) {
      const user = await adapter.getUserById(userId);
      return user ? toPublicUser(user) : null;
    },
  };
  return kw;
}
