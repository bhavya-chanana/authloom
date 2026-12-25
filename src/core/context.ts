/**
 * Internal plumbing shared by every core service. NOT exported from the package root.
 *
 * Feature modules are factories `(internals, tenantId) => api`; they never read config or the
 * clock directly, so everything time-based stays injectable and every record they create is
 * stamped with the tenant they are scoped to.
 */
import { AdapterConflictError, type DatabaseAdapter } from "../adapter.js";
import type {
  AuthloomConfig,
  AuthloomEvent,
  MfaChallenge,
  RateLimitAction,
  RateLimiter,
  RateLimitWindow,
  SessionResult,
  SignInResult,
} from "../config.js";
import { AuthloomError } from "../errors.js";
import type { AuthMethod, PublicUser, RefreshToken, RequestContext, Session, User } from "../types.js";
import { defaultTenantSettings } from "../settings.js";
import { generateId, randomToken, sha256Hex } from "./crypto.js";
import { assertSsoNotRequired, verificationRequired } from "./org.js";
import { createJwtService, type JwtService } from "./jwt.js";
import { DEFAULT_LIMITS, ipBucketKey, memoryRateLimiter } from "./rate-limit.js";

export const DAY = 86_400;

const TENANT_ID = /^[a-z0-9][a-z0-9_-]{0,62}$/;
export const isValidTenantId = (id: unknown): id is string => typeof id === "string" && TENANT_ID.test(id);

export const addSeconds = (d: Date, s: number): Date => new Date(d.getTime() + s * 1000);

/** Absolute lifetime of a session: the configured value, else 30 days or the sliding TTL if longer. */
export const sessionAbsoluteTtl = (c: AuthloomConfig): number => c.session?.absoluteTtlSeconds ?? Math.max(30 * DAY, c.session?.ttlSeconds ?? 0);

/**
 * Absolute lifetime of a refresh family with sliding TTL `ttl`: the configured value, else 30 days, the sliding TTL or the
 * session's absolute lifetime, whichever is longest (a family counts from the sign-in, so it must not end before the session).
 */
export const refreshAbsoluteTtl = (c: AuthloomConfig, ttl: number): number => c.refreshToken?.absoluteTtlSeconds ?? Math.max(30 * DAY, ttl, sessionAbsoluteTtl(c));

/** Ends a user's sessions (except one), refresh tokens and everything pending that could make a new one: codes, MFA challenges, magic and reset links. */
export async function revokeUserCredentials(internals: AuthloomInternals, tenantId: string, userId: string, exceptSessionId?: string): Promise<void> {
  const { adapter } = internals;
  // Codes first: a code redeemed just before this already stored its refresh token, which is revoked below.
  await adapter.invalidateAuthorizationCodesByUser(userId, internals.now());
  for (const type of ["mfa_pending", "magic_link", "password_reset"] as const) await adapter.deleteVerificationTokens(tenantId, userId, type);
  await adapter.deleteSessionsByUser(userId, exceptSessionId);
  await adapter.revokeRefreshTokensByUser(userId, internals.now());
}

/**
 * Claim a refresh token for rotation. Returns false when the presentation is reuse and the family must be revoked.
 * The first presentation wins the adapter's atomic markRefreshTokenUsed. A later one (a sequential repeat, or the loser
 * of a concurrent race) is allowed only within `refreshToken.reuseIntervalSeconds` of that first use (P1.5a); it then
 * gets a fresh sibling rotation from the same parent. Default interval 0 keeps strict RFC 9700 behaviour.
 */
export async function claimRefreshToken(internals: AuthloomInternals, row: RefreshToken): Promise<boolean> {
  const { adapter, config, now } = internals;
  const used = row.usedAt ? row : (await adapter.markRefreshTokenUsed(row.id, now())) ? null : ((await adapter.getRefreshTokenByHash(row.tokenHash)) ?? row);
  if (!used) return true;
  const intervalMs = (config.refreshToken?.reuseIntervalSeconds ?? 0) * 1000;
  // abs(): a clock behind the server that rotated the token (skew, NTP step) must not widen the window or bypass strict mode.
  return intervalMs > 0 && !!used.usedAt && !used.revokedAt && Math.abs(now().getTime() - used.usedAt.getTime()) < intervalMs;
}

/** Does the user still have a session that matches, not past its absolute end? Read only: unlike validateSession it neither extends nor deletes. `match` may hash, so it runs only on live ones. */
export async function hasLiveSession(internals: AuthloomInternals, userId: string, match: (s: Session) => boolean): Promise<boolean> {
  const t = internals.now().getTime();
  const absolute = sessionAbsoluteTtl(internals.config);
  return (await internals.adapter.listSessionsByUser(userId)).some((s) => Math.min(s.expiresAt.getTime(), addSeconds(s.createdAt, absolute).getTime()) > t && match(s));
}

/**
 * Is the refresh token an access token was issued with (its `al_rt` claim) still unrevoked? Used (rotated) or expired is
 * fine: every revocation covers the whole family, used rows included. No claim or no row means no.
 */
export async function refreshTokenStands(internals: AuthloomInternals, tenantId: string, userId: string, tokenHash: unknown): Promise<boolean> {
  if (typeof tokenHash !== "string" || !tokenHash) return false;
  const row = await internals.adapter.getRefreshTokenByHash(tokenHash);
  return !!row && !row.revokedAt && row.userId === userId && row.tenantId === tenantId;
}

export function toPublicUser(user: User): PublicUser {
  const { passwordHash: _passwordHash, ...rest } = user;
  return rest;
}

export interface AuthloomInternals {
  readonly config: AuthloomConfig;
  readonly adapter: DatabaseAdapter;
  readonly defaultTenantId: string;
  now(): Date;
  /** Calls hooks.onEvent; errors thrown by the hook are swallowed. */
  emit(event: AuthloomEvent): Promise<void>;
  /** Consumes every non-null key; throws RATE_LIMITED (and emits an event) when one is exhausted. Keys should include the tenant. */
  rateLimit(action: RateLimitAction, keys: Array<string | null>, tenantId: string): Promise<void>;
  /**
   * Like rateLimit but does not count an attempt: throws RATE_LIMITED when a key is already exhausted.
   * A no-op when the limiter has no `peek`.
   */
  rateLimitPeek(action: RateLimitAction, keys: Array<string | null>, tenantId: string): Promise<void>;
  /** CAPTCHA counter: true once `limit` failures were counted in the window. Uses `peek` (no count); a consume-only limiter counts the attempt here instead. False without a limiter. */
  captchaNeeded(key: string, limit: number, windowSeconds: number): Promise<boolean>;
  /** Counts one failed attempt on the CAPTCHA counter. A no-op without a limiter, or with a consume-only one (it counted in captchaNeeded). */
  captchaFailed(key: string, limit: number, windowSeconds: number): Promise<void>;
  /** Runs a mail hook without awaiting it, so the response time does not depend on whether the account exists. Failures are logged. */
  sendDetached(label: string, send: () => unknown): void;
  /** Lazily built JWT service; rejects with CONFIG_ERROR when `jwt` is not configured or invalid. */
  jwtService(): Promise<JwtService>;
  /** Issuer for a tenant's tokens: the base issuer for the default tenant, `${issuer}/t/${id}` otherwise. Null without jwt config. */
  issuerFor(tenantId: string): string | null;
  crypto: {
    generateId: (nowMs?: number) => string;
    randomToken: (bytes?: number) => string;
    sha256Hex: (s: string) => string;
  };
  /** Verifies the tenant exists (creating the default tenant on first use). Throws TENANT_NOT_FOUND. Positive results are cached. */
  ensureTenant(tenantId: string): Promise<void>;
  /** Drops the cached "exists" answer, e.g. after deleting a tenant. */
  forgetTenant(tenantId: string): void;
  /** Creates a session for an already authenticated user. No MFA gate, no event. */
  createSessionFor(tenantId: string, user: User, amr: AuthMethod[], ctx?: RequestContext): Promise<SessionResult>;
  /** Disabled-user check plus the MFA gate; see AuthloomTenant.completeSignIn. */
  completeSignIn(tenantId: string, userId: string, amr: AuthMethod[], ctx?: RequestContext): Promise<SignInResult>;
}

export function createInternals(config: AuthloomConfig): AuthloomInternals {
  const adapter = config.adapter;
  const now = config.now ?? (() => new Date());
  const hooks = config.hooks ?? {};
  const defaultTenantId = config.defaultTenantId ?? "default";
  if (!isValidTenantId(defaultTenantId)) {
    throw new AuthloomError("CONFIG_ERROR", `Invalid defaultTenantId "${String(defaultTenantId)}"`);
  }
  const sessionTtl = config.session?.ttlSeconds ?? 30 * DAY;
  for (const k of ["session", "refreshToken"] as const) {
    const v = config[k]?.absoluteTtlSeconds;
    // NaN (say, from a missing environment variable) would make every "has it ended?" comparison false.
    if (v !== undefined && !(Number.isFinite(v) && v > 0)) throw new AuthloomError("CONFIG_ERROR", `${k}.absoluteTtlSeconds must be a positive number`);
  }
  if (config.mfa?.unboundSecrets !== undefined && !["accept", "reject"].includes(config.mfa.unboundSecrets)) {
    throw new AuthloomError("CONFIG_ERROR", 'mfa.unboundSecrets must be "accept" or "reject"');
  }
  if (config.jwt?.checkRevocation !== undefined && typeof config.jwt.checkRevocation !== "boolean") {
    // An empty or zero value, say from the environment, must not read as off.
    throw new AuthloomError("CONFIG_ERROR", "jwt.checkRevocation must be true or false");
  }
  const firstSessionTtl = Math.min(sessionTtl, sessionAbsoluteTtl(config));
  const pendingTtl = config.mfa?.pendingTtlSeconds ?? 300;

  // JWT: lazy so createAuthloom stays synchronous and misconfiguration surfaces on use.
  let jwtPromise: Promise<JwtService> | null = null;
  if (config.jwt) {
    jwtPromise = createJwtService(config.jwt, now);
    jwtPromise.catch(() => undefined);
  }

  const limiter: RateLimiter | null =
    config.rateLimit?.limiter === false ? null : (config.rateLimit?.limiter ?? memoryRateLimiter(now));

  const windowsOf = (action: RateLimitAction): RateLimitWindow[] => {
    const o = config.rateLimit?.limits?.[action] ?? DEFAULT_LIMITS[action];
    return Array.isArray(o) ? o : [o];
  };

  const si = config.signIn;
  for (const [k, v] of [["captchaAfter", si?.captchaAfter], ["captchaWindowSeconds", si?.captchaWindowSeconds], ["maxFailedAttempts", si?.maxFailedAttempts]] as const) {
    if (v !== undefined && (!Number.isInteger(v) || v < 1)) throw new AuthloomError("CONFIG_ERROR", `signIn.${k} must be an integer >= 1`);
  }
  if (si?.onMaxAttempts !== undefined && !["reset", "support", "none"].includes(si.onMaxAttempts)) {
    throw new AuthloomError("CONFIG_ERROR", 'signIn.onMaxAttempts must be "reset", "support" or "none"');
  }
  // "reset" without a way to send the reset link would be a lock nobody can lift by email.
  if (si?.onMaxAttempts === "reset" && !config.hooks?.sendSignInLockedEmail && !config.hooks?.sendPasswordResetEmail) {
    throw new AuthloomError("CONFIG_ERROR", 'signIn.onMaxAttempts "reset" needs hooks.sendSignInLockedEmail or hooks.sendPasswordResetEmail');
  }

  const verified = new Set<string>();
  const pending = new Map<string, Promise<void>>();

  const self: AuthloomInternals = {
    config,
    adapter,
    defaultTenantId,
    now,

    async emit(event) {
      if (!hooks.onEvent) return;
      try {
        await hooks.onEvent(event);
      } catch (err) {
        console.warn("[authloom] onEvent hook threw:", err);
      }
    },

    async rateLimit(action, keys, tenantId) {
      if (!limiter) return;
      for (const k of keys) {
        if (!k) continue;
        const key = ipBucketKey(k);
        for (const w of windowsOf(action)) {
          const r = await limiter.consume(`${key}:w${w.windowSeconds}`, { ...w, action });
          if (!r.allowed) {
            await self.emit({ type: "rate_limited", tenantId, action, key });
            throw new AuthloomError("RATE_LIMITED", "Too many requests", { retryAfterSeconds: r.retryAfterSeconds });
          }
        }
      }
    },

    async rateLimitPeek(action, keys, tenantId) {
      if (!limiter?.peek) return;
      for (const k of keys) {
        if (!k) continue;
        const key = ipBucketKey(k);
        for (const w of windowsOf(action)) {
          const r = await limiter.peek(`${key}:w${w.windowSeconds}`, { ...w, action });
          if (!r.allowed) {
            await self.emit({ type: "rate_limited", tenantId, action, key });
            throw new AuthloomError("RATE_LIMITED", "Too many requests", { retryAfterSeconds: r.retryAfterSeconds });
          }
        }
      }
    },

    async captchaNeeded(key, limit, windowSeconds) {
      if (!limiter) return false;
      return !(await (limiter.peek ? limiter.peek(key, { limit, windowSeconds, action: "signInCaptcha" }) : limiter.consume(key, { limit, windowSeconds, action: "signInCaptcha" }))).allowed;
    },

    async captchaFailed(key, limit, windowSeconds) {
      if (limiter?.peek) await limiter.consume(key, { limit, windowSeconds, action: "signInCaptcha" });
    },

    sendDetached(label, send) {
      const warn = (err: unknown) => console.warn(`[authloom] ${label} failed:`, err);
      try {
        const p = Promise.resolve(send()).catch(warn);
        try {
          hooks.waitUntil?.(p); // serverless: keep the runtime alive until the mail is sent
        } catch (err) {
          warn(err);
        }
      } catch (err) {
        warn(err);
      }
    },

    async jwtService() {
      if (!jwtPromise) throw new AuthloomError("CONFIG_ERROR", "Token mode requires the `jwt` config option");
      return jwtPromise;
    },

    issuerFor(tenantId) {
      if (!config.jwt) return null;
      const base = config.jwt.issuer;
      return tenantId === defaultTenantId ? base : `${base.replace(/\/+$/, "")}/t/${tenantId}`;
    },

    crypto: { generateId, randomToken, sha256Hex },

    async ensureTenant(tenantId) {
      if (verified.has(tenantId)) return;
      if (tenantId === defaultTenantId) {
        let p = pending.get(tenantId);
        if (!p) {
          p = (async () => {
            if (await adapter.getTenant(tenantId)) return;
            const t = now();
            try {
              await adapter.createTenant({ id: tenantId, name: "Default", metadata: {}, settings: defaultTenantSettings(), createdAt: t, updatedAt: t });
            } catch (e) {
              if (!(e instanceof AdapterConflictError)) throw e; // created concurrently elsewhere
            }
          })().finally(() => pending.delete(tenantId));
          pending.set(tenantId, p);
        }
        await p;
      } else if (!isValidTenantId(tenantId) || !(await adapter.getTenant(tenantId))) {
        throw new AuthloomError("TENANT_NOT_FOUND", "Tenant not found");
      }
      verified.add(tenantId);
    },

    forgetTenant(tenantId) {
      verified.delete(tenantId);
    },

    async createSessionFor(tenantId, user, amr, ctx = {}) {
      await assertSsoNotRequired(self, tenantId, user.email, amr);
      const sessionToken = randomToken();
      const t = now();
      const session = await adapter.createSession({
        id: generateId(t.getTime()),
        userId: user.id,
        tenantId,
        tokenHash: sha256Hex(sessionToken),
        amr: [...amr],
        expiresAt: addSeconds(t, firstSessionTtl),
        lastUsedAt: t,
        ip: ctx.ip ?? null,
        userAgent: ctx.userAgent ?? null,
        createdAt: t,
      });
      return { user: toPublicUser(user), session, sessionToken };
    },

    async completeSignIn(tenantId, userId, amr, ctx = {}) {
      const user = await adapter.getUserById(userId);
      if (!user || user.tenantId !== tenantId) throw new AuthloomError("USER_NOT_FOUND", "User not found");
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      // Every sign-in path ends here, so an unproven address cannot get in through a path that skips the password check.
      if (!user.emailVerifiedAt && (await verificationRequired(self, tenantId))) throw new AuthloomError("EMAIL_NOT_VERIFIED", "Email not verified");
      await assertSsoNotRequired(self, tenantId, user.email, amr); // before the MFA gate: no challenge for a blocked user
      if (user.mfaEnabled && !amr.includes("hwk")) {
        const mfaToken = randomToken();
        const t = now();
        const expiresAt = addSeconds(t, pendingTtl);
        // One live challenge per user: older tokens would each bring a fresh guess budget.
        await adapter.deleteVerificationTokens(tenantId, user.id, "mfa_pending");
        await adapter.createVerificationToken({
          id: generateId(t.getTime()),
          tenantId,
          identifier: user.id,
          type: "mfa_pending",
          tokenHash: sha256Hex(mfaToken),
          data: { amr: [...amr] },
          expiresAt,
          createdAt: t,
        });
        const methods: MfaChallenge["methods"] = ["totp", "recovery_code"];
        if ((await adapter.listPasskeysByUser(user.id)).length > 0) methods.push("passkey");
        await self.emit({ type: "user.mfa_challenged", tenantId, userId: user.id });
        return { mfaRequired: true, mfaToken, userId: user.id, methods, expiresAt };
      }
      const result = await self.createSessionFor(tenantId, user, amr, ctx);
      // MFA turned on (or the account disabled) while this was in flight: its revocation may have run before the session existed.
      const current = await adapter.getUserById(user.id);
      if (!current || current.disabledAt || (current.mfaEnabled && !user.mfaEnabled && !amr.includes("hwk"))) {
        await adapter.deleteSession(result.session.id);
        return self.completeSignIn(tenantId, userId, amr, ctx);
      }
      await self.emit({ type: "user.signed_in", tenantId, userId: user.id, amr: [...amr], ctx });
      return { mfaRequired: false, ...result };
    },
  };
  return self;
}

// ── internal accessor (used by sibling entry points such as authloom/oauth) ──
const INTERNALS = Symbol.for("authloom.internals");

/** Attaches the internals as a non-enumerable symbol property. */
export function attachInternals<T extends object>(api: T, internals: AuthloomInternals): T {
  Object.defineProperty(api, INTERNALS, { value: internals, enumerable: false, configurable: false, writable: false });
  return api;
}

/** Internal access for modules that need the adapter (OAuth). Throws CONFIG_ERROR for objects not made by createAuthloom. */
export function getInternals(api: object): AuthloomInternals {
  const i = (api as Record<symbol, unknown> | null)?.[INTERNALS];
  if (!i) throw new AuthloomError("CONFIG_ERROR", "Expected an instance created by createAuthloom()");
  return i as AuthloomInternals;
}
