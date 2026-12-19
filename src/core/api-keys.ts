import { randomInt } from "node:crypto";
import { AdapterConflictError } from "../adapter.js";
import type { ApiKeys } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { ApiKey, PublicApiKey } from "../types.js";
import type { AuthloomInternals } from "./context.js";
import { timingSafeEqualStr } from "./crypto.js";
import { permissionMatches } from "./rbac.js";

export const API_KEY_PREFIX = "alk_";
const BASE62 = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
const PUBLIC_ID_LENGTH = 12;
/** 32 random bytes, base64url without padding. */
const SECRET_LENGTH = 43;
// publicId is base62 so the first "_" after it is an unambiguous separator (the secret may contain "_" and "-").
const KEY_RE = new RegExp(`^alk_([0-9A-Za-z]{${PUBLIC_ID_LENGTH}})_([0-9A-Za-z_-]{${SECRET_LENGTH}})$`);
/** lastUsedAt is written at most once per key per this many ms. */
export const LAST_USED_THROTTLE_MS = 60_000;
const MAX_NAME = 200;
const MAX_SCOPES = 100;
const MAX_SCOPE_LENGTH = 200;

/** True when the string looks like an authloom API key (HTTP adapters use it to route credentials). */
export const looksLikeApiKey = (s: string): boolean => s.startsWith(API_KEY_PREFIX);

const invalid = (): AuthloomError => new AuthloomError("INVALID_API_KEY", "Invalid API key");

export const toPublicApiKey = (k: ApiKey): PublicApiKey => {
  const { secretHash: _secretHash, ...rest } = k;
  return { ...rest, scopes: [...rest.scopes] };
};

function randomPublicId(): string {
  let out = "";
  for (let i = 0; i < PUBLIC_ID_LENGTH; i++) out += BASE62[randomInt(BASE62.length)];
  return out;
}

// Compared against when the publicId is unknown so unknown and wrong-secret keys take the same path.
const DUMMY_HASH = "0".repeat(64);

type FailReason = "malformed" | "unknown" | "bad_secret" | "wrong_tenant" | "revoked" | "expired" | "owner_missing" | "owner_disabled";

export function createApiKeys(internals: AuthloomInternals, tenantId: string): ApiKeys {
  const { adapter, now, crypto } = internals;

  const own = async (id: string): Promise<ApiKey | null> => {
    if (typeof id !== "string" || !id) return null;
    const k = await adapter.getApiKey(id);
    return k && k.tenantId === tenantId ? k : null;
  };

  return {
    async create(input) {
      if (typeof input?.name !== "string" || !input.name.trim() || input.name.length > MAX_NAME) {
        throw new AuthloomError("INVALID_REQUEST", `API key name is required (max ${MAX_NAME} characters)`);
      }
      const scopes = input.scopes ?? [];
      if (
        !Array.isArray(scopes) ||
        scopes.length > MAX_SCOPES ||
        scopes.some((s) => typeof s !== "string" || !s || s.length > MAX_SCOPE_LENGTH || /\s/.test(s))
      ) {
        throw new AuthloomError("INVALID_SCOPE", "Scopes must be non-empty strings without whitespace");
      }
      const t = now();
      if (input.expiresAt !== undefined && (!(input.expiresAt instanceof Date) || !(input.expiresAt.getTime() > t.getTime()))) {
        throw new AuthloomError("INVALID_REQUEST", "expiresAt must be a Date in the future");
      }
      if (input.userId !== undefined) {
        const u = typeof input.userId === "string" ? await adapter.getUserById(input.userId) : null;
        if (!u || u.tenantId !== tenantId) throw new AuthloomError("USER_NOT_FOUND", "User not found");
        // A pre-registrant could otherwise keep a key on an address they never proved.
        if (!u.emailVerifiedAt) throw new AuthloomError("EMAIL_NOT_VERIFIED", "Email not verified");
      }
      const secret = crypto.randomToken(32);
      for (let attempt = 0; ; attempt++) {
        const publicId = randomPublicId();
        try {
          const row = await adapter.createApiKey({
            id: crypto.generateId(t.getTime()),
            tenantId,
            userId: input.userId ?? null,
            name: input.name.trim(),
            publicId,
            secretHash: crypto.sha256Hex(secret),
            scopes: [...new Set(scopes)],
            expiresAt: input.expiresAt ? new Date(input.expiresAt) : null,
            lastUsedAt: null,
            revokedAt: null,
            createdAt: t,
          });
          await internals.emit({ type: "api_key.created", tenantId, apiKeyId: row.id, publicId, userId: row.userId });
          return { apiKey: toPublicApiKey(row), key: `${API_KEY_PREFIX}${publicId}_${secret}` };
        } catch (e) {
          // A publicId collision is astronomically unlikely (62^12); retry with a fresh one.
          if (e instanceof AdapterConflictError && e.field === "publicId" && attempt < 3) continue;
          throw e;
        }
      }
    },

    async list(opts) {
      const rows = await adapter.listApiKeys(tenantId, opts?.userId !== undefined ? { userId: opts.userId } : undefined);
      return rows.filter((k) => k.tenantId === tenantId).map(toPublicApiKey);
    },

    async get(id) {
      const k = await own(id);
      return k ? toPublicApiKey(k) : null;
    },

    async revoke(id) {
      const before = await own(id);
      if (!before) return null;
      const after = await adapter.revokeApiKey(before.id, now());
      if (!after) return null;
      if (before.revokedAt === null && after.revokedAt !== null) {
        await internals.emit({ type: "api_key.revoked", tenantId, apiKeyId: after.id, publicId: after.publicId, userId: after.userId });
      }
      return toPublicApiKey(after);
    },

    async verify(key, opts = {}) {
      const ip = opts.ip ?? null;
      const rlKey = ip ? `apiKey:${tenantId}:ip:${ip}` : null;
      // An exhausted IP is rejected before any lookup or comparison.
      await internals.rateLimitPeek("apiKey", [rlKey], tenantId);

      const fail = async (reason: FailReason, publicId: string | null): Promise<never> => {
        await internals.emit({ type: "api_key.verify_failed", tenantId, reason, publicId, ip });
        try {
          await internals.rateLimit("apiKey", [rlKey], tenantId);
        } catch (e) {
          // Exhausted by this very failure: the caller still gets the uniform error; the next attempt is rejected up front.
          if (!(e instanceof AuthloomError && e.code === "RATE_LIMITED")) throw e;
        }
        throw invalid();
      };

      const m = typeof key === "string" && key.length <= 128 ? KEY_RE.exec(key) : null;
      if (!m) return fail("malformed", null);
      const publicId = m[1]!;
      const secret = m[2]!;

      const row = await adapter.getApiKeyByPublicId(publicId);
      // Always run the constant-time comparison, even for unknown keys.
      const match = timingSafeEqualStr(crypto.sha256Hex(secret), row ? row.secretHash : DUMMY_HASH);
      if (!row) return fail("unknown", publicId);
      if (!match) return fail("bad_secret", publicId);
      if (row.tenantId !== tenantId) return fail("wrong_tenant", publicId);
      const t = now();
      if (row.revokedAt) return fail("revoked", publicId);
      if (row.expiresAt && row.expiresAt.getTime() <= t.getTime()) return fail("expired", publicId);
      if (row.userId !== null) {
        const owner = await adapter.getUserById(row.userId);
        if (!owner || owner.tenantId !== tenantId) return fail("owner_missing", publicId);
        if (owner.disabledAt) return fail("owner_disabled", publicId);
      }

      const required = opts.scopes ?? [];
      if (required.some((r) => typeof r !== "string" || !row.scopes.some((g) => permissionMatches(g, r)))) {
        throw new AuthloomError("INSUFFICIENT_SCOPE", "Insufficient scope");
      }

      // Throttled bookkeeping: a failed write must never fail an otherwise valid request.
      if (!row.lastUsedAt || t.getTime() - row.lastUsedAt.getTime() >= LAST_USED_THROTTLE_MS) {
        try {
          await adapter.touchApiKey(row.id, t);
        } catch {
          /* ignore */
        }
      }
      return { apiKey: toPublicApiKey(row), userId: row.userId, tenantId, scopes: [...row.scopes] };
    },
  };
}
