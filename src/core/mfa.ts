import { randomInt } from "node:crypto";
import type { Mfa, SessionResult, TotpEnrollment } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { AuthMethod, MfaFactor, RecoveryCode, RequestContext, User } from "../types.js";
import { revokeUserCredentials, type AuthloomInternals } from "./context.js";
import { createSecretBox, type SecretBox } from "./secret-box.js";
import { base32Decode, base32Encode, generateTotpSecret, otpauthUrl, verifyTotp } from "./totp.js";

const ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"; // no i, l, o, 0, 1
const RECOVERY_COUNT = 10;

const normalizeRecovery = (c: string) => c.toLowerCase().replace(/[\s-]/g, "");
const newRecoveryCode = () => {
  // 24 chars of a 31-symbol alphabet = 118.9 bits: >= 112, so a plain SHA-256 is enough (SP 800-63B-4 3.1.2.1).
  const part = () => Array.from({ length: 6 }, () => ALPHABET[randomInt(ALPHABET.length)]).join("");
  return `${part()}-${part()}-${part()}-${part()}`;
};

export function createMfa(internals: AuthloomInternals, tenantId: string): Mfa {
  const { adapter } = internals;
  const failKey = (userId: string) => `${tenantId}:mfa:user:${userId}`;
  /** Counts a wrong code against the user; the request that exhausts the budget still gets INVALID_MFA_CODE. */
  async function countFailure(userId: string): Promise<void> {
    try {
      await internals.rateLimit("mfaFailure", [failKey(userId)], tenantId);
    } catch (e) {
      if (!(e instanceof AuthloomError && e.code === "RATE_LIMITED")) throw e;
    }
  }
  let box: SecretBox | null = null;
  const getBox = () => (box ??= createSecretBox(internals.config.secret, "totp", internals.config.kms));
  /** AAD binding a TOTP ciphertext to its factor, so it can't be copied onto another user's row. */
  const aadOf = (userId: string, factorId: string) => JSON.stringify(["totp", tenantId, userId, factorId]);
  /** Decrypts a factor secret. `stale`: it should be rewritten (old key, or written unbound by 0.8.0). */
  async function openSecret(f: MfaFactor): Promise<{ plain: string; stale: boolean }> {
    const b = getBox();
    try {
      return { plain: await b.decrypt(f.secret, aadOf(f.userId, f.id)), stale: b.needsReencrypt(f.secret) };
    } catch {
      // 0.8.0 wrote TOTP secrets without AAD. Only values sealed without AAD open here, and nothing writes those now.
      return { plain: await b.decrypt(f.secret), stale: true };
    }
  }

  async function getUser(userId: string): Promise<User> {
    const u = await adapter.getUserById(userId);
    if (!u || u.tenantId !== tenantId) throw new AuthloomError("USER_NOT_FOUND", "User not found");
    return u;
  }

  async function issueRecoveryCodes(userId: string): Promise<string[]> {
    const t = internals.now();
    const plain = new Set<string>();
    while (plain.size < RECOVERY_COUNT) plain.add(newRecoveryCode());
    const rows: RecoveryCode[] = [...plain].map((c) => ({
      id: internals.crypto.generateId(t.getTime()),
      userId,
      codeHash: internals.crypto.sha256Hex(normalizeRecovery(c)),
      usedAt: null,
      createdAt: t,
    }));
    await adapter.replaceRecoveryCodes(userId, rows);
    return [...plain];
  }

  /** Finds the confirmed factor whose code matches and atomically records the step. Null on no match or replay. */
  async function matchTotp(userId: string, code: string, now: Date): Promise<MfaFactor | null> {
    const factors = (await adapter.listMfaFactors(userId)).filter((f) => f.confirmedAt && f.type === "totp");
    for (const f of factors) {
      const { plain, stale } = await openSecret(f);
      const step = verifyTotp(base32Decode(plain), code, now);
      if (step === null) continue;
      const advanced = await adapter.advanceMfaFactorStep(f.id, step);
      if (advanced && stale) {
        // Lazy rotation: rewrite a secret stored under an old key once the user proves they hold it.
        // A failed rewrite must not fail the sign-in; the old value still decrypts.
        try {
          return (await adapter.updateMfaFactor(f.id, { secret: await getBox().encrypt(plain, aadOf(userId, f.id)) })) ?? advanced;
        } catch {
          return advanced;
        }
      }
      return advanced; // null: replay
    }
    return null;
  }

  return {
    async enrollTotp(userId, opts = {}): Promise<TotpEnrollment> {
      const user = await getUser(userId);
      // A pre-registrant must not be able to plant a second factor on an address they never proved.
      if (!user.emailVerifiedAt) throw new AuthloomError("EMAIL_NOT_VERIFIED", "Email not verified");
      const b = getBox();
      for (const f of await adapter.listMfaFactors(userId)) if (!f.confirmedAt) await adapter.deleteMfaFactor(f.id);
      const secret = base32Encode(generateTotpSecret());
      const t = internals.now();
      const id = internals.crypto.generateId(t.getTime());
      const factor = await adapter.createMfaFactor({
        id,
        userId,
        type: "totp",
        secret: await b.encrypt(secret, aadOf(userId, id)),
        label: opts.label ?? null,
        confirmedAt: null,
        lastUsedStep: null,
        createdAt: t,
      });
      return {
        factorId: factor.id,
        secret,
        otpauthUrl: otpauthUrl({ issuer: internals.config.mfa?.issuer ?? "Authloom", account: user.email, secretBase32: secret }),
      };
    },

    async confirmTotp(userId, factorId, code, opts) {
      await getUser(userId);
      const f = await adapter.getMfaFactor(factorId);
      if (!f || f.userId !== userId || f.confirmedAt) throw new AuthloomError("INVALID_REQUEST", "Factor cannot be confirmed");
      const now = internals.now();
      const step = verifyTotp(base32Decode((await openSecret(f)).plain), code, now);
      if (step === null || !(await adapter.advanceMfaFactorStep(f.id, step))) {
        throw new AuthloomError("INVALID_MFA_CODE", "Invalid code");
      }
      await adapter.updateMfaFactor(f.id, { confirmedAt: now });
      await adapter.updateUser(userId, { mfaEnabled: true });
      const recoveryCodes = await issueRecoveryCodes(userId);
      await revokeUserCredentials(internals, tenantId, userId, opts?.keepSessionId); // sessions from before the factor lack it
      await internals.emit({ type: "mfa.enabled", tenantId, userId });
      return { recoveryCodes };
    },

    async removeFactor(userId, factorId, opts) {
      await getUser(userId);
      const f = await adapter.getMfaFactor(factorId);
      if (!f || f.userId !== userId) throw new AuthloomError("INVALID_REQUEST", "Factor not found");
      await adapter.deleteMfaFactor(f.id);
      // A removed factor may be an attacker's: end the sessions it could have opened.
      if (f.confirmedAt) await revokeUserCredentials(internals, tenantId, userId, opts?.keepSessionId);
      const left = (await adapter.listMfaFactors(userId)).filter((x) => x.confirmedAt);
      if (left.length === 0) {
        await adapter.updateUser(userId, { mfaEnabled: false });
        await adapter.replaceRecoveryCodes(userId, []);
        if (f.confirmedAt) await internals.emit({ type: "mfa.disabled", tenantId, userId });
      }
    },

    async listFactors(userId) {
      await getUser(userId);
      return (await adapter.listMfaFactors(userId)).map(({ secret: _s, ...rest }) => rest);
    },

    async regenerateRecoveryCodes(userId) {
      const user = await getUser(userId);
      if (!user.mfaEnabled) throw new AuthloomError("MFA_NOT_ENABLED", "MFA is not enabled");
      return issueRecoveryCodes(userId);
    },

    async verifySignIn(mfaToken, proof, ctx: RequestContext = {}): Promise<SessionResult> {
      const tokenHash = internals.crypto.sha256Hex(String(mfaToken ?? ""));
      // Per-IP first: an IP over its limit must not keep creating per-token counters.
      await internals.rateLimit("mfa", [ctx.ip ? `${tenantId}:mfa:ip:${ctx.ip}` : null, `${tenantId}:mfa:${tokenHash}`], tenantId);
      const now = internals.now();
      const row = await adapter.getVerificationToken(tokenHash, "mfa_pending");
      if (!row || row.tenantId !== tenantId) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      if (row.expiresAt.getTime() <= now.getTime()) throw new AuthloomError("TOKEN_EXPIRED", "Challenge expired");
      const user = await adapter.getUserById(row.identifier);
      if (!user || user.tenantId !== tenantId) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");

      await internals.rateLimitPeek("mfaFailure", [failKey(user.id)], tenantId);

      if ("recoveryCode" in proof) {
        const hash = internals.crypto.sha256Hex(normalizeRecovery(String(proof.recoveryCode ?? "")));
        if (!(await adapter.useRecoveryCode(user.id, hash, now))) {
          await countFailure(user.id);
          throw new AuthloomError("INVALID_MFA_CODE", "Invalid code");
        }
        const remaining = (await adapter.listRecoveryCodes(user.id)).filter((c) => !c.usedAt).length;
        await internals.emit({ type: "mfa.recovery_code_used", tenantId, userId: user.id, remaining });
      } else if (!(await matchTotp(user.id, String(proof.code ?? ""), now))) {
        await countFailure(user.id);
        throw new AuthloomError("INVALID_MFA_CODE", "Invalid code");
      }

      if (!(await adapter.consumeVerificationToken(tokenHash, "mfa_pending"))) {
        throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      }
      const prior = Array.isArray(row.data?.amr) ? (row.data.amr as AuthMethod[]) : [];
      const amr = [...new Set<AuthMethod>([...prior, "otp"])];
      const result = await internals.createSessionFor(tenantId, user, amr, ctx);
      // A password reset or disable that ran after the challenge was consumed revoked everything but this session.
      const current = await adapter.getUserById(user.id);
      if (!current || current.disabledAt || current.passwordHash !== user.passwordHash) {
        await adapter.deleteSession(result.session.id);
        throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      }
      await internals.emit({ type: "user.signed_in", tenantId, userId: user.id, amr: [...amr], ctx });
      return result;
    },

    async verifyCode(userId, code) {
      await getUser(userId);
      await internals.rateLimitPeek("mfaFailure", [failKey(userId)], tenantId);
      const ok = (await matchTotp(userId, code, internals.now())) !== null;
      if (!ok) await countFailure(userId);
      return ok;
    },
  };
}
