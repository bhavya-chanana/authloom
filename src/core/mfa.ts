import { createHmac, randomBytes, randomInt } from "node:crypto";
import type { Authloom, BindTotpSecretsResult, Mfa, SessionResult, TotpEnrollment, TotpFactorRef } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { AuthMethod, MfaFactor, RecoveryCode, RequestContext, User } from "../types.js";
import { revokeUserCredentials, type AuthloomInternals } from "./context.js";
import { createSecretBox, type SecretBox } from "./secret-box.js";
import { base32Decode, base32Encode, generateTotpSecret, otpauthUrl, verifyTotp } from "./totp.js";

const ALPHABET = "abcdefghjkmnpqrstuvwxyz23456789"; // no i, l, o, 0, 1
const RECOVERY_COUNT = 10;

const normalizeRecovery = (c: string) => c.toLowerCase().replace(/[\s-]/g, "");
const newRecoveryCode = () => {
  // 24 chars of a 31-symbol alphabet = 118.9 bits: >= 112, so a plain hash is enough (SP 800-63B-4 3.1.2.1).
  const part = () => Array.from({ length: 6 }, () => ALPHABET[randomInt(ALPHABET.length)]).join("");
  return `${part()}-${part()}-${part()}-${part()}`;
};

/** AAD binding a TOTP ciphertext to its factor, so it can't be copied onto another user's row. */
const totpAad = (tenantId: string, userId: string, factorId: string) => JSON.stringify(["totp", tenantId, userId, factorId]);

/** Decrypts a TOTP secret. `bound: false`: a value 0.8.0 wrote without AAD, so nothing proves it belongs to this factor. Nothing writes those now. */
async function openTotp(box: SecretBox, value: string, aad: string): Promise<{ plain: string; bound: boolean }> {
  try {
    return { plain: await box.decrypt(value, aad), bound: true };
  } catch {
    return { plain: await box.decrypt(value), bound: false };
  }
}

const PAGE = 200;
/** Lets other work run: a synchronous adapter never leaves the microtask queue. */
const yieldToEventLoop = () => new Promise<void>((resolve) => setImmediate(resolve));

/** See `Authloom.bindTotpSecrets`. */
export function createBindTotpSecrets(internals: AuthloomInternals): Authloom["bindTotpSecrets"] {
  const { adapter, config } = internals;
  return async (opts = {}) => {
    internals.cnsa2?.assertAllowed("totp");
    const box = createSecretBox(config.secret, "totp", config.kms, internals.cnsa2?.existingData);
    // Only a hash of each secret is kept, under a key that lives as long as this run.
    const runKey = randomBytes(32);
    const hashOf = (plain: string) => createHmac("sha384", runKey).update(plain).digest("base64url");
    const dryRun = opts.dryRun ?? config.mfa?.unboundSecrets !== "accept";
    const result: BindTotpSecretsResult = { dryRun, checked: 0, bound: [], duplicates: [], unreadable: [], skipped: [] };
    const byHash = new Map<string, Array<{ ref: TotpFactorRef; bound: boolean }>>();

    // First pass: read everything, so a copy is seen before anything is bound.
    for (const tenant of await adapter.listTenants()) {
      let after: string | undefined;
      for (;;) {
        const users = await adapter.listUsers(tenant.id, { limit: PAGE, after });
        if (users.length === 0) break;
        after = users[users.length - 1]!.id;
        for (const user of users) {
          for (const f of await adapter.listMfaFactors(user.id)) {
            if (f.type !== "totp") continue;
            result.checked++;
            const ref = { tenantId: tenant.id, userId: user.id, factorId: f.id };
            const opened = await openTotp(box, f.secret, totpAad(tenant.id, user.id, f.id)).catch(() => null);
            if (!opened) {
              result.unreadable.push(ref);
              continue;
            }
            const hash = hashOf(opened.plain);
            const same = byHash.get(hash);
            if (same) same.push({ ref, bound: opened.bound });
            else byHash.set(hash, [{ ref, bound: opened.bound }]);
          }
        }
        await yieldToEventLoop();
      }
    }

    /** Binds one factor if it still holds the secret the first pass read. */
    async function bind(ref: TotpFactorRef, hash: string): Promise<"bound" | "skipped" | null> {
      const aad = totpAad(ref.tenantId, ref.userId, ref.factorId);
      // Read again: the factor may have been removed, or rewritten by its user's sign-in (perhaps under a newer key).
      const f = await adapter.getMfaFactor(ref.factorId);
      if (!f) return null;
      const opened = await openTotp(box, f.secret, aad).catch(() => null);
      if (opened?.bound) return null;
      if (!opened || hashOf(opened.plain) !== hash) return "skipped";
      // Only over the value just read: a sign-in on an instance with a newer key may rewrite it while this encrypts.
      if (await adapter.updateMfaFactor(f.id, { secret: await box.encrypt(opened.plain, aad) }, f.secret)) return "bound";
      return (await adapter.getMfaFactor(f.id)) ? "skipped" : null;
    }

    // Second pass: secrets are random, so one on several factors was copied and nothing says whose it is.
    let n = 0;
    for (const [hash, group] of byHash) {
      if (group.length > 1) {
        result.duplicates.push(group.map((g) => ({ ...g.ref, bound: g.bound })));
        continue;
      }
      const { ref, bound } = group[0]!;
      if (bound) continue;
      // A value that did not open (kms down, a secret missing from the config) may hold the same secret as this one.
      if (result.unreadable.length > 0) result.skipped.push(ref);
      else if (dryRun) result.bound.push(ref);
      else {
        if (++n % PAGE === 0) await yieldToEventLoop();
        try {
          const outcome = await bind(ref, hash);
          if (outcome) result[outcome].push(ref);
        } catch (err) {
          result.skipped.push(ref);
          // Name and code only: a kms or database error may quote the request, and with it a data key.
          const { name, code } = err instanceof Error ? (err as Error & { code?: unknown }) : { name: "error", code: undefined };
          console.warn(`[authloom] bindTotpSecrets could not bind factor ${ref.factorId}:`, typeof code === "string" ? `${name} ${code}` : name);
        }
      }
    }
    return result;
  };
}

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
  const getBox = () => (box ??= createSecretBox(internals.config.secret, "totp", internals.config.kms, internals.cnsa2?.existingData));
  const aadOf = (userId: string, factorId: string) => totpAad(tenantId, userId, factorId);
  /**
   * Decrypts a factor secret. `stale`: it should be rewritten (old key, or written unbound by 0.8.0). Null: unbound and
   * `mfa.unboundSecrets` is not "accept", so callers treat it as a factor no code matches; only the event says why.
   */
  async function openSecret(f: MfaFactor): Promise<{ plain: string; stale: boolean } | null> {
    const b = getBox();
    const { plain, bound } = await openTotp(b, f.secret, aadOf(f.userId, f.id));
    if (!bound && internals.config.mfa?.unboundSecrets !== "accept") {
      await internals.emit({ type: "mfa.factor_refused", tenantId, userId: f.userId, factorId: f.id, reason: "unbound" });
      return null;
    }
    return { plain, stale: !bound || b.needsReencrypt(f.secret) };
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
      codeHash: internals.crypto.hash(normalizeRecovery(c)),
      usedAt: null,
      createdAt: t,
    }));
    await adapter.replaceRecoveryCodes(userId, rows);
    return [...plain];
  }

  /**
   * Finds the confirmed factor whose code matches and atomically records the step. Null on no match or replay.
   * A factor whose secret does not open is skipped, so it can't block the user's others; if that leaves none to
   * check a code against (kms down), it throws and nothing is counted. With another factor to check, a code for the unreadable
   * one is a wrong code and counts: otherwise an unreadable factor would allow unlimited guesses at the other.
   */
  async function matchTotp(userId: string, code: string, now: Date): Promise<MfaFactor | null> {
    // Thrown before any code is checked, so nothing is counted against the user. MFA stays on: a recovery code gets them in.
    internals.cnsa2?.assertAllowed("totp");
    const factors = (await adapter.listMfaFactors(userId)).filter((f) => f.confirmedAt && f.type === "totp");
    const unreadable: unknown[] = [];
    let checked = false;
    for (const f of factors) {
      let opened: Awaited<ReturnType<typeof openSecret>>;
      try {
        opened = await openSecret(f);
      } catch (err) {
        unreadable.push(err);
        await internals.emit({ type: "mfa.factor_refused", tenantId, userId, factorId: f.id, reason: "unreadable" });
        continue;
      }
      if (!opened) continue;
      checked = true;
      const { plain, stale } = opened;
      const step = verifyTotp(base32Decode(plain), code, now);
      if (step === null) continue;
      const advanced = await adapter.advanceMfaFactorStep(f.id, step);
      if (advanced && stale) {
        // Lazy rotation: rewrite a secret stored under an old key once the user proves they hold it.
        // A failed rewrite must not fail the sign-in; the old value still decrypts. Not over a value someone else wrote meanwhile.
        try {
          return (await adapter.updateMfaFactor(f.id, { secret: await getBox().encrypt(plain, aadOf(userId, f.id)) }, f.secret)) ?? advanced;
        } catch {
          return advanced;
        }
      }
      return advanced; // null: replay
    }
    if (unreadable.length > 0 && !checked) throw unreadable[0];
    return null;
  }

  return {
    async enrollTotp(userId, opts = {}): Promise<TotpEnrollment> {
      internals.cnsa2?.assertAllowed("totp");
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
      internals.cnsa2?.assertAllowed("totp");
      await getUser(userId);
      const f = await adapter.getMfaFactor(factorId);
      if (!f || f.userId !== userId || f.confirmedAt) throw new AuthloomError("INVALID_REQUEST", "Factor cannot be confirmed");
      const now = internals.now();
      const opened = await openSecret(f);
      const step = opened && verifyTotp(base32Decode(opened.plain), code, now);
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
      const tokenHash = internals.crypto.hashToken(String(mfaToken ?? ""));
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
        let used = false;
        for (const h of internals.crypto.hashes(normalizeRecovery(String(proof.recoveryCode ?? "")))) used ||= !!(await adapter.useRecoveryCode(user.id, h, now));
        if (!used) {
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
