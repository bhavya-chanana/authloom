import { AdapterConflictError } from "../adapter.js";
import type { MagicLinks } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { User } from "../types.js";
import { addSeconds, toPublicUser, type AuthloomInternals } from "./context.js";
import { isValidEmail, normalizeEmail } from "./email.js";
import { applyAutoJoin, assertSignUpAllowed, assertSsoNotRequired, isSignUpAllowed, scrubUnverifiedCredentials, ssoConnectionRequiredFor } from "./org.js";

export function createMagicLinks(internals: AuthloomInternals, tenantId: string): MagicLinks {
  const { adapter, config, now, crypto } = internals;
  const hooks = config.hooks ?? {};
  const ttl = config.magicLink?.tokenTtlSeconds ?? 900;

  return {
    async request(email, ctx = {}) {
      const normalized = normalizeEmail(typeof email === "string" ? email : "");
      await internals.rateLimit(
        "magicLink",
        [ctx.ip ? `magicLink:${tenantId}:ip:${ctx.ip}` : null, `magicLink:${tenantId}:email:${normalized}`],
        tenantId,
      );
      if (!hooks.sendMagicLink) throw new AuthloomError("CONFIG_ERROR", "hooks.sendMagicLink is not configured");
      // Everything below is silent: the caller must not learn whether the email exists.
      if (!isValidEmail(normalized)) return;
      // SSO-enforced addresses get no link (and no hint why): they sign in through the identity provider.
      if (await ssoConnectionRequiredFor(internals, tenantId, normalized)) return;
      const user = await adapter.getUserByEmail(tenantId, normalized);
      let identifier: string;
      let data: { signUp: true } | null = null;
      if (user) {
        if (user.disabledAt) return;
        identifier = user.id;
      } else if (config.magicLink?.allowSignUp) {
        // A closed tenant stays as silent as an unknown email, so the response never reveals the policy.
        if (!(await isSignUpAllowed(internals, tenantId, normalized, "magic-link"))) return;
        identifier = normalized;
        data = { signUp: true };
      } else {
        return;
      }
      await adapter.deleteVerificationTokens(tenantId, identifier, "magic_link");
      const token = crypto.randomToken();
      const t = now();
      await adapter.createVerificationToken({
        id: crypto.generateId(t.getTime()),
        tenantId,
        identifier,
        type: "magic_link",
        tokenHash: crypto.sha256Hex(token),
        data,
        expiresAt: addSeconds(t, ttl),
        createdAt: t,
      });
      internals.sendDetached("sendMagicLink", () => hooks.sendMagicLink!({ tenantId, email: normalized, user: user ? toPublicUser(user) : null, token }));
    },

    async verify(token, ctx = {}) {
      if (typeof token !== "string" || !token) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      const hash = crypto.sha256Hex(token);
      // Look first so a token of another tenant is not burned by a request that cannot use it.
      const peek = await adapter.getVerificationToken(hash, "magic_link");
      if (!peek || peek.tenantId !== tenantId) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      const row = await adapter.consumeVerificationToken(hash, "magic_link");
      if (!row || row.tenantId !== tenantId) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      if (row.expiresAt.getTime() <= now().getTime()) throw new AuthloomError("TOKEN_EXPIRED", "Token expired");

      let user: User | null;
      if (row.data?.signUp === true) {
        const email = row.identifier;
        // Links sent before SSO was enforced stop working: checked before any account is created or verified.
        await assertSsoNotRequired(internals, tenantId, email);
        user = await adapter.getUserByEmail(tenantId, email);
        if (!user) {
          // The policy may have changed since the link was sent.
          await assertSignUpAllowed(internals, tenantId, email, "magic-link");
          const t = now();
          try {
            user = await adapter.createUser({
              id: crypto.generateId(t.getTime()),
              tenantId,
              email,
              emailVerifiedAt: t,
              passwordHash: null,
              name: null,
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
            await internals.emit({ type: "user.signed_up", tenantId, userId: user.id, method: "magic_link", ctx });
            await applyAutoJoin(internals, tenantId, user); // created verified: the link proved the inbox
          } catch (e) {
            if (!(e instanceof AdapterConflictError)) throw e;
            user = await adapter.getUserByEmail(tenantId, email); // registered meanwhile
          }
        }
      } else {
        const found = await adapter.getUserById(row.identifier);
        user = found && found.tenantId === tenantId ? found : null;
      }
      if (!user) throw new AuthloomError("INVALID_TOKEN", "Invalid token");
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      await assertSsoNotRequired(internals, tenantId, user.email);

      if (!user.emailVerifiedAt) {
        // Proving the inbox here must not leave a pre-registered password (or factors) usable by whoever set them.
        await scrubUnverifiedCredentials(internals, user.id);
        const t = now();
        const verified = await adapter.updateUser(user.id, { emailVerifiedAt: t, passwordHash: null, mfaEnabled: false, updatedAt: t });
        await internals.emit({ type: "user.email_verified", tenantId, userId: user.id });
        if (verified) await applyAutoJoin(internals, tenantId, verified);
      }
      return internals.completeSignIn(tenantId, user.id, ["email"], ctx);
    },
  };
}
