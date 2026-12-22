import {
  generateAuthenticationOptions,
  generateRegistrationOptions,
  verifyAuthenticationResponse,
  verifyRegistrationResponse,
} from "@simplewebauthn/server";
import type {
  AuthenticationResponseJSON,
  AuthenticatorTransportFuture,
  RegistrationResponseJSON,
} from "@simplewebauthn/server";
import type { Passkeys, WebAuthnJson, WebAuthnRpConfig } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { Passkey, VerificationToken } from "../types.js";
import { addSeconds, revokeUserCredentials, type AuthloomInternals } from "./context.js";
import { normalizeEmail } from "./email.js";

const CHALLENGE_TTL = 300;
const ANONYMOUS = "anonymous";

type Purpose = "registration" | "authentication";

const fail = (): AuthloomError => new AuthloomError("PASSKEY_ERROR", "Passkey verification failed");
const invalidToken = (): AuthloomError => new AuthloomError("INVALID_TOKEN", "Invalid token");

const toPublic = ({ publicKey: _publicKey, ...rest }: Passkey): Omit<Passkey, "publicKey"> => rest;
const toBytes = (b64url: string): Uint8Array<ArrayBuffer> => new Uint8Array(Buffer.from(b64url, "base64url"));
const asJson = (v: unknown): WebAuthnJson => JSON.parse(JSON.stringify(v)) as WebAuthnJson;

export function createPasskeys(internals: AuthloomInternals, tenantId: string): Passkeys {
  const { adapter, config, now, crypto } = internals;

  async function rp(): Promise<WebAuthnRpConfig> {
    const c = typeof config.webauthn === "function" ? await config.webauthn(tenantId) : config.webauthn;
    if (!c || !c.rpId || !c.rpName || !Array.isArray(c.origins) || c.origins.length === 0) {
      throw new AuthloomError("CONFIG_ERROR", "Passkeys require the `webauthn` config option (rpId, rpName, origins)");
    }
    return c;
  }

  async function storeChallenge(identifier: string, purpose: Purpose, challenge: string): Promise<string> {
    const challengeId = crypto.randomToken();
    const t = now();
    await adapter.createVerificationToken({
      id: crypto.generateId(t.getTime()),
      tenantId,
      identifier,
      type: "webauthn_challenge",
      tokenHash: crypto.sha256Hex(challengeId),
      data: { challenge, purpose },
      expiresAt: addSeconds(t, CHALLENGE_TTL),
      createdAt: t,
    });
    return challengeId;
  }

  /** Single-use: looks first so a foreign-tenant or wrong-purpose token is not burned, then consumes. */
  async function takeChallenge(challengeId: unknown, purpose: Purpose): Promise<{ row: VerificationToken; challenge: string }> {
    if (typeof challengeId !== "string" || !challengeId) throw invalidToken();
    const hash = crypto.sha256Hex(challengeId);
    const peek = await adapter.getVerificationToken(hash, "webauthn_challenge");
    if (!peek || peek.tenantId !== tenantId || peek.data?.purpose !== purpose) throw invalidToken();
    const row = await adapter.consumeVerificationToken(hash, "webauthn_challenge");
    if (!row || row.tenantId !== tenantId) throw invalidToken();
    if (row.expiresAt.getTime() <= now().getTime()) throw new AuthloomError("TOKEN_EXPIRED", "Token expired");
    const challenge = row.data?.challenge;
    if (typeof challenge !== "string") throw invalidToken();
    return { row, challenge };
  }

  async function userInTenant(userId: string) {
    const user = await adapter.getUserById(userId);
    return user && user.tenantId === tenantId ? user : null;
  }

  // A pre-registrant could otherwise leave a passkey behind on an address they never proved.
  const assertVerified = (user: { emailVerifiedAt: Date | null }) => {
    if (!user.emailVerifiedAt) throw new AuthloomError("EMAIL_NOT_VERIFIED", "Email not verified");
  };

  async function ownedPasskey(userId: string, passkeyId: string): Promise<Passkey> {
    const pk = await adapter.getPasskey(passkeyId);
    if (!pk || pk.userId !== userId || pk.tenantId !== tenantId) {
      throw new AuthloomError("PASSKEY_ERROR", "Passkey not found");
    }
    return pk;
  }

  return {
    async startRegistration(userId) {
      const cfg = await rp();
      const user = await userInTenant(userId);
      if (!user) throw new AuthloomError("USER_NOT_FOUND", "User not found");
      assertVerified(user);
      const existing = await adapter.listPasskeysByUser(user.id);
      const options = await generateRegistrationOptions({
        rpName: cfg.rpName,
        rpID: cfg.rpId,
        userName: user.email,
        userDisplayName: user.name ?? user.email,
        userID: new TextEncoder().encode(user.id),
        attestationType: "none",
        excludeCredentials: existing.map((p) => ({
          id: p.id,
          transports: p.transports as AuthenticatorTransportFuture[],
        })),
        authenticatorSelection: { residentKey: "required", userVerification: "required" },
      });
      const challengeId = await storeChallenge(user.id, "registration", options.challenge);
      return { challengeId, options: asJson(options) };
    },

    async finishRegistration(userId, challengeId, response, opts = {}) {
      const cfg = await rp();
      const { row, challenge } = await takeChallenge(challengeId, "registration");
      if (row.identifier !== userId) throw invalidToken();
      const user = await userInTenant(userId);
      if (!user) throw new AuthloomError("USER_NOT_FOUND", "User not found");
      assertVerified(user);

      let info;
      try {
        const v = await verifyRegistrationResponse({
          response: response as unknown as RegistrationResponseJSON,
          expectedChallenge: challenge,
          expectedOrigin: cfg.origins,
          expectedRPID: cfg.rpId,
          requireUserVerification: true,
        });
        if (!v.verified) throw fail();
        info = v.registrationInfo;
      } catch {
        throw fail();
      }
      const { credential } = info;
      if (await adapter.getPasskey(credential.id)) throw fail();

      const t = now();
      let created: Passkey;
      try {
        created = await adapter.createPasskey({
          id: credential.id,
          userId: user.id,
          tenantId,
          publicKey: Buffer.from(credential.publicKey).toString("base64url"),
          counter: credential.counter,
          transports: [...(credential.transports ?? [])],
          deviceType: info.credentialDeviceType,
          backedUp: info.credentialBackedUp,
          name: opts.name?.trim() || null,
          createdAt: t,
          lastUsedAt: null,
        });
      } catch {
        throw fail(); // lost a race on the unique credential id
      }
      await internals.emit({ type: "passkey.registered", tenantId, userId: user.id, passkeyId: created.id });
      return toPublic(created);
    },

    async startAuthentication(opts = {}, ctx = {}) {
      if (ctx.ip) await internals.rateLimit("passkey", [`passkey:${tenantId}:ip:${ctx.ip}`], tenantId);
      const cfg = await rp();
      let userId = ANONYMOUS;
      if (opts.email !== undefined) {
        // Discoverable credentials only (residentKey "required"), so listing ids would only tell callers who has a passkey.
        const user = await adapter.getUserByEmail(tenantId, normalizeEmail(String(opts.email)));
        if (user && !user.disabledAt) userId = user.id;
      }
      const options = await generateAuthenticationOptions({ rpID: cfg.rpId, userVerification: "required" });
      const challengeId = await storeChallenge(userId, "authentication", options.challenge);
      return { challengeId, options: asJson(options) };
    },

    async finishAuthentication(challengeId, response, ctx = {}) {
      if (ctx.ip) await internals.rateLimit("passkey", [`passkey:${tenantId}:ip:${ctx.ip}`], tenantId);
      const cfg = await rp();
      const { row, challenge } = await takeChallenge(challengeId, "authentication");
      const credId = (response as { id?: unknown } | null)?.id;
      if (typeof credId !== "string" || !credId) throw fail();
      const pk = await adapter.getPasskey(credId);
      if (!pk || pk.tenantId !== tenantId) throw fail();
      if (row.identifier !== ANONYMOUS && row.identifier !== pk.userId) throw fail();
      const user = await userInTenant(pk.userId);
      if (!user) throw fail();

      let newCounter: number;
      try {
        const v = await verifyAuthenticationResponse({
          response: response as unknown as AuthenticationResponseJSON,
          expectedChallenge: challenge,
          expectedOrigin: cfg.origins,
          expectedRPID: cfg.rpId,
          credential: {
            id: pk.id,
            publicKey: toBytes(pk.publicKey),
            counter: pk.counter,
            transports: pk.transports as AuthenticatorTransportFuture[],
          },
          requireUserVerification: true,
        });
        if (!v.verified) throw fail();
        newCounter = v.authenticationInfo.newCounter;
      } catch {
        throw fail();
      }
      if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      await adapter.updatePasskey(pk.id, { counter: newCounter, lastUsedAt: now() });
      const result = await internals.completeSignIn(tenantId, user.id, ["hwk"], ctx);
      if (result.mfaRequired) throw fail(); // unreachable: "hwk" never triggers the MFA gate
      const { mfaRequired: _m, ...session } = result;
      return session;
    },

    async list(userId) {
      return (await adapter.listPasskeysByUser(userId))
        .filter((p) => p.tenantId === tenantId)
        .map(toPublic);
    },

    async rename(userId, passkeyId, name) {
      await ownedPasskey(userId, passkeyId);
      await adapter.updatePasskey(passkeyId, { name: String(name).trim() || null });
    },

    async remove(userId, passkeyId, opts) {
      await ownedPasskey(userId, passkeyId);
      await adapter.deletePasskey(passkeyId);
      await revokeUserCredentials(internals, tenantId, userId, opts?.keepSessionId); // a removed passkey may be an attacker's
      await internals.emit({ type: "passkey.deleted", tenantId, userId, passkeyId });
    },
  };
}

