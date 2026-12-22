/** Invitations: invite an email to a tenant with a single-use emailed token. */
import { AdapterConflictError } from "../adapter.js";
import type { InvitationCreateInput, Invitations } from "../config.js";
import { AuthloomError } from "../errors.js";
import type { Invitation, InvitationStatus, PublicInvitation, User } from "../types.js";
import { addSeconds, DAY, toPublicUser, type AuthloomInternals } from "./context.js";
import { parseEmail } from "./email.js";
import { applyAutoJoin, scrubUnverifiedCredentials, ssoConnectionRequiredFor, validateRoleNames } from "./org.js";
import { checkPasswordPolicy, hashPassword } from "./password.js";

const DEFAULT_TTL_SECONDS = 7 * DAY;
const MAX_TTL_SECONDS = 90 * DAY;
const MAX_NAME_LENGTH = 200;
const STATUSES: readonly InvitationStatus[] = ["pending", "accepted", "revoked", "expired"];

const bad = (message: string): AuthloomError => new AuthloomError("INVALID_REQUEST", message);
const invalidToken = (): AuthloomError => new AuthloomError("INVALID_TOKEN", "Invalid token");

export function invitationStatus(inv: Invitation, at: Date): InvitationStatus {
  if (inv.acceptedAt) return "accepted";
  // An expired invitation superseded by a new one is closed with revokedAt after its expiry; it still reads as expired.
  if (inv.revokedAt) return inv.revokedAt.getTime() >= inv.expiresAt.getTime() ? "expired" : "revoked";
  if (inv.expiresAt.getTime() <= at.getTime()) return "expired";
  return "pending";
}

export function toPublicInvitation(inv: Invitation, at: Date): PublicInvitation {
  const { tokenHash: _tokenHash, ...rest } = inv;
  return { ...rest, roles: [...rest.roles], status: invitationStatus(inv, at) };
}

export function createInvitations(internals: AuthloomInternals, tenantId: string): Invitations {
  const { adapter, config, now, emit, crypto } = internals;
  const hooks = config.hooks ?? {};

  const ttlOf = (v: unknown): number => {
    if (v === undefined) return DEFAULT_TTL_SECONDS;
    if (typeof v !== "number" || !Number.isInteger(v) || v <= 0 || v > MAX_TTL_SECONDS) {
      throw bad(`expiresInSeconds must be a positive integer of at most ${MAX_TTL_SECONDS}`);
    }
    return v;
  };

  const requireHook = () => {
    if (!hooks.sendInvitation) throw new AuthloomError("CONFIG_ERROR", "hooks.sendInvitation is not configured");
    return hooks.sendInvitation;
  };

  /** The invitation, or null when missing or in another tenant. */
  async function own(id: string): Promise<Invitation | null> {
    if (typeof id !== "string" || !id) return null;
    const inv = await adapter.getInvitation(id);
    return inv && inv.tenantId === tenantId ? inv : null;
  }
  async function requireOwn(id: string): Promise<Invitation> {
    const inv = await own(id);
    if (!inv) throw new AuthloomError("INVITATION_NOT_FOUND", "Invitation not found");
    return inv;
  }

  return {
    async create(input: InvitationCreateInput) {
      const send = requireHook();
      if (!input || typeof input !== "object") throw bad("Invitation input is required");
      const email = parseEmail(input.email);
      const roles = await validateRoleNames(internals, tenantId, input.roles ?? [], "roles");
      const ttl = ttlOf(input.expiresInSeconds);
      let invitedBy: string | null = null;
      if (input.invitedBy !== undefined && input.invitedBy !== null) {
        if (typeof input.invitedBy !== "string") throw bad("invitedBy must be a user id");
        const inviter = await adapter.getUserById(input.invitedBy);
        if (!inviter || inviter.tenantId !== tenantId) throw new AuthloomError("USER_NOT_FOUND", "User not found");
        invitedBy = inviter.id;
      }
      const t = now();
      const exists = () => new AuthloomError("INVITATION_EXISTS", "A pending invitation for this email already exists; resend or revoke it");
      for (const existing of await adapter.listInvitations(tenantId, { email })) {
        const status = invitationStatus(existing, t);
        if (status === "pending") throw exists();
        // An expired invitation is still open in storage (resend can revive it); close it so the new one may take its place.
        if (status === "expired" && !existing.acceptedAt && !existing.revokedAt) await adapter.revokeInvitation(existing.id, t);
      }
      const token = crypto.randomToken();
      // The adapter allows one open invitation per tenant and email, so of two concurrent creates only one gets here.
      let row: Invitation;
      try {
        row = await adapter.createInvitation({
        id: crypto.generateId(t.getTime()),
        tenantId,
        email,
        roles,
        invitedBy,
        tokenHash: crypto.sha256Hex(token),
        expiresAt: addSeconds(t, ttl),
        acceptedAt: null,
        acceptedUserId: null,
        revokedAt: null,
        createdAt: t,
      });
      } catch (e) {
        if (e instanceof AdapterConflictError && e.field === "email") throw exists();
        throw e;
      }
      const pub = toPublicInvitation(row, t);
      try {
        await send({ tenantId, invitation: pub, token });
      } catch (err) {
        // The token never reached anyone: don't leave a pending invitation nobody can accept (it would block a retry).
        await adapter.revokeInvitation(row.id, now());
        throw err;
      }
      await emit({ type: "invitation.created", tenantId, invitationId: row.id, email, roles: [...roles], invitedBy });
      return pub;
    },

    async list(opts) {
      if (opts?.status !== undefined && !STATUSES.includes(opts.status)) throw bad(`status must be one of ${STATUSES.join(", ")}`);
      const t = now();
      const all = (await adapter.listInvitations(tenantId)).map((i) => toPublicInvitation(i, t));
      return opts?.status ? all.filter((i) => i.status === opts.status) : all;
    },

    async revoke(id) {
      const before = await requireOwn(id);
      if (before.acceptedAt) throw bad("Invitation was already accepted");
      if (before.revokedAt) return toPublicInvitation(before, now());
      const after = await adapter.revokeInvitation(before.id, now());
      if (!after) throw new AuthloomError("INVITATION_NOT_FOUND", "Invitation not found");
      if (after.acceptedAt) throw bad("Invitation was already accepted"); // accepted while we were revoking
      await emit({ type: "invitation.revoked", tenantId, invitationId: after.id });
      return toPublicInvitation(after, now());
    },

    async resend(id, opts) {
      const send = requireHook();
      const ttl = ttlOf(opts?.expiresInSeconds);
      const before = await requireOwn(id);
      if (before.acceptedAt || before.revokedAt) throw bad("Invitation is no longer open");
      const token = crypto.randomToken();
      const t = now();
      const row = await adapter.rotateInvitation(before.id, crypto.sha256Hex(token), addSeconds(t, ttl));
      if (!row) throw bad("Invitation is no longer open");
      const pub = toPublicInvitation(row, t);
      await send({ tenantId, invitation: pub, token });
      return pub;
    },

    async accept(token, input, ctx = {}) {
      await internals.rateLimit("invitation", [ctx.ip ? `invitation:${tenantId}:ip:${ctx.ip}` : null], tenantId);
      if (typeof token !== "string" || !token) throw invalidToken();
      const hash = crypto.sha256Hex(token);
      // Look first so another tenant's token is not burned by a request that cannot use it, and so a
      // revoked or expired token fails before any password work. Every failure here is the same INVALID_TOKEN.
      const peek = await adapter.getInvitationByTokenHash(hash);
      if (!peek || peek.tenantId !== tenantId || invitationStatus(peek, now()) !== "pending") throw invalidToken();

      const { password, name } = input ?? {};
      if (password !== undefined && typeof password !== "string") throw bad("password must be a string");
      if (name !== undefined && (typeof name !== "string" || name.length > MAX_NAME_LENGTH)) throw bad("name must be a string of at most 200 characters");

      // At an SSO-enforced domain accepting joins the invitee (they proved their inbox) but cannot set a password or
      // sign in: completeSignIn then throws SSO_REQUIRED (token consumed) and the client sends them to SSO, which links
      // by verified email. A password is refused up front, before the token is consumed.
      if (password !== undefined) {
        const connectionId = await ssoConnectionRequiredFor(internals, tenantId, peek.email);
        if (connectionId) throw new AuthloomError("SSO_REQUIRED", "Single sign-on is required for this email address; accept without a password", { connectionId });
      }

      let existing = await adapter.getUserByEmail(tenantId, peek.email);
      if (existing?.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
      // A password is only for the account this accept creates: setting one on an existing account (verified or not) would
      // turn the link into a sign-in link. Checked before consuming so a weak password does not burn the single-use token.
      let passwordHash: string | undefined;
      if (password !== undefined && !existing) {
        await checkPasswordPolicy(password, config.password, { email: peek.email });
        passwordHash = await hashPassword(password);
      }

      const row = await adapter.consumeInvitation(hash, now());
      if (!row || row.tenantId !== tenantId) throw invalidToken();

      const t = now();
      let user: User | null = null;
      let created = false;
      let verifiedNow = false;
      if (!existing) {
        try {
          user = await adapter.createUser({
            id: crypto.generateId(t.getTime()),
            tenantId,
            email: row.email,
            emailVerifiedAt: t, // they just proved the inbox
            passwordHash: passwordHash ?? null,
            name: name?.trim() || null,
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
          created = true;
          await emit({ type: "user.signed_up", tenantId, userId: user.id, method: "invitation", ctx });
        } catch (e) {
          if (!(e instanceof AdapterConflictError)) throw e;
          existing = await adapter.getUserByEmail(tenantId, row.email); // registered meanwhile
          if (!existing) throw e;
        }
      }
      if (!user) {
        user = existing!;
        if (user.disabledAt) throw new AuthloomError("USER_DISABLED", "Account disabled");
        if (!user.emailVerifiedAt) {
          await scrubUnverifiedCredentials(internals, user.id);
          user = (await adapter.updateUser(user.id, { emailVerifiedAt: t, passwordHash: null, mfaEnabled: false, failedSignIns: 0, signInLockedAt: null, updatedAt: t })) ?? user;
          verifiedNow = true;
          await emit({ type: "user.email_verified", tenantId, userId: user.id });
        }
      }

      // A role deleted since the invitation went out is skipped: the result can only have fewer privileges than intended.
      for (const roleName of row.roles) {
        const role = await adapter.getRoleByName(tenantId, roleName);
        if (role) await adapter.assignRole({ userId: user.id, roleId: role.id, scope: null, createdAt: t });
      }
      // A user who just joined or just proved the address also gets the tenant's domain auto-join roles.
      if (created || verifiedNow) await applyAutoJoin(internals, tenantId, user);
      await adapter.setInvitationAcceptedUser(row.id, user.id);
      await emit({ type: "invitation.accepted", tenantId, invitationId: row.id, userId: user.id, created });

      // Only a user this accept created gets a session: a (long-lived) invitation link must not double as a sign-in link into an existing account.
      if (!created) return { signInRequired: true, mfaRequired: false, user: toPublicUser(user), created: false };
      const result = await internals.completeSignIn(tenantId, user.id, ["email"], ctx);
      return { ...result, user: toPublicUser(user), created };
    },
  };
}
