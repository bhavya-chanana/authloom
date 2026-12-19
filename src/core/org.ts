/**
 * B2B tenant policy shared by sign-up, magic links, OAuth, email verification and the admin APIs:
 * settings validation, the sign-up policy check, and auto-join. Everything that decides "may this
 * email join this tenant" lives here so every entry point enforces the same rule.
 */
import type { TenantSettingsPatch } from "../config.js";
import { AuthloomError } from "../errors.js";
import { defaultTenantSettings, resolveTenantSettings, SIGN_UP_POLICIES } from "../settings.js";
import type { AuthMethod, Tenant, TenantSettings, User } from "../types.js";
import type { AuthloomInternals } from "./context.js";
import { isValidEmail } from "./email.js";

/** How an account is about to be created. `invitation` is always allowed. */
export type SignUpVia = "password" | "magic-link" | "oauth" | "sso" | "invitation";

/** Mailbox providers that nobody can prove they own, so a tenant cannot claim them. */
export const PUBLIC_EMAIL_DOMAINS: ReadonlySet<string> = new Set([
  "gmail.com",
  "outlook.com",
  "hotmail.com",
  "yahoo.com",
  "icloud.com",
  "proton.me",
  "protonmail.com",
  "aol.com",
  "live.com",
  "gmx.com",
]);

const LABEL = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const MAX_ALLOWED_DOMAINS = 100;
const MAX_ROLES = 100;

/** The part after the last "@" of an already normalized email. */
export const emailDomain = (email: string): string => email.slice(email.lastIndexOf("@") + 1);

/**
 * Lowercases and validates a hostname: ASCII labels (pass IDNs as punycode), at least two labels, no
 * numeric TLD (so IP addresses fail), at most 253 characters. A single trailing dot is dropped.
 * Returns null when it is not a valid domain.
 */
export function normalizeDomain(input: unknown): string | null {
  if (typeof input !== "string") return null;
  let d = input.trim().toLowerCase();
  if (d.endsWith(".")) d = d.slice(0, -1);
  if (d.length === 0 || d.length > 253) return null;
  const labels = d.split(".");
  if (labels.length < 2) return null;
  if (!labels.every((l) => LABEL.test(l))) return null;
  if (/^[0-9]+$/.test(labels[labels.length - 1]!)) return null;
  return d;
}

/** The tenant's settings, complete with defaults. A missing tenant reads as the defaults. */
export async function loadSettings(internals: AuthloomInternals, tenantId: string): Promise<TenantSettings> {
  const tenant = await internals.adapter.getTenant(tenantId);
  return tenant ? resolveTenantSettings(tenant.settings) : defaultTenantSettings();
}

async function signUpAllowed(
  internals: AuthloomInternals,
  tenantId: string,
  email: string,
  via: SignUpVia,
  opts: { emailVerified?: boolean } = {},
): Promise<boolean> {
  if (via === "invitation") return true;
  const s = await loadSettings(internals, tenantId);
  if (s.signUpPolicy === "open") return true;
  if (s.signUpPolicy === "invite-only") return false;
  // "domain". An OAuth or SSO profile whose email the provider did not verify proves nothing about the domain.
  if ((via === "oauth" || via === "sso") && opts.emailVerified !== true) return false;
  const domain = emailDomain(email);
  if (s.allowedDomains.includes(domain)) return true;
  const verified = await internals.adapter.getVerifiedTenantDomain(domain);
  return verified?.tenantId === tenantId;
}

/** True when a sign-in needs a verified email: the app asks for it, or the tenant admits people by email domain. */
export async function verificationRequired(internals: AuthloomInternals, tenantId: string): Promise<boolean> {
  return !!internals.config.emailVerification?.requireVerifiedEmail || (await loadSettings(internals, tenantId)).signUpPolicy === "domain";
}

/** Non-throwing form of assertSignUpAllowed, for flows that must stay silent (magic-link request). */
export const isSignUpAllowed = signUpAllowed;

/**
 * Throws SIGNUP_NOT_ALLOWED (403) when the tenant's policy forbids creating an account for `email`.
 * Only account creation is gated: existing users keep signing in. `email` must be normalized.
 * `emailVerified` matters for `oauth` and `sso` under the `domain` policy: it must be true.
 */
export async function assertSignUpAllowed(
  internals: AuthloomInternals,
  tenantId: string,
  email: string,
  via: SignUpVia,
  opts: { emailVerified?: boolean } = {},
): Promise<void> {
  if (!(await signUpAllowed(internals, tenantId, email, via, opts))) {
    throw new AuthloomError("SIGNUP_NOT_ALLOWED", "Sign-up is not allowed for this email address");
  }
}

/**
 * The single gate for every path that mints or honours a user credential: `amr` containing `sso` always passes.
 * When the tenant enforces SSO for this email, the id of the connection to send the user to; otherwise null.
 * Enforcement needs all three: `enforceSso` on, the email's domain verified for this tenant, and at least one enabled
 * connection (so a tenant can never lock itself out by switching it on before it has an identity provider).
 * `email` must be normalized; anything that is not a valid email is never enforced.
 */
export async function ssoConnectionRequiredFor(
  internals: AuthloomInternals,
  tenantId: string,
  email: string,
  amr: readonly AuthMethod[] = [],
): Promise<string | null> {
  if (amr.includes("sso")) return null; // signed in through the tenant's SSO: always allowed
  if (typeof email !== "string" || !isValidEmail(email)) return null;
  const settings = await loadSettings(internals, tenantId);
  if (!settings.enforceSso) return null;
  const claim = await internals.adapter.getVerifiedTenantDomain(emailDomain(email));
  if (!claim || claim.tenantId !== tenantId) return null;
  const connection = (await internals.adapter.listSsoConnections(tenantId)).find((c) => c.enabled);
  return connection?.id ?? null;
}

/** Throws SSO_REQUIRED (403, with `details.connectionId`) when the tenant enforces SSO for `email`. */
export async function assertSsoNotRequired(
  internals: AuthloomInternals,
  tenantId: string,
  email: string,
  amr: readonly AuthMethod[] = [],
): Promise<void> {
  const connectionId = await ssoConnectionRequiredFor(internals, tenantId, email, amr);
  if (connectionId) throw new AuthloomError("SSO_REQUIRED", "Single sign-on is required for this email address", { connectionId });
}

/**
 * Gives the user the tenant's auto-join roles when auto-join is on, their email is verified and its
 * domain is verified to this tenant. Idempotent, so every place an email becomes verified (or a user
 * is created already verified) can call it. Roles that no longer exist are skipped.
 */
export async function applyAutoJoin(internals: AuthloomInternals, tenantId: string, user: User): Promise<void> {
  if (user.tenantId !== tenantId || !user.emailVerifiedAt || user.disabledAt) return;
  const { adapter } = internals;
  const s = await loadSettings(internals, tenantId);
  if (!s.autoJoin.enabled || s.autoJoin.roles.length === 0) return;
  const claim = await adapter.getVerifiedTenantDomain(emailDomain(user.email));
  if (!claim || claim.tenantId !== tenantId) return;
  for (const name of s.autoJoin.roles) {
    const role = await adapter.getRoleByName(tenantId, name);
    if (role) await adapter.assignRole({ userId: user.id, roleId: role.id, scope: null, createdAt: internals.now() });
  }
}

const bad = (message: string): AuthloomError => new AuthloomError("INVALID_REQUEST", message);

/** Validates a role-name list: non-empty strings, deduplicated, every one must exist in the tenant (ROLE_NOT_FOUND). */
export async function validateRoleNames(internals: AuthloomInternals, tenantId: string, roles: unknown, field: string): Promise<string[]> {
  if (!Array.isArray(roles)) throw bad(`${field} must be an array of role names`);
  if (roles.length > MAX_ROLES) throw bad(`${field} may list at most ${MAX_ROLES} roles`);
  const names: string[] = [];
  for (const r of roles) {
    if (typeof r !== "string" || r.length === 0) throw bad(`${field} must be an array of role names`);
    if (!names.includes(r)) names.push(r);
  }
  for (const name of names) {
    if (!(await internals.adapter.getRoleByName(tenantId, name))) throw new AuthloomError("ROLE_NOT_FOUND", `Role not found: ${name}`);
  }
  return names;
}

const SETTINGS_KEYS = new Set(["signUpPolicy", "allowedDomains", "enforceSso", "autoJoin"]);
const AUTO_JOIN_KEYS = new Set(["enabled", "roles"]);

/** Applies a partial update to the tenant's settings and validates the result. Throws INVALID_REQUEST / ROLE_NOT_FOUND. */
export async function mergeSettings(internals: AuthloomInternals, tenant: Tenant, patch: TenantSettingsPatch): Promise<TenantSettings> {
  if (!patch || typeof patch !== "object" || Array.isArray(patch)) throw bad("Settings must be an object");
  for (const k of Object.keys(patch)) if (!SETTINGS_KEYS.has(k)) throw bad(`Unknown setting: ${k}`);
  const next = resolveTenantSettings(tenant.settings);

  if (patch.signUpPolicy !== undefined) {
    if (!SIGN_UP_POLICIES.includes(patch.signUpPolicy)) throw bad(`signUpPolicy must be one of ${SIGN_UP_POLICIES.join(", ")}`);
    next.signUpPolicy = patch.signUpPolicy;
  }
  if (patch.allowedDomains !== undefined) {
    if (!Array.isArray(patch.allowedDomains) || patch.allowedDomains.length > MAX_ALLOWED_DOMAINS) {
      throw bad(`allowedDomains must be an array of at most ${MAX_ALLOWED_DOMAINS} domains`);
    }
    const domains: string[] = [];
    for (const raw of patch.allowedDomains) {
      const d = normalizeDomain(raw);
      if (!d) throw bad(`Invalid domain in allowedDomains: ${typeof raw === "string" ? raw.slice(0, 100) : typeof raw}`);
      if (!domains.includes(d)) domains.push(d);
    }
    next.allowedDomains = domains;
  }
  if (patch.enforceSso !== undefined) {
    if (typeof patch.enforceSso !== "boolean") throw bad("enforceSso must be a boolean");
    // Enforced (see ssoConnectionRequiredFor) while the tenant has an enabled SSO connection; until then it is only recorded.
    next.enforceSso = patch.enforceSso;
  }
  if (patch.autoJoin !== undefined) {
    const aj = patch.autoJoin as unknown;
    if (!aj || typeof aj !== "object" || Array.isArray(aj)) throw bad("autoJoin must be an object");
    for (const k of Object.keys(aj)) if (!AUTO_JOIN_KEYS.has(k)) throw bad(`Unknown autoJoin setting: ${k}`);
    const { enabled, roles } = aj as { enabled?: unknown; roles?: unknown };
    if (enabled !== undefined) {
      if (typeof enabled !== "boolean") throw bad("autoJoin.enabled must be a boolean");
      next.autoJoin.enabled = enabled;
    }
    if (roles !== undefined) next.autoJoin.roles = await validateRoleNames(internals, tenant.id, roles, "autoJoin.roles");
  }
  return next;
}

/**
 * Someone may have registered this address with a password before its owner proved control of it.
 * When the owner proves it (an invitation or a magic link), the unverified registrant loses the
 * MFA factors, recovery codes, passkeys and every existing session, as with OAuth account linking.
 * The caller clears the password hash and sets emailVerifiedAt in the same update.
 */
export async function scrubUnverifiedCredentials(internals: AuthloomInternals, userId: string): Promise<void> {
  const { adapter } = internals;
  const at = internals.now();
  // The password goes first so it cannot mint a new session while the rest is cleared; password sign-in also re-checks
  // the stored hash after it creates a session (see signIn), so one already in flight is undone.
  await adapter.updateUser(userId, { passwordHash: null, mfaEnabled: false, updatedAt: at });
  for (const f of await adapter.listMfaFactors(userId)) await adapter.deleteMfaFactor(f.id);
  await adapter.replaceRecoveryCodes(userId, []);
  for (const k of await adapter.listPasskeysByUser(userId)) await adapter.deletePasskey(k.id);
  // A linked OAuth identity registered before the address was verified could sign the registrant straight back in.
  for (const a of await adapter.listAccountsByUser(userId)) await adapter.deleteAccount(a.id);
  // Codes and user-bound API keys minted while the address was unproven would keep working otherwise.
  await adapter.invalidateAuthorizationCodesByUser(userId, at);
  const user = await adapter.getUserById(userId);
  if (user) {
    for (const k of await adapter.listApiKeys(user.tenantId, { userId })) {
      if (!k.revokedAt) await adapter.revokeApiKey(k.id, at);
    }
  }
  // Sessions and refresh tokens last, after every way of getting a new one is gone.
  await adapter.deleteSessionsByUser(userId);
  await adapter.revokeRefreshTokensByUser(userId, internals.now());
}
