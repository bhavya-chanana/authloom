import type { SignUpPolicy, TenantSettings } from "./types.js";

export const SIGN_UP_POLICIES: readonly SignUpPolicy[] = ["open", "invite-only", "domain"];

/** Settings of a tenant that never configured any: behaves exactly like a tenant before settings existed. */
export const defaultTenantSettings = (): TenantSettings => ({
  signUpPolicy: "open",
  allowedDomains: [],
  enforceSso: false,
  autoJoin: { enabled: false, roles: [] },
});

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/**
 * Turns whatever an adapter stored (nothing, an older shape, partial JSON) into complete settings.
 * Never throws: unknown or malformed values fall back to the defaults.
 */
export function resolveTenantSettings(raw: unknown): TenantSettings {
  const d = defaultTenantSettings();
  if (!raw || typeof raw !== "object") return d;
  const r = raw as Record<string, unknown>;
  const aj = r.autoJoin && typeof r.autoJoin === "object" ? (r.autoJoin as Record<string, unknown>) : {};
  return {
    signUpPolicy: SIGN_UP_POLICIES.includes(r.signUpPolicy as SignUpPolicy) ? (r.signUpPolicy as SignUpPolicy) : d.signUpPolicy,
    allowedDomains: strings(r.allowedDomains),
    enforceSso: r.enforceSso === true,
    autoJoin: { enabled: aj.enabled === true, roles: strings(aj.roles) },
  };
}
