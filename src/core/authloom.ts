import type { Authloom, AuthloomConfig, AuthloomTenant } from "../config.js";
import { createApiKeys } from "./api-keys.js";
import { createAuth } from "./auth.js";
import { createDiscover, createDomains } from "./domains.js";
import { createInvitations } from "./invitations.js";
import { attachInternals, createInternals, type AuthloomInternals } from "./context.js";
import { createMagicLinks } from "./magic-links.js";
import { createBindTotpSecrets, createMfa } from "./mfa.js";
import { createPasskeys } from "./passkeys.js";
import { createRbac } from "./rbac.js";
import { createSso } from "./sso.js";
import { createTenants } from "./tenants.js";

export { toPublicUser } from "./context.js";

/** Wraps every function (and those of nested service objects) so it first verifies the tenant exists. */
function guarded<T extends object>(obj: T, ensure: () => Promise<void>): T {
  const out: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(obj)) {
    if (typeof v === "function") {
      out[k] = async (...args: unknown[]) => {
        await ensure();
        return (v as (...a: unknown[]) => unknown)(...args);
      };
    } else if (v && typeof v === "object") {
      out[k] = guarded(v, ensure);
    } else {
      out[k] = v;
    }
  }
  return out as T;
}

function buildTenant(internals: AuthloomInternals, tenantId: string): AuthloomTenant {
  const ensure = () => internals.ensureTenant(tenantId);
  const api = {
    ...guarded(createAuth(internals, tenantId), ensure),
    tenantId,
    issuer: internals.issuerFor(tenantId),
    rbac: guarded(createRbac(internals, tenantId), ensure),
    mfa: guarded(createMfa(internals, tenantId), ensure),
    magicLinks: guarded(createMagicLinks(internals, tenantId), ensure),
    passkeys: guarded(createPasskeys(internals, tenantId), ensure),
    apiKeys: guarded(createApiKeys(internals, tenantId), ensure),
    invitations: guarded(createInvitations(internals, tenantId), ensure),
    domains: guarded(createDomains(internals, tenantId), ensure),
    sso: attachInternals(guarded(createSso(internals, tenantId), ensure), internals), // see createCore
  } satisfies AuthloomTenant;
  return attachInternals(api, internals);
}

export function createAuthloom(config: AuthloomConfig): Authloom {
  const internals = createInternals(config);
  const cache = new Map<string, AuthloomTenant>();
  const tenant = (id: string): AuthloomTenant => {
    let t = cache.get(id);
    if (!t) {
      t = buildTenant(internals, id);
      cache.set(id, t);
    }
    return t;
  };
  const root: Authloom = {
    ...tenant(internals.defaultTenantId),
    adapter: internals.adapter,
    tenant,
    tenants: createTenants(internals),
    discover: createDiscover(internals),
    bindTotpSecrets: createBindTotpSecrets(internals),
    async getJwks() {
      return (await internals.jwtService()).getJwks();
    },
  };
  return attachInternals(root, internals);
}
