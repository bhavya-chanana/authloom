import type { Keyward, KeywardConfig, KeywardTenant } from "../config.js";
import { createAuth } from "./auth.js";
import { attachInternals, createInternals, type KeywardInternals } from "./context.js";
import { createMagicLinks } from "./magic-links.js";
import { createMfa } from "./mfa.js";
import { createPasskeys } from "./passkeys.js";
import { createRbac } from "./rbac.js";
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

function buildTenant(internals: KeywardInternals, tenantId: string): KeywardTenant {
  const ensure = () => internals.ensureTenant(tenantId);
  const api = {
    ...guarded(createAuth(internals, tenantId), ensure),
    tenantId,
    issuer: internals.issuerFor(tenantId),
    rbac: guarded(createRbac(internals, tenantId), ensure),
    mfa: guarded(createMfa(internals, tenantId), ensure),
    magicLinks: guarded(createMagicLinks(internals, tenantId), ensure),
    passkeys: guarded(createPasskeys(internals, tenantId), ensure),
  } satisfies KeywardTenant;
  return attachInternals(api, internals);
}

export function createKeyward(config: KeywardConfig): Keyward {
  const internals = createInternals(config);
  const cache = new Map<string, KeywardTenant>();
  const tenant = (id: string): KeywardTenant => {
    let t = cache.get(id);
    if (!t) {
      t = buildTenant(internals, id);
      cache.set(id, t);
    }
    return t;
  };
  const root: Keyward = {
    ...tenant(internals.defaultTenantId),
    adapter: internals.adapter,
    tenant,
    tenants: createTenants(internals),
    async getJwks() {
      return (await internals.jwtService()).getJwks();
    },
  };
  return attachInternals(root, internals);
}
