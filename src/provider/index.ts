import type { Keyward } from "../config.js";
import { getInternals } from "../core/context.js";
import { KeywardError } from "../errors.js";
import { createProviderTenant } from "./tenant.js";
import type { Provider, ProviderOptions, ProviderTenant } from "./types.js";

export type * from "./types.js";

/**
 * Turns a Keyward instance into an OAuth 2.1 / OpenID Connect provider.
 * Requires `jwt` with an asymmetric algorithm and `secret` (used to sign the re-authentication marker).
 */
export function createProvider(auth: Keyward, options: ProviderOptions): Provider {
  const internals = getInternals(auth);
  const jwt = internals.config.jwt;
  if (!jwt) throw new KeywardError("CONFIG_ERROR", "The OIDC provider requires the `jwt` config option");
  if (jwt.alg === "HS256") throw new KeywardError("CONFIG_ERROR", "The OIDC provider requires an asymmetric jwt.alg (ES256, EdDSA or RS256)");
  if (!internals.config.secret || internals.config.secret.length < 32) {
    throw new KeywardError("CONFIG_ERROR", "The OIDC provider requires config.secret (>= 32 characters)");
  }
  if (typeof options?.loginUrl !== "function" || typeof options?.consentUrl !== "function") {
    throw new KeywardError("CONFIG_ERROR", "ProviderOptions.loginUrl and consentUrl are required");
  }
  const cache = new Map<string, ProviderTenant>();
  const tenant = (id: string): ProviderTenant => {
    let t = cache.get(id);
    if (!t) {
      t = createProviderTenant(auth, options, id);
      cache.set(id, t);
    }
    return t;
  };
  return { ...tenant(internals.defaultTenantId), tenant };
}
