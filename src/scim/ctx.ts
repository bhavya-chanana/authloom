import type { DatabaseAdapter } from "../adapter.js";
import type { AuthloomTenant } from "../config.js";
import type { AuthloomInternals } from "../core/context.js";

/** Everything a resource handler needs for one authenticated request. Tenant and actor come from the verified API key, never the body. */
export interface ScimCtx {
  tenantId: string;
  tenant: AuthloomTenant;
  internals: AuthloomInternals;
  adapter: DatabaseAdapter;
  /** `${origin}${basePath}/t/${tenantId}/scim/v2`, no trailing slash. */
  base: string;
  /** Public part of the API key that authenticated the request. Safe to log. */
  apiKeyPublicId: string;
  exposeRole: (roleName: string) => boolean;
}

export interface ScimReply {
  status: number;
  body?: unknown;
  headers?: Record<string, string>;
}
