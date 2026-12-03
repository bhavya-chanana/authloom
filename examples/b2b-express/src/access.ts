import type { VerifiedToken } from "authloom/resource";
import { issuerFor, type Config } from "./config.js";

/** An authorization failure, in the shape of an OAuth error response. */
export class AccessError extends Error {
  constructor(
    readonly status: 401 | 403 | 502,
    readonly code: "invalid_token" | "insufficient_role" | "userinfo_unavailable",
    readonly description: string,
  ) {
    super(description);
  }
  get body() {
    return { error: this.code, error_description: this.description };
  }
}

export interface Member {
  sub: string;
  /** The organization (the auth server's tenant) the token was issued in. Every query is scoped to it. */
  tenant: string;
  email: string | null;
  name: string | null;
  roles: string[];
}

const strings = (v: unknown): string[] => (Array.isArray(v) ? v.filter((x): x is string => typeof x === "string") : []);

/**
 * Who is behind a verified access token, right now. The token proves the auth server issued it for this API and says which
 * organization it belongs to (`tid`); it does not say what the user may do, and it stays valid for its whole lifetime even
 * if the user is deactivated in the meantime. So the app asks the auth server's userinfo endpoint, with the same token, for
 * the roles: it answers 401 once the user is gone or deactivated, and the call fails closed when the auth server is unreachable.
 */
export async function loadMember(config: Config, token: VerifiedToken, accessToken: string): Promise<Member> {
  const tenant = token.tid;
  // The issuer and the tenant claim are both the auth server's own statement: they must agree, and name an organization we serve.
  if (!tenant || !Object.hasOwn(config.orgs, tenant) || token.claims.iss !== issuerFor(config, tenant)) {
    throw new AccessError(401, "invalid_token", "The access token is not for an organization of this app");
  }
  let res: Response;
  try {
    res = await fetch(`${issuerFor(config, tenant)}/oauth2/userinfo`, { headers: { authorization: `Bearer ${accessToken}` }, signal: AbortSignal.timeout(5_000) });
  } catch {
    throw new AccessError(502, "userinfo_unavailable", "The sign-in service could not be reached");
  }
  if (res.status === 401) throw new AccessError(401, "invalid_token", "The access token is no longer accepted (the account may have been deactivated)");
  if (res.status === 403) throw new AccessError(403, "insufficient_role", "The access token needs the openid scope");
  if (!res.ok) throw new AccessError(502, "userinfo_unavailable", "The sign-in service could not be reached");
  const info = (await res.json().catch(() => null)) as Record<string, unknown> | null;
  if (!info || info.sub !== token.sub) throw new AccessError(401, "invalid_token", "The access token does not match its user");
  // Membership is proven, not assumed: a valid token only says someone signed in. At a domain sign-up policy anyone can
  // create an account at the domain and sign in before confirming the address; roles are granted only after confirmation
  // (auto-join), by an accepted invitation, or by SCIM. So organization data needs a confirmed email AND a role.
  const roles = strings(info.roles);
  if (info.email_verified !== true) throw new AccessError(403, "insufficient_role", "Confirm your email address to join the organization");
  if (!roles.includes("member") && !roles.includes("admin")) throw new AccessError(403, "insufficient_role", "You are not a member of this organization");
  return {
    sub: token.sub,
    tenant,
    email: typeof info.email === "string" ? info.email : null,
    name: typeof info.name === "string" ? info.name : null,
    roles,
  };
}

export const isAdmin = (m: Member): boolean => m.roles.includes("admin");

export function requireAdmin(m: Member): void {
  if (!isAdmin(m)) throw new AccessError(403, "insufficient_role", "The admin role is required");
}
