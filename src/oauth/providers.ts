import { AuthloomError } from "../errors.js";
import type { OAuthProfile, OAuthProvider, OAuthProviderConfig, OAuthTokens } from "./types.js";

export const MICROSOFT_LOGIN_HOST = "https://login.microsoftonline.com";
const MULTI_TENANTS = ["common", "organizations", "consumers"];
const GUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;

export function google(config: OAuthProviderConfig): OAuthProvider {
  return {
    id: "google",
    name: "Google",
    type: "oidc",
    config,
    issuer: "https://accounts.google.com",
    defaultScopes: ["openid", "email", "profile"],
  };
}

/**
 * Microsoft Entra ID.
 *
 * `tenant` must be "common" (default), "organizations", "consumers" or a tenant GUID. Domain names
 * are rejected because discovery for them reports the GUID issuer, which would never match.
 *
 * Multi-tenant endpoints ("common", "organizations", "consumers"): discovery reports the literal issuer
 * `https://login.microsoftonline.com/{tenantid}/v2.0` and every ID token carries its own tenant issuer.
 * Issuer validation is NOT skipped. createOAuth reads the (still unverified) `tid` claim, requires it to be
 * a GUID, derives the expected issuer `https://login.microsoftonline.com/<tid>/v2.0`, and then requires the
 * signed `iss` claim to equal it (oauth4webapi claim check plus a jose signature check against the JWKS).
 * Any tenant can therefore sign in; if you only want one organization, pass its GUID as `tenant` or
 * check the `tid` claim in `profile.raw`. A specific tenant GUID is recommended for internal apps.
 *
 * Emails are only treated as verified when the `xms_edov` claim (or `email_verified`) is true, because
 * Entra's `email` claim can be set freely by tenant admins.
 */
export function microsoft(config: OAuthProviderConfig & { tenant?: string }): OAuthProvider {
  const { tenant = "common", ...rest } = config;
  if (!MULTI_TENANTS.includes(tenant) && !GUID.test(tenant)) {
    throw new AuthloomError("CONFIG_ERROR", 'microsoft(): tenant must be "common", "organizations", "consumers" or a tenant GUID');
  }
  return {
    id: "microsoft",
    name: "Microsoft",
    type: "oidc",
    config: rest,
    issuer: `${MICROSOFT_LOGIN_HOST}/${tenant}/v2.0`,
    defaultScopes: ["openid", "email", "profile"],
  };
}

/** True for the Entra issuers whose tokens carry a per-tenant issuer. */
export function isMultiTenantMicrosoftIssuer(issuer: string | undefined): boolean {
  return !!issuer && MULTI_TENANTS.some((t) => issuer === `${MICROSOFT_LOGIN_HOST}/${t}/v2.0`);
}

export function oidc(config: OAuthProviderConfig & { id: string; name?: string; issuer: string }): OAuthProvider {
  const { id, name, issuer, ...rest } = config;
  return { id, name: name ?? id, type: "oidc", config: rest, issuer, defaultScopes: ["openid", "email", "profile"] };
}

interface GitHubUser {
  id: number;
  login?: string;
  name?: string | null;
  email?: string | null;
  avatar_url?: string | null;
}
interface GitHubEmail {
  email: string;
  primary: boolean;
  verified: boolean;
}

const GITHUB_HEADERS = { Accept: "application/vnd.github+json", "User-Agent": "authloom" };

export function github(config: OAuthProviderConfig): OAuthProvider {
  return {
    id: "github",
    name: "GitHub",
    type: "oauth2",
    config,
    authorizationEndpoint: "https://github.com/login/oauth/authorize",
    tokenEndpoint: "https://github.com/login/oauth/access_token",
    defaultScopes: ["read:user", "user:email"],
    async getProfile(tokens: OAuthTokens, ctx: { fetch: typeof fetch }): Promise<OAuthProfile> {
      const headers = { ...GITHUB_HEADERS, Authorization: `Bearer ${tokens.accessToken}` };
      const get = async (url: string): Promise<unknown> => {
        const res = await ctx.fetch(url, { headers });
        if (!res.ok) throw new AuthloomError("OAUTH_ERROR", `GitHub API request failed (${res.status})`);
        return res.json();
      };
      const user = (await get("https://api.github.com/user")) as GitHubUser;
      if (user?.id === undefined || user.id === null) throw new AuthloomError("OAUTH_ERROR", "GitHub profile has no id");
      let email: string | null = null;
      let emailVerified = false;
      try {
        const emails = (await get("https://api.github.com/user/emails")) as GitHubEmail[];
        // Only the primary email, and only when GitHub says it is verified, is trusted.
        const primary = Array.isArray(emails) ? emails.find((e) => e.primary && e.verified) : undefined;
        if (primary) {
          email = primary.email;
          emailVerified = true;
        }
      } catch {
        // Missing user:email scope: fall through to the public profile email (never verified).
      }
      if (!email && typeof user.email === "string" && user.email) email = user.email;
      return {
        id: String(user.id),
        email,
        emailVerified,
        name: user.name ?? user.login ?? null,
        image: user.avatar_url ?? null,
        raw: { ...user } as Record<string, unknown>,
      };
    },
  };
}
