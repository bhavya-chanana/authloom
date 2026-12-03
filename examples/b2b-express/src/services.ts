import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createAuthloom } from "authloom";
import type { DatabaseAdapter } from "authloom";
import { memoryAdapter } from "authloom/adapters/memory";
import { sqliteAdapter } from "authloom/adapters/sqlite";
import { createOAuth, oidc } from "authloom/oauth";
import type { OAuth } from "authloom/oauth";
import { createResourceServer } from "authloom/resource";
import type { ResourceServer } from "authloom/resource";
import { issuerFor, type Config } from "./config.js";
import { createProjects } from "./projects.js";

/** The provider id of the auth server inside each organization's OAuth client. */
export const PROVIDER_ID = "idp";

/** What this app asks for on top of openid, profile and email. The auth server grants them to this client only. */
export const APP_SCOPES = ["projects:read", "projects:write"];

export async function createServices(config: Config) {
  // One database: the app's projects, and authloom's tables for the local copy of each member.
  let db: DatabaseSync;
  let adapter: DatabaseAdapter;
  if (config.database === "memory") {
    db = new DatabaseSync(":memory:");
    adapter = memoryAdapter();
  } else {
    mkdirSync(dirname(config.database), { recursive: true });
    db = new DatabaseSync(config.database);
    adapter = sqliteAdapter({ database: db });
  }
  await adapter.migrate?.();

  // A local authloom instance. Each organization is a tenant in it, so the local users, sessions and linked identities of
  // one customer can never be mixed up with another's, even when the same email shows up in both.
  const auth = createAuthloom({ adapter, secret: config.secret });
  for (const [id, org] of Object.entries(config.orgs)) {
    if (!(await auth.tenants.get(id))) await auth.tenants.create({ id, name: org.name });
  }

  // Signing in: authloom's OIDC client against the organization's own issuer (discovery, PKCE, state, nonce, ID token
  // checks). storeTokens keeps the access token, encrypted, so server code can call the API for the signed-in member.
  const insecure = config.issuer.startsWith("http://"); // local development only
  const oauthCache = new Map<string, OAuth>();
  const oauthFor = (org: string): OAuth => {
    let o = oauthCache.get(org);
    const cfg = config.orgs[org];
    if (!o && cfg) {
      o = createOAuth(auth.tenant(org), {
        providers: [
          oidc({
            id: PROVIDER_ID,
            name: cfg.name,
            issuer: issuerFor(config, org),
            clientId: cfg.clientId,
            clientSecret: cfg.clientSecret,
            redirectUri: `${config.appUrl}/t/${org}/auth/callback`,
            scopes: APP_SCOPES,
          }),
        ],
        storeTokens: true,
        allowInsecureRequests: insecure,
      });
      oauthCache.set(org, o);
    }
    if (!o) throw new Error(`Unknown organization: ${org}`);
    return o;
  };

  // Verifying access tokens for the API: signature from the auth server's JWKS, issuer, audience, expiry. Every organization
  // is its own issuer, so `any` accepts the organizations this app serves (the tenant is then the token's `tid`), and
  // `only(org)` accepts one organization's tokens and nobody else's. They all share the auth server's signing key.
  const jwksUri = `${config.issuer}/.well-known/jwks.json`;
  const orgs = Object.keys(config.orgs);
  const any = createResourceServer({ issuer: orgs.map((o) => issuerFor(config, o)), audience: config.audience, jwksUri });
  const onlyCache = new Map<string, ResourceServer>();
  const only = (org: string): ResourceServer => {
    let rs = onlyCache.get(org);
    if (!rs) {
      rs = createResourceServer({ issuer: issuerFor(config, org), audience: config.audience, jwksUri });
      onlyCache.set(org, rs);
    }
    return rs;
  };

  return { auth, oauthFor, resources: { any, only }, projects: createProjects(db) };
}

export type Services = Awaited<ReturnType<typeof createServices>>;
