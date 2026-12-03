export interface OrgConfig {
  /** Shown on the pages. */
  name: string;
  /** This app's OIDC client in the organization's tenant of the auth server. Clients belong to one tenant, so every org has its own. */
  clientId: string;
  clientSecret: string;
}

export interface Config {
  /** Public origin of this app. */
  appUrl: string;
  port: number;
  /** The auth server's origin. Organization `acme` is the issuer `${issuer}/t/acme`. */
  issuer: string;
  /** Audience of the access tokens this app's API accepts. */
  audience: string;
  secret: string;
  /** The customer organizations this app serves, by tenant id. */
  orgs: Record<string, OrgConfig>;
  /** A sqlite file path, or "memory". */
  database: string;
  /** Cookies are Secure (and __Host- prefixed) whenever the app is served over https. */
  secureCookies: boolean;
  trustProxy: string | undefined;
}

/** The auth server's issuer for an organization (the default tenant would be the bare origin; organizations live under /t/<id>). */
export const issuerFor = (config: Pick<Config, "issuer">, org: string): string => `${config.issuer}/t/${org}`;

const ORG_ID = /^[a-z0-9][a-z0-9_-]{0,62}$/;

function required(env: NodeJS.ProcessEnv, name: string): string {
  const value = env[name];
  if (!value) throw new Error(`Missing ${name}. Run \`npm run seed\` in examples/auth-server, or copy .env.example to .env.local.`);
  return value;
}

function parseOrgs(raw: string): Record<string, OrgConfig> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    throw new Error("ORGS must be JSON: {\"acme\":{\"name\":\"Acme\",\"clientId\":\"...\",\"clientSecret\":\"...\"}}");
  }
  const orgs: Record<string, OrgConfig> = {};
  for (const [id, o] of Object.entries(parsed && typeof parsed === "object" ? parsed : {})) {
    const org = o as Partial<OrgConfig> | null;
    if (!ORG_ID.test(id) || !org || typeof org.name !== "string" || typeof org.clientId !== "string" || typeof org.clientSecret !== "string" || !org.clientId || !org.clientSecret) {
      throw new Error(`ORGS: invalid entry "${id}" (needs a tenant id and name, clientId and clientSecret)`);
    }
    orgs[id] = { name: org.name, clientId: org.clientId, clientSecret: org.clientSecret };
  }
  if (Object.keys(orgs).length === 0) throw new Error("ORGS lists no organization");
  return orgs;
}

export function loadConfig(env: NodeJS.ProcessEnv = process.env): Config {
  const appUrl = required(env, "APP_URL").replace(/\/+$/, "");
  const url = new URL(appUrl);
  if (url.pathname !== "/") throw new Error("APP_URL must be an origin without a path");
  const secret = required(env, "SESSION_SECRET");
  if (secret.length < 32) throw new Error("SESSION_SECRET must be at least 32 characters");
  const issuer = required(env, "AUTH_ISSUER").replace(/\/+$/, "");
  return {
    appUrl,
    port: Number(env.PORT ?? (url.port || 3100)),
    issuer,
    audience: required(env, "AUTH_AUDIENCE"),
    secret,
    orgs: parseOrgs(required(env, "ORGS")),
    database: env.DATABASE ?? "./data/app.db",
    secureCookies: url.protocol === "https:",
    trustProxy: env.TRUST_PROXY,
  };
}
