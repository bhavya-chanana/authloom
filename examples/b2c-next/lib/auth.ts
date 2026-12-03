import "server-only";
import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { cookies } from "next/headers";
import { createAuthloom } from "authloom";
import type { DatabaseAdapter } from "authloom";
import { memoryAdapter } from "authloom/adapters/memory";
import { sqliteAdapter } from "authloom/adapters/sqlite";
import { authloomNext } from "authloom/next";
import { createOAuth, oidc } from "authloom/oauth";
import { createResourceServer } from "authloom/resource";

/** The provider id. It appears in the login URL (/api/auth/oauth/shop) and in the registered redirect URI. */
export const PROVIDER_ID = "shop";

function env(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing ${name}. Run \`npm run seed\` in examples/auth-server, or copy .env.example to .env.local.`);
  return value;
}

function create() {
  const appUrl = env("APP_URL").replace(/\/+$/, "");
  const issuer = env("AUTH_ISSUER").replace(/\/+$/, "");
  const secret = env("SESSION_SECRET");
  const secure = appUrl.startsWith("https:");

  // The app's own small user store: one row per signed-in user, plus the identity link to the auth server.
  const database = process.env.DATABASE ?? "./data/app.db";
  let adapter: DatabaseAdapter;
  if (database === "memory") {
    adapter = memoryAdapter();
  } else {
    mkdirSync(dirname(database), { recursive: true });
    adapter = sqliteAdapter({ database: new DatabaseSync(database) });
  }
  const ready = Promise.resolve(adapter.migrate?.());

  const auth = createAuthloom({ adapter, secret });

  // The auth server as an OpenID Connect provider. authloom does discovery, PKCE, state and nonce, and checks the
  // ID token. storeTokens keeps the access token (encrypted at rest) so server code can call APIs for the user.
  const oauth = createOAuth(auth, {
    providers: [
      oidc({
        id: PROVIDER_ID,
        name: "Acme Accounts",
        issuer,
        clientId: env("AUTH_CLIENT_ID"),
        clientSecret: env("AUTH_CLIENT_SECRET"),
        redirectUri: `${appUrl}/api/auth/oauth/${PROVIDER_ID}/callback`,
        scopes: ["orders:read"],
      }),
    ],
    storeTokens: true,
    allowInsecureRequests: issuer.startsWith("http://"), // local development only
  });

  const authHttp = authloomNext(auth, {
    secret,
    oauth,
    // Cookies ignore ports, so on localhost every app shares them: use a name the auth server does not.
    cookie: { name: `${secure ? "__Host-" : ""}shop.session`, secure },
    oauthRedirect: { success: "/profile", failure: "/?error=login" },
  });

  // Verifies access tokens for our API (/api/orders): signature from the auth server's JWKS, issuer, audience, expiry.
  const resources = createResourceServer({ issuer, audience: env("AUTH_AUDIENCE"), jwksUri: `${issuer}/.well-known/jwks.json` });

  return { appUrl, issuer, clientId: env("AUTH_CLIENT_ID"), auth, oauth, authHttp, resources, ready };
}

type App = ReturnType<typeof create>;
const g = globalThis as unknown as { __b2cApp?: App };

/** Built on first use (not at import time, so `next build` needs no env) and kept across dev reloads. */
export async function getApp(): Promise<App> {
  g.__b2cApp ??= create();
  await g.__b2cApp.ready;
  return g.__b2cApp;
}

/** The signed-in user of the current request, or null. */
export async function getUser() {
  const { authHttp } = await getApp();
  const session = await authHttp.getSession({ cookies: (await cookies()).toString() });
  return session?.user ?? null;
}

/** The user's access token for the auth server's APIs, or null when it has expired (sign in again). */
export async function getAccessToken(userId: string): Promise<string | null> {
  const { oauth } = await getApp();
  const tokens = await oauth.getAccountTokens(userId, PROVIDER_ID);
  if (!tokens || (tokens.expiresAt && tokens.expiresAt.getTime() <= Date.now())) return null;
  return tokens.accessToken;
}
