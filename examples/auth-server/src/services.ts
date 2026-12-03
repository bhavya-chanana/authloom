import { mkdirSync } from "node:fs";
import { dirname } from "node:path";
import { DatabaseSync } from "node:sqlite";
import { createAuthloom } from "authloom";
import type { DatabaseAdapter } from "authloom";
import { memoryAdapter } from "authloom/adapters/memory";
import { sqliteAdapter } from "authloom/adapters/sqlite";
import { createProvider } from "authloom/provider";
import { EXTRA_SCOPES, type Config } from "./config.js";

/** The authloom instance and the OIDC provider on top of it. Shared by the server and the seed script. */
export async function createServices(config: Config) {
  let adapter: DatabaseAdapter;
  if (config.database === "memory") {
    adapter = memoryAdapter();
  } else {
    mkdirSync(dirname(config.database), { recursive: true });
    adapter = sqliteAdapter({ database: new DatabaseSync(config.database) });
  }
  await adapter.migrate?.();

  const auth = createAuthloom({
    adapter,
    secret: config.secret,
    jwt: { issuer: config.issuer, audience: config.audience, privateKeyPem: config.privateKeyPem },
  });

  const provider = createProvider(auth, {
    extraScopes: EXTRA_SCOPES,
    // authorize() sends the browser here when nobody is signed in (or the client asked for a fresh login).
    // After sign-in, our page sends it back to `returnTo` and the flow resumes.
    loginUrl: ({ returnTo, loginHint }) => {
      const q = new URLSearchParams({ returnTo });
      if (loginHint) q.set("login_hint", loginHint);
      return `/sign-in?${q}`;
    },
    // ...and here when the user has not yet approved the scopes a third-party client asked for.
    consentUrl: ({ consentToken }) => `/consent?${new URLSearchParams({ token: consentToken })}`,
  });

  return { auth, provider };
}

export type Services = Awaited<ReturnType<typeof createServices>>;
