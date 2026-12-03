/**
 * Registers the sample apps as OIDC clients, creates a demo user, and writes each app's client id and secret
 * to its own .env.local. Safe to re-run: existing clients are updated and get a new secret.
 *
 *   npm run seed
 *
 * Env: the same DATABASE / ISSUER / AUDIENCE as the server, plus B2C_URL (default http://localhost:3000),
 * ENV_FILE (default ../b2c-next/.env.local), DEMO_EMAIL and DEMO_PASSWORD.
 */
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { isAuthloomError } from "authloom";
import { loadConfig } from "./config.js";
import { createServices } from "./services.js";

const config = loadConfig();
if (config.database === "memory") throw new Error("Seeding needs a database file: an in-memory database is gone when this script exits.");
const { auth, provider } = await createServices(config);

/** Writes KEY=value lines. Other keys already in the file are kept, and so are `keep` keys that have a value. */
function writeEnvFile(path: string, values: Record<string, string>, keep: string[] = []): void {
  const existing = new Map<string, string>();
  if (existsSync(path)) {
    for (const line of readFileSync(path, "utf8").split("\n")) {
      const m = /^([A-Z0-9_]+)=(.*)$/.exec(line);
      if (m) existing.set(m[1]!, m[2]!);
    }
  }
  for (const [k, v] of Object.entries(values)) if (!keep.includes(k) || !existing.has(k)) existing.set(k, v);
  writeFileSync(path, [...existing].map(([k, v]) => `${k}=${v}`).join("\n") + "\n", { mode: 0o600 });
}

// ── B2C Shop (examples/b2c-next): a server-side web app, so a confidential client. authloom's OIDC client
// sends the secret in the request body, hence client_secret_post. It is not first-party, so users see consent.
const b2cUrl = (process.env.B2C_URL ?? "http://localhost:3000").replace(/\/+$/, "");
const b2c = {
  name: "B2C Shop",
  redirectUris: [`${b2cUrl}/api/auth/oauth/shop/callback`],
  postLogoutRedirectUris: [`${b2cUrl}/`],
  scopes: ["openid", "profile", "email", "orders:read"],
  grantTypes: ["authorization_code" as const],
  tokenEndpointAuthMethod: "client_secret_post" as const,
  firstParty: false,
};

const existing = (await provider.clients.list()).find((c) => c.name === b2c.name);
let clientId: string;
let clientSecret: string;
if (existing) {
  clientId = existing.id;
  await provider.clients.update(existing.id, b2c);
  clientSecret = (await provider.clients.rotateSecret(existing.id)).clientSecret;
} else {
  const created = await provider.clients.create(b2c);
  clientId = created.client.id;
  clientSecret = created.clientSecret!;
}

const envFile = process.env.ENV_FILE ?? fileURLToPath(new URL("../../b2c-next/.env.local", import.meta.url));
writeEnvFile(envFile, {
  APP_URL: b2cUrl,
  AUTH_ISSUER: config.issuer,
  AUTH_AUDIENCE: config.audience,
  AUTH_CLIENT_ID: clientId,
  AUTH_CLIENT_SECRET: clientSecret,
  // Signs the app's own session and state cookies. Kept if the file already has one.
  SESSION_SECRET: randomBytes(32).toString("base64url"),
}, ["SESSION_SECRET"]);
console.log(`[seed] ${existing ? "updated" : "created"} client "${b2c.name}" (${clientId}); wrote ${envFile}`);

// ── demo user
const email = process.env.DEMO_EMAIL ?? "demo@example.com";
const password = process.env.DEMO_PASSWORD ?? "demo-password-123";
try {
  const { sessionToken } = await auth.signUp({ email, password, name: "Demo Shopper" });
  await auth.signOut(sessionToken);
  console.log(`[seed] created demo user ${email} / ${password}`);
} catch (e) {
  if (!isAuthloomError(e) || e.code !== "EMAIL_TAKEN") throw e;
  console.log(`[seed] demo user ${email} already exists`);
}
