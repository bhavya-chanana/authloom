/**
 * Registers the sample apps as OIDC clients, creates a demo user and two organizations (Acme and Globex, each with an
 * admin, the roles admin and member, a verified domain and a client for "Acme Projects"), and writes each app's client
 * ids and secrets to its own .env.local. Safe to re-run: existing clients are updated and get a new secret.
 *
 *   npm run seed
 *
 * Refuses NODE_ENV=production, and a DATABASE_URL unless SEED_DEMO=1 (it creates accounts with fixed passwords).
 *
 * Env: the same DATABASE / ISSUER / AUDIENCE as the server, plus B2C_URL (default http://localhost:3000),
 * ENV_FILE (default ../b2c-next/.env.local), DEMO_EMAIL and DEMO_PASSWORD, B2B_URL (default http://localhost:3100),
 * B2B_ENV_FILE (default ../b2b-express/.env.local) and ADMIN_PASSWORD (the password of both org admins).
 */
import { randomBytes } from "node:crypto";
import { existsSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { isAuthloomError } from "authloom";
import { assertSeedAllowed, loadConfig } from "./config.js";
import { createServices } from "./services.js";

assertSeedAllowed();
const config = loadConfig();
if (config.database === "memory") throw new Error("Seeding needs a database file: an in-memory database is gone when this script exits.");
// Invitation tokens are only ever handed to a hook, so the seed catches them to create the org admins; and it plays DNS
// for the two demo domains (a real admin publishes the TXT record instead).
const invitationTokens: string[] = [];
const dnsRecords = new Map<string, string[][]>();
const services = await createServices(config, {
  hooks: { sendInvitation: ({ token }) => void invitationTokens.push(token) },
  dns: { resolveTxt: async (name) => dnsRecords.get(name) ?? [] },
});
const { auth, provider } = services;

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
  const r = await auth.signUp({ email, password, name: "Demo Shopper" });
  if (!r.verificationRequired) await auth.signOut(r.sessionToken);
  console.log(`[seed] created demo user ${email} / ${password}`);
} catch (e) {
  if (!isAuthloomError(e) || e.code !== "EMAIL_TAKEN") throw e;
  console.log(`[seed] demo user ${email} already exists`);
}

// ── B2B: organizations, each a tenant with its own users, roles, issuer (/t/<id>) and OIDC clients ──
const b2bUrl = (process.env.B2B_URL ?? "http://localhost:3100").replace(/\/+$/, "");
const adminPassword = process.env.ADMIN_PASSWORD ?? "admin-password-123";
const ORGS = [
  // Acme: invitations only. Globex: anyone at its verified domain may sign up and becomes a member.
  { id: "acme", name: "Acme", domain: "acme.example", admin: "admin@acme.example", open: false },
  { id: "globex", name: "Globex", domain: "globex.example", admin: "admin@globex.example", open: true },
] as const;

const orgClients: Record<string, { name: string; clientId: string; clientSecret: string }> = {};
for (const org of ORGS) {
  if (!(await auth.tenants.get(org.id))) await auth.tenants.create({ id: org.id, name: org.name });
  const tenant = auth.tenant(org.id);

  const roles = (await tenant.rbac.listRoles()).map((r) => r.name);
  if (!roles.includes("admin")) await tenant.rbac.createRole("admin", { description: "Manages the organization", permissions: ["*"] });
  if (!roles.includes("member")) await tenant.rbac.createRole("member", { description: "A regular member" });

  const { domain, txtRecord } = await tenant.domains.add(org.domain);
  dnsRecords.set(txtRecord.name, [[txtRecord.value]]);
  if (!domain.verifiedAt && !(await tenant.domains.verify(domain.id)).verified) throw new Error(`could not verify ${org.domain}`);

  if (await tenant.getUserByEmail(org.admin)) {
    console.log(`[seed] ${org.name} admin ${org.admin} already exists`);
  } else {
    // An accepted invitation gives a user with a verified email and the role, which is what an org admin should be.
    await tenant.invitations.create({ email: org.admin, roles: ["admin"] });
    await tenant.invitations.accept(invitationTokens.pop()!, { password: adminPassword, name: `${org.name} Admin` });
    console.log(`[seed] created ${org.name} admin ${org.admin} / ${adminPassword}`);
  }
  await auth.tenants.updateSettings(org.id, {
    signUpPolicy: org.open ? "domain" : "invite-only",
    autoJoin: { enabled: org.open, roles: ["member"] },
  });

  // "Acme Projects" is one app registered once per organization (clients belong to a tenant). First party, so no consent screen.
  const app = {
    name: "Acme Projects",
    redirectUris: [`${b2bUrl}/t/${org.id}/auth/callback`],
    postLogoutRedirectUris: [`${b2bUrl}/t/${org.id}/signed-out`],
    scopes: ["openid", "profile", "email", "projects:read", "projects:write"],
    grantTypes: ["authorization_code" as const],
    tokenEndpointAuthMethod: "client_secret_post" as const,
    firstParty: true,
  };
  const clients = provider.tenant(org.id).clients;
  const found = (await clients.list()).find((c) => c.name === app.name);
  if (found) {
    await clients.update(found.id, app);
    orgClients[org.id] = { name: org.name, clientId: found.id, clientSecret: (await clients.rotateSecret(found.id)).clientSecret };
  } else {
    const created = await clients.create(app);
    orgClients[org.id] = { name: org.name, clientId: created.client.id, clientSecret: created.clientSecret! };
  }
  console.log(`[seed] ${org.name}: tenant "${org.id}", domain ${org.domain}, client "${app.name}" (${orgClients[org.id]!.clientId})`);
}

const b2bEnvFile = process.env.B2B_ENV_FILE ?? fileURLToPath(new URL("../../b2b-express/.env.local", import.meta.url));
writeEnvFile(b2bEnvFile, {
  APP_URL: b2bUrl,
  AUTH_ISSUER: config.issuer,
  AUTH_AUDIENCE: config.audience,
  // One client per organization: {"acme":{"name":"Acme","clientId":"...","clientSecret":"..."},...}
  ORGS: JSON.stringify(orgClients),
  SESSION_SECRET: randomBytes(32).toString("base64url"),
}, ["SESSION_SECRET"]);
console.log(`[seed] wrote ${b2bEnvFile}`);
// Postgres and Redis connections keep the event loop alive; close them so the script exits. (A throw above exits anyway.)
await services.close();
