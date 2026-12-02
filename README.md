# authloom

Self-hosted authentication and authorization for Node.js. Use it for in-house auth inside one app, or run it as the OAuth 2.1 / OpenID Connect provider your other apps sign in through.

- Email + password (argon2id), database sessions and/or JWT access tokens with rotating refresh tokens and reuse detection
- Email verification, password reset, magic links (you send the email, authloom handles the tokens)
- MFA with TOTP and recovery codes; passkeys (WebAuthn), which also satisfy MFA
- RBAC per tenant with wildcard permissions and optional scoped assignments
- Isolated multi-tenancy: one deployment, many apps or orgs, each with its own users, roles and issuer
- OAuth login with Google, GitHub, Microsoft or any OIDC provider (PKCE, state, nonce, safe account linking)
- OAuth 2.1 / OIDC provider: authorization code + PKCE, refresh, client credentials, userinfo, revocation, introspection, logout, consent
- Databases: Postgres (15+), MongoDB (6+), SQLite (3.35+, via node:sqlite or better-sqlite3), in-memory for tests
- Frameworks: Express, Next.js App Router (any Fetch API runtime)

> Status: pre-release (0.x). Not yet published to npm. See [docs/SPEC.md](docs/SPEC.md) for the spec and roadmap.

## Install

```bash
npm install authloom pg        # or: npm install authloom mongodb
```

Requires Node.js 20+.

## Core

```ts
import { Pool } from "pg";
import { createAuthloom, generateKeyPairPem } from "authloom";
import { postgresAdapter } from "authloom/adapters/postgres";

const adapter = postgresAdapter({ pool: new Pool({ connectionString: process.env.DATABASE_URL }) });
await adapter.migrate(); // tables live in the "authloom" schema

const auth = createAuthloom({
  adapter,
  secret: process.env.AUTHLOOM_SECRET!, // >= 32 chars; signs cookies and encrypts MFA secrets
  jwt: {
    issuer: "https://auth.example.com",
    audience: "api",
    privateKeyPem: process.env.AUTHLOOM_PRIVATE_KEY!, // ES256 PKCS#8 PEM (see generateKeyPairPem)
  },
  hooks: {
    sendVerificationEmail: async ({ user, token }) => {},
    sendPasswordResetEmail: async ({ user, token }) => {},
    sendMagicLink: async ({ email, token }) => {},
  },
  // Needed for passkeys; can also be a per-tenant function (tenantId) => config.
  webauthn: { rpId: "example.com", rpName: "Example", origins: ["https://app.example.com"] },
});

const { user, sessionToken } = await auth.signUp({ email, password });
const result = await auth.signIn({ email, password });
if (result.mfaRequired) await auth.mfa.verifySignIn(result.mfaToken, { code });

const tokens = await auth.issueTokens(user.id);
const rotated = await auth.refresh(tokens.refreshToken);
const claims = await auth.verifyAccessToken(rotated.accessToken);

await auth.rbac.createRole("editor", { permissions: ["posts:*"] });
await auth.rbac.assignRole(user.id, "editor");
await auth.rbac.can(user.id, "posts:publish"); // true
```

### Databases

Postgres is shown above. The other adapters take the same `createAuthloom({ adapter })` and pass the same conformance suite.

```ts
// MongoDB (6+)
import { MongoClient } from "mongodb";
import { mongodbAdapter } from "authloom/adapters/mongodb";
const client = new MongoClient(process.env.MONGODB_URL!);
await client.connect();
const adapter = mongodbAdapter({ client, dbName: "app" });
await adapter.migrate(); // creates the unique indexes; run before first use

// SQLite: pass a synchronous driver. No extra dependency; node:sqlite (Node 22.5+) or better-sqlite3 both work.
import { DatabaseSync } from "node:sqlite"; // or: import Database from "better-sqlite3"
import { sqliteAdapter } from "authloom/adapters/sqlite";
const sqlite = sqliteAdapter({ database: new DatabaseSync("auth.db") }); // tables prefixed "authloom_"
await sqlite.migrate(); // run before first use
```

### Tenants

```ts
await auth.tenants.create({ id: "acme", name: "Acme" });
const acme = auth.tenant("acme"); // same API, isolated users, roles, sessions and issuer
await acme.signUp({ email, password });
```

### MFA and passkeys

```ts
const { factorId, otpauthUrl } = await auth.mfa.enrollTotp(userId); // show as QR
const { recoveryCodes } = await auth.mfa.confirmTotp(userId, factorId, code);

// Passkeys need the `webauthn` option above, otherwise these throw CONFIG_ERROR.
const { challengeId, options } = await auth.passkeys.startRegistration(userId);
await auth.passkeys.finishRegistration(userId, challengeId, browserResponse);
```

## API keys

Machine-to-machine credentials, per tenant, owned by a user or by nobody (a service key). The key (`alk_<publicId>_<secret>`) is returned once by `create`; only a SHA-256 hash of the secret is stored. Keys carry scopes and an optional expiry, are revocable, and track `lastUsedAt` (written at most once a minute).

```ts
const { apiKey, key } = await auth.apiKeys.create({ name: "ci", userId: user.id, scopes: ["posts:read"], expiresAt });
// show `key` to the user once; it cannot be recovered
const { userId, tenantId, scopes } = await auth.apiKeys.verify(key, { scopes: ["posts:read"], ip: req.ip });
await auth.apiKeys.list({ userId: user.id }); // never includes hashes
await auth.apiKeys.revoke(apiKey.id);

// Express: Authorization: Bearer alk_... or X-API-Key
app.get("/v1/posts", kw.requireApiKey({ scopes: ["posts:read"] }), handler); // req.authloomApiKey (+ req.authloom for owned keys)
app.get("/v1/me", kw.requireApiAuth(), handler); // API key or access token
// Next.js: kw.withApiKey(handler, { scopes }) / kw.withApiAuth(handler, { scopes })
```

`verify` throws the same `INVALID_API_KEY` (401) for malformed, unknown, wrong-secret, revoked, expired, other-tenant and disabled-owner keys, and `INSUFFICIENT_SCOPE` (403) for a valid key without the scopes. Failed attempts are rate limited per IP (`apiKey` action, 60 per minute by default). Scopes support the same `*` and `a:*` wildcards as RBAC. When scopes are required, `requireApiAuth` checks them against the access token's `scope` claim, and a token without one gets 403. Leave `scopes` out on routes that should accept plain first-party user tokens, and check permissions there with RBAC.

## OAuth login

```ts
import { createOAuth, google, github } from "authloom/oauth";

const oauth = createOAuth(auth, {
  providers: [
    google({ clientId, clientSecret, redirectUri: "https://app.example.com/auth/oauth/google/callback" }),
    github({ clientId, clientSecret, redirectUri: "https://app.example.com/auth/oauth/github/callback" }),
  ],
});
```

Identities link to an existing user only when the provider says the email is verified. The framework adapters handle the redirect, state cookie and callback for you.

## Express

```ts
import express from "express";
import { authloomExpress } from "authloom/express";

const a = authloomExpress(auth, { secret: process.env.AUTHLOOM_SECRET!, oauth });
const app = express();
app.use("/auth", a.router);
app.get("/me", a.requireAuth(), (req, res) => res.json(req.authloom));
app.post("/posts/:id/publish", a.requirePermission("posts:publish"), handler);
app.use(a.errorHandler());
```

## Next.js

```ts
// lib/auth.ts
export const authHttp = authloomNext(auth, { secret: process.env.AUTHLOOM_SECRET! });

// app/api/auth/[...authloom]/route.ts
const { handler } = authHttp;
export { handler as GET, handler as POST, handler as PATCH, handler as DELETE, handler as OPTIONS };

// Server components
const session = await authHttp.getSession({ cookies: (await cookies()).toString() });
```

Both adapters mount the same routes: `/sign-up`, `/sign-in`, `/mfa/*`, `/magic-link/*`, `/passkeys/*`, `/password/*`, `/email/*`, `/session`, `/token*`, `/oauth/:provider` and its callback. Cookies are `__Host-` prefixed when secure, and state-changing requests need a same-origin `Origin` header or a Bearer token.

## Running as an OIDC provider

```ts
import { createProvider } from "authloom/provider";

const provider = createProvider(auth, {
  loginUrl: ({ returnTo }) => `/login?returnTo=${encodeURIComponent(returnTo)}`,
  consentUrl: ({ consentToken }) => `/consent?token=${consentToken}`,
});
const { client, clientSecret } = await provider.clients.create({
  name: "Billing app",
  redirectUris: ["https://billing.example.com/callback"],
});

app.use("/", authloomExpress(auth, { secret, provider }).router);
// Next.js serves under basePath (default "/api/auth"), so the issuer must be origin + basePath,
// e.g. jwt.issuer "https://auth.example.com/api/auth" with authloomNext(auth, { secret, provider }).
```

Discovery is at `{issuer}/.well-known/openid-configuration`; non-default tenants are served under `{issuer}/t/{tenantId}`. The login and consent pages stay yours: after your page signs the user in, send the browser back to `returnTo`.

## Development

```bash
npm install
DATABASE_URL=postgres://... MONGODB_URL=mongodb://... npm test   # each adapter's tests skip without its URL
npm run lint && npm run typecheck && npm run build
```
