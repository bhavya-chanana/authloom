# authloom

Self-hosted authentication and authorization for Node.js. Framework-agnostic core, thin framework adapters, pluggable databases.

- Email + password auth with argon2id
- Database sessions (opaque, hashed, sliding expiry) and/or JWT access tokens with rotating refresh tokens and reuse detection
- Email verification and password reset (you send the email, Authloom handles tokens)
- RBAC with wildcard permissions and optional per-tenant role assignments
- OAuth 2.0 / OIDC login (Google, GitHub, Microsoft, any OIDC provider) with PKCE
- Postgres adapter with migrations; in-memory adapter for tests; MongoDB and SQLite adapters; MySQL planned
- Express adapter (Fastify and Next.js planned)

> Status: pre-release (0.x). Not yet published to npm. See [docs/SPEC.md](docs/SPEC.md) for the full spec and roadmap.

## Install

```bash
npm install authloom pg
```

Requires Node.js 20+ and PostgreSQL 15+.

## Quick start

```ts
import { Pool } from "pg";
import { createAuthloom } from "authloom";
import { postgresAdapter } from "authloom/adapters/postgres";

const pool = new Pool({ connectionString: process.env.DATABASE_URL });
const adapter = postgresAdapter({ pool }); // tables live in the "authloom" schema
await adapter.migrate();

const auth = createAuthloom({
  adapter,
  jwt: {
    issuer: "https://auth.example.com",
    audience: "api",
    privateKeyPem: process.env.AUTHLOOM_PRIVATE_KEY!, // ES256 PKCS#8 PEM
  },
  hooks: {
    sendVerificationEmail: async ({ user, token }) => {/* email a link with token */},
    sendPasswordResetEmail: async ({ user, token }) => {/* email a link with token */},
  },
});

// In-house auth with database sessions
const { user, sessionToken } = await auth.signUp({ email, password });
const current = await auth.validateSession(sessionToken);

// Token mode for APIs and other apps
const tokens = await auth.issueTokens(user.id);
const rotated = await auth.refresh(tokens.refreshToken);
const claims = await auth.verifyAccessToken(rotated.accessToken);

// Authorization
await auth.rbac.createRole("editor", { permissions: ["posts:*"] });
await auth.rbac.assignRole(user.id, "editor", { tenantId: "acme" });
await auth.rbac.can(user.id, "posts:publish", { tenantId: "acme" }); // true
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

## Databases

Postgres is shown above. The other adapters take the same `createAuthloom({ adapter })` and pass the same conformance suite.

```ts
// MongoDB (6+)
import { MongoClient } from "mongodb";
import { mongodbAdapter } from "authloom/adapters/mongodb";
const client = new MongoClient(process.env.MONGODB_URL!);
await client.connect();
const adapter = mongodbAdapter({ client });
await adapter.migrate();

// SQLite: pass a synchronous driver. No extra dependency; node:sqlite (Node 22.5+) or better-sqlite3 both work.
import { DatabaseSync } from "node:sqlite"; // or: import Database from "better-sqlite3"
import { sqliteAdapter } from "authloom/adapters/sqlite";
const sqlite = sqliteAdapter({ database: new DatabaseSync("auth.db") }); // tables prefixed "authloom_"
await sqlite.migrate();
```

## Development

```bash
npm install
npm test            # Postgres tests run when DATABASE_URL is set
npm run lint && npm run typecheck && npm run build
```
