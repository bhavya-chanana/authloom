# authloom

Self-hosted authentication and authorization for Node.js. Framework-agnostic core, thin framework adapters, pluggable databases.

- Email + password auth with argon2id
- Database sessions (opaque, hashed, sliding expiry) and/or JWT access tokens with rotating refresh tokens and reuse detection
- Email verification and password reset (you send the email, Authloom handles tokens)
- RBAC with wildcard permissions and optional per-tenant role assignments
- OAuth 2.0 / OIDC login (Google, GitHub, Microsoft, any OIDC provider) with PKCE
- Postgres adapter with migrations; in-memory adapter for tests; MongoDB and SQLite adapters; MySQL planned
- Express and Next.js adapters (Fastify and Hono planned)
- Resource server for verifying access tokens in any API, signing key rotation, and secret rotation with optional KMS envelope encryption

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

## Protecting APIs

`authloom/resource` verifies authloom access tokens in any API, including APIs that don't run authloom. It needs only `jose` and is edge-safe (no `node:` imports).

```ts
import { createResourceServer } from "authloom/resource";

const rs = createResourceServer({
  issuer: "https://auth.example.com", // or an array, e.g. for per-tenant issuers
  audience: "api",
  jwksUri: "https://auth.example.com/.well-known/jwks.json", // or jwks: { keys } for a static key set
});

// Express
import { requireToken } from "authloom/express";
app.get("/reports", requireToken(rs, { scopes: ["reports:read"] }), (req, res) => {
  res.json({ user: req.authloomToken!.sub, tenant: req.authloomToken!.tid });
});

// Next.js (route handler): the verified token is the second argument
import { withToken } from "authloom/next";
export const GET = withToken(rs, async (req, token) => Response.json({ sub: token.sub }), { anyScopes: ["reports:read", "admin"] });

// Anywhere else
const token = await rs.verify(rs.fromRequest(request), { scopes: ["reports:read"] }); // { sub, tid, clientId, scopes, amr, claims }
```

It checks signature, `iss`, `aud`, `exp`, `nbf` and the header `typ` (`at+jwt` from the OIDC provider; first-party tokens from `issueTokens` too unless you pass `acceptFirstPartyTokens: false`). Algorithms are pinned to asymmetric ones and `alg: none` or HMAC tokens never verify. Failures throw `ResourceServerError` (`invalid_token` 401, `insufficient_scope` 403) and the Express and Next.js wrappers answer with an RFC 6750 `WWW-Authenticate` header and `{ error, error_description }`. A JWKS endpoint that can't be reached is not a bad token: the error propagates (500) and the request is never let through.

## Key and secret rotation

**JWT signing keys.** Give `jwt.keys` several keys. The `active` key signs, every key verifies by `kid`, and the JWKS publishes all of them.

```ts
jwt: {
  issuer, audience,
  keys: [
    { privateKeyPem: process.env.KEY_2025!, status: "verify-only" }, // old key: still verifies
    { privateKeyPem: process.env.KEY_2026!, status: "active" },      // signs new tokens
  ],
}
```

Rotate in four steps: (1) add the new key as `verify-only` and deploy, so the JWKS publishes it; (2) wait for JWKS caches to refresh (resource servers cache the key set); (3) make the new key `active` and the old one `verify-only`; (4) after the longest token lifetime has passed, remove the old key. `kid` defaults to the key's JWK thumbprint, so you don't need to name keys. The single `privateKeyPem` config keeps working.

**Stored secrets (TOTP secrets, OAuth provider tokens).** `secret` accepts `[current, ...previous]`. New values are written with the first secret; values written with an older one still decrypt and are re-encrypted with the current one the next time they are written (OAuth tokens on sign-in and refresh). Drop a previous secret only after its values have been rewritten.

```ts
createAuthloom({ adapter, secret: [process.env.SECRET_NEW!, process.env.SECRET_OLD!], jwt });
```

**Envelope encryption.** Pass `kms` to encrypt each value with its own 256-bit data key that your KMS wraps. `localKms(secret)` is the reference implementation; AWS KMS, GCP KMS or Vault Transit plug into the same interface.

```ts
import { localKms } from "authloom";
createAuthloom({ adapter, kms: localKms(process.env.AUTHLOOM_SECRET!, "key-2026"), jwt });

// your own provider
const kms = {
  keyId: "arn:aws:kms:...:key/abc",
  wrapKey: async (dataKey: Uint8Array) => /* wrapped, as a string */,
  unwrapKey: async (wrapped: string, keyId: string) => /* the 32-byte data key */,
};
```

The key id is stored with each value and passed back to `unwrapKey`, so rotate the KMS key by changing `keyId`; old values keep unwrapping through your provider. authloom encrypts only the secrets it stores, not your application's data.

## Development

```bash
npm install
npm test            # Postgres tests run when DATABASE_URL is set
npm run lint && npm run typecheck && npm run build
```
