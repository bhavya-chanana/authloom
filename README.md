# authloom

Self-hosted authentication and authorization for Node.js. Framework-agnostic core, thin framework adapters, pluggable databases.

- Email + password auth with argon2id
- Database sessions (opaque, hashed, sliding expiry) and/or JWT access tokens with rotating refresh tokens and reuse detection
- Email verification and password reset (you send the email, Authloom handles tokens)
- RBAC with wildcard permissions and optional per-tenant role assignments
- OAuth 2.0 / OIDC login (Google, GitHub, Microsoft, any OIDC provider) with PKCE
- Postgres adapter with migrations; in-memory adapter for tests; MySQL, SQLite, MongoDB planned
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

## Development

```bash
npm install
npm test            # Postgres tests run when DATABASE_URL is set
npm run lint && npm run typecheck && npm run build
```
