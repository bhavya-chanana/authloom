# Keyward: product and technical spec

Status: draft v0.1 (2026-12-02). Items marked **[default]** are decisions made without input yet; they are easy to revisit and will be updated as answers come in.

## 1. What Keyward is

Keyward is a self-hosted authentication and authorization library for Node.js, shipped as one npm package. It gives an app (or a group of apps) a standard auth system it fully owns:

- **In-house auth**: email and password sign-up and sign-in, sessions, password reset, email verification.
- **Social / enterprise login**: OAuth 2.0 / OpenID Connect client login with Google, GitHub, Microsoft and any OIDC provider.
- **Authorization**: role-based access control (RBAC) with permissions, optionally scoped per tenant.
- **Cross-app auth**: short-lived JWT access tokens that any service can verify via JWKS, and (later phase) acting as an OAuth 2.1 / OIDC provider so other apps can "Sign in with <your app>".

It runs inside your server process and stores data in your database. No hosted service, no vendor lock-in.

### 1.1 Who it's for

- Teams building one or more Node.js products that want Auth0/Clerk-style features without a SaaS dependency.
- Platforms that need one identity across several apps (central auth service + JWT verification in each app).

### 1.2 Non-goals (for v1)

- A hosted dashboard or admin UI.
- Prebuilt frontend components (headless only; example forms in docs).
- SAML (possible later via a plugin).
- Running in edge runtimes for the full core (verification helpers will be edge-safe; hashing and DB access are Node-only). **[default]**
- Sending email or SMS. Keyward generates tokens and calls your hooks; you deliver.

## 2. Product requirements

### Phase 1: core in-house auth (v0.1)

| ID | Requirement |
|----|-------------|
| P1.1 | Sign up with email and password. Emails are normalized (trim, lowercase) and unique. |
| P1.2 | Password policy: min length 8 (configurable), max 256, optional custom validator hook (e.g. breached-password check). **[default]** |
| P1.3 | Sign in with email and password. Constant-time behavior for unknown emails (dummy hash) to prevent user enumeration. |
| P1.4 | Database sessions: opaque random token, only its SHA-256 hash stored, sliding expiry (default 30 days, refreshed when older than 1 day), revocable individually or per user. **[default]** |
| P1.5 | Token mode: short-lived signed JWT access tokens (default 15 min) plus rotating refresh tokens (default 30 days) with reuse detection that revokes the whole token family. **[default]** |
| P1.5a | Concurrent refreshes of the same token are treated as reuse (strict, RFC 9700): the family is revoked and no token issued during the race survives. A configurable reuse interval (grace window for multi-tab clients) is planned for v0.1.x. **[default: strict]** |
| P1.6 | Sign out (current session / refresh family) and sign out everywhere. |
| P1.7 | Email verification: generate single-use, hashed, expiring token (default 24h); call `sendVerificationEmail` hook; verify endpoint. Unverified sign-in allowed by default, configurable to block. **[default]** |
| P1.8 | Password reset: request (always reports success to the caller, no enumeration), single-use hashed token (default 1h), reset revokes all sessions and refresh tokens. |
| P1.9 | Change password (requires current password), revokes other sessions. |
| P1.10 | RBAC: roles, permissions, assign/remove roles, `can(user, permission, { tenantId? })`, wildcard permissions (`posts:*`). Optional tenant scoping per role assignment. Without `tenantId`, `can` only counts global roles, so a tenant role never satisfies an un-scoped check. |
| P1.11 | Rate-limit hooks on sign-in, sign-up, reset and verification requests, keyed by IP and by email. In-memory limiter included; pluggable interface for Redis etc. |
| P1.12 | Audit event hook (`onEvent`) for sign-in success/failure, sign-up, password change, token reuse detected, etc. |
| P1.13 | Framework adapter: Express middleware and routes. |
| P1.14 | Database: adapter interface, in-memory adapter (tests/dev), Postgres adapter with migrations. |

### Phase 2: OAuth client login (v0.2)

| ID | Requirement |
|----|-------------|
| P2.1 | Authorization code flow with PKCE (S256) and `state` for every provider; `nonce` for OIDC. |
| P2.2 | Built-in providers: Google, GitHub, Microsoft (Entra ID), generic OIDC via discovery URL. |
| P2.3 | Account linking: OAuth identity stored in `accounts` table; link to existing user by verified email only (configurable: `"verified-email" | "never"`). **[default: verified-email]** |
| P2.3a | Pre-hijack defence: when OAuth links to an existing account whose email was never verified, the password is cleared and all sessions revoked, so someone who registered the address first loses access. The owner can set a password again via reset. |
| P2.3b | Microsoft multi-tenant endpoints (`common`, `organizations`, `consumers`) validate the issuer against the token's `tid`; a tenant GUID is recommended for internal apps. Emails count as verified only with `email_verified` or `xms_edov`. |
| P2.4 | Framework-agnostic: core returns `{ url, state, codeVerifier }`; caller (or Express adapter) stores them in a short-lived signed cookie. |
| P2.5 | Store provider tokens optionally (encrypted at rest with app key), off by default. **[default]** |

### Phase 3: MFA and more adapters (v0.3)

- TOTP (RFC 6238) enrolment, verification, recovery codes (hashed).
- Fastify and Next.js (App Router route handlers) adapters.
- MySQL and SQLite adapters (via the same SQL migration set with dialect tweaks).

### Phase 4: Keyward as an OAuth 2.1 / OIDC provider (v0.4)

- Client registration (confidential and public clients), redirect URI allow-lists.
- Authorization code + PKCE (required), refresh tokens, client credentials grant.
- Consent records, scopes, ID tokens, `/userinfo`.
- Discovery (`/.well-known/openid-configuration`), JWKS, token revocation (RFC 7009) and introspection (RFC 7662).
- No implicit or password grants (removed in OAuth 2.1).

### Phase 5: later

- MongoDB adapter, passkeys/WebAuthn, magic links, organizations/invitations, admin API.

## 3. Technical requirements

### 3.1 Stack

- TypeScript (strict), ESM + CJS builds via tsup, Node.js >= 20. **[default]**
- Tests: vitest. Lint: ESLint (typescript-eslint). CI: GitHub Actions with a Postgres 16 service.
- One package, subpath exports so users only load what they use: **[default]**
  - `keyward`: core
  - `keyward/adapters/memory`, `keyward/adapters/postgres`
  - `keyward/express`
  - `keyward/oauth` (phase 2)
- Runtime dependencies kept small and audited:
  - `@node-rs/argon2`: argon2id hashing with prebuilt binaries (no node-gyp).
  - `jose`: JWT signing/verification and JWKS.
  - `oauth4webapi` (phase 2): spec-compliant OAuth/OIDC client.
  - `pg` and `express` are optional peer dependencies.

### 3.2 Architecture

```
            ┌──────────────── app code ────────────────┐
            │  express / fastify / next adapters       │  thin: cookies, HTTP, routes
            └───────────────┬──────────────────────────┘
                            │
            ┌───────────────▼──────────────────────────┐
            │ Keyward core (framework-agnostic)        │
            │  auth service · sessions · tokens · RBAC │
            │  oauth client · hooks · rate limit · events
            └───────────────┬──────────────────────────┘
                            │ DatabaseAdapter interface
     ┌──────────┬───────────┼───────────┬──────────┐
   memory    postgres     mysql*     sqlite*   mongodb*      (* later)
```

- Core never touches HTTP. Inputs are plain values (email, password, token strings, IP/user-agent as context); outputs are plain objects. Framework adapters translate.
- All persistence goes through `DatabaseAdapter` (see `src/adapter.ts`). Each adapter must pass the shared conformance test suite.
- Everything time-based uses an injectable clock for testing.

### 3.3 Data model

All IDs are strings (UUIDv7-like, generated in core so every adapter behaves the same). **[default]**

- `users`: id, email (unique, normalized), email_verified_at, password_hash (nullable for OAuth-only users), name, image, metadata (json), created_at, updated_at, disabled_at.
- `accounts`: id, user_id, provider, provider_account_id, (unique provider + provider_account_id), access/refresh token (encrypted, optional), expires_at, scope, created_at.
- `sessions`: id, user_id, token_hash (unique), expires_at, last_used_at, ip, user_agent, created_at.
- `refresh_tokens`: id, user_id, family_id, token_hash (unique), parent_id, expires_at, used_at, revoked_at, created_at.
- `verification_tokens`: id, identifier (email or user id), type (`email_verification` | `password_reset`), token_hash (unique), expires_at, created_at.
- `roles`: id, name (unique), description. `permissions` stored as `role_permissions(role_id, permission)` strings.
- `user_roles`: user_id, role_id, tenant_id (nullable; null = global), unique(user_id, role_id, tenant_id).
- Postgres: tables live in a dedicated schema (default `keyward`, configurable) so they never collide with app tables. **[default]**

### 3.4 Security baseline

References: OWASP ASVS 4.0.3 (V2 Authentication, V3 Session Management, V4 Access Control), OWASP Password Storage and Session Management cheat sheets, OAuth 2.0 Security BCP (RFC 9700), OAuth 2.1 draft.

- Passwords: argon2id, OWASP parameters (memory 19 MiB, iterations 2, parallelism 1), rehash on sign-in when parameters change.
- All secret tokens: 256-bit CSPRNG, base64url, only SHA-256 hashes persisted, compared via hash lookup.
- Single-use verification and reset tokens deleted atomically on consumption.
- Refresh token rotation with reuse detection (RFC 9700 §4.14): reusing a used token revokes the family.
- JWT: asymmetric by default (ES256; EdDSA allowed), `kid` header, JWKS export, `iss`/`aud`/`exp`/`iat`/`jti` claims, small clock-skew tolerance. HS256 allowed for single-app setups. **[default]**
- Cookies (Express adapter): `HttpOnly`, `Secure` (in production), `SameSite=Lax`, `__Host-` prefix when possible.
- CSRF: SameSite=Lax cookies plus Origin header check on state-changing routes in the Express adapter; docs cover double-submit tokens for other setups.
- OAuth: PKCE S256 always, `state` and `nonce` validated, exact redirect URI match, issuer validation (via oauth4webapi).
- Uniform errors for sign-in failures; no user enumeration on sign-up conflict when `preventEnumeration` is on (sends "account exists" email instead). **[default: off for sign-up, on for reset]**
- Rate limiting hooks on all credential endpoints; disabled-user checks on every session validation.

### 3.5 Public API sketch (phase 1)

```ts
import { createKeyward } from "keyward";
import { postgresAdapter } from "keyward/adapters/postgres";

const auth = createKeyward({
  adapter: postgresAdapter({ pool }),
  jwt: { issuer: "https://auth.example.com", audience: "api", privateKeyPem, alg: "ES256" },
  hooks: {
    sendVerificationEmail: async ({ user, token }) => {},
    sendPasswordResetEmail: async ({ user, token }) => {},
  },
});

const { user, session } = await auth.signUp({ email, password }, ctx);
const result = await auth.signIn({ email, password }, ctx);          // -> { user, session }
const v = await auth.validateSession(sessionToken);                  // -> { user, session } | null
const tokens = await auth.issueTokens(user.id);                      // -> { accessToken, refreshToken, ... }
const next = await auth.refresh(refreshToken);                       // rotation
const claims = await auth.verifyAccessToken(accessToken);
await auth.rbac.assignRole(user.id, "editor", { tenantId });
await auth.rbac.can(user.id, "posts:publish", { tenantId });
```

### 3.6 Testing

- Unit tests for every core service against the memory adapter.
- Shared adapter conformance suite run against memory and Postgres (Postgres tests run when `DATABASE_URL` is set; CI always sets it).
- Target: core coverage above 90%.

## 4. Open questions (being asked)

1. Is acting as an OAuth/OIDC provider for other apps needed soon, or is client login enough for now? (Currently phase 4.)
2. Which databases beyond Postgres matter first: MySQL, SQLite, MongoDB?
3. Sessions vs JWT: both are supported; which should docs lead with?
4. Multi-tenancy: is per-tenant RBAC enough, or do you need full tenant isolation (users per tenant)?
5. Frameworks to support first beyond Express?
6. Package name: `keyward` (available on npm) or something else / scoped?
