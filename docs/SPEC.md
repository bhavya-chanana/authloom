# Authloom: product and technical spec

Status: v0.7 implemented (2026-12-17), pre-release; package version 0.9.0, published to npm (`npm install authloom`; new versions get the `next` dist-tag first, then `latest`). Phases 1 to 4, 6 and 7 are built and tested, plus the SQLite adapter, OAuth token encryption at rest and post-quantum ML-DSA signing (P6.6). Memory and SQLite tests run locally; Postgres tests run when `DATABASE_URL` is set and MongoDB tests when `MONGODB_URL` is set (CI sets both); ML-DSA tests run on Node.js 24.7+ (CI includes Node 24). Items marked **[default]** were decided without input and are easy to revisit.

## 1. What Authloom is

Authloom is a self-hosted authentication and authorization library for Node.js, shipped as one npm package. It gives an app (or a group of apps) a standard auth system it fully owns:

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
- Prebuilt frontend components (headless only; example forms in docs). Passkeys need `@simplewebauthn/browser` or equivalent on the client.
- SAML (possible later via a plugin).
- Running in edge runtimes for the full core (verification helpers will be edge-safe; hashing and DB access are Node-only). **[default]**
- Sending email or SMS. Authloom generates tokens and calls your hooks; you deliver.

## 2. Product requirements

### Phase 1: core in-house auth (v0.1)

| ID | Requirement |
|----|-------------|
| P1.1 | Sign up with email and password. Emails are normalized (trim, lowercase) and unique. |
| P1.2 | Password policy: min length 8 (configurable), max 256, optional custom validator hook (e.g. breached-password check). **[default]** |
| P1.3 | Sign in with email and password. Constant-time behavior for unknown emails (dummy hash) to prevent user enumeration. |
| P1.4 | Database sessions: opaque random token, only its SHA-256 hash stored (SHA-384 with P6.8), sliding expiry (default 30 days, refreshed when older than 1 day), revocable individually or per user. **[default]** |
| P1.5 | Token mode: short-lived signed JWT access tokens (default 15 min) plus rotating refresh tokens (default 30 days) with reuse detection that revokes the whole token family. **[default]** |
| P1.5a | Reuse interval: `refreshToken.reuseIntervalSeconds` (default `0`, strict RFC 9700). With `0`, concurrent refreshes of the same token are reuse: the family is revoked and no token issued during the race survives. With a positive interval, presenting an already-rotated token again within that many seconds of its first rotation is not reuse: it gets a fresh rotation from the same parent (a sibling token in the same family). Returning the original successor is impossible because only token hashes are stored. Revoked families stay revoked; outside the window, reuse revokes the family. Race-safe on every adapter: the first presentation still wins the atomic `markRefreshTokenUsed`, losers re-read the parent's `usedAt` and are judged against the window. Applies to `auth.refresh` and the provider's refresh grant (P4.3). Implemented. **[default: strict]** |
| P1.6 | Sign out (current session / refresh family) and sign out everywhere. authloom refuses access tokens whose refresh token is revoked or, without one, whose session has ended, unless `jwt.checkRevocation` is `false` **[default: true]**; services using `authloom/resource` accept them until they expire. Client refresh tokens, and the access tokens issued with them, survive a plain sign-out unless the provider's `revokeOnSignOut` is on **[default: off]**. |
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

### Phase 3: multi-tenancy, MFA, magic links, passkeys (v0.3)

Decided 2026-12-02: one deployment serves several apps or orgs, each with its own isolated users and roles.

| ID | Requirement |
|----|-------------|
| P3.1 | Tenants: every user, role, OAuth client and session belongs to exactly one tenant. The same email can exist in two tenants as two unrelated users. |
| P3.2 | `auth.tenant(id)` returns the same API scoped to that tenant; top-level calls use the default tenant (`"default"`, created automatically). **[default]** |
| P3.3 | Tenant management: create, get, list, update, delete (cascades to everything the tenant owns). |
| P3.4 | Access tokens carry a `tid` claim; verification rejects a token from another tenant. Each tenant has its own issuer: the base issuer for the default tenant, `<issuer>/t/<tenantId>` for others. **[default]** |
| P3.5 | RBAC roles are defined per tenant. Role assignments within a tenant can still carry an optional `scope` (e.g. a workspace or project id) for finer grants; `can()` without a scope only counts unscoped assignments. |
| P3.6 | MFA with TOTP (RFC 6238, SHA-1, 6 digits, 30 s, ±1 step, replay of a used step rejected): enrol, confirm, disable, 10 single-use hashed recovery codes (4×6 characters, 118.9 bits each). TOTP secrets encrypted at rest with an app key (AES-256-GCM), bound to tenant, user and factor. `bindTotpSecrets()` binds the ones 0.8.0 wrote unbound, and nothing while a value cannot be read; `mfa.unboundSecrets: "reject"` (the default) refuses any that are left and makes `bindTotpSecrets()` a dry run by default; `"accept"` is for the upgrade from 0.8.0. A factor whose secret cannot be read is skipped; if that leaves none to check the code against, the check fails with `CONFIG_ERROR`. |
| P3.7 | When MFA is on, sign-in (password, magic link or OAuth) returns `{ mfaRequired: true, mfaToken }` instead of a session; `mfa.verifySignIn(mfaToken, code)` finishes it. Passkey sign-in satisfies MFA by itself. |
| P3.8 | Sessions and access tokens record how the user authenticated (`amr`: `pwd`, `otp`, `hwk`, `email`, `oauth`). |
| P3.9 | Magic links: single-use, hashed, 15 min tokens sent through a `sendMagicLink` hook; signs in an existing user, optionally creates one (`allowSignUp`, default off). Using a link verifies the email. **[default]** |
| P3.10 | Passkeys (WebAuthn Level 2/3 via `@simplewebauthn/server`): register for a signed-in user, sign in with discoverable credentials (usernameless) or by email, list, rename, delete. User verification (PIN or biometric) is required, so a passkey sign-in is multi-factor by itself. Signature counter checked. Challenges are single-use and expire after 5 minutes. |
| P3.11 | MongoDB adapter (MongoDB 6+), passing the same conformance suite. Every write the contract needs to be atomic is a single-document operation, so no replica set or transactions are required. |
| P3.12 | Next.js adapter (App Router route handlers, middleware helper, server-side `getSession()`). |

### Phase 4: Authloom as an OAuth 2.1 / OIDC provider (v0.4)

Decided 2026-12-02: other apps must be able to sign in through Authloom. This turns a Authloom deployment into the central identity provider for your apps.

| ID | Requirement |
|----|-------------|
| P4.1 | Clients per tenant: confidential (secret, hashed) and public (PKCE only) clients, exact redirect URI allow-lists, allowed grant types and scopes, first-party flag to skip consent. |
| P4.2 | Authorization code grant with PKCE S256 required for every client (OAuth 2.1); single-use codes valid 60 s; code reuse revokes the refresh token issued from it. |
| P4.3 | Refresh token grant with rotation (same reuse detection as P1.5), and client credentials grant for service-to-service. No implicit or password grants. |
| P4.4 | OIDC: `openid profile email offline_access` scopes, ID tokens (with `nonce`, `auth_time`, `amr`, `acr`), `/userinfo`, discovery (`/.well-known/openid-configuration`), JWKS, `prompt` (`none`, `login`, `consent`), `max_age`. |
| P4.5 | Consent records per user and client; re-prompt when new scopes are asked for. A code is redeemed, and a refresh token accepted, only while the consent covers its scopes. |
| P4.6 | Token revocation (RFC 7009), introspection (RFC 7662), RP-initiated logout. |
| P4.7 | The login and consent UI stays yours: core exposes the authorization request as data and resumes it after your page signs the user in, Express and Next.js adapters wire the endpoints. |

### Phase 6: API security and key management (v0.6)

Decided 2026-12-02: authloom owns how APIs verify callers and how its own keys and secrets are protected and rotated. Transport and infrastructure security stay out (see "Out of scope" below).

| ID | Requirement |
|----|-------------|
| P6.1 | Resource server: `authloom/resource` verifies authloom access tokens in any API, including APIs that don't run authloom. `createResourceServer({ issuer, audience, jwks \| jwksUri, clockToleranceSeconds })` checks signature, `iss`, `aud`, `exp`, `nbf` and `typ`, and returns `{ sub, tid, clientId, scopes, amr, claims }`. Scope checks: all of `scopes`, or any of `anyScopes`. Edge-safe (jose only, no `node:` imports). Express `requireToken()` and a Next.js `withToken()` wrapper answer 401 `invalid_token` and 403 `insufficient_scope` with RFC 6750 `WWW-Authenticate` headers. |
| P6.2 | Machine-to-machine: OAuth client credentials (P4.3) for services that can hold a client secret, plus API keys. API keys are per tenant, owned by a user or by nobody (a service key), shown once, stored only as a SHA-256 hash (SHA-384 with P6.8), carry scopes and an optional expiry, track `lastUsedAt` (throttled writes), and are revocable. Format `alk_<publicId>_<secret>` so leaked keys are greppable and lookups don't scan. `auth.apiKeys.create/list/get/revoke/verify`. Express `requireApiKey()` and `requireApiAuth()` (bearer token or API key). Failed verifications are rate limited per IP (`apiKey` action). |
| P6.3 | Signing key rotation: `jwt.keys` takes several keys, each `{ privateKeyPem, kid?, status: "active" \| "verify-only" }`. The active key signs, every listed key verifies by `kid`, and JWKS publishes all of them. The documented rotation is: add the new key as verify-only, wait for JWKS caches to refresh, make it active, keep the old key verify-only for the longest token lifetime, then remove it. The single-key `privateKeyPem` config keeps working. |
| P6.4 | Secret rotation and envelope encryption for stored secrets (TOTP secrets, OAuth provider tokens, enterprise SSO client secrets). `secret` accepts `[current, ...previous]`; ciphertext records which key encrypted it, so old values still decrypt and are re-encrypted with the current key the next time they're written. Optional `kms: KeyManagementProvider` (`{ keyId, wrapKey(dataKey), unwrapKey(wrapped, keyId) }`) switches to envelope encryption: a fresh 256-bit data key per value, AES-256-GCM, the data key wrapped by the KMS. authloom ships `localKms(secret)` as the reference implementation; cloud KMS providers (AWS KMS, GCP KMS, Vault Transit) plug into the same interface. |
| P6.5a | Password sign-in attempts are counted per account (`failedSignIns`, atomic, reserved before the password check; reset on success). With `hooks.verifyCaptcha`, a CAPTCHA token is required (`CAPTCHA_REQUIRED`, 401) after `signIn.captchaAfter` failed attempts for an email in `signIn.captchaWindowSeconds` (limiter counter `signInCaptcha:<tenant>:email:<email>`, identical for existing and unknown emails, decided before any account work; off with `limiter: false`; CAPTCHA-rejected attempts do not count toward the lock; `hooks.waitUntil` keeps detached mail alive in serverless); at `signIn.maxFailedAttempts`, `signIn.onMaxAttempts` (`reset` \| `support` \| `none`) applies. Rate limits (speed, several windows per action) stay separate and per IP / per (email, IP). |
| P6.5 | Rate limiting is built in for every credential endpoint, with sensible defaults and per-action overrides. The default store is in-memory (single process); multi-instance deployments pass a shared `RateLimiter` (Redis or similar), and the docs show one. |
| P6.6 | Post-quantum JWT signing: `jwt.alg` accepts `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (FIPS 204), and `generateKeyPairPem(alg)` mints those keys. ES256 stays the default. Each `jwt.keys` entry may set its own `alg` (default `jwt.alg`); the active key's alg signs, so P6.3 rotation also moves between algorithms. Needs Node.js 24.7 or later, otherwise config fails with `CONFIG_ERROR`. JWKS publishes each key's `alg`, OIDC discovery advertises only the active key's alg, and ML-DSA ID tokens carry no `at_hash` (OIDC defines none for ML-DSA). `authloom/resource` and OAuth client login (Phase 2) accept ML-DSA signatures. RS256 is verify-only (see the decisions log): `jwt.alg: "RS256"` and an active RS256 key are refused. |
| P6.7 | Retiring keys and pinning algs: `jwt.keys[].verifyUntil` (Date or ISO string, verify-only keys only, invalid value or active key is `CONFIG_ERROR`): from that time the key is rejected with `INVALID_TOKEN` and dropped from the JWKS. `createResourceServer({ algorithms })` pins accepted algs (asymmetric only, non-empty): with `jwksUri` it replaces the default list, with `jwks` it narrows the declared algs and an empty result is a config error. `jwt: { alg: "ML-DSA-65", privateKeyPem }` alone gives an ML-DSA-only app. |
| P6.8 | CNSA 2.0 algorithms (opt-in): `cnsa2: { existingData: "migrate" \| "refuse", exceptions? }` limits authloom's own cryptography to algorithms on the NSA's CNSA 2.0 list, except password hashing, which stays Argon2id. Off by default, and nothing changes without it. **Signing:** only ML-DSA-87 signs; another alg is a `CONFIG_ERROR` in `createAuthloom`, except a verify-only key with `verifyUntil` under `"migrate"`. The default `kid` is a SHA-384 thumbprint. **Hashing:** tokens are 48 random bytes stored as SHA-384; HMAC and HKDF use SHA-384; encrypted values use format v4 (HKDF-SHA-384, AES-256-GCM). **Existing data:** no database migration. A token's length says which hash it has (43 characters SHA-256, 64 or more SHA-384), and for API key and client secrets the stored hash's length does. `"migrate"` accepts SHA-256 hashes and v1 to v3 values; `"refuse"` accepts neither, so it also cannot tie an old session or refresh token to the newer ones issued from it (switch only after the absolute lifetimes have passed, the provider's `refreshTokenTtlSeconds` included). **Exceptions:** `passkeys`, `pkce`, `pwned-passwords`, `social-login`, `sso`, `totp`: refused with `CONFIG_ERROR` unless named, at start where the config shows the feature, otherwise on use. Without `totp`, a user with a confirmed factor still gets the MFA challenge: the code is refused and not counted as a failure, recovery codes work, and MFA is never skipped. **Resource servers:** `createResourceServer({ cnsa2: true })` accepts only ML-DSA-87. ML-KEM-1024 and LMS/XMSS have no place in authloom: it does no key exchange and signs no software. |
| P6.9 | ES384 signing: `jwt.alg` and each `jwt.keys` entry accept `ES384` (ECDSA with P-384 and SHA-384), and `generateKeyPairPem("ES384")` mints the key. ES256 stays the default. P6.3 rotation moves between ES256, ES384, EdDSA and ML-DSA in either direction. A key on another curve is a `CONFIG_ERROR`. ES384 ID tokens carry `at_hash` over SHA-384, and discovery advertises only the active key's alg. Not post-quantum and not on the CNSA 2.0 list: with P6.8 an ES384 key cannot sign. |

ML-DSA compatibility: most edge runtimes, and many JWT libraries, API gateways and third-party relying parties, cannot verify ML-DSA signatures yet. authloom has no fallback for this: one active key signs every token (no dual signing, no per-client or per-audience alg), and an ML-DSA key fails to load below Node.js 24.7. So keep ES256 (the default) while any verifier can't handle ML-DSA; if you switch, verify those tokens on Node.js 24.7+ (for example with `authloom/resource` on Node rather than on an edge runtime) and roll out with the P6.3 rotation steps. Rolling back is the same rotation with the ES256 key made active again, but tokens already signed with ML-DSA still need an ML-DSA verifier until they expire. ML-DSA tokens are also larger (an ML-DSA-65 signature is 3,309 bytes, so a JWT is about 4.5 KB), which matters for header limits and cookies.

Out of scope, and the docs say so: TLS termination and certificates, WAF and bot detection, DDoS protection, CORS policy for your own APIs, and encryption of your application's own data. authloom encrypts only the secrets it stores.

### Phase 7: B2B organizations (v0.7)

Decided 2026-12-02: each customer organization is a tenant (isolated users, roles, issuer and settings, Phase 3). Phase 7 adds what B2B buyers ask for on top of that.

| ID | Requirement |
|----|-------------|
| P7.1 | Invitations: `tenant.invitations.create({ email, roles, invitedBy, expiresInSeconds })` (default 7 days) calls the `sendInvitation` hook with a single-use token; `accept(token, { password?, name? })` creates the user with a verified email, or adds roles to the existing user in that tenant. `list`, `revoke`, `resend`. Tokens are hashed; accepting is atomic and single use. |
| P7.2 | Tenant settings: `signUpPolicy` (`open`, `invite-only`, `domain`), allowed email domains, and `enforceSso`. Sign-up, magic links and OAuth/SSO JIT provisioning respect the policy. |
| P7.3 | Verified domains and discovery: a tenant claims a domain and proves it with a DNS TXT record (`_authloom.<domain>`, resolver injectable). A verified domain belongs to one tenant across the deployment. `auth.discover(email)` returns the tenant and its SSO connection, so a login page can route the user. Optional auto-join gives users at that domain default roles when they sign up or sign in through SSO. |
| P7.4 | Enterprise SSO per tenant (OIDC): each tenant can add its own OIDC identity provider (Okta, Entra ID, Google Workspace, any OIDC issuer). Client secrets are encrypted at rest (P6.4). Login goes through the same PKCE, state and nonce checks as Phase 2, provisions users just in time into that tenant, and links by verified email inside the tenant only, and only at a domain verified to that tenant. Discovery and key fetches refuse private network addresses unless `sso.allowPrivateNetwork` is set. With `enforceSso`, users at the tenant's verified domains can only sign in through the tenant's SSO; non-SSO sessions and refresh tokens stop working when enforcement applies. SAML 2.0 is planned as a later plugin with the same connection model; it is not built in v0.7. |
| P7.5 | SCIM 2.0 provisioning (RFC 7643/7644) per tenant: `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`, `/Users` and `/Groups` with list, filter (`eq` on `userName`, `externalId`, `displayName`), pagination, create, get, replace, patch and delete. Users map to authloom users (`active: false` disables, delete disables and revokes sessions), groups map to roles. SCIM clients authenticate with a tenant API key that has the exact `scim` scope. `exposeRole` is required; users holding a role it hides cannot be modified through SCIM. Unfiltered user lists are bounded (400 `tooMany`). Fetch API handler plus Express and Next.js mounting. |

### Phase 5: later

Built early: the SQLite adapter (`authloom/adapters/sqlite`). It takes a synchronous driver you pass in (`node:sqlite` on Node 22.5+ or better-sqlite3) through a minimal `SqliteDatabase` interface, so it adds no dependency, and passes the same conformance suite.

- MySQL adapter, Fastify and Hono adapters.
- Admin API, dynamic client registration.


## 3. Technical requirements

### 3.1 Stack

- TypeScript (strict), ESM + CJS builds via tsup, Node.js >= 20. **[default]**
- Tests: vitest. Lint: ESLint (typescript-eslint). CI: GitHub Actions with a Postgres 16 service.
- One package, subpath exports so users only load what they use: **[default]**
  - `authloom`: core
  - `authloom/adapters/memory`, `authloom/adapters/postgres`
  - `authloom/express`
  - `authloom/oauth` (phase 2)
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
            │ Authloom core (framework-agnostic)        │
            │  auth service · sessions · tokens · RBAC │
            │  tenants · MFA · magic links · passkeys  │
            │  oauth client · OIDC provider · hooks    │
            └───────────────┬──────────────────────────┘
                            │ DatabaseAdapter interface
     ┌──────────┬───────────┼───────────┬──────────┐
   memory    postgres    mongodb     sqlite    mysql*        (* later)
```

- Core never touches HTTP. Inputs are plain values (email, password, token strings, IP/user-agent as context); outputs are plain objects. Framework adapters translate.
- All persistence goes through `DatabaseAdapter` (see `src/adapter.ts`). Each adapter must pass the shared conformance test suite.
- Everything time-based uses an injectable clock for testing.

### 3.3 Data model

All IDs are strings (UUIDv7, generated in core so every adapter behaves the same). **[default]** The authoritative definition is `src/types.ts` and `src/adapter.ts`.

- `tenants`: id, name, metadata, settings (json: `signUpPolicy`, `allowedDomains`, `enforceSso`, `autoJoin`; missing keys read as the defaults), created_at, updated_at. A `default` tenant always exists.
- `users`: id, tenant_id, email (unique per tenant, normalized), email_verified_at, password_hash (nullable), name, image, metadata, mfa_enabled, external_id (nullable, unique per tenant when set), created_at, updated_at, disabled_at.
- `accounts`: OAuth identities. Unique (tenant_id, provider, provider_account_id).
- `sessions`: id, user_id, tenant_id, token_hash (unique), amr, expires_at, last_used_at, ip, user_agent, created_at.
- `refresh_tokens`: id, user_id, tenant_id, client_id (null for first-party), scope, family_id, token_hash (unique), parent_id, expires_at, used_at, revoked_at, created_at, family_created_at (when the family started; null on rows from before 0007), session_id (nullable: the session the family came from; for client tokens only with the provider option `revokeOnSignOut`).
- `verification_tokens`: id, tenant_id, identifier, type (`email_verification`, `password_reset`, `magic_link`, `mfa_pending`, `webauthn_challenge`), token_hash (unique), data (json), expires_at, created_at.
- `roles`: id, tenant_id, name (unique per tenant), description; `role_permissions(role_id, permission)`; `user_roles(user_id, role_id, scope nullable)`.
- `mfa_factors`: id, user_id, type (`totp`), secret (encrypted), label, confirmed_at, last_used_step, created_at. `recovery_codes`: id, user_id, code_hash, used_at.
- `passkeys`: id (credential id), user_id, tenant_id, public_key, counter, transports, device_type, backed_up, name, created_at, last_used_at.
- `oauth_clients` (phase 4): id (client_id), tenant_id, name, secret_hash, redirect_uris, post_logout_redirect_uris, grant_types, scopes, token_endpoint_auth_method, first_party, created_at.
- `authorization_codes` (phase 4): code_hash, client_id, user_id, tenant_id, redirect_uri, scope, code_challenge, nonce, auth_time, amr, session_id (nullable: the session that authorized it), expires_at.
- `consents` (phase 4): user_id, client_id, scopes, created_at, updated_at.
- `api_keys` (phase 6): id, tenant_id, user_id (nullable: service keys), name, public_id (unique), secret_hash (SHA-256 of the secret part, SHA-384 with `cnsa2`; the secret is shown once), scopes, expires_at, last_used_at, revoked_at, created_at. Deleting the tenant or user cascades.
- `invitations`: id, tenant_id, email (normalized), roles (names), token_hash (unique; the token is shown once), invited_by (nullable, set null when that user is deleted), expires_at, accepted_at, accepted_user_id (nullable, set null on user delete), revoked_at, created_at. Status (pending, accepted, revoked, expired) is derived. Deleting the tenant cascades.
- `tenant_domains`: id, tenant_id, domain (normalized, unique per tenant), verification_token, verified_at (nullable), created_at. A partial unique index makes a verified domain unique across the whole deployment. Deleting the tenant cascades.
- `sso_connections` (phase 7): id, tenant_id, type (`oidc`), name, issuer (immutable), client_id, client_secret (nullable; encrypted by core with purpose `sso-client`, AAD = connection id), scopes, enabled, created_at, updated_at. Identities live in `accounts` with provider `sso:<connection id>`. Deleting the tenant cascades.
- Postgres: tables live in a dedicated schema (default `authloom`, configurable). MongoDB and SQLite: one collection or table per entity with a configurable prefix (default `authloom_`).

### 3.4 Security baseline

References: OWASP ASVS 4.0.3 (V2 Authentication, V3 Session Management, V4 Access Control), OWASP Password Storage and Session Management cheat sheets, OAuth 2.0 Security BCP (RFC 9700), OAuth 2.1 draft.

- Passwords: argon2id, OWASP parameters (memory 19 MiB, iterations 2, parallelism 1), rehash on sign-in when parameters change.
- All secret tokens: 256-bit CSPRNG, base64url, only SHA-256 hashes persisted, compared via hash lookup. With `cnsa2`: 384-bit and SHA-384 (P6.8).
- Single-use verification and reset tokens deleted atomically on consumption.
- Refresh token rotation with reuse detection (RFC 9700 §4.14): reusing a used token revokes the family.
- JWT: asymmetric by default (ES256; ES384, EdDSA and post-quantum ML-DSA-44/65/87 allowed; RS256 only as a verify-only key for migration), `kid` header, JWKS export, `iss`/`aud`/`exp`/`iat`/`jti` claims, small clock-skew tolerance. HS256 allowed for single-app setups. **[default]**
- Cookies (Express adapter): `HttpOnly`, `Secure` (in production), `SameSite=Lax`, `__Host-` prefix when possible.
- CSRF: SameSite=Lax cookies plus Origin header check on state-changing routes in the Express adapter; docs cover double-submit tokens for other setups.
- OAuth: PKCE S256 always, `state` and `nonce` validated, exact redirect URI match, issuer validation (via oauth4webapi).
- Uniform errors for sign-in failures; no user enumeration on sign-up conflict when `preventEnumeration` is on (sends "account exists" email instead). **[default: off for sign-up, on for reset]**
- Rate limiting hooks on all credential endpoints; disabled-user checks on every session validation.

### 3.5 Public API sketch (phase 1)

```ts
import { createAuthloom } from "authloom";
import { postgresAdapter } from "authloom/adapters/postgres";

const auth = createAuthloom({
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

`verifyAccessToken` accepts only first-party access tokens: header `typ: JWT`, no `client_id`, no ID-token claims. OIDC-provider access tokens (`typ: at+jwt`) are verified with `authloom/resource`.

Every access token of a user names what backs it: `al_rt` (the stored hash of the refresh token issued with it) or, for a client sign-in without a refresh token, `al_sid` (SHA-256 of the session id, SHA-384 with `cnsa2`). `extraClaims` cannot set any of these claims. With `jwt.checkRevocation` (the default), `verifyAccessToken`, userinfo and introspection require that refresh token to be unrevoked, or that session to be live, and refuse a token with neither claim. Unless the client is first-party, userinfo and introspection also require the user's consent to cover the token's scopes and to be the one the token was issued under (`al_con`, when it was given): consent withdrawn and given again does not bring older tokens back.

### 3.6 Testing

- Unit tests for every core service against the memory adapter.
- Shared adapter conformance suite run against memory and Postgres (Postgres tests run when `DATABASE_URL` is set; CI always sets it).
- Target: core coverage above 90%.

## 4. Decisions log

| Date | Question | Answer |
|------|----------|--------|
| 2026-12-02 | Should Authloom also be an OAuth/OIDC provider? | Yes, other apps sign in through it (phase 4). |
| 2026-12-02 | Databases after Postgres? | MongoDB. |
| 2026-12-02 | Sessions or JWT? | Both. |
| 2026-12-02 | Multi-tenant? | Yes: isolated users and roles per tenant. |
| 2026-12-02 | Frameworks? | Express and Next.js. |
| 2026-12-02 | v1 must-haves? | MFA, magic links, RBAC and passkeys. |
| 2026-12-02 | Package name | `authloom` (default, not yet confirmed). |
| 2026-12-17 | Keep RS256 as a signing algorithm? | No, RS256 is verify-only (PR #14, breaking). RS256 is an older algorithm (RSA PKCS#1 v1.5): bigger keys and signatures and slower signing than ES256 or EdDSA, and not quantum-safe. ES256 (default) and EdDSA cover classical signing and ML-DSA covers post-quantum signing, so RS256 is kept only so tokens already signed with it keep verifying during migration. `jwt.alg: "RS256"` and an active RS256 key in `jwt.keys` now fail with `CONFIG_ERROR`, and `generateKeyPairPem` no longer makes RSA keys. Migration: move the RSA key into `jwt.keys` as `{ privateKeyPem, alg: "RS256", status: "verify-only" }` next to a new active ES256 or ML-DSA key, and remove it after the longest token lifetime. Upstream IdPs that sign with RS256 (Google, Microsoft) and RS256 tokens checked by `authloom/resource` still verify. |
| 2026-12-26 | Password hashing in the `cnsa2` mode? | Stays Argon2id, which is not on the CNSA 2.0 list. The docs name it as the one exception that always applies. |
| 2026-12-29 | Sign with ES384? | Yes, opt-in (P6.9), for apps that are asked for P-384 and cannot use ML-DSA yet. ES256 stays the default: every JWT library supports it and it signs faster. |
| 2026-12-29 | Rewrite old hashes on use under `cnsa2: { existingData: "migrate" }`? | No. They keep working and are replaced when a token or secret is issued again. The adapters have no compare-and-set for these rows, so a rewrite could undo a secret rotation that runs at the same time. |

v1.0 ships when phases 1 to 4 are done.
