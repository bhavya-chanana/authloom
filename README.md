# authloom

[![CI](https://github.com/bhavya-chanana/authloom/actions/workflows/ci.yml/badge.svg)](https://github.com/bhavya-chanana/authloom/actions/workflows/ci.yml)
[![npm version](https://img.shields.io/npm/v/authloom.svg)](https://www.npmjs.com/package/authloom)
[![Latest release](https://img.shields.io/github/v/release/bhavya-chanana/authloom.svg)](https://github.com/bhavya-chanana/authloom/releases)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

Self-hosted authentication and authorization for Node.js. Use it for in-house auth inside one app, or run it as the OAuth 2.1 / OpenID Connect provider your other apps sign in through.

- Email + password (argon2id), database sessions and/or JWT access tokens with rotating refresh tokens and reuse detection. Sessions and refresh families end 30 days after they start (`session.absoluteTtlSeconds`, `refreshToken.absoluteTtlSeconds`); `signOut` revokes the refresh tokens minted from that session; access tokens (15 minutes by default) are refused as soon as the refresh token behind them is revoked or, without one, the session ends (disable, reset, sign-out), at the cost of a few reads per request; `jwt.checkRevocation: false` skips the reads. Services that verify with `authloom/resource` accept them until they expire
- Email verification, password reset, magic links (you send the email, authloom handles the tokens)
- MFA with TOTP and recovery codes; passkeys (WebAuthn), which also satisfy MFA
- RBAC per tenant with wildcard permissions and optional scoped assignments
- Isolated multi-tenancy: one deployment, many apps or orgs, each with its own users, roles and issuer
- OAuth login with Google, GitHub, Microsoft or any OIDC provider (PKCE, state, nonce, safe account linking)
- OAuth 2.1 / OIDC provider: authorization code + PKCE, refresh, client credentials, userinfo, revocation, introspection, logout, consent
- Databases: Postgres (15+), MongoDB (6+), SQLite (3.35+, via node:sqlite, bun:sqlite or better-sqlite3), in-memory for tests
- Frameworks: Express, Next.js App Router (any Fetch API runtime)
- API security: resource server for verifying access tokens in any API, signing key rotation, secret rotation with optional KMS envelope encryption

> Status: pre-release (0.x), published to npm. See [docs/SPEC.md](docs/SPEC.md) for the spec and roadmap.

**New here? Start with the [onboarding guide](docs/onboarding.md):** choose a mode (embedded, central login service, B2B), follow a runnable path, then use the production checklist and troubleshooting tables.

## Install

```bash
npm install authloom pg   # or: npm install authloom mongodb
```

Requires Node.js 20+ or Bun 1.5+. Post-quantum ML-DSA signing needs Node.js 24.7+ or Bun 1.5+. authloom is pre-release: versions below 1.0 may change between minor versions. A new version is published under the `next` tag first and becomes the default install (`latest`) later. Upgrading from 0.8.0 needs a few steps: see the [changelog](CHANGELOG.md).

## Core

```ts
import { Pool } from "pg";
import { createAuthloom, generateKeyPairPem } from "authloom";
import { postgresAdapter } from "authloom/adapters/postgres";

const adapter = postgresAdapter({ pool: new Pool({ connectionString: process.env.DATABASE_URL }) });
await adapter.migrate?.(); // tables live in the "authloom" schema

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

const signedUp = await auth.signUp({ email, password }); // { user, sessionToken, ... }, or { verificationRequired: true } where sign-in needs a verified email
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
await adapter.migrate?.(); // creates the unique indexes; run before first use

// SQLite: pass a synchronous driver. No extra dependency; node:sqlite (Node 22.5+), bun:sqlite (Bun) or better-sqlite3 all work.
import { DatabaseSync } from "node:sqlite"; // or: import Database from "better-sqlite3" / import { Database } from "bun:sqlite"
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

### B2B organizations

Invitations, sign-up policy, verified domains and auto-join, all per tenant. Management is programmatic; the only HTTP routes are `POST /invitations/accept` and `POST /discover`.

```ts
// Invitations: the token goes to your `hooks.sendInvitation`, and only a hash is stored.
const acme = auth.tenant("acme");
await acme.invitations.create({ email: "new@acme.com", roles: ["member"], invitedBy: admin.id, expiresInSeconds: 3 * 86400 }); // default 7 days
await acme.invitations.list({ status: "pending" });
await acme.invitations.resend(id); // new token and expiry, the old token stops working
await acme.invitations.revoke(id);
// Single use and atomic. Creates a user with a verified email, or adds the roles to the existing one.
// Only a newly created user gets a session. Any existing account (verified or not) joins and gets { signInRequired: true }: an invitation link is not a sign-in link.
// `password` only applies to a user this creates. A scrubbed unverified account signs in afterwards through a magic link or a password reset.
const result = await acme.invitations.accept(token, { password, name });

// Settings. signUpPolicy: "open" (default) | "invite-only" | "domain"
await auth.tenants.updateSettings("acme", {
  signUpPolicy: "domain",
  allowedDomains: ["acme.com"],
  autoJoin: { enabled: true, roles: ["member"] }, // roles for users whose email is verified and whose domain is verified for this tenant
});

// Verified domains: publish the TXT record, then verify. A verified domain belongs to one tenant in the whole deployment.
const { domain, txtRecord } = await acme.domains.add("acme.com"); // txtRecord: { name: "_authloom.acme.com", value: "authloom-verification=..." }
const { verified } = await acme.domains.verify(domain.id);
await auth.discover("bob@acme.com"); // { tenantId: "acme", ssoConnectionId: null } or null, to route a login page
```

The policy gates creating accounts only (password sign-up, magic links, OAuth); existing users keep signing in, and an invitation always works. Refusals throw `SIGNUP_NOT_ALLOWED` (403); a magic-link request for a refused address stays silent. Under `domain`, OAuth also needs a provider-verified email. `enforceSso` is enforced once the tenant has an enabled SSO connection (see Enterprise SSO below). Domain verification uses `node:dns` by default; pass `dns: { resolveTxt }` to the config to use your own resolver. Public mailbox domains (gmail.com and similar) cannot be claimed. Accepting an invitation or signing in with a magic link for an address that an unverified account already holds removes that account's password, second factors, passkeys, sessions, linked OAuth identities, user-bound API keys and unredeemed authorization codes first, the same defence OAuth linking uses. Attempts to accept are rate limited per IP (`invitation` action).

#### Enterprise SSO

Each tenant can add its own OIDC identity provider (Okta, Entra ID, Google Workspace, Keycloak, any issuer with discovery). It goes through the same PKCE, state, nonce, issuer and audience checks as the OAuth client, provisions users just in time into that tenant, and never reaches another tenant. SAML 2.0 is planned as a later plugin on the same connection model.

Discovery and key fetches use a guarded fetch: loopback, private, link-local and metadata addresses are refused, redirects are not followed, and it ignores `HTTPS_PROXY`. Set `sso: { allowPrivateNetwork: true }` for an on-prem IdP; a custom `sso.fetch` replaces the guard. `jwks_uri` must be https. Existing users are linked by verified email only at a domain verified to the tenant. Run `tenant.domains.recheck(id)` from a daily job (a definitive DNS miss drops the claim; a timeout keeps it). `POST /discover` is rate limited per client address (30/min).

```ts
const acme = auth.tenant("acme");
const conn = await acme.sso.create({
  name: "Okta",
  issuer: "https://acme.okta.com", // https, or http only for localhost; Entra's multi-tenant endpoints (common, organizations, consumers) are refused
  clientId: "…",
  clientSecret: "…", // optional (public client with PKCE); encrypted at rest with `secret` or `kms`, bound to the connection id, never returned
  tokenEndpointAuthMethod: "client_secret_basic", // default; "client_secret_post" if the IdP client is registered that way
  scopes: ["groups"], // default ["openid", "email", "profile"]; "openid" is always included
});
await acme.sso.list(); await acme.sso.get(conn.id);
await acme.sso.update(conn.id, { enabled: false, clientSecret: "rotated" }); // the issuer cannot change: create a new connection
await acme.sso.remove(conn.id); // idempotent; users keep their accounts but can no longer sign in through it

// Programmatic login (the Express and Next adapters do this for you, see below)
const { url, state } = await acme.sso.authorizationUrl(conn.id, { redirectUri: "https://app.example.com/api/auth/sso/<id>/callback" });
// keep `state` for this browser (signed, short-lived cookie), redirect to `url`, then:
const result = await acme.sso.callback(conn.id, { callbackUrl, state }, ctx); // like OAuth: a session, or an MFA challenge; plus isNewUser, profile
```

Provisioning, in order: a known identity (`sso:<connectionId>` account, unique per tenant and `sub`) signs in; otherwise the provider must return a usable email (`SSO_EMAIL_REQUIRED`, 400). A user with that email in this tenant is linked only if the provider says `email_verified` and either the user's email is verified or the email's domain is verified for this tenant; an unverified user is scrubbed first (password, second factors, passkeys, sessions, linked identities, API keys, authorization codes). Otherwise a user is created (verified when the provider verified the email) after the sign-up policy check, and auto-join applies.

With `enforceSso` on, at least one enabled connection, and an email at one of the tenant's verified domains: password sign-in, password sign-up, password change or set, reset, magic links, passkeys and social OAuth (including new accounts) are refused with `SSO_REQUIRED` (403, `connectionId` in the error details and in the HTTP body). Reset requests and magic-link requests stay silent and send nothing; reset tokens and magic links issued earlier stop working. Existing credentials stop working too, so every non-SSO user at those domains (admins included) is signed out on their next use: sessions are ended on next use, refresh tokens have their family revoked (`SSO_REQUIRED` from `auth.refresh`, `invalid_grant` from the provider, which also stops issuing codes and sessions for them), and `issueTokens`/`createSession` without `"sso"` in `amr` are refused. Only credentials whose `amr` includes `"sso"` stay valid; passing `"sso"` in `amr` to `createSession`, `issueTokens` or `completeSignIn` asserts an SSO sign-in, so only do that after one. An invitation is accepted (membership and roles are applied, the token is consumed) and then answers `SSO_REQUIRED`, since it cannot sign in; with a password it is refused up front and the token is kept. Not covered: API keys (govern them with user disable or SCIM deprovisioning) and access JWTs already issued (they expire within their TTL). A tenant cannot lock itself out: with no enabled connection nothing is enforced. `auth.discover(email)` returns the first enabled connection's id as `ssoConnectionId`.

HTTP: `GET /sso/:connectionId` starts a login (state in a signed `__Host-authloom.sso` cookie, plain `authloom.sso` without Secure, 10 minutes, bound to the tenant and connection) and `GET /sso/:connectionId/callback` finishes it, redirecting to `oauthRedirect.success` (with `?mfa=1` for MFA users: the mfaToken is in an HttpOnly cookie that `POST /mfa/verify` reads) or `oauthRedirect.failure` with `?error=<CODE>`. Register `${baseUrl}/sso/<connectionId>/callback` with the provider, where `baseUrl` is the `sso: { baseUrl }` option of `authloomExpress` / `authloomNext`; without it the callback is derived from the request URL (https, or http for localhost only). Config `sso: { fetch, allowInsecureRequests }` injects `fetch` and allows http issuers for tests and local development.

#### SCIM provisioning

`authloom/scim` is a SCIM 2.0 server (RFC 7643/7644) per tenant, as a Fetch API handler: `/ServiceProviderConfig`, `/ResourceTypes`, `/Schemas`, `/Users` and `/Groups` with list, `eq` filters, pagination, create, get, PUT, PATCH and DELETE. Point your identity provider (Okta, Entra ID, ...) at `https://your.app/api/t/acme/scim/v2` with a tenant API key whose scopes include exactly `scim` (a `*` key is refused).

```ts
import { createScimHandler } from "authloom/scim";
const { key } = await auth.tenant("acme").apiKeys.create({ name: "okta-scim", scopes: ["scim"] }); // show once to the admin
const scim = createScimHandler(auth, { basePath: "/api", exposeRole: (name) => name !== "owner", ip: (req) => req.headers.get("x-real-ip") });
// Next.js: app/api/t/[tenantId]/scim/v2/[[...path]]/route.ts
export const { GET, POST, PUT, PATCH, DELETE } = authloomScimNext(auth, { basePath: "/api", exposeRole: (name) => name !== "owner" }); // from "authloom/next"
// Express: app.use(authloomScimExpress(auth, { basePath: "/api", exposeRole: (name) => name !== "owner" }));                          // from "authloom/express"
```

- **Auth.** The tenant is in the path and the key must verify against exactly that tenant with the `scim` scope. Every failure (no key, unknown, wrong tenant, revoked, missing scope, unknown tenant) is the same 401; only rate limiting answers 429. Pass `ip` so failed attempts are counted per client. Use a dedicated key: it can change every user of the tenant and the members of every role. `exposeRole(name)` is required: it hides roles from SCIM, and a user who holds a hidden role cannot be changed, re-enabled or deleted through SCIM (pass `() => true` to expose every role). `metadata.scim` is reserved for SCIM state; `updateUser` leaves it alone. An unfiltered `/Users` list over 10,000 users answers 400 `tooMany` (`userName eq` and `externalId eq` filters are unaffected).
- **Users.** `userName` is the email (normalized, unique per tenant; non-email is 400 `invalidValue`); `emails` must match it. `displayName` and `name.formatted` are the user's name, `givenName`/`familyName` live in `metadata.scim`, `externalId` maps to `users.externalId`. Created users have a verified email and no password. `active: false` disables the user and revokes sessions and refresh tokens; `true` re-enables. Weak ETags (`W/"<updatedAt ms>"`) honour `If-Match`, checked atomically with the write, so of two concurrent writes naming the same version one gets 412. Changing `userName` voids password-reset, verification and magic-link tokens sent to the old address.
- **DELETE** deprovisions: disable, revoke sessions, refresh tokens and the user's API keys, remove role assignments, free `externalId`, and mark `metadata.scim.deletedAt`. The user then disappears from `/Users` and `/Groups` and answers 404, but the row (and the email) stays; provisioning the same email again re-activates that row after wiping its password, MFA, passkeys and linked accounts.
- **Groups** are tenant roles (`displayName` = role name, `members` = users holding it tenant-wide). POST creates a role without permissions, PATCH add/remove and PUT change members, DELETE deletes the role. Groups have no `externalId` (the filter matches nothing).
- **PATCH** accepts `add`/`replace`/`remove` in any letter case, pathless value objects (Okta), `"True"`/`"False"` strings and `members[value eq "id"]` removal (Entra). Attributes authloom does not store are ignored. Only `attr eq "value"` filters on `userName`, `externalId`, `displayName` are supported (others: 400 `invalidFilter`); pages are capped at 200, bodies at 1 MiB.
- **Events.** `scim.user.created|updated|deprovisioned`, `scim.group.created|updated|deleted`, each with the `apiKeyPublicId` of the caller. The key itself never appears.

### MFA and passkeys

```ts
const { factorId, otpauthUrl } = await auth.mfa.enrollTotp(userId); // show as QR
const { recoveryCodes } = await auth.mfa.confirmTotp(userId, factorId, code); // ends the user's sessions and refresh tokens; pass { keepSessionId: session.id } to keep the caller signed in (same for removeFactor, passkeys.remove)

// Passkeys need the `webauthn` option above, otherwise these throw CONFIG_ERROR.
const { challengeId, options } = await auth.passkeys.startRegistration(userId);
await auth.passkeys.finishRegistration(userId, challengeId, browserResponse);
```

## API keys

Machine-to-machine credentials, per tenant, owned by a user or by nobody (a service key). The key (`alk_<publicId>_<secret>`) is returned once by `create`; only a SHA-256 hash of the secret is stored (SHA-384 with `cnsa2`). Keys carry scopes and an optional expiry, are revocable, and track `lastUsedAt` (written at most once a minute).

```ts
const { apiKey, key } = await auth.apiKeys.create({ name: "ci", userId: user.id, scopes: ["posts:read"], expiresAt });
// show `key` to the user once; it cannot be recovered
const { userId, tenantId, scopes } = await auth.apiKeys.verify(key, { scopes: ["posts:read"], ip: req.ip });
await auth.apiKeys.list({ userId: user.id }); // never includes hashes
await auth.apiKeys.revoke(apiKey.id);

// Express: Authorization: Bearer alk_... or X-API-Key
app.get("/v1/posts", a.requireApiKey({ scopes: ["posts:read"] }), handler); // req.authloomApiKey (+ req.authloom for owned keys)
app.get("/v1/me", a.requireApiAuth(), handler); // API key or access token
// (`a` is the authloomExpress(...) router from the Express section below)
// Next.js: authHttp.withApiKey(handler, { scopes }) / authHttp.withApiAuth(handler, { scopes })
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

The redirect URIs must match where you mount the adapter: `/auth/oauth/<provider>/callback` for the Express example below, `/api/auth/oauth/<provider>/callback` for the Next.js one. Register those exact values with each provider.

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

Sign-in CAPTCHA: set `hooks.verifyCaptcha({ tenantId, token, ip, action })` (Turnstile, hCaptcha, reCAPTCHA; return `true` when valid). After `signIn.captchaAfter` (default 5) failed attempts for an email within `signIn.captchaWindowSeconds` (default 86400), `signIn` needs `ctx.captchaToken` (HTTP: a `captchaToken` field in the `/sign-in` body) and otherwise throws `CAPTCHA_REQUIRED` (401) before the password is checked. The CAPTCHA counter is one rate-limiter counter per email, identical for registered and unknown addresses (with `rateLimit.limiter: false` the step-up is off for everyone); it expires with the window, so after a success the next sign-in may still ask for a CAPTCHA. Attempts rejected for CAPTCHA do not count toward the lock. The lock uses a separate per-account count (atomic, before the password check; a success resets it). At `signIn.maxFailedAttempts` (default 10) `signIn.onMaxAttempts` applies: `"reset"` (default when a reset email can be sent, else `"none"`; locks password sign-in and emails a reset link via `hooks.sendSignInLockedEmail` or `hooks.sendPasswordResetEmail`; a completed reset unlocks), `"support"` (locked until `auth.unlockSignIn(userId)`) or `"none"` (never locks). Passkeys, magic links and SSO are not blocked. `rateLimit.limits[action]` takes one `{ limit, windowSeconds }` or an array of windows. Serverless: set `hooks.waitUntil` so detached mails finish after the response (Vercel: `waitUntil` from `@vercel/functions`; Next 15: `(p) => after(() => p)`; Cloudflare: `ctx.waitUntil`). See `docs/onboarding.md`.

Both adapters mount the same routes: `/sign-up`, `/sign-in`, `/mfa/*`, `/magic-link/*`, `/passkeys/*`, `/password/*`, `/email/*`, `/session`, `/token*`, `/oauth/:provider` and its callback, and `/sso/:connectionId` and its callback. Cookies (session, OAuth/SSO state, MFA continuation) are `__Host-` prefixed when secure, and state-changing requests need a same-origin `Origin` header or a Bearer token. Unexpected 500s and Origin rejections go to the `onError({ status, code, method, path, error })` option (default `console.error`; no bodies, cookies or headers); every 500, including `CONFIG_ERROR`, answers the generic `INTERNAL` body.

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

Client refresh tokens (`offline_access`) survive a normal sign-out, as OpenID Connect expects; `createProvider(auth, { revokeOnSignOut: true, ... })` ends them when the user signs out of the session that authorized them (not when it expires).

Discovery is at `{issuer}/.well-known/openid-configuration`; non-default tenants are served under `{issuer}/t/{tenantId}`. The login and consent pages stay yours: after your page signs the user in, send the browser back to `returnTo`.

## Protecting APIs

`authloom/resource` verifies authloom access tokens in any API, including APIs that don't run authloom. It needs only `jose` and is edge-safe (no `node:` imports).

```ts
import { createResourceServer } from "authloom/resource";

const rs = createResourceServer({
  issuer: "https://auth.example.com", // or an array, e.g. for per-tenant issuers
  audience: "api",
  jwksUri: "https://auth.example.com/.well-known/jwks.json", // or jwks: { keys } for a static key set
  // algorithms: ["ML-DSA-65"], // optional: pin accepted algs (e.g. post-quantum only)
  // cnsa2: true, // optional: accept only ML-DSA-87, for an issuer that runs with `cnsa2`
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

A retired verify-only key can carry `verifyUntil` (a Date or ISO string): after it the key is no longer trusted or published. ES256 is the default; `jwt.alg: "ES384"` signs with P-384 instead. For post-quantum ML-DSA set `jwt.alg: "ML-DSA-65"` (Node.js 24.7+) and see the migration guide in `docs/onboarding.md`.

**CNSA 2.0 algorithms (opt-in).** With `cnsa2`, authloom's own cryptography uses only algorithms on the NSA's CNSA 2.0 list, except password hashing, which stays Argon2id: ML-DSA-87 signatures, SHA-384 hashes, HMAC and HKDF, and AES-256-GCM. It is off by default, and nothing changes for apps that do not set it.

```ts
createAuthloom({
  adapter,
  secret: process.env.AUTHLOOM_SECRET!,
  cnsa2: { existingData: "migrate" }, // or "refuse"; required, there is no default
  jwt: { issuer, audience, alg: "ML-DSA-87", privateKeyPem: process.env.AUTHLOOM_PRIVATE_KEY! }, // Node.js 24.7+ or Bun 1.5+
});
```

Passkeys, TOTP codes, social login, enterprise SSO, the OIDC provider (PKCE S256) and `pwnedPasswords()` need algorithms that are not on the list. authloom refuses each of them with a `CONFIG_ERROR` unless you name it in `cnsa2.exceptions`. TLS, Node's own crypto library and the database connection stay outside authloom. Read [CNSA 2.0 algorithms](docs/onboarding.md#cnsa-20-algorithms) before you turn it on: it covers the rollout order, existing data and token size.

Rotate in four steps: (1) add the new key as `verify-only` and deploy, so the JWKS publishes it; (2) wait for JWKS caches to refresh (resource servers cache the key set); (3) make the new key `active` and the old one `verify-only`; (4) after the longest token lifetime has passed, remove the old key. `kid` defaults to the key's JWK thumbprint, so you don't need to name keys. The single `privateKeyPem` config keeps working.

**Stored secrets (TOTP secrets, OAuth provider tokens).** `secret` accepts `[current, ...previous]`. New values are written with the first secret; values written with an older one still decrypt and are re-encrypted with the current one the next time they are written (OAuth tokens on sign-in and refresh). Drop a previous secret only after its values have been rewritten. Values written by 0.8.0 keep decrypting after an upgrade and are rewritten in the current format the same way (TOTP secrets after the user's next successful code); newly written TOTP ciphertexts are bound to their tenant, user and factor. 0.8.0 cannot read values written by a newer version: update all instances together and do not roll back to it.

TOTP secrets written by 0.8.0 are encrypted but not bound until they are rewritten, and unbound ones are refused: those authenticator codes stop working. So for a database that ran 0.8.0, set `mfa: { unboundSecrets: "accept" }` in the same deploy as the upgrade. After every instance is upgraded, run `await auth.bindTotpSecrets({ dryRun: false })` from an admin script: it binds them in all tenants and returns `{ dryRun, checked, bound, duplicates, unreadable, skipped }` (ids only; `{ dryRun: true }` only reports). Repeat it until the lists are empty: `duplicates` hold the same secret, so one was copied, and nothing is bound while a value is `unreadable`. Only then remove the setting, so that anything still unbound is refused again, and run `auth.bindTotpSecrets()` once more as a check (without `"accept"` it is a dry run by default): remove what it lists, do not bind it. Steps and limits: [docs/onboarding.md](docs/onboarding.md#4-security-checklist-for-production).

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

## Deploy with Docker

The `Dockerfile` at the repo root packages the OIDC login service in `examples/auth-server` (non-root, read-only file system, `GET /healthz`). It reads `DATABASE_URL` (Postgres), `REDIS_URL` (shared rate limiter) and, in production, requires `AUTHLOOM_SECRET`, `AUTHLOOM_PRIVATE_KEY` and a mail transport for invitation and verification emails: `MAIL_FROM` plus `SMTP_URL` (any SMTP server; Amazon SES through its SMTP interface) or `RESEND_API_KEY`. Outside production, mail falls back to an outbox directory. If the database ran 0.8.0, set `MFA_UNBOUND_SECRETS=accept` with the upgrade until you have [bound its TOTP secrets](examples/README.md#binding-totp-secrets-from-080); without it, their codes are refused.

- Any VM or a laptop: [`deploy/docker-compose.yml`](deploy/docker-compose.yml) runs Caddy (automatic HTTPS), authloom, Postgres and Redis; copy [`deploy/.env.example`](deploy/.env.example) to `deploy/.env` and fill it in. Use `AUTH_DOMAIN=localhost` for a laptop.
- Azure Container Apps: [`deploy/azure-container-apps.md`](deploy/azure-container-apps.md), with costs.
- Revocation: userinfo and introspection refuse an access token once its refresh token is revoked or, without one, its session has ended (`CHECK_REVOCATION=0` turns that off). `REVOKE_ON_SIGN_OUT=1` makes a sign-out end the refresh tokens that apps hold too (see [`examples/README.md`](examples/README.md#configuration)).

## Development

```bash
npm install
DATABASE_URL=postgres://... MONGODB_URL=mongodb://... npm test   # each adapter's tests skip without its URL
npm run lint && npm run typecheck && npm run build
```

## Contributing

Bug reports, fixes and docs improvements are welcome. Read [CONTRIBUTING.md](CONTRIBUTING.md) for setup, commit style and how pull requests are reviewed. Everyone taking part follows the [Code of Conduct](CODE_OF_CONDUCT.md).

## Security

Please report vulnerabilities privately as described in [SECURITY.md](SECURITY.md), never in a public issue.

## License

authloom is open source under the [Apache License 2.0](LICENSE): free to use, change and ship, commercially or not, with the license and [NOTICE](NOTICE) kept alongside your copy.
