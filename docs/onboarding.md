# Onboarding: add authloom to your product

This guide takes you from an empty project to a production-ready setup. It has three runnable paths and a production checklist:

1. [Embedded library](#1-embedded-library): auth inside one app.
2. [Central login service](#2-central-login-service-oidc-provider): "Sign in with YourCompany" for several apps.
3. [B2B and multi-tenant](#3-b2b-and-multi-tenant): organizations, invitations, SSO and SCIM.
4. [Security checklist for production](#4-security-checklist-for-production)
5. [Troubleshooting](#5-troubleshooting)

It is a walkthrough, not a reference. The reference is the [README](../README.md) (feature list and API tour), the [spec](SPEC.md) (requirements and data model) and the types in `src/config.ts` and `src/types.ts`. Every API used below exists in the source; every TypeScript sample was typechecked against the built package.

## Choosing a mode

| You are building | Use | Start at |
| --- | --- | --- |
| One app (or API) that owns its users | Embedded library: `authloom` inside your server | [Section 1](#1-embedded-library) |
| Several of your own apps that should share one login | Central login service: authloom as OIDC provider, apps are clients | [Section 2](#2-central-login-service-oidc-provider) |
| A product sold to companies (orgs, invites, their IdP, provisioning) | B2B: one tenant per customer. Works on top of either mode | [Section 3](#3-b2b-and-multi-tenant) |
| An API that only needs to verify tokens | `authloom/resource`, no database | [1.12](#112-api-keys-and-protecting-your-api) |

Modes combine. A typical SaaS runs section 1 plus section 3. A company with a web app, a mobile backend and an admin tool runs section 2, and each of those apps is a section 1 or OIDC client app.

What authloom does not do, so you can plan for it:

- **SAML.** Not supported. Enterprise SSO is OIDC only (Okta, Entra ID, Google Workspace, Keycloak and anything else with OIDC discovery). SAML is planned as a later plugin.
- **Sending email or SMS.** authloom creates tokens and calls your hooks. You deliver the message.
- **UI.** There are no hosted pages or components. You build the forms; authloom serves a JSON API (Express, Next.js) or a plain function API.
- **An admin API or dashboard.** Tenants, clients, roles, SSO connections and API keys are managed programmatically (scripts, your own admin routes).
- **Infrastructure security.** TLS, WAF, bot detection and DDoS protection are yours. authloom encrypts only the secrets it stores, not your application data.

## Prerequisites

- Node.js 20 or newer, or Bun 1.5 or newer. SQLite through `node:sqlite` needs Node 22.5+; on Bun use `bun:sqlite`. The examples need Node 22.13+.
- A database: Postgres 15+, MongoDB 6+, SQLite 3.35+, or the in-memory adapter for tests.
- A TypeScript runner for the scripts below, for example `npm install -D tsx typescript @types/node @types/express`.

authloom is pre-release and published to npm (a new version gets the `next` tag first, then `latest`):

```bash
npm install authloom express pg
```

To try unreleased changes, build and pack a checkout of this repository instead:

```bash
git clone https://github.com/bhavya-chanana/authloom && cd authloom
npm ci && npm run build        # dist/ is not committed, so build before packing
npm pack                       # writes authloom-<version>.tgz

cd /path/to/your-app
npm install /path/to/authloom/authloom-*.tgz express pg
```

The examples in `examples/` link the checkout with `"authloom": "file:../.."` instead, which also works for local development.

Generate the two secrets you need. They are different things: `secret` encrypts and signs, the PEM key signs JWTs.

```bash
openssl rand -base64 48        # AUTHLOOM_SECRET (at least 32 characters)
```

```ts
// file: scripts/generate-signing-key.ts
import { generateKeyPairPem } from "authloom";

// ES256 PKCS#8 PEM. Store it in your secrets manager; paste it into an env var with "\n" for newlines.
const { privateKeyPem } = generateKeyPairPem("ES256");
console.log(privateKeyPem.trim().replace(/\n/g, "\\n"));
```

---

## 1. Embedded library

You will end with an Express (or Next.js) app that has sign-up, sign-in, sessions, optional JWTs, email flows, MFA, passkeys, social login, roles, API keys and a protected API.

### 1.1 Pick an adapter

| Adapter | Import | Use it for | Setup |
| --- | --- | --- | --- |
| Postgres 15+ | `authloom/adapters/postgres` | Production default. Tables in a dedicated schema (`authloom`). | `await adapter.migrate?.()` once per deploy |
| MongoDB 6+ | `authloom/adapters/mongodb` | If MongoDB is your database. No replica set needed. Needs the `mongodb` driver 7.8+ (Node.js 20.19+); earlier drivers have a critical SRV-validation advisory. | `await adapter.migrate?.()` creates the unique indexes |
| SQLite 3.35+ | `authloom/adapters/sqlite` | Single-node apps, small services, local development. You pass a synchronous driver (`node:sqlite`, `bun:sqlite` or `better-sqlite3`). | `await adapter.migrate?.()`, tables prefixed `authloom_` |
| Memory | `authloom/adapters/memory` | Tests and quick local trials. Data is gone on restart. | none |

All four pass the same conformance suite, so you can start on SQLite or memory and move to Postgres later by exporting your own data (there is no built-in cross-adapter migration).

`migrate` is optional on the `DatabaseAdapter` interface, so call it as `adapter.migrate?.()`. Postgres, MongoDB and SQLite each implement it.

This is the adapter module the rest of the guide imports. With no `DATABASE_URL` it falls back to memory in development, so you can run everything below without a database, and it refuses to do that in production.

```ts
// file: lib/adapter.ts
import { Pool } from "pg";
import type { DatabaseAdapter } from "authloom";
import { memoryAdapter } from "authloom/adapters/memory";
import { postgresAdapter } from "authloom/adapters/postgres";

function createAdapter(): DatabaseAdapter {
  if (process.env.DATABASE_URL) {
    // Pass `schema` to use something other than "authloom". Add ssl options to the Pool for managed Postgres.
    return postgresAdapter({ pool: new Pool({ connectionString: process.env.DATABASE_URL }) });
  }
  if (process.env.NODE_ENV === "production") throw new Error("DATABASE_URL is required in production");
  console.warn("DATABASE_URL is not set: using the in-memory adapter (data is lost on restart)");
  return memoryAdapter();
}

export const adapter = createAdapter();
```

The other adapters, as drop-in replacements for `lib/adapter.ts`:

```ts
// file: lib/adapter.sqlite.ts
import { DatabaseSync } from "node:sqlite"; // or: import Database from "better-sqlite3" / import { Database } from "bun:sqlite"
import { sqliteAdapter } from "authloom/adapters/sqlite";

export const adapter = sqliteAdapter({ database: new DatabaseSync(process.env.SQLITE_PATH ?? "auth.db") });
```

```ts
// file: lib/adapter.mongodb.ts
import { MongoClient } from "mongodb";
import { mongodbAdapter } from "authloom/adapters/mongodb";

const client = new MongoClient(process.env.MONGODB_URL ?? "mongodb://localhost:27017");
await client.connect(); // the adapter never connects the client for you
export const adapter = mongodbAdapter({ client, dbName: "app" });
```

Run migrations as a deploy step, not on every app start (it is safe to run concurrently, an advisory lock serializes Postgres migrations, but a failed migration should stop a deploy, not a pod):

```ts
// file: scripts/migrate.ts
import { adapter } from "../lib/adapter.js";

await adapter.migrate?.();
console.log("authloom migrations applied");
```

Postgres also offers two other ways to migrate. Pick one and stick with it:

- `runMigrations(pool, { schema })`, exported from `authloom/adapters/postgres`, applies the same pending migrations.
- `migrations/*.sql` in the package mirror each migration, for teams that run SQL through their own tooling (Flyway, Atlas, Prisma Migrate). Apply them in order (`0001_init.sql` to `0008_authorization_code_session.sql`), before you deploy the version that needs them (0007 comes with the absolute lifetimes: without it, issuing tokens and signing out fail; without 0008 the OIDC provider cannot issue codes); they are written with `IF NOT EXISTS` so replays are harmless.

### 1.2 Create the authloom instance

Environment helpers first. PEM keys in env vars usually have their newlines escaped, so `pem()` restores them.

```ts
// file: lib/env.ts
export function required(name: string): string {
  const value = process.env[name];
  if (!value) throw new Error(`Missing environment variable ${name}`);
  return value;
}

/** PEM keys in env vars usually have their newlines escaped as \n. */
export const pem = (name: string): string => required(name).replace(/\\n/g, "\n");
```

A development mail stub. authloom never sends mail: it hands you a token and you send it. Swap this for SES, Postmark, Resend or nodemailer. It refuses to run in production on purpose, because these messages contain live tokens that must not end up in logs.

```ts
// file: lib/mail.ts
export async function sendMail(to: string, subject: string, body: string): Promise<void> {
  if (process.env.NODE_ENV === "production") {
    throw new Error("lib/mail.ts: connect a mail provider before going to production");
  }
  console.log(`[mail] to=${to} subject=${subject}\n${body}\n`); // development only: the body holds a live token
}
```

Now the instance:

```ts
// file: lib/authloom.ts
import { createAuthloom } from "authloom";
import { adapter } from "./adapter.js";
import { pem, required } from "./env.js";
import { sendMail } from "./mail.js";

export const APP_URL = process.env.APP_URL ?? "http://localhost:3000";

/**
 * Where a tenant's users open their links. Single-tenant apps only ever see the default tenant, which lives on
 * APP_URL. Section 3 serves tenant <id> at <id>.<TENANT_DOMAIN> (same scheme and port as APP_URL), and a token
 * only works on its own tenant's host, so a mailed link must go back there.
 */
export function appUrlFor(tenantId: string): string {
  if (tenantId === "default") return APP_URL;
  const domain = process.env.TENANT_DOMAIN;
  if (!domain) throw new Error(`Set TENANT_DOMAIN to send links for tenant ${tenantId}`);
  const url = new URL(APP_URL);
  url.hostname = `${tenantId}.${domain}`;
  return url.origin;
}

const link = (tenantId: string, path: string, token: string): string =>
  `${appUrlFor(tenantId)}${path}?token=${encodeURIComponent(token)}`;

export const auth = createAuthloom({
  adapter,

  // At least 32 characters. Encrypts TOTP secrets, stored OAuth tokens and SSO client secrets.
  // Rotate with [newSecret, oldSecret] (see section 4).
  secret: required("AUTHLOOM_SECRET"),

  // Needed for JWT access tokens (issueTokens, refresh, verifyAccessToken) and for the OIDC provider.
  // Pure cookie-session apps can leave `jwt` out. `issuer` is just a string that verifiers must agree on.
  jwt: {
    issuer: APP_URL,
    audience: "api",
    privateKeyPem: pem("AUTHLOOM_PRIVATE_KEY"), // or `keys: [...]` for rotation, see section 4
  },

  // Required for passkeys. Per tenant, so a ceremony on a tenant's host (section 3) checks that host as RP ID and origin.
  webauthn: (tenantId) => {
    const origin = appUrlFor(tenantId);
    return { rpId: new URL(origin).hostname, rpName: "Example", origins: [origin] };
  },

  // authloom generates tokens and calls these; you deliver. Each link points at a PAGE of yours that POSTs the
  // token back (authloom has no GET routes that consume tokens, so mail scanners that prefetch links cannot burn them).
  hooks: {
    sendVerificationEmail: ({ tenantId, user, token }) =>
      sendMail(user.email, "Verify your email", link(tenantId, "/verify-email", token)),
    sendPasswordResetEmail: ({ tenantId, user, token }) =>
      sendMail(user.email, "Reset your password", link(tenantId, "/reset-password", token)),
    sendMagicLink: ({ tenantId, email, token }) => sendMail(email, "Your sign-in link", link(tenantId, "/magic-link", token)),
    sendInvitation: ({ tenantId, invitation, token }) =>
      sendMail(invitation.email, "You are invited", link(tenantId, "/accept-invite", token)),
  },

  magicLink: { allowSignUp: false }, // true lets a magic link create the account for an unknown address
  emailVerification: { requireVerifiedEmail: false }, // true blocks every sign-in until verified; sign-up then gives no session
});
```

What each option does and when it is required:

- `secret` or `kms`: required for MFA, `storeTokens` OAuth, and SSO client secrets. Without them those features throw `CONFIG_ERROR`.
- `jwt`: required for `issueTokens`, `refresh`, `verifyAccessToken`, the JWKS route and the OIDC provider. Calls that need it throw `CONFIG_ERROR` ("Token mode requires the `jwt` config option").
- `refreshToken.reuseIntervalSeconds` (default `0`): grace window for multi-tab clients. Presenting an already-rotated refresh token again within this many seconds of its first rotation returns a fresh rotation (a sibling token from the same parent) instead of revoking the family. Applies to `auth.refresh` and the OIDC provider's `refresh_token` grant. Anyone holding the old token can also refresh inside the window, so keep it to a few seconds. `0` is strict RFC 9700: any reuse revokes the family.
- `session.absoluteTtlSeconds` and `refreshToken.absoluteTtlSeconds` (default 30 days, or the sliding TTL if that is longer): a session or refresh-token family ends this long after it started, however often it is used or rotated; sliding extension stops at that end. They must be positive numbers (`CONFIG_ERROR` otherwise). A refresh family counts from the sign-in, so by default it lasts at least as long as the session may. If you set the refresh value shorter than the session's, an older sign-in must sign in again to get tokens: `POST /token` answers 403 `REAUTH_REQUIRED` (`issueTokens` throws `LOGIN_REQUIRED`), and the OIDC provider sends an `offline_access` request to your login page. The refresh setting also caps the OIDC provider's refresh tokens.
- `jwt.checkRevocation` (default `true`): verify access tokens against the database, so sign-out, sign-out everywhere, disabling, deleting, a password change or reset, the first email verification, an MFA or passkey change that ends other sessions, refresh-token reuse or revocation and newly enforced SSO end them at once (`INVALID_TOKEN`) instead of when they expire. It covers `auth.verifyAccessToken`, `requireAuth`, `requireApiAuth`, `getAuth`/`withAuth` and the OIDC provider's userinfo and introspection. `false` turns it off; `auth.verifyAccessToken(token, { checkRevocation: true })` or `false` overrides it for one call, for example to check only on sensitive routes. The cost is a few indexed reads per Bearer request (the refresh token issued with it, the user, the tenant), about the same as a cookie session. Services that verify with `authloom/resource` cannot see the database and still accept a token until it expires. Access tokens issued by 0.8.0 are refused: clients refresh and carry on, but an app without a refresh token has to send the user through sign-in again, and so does one whose sign-in was in progress during the deploy. To avoid that, set `false` with the upgrade and remove it once those tokens have expired (20 minutes after the last 0.8.0 instance has stopped, with the default lifetime). For apps that do not ask for `offline_access`, userinfo and introspection need to know the session: if you call the provider yourself, pass `sessionId` in `ProviderSessionInfo`, and if you wrote your own database adapter, store `AuthorizationCode.sessionId`. Otherwise they refuse those access tokens. Turn on the provider's `revokeOnSignOut` ([2.3](#23-tokens)) only after this version runs on every instance.
- `webauthn`: required for passkeys.
- Each `hooks.send*` is required by the feature that uses it. Calling `magicLinks.request` without `sendMagicLink` throws `CONFIG_ERROR`. A failing `sendVerificationEmail` during sign-up is logged and swallowed so sign-up still succeeds.
- `kms` (envelope encryption) replaces `secret` for new values. See [section 4](#4-security-checklist-for-production).

### 1.3 Mount on Express

```ts
// file: server.ts
import express from "express";
import { authloomExpress } from "authloom/express";
import { auth } from "./lib/authloom.js";
import { required } from "./lib/env.js";

const a = authloomExpress(auth, {
  // HMAC key for the short-lived OAuth/SSO state cookies (at least 32 characters). Can equal AUTHLOOM_SECRET.
  secret: required("AUTHLOOM_SECRET"),
  oauthRedirect: { success: "/", failure: "/login?error=oauth" }, // where social and SSO logins end up
});

const app = express();
app.set("trust proxy", 1); // number of reverse proxies in front of you; remove if there is none (section 4)

app.use("/auth", a.router); // authloom's JSON API lives under /auth

app.get("/api/me", a.requireAuth(), (req, res) => {
  res.json({ user: req.authloom?.user });
});

app.use(a.errorHandler()); // turns AuthloomError into { error: { code, message } } with the right status

app.listen(3000, () => console.log("listening on http://localhost:3000"));
```

Run it (`tsx` loads `.env` with `--env-file`):

```bash
export AUTHLOOM_SECRET="$(openssl rand -base64 48)"
export AUTHLOOM_PRIVATE_KEY="$(npx tsx scripts/generate-signing-key.ts)"
npx tsx scripts/migrate.ts          # only needed with DATABASE_URL
npx tsx server.ts
```

Smoke test with curl. curl sends no `Origin` header, so the CSRF check lets it through; browsers send one.

```bash
curl -si -c jar -H 'content-type: application/json' \
  -d '{"email":"ada@example.com","password":"correct horse battery"}' localhost:3000/auth/sign-up
curl -s -b jar localhost:3000/auth/session
curl -s -b jar localhost:3000/api/me
curl -si -b jar -X POST localhost:3000/auth/sign-out
curl -si -b jar localhost:3000/api/me          # 401 UNAUTHENTICATED
```

The router `a.router` mounts these routes (paths are relative to where you mount it):

| Route | Auth | Body or notes |
| --- | --- | --- |
| `POST /sign-up` | none | `{ email, password, name? }` → 201 `{ user }` and the session cookie. When verification is required (below): 202 `{ verificationRequired: true }`, no cookie, the same for taken addresses |
| `POST /sign-in` | none | `{ email, password }` → 200 `{ mfaRequired: false, user }` + cookie, or `{ mfaRequired: true, mfaToken, methods, expiresAt }` and no cookie |
| `POST /mfa/verify` | `mfaToken` | `{ mfaToken, code }` or `{ mfaToken, recoveryCode }` → cookie. After an OAuth/SSO login leave `mfaToken` out: it is read from the MFA cookie |
| `POST /sign-out`, `POST /sign-out-everywhere` | cookie | clears the cookie and revokes the refresh tokens minted from that session via `/token`; the second revokes every session and refresh token |
| `GET /session` | cookie | `{ user, session: { id, expiresAt } }` |
| `POST /token`, `POST /token/refresh`, `POST /token/revoke`, `GET /.well-known/jwks.json` | cookie / refresh token | JWT mode, see [1.5](#15-sessions-or-jwt) |
| `POST /email/verify-request`, `POST /email/verify` | cookie (or `{ email }` signed out) / token | The second takes `{ token, refreshToken? }`: an app sends its refresh token to stay signed in. [1.6](#16-email-verification-and-password-reset) |
| `POST /password/reset-request`, `/password/reset`, `/password/change`, `/password/set` | mixed | [1.6](#16-email-verification-and-password-reset) |
| `POST /magic-link/request`, `POST /magic-link/verify` | none | [1.7](#17-magic-links) |
| `POST /mfa/totp/enroll`, `/mfa/totp/confirm`, `GET /mfa/factors`, `DELETE /mfa/factors/:id`, `POST /mfa/recovery-codes` | cookie | [1.8](#18-mfa-totp-and-recovery-codes) |
| `POST /passkeys/register/options`, `/passkeys/register/verify`, `/passkeys/authenticate/options`, `/passkeys/authenticate/verify`, `GET /passkeys`, `PATCH`/`DELETE /passkeys/:id` | cookie / none (register options/delete: cookie + step-up) | [1.9](#19-passkeys) |
| `GET /oauth/:provider`, `GET /oauth/:provider/callback` | none | [1.10](#110-social-login-oauth) |
| `GET /sso/:connectionId`, `GET /sso/:connectionId/callback` | none | [section 3](#3-b2b-and-multi-tenant) |
| `POST /invitations/accept`, `POST /discover` | none | [section 3](#3-b2b-and-multi-tenant) |

Cookies: `__Host-authloom.session` when Secure (the default unless `NODE_ENV` is `development` or `test`; an unset `NODE_ENV` counts as production), plain `authloom.session` otherwise. `HttpOnly`, `SameSite=Lax`, 30-day sliding expiry (extended when older than a day). Override with the `cookie` option (`name`, `secure`, `sameSite`, `domain`, `path`).

A small typed fetch helper for your frontend. Every browser sample below uses it.

```ts
// file: web/auth-client.ts
export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    readonly connectionId?: string, // set for SSO_REQUIRED
  ) {
    super(message);
  }
}

/** Calls authloom's HTTP API. Errors carry the authloom error code, e.g. INVALID_CREDENTIALS. */
export async function api<T = unknown>(path: string, init: { method?: string; body?: unknown } = {}): Promise<T> {
  const res = await fetch(`/auth${path}`, {
    method: init.method ?? (init.body === undefined ? "GET" : "POST"),
    credentials: "same-origin",
    headers: init.body === undefined ? {} : { "content-type": "application/json" },
    ...(init.body === undefined ? {} : { body: JSON.stringify(init.body) }),
  });
  if (res.status === 204) return undefined as T;
  const data = (await res.json().catch(() => ({}))) as { error?: { code?: string; message?: string; connectionId?: string } };
  if (!res.ok) {
    const e = data.error ?? {};
    throw new ApiError(res.status, e.code ?? "UNKNOWN", e.message ?? res.statusText, e.connectionId);
  }
  return data as T;
}
```

Sign-up and sign-in from the browser:

```ts
// file: web/login.ts
import { api, ApiError } from "./auth-client.js";

type User = { id: string; email: string; name: string | null };
type SignIn = { mfaRequired: false; user: User } | { mfaRequired: true; mfaToken: string; methods: string[] };

/** Resolves to the user, or null when the address must be confirmed first (HTTP 202, no session yet). */
export async function signUp(email: string, password: string): Promise<User | null> {
  return (await api<{ user?: User }>("/sign-up", { body: { email, password } })).user ?? null;
}

export async function signIn(email: string, password: string): Promise<SignIn> {
  try {
    return await api<SignIn>("/sign-in", { body: { email, password } });
  } catch (e) {
    // INVALID_CREDENTIALS: the same answer for unknown email and wrong password.
    // SSO_REQUIRED: this tenant wants SSO; send the user to /auth/sso/<connectionId> (section 3).
    // RATE_LIMITED: show "try again later" (see the Retry-After header).
    if (e instanceof ApiError && e.code === "SSO_REQUIRED" && e.connectionId) {
      location.assign(`/auth/sso/${e.connectionId}`);
    }
    throw e;
  }
}
```

Passwords: argon2id, 15 to 256 characters by default (Unicode code points after NFKC; `minLength` can be lowered to 8, never below). Tune with `password: { minLength, maxLength, validate }`. `validate` is where a breached-password lookup goes: `validate: await pwnedPasswords()` adds the check NIST asks for; it calls the Pwned Passwords range API and only a 5-character SHA-1 prefix leaves the server.

Your own routes can be protected three ways: `a.requireAuth()` (cookie or Bearer access token, 401 otherwise), `a.optionalAuth()`, and `a.requirePermission("posts:publish")` (RBAC, see [1.11](#111-rbac)). `requireAuth` also applies the CSRF origin check to cookie-authenticated unsafe methods, so your own `POST` routes are covered.

### 1.4 Mount on Next.js (App Router)

The Next.js adapter is built on the Fetch API (`Request`/`Response`), so it works in any runtime that has them. It needs the Node.js runtime because of argon2 and database drivers.

Next.js resolves TypeScript imports without the `.js` extension that the samples above use for Node, and its build stops at `Can't resolve './env.js'`. In a Next.js project, drop the extension from the relative imports in the files you copied:

```bash
perl -pi -e 's/(from "\.[^"]*)\.js"/$1"/' lib/*.ts
```

```ts
// file: lib/auth-http.ts
import { authloomNext } from "authloom/next";
import { auth } from "./authloom";
import { required } from "./env";

export const authHttp = authloomNext(auth, {
  secret: required("AUTHLOOM_SECRET"),
  basePath: "/api/auth", // where the catch-all route below is mounted (this is the default)
  oauthRedirect: { success: "/", failure: "/login?error=oauth" },
  // Fetch requests carry no client IP. Give it from a header your platform sets and you trust (section 4).
  // Without it per-IP rate limits are off (sign-up has no other limit), and authloomNext logs a warning.
  ip: (req) => req.headers.get("x-real-ip"),
});
```

```ts
// file: app/api/auth/[...authloom]/route.ts
import { authHttp } from "@/lib/auth-http";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const { handler } = authHttp;
export { handler as GET, handler as POST, handler as PATCH, handler as DELETE, handler as OPTIONS };
```

Server components, server actions and route handlers:

```ts
// file: app/api/me/route.ts
import { authHttp } from "@/lib/auth-http";

// withAuth: 401 when signed out; pass { permission } to require an RBAC permission as well.
export const GET = authHttp.withAuth((_req, { authloom }) => Response.json({ userId: authloom.userId }));
```

```ts
// file: app/dashboard/page.tsx
import { cookies } from "next/headers";
import { redirect } from "next/navigation";
import { authHttp } from "@/lib/auth-http";

export default async function Dashboard() {
  const session = await authHttp.getSession({ cookies: (await cookies()).toString() });
  if (!session) redirect("/login");
  return <p>Signed in as {session.user.email}</p>;
}
```

Redirecting signed-out visitors. Next.js 16 runs `proxy.ts` before a request, on the Node.js runtime. In `mode: "cookie"` the helper only checks that a session cookie is present. That is a convenience redirect, not a security boundary: always validate again with `getSession` or `withAuth` where the data is read.

```ts
// file: proxy.ts
import { NextResponse } from "next/server";
import type { NextRequest } from "next/server";
import { authHttp } from "@/lib/auth-http";

const guard = authHttp.middleware({ mode: "cookie", protect: (p) => p.startsWith("/dashboard"), redirectTo: "/login" });

export async function proxy(req: NextRequest) {
  return (await guard(req)) ?? NextResponse.next();
}
```

On Next.js 15 the file is `middleware.ts` and the function is `middleware`. That file runs on the Edge runtime by default, where argon2 and database drivers do not run, and `lib/auth-http.ts` imports both: add `export const config = { runtime: "nodejs" }` (stable since 15.5), or create the helper from a module that does not import `lib/authloom`.

The HTTP API is the same as the Express one, mounted under `basePath` (`/api/auth/sign-in`, and so on). Use the same browser helper with `fetch("/api/auth" + path)`.

### 1.5 Sessions or JWT

You can use either or both.

**Sessions (cookies).** The browser holds an opaque token; only its SHA-256 hash is stored (SHA-384 with [`cnsa2`](#cnsa-20-algorithms)). Right for server-rendered apps and SPAs on the same site. Sessions slide: 30 days by default, extended when more than a day old, but never past `session.absoluteTtlSeconds` after sign-in (default 30 days). They are individually revocable (`signOut`, `signOutEverywhere`); `signOut` also revokes the refresh tokens minted from that session via `/token`. Confirming or removing an MFA factor, or removing a passkey, ends the user's other sessions and all their refresh tokens (`keepSessionId` option keeps one session; the HTTP routes keep the caller's, direct callers must pass it or the current session ends too). All of these, a password change or reset, disabling and signing out everywhere also cancel what is still pending: authorization codes, MFA challenges, magic links and password-reset links.

**JWT access tokens plus refresh tokens.** Right for mobile apps, third-party API clients, and services that verify tokens without calling you. Access tokens last 15 minutes by default and are verified by signature (JWKS). Refresh tokens last 30 days, rotate on every use (the family ends at `refreshToken.absoluteTtlSeconds`, default 30 days), and reuse of a used token revokes the whole family (`TOKEN_REUSED`). After sign-out, disable or reset, authloom refuses the access tokens too, unless you turn off `jwt.checkRevocation` ([1.2](#12-create-the-authloom-instance)); services that verify them on their own (`authloom/resource`) accept them until they expire. Refresh is refused for disabled users. Sign-out ends only tokens tied to that session: `POST /token` ties them, `issueTokens` does when you pass `sessionId`.

Token-only login for a mobile client (no cookie kept on the device):

```ts
// file: routes/token-login.ts
import express from "express";
import type { Response } from "express";
import { auth } from "../lib/authloom.js";
import type { SessionResult } from "authloom";

export const tokenRoutes = express.Router();
tokenRoutes.use(express.json());

/** Turns a finished sign-in into a token pair and drops the cookie session it came with. */
async function issue(res: Response, r: SessionResult) {
  const tokens = await auth.issueTokens(r.user.id, undefined, { amr: r.session.amr, authTime: r.session.createdAt });
  await auth.signOut(r.sessionToken);
  res.json({ ...tokens, user: r.user });
}

// Express 5 forwards rejected promises to the error handler. On Express 4 wrap the handlers in try/catch + next(err).
tokenRoutes.post("/login", async (req, res) => {
  const ctx = { ip: req.ip ?? null, userAgent: req.get("user-agent") ?? null };
  const r = await auth.signIn({ email: String(req.body.email), password: String(req.body.password) }, ctx);
  if (r.mfaRequired) return void res.json({ mfaRequired: true, mfaToken: r.mfaToken, methods: r.methods });
  await issue(res, r);
});

tokenRoutes.post("/login/mfa", async (req, res) => {
  const { mfaToken, code } = req.body as { mfaToken: string; code: string };
  await issue(res, await auth.mfa.verifySignIn(mfaToken, { code }));
});

tokenRoutes.post("/refresh", async (req, res) => {
  res.json(await auth.refresh(String(req.body.refreshToken))); // TOKEN_REUSED if the token was already used (outside refreshToken.reuseIntervalSeconds)
});

tokenRoutes.post("/logout", async (req, res) => {
  await auth.revokeRefreshToken(String(req.body.refreshToken)); // revokes the whole family
  res.status(204).end();
});
```

Mount it with `app.use("/api/mobile", tokenRoutes)`. The access token then works as `Authorization: Bearer <token>` against `a.requireAuth()`, `a.requirePermission(...)`, and `authHttp.withAuth(...)`, in the same app.

Web apps that already have a cookie session can get a token pair with `POST /auth/token` (cookie required) and rotate it with `POST /auth/token/refresh`.

Verify a token in the same process with `auth.verifyAccessToken(token)`: it rejects tokens of other tenants. To verify in another service, see [1.12](#112-api-keys-and-protecting-your-api).

### 1.6 Email verification and password reset

The hooks are already configured in `lib/authloom.ts`. The flow:

1. Sign-up calls `hooks.sendVerificationEmail` automatically (disable with `emailVerification: { sendOnSignUp: false }`). Resend with `POST /auth/email/verify-request` (rate limited): signed in it needs no body; without a session send `{ "email": "…" }` (always 204, mail goes only to an existing unverified user; this is how a user whose first email was lost finishes sign-up when verification is required). Word the email so that someone who did not sign up knows to ignore it.
2. The email links to your page `/verify-email?token=...`. That page POSTs the token to `POST /auth/email/verify` and shows the result. Tokens are single use and expire after 24 hours.
3. Password reset: `POST /auth/password/reset-request` with `{ email }` always answers 204, whether or not the address exists. The link goes to `/reset-password?token=...`, whose form POSTs `{ token, password }` to `POST /auth/password/reset`. The reset revokes every session and refresh token. Tokens last 1 hour.

```ts
// file: web/email-flows.ts
import { api } from "./auth-client.js";

/** The /verify-email page: read ?token= and confirm. */
export async function confirmEmail(token: string): Promise<void> {
  await api("/email/verify", { body: { token } }); // INVALID_TOKEN or TOKEN_EXPIRED: offer to resend
}

export async function requestReset(email: string): Promise<void> {
  await api("/password/reset-request", { body: { email } }); // always succeeds: say "if the address exists, we sent a link"
}

/** The /reset-password page. */
export async function resetPassword(token: string, password: string): Promise<void> {
  await api("/password/reset", { body: { token, password } }); // WEAK_PASSWORD, INVALID_TOKEN, TOKEN_EXPIRED
}

/** Signed in: change the password. The current session stays, all others are revoked. */
export async function changePassword(currentPassword: string, newPassword: string): Promise<void> {
  await api("/password/change", { body: { currentPassword, newPassword } });
}
```

Accounts without a password (social, passkey, magic link) can add one with `POST /auth/password/set`, which needs a recent sign-in (see step-up in [1.8](#18-mfa-totp-and-recovery-codes)).

`requireVerifiedEmail: true` blocks every sign-in path (password, passkey, OAuth with an unverified provider email) with `EMAIL_NOT_VERIFIED` (403) until the address is verified. A tenant with `signUpPolicy: "domain"` behaves the same, since its sign-up checks the address's domain, not the inbox. In that mode `signUp` creates no session and answers `{ verificationRequired: true }` (HTTP 202) for new and already registered addresses alike, so the sign-up answer does not reveal which addresses have accounts. A sign-in attempt right after sign-up can still tell the two apart (`EMAIL_NOT_VERIFIED` for the account just created, `INVALID_CREDENTIALS` otherwise); this is a known trade-off shared by most identity providers, and the sign-up and sign-in rate limits plus the CAPTCHA step-up keep it slow. Without it, sign-up signs the user in and a taken address answers `EMAIL_TAKEN`, which does reveal that the address is registered. Magic links and verified social identities verify the address by themselves. A user who requests a password reset also verifies the address when completing it.

Whatever the setting, a user whose email is not verified cannot register a passkey, enrol TOTP or create an API key (`EMAIL_NOT_VERIFIED`, 403), and the first verification ends every other session and refresh token the user had before: someone who registered an address they do not own cannot leave a foothold behind. The session of the browser that opens the link stays signed in (`POST /email/verify` with the session cookie, or `auth.verifyEmail(token, { keepSessionId })`), so a person who verifies where they signed up is not signed out; opening the link on another device means signing in once more on the first one. An app that holds tokens instead of a cookie stays signed in by sending its refresh token along (`POST /email/verify` with `{ token, refreshToken }`, or `auth.verifyEmail(token, { keepRefreshToken })`). Users can always end every session with `POST /sign-out-everywhere`.

**Mobile apps.** Make the link in the email open your app (Universal Links on iOS, App Links on Android), and have the app itself call `POST /email/verify` with the token from the link and the refresh token it has stored. If the link opens in the phone's browser instead, the address is verified but the app is signed out.

- Send the newest refresh token, and let a refresh that is under way finish first: a token that was already used keeps nothing. Neither does one that is revoked, expired, another user's or an OAuth client's (from `/oauth2/token`). The answer does not say so; the app finds out at its next API call or refresh (`INVALID_TOKEN`).
- Take the refresh token from the app's own storage, never from the link.
- The refresh token is not used up: keep it and go on refreshing as before.
- To sign the app out later, call `POST /token/revoke` with its refresh token. Tokens that came from a session through `POST /token` outlive that session here, so `POST /sign-out` no longer ends them, unless the app sent its session cookie to `/email/verify` too.

Completing a password reset on an unverified account first removes everything its registrant set up (second factors, passkeys, linked identities, API keys, sessions), as magic links do.

### 1.7 Magic links

Passwordless sign-in by email. The hook is configured; set `magicLink.allowSignUp: true` if a link should also create accounts for unknown addresses (off by default). Links last 15 minutes, are single use, and using one verifies the email.

```ts
// file: web/magic-link.ts
import { api } from "./auth-client.js";

type Result = { mfaRequired: false; user: { id: string } } | { mfaRequired: true; mfaToken: string };

export async function sendMagicLink(email: string): Promise<void> {
  await api("/magic-link/request", { body: { email } }); // always 204; sends nothing for unknown or blocked addresses
}

/** The /magic-link page that the email points to. */
export async function finishMagicLink(token: string): Promise<Result> {
  return api<Result>("/magic-link/verify", { body: { token } }); // MFA users get mfaRequired: true
}
```

### 1.8 MFA (TOTP and recovery codes)

TOTP (RFC 6238: SHA-1, 6 digits, 30 s, plus or minus one step) with ten single-use recovery codes. It needs `secret` (or `kms`) because the TOTP secret is encrypted at rest. `mfa: { issuer: "YourApp" }` sets the label shown in authenticator apps.

After `rateLimit.limits.mfaFailure` wrong codes (default 20 a day) the user gets `RATE_LIMITED` for the rest of the window, even with a correct code; watch for `rate_limited` events with `action: "mfaFailure"`. A new sign-in replaces the user's pending MFA challenge. A custom limiter must implement `peek`, or wrong codes are counted but never blocked up front.

```ts
// file: web/mfa.ts
import { api } from "./auth-client.js";

/** Settings page, step 1: show `otpauthUrl` as a QR code (any QR library) and `secret` for manual entry. */
export async function startTotp() {
  return api<{ factorId: string; secret: string; otpauthUrl: string }>("/mfa/totp/enroll", { method: "POST", body: {} });
}

/** Step 2: the user types the first code. MFA is now on. Show the recovery codes once. */
export async function confirmTotp(factorId: string, code: string): Promise<string[]> {
  return (await api<{ recoveryCodes: string[] }>("/mfa/totp/confirm", { body: { factorId, code } })).recoveryCodes;
}

/** At sign-in, when POST /sign-in answered { mfaRequired: true, mfaToken }. */
export async function finishSignIn(mfaToken: string, input: { code: string } | { recoveryCode: string }) {
  return api<{ mfaRequired: false; user: { id: string } }>("/mfa/verify", { body: { mfaToken, ...input } });
  // INVALID_MFA_CODE: wrong or already used code
}

export async function newRecoveryCodes(): Promise<string[]> {
  return (await api<{ recoveryCodes: string[] }>("/mfa/recovery-codes", { method: "POST", body: {} })).recoveryCodes;
}
```

Details worth knowing:

- Every sign-in method (password, magic link, OAuth, SSO, invitation) returns the MFA challenge for a user with MFA on. Passkey sign-in does not: it counts as multi-factor by itself (`amr: ["hwk"]`).
- The `mfaToken` is valid for 5 minutes (`mfa.pendingTtlSeconds`). OAuth and SSO callbacks redirect to `oauthRedirect.success` with `?mfa=1` and no session cookie. The token is never in the URL: it is in an HttpOnly cookie that lives as long as the token (`__Host-authloom.mfa` when Secure). Your page sees `mfa=1`, collects the code and calls `POST /mfa/verify` with `{ code }` (or `{ recoveryCode }`); the cookie is cleared on success. In 0.8 the token itself was in `?mfa=`: a page that copied it into the body must now leave the field out.
- Step-up: enrolling, removing a factor, regenerating recovery codes and `POST /password/set` need a session cookie that was created less than 10 minutes ago (a second factor of any age no longer counts), as do passkey register (`/passkeys/register/options`) and `DELETE /passkeys/:id`, which no longer accept Bearer tokens. Otherwise they answer 403 `REAUTH_REQUIRED`: ask the user to sign in again and retry.
- Removing the last confirmed factor turns MFA off and deletes the recovery codes.
- For your own sensitive actions: `auth.mfa.verifyCode(userId, code)` is a step-up check that consumes the TOTP step.

### 1.9 Passkeys

WebAuthn through `@simplewebauthn/server`; the browser side uses `@simplewebauthn/browser` (version 13). The `webauthn` config in `lib/authloom.ts` is required. `rpId` must be your site's registrable domain (or `localhost`), and `origins` must contain the exact origin the browser page runs on, otherwise verification fails with `PASSKEY_ERROR`.

```ts
// file: web/passkeys.ts
import { startAuthentication, startRegistration } from "@simplewebauthn/browser";
import { api } from "./auth-client.js";

type Options = Parameters<typeof startRegistration>[0]["optionsJSON"];

/** Signed in: add a passkey to this account. */
export async function addPasskey(name: string): Promise<void> {
  const { challengeId, options } = await api<{ challengeId: string; options: Options }>("/passkeys/register/options", { method: "POST", body: {} });
  const response = await startRegistration({ optionsJSON: options });
  await api("/passkeys/register/verify", { body: { challengeId, response, name } });
}

/** Sign in with a passkey. Without an email it is usernameless (discoverable credentials). */
export async function signInWithPasskey(email?: string): Promise<void> {
  const { challengeId, options } = await api<{ challengeId: string; options: Parameters<typeof startAuthentication>[0]["optionsJSON"] }>(
    "/passkeys/authenticate/options",
    { body: email ? { email } : {} },
  );
  const response = await startAuthentication({ optionsJSON: options });
  await api("/passkeys/authenticate/verify", { body: { challengeId, response } }); // sets the session cookie
}
```

Email-first options (`startAuthentication({ email })`) never list credential ids, so they do not reveal whether an address has a passkey; every passkey is discoverable. The user's email must be verified to register one. List, rename and delete with `GET /passkeys`, `PATCH /passkeys/:id` (`{ name }`) and `DELETE /passkeys/:id`. Challenges are single use and expire after 5 minutes. User verification (PIN or biometric) is required, which is why a passkey sign-in satisfies MFA.

### 1.10 Social login (OAuth)

Built-in providers: `google()`, `github()`, `microsoft()` and `oidc()` for anything with OIDC discovery. PKCE, `state` and `nonce` are always on.

```ts
// file: lib/oauth.ts
import { createOAuth, github, google } from "authloom/oauth";
import { auth, APP_URL } from "./authloom.js";
import { required } from "./env.js";

// Register these exact redirect URIs with each provider. The Express router is mounted at /auth here.
export const oauth = createOAuth(auth, {
  providers: [
    google({ clientId: required("GOOGLE_CLIENT_ID"), clientSecret: required("GOOGLE_CLIENT_SECRET"), redirectUri: `${APP_URL}/auth/oauth/google/callback` }),
    github({ clientId: required("GITHUB_CLIENT_ID"), clientSecret: required("GITHUB_CLIENT_SECRET"), redirectUri: `${APP_URL}/auth/oauth/github/callback` }),
  ],
  accountLinking: "verified-email", // default; "never" rejects with ACCOUNT_LINK_DENIED instead
  // storeTokens: true,             // keep provider access/refresh tokens, encrypted at rest (needs `secret`)
});
```

Pass it to the adapter, and send the user to `/auth/oauth/google` with a plain link:

```ts
// file: server.oauth.ts
import { authloomExpress } from "authloom/express";
import { auth } from "./lib/authloom.js";
import { required } from "./lib/env.js";
import { oauth } from "./lib/oauth.js";

export const a = authloomExpress(auth, {
  secret: required("AUTHLOOM_SECRET"),
  oauth, // or (tenantId) => OAuth for per-tenant providers
  oauthRedirect: { success: "/", failure: "/login?error=oauth" },
});
// <a href="/auth/oauth/google">Continue with Google</a>
```

On the Next.js adapter pass the same `oauth` option, but the routes live under `basePath`: `/api/auth/oauth/google` and `/api/auth/oauth/google/callback`. The redirect URI must match that mount, so build it from the mount path and register these exact values with each provider:

```ts
// file: lib/oauth.next.ts
import { createOAuth, github, google } from "authloom/oauth";
import { auth, APP_URL } from "./authloom";
import { required } from "./env";

// Same as lib/oauth.ts, with redirect URIs under /api/auth (the basePath of lib/auth-http.ts).
export const oauth = createOAuth(auth, {
  providers: [
    google({ clientId: required("GOOGLE_CLIENT_ID"), clientSecret: required("GOOGLE_CLIENT_SECRET"), redirectUri: `${APP_URL}/api/auth/oauth/google/callback` }),
    github({ clientId: required("GITHUB_CLIENT_ID"), clientSecret: required("GITHUB_CLIENT_SECRET"), redirectUri: `${APP_URL}/api/auth/oauth/github/callback` }),
  ],
});
```

How it behaves:

- On success the browser lands on `oauthRedirect.success` with the session cookie set. A user with MFA gets `?mfa=1` instead and no session cookie; finish with `POST /mfa/verify { code }` (see [1.8](#18-mfa-totp-and-recovery-codes)). The OAuth state cookie is `__Host-authloom.oauth` when cookies are Secure.
- On failure it lands on `oauthRedirect.failure?error=<CODE>` (`OAUTH_ERROR`, `ACCOUNT_LINK_DENIED`, `SIGNUP_NOT_ALLOWED`, `USER_DISABLED`, ...).
- An identity links to an existing user only when the provider says the email is verified. If the existing account's email was never verified, its password, sessions, passkeys and API keys are removed first, so someone who pre-registered the address cannot keep access. Microsoft multi-tenant endpoints validate each token's own tenant issuer; use a tenant GUID for internal apps.
- Link or unlink while signed in with `oauth.linkAccount(userId, providerId, input)` and `oauth.unlinkAccount(userId, providerId)`. The last way to sign in cannot be unlinked.

### 1.11 RBAC

Roles belong to a tenant (a one-tenant app uses the default). Permissions are strings split on `:` with `*` wildcards (`posts:*`, `*`). An assignment can carry a `scope` such as a workspace id for finer grants.

```ts
// file: scripts/seed-roles.ts
import { isAuthloomError } from "authloom";
import { auth } from "../lib/authloom.js";

async function ensureRole(name: string, permissions: string[]): Promise<void> {
  try {
    await auth.rbac.createRole(name, { permissions });
  } catch (e) {
    if (!isAuthloomError(e) || e.code !== "ROLE_EXISTS") throw e;
  }
}

await ensureRole("editor", ["posts:read", "posts:write"]);
await ensureRole("admin", ["*"]);

// Later, from your own admin route:
const user = await auth.getUserByEmail("ada@example.com");
if (user) {
  await auth.rbac.assignRole(user.id, "editor");                       // tenant-wide
  await auth.rbac.assignRole(user.id, "admin", { scope: "workspace-7" }); // only inside workspace-7
  console.log(await auth.rbac.can(user.id, "posts:write"));            // true
  console.log(await auth.rbac.can(user.id, "billing:read"));           // false (the admin role is scoped)
  console.log(await auth.rbac.can(user.id, "billing:read", { scope: "workspace-7" })); // true
}
```

`can` without a scope counts only tenant-wide assignments; with a scope it counts that scope's assignments too. `assert` throws `FORBIDDEN` instead of returning false. Wire it into routes:

```ts
// file: routes/posts.ts
import express from "express";
import { a } from "../server.oauth.js";

export const posts = express.Router();

posts.post("/:id/publish", a.requirePermission("posts:write"), (req, res) => {
  res.json({ published: req.params.id });
});

posts.delete(
  "/workspaces/:workspaceId/posts/:id",
  a.requirePermission("posts:delete", { scope: (req) => String(req.params.workspaceId) }),
  (req, res) => {
    res.status(204).end();
  },
);
```

On Next.js: `authHttp.withAuth(handler, { permission: "posts:write", scope: (req, ctx) => ... })`.

### 1.12 API keys and protecting your API

**API keys** are machine credentials: `alk_<publicId>_<secret>`, per tenant, owned by a user or by nobody (service keys), with scopes and an optional expiry. The key is shown once; only a SHA-256 hash of the secret is stored (SHA-384 with [`cnsa2`](#cnsa-20-algorithms)).

```ts
// file: routes/api-keys.ts
import express from "express";
import { auth } from "../lib/authloom.js";
import { a } from "../server.oauth.js";

export const keys = express.Router();

// Create a key for the signed-in user (show `key` once; it cannot be recovered).
keys.post("/", a.requireAuth(), express.json(), async (req, res) => {
  const { apiKey, key } = await auth.apiKeys.create({
    name: String(req.body.name),
    userId: req.authloom!.userId,
    scopes: ["posts:read"],
    expiresAt: new Date(Date.now() + 90 * 86_400_000),
  });
  res.status(201).json({ id: apiKey.id, key });
});

// Callers send "Authorization: Bearer alk_..." or "X-API-Key: alk_...".
keys.get("/posts", a.requireApiKey({ scopes: ["posts:read"] }), (req, res) => {
  res.json({ keyId: req.authloomApiKey?.apiKey.publicId, owner: req.authloomApiKey?.userId });
});

// A key or a normal access token. With `scopes`, a token must carry a matching `scope` claim.
keys.get("/me", a.requireApiAuth(), (req, res) => {
  res.json({ userId: req.authloom?.userId ?? null });
});
```

Invalid keys (malformed, unknown, wrong secret, revoked, expired, wrong tenant, disabled owner) all give the same `INVALID_API_KEY` (401); a valid key without the needed scopes gives `INSUFFICIENT_SCOPE` (403). Failures are rate limited per IP (60 a minute by default). List and revoke with `auth.apiKeys.list({ userId })` and `auth.apiKeys.revoke(id)`. On Next.js use `authHttp.withApiKey(handler, { scopes })` and `withApiAuth`.

**Protecting an API that does not run authloom.** `authloom/resource` verifies authloom access tokens with `jose` alone: no database, edge-safe. It checks signature, `iss`, `aud`, `exp`, `nbf` and the token type; algorithms are pinned to asymmetric ones.

```ts
// file: api/server.ts
import express from "express";
import { requireToken } from "authloom/express";
import { createResourceServer } from "authloom/resource";

const rs = createResourceServer({
  issuer: "https://app.example.com",                              // the jwt.issuer of the issuing authloom (or an array)
  audience: "api",                                                // the jwt.audience
  jwksUri: "https://app.example.com/auth/.well-known/jwks.json",  // where the Express router is mounted
});

const app = express();

// Tokens from authloom's own sign-in (issueTokens) carry no `scope` claim, so do not ask for scopes on routes
// that first-party users call. Authorize those with the token's `sub` and `tid`.
app.get("/me", requireToken(rs), (req, res) => {
  res.json({ user: req.authloomToken!.sub, tenant: req.authloomToken!.tid });
});

// OIDC client tokens (section 2) and machine tokens do carry scopes.
app.get("/reports", requireToken(rs, { scopes: ["reports:read"] }), (_req, res) => {
  res.json({ reports: [] });
});

app.listen(4000);
```

Failures answer 401 `invalid_token` or 403 `insufficient_scope` with an RFC 6750 `WWW-Authenticate` header. If the JWKS endpoint is unreachable the request fails with a 500 and is never let through. Next.js route handlers use `withToken(rs, handler, options)` from `authloom/next` (see `examples/b2c-next/app/api/orders/route.ts`).

Two sharp edges: the verifier does not check which tenant a token belongs to (read `token.tid` yourself if your API serves only some tenants), and `issuer` takes exact strings, so with per-tenant issuers (`<issuer>/t/<tenantId>`) you list each one. If a service should accept only OIDC client tokens and not first-party user tokens, pass `acceptFirstPartyTokens: false`.

### What you have now

A working embedded setup. Before real users: [section 4](#4-security-checklist-for-production). If you need several apps on one login or customers that are companies, continue below.

---

## 2. Central login service (OIDC provider)

Run authloom as "Sign in with YourCompany": one deployment holds the accounts, and your other apps (web, mobile, internal tools, third parties) sign users in through it with standard OAuth 2.1 / OpenID Connect. Users sign in once at the login service and every app gets single sign-on.

Moving parts:

- **The login service** (this section, step by step): authloom with `createProvider`, your login and consent pages, and the clients (apps) you register.
- **Apps** ("relying parties"): any OIDC client. Apps built with authloom use `authloom/oauth` with the generic `oidc()` provider. Apps built with anything else use their OIDC library and the discovery URL.
- **APIs**: verify the access tokens with `authloom/resource`.

A complete, tested version of all three lives in `examples/auth-server` (provider, Express, server-rendered pages) and `examples/b2c-next` (a Next.js app that signs in through it, calls `userinfo`, protects `/api/orders` and signs out through RP-initiated logout). The README in `examples/` explains how to run them. This section builds a smaller version of the same thing so you can see each step.

### 2.1 Provider setup

Copy `lib/env.ts` and `lib/adapter.ts` from section 1 (or use your own adapter). The provider needs `jwt` with an **asymmetric** algorithm (ES256 default, ES384, EdDSA or ML-DSA-44/65/87; HS256 is refused) and `secret` of at least 32 characters.

```ts
// file: auth-server/provider.ts
import { createAuthloom } from "authloom";
import { createProvider } from "authloom/provider";
import { adapter } from "../lib/adapter.js";
import { pem, required } from "../lib/env.js";

/** The public origin of this service, e.g. https://accounts.example.com. It is the OIDC issuer, so no path. */
export const ISSUER = required("ISSUER").replace(/\/+$/, "");

export const auth = createAuthloom({
  adapter,
  secret: required("AUTHLOOM_SECRET"),
  jwt: {
    issuer: ISSUER,
    audience: "api", // audience of access tokens: what your APIs pass to createResourceServer
    privateKeyPem: pem("AUTHLOOM_PRIVATE_KEY"),
  },
});

export const provider = createProvider(auth, {
  extraScopes: ["reports:read"], // scopes your APIs understand, on top of openid profile email offline_access
  // authorize() sends the browser here when nobody is signed in (or the client asked for a fresh login).
  loginUrl: ({ returnTo, loginHint }) => `/login?${new URLSearchParams({ returnTo, ...(loginHint ? { login_hint: loginHint } : {}) })}`,
  // ...and here when the user has not approved the scopes a non-first-party client asked for.
  consentUrl: ({ consentToken }) => `/consent?${new URLSearchParams({ token: consentToken })}`,
  // Optional: roles or other claims in ID tokens and userinfo.
  // extraClaims: async ({ userId }) => ({ roles: await auth.rbac.getUserRoles(userId) }),
  // Optional: end client refresh tokens when the user signs out of the session that authorized them (see 2.3).
  // revokeOnSignOut: true,
  // Optional lifetimes: authorizationCodeTtlSeconds (60), idTokenTtlSeconds (3600), accessTokenTtlSeconds (900), refreshTokenTtlSeconds (30 days).
});
```

Provider access tokens share this audience but are typed `at+jwt`; `auth.verifyAccessToken`/`requireAuth` reject them. Use `authloom/resource` (`requireToken`) for APIs that accept OAuth-client tokens.

How a sign-in flows: an app sends the browser to `{issuer}/oauth2/authorize`. authorize is stateless: it checks the session cookie, and if the user must sign in or consent it redirects to **your** `loginUrl` or `consentUrl` with a `returnTo` URL. After your page signs the user in (the session cookie is set) it sends the browser back to `returnTo`, and authorize runs again and redirects to the app with a code.

Endpoints (per tenant issuer; default tenant at `/`, other tenants under `/t/<tenantId>`):

| Endpoint | Path |
| --- | --- |
| Discovery | `/.well-known/openid-configuration` |
| JWKS | `/.well-known/jwks.json` |
| Authorize | `GET /oauth2/authorize` |
| Token | `POST /oauth2/token` |
| Userinfo | `GET`/`POST /oauth2/userinfo` (token in the `Authorization: Bearer` header, or `access_token` in a POST form body; never in the URL) |
| Revoke, introspect | `POST /oauth2/revoke` (any `token_type_hint`), `POST /oauth2/introspect` (a client can introspect only tokens issued to it) |
| End session (logout) | `GET /oauth2/logout` |

Mount it. The login and consent pages below talk to the router's own JSON endpoints, so they need no custom cookie handling: `POST /sign-in` sets the same session cookie that `/oauth2/authorize` reads.

```ts
// file: auth-server/server.ts
import express from "express";
import { authloomExpress } from "authloom/express";
import { required } from "../lib/env.js";
import { consentPage, loginPage, logoutPage } from "./pages.js";
import { auth, ISSUER, provider } from "./provider.js";

const PRODUCTION = process.env.NODE_ENV === "production";
// Cookies ignore ports, so on localhost every app shares them: give this one a name apps do not use.
const SESSION_COOKIE = PRODUCTION ? "__Host-idp.session" : "idp.session";

const a = authloomExpress(auth, {
  secret: required("AUTHLOOM_SECRET"),
  provider,
  cookie: { name: SESSION_COOKIE },
});

const app = express();
app.set("trust proxy", 1);

function sessionToken(req: express.Request): string | undefined {
  for (const part of (req.headers.cookie ?? "").split(";")) {
    const i = part.indexOf("=");
    if (i > 0 && part.slice(0, i).trim() === SESSION_COOKIE) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return undefined;
}

const logoutParams = (src: Record<string, unknown>) => {
  const pick = (k: string) => (typeof src[k] === "string" ? src[k] : undefined);
  return { client_id: pick("client_id"), post_logout_redirect_uri: pick("post_logout_redirect_uri"), state: pick("state") };
};

app.get("/login", (_req, res) => void res.type("html").send(loginPage()));
app.get("/consent", (_req, res) => void res.type("html").send(consentPage()));

// RP-initiated logout. The router signs the user out only when an id_token_hint names them, and authloom's OIDC
// client keeps no ID token, so without a hint ask the user to confirm first (the OIDC spec allows this).
app.get("/oauth2/logout", async (req, res, next) => {
  const params = Object.fromEntries(Object.entries(req.query).filter((e): e is [string, string] => typeof e[1] === "string"));
  const { url, signOutUserId } = await provider.endSession({ params });
  if (signOutUserId) return next(); // valid hint: the router signs out and redirects
  const token = sessionToken(req);
  if (!token || !(await auth.validateSession(token))) return res.redirect(303, url ?? "/"); // nobody to sign out
  res.type("html").send(logoutPage());
});
app.post("/oauth2/logout", express.urlencoded({ extended: false }), async (req, res) => {
  if (req.get("origin") !== ISSUER) return void res.status(403).send("Forbidden"); // CSRF: browsers send Origin on a form POST
  // endSession only returns a post_logout_redirect_uri registered on the client, so this is not an open redirect.
  const { url } = await provider.endSession({ params: logoutParams(req.body ?? {}) });
  const token = sessionToken(req);
  if (token) await auth.signOut(token);
  res.clearCookie(SESSION_COOKIE, { path: "/", httpOnly: true, secure: PRODUCTION, sameSite: "lax" });
  res.redirect(303, url ?? "/");
});

app.use("/", a.router); // discovery, JWKS, /oauth2/*, and authloom's JSON API (sign-in, sign-up, MFA, ...)

app.listen(Number(process.env.PORT ?? 4000), () => console.log(`login service on ${process.env.ISSUER}`));
```

Two warnings about this router:

- It also serves authloom's JSON auth API (including `POST /token`, which lets any signed-in user mint a first-party access token). That is what your login page uses, but if you want only the OIDC endpoints exposed publicly, filter the paths the way `examples/auth-server/src/app.ts` does (`PROTOCOL_PATHS`) and implement sign-in with `auth.signIn` in your own routes. On resource servers that should accept only client tokens, set `acceptFirstPartyTokens: false`.
- Do not set `routes: { tokens: false }` here: the JWKS route is registered with the token routes, so disabling them also removes `/.well-known/jwks.json`, which discovery advertises and every app needs.

The two pages. They are static; data goes in through `textContent`, never `innerHTML`.

```ts
// file: auth-server/pages.ts
const shell = (title: string, body: string): string => `<!doctype html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>${title}</title>
<style>body{font:16px system-ui,sans-serif;max-width:24rem;margin:4rem auto;padding:0 1rem}input,button{display:block;width:100%;margin:.5rem 0;padding:.6rem;font:inherit}</style>
</head><body>${body}</body></html>`;

export function loginPage(): string {
  return shell(
    "Sign in",
    `<h1>Sign in</h1>
<form id="login">
  <input name="email" type="email" placeholder="Email" autocomplete="username" required>
  <input name="password" type="password" placeholder="Password" autocomplete="current-password" required>
  <button>Sign in</button>
</form>
<form id="mfa" hidden>
  <input name="code" placeholder="6-digit code or recovery code" autocomplete="one-time-code" required>
  <button>Verify</button>
</form>
<p id="msg" role="alert"></p>
<script>
const msg = document.getElementById("msg");
// returnTo is the authorize URL authloom built. Only ever go back to this origin.
function back() {
  const target = new URL(new URLSearchParams(location.search).get("returnTo") || "/", location.origin);
  location.assign(target.origin === location.origin ? target.href : "/");
}
async function post(path, body) {
  const res = await fetch(path, { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify(body) });
  return { ok: res.ok, data: await res.json().catch(() => ({})) };
}
let mfaToken = "";
document.getElementById("login").addEventListener("submit", async (e) => {
  e.preventDefault();
  const f = new FormData(e.target);
  const r = await post("/sign-in", { email: f.get("email"), password: f.get("password") });
  if (!r.ok) { msg.textContent = r.data.error?.message ?? "Sign-in failed"; return; }
  if (r.data.mfaRequired) { mfaToken = r.data.mfaToken; e.target.hidden = true; document.getElementById("mfa").hidden = false; return; }
  back();
});
document.getElementById("mfa").addEventListener("submit", async (e) => {
  e.preventDefault();
  const code = String(new FormData(e.target).get("code")).trim();
  const proof = /^\\d{6}$/.test(code) ? { code } : { recoveryCode: code };
  const r = await post("/mfa/verify", { mfaToken, ...proof });
  if (!r.ok) { msg.textContent = r.data.error?.message ?? "Invalid code"; return; }
  back();
});
</script>`,
  );
}

export function consentPage(): string {
  return shell(
    "Allow access",
    `<h1 id="title">Allow access?</h1>
<ul id="scopes"></ul>
<button id="allow">Allow</button>
<button id="deny">Deny</button>
<p id="msg" role="alert"></p>
<script>
const token = new URLSearchParams(location.search).get("token") || "";
const msg = document.getElementById("msg");
async function decide(approved) {
  const res = await fetch("/oauth2/consent", { method: "POST", headers: { "content-type": "application/json" }, body: JSON.stringify({ consentToken: token, approved }) });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { msg.textContent = data.error?.message ?? "This request expired. Start again from the app."; return; }
  location.assign(data.redirectTo); // back to authorize (approved) or to the app with access_denied
}
fetch("/oauth2/consent?consent_token=" + encodeURIComponent(token)).then(async (res) => {
  const data = await res.json().catch(() => ({}));
  if (!res.ok) { msg.textContent = "Sign in again and retry."; return; }
  document.getElementById("title").textContent = data.clientName + " wants to access your account";
  for (const s of data.scopes) { const li = document.createElement("li"); li.textContent = s; document.getElementById("scopes").appendChild(li); }
});
document.getElementById("allow").addEventListener("click", () => decide(true));
document.getElementById("deny").addEventListener("click", () => decide(false));
</script>`,
  );
}

export function logoutPage(): string {
  return shell(
    "Sign out",
    `<h1>Sign out?</h1>
<form method="post" action="/oauth2/logout">
  <input type="hidden" name="client_id">
  <input type="hidden" name="post_logout_redirect_uri">
  <input type="hidden" name="state">
  <button>Sign out</button>
</form>
<script>
// Copy the app's logout parameters into the form; the server checks the redirect against the client's registration.
const q = new URLSearchParams(location.search);
for (const name of ["client_id", "post_logout_redirect_uri", "state"]) document.querySelector('input[name="' + name + '"]').value = q.get(name) || "";
</script>`,
  );
}
```

Add a sign-up page the same way with `POST /sign-up`, or create accounts from your own code with `auth.signUp(...)`. Consent is recorded per user and client; it is asked again only when a client requests scopes the user has not granted. Users can review and revoke with `provider.listConsents(userId)` and `provider.revokeConsent(userId, clientId)`.

### 2.2 Register clients (your apps)

Each app is a **client**. Clients are per tenant, and redirect URIs are matched exactly (https, or http on localhost). PKCE (S256) is required for every client; there are no implicit or password grants.

```ts
// file: auth-server/seed.ts
import { isAuthloomError } from "authloom";
import { auth, provider } from "./provider.js";

// A server-side web app: a confidential client with a secret.
const shop = await provider.clients.create({
  name: "Shop",
  redirectUris: ["https://shop.example.com/api/auth/oauth/acme/callback"], // {app}{basePath}/oauth/{providerId}/callback
  postLogoutRedirectUris: ["https://shop.example.com/"],
  scopes: ["openid", "profile", "email", "reports:read"],
  // authloom's own OIDC client sends the secret in the request body. A client registered with the default
  // "client_secret_basic" is rejected with invalid_client unless the app sets tokenEndpointAuthMethod to match.
  tokenEndpointAuthMethod: "client_secret_post",
  firstParty: false, // true skips the consent screen: only for apps you own
});
console.log("SHOP client id:", shop.client.id, "secret (shown once):", shop.clientSecret);

// A single-page or native app: a public client (PKCE only, no secret).
await provider.clients.create({
  name: "Mobile app",
  redirectUris: ["https://app.example.com/callback"],
  tokenEndpointAuthMethod: "none",
  scopes: ["openid", "profile", "email", "offline_access"], // offline_access asks for a refresh token
  firstParty: true,
});

// A service that calls your APIs without a user: client credentials.
const worker = await provider.clients.create({
  name: "Report worker",
  redirectUris: [],
  grantTypes: ["client_credentials"],
  scopes: ["reports:read"], // machine clients get only scopes that are not openid, profile, email, offline_access
});
console.log("WORKER client id:", worker.client.id, "secret (shown once):", worker.clientSecret);

// A demo user, so the flow can be tried end to end.
try {
  const r = await auth.signUp({ email: "demo@example.com", password: "velvet-tractor-lantern" });
  if (!r.verificationRequired) await auth.signOut(r.sessionToken);
} catch (e) {
  if (!isAuthloomError(e) || e.code !== "EMAIL_TAKEN") throw e;
}
```

Manage them with `provider.clients.list()`, `get`, `update` (a client cannot change between public and confidential), `rotateSecret` and `delete` (which revokes everything issued to it). Secrets are shown once and stored as hashes. A client registered for one authentication method must use exactly that method at the token endpoint.

### 2.3 Tokens

| Grant | Used by | Returns |
| --- | --- | --- |
| `authorization_code` + PKCE | web, mobile and SPA apps | access token, ID token (with `openid`), refresh token (with `offline_access`) |
| `refresh_token` | apps holding a refresh token | rotated tokens; reusing a used refresh token revokes the family |
| `client_credentials` | services | access token only; `sub` is the client id |

- **Access tokens** are signed JWTs (`typ: at+jwt`) with `iss`, `aud` (`accessTokenAudience`, default `jwt.audience`), `sub`, `scope`, `client_id` and `tid`. They last 15 minutes by default and cannot be revoked individually, which is why they are short. Unless `jwt.checkRevocation` is `false`, userinfo and introspection refuse a user's token once the refresh token issued with it is revoked or, when there was none (no `offline_access`), once the session it came from has ended. For a client that is not first-party they also refuse it once the consent for its scopes is withdrawn. A password or MFA change that keeps the current session also keeps the access tokens that came from it without `offline_access`. APIs that verify with `authloom/resource` still accept a token until it expires.
- **ID tokens** carry `aud` = the client id, `nonce`, `auth_time`, `amr`, `acr` (`urn:authloom:acr:mfa` or `...:sfa`), `at_hash`, plus profile and email claims for the granted scopes.
- **Refresh tokens** are opaque, rotate on use, and live 30 days. They survive a normal sign-out (OpenID Connect Back-Channel Logout 1.0, section 2.7, expects that of `offline_access`); signing out everywhere, disabling the user, a password change or reset and withdrawing consent end them. With `createProvider(auth, { revokeOnSignOut: true, ... })` signing out of the session that authorized the app ends them too, and a code from a session that has ended gives no tokens. Only a sign-out does this: a session that expires on its own leaves them. After signing in again in the same browser, tokens authorized under the earlier session end with sign-out everywhere (or at their own expiry), not with a plain sign-out of the new session. It applies to refresh tokens issued after you turn it on. If you call `provider.authorize` yourself, pass `sessionId` with the session.
- Authorization codes last 60 seconds and are single use; presenting one twice revokes the refresh token issued from it (and, unless `jwt.checkRevocation` is `false`, the access tokens that came with it). It does not end an access token issued without `offline_access`. For a client that is not first-party, a code or refresh token is refused if the user's consent no longer covers its scopes.
- `/oauth2/revoke` ends a refresh token and its family. Sent an access token, it answers 200 and does nothing: revoke the refresh token.
- `/oauth2/authorize` supports `prompt` (`none`, `login`, `consent`), `max_age`, and `login_hint`.

Try the machine flow:

```bash
curl -s -u "$WORKER_ID:$WORKER_SECRET" -d grant_type=client_credentials -d scope=reports:read \
  "$ISSUER/oauth2/token"
# {"access_token":"...","token_type":"Bearer","expires_in":900,"scope":"reports:read"}
```

APIs verify these tokens with `authloom/resource` exactly as in [1.12](#112-api-keys-and-protecting-your-api): `issuer` is `ISSUER`, `audience` is the `jwt.audience` (or `accessTokenAudience`), `jwksUri` is `${ISSUER}/.well-known/jwks.json`, and `scopes` gate each route.

### 2.4 Integrate an app (relying party)

An app built with authloom needs its own `createAuthloom` (for its local user records and session) and the generic `oidc()` provider pointed at the login service. authloom does discovery, PKCE, state, nonce and ID token validation. The app gets its own users (copy `lib/env.ts` from section 1 into its `lib/`): the first sign-in creates a local user from the ID token's `sub` and email (linked by verified email afterwards).

```ts
// file: shop/lib/auth.ts
import { Pool } from "pg";
import { createAuthloom } from "authloom";
import { postgresAdapter } from "authloom/adapters/postgres";
import { authloomNext } from "authloom/next";
import { createOAuth, oidc } from "authloom/oauth";
import { required } from "./env";

const APP_URL = required("APP_URL").replace(/\/+$/, ""); // https://shop.example.com
const secure = APP_URL.startsWith("https:");

// The app's own user store (a separate schema keeps it apart from anything else in the database).
const adapter = postgresAdapter({ pool: new Pool({ connectionString: required("DATABASE_URL") }), schema: "shop_auth" });
// Run `await adapter.migrate?.()` in your deploy step, as in section 1.

export const auth = createAuthloom({ adapter, secret: required("SESSION_SECRET") });

export const PROVIDER_ID = "acme"; // appears in /api/auth/oauth/acme and in the registered redirect URI

export const oauth = createOAuth(auth, {
  providers: [
    oidc({
      id: PROVIDER_ID,
      name: "Acme Accounts",
      issuer: required("AUTH_ISSUER").replace(/\/+$/, ""), // the login service's origin
      clientId: required("AUTH_CLIENT_ID"),
      clientSecret: required("AUTH_CLIENT_SECRET"),
      redirectUri: `${APP_URL}/api/auth/oauth/${PROVIDER_ID}/callback`, // must match the registered redirect URI exactly
      scopes: ["reports:read"],                  // extra scopes on top of openid email profile
      // tokenEndpointAuthMethod: "client_secret_basic", // only if the client was registered that way; the default is client_secret_post
    }),
  ],
  storeTokens: true, // keep the access token (encrypted at rest) so server code can call APIs for the user
  // allowInsecureRequests: true, // local development only: lets the issuer be http://localhost
});

export const authHttp = authloomNext(auth, {
  secret: required("SESSION_SECRET"),
  oauth,
  // Cookies ignore ports, so on localhost every app shares them: use a name the login service does not.
  cookie: { name: `${secure ? "__Host-" : ""}shop.session`, secure },
  oauthRedirect: { success: "/profile", failure: "/?error=login" },
});
```

```ts
// file: shop/app/api/auth/[...authloom]/route.ts
import { authHttp } from "@/lib/auth";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

// This app signs users in only through the login service, so expose just the two OIDC routes
// (start the login, and the callback). authloom's handler would otherwise also serve sign-up and sign-in.
const ALLOWED = new Set(["/api/auth/oauth/acme", "/api/auth/oauth/acme/callback"]);

export async function GET(req: Request) {
  if (!ALLOWED.has(new URL(req.url).pathname)) return new Response("Not found", { status: 404 });
  return authHttp.handler(req);
}
```

The sign-in link is `<a href="/api/auth/oauth/acme">Sign in</a>`. After the callback the app has its own session cookie. Read the user with `authHttp.getSession(...)` as in 1.4, and call APIs on the user's behalf with the stored access token:

```ts
// file: shop/lib/api.ts
import { oauth, PROVIDER_ID } from "./auth";

/** The user's access token for the login service's APIs, or null when it expired (send them through sign-in again). */
export async function accessTokenFor(userId: string): Promise<string | null> {
  const tokens = await oauth.getAccountTokens(userId, PROVIDER_ID);
  if (!tokens || (tokens.expiresAt && tokens.expiresAt.getTime() <= Date.now())) return null;
  return tokens.accessToken;
}
```

For an Express app the same `oauth` object goes to `authloomExpress(auth, { secret, oauth, oauthRedirect })`, and the redirect URI becomes `${APP_URL}/auth/oauth/acme/callback` if you mount the router at `/auth`. Apps that do not use authloom use their OIDC library with the discovery URL `${ISSUER}/.well-known/openid-configuration`.

### 2.5 Logout

RP-initiated logout ends the login service's session too. Sign the user out of the app, then send the browser to the end-session endpoint with the client id and a `post_logout_redirect_uri` registered on the client:

```ts
// file: shop/app/logout/route.ts
import { authHttp } from "@/lib/auth";

export const dynamic = "force-dynamic";

export async function POST(req: Request) {
  const app = new URL(req.url).origin;
  // CSRF: browsers always send Origin on a form POST.
  if (req.headers.get("origin") !== app) return new Response("Forbidden", { status: 403 });

  // authloom's own sign-out route revokes the session and returns the cookie that clears it.
  const out = await authHttp.handler(new Request(`${app}/api/auth/sign-out`, { method: "POST", headers: { cookie: req.headers.get("cookie") ?? "" } }));

  const logout = new URL(`${process.env.AUTH_ISSUER}/oauth2/logout`);
  logout.searchParams.set("client_id", process.env.AUTH_CLIENT_ID ?? "");
  logout.searchParams.set("post_logout_redirect_uri", `${app}/`);
  const headers = new Headers({ Location: logout.toString(), "Cache-Control": "no-store" });
  for (const cookie of out.headers.getSetCookie()) headers.append("Set-Cookie", cookie);
  return new Response(null, { status: 303, headers });
}
```

With a valid `id_token_hint` the router signs the user out of the login service and redirects. authloom's own OIDC client does not keep the ID token, so this request has no hint: the `/oauth2/logout` handlers added in front of the router in [2.1](#21-provider-setup) show a confirmation page, and the user's click signs them out of the login service. Without those handlers the router would redirect without ending the login service's session, and the next sign-in would go straight through. The redirect only goes to a `post_logout_redirect_uri` registered on the client. The Express and Next integrations (`authloomExpress`, `authloomNext` with `provider`) do the same out of the box: without a hint that matches the signed-in user, `GET /oauth2/logout` shows a "Sign out?" page whose button posts to `POST /oauth2/logout`.

### 2.6 One login service, several brands (optional)

Every tenant is its own issuer: the default tenant is `ISSUER`, others are `ISSUER/t/<tenantId>`, each with its own users, clients and discovery document. `provider.tenant("acme").clients.create(...)` registers a client in tenant `acme`. Apps of that tenant use `ISSUER/t/acme` as their issuer.

The 2.1 setup does not work for those tenants as it is. Two things differ:

- `loginUrl` and `consentUrl` receive a `tenantId`, but 2.1 ignores it and sends everyone to `/login` and `/consent`. Those pages post to `/sign-in` and `/mfa/verify`, which always act on the default tenant. They set a session for the default tenant, and `/t/acme/oauth2/authorize` rejects it, so the user is sent back to the login page again.
- The router serves only the OIDC routes (`/oauth2/*`, discovery, JWKS) under `/t/<tenantId>`. Sign-in and the other JSON routes exist only at the mount root. They pick the tenant from the adapter's `tenant` option, which you must set.

So the login URL has to carry the tenant, and the pages have to tell the router which tenant to use. This keeps one set of pages for all tenants: it puts the tenant in the page path (`/t/acme/login`) and sends it to the router in an `x-tenant` header.

```ts
// file: auth-server/tenants.ts
import type { Request } from "express";
import { isValidTenantId } from "authloom";
import type { ProviderOptions } from "authloom/provider";

/** authloom's `defaultTenantId`, "default" unless you changed it. The default tenant keeps the root paths. */
export const DEFAULT_TENANT = "default";

/** "" for the default tenant, "/t/acme" for tenant acme. */
export const tenantBase = (tenantId: string): string => (tenantId === DEFAULT_TENANT ? "" : `/t/${encodeURIComponent(tenantId)}`);

export const loginUrl: ProviderOptions["loginUrl"] = ({ tenantId, returnTo, loginHint }) =>
  `${tenantBase(tenantId)}/login?${new URLSearchParams({ returnTo, ...(loginHint ? { login_hint: loginHint } : {}) })}`;

export const consentUrl: ProviderOptions["consentUrl"] = ({ tenantId, consentToken }) =>
  `${tenantBase(tenantId)}/consent?${new URLSearchParams({ token: consentToken })}`;

/** For the adapter's `tenant` option: which tenant the root routes (/sign-in, /mfa/verify, ...) act on. */
export function tenantOf(req: Request): string | undefined {
  const id = req.get("x-tenant");
  return isValidTenantId(id) && id !== DEFAULT_TENANT ? id : undefined;
}
```

```ts
// file: auth-server/tenant-pages.ts
import type { Express } from "express";
import { consentPage, loginPage } from "./pages.js";

// The same two pages, at the root and under every tenant. The page reads the tenant from its own path.
export function mountTenantPages(app: Express): void {
  app.get(["/login", "/t/:tenantId/login"], (_req, res) => void res.type("html").send(loginPage()));
  app.get(["/consent", "/t/:tenantId/consent"], (_req, res) => void res.type("html").send(consentPage()));
}
```

Then change 2.1 in four places:

- In `auth-server/provider.ts`, import `loginUrl` and `consentUrl` from `./tenants.js` and pass them to `createProvider` in place of the two inline functions.
- In `auth-server/server.ts`, add `tenant: tenantOf` to the `authloomExpress` options and call `mountTenantPages(app)` in place of the two `app.get("/login" ...)` and `app.get("/consent" ...)` lines.
- In both page scripts, add these two lines at the top. The pages use `base` and `tenantHeaders` below. The scripts sit inside template literals, so avoid backslashes, backticks and `${` in anything you add there.

```js
const base = location.pathname.slice(0, location.pathname.lastIndexOf("/")); // "" or "/t/acme"
const tenantHeaders = base ? { "x-tenant": base.split("/")[2] } : {};
```

- In the login page, add `...tenantHeaders` to the `headers` of `post()`, so `/sign-in` and `/mfa/verify` act on the right tenant. In the consent page, use `base + "/oauth2/consent"` for both fetches. That route is served under `/t/<tenantId>`, so it needs no header.

Two limits to know. One session cookie name serves every tenant, and a session only works in the tenant it was made in, so signing in to another tenant replaces it. And the `/oauth2/logout` handlers in 2.1 cover the default tenant only: add the same two handlers under `/t/:tenantId/oauth2/logout` before you offer logout to tenant apps. `examples/auth-server/src/app.ts` on the `examples/b2b-express` branch shows a full version, with its own sign-in routes per tenant instead of the header. Tenants are the building block of the next section.

---

## 3. B2B and multi-tenant

Each customer organization is a **tenant**: isolated users, roles, sessions, clients and settings. The same email can exist in two tenants as two unrelated users. On top of that you get invitations, a sign-up policy, verified domains with auto-join, discovery, per-tenant OIDC SSO and SCIM provisioning.

Everything below is programmatic (there is no admin API); wire it to your own admin screens or an onboarding script. The only HTTP routes are `POST /invitations/accept`, `POST /discover` and the SSO routes.

### 3.1 Tenants

```ts
// file: b2b/tenants.ts
import { auth } from "../lib/authloom.js";

await auth.tenants.create({ id: "acme", name: "Acme Inc" }); // id: lowercase letters, digits, "-" and "_"
const acme = auth.tenant("acme"); // the same API as `auth`, scoped to this tenant

await acme.rbac.createRole("owner", { permissions: ["*"] });
await acme.rbac.createRole("member", { permissions: ["projects:read"] });

const owner = await acme.signUp({ email: "founder@acme.com", password: "a long passphrase" });
if (owner.verificationRequired) throw new Error("confirm the address first"); // only where verification is required
await acme.rbac.assignRole(owner.user.id, "owner");
```

Pick the tenant per request on the HTTP adapters. The resolver runs on every request; return `undefined` for the default tenant.

Set `TENANT_DOMAIN` (for example `example.com`): the resolver below reads tenants from it, and `appUrlFor` in `lib/authloom.ts` uses it so emailed verification, reset, magic-link and invitation links return to the tenant that issued them, and passkeys use the tenant host as RP ID and origin.

```ts
// file: b2b/tenant.ts
import { required } from "../lib/env.js";

const ROOT_DOMAIN = required("TENANT_DOMAIN"); // tenants live at <tenantId>.example.com
const RESERVED = new Set(["www", "app", "auth", "api"]);

/** acme.example.com -> "acme". Anything else uses the default tenant. */
export function tenantOf(host: string): string | undefined {
  if (!host.endsWith(`.${ROOT_DOMAIN}`)) return undefined;
  const sub = host.slice(0, -(ROOT_DOMAIN.length + 1));
  return /^[a-z0-9][a-z0-9_-]{0,62}$/.test(sub) && !RESERVED.has(sub) ? sub : undefined;
}
```

```ts
// file: b2b/server.ts
import express from "express";
import { authloomExpress, authloomScimExpress } from "authloom/express";
import { APP_URL, auth } from "../lib/authloom.js";
import { required } from "../lib/env.js";
import { tenantOf } from "./tenant.js";

const a = authloomExpress(auth, {
  secret: required("AUTHLOOM_SECRET"),
  tenant: (req) => tenantOf(req.hostname),
  oauthRedirect: { success: "/", failure: "/login" },
  // No `sso.baseUrl` with host-based tenants: each tenant's SSO callback is then derived from its own host,
  // so the state cookie set when the login starts is sent back to the same host. Needs `trust proxy` behind a proxy.
});

const app = express();
app.set("trust proxy", 1);

// SCIM identifies the tenant in the path (/api/t/<tenantId>/scim/v2), so it needs no host rule.
app.use(authloomScimExpress(auth, { basePath: "/api", origin: APP_URL, exposeRole: (name) => name !== "owner" }));

app.use("/auth", a.router);
app.get("/api/projects", a.requirePermission("projects:read"), (_req, res) => void res.json([]));
app.use(a.errorHandler());
app.listen(3000);
```

Sessions, tokens and magic links are tenant-bound, so a cookie from another tenant fails validation. Keep the session cookie host-only (no `cookie.domain`) when tenants live on different subdomains. A resolver that returns an id that does not exist makes the request fail with `TENANT_NOT_FOUND`, so reject unknown hosts before they reach authloom if you need a friendlier page.

### 3.2 Invitations and sign-up policy

```ts
// file: b2b/invitations.ts
import { auth } from "../lib/authloom.js";

const acme = auth.tenant("acme");

// Who may create accounts: "open" (default), "invite-only", or "domain" (only emails at the allowed or verified domains).
await auth.tenants.updateSettings("acme", { signUpPolicy: "invite-only" });

// The token goes to hooks.sendInvitation only. Roles must exist in the tenant. Default expiry is 7 days (max 90).
const admin = await acme.getUserByEmail("founder@acme.com");
const invitation = await acme.invitations.create({
  email: "new.hire@acme.com",
  roles: ["member"],
  invitedBy: admin?.id ?? null,
  expiresInSeconds: 3 * 86_400,
});
console.log(invitation.status); // "pending"

console.log(await acme.invitations.list({ status: "pending" }));
await acme.invitations.resend(invitation.id); // new token and expiry; the old link stops working
await acme.invitations.revoke(invitation.id);
```

The email links to your page `/accept-invite?token=...`, which posts to the tenant host:

```ts
// file: web/accept-invite.ts
import { api } from "./auth-client.js";

type Result = { created: boolean } & (
  | { signInRequired: true; user: { id: string } } // an account that already existed: send them to sign in
  | { signInRequired?: false; mfaRequired: false; user: { id: string } }
  | { signInRequired?: false; mfaRequired: true; mfaToken: string }
);

/** Accepting is single use. A new user needs a password (or sets one later); an existing user just gains the roles and signs in as usual. */
export async function acceptInvite(token: string, password?: string, name?: string): Promise<Result> {
  return api<Result>("/invitations/accept", { body: { token, ...(password ? { password } : {}), ...(name ? { name } : {}) } });
}
```

An invitation always works, whatever the sign-up policy, and it creates the user with a verified email. Only a newly created user is signed in. Any existing account, verified or not, joins and the answer is `signInRequired: true` (HTTP 200, no cookie): an invitation link is not a sign-in link, so the app sends them to its sign-in page. An unverified account is scrubbed and verified first (its earlier password, factors and sessions are removed), then signs in through a magic link or a password reset, so configure at least one of them. A `password` sent for an existing account is ignored. Under `invite-only` or `domain`, plain sign-up, magic links and social or SSO just-in-time provisioning for refused addresses answer `SIGNUP_NOT_ALLOWED` (403); a refused magic-link request stays silent. Existing users keep signing in.

### 3.3 Verified domains, auto-join and discovery

A tenant can prove it owns a domain with a DNS TXT record. A verified domain belongs to one tenant across the whole deployment. Public mailbox domains (gmail.com and similar) cannot be claimed.

```ts
// file: b2b/domains.ts
import { auth } from "../lib/authloom.js";

const acme = auth.tenant("acme");

const { domain, txtRecord } = await acme.domains.add("acme.com");
console.log(`Publish a TXT record: ${txtRecord.name} = ${txtRecord.value}`); // _authloom.acme.com = authloom-verification=...

// Later (on a button, or a retry loop): DNS may take a while to propagate.
const { verified } = await acme.domains.verify(domain.id);
if (!verified) console.log("Not visible yet, try again later");

// Users with a verified email at a verified domain of this tenant get these roles when they sign up or sign in through SSO.
await auth.tenants.updateSettings("acme", { autoJoin: { enabled: true, roles: ["member"] } });
```

A claim is not permanent: DNS can change after verification. Run `acme.domains.recheck(domain.id)` from a daily job. A record that is definitively gone deletes the claim, which also turns off `enforceSso` and auto-join for that domain until it is verified again, so alert on the result. A timeout or other transient DNS error keeps the claim.

```ts
// file: jobs/recheck-domains.ts
import { auth } from "../lib/authloom.js";

const acme = auth.tenant("acme");
for (const d of await acme.domains.list()) {
  const { verified } = await acme.domains.recheck(d.id);
  if (!verified) console.warn(`domain ${d.domain} no longer verified`);
}
```

`auth.discover(email, ctx?)` (and `POST /auth/discover`, which is not tenant scoped) tells a login page where to send an email address before the user has picked a tenant. It only knows verified domains. It is rate limited to 30 lookups per minute per client address; pass `ctx: { ip }` when calling it directly.

```ts
// file: web/discover.ts
import { api } from "./auth-client.js";

type Discovery = { tenantId: string; ssoConnectionId: string | null } | null;

/** First step of a login page: email in, route out. */
export async function routeLogin(email: string): Promise<void> {
  const { discovery } = await api<{ discovery: Discovery }>("/discover", { body: { email } });
  if (!discovery) return; // unknown domain: show the normal password form on the default host
  const host = `${discovery.tenantId}.example.com`;
  if (discovery.ssoConnectionId) location.assign(`https://${host}/auth/sso/${discovery.ssoConnectionId}`);
  else location.assign(`https://${host}/login?email=${encodeURIComponent(email)}`);
}
```

### 3.4 Per-tenant SSO (OIDC)

Each tenant can add its own OIDC identity provider. Logins go through the same PKCE, state, nonce, issuer and audience checks as the OAuth client, provision users just in time into that tenant, and never reach another tenant. Client secrets are encrypted at rest (needs `secret` or `kms`) and never returned.

The callback URL contains the connection id, which exists only after you create the connection. So create it disabled, register the callback at the IdP, then fill in the IdP's client id and secret and enable it:

```ts
// file: b2b/sso.ts
import { auth } from "../lib/authloom.js";

const acme = auth.tenant("acme");

// 1. Create the connection first to get its id. Nothing contacts the IdP yet.
const conn = await acme.sso.create({
  name: "Okta",
  issuer: "https://acme.okta.com", // https (http only for localhost). Entra: https://login.microsoftonline.com/<tenant-guid>/v2.0
  clientId: "pending",
  enabled: false,
});

// 2. Register this redirect URI in the IdP app (the host is the tenant's host; /auth is where the router is mounted).
const redirectUri = `https://acme.example.com/auth/sso/${conn.id}/callback`;
console.log("Sign-in redirect URI:", redirectUri);

// 3. Back from the IdP admin console with the app's credentials:
await acme.sso.update(conn.id, {
  clientId: "0oa1b2c3d4",
  clientSecret: "…",
  tokenEndpointAuthMethod: "client_secret_basic", // or "client_secret_post": match how the IdP app is configured
  scopes: ["groups"],                              // added to the default openid email profile
  enabled: true,
});
```

- **Issuer.** Okta: your org URL (`https://acme.okta.com`) or a custom authorization server (`https://acme.okta.com/oauth2/default`). Entra ID: the tenant-specific v2 issuer. Entra's `common`, `organizations` and `consumers` endpoints are refused because their issuer differs per token; use the tenant GUID. Google Workspace: `https://accounts.google.com`. The issuer cannot be changed later (subject ids are only unique per issuer): create a new connection instead.
- **`tokenEndpointAuthMethod`** is how the client secret reaches the IdP's token endpoint. The default is `client_secret_basic`, the OIDC default. If the IdP app is registered for `client_secret_post` (or the IdP answers `invalid_client`), change it with `sso.update` and retry. It is ignored for a public client (no secret).
- **Email is required.** The IdP must return a usable email (`SSO_EMAIL_REQUIRED`, 400 otherwise). An existing user is linked only if the IdP says `email_verified` and the email's domain is verified for this tenant, otherwise sign-in fails with `ACCOUNT_LINK_DENIED` (accounts linked earlier keep working); an unverified existing account is scrubbed first (password, second factors, passkeys, sessions, linked identities, API keys, authorization codes). New users are created after the sign-up policy check, and auto-join applies.
- **The login** is `GET /auth/sso/<connectionId>` (state in a signed `__Host-authloom.sso` cookie, plain `authloom.sso` without Secure, for 10 minutes, bound to the tenant and connection). Results land on `oauthRedirect.success` (with `?mfa=1` for MFA users, token in an HttpOnly cookie) or `oauthRedirect.failure?error=<CODE>`.
- **Fetch guard.** Discovery and key (JWKS) requests refuse loopback, private, link-local and metadata addresses, follow no redirects, and time out. For an on-prem IdP at a private address set `sso: { allowPrivateNetwork: true }`. A custom `sso.fetch` replaces the guard entirely: it is then yours to restrict, and it is the way to reach an IdP through an egress proxy (the default fetch ignores proxy environment variables). The IdP's `jwks_uri` must be https (http only with `allowInsecureRequests`). A failed discovery is not retried for 30 seconds.
- Behind a proxy set `trust proxy` so the derived callback is `https://...`. Plain-http IdPs and localhost issuers need `sso: { allowInsecureRequests: true }` in `createAuthloom`, for development only.

Require SSO once it works. With `enforceSso` on, at least one enabled connection, and an email at one of the tenant's verified domains, password sign-in, password sign-up, password change or set, password reset, magic links, passkeys and social OAuth (including new accounts) answer `SSO_REQUIRED` (403, with `connectionId`). Existing non-SSO sessions and refresh tokens (including the provider's, which answer `invalid_grant`) stop working on next use, for everyone at those domains including the admin who switches it on; only credentials whose `amr` includes `"sso"` stay valid. Accepting an invitation joins an existing user and tells them to sign in, which then answers `SSO_REQUIRED`. Not covered: API keys and access JWTs already issued (they expire within their TTL). Clients: on `SSO_REQUIRED` from `/invitations/accept`, `/token/refresh` and the passkey verify routes, the error body carries `connectionId`, so redirect to `/auth/sso/<connectionId>`. The social OAuth callback instead redirects to `oauthRedirect.failure` with `?error=SSO_REQUIRED` and no `connectionId`, so the login page should call `POST /discover` (or `auth.discover(email)`) to find the connection. A 401 on a previously valid cookie after enforcement means sign in again, which leads to SSO.

```ts
// file: b2b/enforce-sso.ts
import { auth } from "../lib/authloom.js";

// Test a real SSO login first. A tenant cannot lock itself out (without an enabled connection nothing is enforced),
// but an enabled connection that does not work locks out everyone at the verified domains.
await auth.tenants.updateSettings("acme", { enforceSso: true });
```

Change or remove connections with `sso.update` (`enabled`, `clientSecret` rotation, scopes) and `sso.remove`. Users keep their accounts after a connection is removed but can no longer sign in through it.

### 3.5 SCIM provisioning

`authloom/scim` is a SCIM 2.0 server per tenant. Okta, Entra ID and other identity providers push users and groups into authloom: new people get accounts, leavers are disabled, groups map to roles.

1. Mint a dedicated API key with the `scim` scope for the tenant. It can change every user of the tenant and the members of every role, so give each IdP its own key, keep it in a secrets manager, and revoke it if it leaks. Use `exposeRole` to keep sensitive roles (such as `owner`) out of reach.

```ts
// file: b2b/scim-key.ts
import { auth } from "../lib/authloom.js";

const { apiKey, key } = await auth.tenant("acme").apiKeys.create({ name: "okta-scim", scopes: ["scim"] });
console.log(`Give this to the admin once: ${key}  (id ${apiKey.id})`);
```

2. Mount the handler (Express shown in 3.1, with `basePath: "/api"`; `exposeRole` is required). On Next.js:

```ts
// file: app/api/t/[tenantId]/scim/v2/[[...path]]/route.ts
import { authloomScimNext } from "authloom/next";
import { auth } from "@/lib/authloom";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

export const { GET, POST, PUT, PATCH, DELETE } = authloomScimNext(auth, {
  basePath: "/api",
  origin: process.env.APP_URL ?? "https://app.example.com", // public origin for meta.location
  ip: (req) => req.headers.get("x-real-ip"), // so failed key attempts are rate limited per client
  exposeRole: (name) => name !== "owner",
});
```

3. Configure the identity provider:

| Setting | Value |
| --- | --- |
| SCIM base URL (Okta "SCIM connector base URL", Entra "Tenant URL") | `https://app.example.com/api/t/acme/scim/v2` (the tenant id is in the path; your `basePath` is the part before `/t/`) |
| Authentication | `Authorization: Bearer alk_...`: the API key from step 1. Okta: authentication mode "HTTP Header". Entra: "Secret Token" (sent as a Bearer token). Other header schemes are not accepted |
| Unique identifier | `userName`, which authloom treats as the user's email |
| Operations to enable | Create users, update user attributes, deactivate users; push groups |
| Entra attribute mapping | Map `userName` from the user's `mail` attribute if it differs from the UPN: `userName` must equal the address in `emails` (400 `invalidValue` otherwise) |

Names of the toggles in each IdP's admin console change between versions; what matters on the authloom side is the base URL, the Bearer key and that `userName` is the email.

Check the connection before pointing the IdP at it:

```bash
curl -s -H "Authorization: Bearer $SCIM_KEY" https://app.example.com/api/t/acme/scim/v2/ServiceProviderConfig
curl -s -H "Authorization: Bearer $SCIM_KEY" 'https://app.example.com/api/t/acme/scim/v2/Users?filter=userName%20eq%20%22ada%40acme.com%22'
```

How it behaves:

- **Auth.** The key must verify against exactly the tenant in the path and carry `scim`. Every failure (no key, unknown, wrong tenant, revoked, missing scope, unknown tenant) is the same 401; only rate limiting answers 429.
- **Users.** Created users have a verified email and no password: they sign in through SSO, a magic link or by setting a password via reset. `active: false` disables the user and revokes sessions and refresh tokens; `true` re-enables. Weak ETags honour `If-Match` (412 on conflict).
- **DELETE** deprovisions: disables, revokes sessions, refresh tokens and API keys, removes role assignments, and marks the user deleted. The user disappears from `/Users` and `/Groups`; provisioning the same email again re-activates the row after wiping its password, MFA, passkeys and linked accounts.
- **Roles are protected.** `exposeRole` is required (`createScimHandler` throws `CONFIG_ERROR` without it; pass `() => true` to expose every role). A user who holds a role it hides cannot be changed, re-enabled or deleted through SCIM (403); reading is unaffected. Only a key whose scopes include exactly `scim` works: a `*` key gets the 401.
- **Large tenants.** An unfiltered `/Users` list or a `displayName` filter over 10,000 users answers 400 `tooMany`; `userName eq` and `externalId eq` (what Okta and Entra use) are unaffected. A `/Groups` page stops after the group that takes it past 5,000 members, so it can hold fewer than `count` groups.
- `metadata.scim` is reserved for SCIM state: `updateUser` ignores a `scim` key in the metadata it is given and keeps the stored one.
- **Groups** are the tenant's roles: `displayName` is the role name, `members` are users holding it tenant-wide. A group created through SCIM starts with no permissions; grant them yourself with `acme.rbac.grant(role, ...permissions)`.
- **Supported filters** are `eq` on `userName`, `externalId` and `displayName`. PATCH accepts `add`/`replace`/`remove` in any letter case, Okta's pathless value objects and Entra's `members[value eq "id"]` removal. Pages are capped at 200 and bodies at 1 MiB.
- **Events** `scim.user.created`, `scim.user.updated`, `scim.user.deprovisioned`, `scim.group.created`, `scim.group.updated` and `scim.group.deleted` go to `hooks.onEvent` with the key's public id, never the key.

A good order for onboarding a customer: create the tenant, verify their domain, create and test the SSO connection, create the SCIM key and connect provisioning, then turn on `enforceSso`.

### 3.6 RBAC per tenant

Roles, assignments and permission checks are per tenant (`acme.rbac...`). A role of tenant A means nothing in tenant B, and `can` rejects users from other tenants. With host-based tenants, `a.requirePermission("members:invite")` and `withAuth({ permission })` already check against the request's tenant. Use assignment `scope` for finer grants inside a tenant (a workspace or project id), as in [1.11](#111-rbac).

```ts
// file: b2b/admin-routes.ts
import express from "express";
import { auth } from "../lib/authloom.js";
import { tenantOf } from "./tenant.js";

export const members = express.Router();
members.use(express.json());

// Mounted behind a.requirePermission("members:invite") in your server. That check ran against the host's tenant,
// so resolve the tenant the same way here: never from a header or the body, or a member of one tenant could invite
// into another.
members.post("/invite", async (req, res) => {
  const tenantId = tenantOf(req.hostname) ?? "default";
  const invitation = await auth.tenant(tenantId).invitations.create({
    email: String(req.body.email),
    roles: ["member"],
    invitedBy: req.authloom?.userId ?? null, // set by requirePermission
  });
  res.status(201).json({ id: invitation.id, expiresAt: invitation.expiresAt });
});
```

---

## 4. Security checklist for production

Tick these off before launch. Each item says where in authloom it lives.

**Secrets and keys**

- [ ] `AUTHLOOM_SECRET` is random (`openssl rand -base64 48`, not a passphrase), at least 32 characters, and comes from a secrets manager, not the repository. It protects TOTP secrets, stored OAuth tokens and SSO client secrets. If you lose it, those values cannot be decrypted (`CONFIG_ERROR: cannot decrypt`) and users must re-enrol MFA. Back it up separately from the database.
- [ ] The JWT private key is a real key (`generateKeyPairPem`), not shared across environments.
- [ ] You have rehearsed rotation.
- [ ] `mfa.unboundSecrets` is not `"accept"`. Only a database that ran 0.8.0 needs that, and only until the steps below are done.

Rotate the **secret** by listing the new one first. New values use the first entry; old values still decrypt and are re-encrypted with the current secret the next time they are written (OAuth tokens on sign-in and refresh). Drop an old secret only after its values have been rewritten. Values written by 0.8.0 keep decrypting after an upgrade and are rewritten in the current format the same way (TOTP secrets after the user's next successful code); newly written TOTP ciphertexts are bound to their tenant, user and factor. Version 0.8.0 cannot read values written by a newer version, so update every instance together (no rolling deploy) and do not roll back to it: a user whose TOTP secret was already rewritten could not finish an MFA sign-in there. A value written by 0.8.0 stays unbound until it is rewritten, and unbound TOTP secrets are refused unless `mfa.unboundSecrets` is `"accept"`: follow the steps below **when** you upgrade, not after.

**Binding TOTP secrets from 0.8.0.** Until it is bound, someone who can write to your database could copy such a value onto another account's factor. So authloom refuses such values by default. `mfa.unboundSecrets: "accept"` lets them work, and binds whatever is stored after a correct code, so use it only for these steps:

1. Set `mfa: { unboundSecrets: "accept" }` and upgrade every instance in that same deploy. If you upgrade without it, users with an authenticator app from 0.8.0 get `INVALID_MFA_CODE` (each try counts as a failed code) and you get `mfa.factor_refused` events. Setting it makes their codes work again, except for someone who has used up the `mfaFailure` limit (20 wrong codes a day by default): their codes and recovery codes are refused until that window ends.
2. Run `await auth.bindTotpSecrets({ dryRun: false })` from an admin script, with the same `secret` / `kms` config as your app. It binds each 0.8.0 secret in every tenant (unconfirmed factors too) and can run while users sign in. It returns `{ dryRun, checked, bound, duplicates, unreadable, skipped }`: ids only, never a secret. `{ dryRun: true }` reports the same without writing, and so does leaving the option out unless the script sets `"accept"` too: check that `dryRun` is `false` in the result. It makes one query per user, so on a large install run it in a separate process, not inside your app.
3. Deal with the lists, and repeat step 2 until `duplicates`, `unreadable`, `skipped` and `bound` are all empty:
   - `duplicates`: factors that hold the same secret. Secrets are random, so one was copied. None of them is changed, and a copy marked `bound: true` would keep working in step 4. Find out whose it is and remove the others with `auth.tenant(tenantId).mfa.removeFactor(userId, factorId)`, or remove all of them and have the users enrol again (removing a user's last factor turns their MFA off until they do).
   - `unreadable`: no configured key opens these. One of them may be the original of a copy that can be read, so while there are any, **nothing is bound**. If a secret is missing from the script's config or your KMS was down, fix that. Remove the factors that stay unreadable; no code matches them anyway.
   - `skipped`: not bound because of `unreadable`, because the factor was replaced during the run, or because writing it failed (see the console). Run it again.
4. Remove `unboundSecrets` (or set `"reject"`, the default) on every instance. A factor that is still unbound now matches no code: the user sees `INVALID_MFA_CODE` (it counts as a failed code; `CONFIG_ERROR` if their only other factors cannot be read) and can still use a recovery code (within the same limit on wrong codes), a passkey or another factor, and you get an `mfa.factor_refused` event.
5. Check: run `await auth.bindTotpSecrets()` once more. Without `"accept"` it is a dry run unless you pass `{ dryRun: false }`, and every list should be empty. Nothing writes unbound values any more, so treat anything it lists as tampering: do not bind it. Remove that factor and have the user enrol again.

In the hosted server (`examples/auth-server`, the Docker image) this is the `bind-totp-secrets` command and `MFA_UNBOUND_SECRETS`: see [examples/README.md](../examples/README.md#binding-totp-secrets-from-080).

It can only see copies that are still there: a secret that was moved (put on one factor and deleted from the other) looks like any other 0.8.0 value and is bound. If you suspect that someone wrote to your database, have users enrol again instead.

```ts
// file: lib/rotation.ts
import { createAuthloom, generateKeyPairPem } from "authloom";
import { adapter } from "./adapter.js";
import { pem, required } from "./env.js";

export const rotating = createAuthloom({
  adapter,
  secret: [required("AUTHLOOM_SECRET_NEW"), required("AUTHLOOM_SECRET_OLD")], // [current, ...previous]
  jwt: {
    issuer: "https://auth.example.com",
    audience: "api",
    // Rotate signing keys in four steps:
    // 1. add the new key as "verify-only" and deploy, so the JWKS publishes it;
    // 2. wait for resource servers' JWKS caches to refresh;
    // 3. make the new key "active" and the old one "verify-only";
    // 4. after the longest token lifetime has passed, remove the old key.
    keys: [
      { privateKeyPem: pem("AUTHLOOM_KEY_2025"), status: "verify-only" },
      { privateKeyPem: pem("AUTHLOOM_KEY_2026"), status: "active" },
    ],
  },
});

// Mint the next key with: generateKeyPairPem("ES256").privateKeyPem
void generateKeyPairPem;
```

`kid` defaults to the key's JWK thumbprint, so you do not need to name keys. The single `privateKeyPem` config keeps working. When `jwt.keys` is set, exactly one key must be active. Each key may set its own `alg` (default `jwt.alg`), so you can rotate across algorithms; see below.

**ES384 (P-384 and SHA-384).** ES256 is the default and fits most apps, new ones included. Set `jwt.alg: "ES384"` when a policy or a customer asks for P-384 signatures, or wants a larger margin than P-256, and something that verifies your tokens cannot handle ML-DSA yet:

```ts
import { createAuthloom, generateKeyPairPem } from "authloom";

// Mint once and store it as a secret: generateKeyPairPem("ES384").privateKeyPem
createAuthloom({ adapter, jwt: { issuer, audience, alg: "ES384", privateKeyPem: process.env.AUTHLOOM_PRIVATE_KEY! } });
```

- It needs no newer runtime than authloom itself, and an access token is only 42 characters longer than with ES256 (an ID token about 55).
- It costs more CPU. On one Node.js 24 machine, signing a token took about 0.7 ms instead of 0.1 ms, and verifying one about 0.6 ms instead of 0.1 ms.
- It does **not** protect against a quantum computer, and it is not on the NSA's CNSA 2.0 list: `cnsa2` refuses an ES384 signing key. That list replaces P-384, and the NSA expects new deployments of US national security systems to use CNSA 2.0 from January 1, 2027. If that is your reason, plan for ML-DSA-87.
- The key must be a P-384 key. An ES256 key under `alg: "ES384"`, or the other way round, is a `CONFIG_ERROR`.

To move a running app from ES256 to ES384 without signing anyone out:

1. Deploy a version of authloom that can sign with ES384 on every instance. Older versions refuse the key in `jwt.keys`.
2. Check every relying party and resource server. Change anything that pins ES256 so that it accepts both for now: `algorithms: ["ES256"]` in `createResourceServer`, or an OIDC client's expected ID token alg. A resource server with a static `jwks` needs the new public key added too.
3. Follow the four rotation steps above: add the new key as `{ privateKeyPem, alg: "ES384", status: "verify-only" }`, wait for the JWKS caches, then make it `active` and the ES256 key `verify-only`, with `verifyUntil` set to the end of the deploy plus the longest token lifetime (access and ID tokens). Give the ES256 entry its `alg` if you also change `jwt.alg`.
4. If other apps sign in through this one as their OIDC provider, [restart them](#restart-relying-parties) as soon as the ES384 key is active on every instance.
5. After `verifyUntil`, remove the ES256 key, and take ES256 out of every list you widened in step 2.

<a id="restart-relying-parties"></a>**Restart relying parties when the alg changes.** Discovery advertises only the active key's alg, and OIDC clients remember it. An app that uses `createOAuth` reads discovery once per process, so after the switch every sign-in through your provider fails there with `OAUTH_ERROR` until you restart it. Restarting it before the switch does not help, and going back to the old alg needs another restart. Enterprise SSO connections read discovery again within an hour. Other OIDC clients have their own caches. People who are already signed in to those apps stay signed in. Rotating to a key of the same alg needs no restart. After an old key is gone, an ID token it signed no longer works as `id_token_hint` at logout: the user is asked to confirm, and is sent back to the app only if it also sends `client_id`.

**Post-quantum signing (ML-DSA).** `jwt.alg` accepts `ML-DSA-44`, `ML-DSA-65` and `ML-DSA-87` (FIPS 204). Choose it when tokens or ID tokens must stay unforgeable against a future quantum computer, for example long-lived tokens or signatures that others archive. ES256 stays the default because ML-DSA has these costs:

- Node.js 24.7 or later; older runtimes get `CONFIG_ERROR: ML-DSA requires Node.js 24.7 or later`; Bun 1.5+ also works. It does not run on Edge runtimes, so verify those tokens on Node.
- Size: an ML-DSA-65 signature is 3,309 bytes, so a JWT is about 4.5 KB or more (ML-DSA-44 about 3.5 KB). Check proxy header limits and anywhere you put tokens in cookies.
- Relying parties must support the alg. Discovery advertises only the active key's alg, and the ID token has no `at_hash` (OIDC defines none for ML-DSA).

**Start with ML-DSA only.** One setting, no ES256 key anywhere:

```ts
import { createAuthloom, generateKeyPairPem } from "authloom";

// Mint once and store it as a secret: generateKeyPairPem("ML-DSA-65").privateKeyPem
createAuthloom({ adapter, jwt: { issuer, audience, alg: "ML-DSA-65", privateKeyPem: process.env.AUTHLOOM_PRIVATE_KEY! } });
```

The JWKS, the OIDC discovery document (`id_token_signing_alg_values_supported`) and every token then use that alg. The shipped auth-server takes it from the `JWT_ALG` environment variable. Pin your resource servers to it, so a token of any other alg is refused even if the JWKS lists such a key:

```ts
createResourceServer({ issuer, audience, jwksUri, algorithms: ["ML-DSA-65"] });
```

**Migrate from ES256 to ML-DSA without signing anyone out.** Use `jwt.keys` and `verifyUntil`:

1. Check that every relying party and resource server can verify ML-DSA, and that your runtime is Node.js 24.7 or later.
2. Add an ML-DSA key as `active` and move the ES256 key to `verify-only` with `verifyUntil` set to now plus the longest token lifetime (access and ID tokens, plus JWKS cache time), then deploy. New tokens are ML-DSA; tokens already issued still verify. [Restart relying parties](#restart-relying-parties) once every instance runs with the new key.
3. After `verifyUntil` the ES256 key is no longer trusted and is dropped from the JWKS. Remove it from the config at the next deploy, then pin resource servers with `algorithms: ["ML-DSA-65"]`.

```ts
keys: [
  { privateKeyPem: pem("AUTHLOOM_KEY_2026"), alg: "ES256", status: "verify-only", verifyUntil: "2027-01-15T00:00:00Z" },
  { privateKeyPem: pem("AUTHLOOM_KEY_PQ"), alg: "ML-DSA-65", status: "active" },
],
```

`verifyUntil` is optional and only allowed on verify-only keys. A classical key that stays published forever keeps tokens forgeable if its private key is ever derived, so set it on every classical key you retire. The library does not log a warning; keep the date in your runbook.

**RS256 is verify-only.** `jwt.alg: "RS256"` is refused. To move off an RSA key, keep it as `{ privateKeyPem, alg: "RS256", status: "verify-only" }` next to a new active ES256 or ML-DSA key, and remove it after the longest token lifetime. Upstream IdPs that sign with RS256 (Google, Microsoft) are still verified.

**The rest of authloom's crypto** has no known practical quantum attack: AES-256-GCM, HMAC-SHA256, SHA-256 token hashes and argon2id. Post-quantum key exchange (hybrid X25519MLKEM768) belongs to TLS: set it up on your load balancer or runtime. authloom has no ML-KEM setting. If you must use the algorithms on the NSA's CNSA 2.0 list, see the next section.

#### CNSA 2.0 algorithms

`cnsa2` is an opt-in mode in which authloom's own cryptography uses only algorithms on the NSA's CNSA 2.0 list (FAQ v2.1, December 2024), except password hashing, which stays Argon2id. Without the setting nothing changes, and ES256 stays the default. The list names SHA-384 but not HMAC or HKDF: authloom uses both only over SHA-384, as the draft CNSA 2.0 profile for TLS 1.3 does with HKDF.

The mode is about which algorithms authloom calls. It is not a statement that your system meets CNSA 2.0: that also depends on products that have passed official testing, and on everything listed under "What stays outside authloom".

```ts
import { createAuthloom, generateKeyPairPem } from "authloom";

// Mint once and store it as a secret: generateKeyPairPem("ML-DSA-87").privateKeyPem
createAuthloom({
  adapter,
  secret: process.env.AUTHLOOM_SECRET!,
  cnsa2: {
    existingData: "migrate", // or "refuse"; required
    exceptions: ["totp"], // only what you use and accept
  },
  mfa: { issuer: "Acme" }, // refused at start without the "totp" exception
  jwt: { issuer, audience, alg: "ML-DSA-87", privateKeyPem: process.env.AUTHLOOM_PRIVATE_KEY! },
});
```

**What the mode covers** (everything authloom computes itself, except password hashing, which stays Argon2id):

| Use | Default | With `cnsa2` |
| --- | --- | --- |
| Signing access tokens, ID tokens and other JWTs | ES256 | ML-DSA-87 only; any other signing key is a `CONFIG_ERROR` |
| Session, refresh, reset, verification, magic-link and invitation tokens, authorization codes, API key and client secrets | 32 random bytes, stored as SHA-256 | 48 random bytes, stored as SHA-384 |
| Recovery codes, `al_sid`, default `kid` | SHA-256 | SHA-384 |
| Signed cookies and markers | HMAC-SHA-256 | HMAC-SHA-384 |
| Encrypted TOTP secrets, OAuth tokens and SSO client secrets | AES-256-GCM, keys from HKDF-SHA-256 | AES-256-GCM, keys from HKDF-SHA-384 |
| Passwords | Argon2id | **Argon2id, which is not on the list** |

authloom exchanges no keys and signs no software, so it uses neither ML-KEM-1024 nor LMS/XMSS.

**What cannot meet the list.** An outside standard or another company picks the algorithm. authloom refuses these with a `CONFIG_ERROR` unless you name them in `exceptions`:

| Exception | Feature | Why |
| --- | --- | --- |
| `passkeys` | `webauthn` | The authenticator picks the signature algorithm, usually ES256 |
| `totp` | Authenticator app codes | HMAC-SHA-1 |
| `social-login` | `createOAuth` | The login provider picks the algorithms, and PKCE uses SHA-256 |
| `sso` | Enterprise SSO | The customer's identity provider picks the algorithms, and PKCE uses SHA-256 |
| `pkce` | `createProvider` (the OIDC provider) | PKCE S256 is SHA-256, so the provider always needs this exception |
| `pwned-passwords` | `pwnedPasswords()` | The breach list is looked up by SHA-1 |

`webauthn`, `mfa`, `sso` and `password.validate: pwnedPasswords()` are refused when `createAuthloom` runs, `createOAuth` and `createProvider` when you call them. TOTP and SSO also work without a config entry; then the call that uses them is refused. authloom cannot see inside your own functions: if your `validate` or a hook calls `pwnedPasswords()` or another algorithm, the mode does not notice.

**MFA without the `totp` exception fails closed.** A user who already has an authenticator app still gets the MFA challenge. Their code is refused with `CONFIG_ERROR` and does not count as a failed code, recovery codes work, and MFA is never skipped. Name the exception if people use authenticator apps.

**What stays outside authloom.** You have to look after these yourself:

- TLS, including its key exchange, on your load balancer, runtime and mail or webhook calls.
- Node's (or Bun's) own crypto library, which runs the algorithms.
- The connection to the database, its login, and its encryption at rest.
- Your KMS. authloom's data keys are AES-256; how your KMS wraps them is up to it. `localKms` needs its own option: `localKms(secret, keyId, { cnsa2: "migrate" })`, with the same value as `existingData` (another value is a `CONFIG_ERROR`).
- How the authloom package was signed and delivered, and your own code, hooks and rate limiter.
- The auth server in `examples/auth-server` and the Docker image built from it. They have no `cnsa2` setting and sign their own cookies with HMAC-SHA-256.

**Existing data.** Passwords work with both settings. There is no database migration.

- `"migrate"`: SHA-256 hashes and encrypted values from before keep working. authloom does not rewrite an old hash when it is used. It is replaced when the token or secret is issued again:

  | Stored value | Moves to SHA-384 or the new encryption |
  | --- | --- |
  | Sessions, links and codes | They run out; new ones use SHA-384 |
  | Refresh tokens | At the next refresh |
  | API keys | When you create a new key and revoke the old one |
  | OAuth client secrets | When you rotate the secret |
  | Recovery codes | When the user generates new ones |
  | TOTP secrets | At the user's next correct code |
  | OAuth provider tokens (`storeTokens`) | At the next social login or refresh |
  | SSO client secrets | When you save the secret again |

- `"refuse"`: they are rejected. People sign in again, and you issue API keys and client secrets again. Recovery codes, TOTP factors, stored OAuth tokens and SSO client secrets from before stop working too, so replace them first or start with `"migrate"`. Encrypted values whose data key your own KMS wrapped keep working, because nothing in them depends on SHA-256.

**Turn it on in this order:**

1. Deploy this version of authloom on every instance, with the mode still off. It can already read what the mode writes; an older version cannot.
2. Move to Node.js 24.7+ or Bun 1.5+, and check that every service that verifies your tokens can verify ML-DSA-87.
3. Check the token size. An access token is about 6.7 KB, because an ML-DSA-87 signature alone is 4,627 bytes. Node.js accepts 16 KB of request headers in total by default, many proxies 8 KB, and a browser cookie holds about 4 KB, so do not put these tokens in cookies. The OIDC provider also puts signed tokens in URLs: about 7 KB on the way to your consent page, and an ID token as `id_token_hint` at logout. nginx refuses a request line over 8 KB by default, so raise `large_client_header_buffers` there.
4. Turn the mode on with `existingData: "migrate"`. Keep the old signing key until the tokens it signed have run out:

   ```ts
   cnsa2: { existingData: "migrate" },
   jwt: {
     issuer,
     audience,
     keys: [
       { privateKeyPem: pem("AUTHLOOM_KEY_PQ"), kid: "pq-2027", alg: "ML-DSA-87", status: "active" },
       { privateKeyPem: pem("AUTHLOOM_KEY_2026"), alg: "ES256", status: "verify-only", verifyUntil: "2027-01-15T00:00:00Z" },
     ],
   },
   ```

   An old key is allowed only with `"migrate"`, as `verify-only` and with `verifyUntil`. Instances that still run without the mode must already know the new signing key, so add it there first as `verify-only` ([rotation steps](#4-security-checklist-for-production)). Give it an explicit `kid`, as above: the default `kid` is a thumbprint that changes with the mode, and resource servers would not find it in a JWKS from an instance without the mode. OAuth and SSO logins in progress during the deploy may fail once. If the provider signed with another alg before, [restart relying parties](#restart-relying-parties) afterwards. While instances with and without the mode run side by side, two SCIM updates of the same resource at the same moment can both succeed even though each carries `If-Match`; pause SCIM provisioning during the deploy if that matters to you.
5. After `verifyUntil`, set `cnsa2: true` in `createResourceServer`. It accepts only ML-DSA-87 at once, so do not set it earlier.
6. Switch to `existingData: "refuse"` when the old values are replaced, and at least 30 days after the last instance turned the mode on (longer if you raised a lifetime in `session` or `refreshToken`, or `refreshTokenTtlSeconds` in `createProvider`). By then every session and refresh token from before has ended. If you switch earlier, authloom no longer recognizes an old session or refresh token, although newer refresh tokens that came from it still work: signing out with the old session does not end them, and reuse of the old token is not detected. A password reset and `signOutEverywhere` still end them.

You can turn the mode off again: every instance on this version still reads what the mode wrote. Keep the ML-DSA-87 key as `verify-only` until its tokens have run out.

**KMS (envelope encryption).** Pass `kms` instead of `secret` to encrypt each stored value with its own 256-bit data key that your KMS wraps. `localKms(secret, keyId)` is the reference implementation (no protection beyond the secret itself). Plug in AWS KMS, GCP KMS or Vault Transit through the same interface. Use a symmetric (AES-256) KMS key for `wrapKey`/`unwrapKey`, not RSA: an RSA-wrapped data key is exposed to harvest-now-decrypt-later. The key id is stored with each value and passed back to `unwrapKey`, so you rotate the KMS key by changing `keyId`; old values keep unwrapping.

```ts
// file: lib/kms.ts
import type { KeyManagementProvider } from "authloom";
import { localKms } from "authloom";

/** The few calls a cloud KMS client needs to offer; implement this with your SDK. */
interface KmsClient {
  encrypt(keyId: string, plaintext: Uint8Array): Promise<Uint8Array>;
  decrypt(keyId: string, ciphertext: Uint8Array): Promise<Uint8Array>;
}

export function cloudKms(keyId: string, client: KmsClient): KeyManagementProvider {
  return {
    keyId, // identifies the KMS key used for new values
    wrapKey: async (dataKey) => Buffer.from(await client.encrypt(keyId, dataKey)).toString("base64"),
    unwrapKey: async (wrapped, storedKeyId) => client.decrypt(storedKeyId, Buffer.from(wrapped, "base64")),
  };
}

// Development reference: createAuthloom({ adapter, kms: localKms(secret, "key-2026"), jwt })
export const devKms = (secret: string): KeyManagementProvider => localKms(secret, "key-2026");
```

**Transport, cookies and CSRF**

- [ ] The app is served over HTTPS only, with HSTS at your proxy. Cookies are `Secure` and `__Host-` prefixed unless `NODE_ENV` is `development` or `test` (or `cookie.secure: false`). Do not set `cookie.domain` unless you must share a session across subdomains.
- [ ] Session cookies are `HttpOnly` and `SameSite=Lax` (use `cookie: { sameSite: "strict" }` if your flows allow it).
- [ ] CSRF: state-changing requests with a cookie session must carry an `Origin` that is your own origin or one in `allowedOrigins`; Bearer-authenticated requests are exempt, and requests with no `Origin` header (curl, server-to-server) pass. Browsers always send `Origin` on cross-site POSTs, so this plus `SameSite=Lax` is defence in depth. For high-risk forms add your own CSRF token (`examples/auth-server/src/http.ts` has a double-submit implementation). `requireAuth` applies the same check to your own routes.
- [ ] Decide how fast a sign-out must bite. By default it ends access tokens at once wherever authloom itself verifies them (`jwt.checkRevocation`, [1.2](#12-create-the-authloom-instance)); services using `authloom/resource` accept them until they expire (`jwt.accessTokenTtlSeconds`, 15 minutes), and OAuth clients with `offline_access` keep their tokens unless you turn on the provider's `revokeOnSignOut` ([2.3](#23-tokens)).
- [ ] Cross-origin SPAs: add the frontend origin to `allowedOrigins`, set your own CORS policy (authloom does not set CORS headers except on OIDC token, userinfo, JWKS and discovery endpoints), and fetch with `credentials: "include"`.

**Rate limiting and proxies**

- [ ] Rate limits (request speed) per action: sign-in 10 per 15 minutes (per IP, and per email and IP together, so a stranger's wrong guesses cannot lock the owner out), changing a password 10 per 15 minutes per user, sign-up 5 per hour, password reset 5 per hour, email verification 5 per hour, magic link 5 per hour, MFA 10 per 15 minutes (per challenge and per IP), MFA failures 20 per day per user (wrong TOTP or recovery codes, checked before the code; also `mfa.verifyCode`), passkey 20 per 15 minutes, client authentication 300 per minute, API key failures 60 per minute, invitation accepts 10 per 15 minutes. Override with `rateLimit.limits`; an action takes one `{ limit, windowSeconds }` or an array, and every window is enforced (for example `signIn: [{ limit: 3, windowSeconds: 1 }, { limit: 10, windowSeconds: 900 }]`). `limiter: false` turns it off (tests only).
- [ ] **Password sign-in has two separate controls.** Rate limits above cap how fast requests come (per IP, per email and IP). The per-account attempt count, stored on the user, caps how many password attempts an account gets: every attempt for an existing account is counted atomically before the password is checked, so parallel guesses cannot exceed it, and a successful sign-in resets it. Configure it with `signIn`:

  | Option | Default | Meaning |
  | --- | --- | --- |
  | `signIn.captchaAfter` | 5 | After this many failed attempts for an email (within `signIn.captchaWindowSeconds`, default 86400), `signIn` needs a CAPTCHA token (only with `hooks.verifyCaptcha`). May exceed `maxFailedAttempts`; the CAPTCHA then never shows. |
  | `signIn.maxFailedAttempts` | 10 | Counted attempts after which `onMaxAttempts` applies. |
  | `signIn.onMaxAttempts` | `"reset"` (`"none"` without a reset-mail hook) | `"reset"`, `"support"` or `"none"`. `"reset"` needs `hooks.sendSignInLockedEmail` or `hooks.sendPasswordResetEmail` (else `CONFIG_ERROR`). With `"none"` and no `hooks.verifyCaptcha`, nothing else would stop guessing, so sign-in is also limited per email (the `signIn` limit): someone can slow the owner down for one window but cannot lock them out. Configure a CAPTCHA to avoid that. |

  - `"reset"`: password sign-in is locked and one email with a password-reset link goes out per lock (`hooks.sendSignInLockedEmail`, else `hooks.sendPasswordResetEmail`). Completing the reset unlocks. Without either hook the account stays locked until `unlockSignIn`.
  - `"support"`: locked until your support tooling calls `auth.unlockSignIn(userId)` (also clears the count).
  - `"none"`: never locked; the CAPTCHA is the only brake.

  A locked account answers `INVALID_CREDENTIALS` like a wrong password, even for the correct one. Passkeys, magic links and SSO are not blocked. Events: `user.sign_in_locked`, `user.sign_in_unlocked`. **A stranger who knows an address can push it to the maximum and so force a reset (or a support ticket) with `"reset"` / `"support"`, but cannot get in; `"none"` avoids this** at the price of unlimited guesses (still rate limited and CAPTCHA-gated).
- [ ] **Configure a CAPTCHA.** With `hooks.verifyCaptcha`, after `signIn.captchaAfter` failed attempts for an email, `signIn` requires `ctx.captchaToken` and throws `CAPTCHA_REQUIRED` (HTTP 401) before checking the password. The hook is yours to implement (the library makes no network call); the HTTP `/sign-in` route reads an optional `captchaToken` body field. One limiter counter per email (key `signInCaptcha:<tenant>:email:<email>`, window `signIn.captchaWindowSeconds`, default 86400) serves registered and unknown addresses alike, so the answers never reveal which exist. It counts failures only (with a `peek`-less limiter every attempt counts) and expires with the window: after a success the next sign-in may still ask for a CAPTCHA. With `rateLimit.limiter: false` the step-up is off for everyone. Attempts rejected for CAPTCHA do not count toward the lock (the per-account count is used only for the lock). Example with Cloudflare Turnstile:

  ```ts
  hooks: {
    verifyCaptcha: async ({ token, ip }) => {
      const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", {
        method: "POST",
        body: new URLSearchParams({ secret: process.env.TURNSTILE_SECRET!, response: token, ...(ip ? { remoteip: ip } : {}) }),
      });
      return ((await r.json()) as { success?: boolean }).success === true;
    },
  },
  ```

  Serverless runtimes can cut off the detached mails (reset, verification, magic link) once the response returns. Set `hooks.waitUntil` to keep them alive: Vercel `waitUntil` from `@vercel/functions` (`hooks: { waitUntil }`), Next 15 `hooks: { waitUntil: (p) => after(() => p) }` with `after` from `next/server`, Cloudflare `hooks: { waitUntil: (p) => ctx.waitUntil(p) }`.

  On `CAPTCHA_REQUIRED`, show the widget and resend the sign-in with the token. Per-IP and per-(email, IP) sign-in rate limits still block.
- [ ] **Multi-instance deployments need a shared limiter.** The default is in memory, per process, so ten instances allow ten times the attempts. It holds at most 100,000 exact counters and never drops one early; past that, new keys share about a million counters, separate for each action (9 MB for each action and window that needs them, freed when they expire), so limits still hold and a flood of one action does not block the others. While it is full, each IPv6 /48 and /29 network also gets a bounded share of an action's counters, so a flood from one such network ends up refusing mostly new callers from that network and a small share of the others (email addresses are counted too). A flood from a whole IPv4 /16 or from many networks can still refuse many new callers of the action it hits (up to that action's window). A shared limiter avoids that too. Pass a `RateLimiter` backed by Redis or similar:

```ts
// file: lib/rate-limit.ts
import type { RateLimiter } from "authloom";

/** The commands we need. ioredis and node-redis both provide them. */
export interface RedisLike {
  incr(key: string): Promise<number>;
  expire(key: string, seconds: number): Promise<unknown>;
  ttl(key: string): Promise<number>;
  get(key: string): Promise<string | null>;
}

/** Fixed-window limiter, same semantics as memoryRateLimiter. */
export function redisRateLimiter(redis: RedisLike): RateLimiter {
  const k = (key: string, windowSeconds: number) => `authloom:rl:${windowSeconds}:${key}`;
  return {
    async consume(key, { limit, windowSeconds }) {
      const rk = k(key, windowSeconds);
      const count = await redis.incr(rk);
      let ttl = await redis.ttl(rk);
      if (count === 1 || ttl < 0) {
        await redis.expire(rk, windowSeconds); // also repairs a key left without expiry by a crash
        ttl = windowSeconds;
      }
      return count > limit ? { allowed: false, retryAfterSeconds: Math.max(1, ttl) } : { allowed: true, retryAfterSeconds: 0 };
    },
    // Optional: lets API-key verification block an exhausted IP without counting the attempt.
    async peek(key, { limit, windowSeconds }) {
      const rk = k(key, windowSeconds);
      const count = Number((await redis.get(rk)) ?? 0);
      return count < limit ? { allowed: true, retryAfterSeconds: 0 } : { allowed: false, retryAfterSeconds: Math.max(1, await redis.ttl(rk)) };
    },
  };
}
```

Use it with `createAuthloom({ ..., rateLimit: { limiter: redisRateLimiter(redis) } })`. A working copy is `examples/auth-server/src/rate-limit.ts`, and `deploy/` has a Docker Compose and an Azure Container Apps setup that use it (see "Deploy with Docker" in the README).

- [ ] **Trusted proxies.** authloom never reads `X-Forwarded-*` itself. Behind a proxy:
  - Express: `app.set("trust proxy", N)` with the exact number of proxies in front of you (not `true`). authloom reads `req.ip` (rate limits, audit), and `req.protocol` and `Host` for the CSRF own-origin check, the `Secure` cookie and the derived SSO callback. Without it behind TLS termination, every browser POST is rejected with 403 `FORBIDDEN` because the origin it computes is `http://...`.
  - Next.js and Fetch runtimes: pass `ip: (req) => ...` reading a header your platform sets and a client cannot forge (`x-real-ip`, `cf-connecting-ip`, ...). The same for `authloomScimNext` and `createScimHandler`. Without it nothing is rate limited per IP.

**Data at rest**

- [ ] **Encrypted** (AES-256-GCM, under `secret` or `kms`): TOTP secrets, OAuth provider access and refresh tokens (only when `storeTokens` is on), SSO client secrets.
- [ ] **Hashed** (only the hash is stored): passwords (argon2id), session tokens, refresh tokens, email-verification, reset, magic-link and invitation tokens, recovery codes, API key secrets, OAuth client secrets, authorization codes (all SHA-256 apart from passwords; SHA-384 with [`cnsa2`](#cnsa-20-algorithms)).
- [ ] **Plain**: emails, names, user metadata and `externalId`, role and permission names, passkey public keys, tenant settings, IP and user agent on sessions. Use database-level encryption at rest and TLS to the database, and treat the database and its backups as personal data. authloom does not encrypt your own tables.
- [ ] The JWT private key and `AUTHLOOM_SECRET` are not stored by authloom at all: they live in your environment.

**Migrations and backups**

- [ ] Run `adapter.migrate?.()` (or `runMigrations`, or the SQL in `migrations/`) as a deploy step before the new version starts. Migrations are additive (`IF NOT EXISTS`), take an advisory lock on Postgres, and require Postgres 15+. Read the [changelog](../CHANGELOG.md) between versions before upgrading.
- [ ] authloom deletes nothing on a timer. Run `adapter.deleteExpiredSessions(new Date())` regularly (a daily job is enough): expired sessions are never accepted, but they pile up, and `jwt.checkRevocation` and `revokeOnSignOut` read all of a user's sessions.
- [ ] Back up the database on a schedule and **test a restore**. Back up `AUTHLOOM_SECRET` and the JWT keys separately, with different access.
- [ ] After restoring an old backup, sessions and refresh tokens created since then are gone (users sign in again) and tokens used since then can be replayed once. Rotate the signing key and call `signOutEverywhere` for affected users if the backup came from a compromise.
- [ ] SQLite: take consistent backups (`sqlite3 db ".backup file"` or `VACUUM INTO`), not a plain file copy of a live database.

**What is logged and emitted**

authloom writes to the console only for three failures: `onEvent` hook errors, a failing `sendVerificationEmail` at sign-up, and unexpected SCIM errors. Everything else goes through `hooks.onEvent`, called with a typed `AuthloomEvent` (always with `tenantId`):

```ts
// file: lib/audit.ts
import type { AuthloomEvent } from "authloom";

/** Hand this to createAuthloom({ hooks: { onEvent: audit } }). Errors thrown here are swallowed by authloom. */
export function audit(event: AuthloomEvent): void {
  switch (event.type) {
    case "token.reuse_detected": // a stolen or replayed refresh token: alert on this one
    case "mfa.disabled":
    case "mfa.factor_refused": // reason "unbound" (a 0.8.0 secret that was never bound, or tampering) or "unreadable" (no configured key opens it)
    case "api_key.created":
    case "api_key.revoked":
    case "sso.connection_created":
    case "sso.connection_updated":
    case "sso.connection_removed":
      console.warn(JSON.stringify({ audit: event.type, tenantId: event.tenantId }));
      break;
    default:
      break; // user.*, mfa.*, passkey.*, invitation.*, scim.*, client.token_issued, api_key.verify_failed, rate_limited
  }
}
```

- Events **never carry secrets**: no passwords, session tokens, refresh tokens, verification, reset, magic-link or invitation tokens, API keys, client secrets or SCIM keys. SCIM and API-key events carry only the key's public id.
- Events **do carry personal data**: `user.sign_in_failed` has the email, `invitation.created` the invitee's email, `ctx` has IP and user agent, and `rate_limited.key` embeds the email or IP that was limited. Treat the log pipeline like user data.
- **Your hooks receive live tokens.** `sendVerificationEmail`, `sendPasswordResetEmail`, `sendMagicLink` and `sendInvitation` get the raw token. Never log their arguments in production.
- Errors returned over HTTP are safe to show: sign-in failures are uniform (`INVALID_CREDENTIALS`), unknown error types become a generic 500, and password reset, magic-link and SCIM answers do not reveal whether an account exists. Sign-up does answer `EMAIL_TAKEN`, so a determined visitor can learn whether an address is registered; add your own throttling or a CAPTCHA in front if that matters.

**Other items**

- [ ] The tenant resolver only returns tenants you control, from something a client cannot spoof (host, path). Do not trust a raw request header.
- [ ] OIDC provider: redirect URIs are exact and https; `firstParty: true` only for apps you own; resource servers that should accept only client tokens set `acceptFirstPartyTokens: false`; machine clients have only the scopes they need.
- [ ] SCIM keys are dedicated, stored in a secrets manager, rotated when people leave the team that holds them.
- [ ] `password.validate` rejects breached passwords; `emailVerification.requireVerifiedEmail` matches your policy.
- [ ] Your admin actions (creating roles, tenants, clients, SSO connections) are behind your own authorization (`requirePermission`) and audited.
- [ ] Stub mail module replaced; no secrets in client bundles; `NODE_ENV=production` set.

---

## 5. Troubleshooting

Errors are `AuthloomError`s with a `code` (see `src/errors.ts`) and an HTTP status. Over the HTTP adapters the body is `{ error: { code, message } }`. Social and SSO logins redirect to `oauthRedirect.failure?error=<CODE>` instead. Catch them in your own code with `isAuthloomError(e)` and branch on `e.code`.

**Sign-in, sessions and tokens**

| Code (status) | What it means | What to check |
| --- | --- | --- |
| `INVALID_CREDENTIALS` (401) | Wrong email or password. Deliberately the same for unknown users, accounts with no password, and bad input. | Is the account social-only or passkey-only (no password)? Use the right flow or `POST /password/reset-request`. |
| `EMAIL_TAKEN` (409), `INVALID_EMAIL` (400), `WEAK_PASSWORD` (400) | Sign-up validation. | Password length is 15 to 256 characters by default (Unicode code points after NFKC; `password.minLength` can go down to 8), `password.validate` may add rules. |
| `EMAIL_NOT_VERIFIED` (403) | `requireVerifiedEmail` is on, the tenant uses the `domain` sign-up policy, or the user tried to register a passkey, enrol TOTP or create an API key before verifying. | Resend with `POST /email/verify-request` (`{ "email" }` when signed out); check the hook sends mail. |
| `USER_DISABLED` (403) | The user was disabled (`disableUser` or SCIM `active: false`). | `enableUser`, or re-activate through SCIM. |
| `USER_NOT_FOUND` (404) | An id that is not in this tenant. | Tenant mismatch: ids are tenant-scoped. |
| `INVALID_TOKEN` (401) | A verification, reset, magic-link, invitation, refresh or access token is unknown, used, revoked or from another tenant. | Single use: a mail scanner or a double click may have used it. Request a new one. Link pages must POST the token, not GET. |
| `TOKEN_EXPIRED` (401) | The token's lifetime passed (verification 24 h, reset 1 h, magic link 15 min, invitation 7 d, access token 15 min). | Request a new one; for access tokens, refresh. |
| `TOKEN_REUSED` (401) | A used refresh token was presented again; the whole family is revoked. | Concurrent refreshes from two tabs count as reuse (strict by design). Serialize refreshes client-side; the user signs in again. |
| `RATE_LIMITED` (429) | A limit was hit; the `Retry-After` header says when. | Behind a proxy without `trust proxy` all users share one IP. Multi-instance without a shared limiter is lenient, not stricter. |
| `MFA_REQUIRED`, `LOGIN_REQUIRED`, `CONSENT_REQUIRED`, `INVALID_GRANT`, `UNAUTHORIZED_CLIENT` | Defined in `errors.ts` but not thrown by the library today: MFA is a returned challenge (`mfaRequired: true`), and the OIDC endpoints answer in OAuth's own lowercase error strings (below). | Do not catch these codes expecting them. |
| `INVALID_MFA_CODE` (401) | Wrong, expired or already used TOTP code, or a used recovery code. | The device clock must be within one 30-second step. A TOTP step cannot be reused. An `mfa.factor_refused` event means the factor itself is refused: its secret is unbound or no configured key opens it ([section 4](#4-security-checklist-for-production)). |
| `MFA_NOT_ENABLED` (400), `INVALID_REQUEST` (400) | Removing or verifying a factor the user does not have, or confirming a factor that is not pending. | Enrol first; use the `factorId` from enroll. |
| `PASSKEY_ERROR` (400) | Verification failed, or the passkey was not found. | `webauthn.rpId` must be the page's domain and `origins` its exact origin (scheme and port). The challenge lasts 5 minutes. |

**HTTP layer** (same body shape, not `AuthloomError` codes)

| Code (status) | What it means | What to check |
| --- | --- | --- |
| `UNAUTHENTICATED` (401) | No valid session or token. | Cookie not sent: a `Secure` cookie over plain http (`NODE_ENV=production` locally?), `fetch` without `credentials`, a different host or port (cookies ignore ports, but not hosts). |
| `FORBIDDEN` (403) "Cross-origin request rejected" | The CSRF origin check failed. | The browser's `Origin` is not your origin or in `allowedOrigins`. Behind a TLS-terminating proxy without `trust proxy`, authloom sees `http://`. |
| `REAUTH_REQUIRED` (403) | A sensitive action (factor or passkey changes, `/password/set`) needs a session created less than 10 minutes ago, or `POST /token` was called on a sign-in older than `refreshToken.absoluteTtlSeconds`. | Ask the user to sign in again, then retry. |
| `BAD_REQUEST` (400) | Missing or invalid body field, bad JSON, or a body over 100 KB. | Send JSON (`content-type: application/json`) with the documented fields. |
| `NOT_FOUND` (404), `INTERNAL` (500) | Unknown route or provider, or an unexpected error or `CONFIG_ERROR` (message hidden on purpose). | Mount path versus `basePath`; check your server log (the `onError` option, default `console.error`). |

**Configuration**

| Code (status) | What it means | What to check |
| --- | --- | --- |
| `CONFIG_ERROR` (500; over HTTP the body is the generic `INTERNAL` and the message goes to `onError`) | Setup problem. Messages tell you which: `` `secret` (at least 32 characters) or `kms` is required `` (MFA, `storeTokens`, SSO secrets); `Token mode requires the `jwt` config option`; `hooks.sendMagicLink is not configured` (and the other hooks); `Passkeys require the `webauthn` config option`; `Invalid private key for ES256` (the PEM lost its newlines or is not PKCS#8); `cannot decrypt` (the secret changed or was dropped from the list); `authloomExpress: `secret` must be at least 32 characters`. | Read the message; it names the missing option. |
| `TENANT_NOT_FOUND` (404), `TENANT_EXISTS` (409) | Unknown tenant id (often a tenant resolver returning `www` or a typo), or creating one twice. | Make the resolver return only existing tenants; create tenants before use. |

**RBAC, API keys, B2B**

| Code (status) | What it means | What to check |
| --- | --- | --- |
| `FORBIDDEN` (403) "Permission denied" / "Missing permission" | `can` is false. | Assignments are per tenant and per scope: an unscoped check ignores scoped assignments. |
| `ROLE_NOT_FOUND` (404), `ROLE_EXISTS` (409) | Role admin. | Create roles before assigning them or listing them in invitations and `autoJoin`. |
| `INVALID_API_KEY` (401) | The key is malformed, unknown, wrong, revoked, expired, from another tenant, or its owner is gone or disabled (all identical on purpose). | Send `Authorization: Bearer alk_...` or `X-API-Key`; check the tenant the route resolves to. |
| `INSUFFICIENT_SCOPE` (403) | A valid key or token without the needed scopes. | First-party user tokens have no `scope` claim: routes that require scopes reject them. |
| `SIGNUP_NOT_ALLOWED` (403) | The tenant's sign-up policy refuses this email. | `signUpPolicy`, `allowedDomains`, verified domains; send an invitation instead. |
| `INVITATION_EXISTS` (409), `INVITATION_NOT_FOUND` (404) | A pending invitation exists for the email, or the id is unknown. | `resend` or `revoke` the existing one. |
| `DOMAIN_TAKEN` (409), `DOMAIN_NOT_FOUND` (404) | Another tenant already verified that domain, or an unknown claim. | A domain verifies for one tenant per deployment. |
| `INVALID_REQUEST` (400) | Validation, with a message: public mailbox domains cannot be claimed, redirect URIs and settings are validated, sending an unknown settings key, and so on. | Read the message. |

**Social login and SSO** (these arrive as `?error=<CODE>` on your failure URL)

| Code | What it means | What to check |
| --- | --- | --- |
| `OAUTH_ERROR` (400) | The login could not complete: missing or expired state cookie, unknown provider, bad ID token, IdP error. | The state cookie lives 10 minutes and is host-bound: the login must start and end on the same host. Check the redirect URI matches the provider's registration exactly. |
| `ACCOUNT_LINK_DENIED` (409) | The email already belongs to an account that cannot be linked automatically (the provider did not verify the email, `accountLinking: "never"`, or it is linked elsewhere). | Have the user sign in and link the provider from settings. |
| `SSO_REQUIRED` (403) | The tenant enforces SSO for this email. The response includes `connectionId`. | Redirect to `/auth/sso/<connectionId>`. |
| `SSO_EMAIL_REQUIRED` (400) | The IdP returned no usable email. | Add the `email` scope, and map an email claim in the IdP app. |
| `SSO_CONNECTION_NOT_FOUND` (404) | Unknown, other-tenant or disabled connection. | Enable it; use the tenant host the connection belongs to. |
| `invalid_client` from the IdP (in the log) | The token request was refused. | Switch `tokenEndpointAuthMethod` (`client_secret_basic` or `client_secret_post`) to match the IdP app; check the secret. |

**OIDC provider endpoints** answer in OAuth's own error format `{ error, error_description }`:

| Error | Usual cause |
| --- | --- |
| `invalid_client` (401) | Wrong client id or secret, or a client authenticating with a different method from the one it was registered with (a client registered `client_secret_basic` that posts its secret, or the reverse). |
| `invalid_grant` (400) | Authorization code expired (60 seconds) or already used, `redirect_uri` differs from the authorize request, PKCE verifier mismatch, consent withdrawn since, or a reused or revoked refresh token. |
| `invalid_request` (400) | A missing parameter. At `/oauth2/authorize`, a `redirect_uri` that is not registered shows an error page and never redirects. |
| `invalid_scope` (400) | The client asked for a scope it is not registered for, or one the provider does not offer. Add it to `extraScopes` first and then to the client. |
| `unauthorized_client` (400) | The client does not have this grant type. |

**Resource servers and SCIM**

| Response | Meaning |
| --- | --- |
| 401 `invalid_token` | Missing, malformed, expired or wrong-issuer/audience token, or an ID token used as an access token. List every per-tenant issuer; check `audience`. |
| 403 `insufficient_scope` | The token lacks a required scope. |
| 500 from the API | The JWKS URL is unreachable. The request is never let through. Check `jwksUri` and network egress. |
| SCIM 401 | Every key problem looks the same by design. Check the key is for this tenant, has the `scim` scope, and is sent as `Authorization: Bearer`. |
| SCIM 400 `invalidValue` / `invalidFilter`, 412, 415 | `userName` is not an email or does not match `emails`; an unsupported filter; a stale `If-Match`; a content type other than `application/scim+json` or `application/json`. |

Still stuck? Reproduce with the memory adapter and `rateLimit: { limiter: false }` to rule out data and throttling. The tests in `test/` show every API in use, and `examples/` run end to end.
