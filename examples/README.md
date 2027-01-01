# authloom examples

authloom as a **central login service** ("Sign in with Acme Accounts") and a sample app that signs in through it.

| Directory | What it shows |
| --- | --- |
| `auth-server/` | Express app running authloom as an OpenID Connect provider: sign up, email confirmation, sign in (password + optional TOTP, once the email is confirmed), consent, sign out. Server-rendered pages, CSRF-protected forms, SQLite storage. |
| `b2c-next/` | "B2C Shop", a Next.js App Router relying party. Uses `authloom/oauth` (`oidc()`, PKCE, state, nonce) for sign-in and `authloom/resource` to verify the bearer token on `/api/orders`. Pages: home, profile, sign out (RP-initiated logout). |
| `b2b-express/` | "Acme Projects", an Express relying party for organizations (B2B). Sign-in starts from a work email: the auth server's discovery picks the organization, then the OIDC code flow (PKCE, state, nonce) runs against that organization's issuer `/t/<id>`. `/api/projects` is protected by `authloom/resource` and scoped to the token's tenant; creating and deleting need the `admin` role (403 otherwise). Pages: dashboard, members, sign out (RP-initiated logout). |
| `e2e/` | HTTP-level end-to-end tests (no browser) that start the apps and drive the whole flows with a cookie jar: `central-login.test.ts` (B2C) and `b2b.test.ts` (organizations: invitations, verified domains and auto-join, enterprise SSO with a fake in-process IdP, SCIM provisioning and deactivation, tenant isolation). |

The auth server also serves organizations (tenants) under `/t/<id>`: tenant-scoped sign-in and OIDC provider, an invitation page, sign-up that honors the tenant's policy, the work-email step (password, SSO, or "ask your admin"), an admin console (`/t/<id>/admin`: invite members, add and verify domains, sign-in policy and SSO connection, SCIM keys; admin role and a recent sign-in required) and a SCIM 2.0 endpoint at `/t/<id>/scim/v2`. The seed creates two organizations, Acme (invite-only) and Globex (anyone at the verified domain joins as member), each with an admin.

## Run it

Needs Node >= 22.13. The examples use the library through `file:../..`, so build it first.

```sh
npm ci && npm run build                          # repo root
(cd examples/auth-server && npm ci && npm run seed)   # registers "B2C Shop" and a demo user, writes ../b2c-next/.env.local
(cd examples/b2c-next && npm ci)
```

Then in two terminals:

```sh
cd examples/auth-server && npm start     # http://localhost:4000
cd examples/b2c-next && npm run dev      # http://localhost:3000
```

Open http://localhost:3000, press Sign in, and use the demo user (`demo@example.com` / `velvet-tractor-lantern`) or sign up.

### Organizations (B2B)

The same seed also registers Acme Projects in each organization and writes `../b2b-express/.env.local`:

```sh
(cd examples/b2b-express && npm ci)
cd examples/b2b-express && npm start     # http://localhost:3100 (restart the auth server after seeding)
```

Open http://localhost:3100 and enter `admin@acme.example` or `admin@globex.example` (password `granite-otter-compass`, or `ADMIN_PASSWORD`). The admin console is at http://localhost:4000/t/acme/admin. Without a mail transport (`SMTP_URL` or `RESEND_API_KEY`, see Configuration), invitation and confirmation links are written to `data/outbox/` (JSON files, mode 0600, gitignored). With `DATABASE=memory` or a `DATABASE_URL` there is no default outbox and they are dropped: set `OUTBOX_DIR` to keep them. To verify a domain without DNS, set `DEV_DNS_FILE` to a JSON file of TXT records (`{"_authloom.example.com": ["authloom-verification=..."]}`); it is refused when `NODE_ENV=production`.

Discovery only knows verified domains, so an invited guest at another domain uses the second form on the home page ("Sign in to a specific organization", an organization ID their admin gives them). The organizations are never listed.

Notes: the auth server has one session cookie, so a browser signed in to one organization and then sent to another is signed out of the first (use separate browsers). Access tokens carry no roles; roles are in the ID token and userinfo, so the API asks userinfo on each request, which also cuts a deactivated user off immediately.

## Tests

```sh
npm run e2e        # from the repo root (run `npm ci` in examples/e2e, examples/auth-server, examples/b2c-next and examples/b2b-express first)
```

It builds the Next app (`next build && next start`) and starts both servers on free ports, so the first run takes a minute. Servers are always stopped afterwards. Set `E2E_VERBOSE=1` to see their logs. This suite is not part of the root `npm test`. CI runs it on every pull request.

## Configuration

Auth server (`examples/auth-server`):

| Variable | Default | |
| --- | --- | --- |
| `ISSUER` | `http://localhost:4000` | Public origin; it is the OIDC issuer. Must be https when `NODE_ENV=production` (startup fails otherwise); cookies are then `Secure`. |
| `PORT` | port of `ISSUER` | |
| `DATABASE` | `./data/auth.db` | SQLite file path, or `memory`. |
| `DATABASE_URL` | unset | `postgres://...` (add `?sslmode=require` for TLS). Takes precedence over `DATABASE`; migrations run at start-up. |
| `REDIS_URL` | unset | `redis://` or `rediss://`. Shared rate limiter for several instances; without it the limiter is in memory. |
| `AUTHLOOM_SECRET` | generated in `data/` | Required when `NODE_ENV=production`. |
| `AUTHLOOM_PRIVATE_KEY` | generated in `data/` | PEM signing key; required in production. |
| `JWT_ALG` | `ES256` | Signing algorithm: `ES256`, `ES384` or `ML-DSA-44`/`65`/`87` (post-quantum; needs Node.js 24.7+, which the image has). `AUTHLOOM_PRIVATE_KEY` must be a key of that algorithm. The generated dev key follows it only when it is first made: delete `data/dev-signing-key.pem` after a change. The server has one key, so changing it ends the access tokens already issued (your APIs may accept them until they fetch the keys again, up to about 10 minutes). Refresh tokens keep working. Apps that sign in through it need a restart. |
| `MFA_UNBOUND_SECRETS` | `reject` | `accept` or `reject` (anything else fails startup): what to do with TOTP secrets that 0.8.0 stored unbound. A database that ran 0.8.0 needs `accept` from the upgrade until the steps [below](#binding-totp-secrets-from-080) are done. |
| `AUDIENCE` | `sample-api` | Audience of access tokens. |
| `COMPANY_NAME` | `Acme Accounts` | Shown on the pages. |
| `TRUST_PROXY` | unset | Passed to Express `trust proxy`. |
| `CHECK_REVOCATION` | `1` | `jwt.checkRevocation`: userinfo and introspection refuse an access token once its refresh token is revoked or, without one, its session has ended. `0` turns it off. Signing in again here (an app that asks for `prompt=login`, say) also ends the earlier session, so an app without `offline_access` then has to send the user through sign-in again (they are signed in, so it is quick). The same goes for access tokens from 0.8.0, unless the app can refresh: to avoid that, set `0` until 20 minutes after the last 0.8.0 instance has stopped. |
| `REVOKE_ON_SIGN_OUT` | `0` | `1` sets the provider's `revokeOnSignOut`: signing out ends the refresh tokens of every app that session signed in to. Signing in again signs the earlier session out here, so an app that asks for `prompt=login` ends the other apps' tokens from it too. Deploy this version to every instance before you turn it on. |
| `MAIL_FROM` | unset | Sender of invitation and confirmation emails; required with a transport. |
| `SMTP_URL` | unset | `smtp://user:pass@host:587` (STARTTLS) or `smtps://...:465`. Amazon SES: its SMTP interface, `email-smtp.<region>.amazonaws.com:587` with SES SMTP credentials. |
| `RESEND_API_KEY` | unset | Sends through Resend's HTTP API instead. Set this or `SMTP_URL`, not both. Without either, links go to the outbox (below); `NODE_ENV=production` refuses to start without one. |

`GET /healthz` answers 200 when the database does, 503 otherwise. To run it as a container with HTTPS, see `deploy/`.

Also: `OUTBOX_DIR` (default `<data dir>/outbox`; where invitation and confirmation links are written when no mail transport is set; no default with `DATABASE=memory` or `DATABASE_URL`) and `DEV_DNS_FILE` (development only, see above).

Seed script (creates demo accounts with fixed passwords, so it refuses `NODE_ENV=production`, and a `DATABASE_URL` unless `SEED_DEMO=1`): `SEED_DEMO`, `B2C_URL`, `ENV_FILE`, `DEMO_EMAIL`, `DEMO_PASSWORD`, `B2B_URL` (default `http://localhost:3100`), `B2B_ENV_FILE` (default `../b2b-express/.env.local`), `ADMIN_PASSWORD`.

B2B app (`examples/b2b-express`, see `.env.example`): `APP_URL`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `ORGS` (JSON of per-organization client ids and secrets, written by the seed), `SESSION_SECRET` (32+ chars), optional `DATABASE`, `PORT`.

B2C app (`examples/b2c-next`, see `.env.example`): `APP_URL`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `AUTH_CLIENT_ID`, `AUTH_CLIENT_SECRET`, `SESSION_SECRET` (32+ chars), optional `DATABASE`.

The generated dev secret and signing key are for local use only. Never commit `data/` or `.env.local`.

### Binding TOTP secrets from 0.8.0

Only for a database that ran 0.8.0, and only once, right after the upgrade. If the server logs a factor as refused (unbound) at any other time, someone may have written to your database: do not bind it, remove that factor and have the user enrol again.

Set `MFA_UNBOUND_SECRETS=accept` in the same deploy as the upgrade: without it the server refuses those secrets (a log line names each refused factor) and the command only reports. The command prints the ids as JSON and exits with 0 when nothing needs attention, 2 when it lists something to look at (or, on a dry run, to bind), 1 on an error. It connects to the same database with the same variables as the server and does not listen, so it can run next to it:

```sh
# only report
docker compose --env-file deploy/.env -f deploy/docker-compose.yml run --rm authloom node dist/server.js bind-totp-secrets --dry-run
# bind
docker compose --env-file deploy/.env -f deploy/docker-compose.yml run --rm authloom node dist/server.js bind-totp-secrets
# without compose: docker run --rm --env-file <your env file> authloom node dist/server.js bind-totp-secrets
# from source:     npm start -- bind-totp-secrets
```

Repeat it until every list is empty, remove `MFA_UNBOUND_SECRETS` and start the server again with the new environment (with compose: `up -d`, because `restart` keeps the old one). Then run it once more as a check: without `accept` it never writes, and anything it lists is suspect. What each list means, and what to do about it: [docs/onboarding.md, section 4](../docs/onboarding.md#4-security-checklist-for-production). The server has no page or command for removing a factor: call `mfa.removeFactor` from a script that uses authloom with the same database and `AUTHLOOM_SECRET`.
