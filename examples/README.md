# authloom examples

authloom as a **central login service** ("Sign in with Acme Accounts") and a sample app that signs in through it.

| Directory | What it shows |
| --- | --- |
| `auth-server/` | Express app running authloom as an OpenID Connect provider: sign up, sign in (password + optional TOTP), consent, sign out. Server-rendered pages, CSRF-protected forms, SQLite storage. |
| `b2c-next/` | "B2C Shop", a Next.js App Router relying party. Uses `authloom/oauth` (`oidc()`, PKCE, state, nonce) for sign-in and `authloom/resource` to verify the bearer token on `/api/orders`. Pages: home, profile, sign out (RP-initiated logout). |
| `e2e/` | HTTP-level end-to-end tests (no browser) that start both apps and drive the whole flow with a cookie jar. |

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

Open http://localhost:3000, press Sign in, and use the demo user (`demo@example.com` / `demo-password-123`) or sign up.

## Tests

```sh
npm run e2e        # from the repo root (run `npm ci` in examples/e2e, examples/auth-server and examples/b2c-next first)
```

It builds the Next app (`next build && next start`) and starts both servers on free ports, so the first run takes a minute. Servers are always stopped afterwards. Set `E2E_VERBOSE=1` to see their logs. This suite is not part of the root `npm test`.

## Configuration

Auth server (`examples/auth-server`):

| Variable | Default | |
| --- | --- | --- |
| `ISSUER` | `http://localhost:4000` | Public origin; it is the OIDC issuer. Use https in production (cookies then become `Secure`). |
| `PORT` | port of `ISSUER` | |
| `DATABASE` | `./data/auth.db` | SQLite file path, or `memory`. |
| `AUTHLOOM_SECRET` | generated in `data/` | Required when `NODE_ENV=production`. |
| `AUTHLOOM_PRIVATE_KEY` | generated in `data/` | PEM signing key; required in production. |
| `AUDIENCE` | `sample-api` | Audience of access tokens. |
| `COMPANY_NAME` | `Acme Accounts` | Shown on the pages. |
| `TRUST_PROXY` | unset | Passed to Express `trust proxy`. |

Seed script: `B2C_URL`, `ENV_FILE`, `DEMO_EMAIL`, `DEMO_PASSWORD`.

B2C app (`examples/b2c-next`, see `.env.example`): `APP_URL`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `AUTH_CLIENT_ID`, `AUTH_CLIENT_SECRET`, `SESSION_SECRET` (32+ chars), optional `DATABASE`.

The generated dev secret and signing key are for local use only. Never commit `data/` or `.env.local`.
