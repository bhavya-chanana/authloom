# Changelog

authloom is pre-release: a minor version (0.8 to 0.9) may contain breaking changes. Read every section between your version and the new one before you upgrade.

## Unreleased

### Added

- **CNSA 2.0 algorithms (opt-in).** `cnsa2: { existingData: "migrate" | "refuse", exceptions?: [...] }` limits authloom's own cryptography to algorithms on the NSA's CNSA 2.0 list, except password hashing, which stays Argon2id. ML-DSA-87 signs tokens (Node.js 24.7+ or Bun 1.5+), and SHA-384 replaces SHA-256 for stored tokens, HMAC and HKDF. Passkeys, TOTP codes, social login, enterprise SSO, the OIDC provider (PKCE) and `pwnedPasswords()` are refused unless you name them in `exceptions`. Deploy this version on every instance before you turn the mode on. Read [CNSA 2.0 algorithms](docs/onboarding.md#cnsa-20-algorithms) for what it covers, what it does not, and the rollout.
- `createResourceServer({ cnsa2: true })` accepts only ML-DSA-87 tokens.
- **ES384 signing (opt-in).** `jwt.alg` and `jwt.keys[].alg` accept `"ES384"`, `generateKeyPairPem("ES384")` makes the key, and the auth server takes `JWT_ALG=ES384`. ES256 stays the default. Key rotation works between ES256 and ES384 both ways: deploy this version on every instance first, because older versions refuse an ES384 key in `jwt.keys`. Apps that sign in through your OIDC provider need a restart after the switch. ES384 is not post-quantum and not on the CNSA 2.0 list. See [when to choose it](docs/onboarding.md#4-security-checklist-for-production).
- `localKms(secret, keyId, { cnsa2 })`, and an optional `needsRewrap` on `KeyManagementProvider`.
- **Mobile apps can stay signed in when the user verifies their email.** Send the app's refresh token with the link's token: `POST /email/verify` with `{ token, refreshToken }`, or `auth.verifyEmail(token, { keepRefreshToken })`. Every other refresh token and session still ends, and without it nothing changes. See [Email verification](docs/onboarding.md#16-email-verification-and-password-reset).
- Your own database adapter must support `exceptFamilyId` in `revokeRefreshTokensByUser`. Without it, those apps are still signed out.

### Changed

- Nothing changes in stored data or tokens unless you set `cnsa2` or choose ES384, and there is no database migration. This version also reads what the `cnsa2` mode writes, so you can turn it off again. Older versions cannot read it.
- For every app, hashes that are never stored (constant-time comparison and in-memory rate-limit keys) now use SHA-384.

## 0.9.0

This release fixes findings from the December 2026 security review. Upgrade if you run 0.8.0, and follow the steps below: without step 3, users with an authenticator app cannot sign in with it.

### Upgrade from 0.8.0

1. **Back up the database.** 0.8.0 cannot read values that 0.9.0 encrypts (authenticator secrets, stored OAuth tokens, SSO client secrets), so do not roll back to it without restoring the backup.
2. **Run migrations `0007` and `0008`** (Postgres and SQLite) before the new version starts: `adapter.migrate?.()`, or on Postgres also `runMigrations` or the files in `migrations/`. They only add nullable columns, which 0.8.0 ignores. Without 0007, issuing tokens and signing out fail; without 0008, the OIDC provider cannot issue codes. MongoDB needs nothing.
3. **Upgrade every instance in one deploy,** not a rolling one, with these settings:
   - `mfa: { unboundSecrets: "accept" }` if anyone uses an authenticator app. 0.9.0 otherwise refuses the secrets that 0.8.0 stored, and those codes fail with `INVALID_MFA_CODE`.
   - `jwt: { ..., checkRevocation: false }` if you want access tokens from 0.8.0 to keep working until they expire. 0.9.0 otherwise refuses them: clients refresh, and an app without a refresh token sends the user through sign-in again.
4. **Bind the authenticator secrets.** Once no 0.8.0 instance is running, run `await auth.bindTotpSecrets({ dryRun: false })` from an admin script with the same `secret` or `kms` as your app. Repeat it until `bound`, `duplicates`, `unreadable` and `skipped` are all empty. The [onboarding guide](docs/onboarding.md#4-security-checklist-for-production) says what to do with each list.
5. **Remove both settings.** Remove `checkRevocation: false` 20 minutes after the last 0.8.0 instance stopped (with the default token lifetime), and `unboundSecrets: "accept"` when step 4 lists nothing.

Expect some sign-outs: sessions that started more than 30 days ago end at once, and so do refresh tokens whose sign-in is that old. To keep them longer, set `session.absoluteTtlSeconds` and `refreshToken.absoluteTtlSeconds` before you deploy. OAuth and SSO logins in progress during the deploy fail once.

Refresh tokens issued by 0.8.0 do not name their session, so signing out does not end them, even after they are refreshed. A password reset or `signOutEverywhere` does, and otherwise they end within 30 days of the upgrade (with the default lifetimes). To end them sooner, call `signOutEverywhere(userId)` for each user, who then signs in again.

### Breaking changes

**Sessions and tokens**

- Sessions and refresh tokens end 30 days after the sign-in, however often they are used (or after the sliding lifetime, if you set a longer one).
- Access tokens are checked against the database, so each one stops working as soon as what it was issued with is revoked, for example by a sign-out, a password reset or disabling the account. A session that only expires does not end the tokens it got from `POST /token`: those last until their own limits. This costs a few indexed reads per Bearer request; `jwt.checkRevocation: false` turns it off. Services that verify with `authloom/resource` still accept a token until it expires.
- Signing out also ends the refresh and access tokens that the session got from `POST /token` on 0.9.0. Tokens from `issueTokens()` without a `sessionId` are not tied to a session and survive a sign-out.
- Confirming or removing an authenticator app, and removing a passkey, sign the user out everywhere else. The HTTP routes keep the current session. If you call `mfa.confirmTotp`, `mfa.removeFactor` or `passkeys.remove` yourself, pass `{ keepSessionId }` or the current session ends too.
- `clockToleranceSeconds` above 300 is refused: in `jwt` with a `CONFIG_ERROR`, and in `createResourceServer` (`authloom/resource`) with a plain `Error`, which has no `code`.

**HTTP routes and cookies**

- After an OAuth or SSO login that needs a second factor, the redirect carries `?mfa=1` instead of `?mfa=<token>`. Post `{ code }` or `{ recoveryCode }` to `/mfa/verify` without `mfaToken`: it is now in an HttpOnly cookie.
- Cookies are `Secure` unless `NODE_ENV` is `development` or `test`. An app that ran without `NODE_ENV`, or with another value such as `staging`, gets a new session cookie name, so its users sign in again. Over plain http, set `NODE_ENV=development` or `cookie: { secure: false }`.
- A state-changing Bearer request that also carries a session cookie must pass the Origin check.
- Every 500, `CONFIG_ERROR` included, answers with the generic `INTERNAL` body. The details go to the new `onError` option (default `console.error`).

**Invitations**

- Only an account that the invitation creates is signed in. Any existing account joins and gets `signInRequired: true`, also when its email was not verified yet, and a `password` sent for it is ignored. Offer magic links or password reset so that those users can sign in.

**OIDC provider**

- `GET /oauth2/userinfo?access_token=...` answers 401. Send the token in the `Authorization` header or in a POST form.
- `/oauth2/introspect` answers `active: false` for a token issued to another client. An API that introspected other clients' tokens should verify them with `authloom/resource`.
- `GET /oauth2/logout` without a valid `id_token_hint` asks the user to confirm.
- An app that is not first-party needs the user's consent on record to redeem a code or refresh a token.

**Custom code**

- Your own database adapter must store `RefreshToken.familyCreatedAt`, `RefreshToken.sessionId` and `AuthorizationCode.sessionId`, and support `sessionId` in `revokeRefreshTokensByUser` and the `ifSecret` argument of `updateMfaFactor`. Read the comments in `src/adapter.ts` on refresh tokens stored during a revocation.
- If you call the provider without the Express or Next.js integration, pass `sessionId` in `ProviderSessionInfo`. Otherwise userinfo refuses the access tokens of apps without `offline_access`.

### Security fixes

- Authenticator secrets are bound to their account, so a value copied to another account in the database no longer works there.
- Encryption uses a separate, salted key for each purpose.
- An invitation link can no longer sign someone in to an existing account.
- OAuth and SSO state cookies use the `__Host-` prefix over HTTPS, so another subdomain cannot plant one.
- A replayed authorization code always revokes the refresh token that the first use got.
- `/oauth2/revoke` revokes a refresh token even when it is sent with the wrong `token_type_hint`.
- A password reset, sign-out everywhere or disabled account also cancels pending second-factor challenges and magic links.
- Per-IP limits count an IPv6 client by its /64 network.
- During a flood, the in-memory rate limiter keeps serving most new callers. Several instances still need a shared limiter.
- The Next.js integration stops reading a request body at 100 KB, and warns when the `ip` option is missing, because per-IP limits are then off.

### Bug fixes

- With `require("authloom")`, a wrong password answered 500 instead of 401 in the Express and Next.js integrations. The CommonJS files now share code to fix this, and ship without source maps.

### New

- `auth.bindTotpSecrets()` and the `mfa.unboundSecrets` option.
- `jwt.checkRevocation`, and the same option per call in `verifyAccessToken`.
- `createProvider(auth, { revokeOnSignOut: true })` ends an app's refresh tokens when the user signs out. It is off by default, as OpenID Connect expects. Turn it on only after every instance runs 0.9.0. It covers only refresh tokens from sign-ins to the app made while it is on: older ones, even after they are refreshed, survive a sign-out.
- `session.absoluteTtlSeconds` and `refreshToken.absoluteTtlSeconds`.
- `issueTokens(..., { sessionId })` ties tokens to a session.
- The `onError` option, the `mfa.factor_refused` event and the `action` hint for custom rate limiters.

### Hosted auth server (`examples/auth-server`, Docker image)

It is not part of the npm package. Migrations run when it starts.

- For a database that ran 0.8.0, set `MFA_UNBOUND_SECRETS=accept` with the upgrade, then run `node dist/server.js bind-totp-secrets` until it lists nothing, and remove the setting ([steps](examples/README.md#binding-totp-secrets-from-080)). `CHECK_REVOCATION=0` keeps access tokens from 0.8.0 working in the meantime. Remove it 20 minutes after the last 0.8.0 instance stopped: while it is set, userinfo and introspection accept revoked access tokens until they expire.
- Update all replicas together: old and new ones reject each other's forms.
- With the old `Referrer-Policy: no-referrer`, browsers send `Origin: null` with forms and the server refuses them. The server and the Caddyfile now send `same-origin`, so restart Caddy too.
- Sign-ups outside an organization now get a confirmation email, and those accounts can turn on two-step verification.
- Rejected forms and refused SSO callbacks write a log line, and expired sessions are deleted once a day.

## 0.8.0

First version published to npm.
