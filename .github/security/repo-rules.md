REPO-SPECIFIC SECURITY RULES (authloom: a self-hosted auth library and OAuth 2.1 / OIDC provider). Read by
Claude after review.md and by Codex Security via --scan-prompt-file. authloom IS the security boundary for
every app that embeds it, so a bug here can hit every one of them. Judge severity for a production deployment.

Sensitive data (never logged, returned, put in URLs or error messages, or stored in plaintext):
- Passwords, password hashes, session ids, refresh/access tokens, authorization codes, PKCE verifiers,
  magic-link/reset/verification/invitation tokens, TOTP secrets and recovery codes, API key secrets,
  signing keys, AUTHLOOM_SECRET, client secrets, SCIM bearer tokens.

Invariants that must hold (a break is HIGH unless stated):
- Secrets/tokens are compared in constant time (crypto.ts timingSafeEqualStr) and only their hashes are
  stored (api keys, refresh tokens, one-time tokens). A non-constant-time compare of a secret IS reportable.
- One-time tokens (magic link, reset, verification, invitation, authorization code) are single use,
  expire, and are bound to their user/tenant/client; refresh-token rotation keeps reuse detection.
- Tenant isolation: every adapter query (postgres/mongodb/sqlite/memory) is scoped by tenant; a user,
  role, session, client or key of one tenant must never be usable in another.
- OAuth/OIDC: exact redirect_uri match against the registered client, PKCE (S256) enforced, state and
  nonce checked, issuer/audience checked on every token verification, `alg` pinned (no `none`, no
  algorithm confusion), consent not skippable for third-party clients.
- Account linking from an external IdP never takes over an existing account on an unverified email.
- Every path that sets emailVerifiedAt on an existing unverified user (reset, magic link, invite, OAuth/SSO/SCIM link) calls scrubUnverifiedCredentials first; verifyEmail is the documented exception (the registrant is the clicker).
- MFA and passkey checks cannot be skipped by calling a later step directly; RBAC/permission checks run
  server-side on every protected operation, including SCIM.
- Every sign-in path goes through `completeSignIn`, which enforces `verificationRequired`; mail hooks on enumeration-sensitive paths use `sendDetached`.
- Cookies: HttpOnly, Secure (in production), SameSite set; CSRF checked on state-changing cookie routes
  (http/csrf.ts); signed values verified before use (http/signed.ts).
- Password hashing stays argon2id with the configured cost; KDFs and randomness come from node:crypto.

Always report (overrides the generic exclusions in review.md):
- Open redirects (redirectTo / returnTo / redirect_uri handling): for an auth library they are HIGH.
- Missing or bypassable rate limiting / lockout on credential, OTP, TOTP, magic-link and token endpoints
  (core/rate-limit.ts): brute force is a real attack here (MEDIUM, or HIGH if it opens a token guess).
- User enumeration through different responses or timing on login, reset or signup (MEDIUM).
- Timing attacks on secret comparison, even if they look theoretical.

Never report:
- examples/ demo apps (b2b-express, b2c-next, e2e), test/, docs/ markdown. Exception: examples/auth-server,
  the Dockerfile and deploy/ are what the Docker image runs and hosts, so review them like src/.
