# AGENTS.md

Project instructions live in `CLAUDE.md` (checks, rules) and `REVIEW.md` (what reviewers care about).

## Review guidelines
Codex code review on PRs (`@codex review`, run on the ChatGPT subscription) is this repo's Codex security
review in CI. authloom is an auth library, so every change in `src/` is security-relevant:
- Treat everything in `.github/security/repo-rules.md` as must-fix: constant-time secret compares, hashed
  single-use expiring tokens, tenant-scoped adapters, exact redirect_uri + PKCE S256 + pinned alg,
  no IdP account takeover, MFA not skippable, CSRF on cookie routes.
- Open redirects, brute force on credential/OTP endpoints, user enumeration and timing leaks count here.
- Flag security issues as P0/P1 with file:line, the exploit, and the fix; then correctness per `REVIEW.md`.
  Skip style, `examples/`, tests and docs.
