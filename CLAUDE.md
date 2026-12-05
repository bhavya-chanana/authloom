# CLAUDE.md: authloom

Self-hosted auth library for Node.js + OAuth 2.1 / OIDC provider (TypeScript, ESM). Spec: `docs/SPEC.md`.
It is the security boundary for every app that embeds it: treat every change in `src/` as security-relevant.

## Checks (run before saying "done"; paste results into the PR's Testing section)
```bash
npm run lint && npm run typecheck && npm test     # unit + adapter tests (Postgres/Mongo via DATABASE_URL / MONGODB_URL)
npm run build                                     # tsup
```

## Rules
- Every adapter (postgres, mongodb, sqlite, memory) behaves the same; change all of them together, with tests.
- Secrets: hash at rest, compare with `timingSafeEqualStr`, never log or return them.
- Every query is tenant-scoped. OAuth: exact redirect_uri, PKCE S256, state/nonce, issuer/audience, pinned alg.
- Public API changes update `README.md` / `docs/`.

## Review & security (every PR, via `/ship-pr`)
- Before every push the local security gate runs (Claude + Codex); CI repeats it (`Security (Claude)`). Same
  prompt and rules in both: `.github/security/review.md` + `repo-rules.md`. A HIGH finding blocks.
- Merge only when `merge-gate.sh <pr>` is PASS (CI green, threads resolved, security passed); merge through
  `merge-queue.sh` (tests main + PR on `queue/train`, then fast-forwards main).
- What reviewers care about: `REVIEW.md`. A finding class seen twice → a line there, in `repo-rules.md`, or a test.
