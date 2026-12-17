# REVIEW.md: what the reviewers should care about in authloom

Read by ship-review's reviewers (kiro, Claude subagents, Codex). Security specifics live in
`.github/security/repo-rules.md`. This file covers correctness and everything else.

## Report (each with file:line at HEAD, a concrete failing case, the fix, and "if we skip it")
- Anything in `.github/security/repo-rules.md` (token handling, tenant isolation, OAuth/OIDC checks, MFA).
- Adapter drift: a behaviour implemented in one adapter (postgres, mongodb, sqlite, memory) but not the
  others, or different semantics between them (ordering, NULL handling, uniqueness, expiry).
- Migrations that can't run on an existing database, lose data, or lock large tables.
- Public API changes (exports in `src/index.ts` and the subpath entry points) without a docs update.
- Docs or examples that no longer match the code: the docs must not lie.
- New logic in a security path with no test that fails when it breaks.

## Do not report
- Style, naming, formatting (eslint owns it), or "consider" suggestions without a concrete failure.
- Pre-existing issues the PR didn't touch (label them Pre-existing; they never block).
- `examples/` polish, unless an example teaches an insecure pattern.

## Ignored paths
`dist/`, `node_modules/`, `package-lock.json`.

## Output
First line: `N findings (C critical, H high, M medium, L low)` or exactly `No issues found.`
Then each finding: severity, label (Important / Nit / Pre-existing), class, file:line, scenario, fix, if we skip it.
End with `Not checked: …`.
