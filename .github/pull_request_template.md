## Summary
<!-- What changed and why, in 2-5 bullets. Link the issue/incident. -->

## Testing
<!-- Proof, not claims. Paste the commands you ran (from CLAUDE.md) and their results. -->
- [ ] Full suite: `<command>`, result: `__ passed / __ failed` (known base failures: none)
- [ ] Targeted tests for this change: `<command>`, result:
- [ ] Lint / type check on changed files: `<command>`, result:
- [ ] Manual verification (endpoint hit, job run, UI checked, SQL against a real schema):

## Risk
<!-- Tier is set by the change, not the author. -->
- Tier: **low** / **medium** / **high**
- Why: <!-- e.g. touches auth, billing, PII, migrations, CI workflows, jobs that run for every tenant -->
- Blast radius: <!-- which users / tenants / flows / jobs are affected if this is wrong -->
- Feature flag / env toggle: <!-- name and default, or "none" -->

## How to revert
<!-- One step if possible. -->
- Code: `git revert -m 1 <merge-sha>` / flip `<ENV_FLAG>=false`
- Migrations: <!-- down migration safe? data loss on rollback? order to run -->
- Data / side effects that a revert does NOT undo: <!-- messages sent, charges made, ids issued -->

## Deploy notes
<!-- Migrations and their order, env vars to add (also in .env.example), prod data checks to run first. -->

## Review log
<!-- Filled by /ship-pr. Every thread must be resolved (fixed, or closed with a reason) before merge. -->
- Review mode: codex / claude / kiro. Rounds used: _/3 (small-medium) or _/5 (large)
- Local security (before push): claude pass / codex pass (or skipped: <reason>)
- CI security: Security (Claude) pass / Security (Codex) pass or n/a
- Unresolved threads: 0
- Merge gate: `merge-gate.sh` PASS. Merged via `merge-queue.sh` / by hand
