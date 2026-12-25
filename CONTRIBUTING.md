# Contributing to authloom

Thanks for helping. authloom handles people's credentials, so we review carefully and favour small, well-tested changes.

authloom is open source under the [Apache License 2.0](LICENSE). The maintainer may also offer it under other licenses in the future. So that this stays possible, **by opening a pull request you agree that:**

- you wrote the contribution, or have the right to submit it;
- you grant the maintainer a perpetual, worldwide, royalty-free, irrevocable license to use, change and relicense your contribution under any terms, including commercial licenses;
- you keep the copyright in your contribution.

You also agree to follow our [Code of Conduct](CODE_OF_CONDUCT.md).

**Found a security issue? Do not open an issue. Follow [SECURITY.md](SECURITY.md).**

## Ways to help

- **Report a bug**: open an issue with the *Bug report* template.
- **Suggest a feature**: open an issue with the *Feature request* template first. For anything larger than a small fix, wait for a maintainer to agree on the approach before writing code.
- **Pick up work**: issues labelled `good first issue` or `help wanted` are ready to take. Comment on the issue so nobody duplicates the work.
- **Improve docs**: typo and clarity fixes can go straight to a pull request.

## Development setup

Requires Node.js 20+ (24.7+ to run the post-quantum ML-DSA tests).

```bash
git clone https://github.com/bhavya-chanana/authloom.git
cd authloom
npm install
npm test                                   # memory and SQLite adapters
DATABASE_URL=postgres://... MONGODB_URL=mongodb://... npm test   # adds the Postgres and MongoDB suites
npm run lint && npm run typecheck && npm run build
```

Each database suite skips when its URL is unset. CI runs all of them on Node 20, 22 and 24.

## Making a change

1. Fork the repo (or create a branch if you have write access). Name the branch by type: `feat/…`, `fix/…`, `docs/…`, `chore/…`, `examples/…`.
2. Make the change with tests. Every behaviour change needs a test; every bug fix needs a test that fails without the fix.
3. Database changes go through the adapter interface and must pass the shared conformance suite for every adapter, with a migration for Postgres.
4. Update the docs (`README.md`, `docs/onboarding.md`, `docs/SPEC.md`) when you change public behaviour.
5. Run lint, typecheck, tests and build locally.

### Commit messages

Start with the area you changed, then say what it does in the present tense:

```
core: reject tokens whose header alg does not match the key
fix(scim): delete a group by its id, not its mutable name
docs: fix Next.js OAuth redirect URIs
```

Common areas: `core`, `oauth`, `provider`, `resource`, `scim`, `adapters/<name>`, `express`, `next`, `examples`, `docs`, `ci`.

### Pull requests

- One topic per pull request. Fill in the template.
- Mark breaking changes with `BREAKING:` in the description and say how to migrate.
- CI must pass. A maintainer reviews every PR; security-sensitive areas (crypto, tokens, sessions, tenant isolation, OAuth) need extra scrutiny and may take longer.
- Keep the branch up to date with `main`. Maintainers merge once review threads are resolved.

## Releasing (maintainers)

Versions are published from `main` by the [Release workflow](.github/workflows/release.yml), not from a laptop:

1. Merge a pull request that raises `version` in `package.json` and `package-lock.json` and adds a `## <version>` section to `CHANGELOG.md`. That section becomes the GitHub release notes.
2. When CI is green on `main`, open **Actions > Release** and press **Run workflow**. It builds the package and stages it on npm, where nobody can install it yet.
3. Approve it on npmjs.com under **Staged Packages** with your second factor, or reject it there and cancel the run. After the approval, the workflow checks that npm serves the file it built, then makes the `v<version>` tag and the GitHub release. If you approve more than an hour later, press **Re-run failed jobs**.
4. The version is on npm under the `next` tag (`publishConfig.tag` in `package.json`). When you are happy with it, make it the default install: `npm dist-tag add authloom@<version> latest`.

The workflow holds no npm token. It relies on two settings:

- **GitHub:** an environment named `npm` whose deployment branches are limited to `main`.
- **npm:** a trusted publisher on the package for GitHub Actions, with user `bhavya-chanana`, repository `authloom`, workflow `release.yml` and environment `npm`, allowed to stage only. npm drops a new entry that has not published within 2 days, so add it on the day of a release.

## Security rules for code

These come up in almost every review:

- Compare secrets in constant time. Store only hashes of tokens; make single-use tokens atomic.
- Every adapter query that touches tenant data is scoped by tenant.
- Never log secrets, tokens, passwords or full emails.
- OAuth: exact `redirect_uri` match, PKCE S256, `state` and `nonce` checks, and an explicit allowed `alg` list.
- No user enumeration: unknown and known accounts get the same response and similar timing.

## Labels

| Label | Meaning |
|-------|---------|
| `bug` | Something does not work as documented |
| `enhancement` | New feature or improvement |
| `documentation` | Docs only |
| `security` | Hardening work (vulnerabilities go through SECURITY.md, not issues) |
| `breaking` | Changes public behaviour or config |
| `good first issue` | Small, well defined, good for newcomers |
| `help wanted` | Maintainers would welcome a PR |
| `needs-triage` | Not yet reviewed by a maintainer |
