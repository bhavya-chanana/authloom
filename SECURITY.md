# Security policy

authloom is an authentication library, so security reports get priority over everything else.

## Reporting a vulnerability

**Do not open a public issue, pull request or discussion for a vulnerability.**

Report it privately through GitHub: go to the [Security tab](https://github.com/bhavya-chanana/authloom/security/advisories/new) and choose **Report a vulnerability**. Include:

- the affected version or commit,
- what an attacker can do (for example: sign in as another user, read another tenant's data, forge a token),
- steps or a proof of concept to reproduce it,
- any fix you suggest.

## What to expect

| Step | Target |
|------|--------|
| Acknowledge your report | 3 working days |
| Confirm or reject it, with a severity | 10 working days |
| Fix released for HIGH or CRITICAL issues | 30 days |

We will keep you updated, agree a disclosure date with you, and credit you in the advisory unless you ask us not to.

## Supported versions

authloom is pre-release (0.x). Only the latest commit on `main` receives security fixes until 1.0.

## Scope

In scope: anything in this repository, including the examples when the flaw is in how they use authloom.

Examples of what counts: authentication or authorization bypass, cross-tenant access, token forgery or replay, user enumeration, broken constant-time comparisons, open redirects in OAuth flows, secrets or PII written to logs, weak cryptography.

Out of scope: vulnerabilities in your own deployment's infrastructure (TLS, proxy, database hosting) and findings that need an already compromised server or database.
