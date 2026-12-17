# Backlog

Planned work, highest priority first. Each item has a GitHub issue with the details; discuss there. Labels: `backlog` plus `bug`, `enhancement`, `security` or `documentation`.

## Before anyone hosts authloom

| # | Item | Why it matters |
|---|------|----------------|
| [#18](https://github.com/bhavya-chanana/authloom/issues/18) | Send real emails from the auth server | Reset, verification, magic-link and invitation emails are not delivered today; users can be locked out |
| [#21](https://github.com/bhavya-chanana/authloom/issues/21) | CI: build the Docker image and smoke-test compose | The image is untested in CI |
| [#22](https://github.com/bhavya-chanana/authloom/issues/22) | Redis rate limiter: atomic increment and expiry | Exact limits under load |

## v1.0

| # | Item | Why it matters |
|---|------|----------------|
| [#19](https://github.com/bhavya-chanana/authloom/issues/19) | Refresh-token reuse grace interval (SPEC P1.5a) | Last open spec item for v1.0; multi-tab clients log out today |
| [#20](https://github.com/bhavya-chanana/authloom/issues/20) | SPEC: ML-DSA as P6.6, RS256 decision, status line | Spec is out of date |
| [#24](https://github.com/bhavya-chanana/authloom/issues/24) | Require Security (Claude) and Node 24 CI on `main` | Makes the security gate and ML-DSA tests mandatory |
| [#23](https://github.com/bhavya-chanana/authloom/issues/23) | Security gate: narrow reviewer tools, block /proc | Deferred LOW from the gate's own review |

## Security and trust

| # | Item | Why it matters |
|---|------|----------------|
| [#25](https://github.com/bhavya-chanana/authloom/issues/25) | Attack protection (breached passwords, credential stuffing, CAPTCHA) | Auth0-level protection against account takeover |
| [#26](https://github.com/bhavya-chanana/authloom/issues/26) | CORS for authloom's own endpoints | Browser apps call token, userinfo and JWKS directly |
| [#27](https://github.com/bhavya-chanana/authloom/issues/27) | Threat model, signed releases, SBOM, OpenID certification, audit | What makes people trust an auth library |
| [#31](https://github.com/bhavya-chanana/authloom/issues/31) | Docs: post-quantum TLS (hybrid ML-KEM) | Completes the post-quantum story in transit |

## Product

| # | Item | Why it matters |
|---|------|----------------|
| [#30](https://github.com/bhavya-chanana/authloom/issues/30) | Business and technical BRDs | Agreed scope before the big builds |
| [#28](https://github.com/bhavya-chanana/authloom/issues/28) | Production auth server (replaces the demo in the image) | Run authloom as a real microservice |
| [#29](https://github.com/bhavya-chanana/authloom/issues/29) | Frontend: hosted login and admin dashboard | Built through the frontend-team plugin; three design directions |

Not planned: running authloom as a paid hosted service (SaaS).
