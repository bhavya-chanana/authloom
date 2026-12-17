# Plan: Docker image with HTTPS, Postgres and Redis (Medium)

Status: approved by the maintainer on 2026-12-17. Tier: Medium (new deployment path, no change to library behaviour).

## Outcome

The maintainer can run authloom as an auth microservice for personal projects, with HTTPS everywhere, on:

- **Azure Container Apps** (the main target): HTTPS from Container Apps' built-in ingress and managed certificate, Postgres on Azure Flexible Server (B1ms), Redis as an internal container app.
- **Any VM** (EC2, Azure VM, GCP): `docker compose up` with Caddy (automatic Let's Encrypt), Postgres and Redis containers.
- **Laptop**: the same compose file with Caddy's local CA (`https://localhost`).

The image wraps `examples/auth-server` for now. When the real server ships, only the image's start command changes.

## Deliverables (all required)

1. **Postgres in the demo server.** `examples/auth-server` accepts `DATABASE_URL=postgres://…` and uses `authloom/adapters/postgres` (running its migrations at start-up). `DATABASE` (SQLite path or `memory`) keeps working. TLS to Postgres works with `sslmode=require`/`verify-full` in the URL.
2. **Shared Redis rate limiter.** When `REDIS_URL` is set, the server passes a Redis-backed `RateLimiter` (see `docs/onboarding.md`, "Multi-instance deployments need a shared limiter"). Without it, the in-memory limiter stays. Add the Redis client as a dependency of the example only, never of the library. Test the limiter (unit test with a fake Redis is fine).
3. **Health endpoint.** `GET /healthz` returns 200 when the database answers, 503 otherwise. No secrets or versions in the body.
4. **`Dockerfile`** for the auth server (repo root or `deploy/`):
   - multi-stage; final stage on Node 24 slim (ML-DSA needs 24.7+); builds the library and the example;
   - runs as a non-root user, works with a read-only root file system, no dev dependencies in the final image;
   - `HEALTHCHECK` on `/healthz`; listens on `PORT` (default 4000);
   - `.dockerignore` excludes `node_modules`, `.git`, `data`, `.env*`, test output.
   - Base images pulled from `public.ecr.aws/docker/library/` (Docker Hub rate-limits CI).
5. **`deploy/docker-compose.yml` + `deploy/Caddyfile`** (VM and laptop):
   - services: `caddy`, `authloom`, `postgres`, `redis`; only Caddy publishes ports (80, 443); the others sit on an internal network.
   - Caddy: automatic HTTPS for `${AUTH_DOMAIN}`, HTTP→HTTPS redirect, HSTS, `X-Content-Type-Options`, `Referrer-Policy`, gzip/zstd; HTTP/3 on.
   - authloom gets `TRUST_PROXY` set so it sees the client IP and `https` scheme from Caddy.
   - Redis requires a password; Postgres and Redis data in named volumes.
   - secrets from an `.env` file; ship `deploy/.env.example` with every variable documented and no real values.
6. **`deploy/azure-container-apps.md`**: step-by-step with `az` commands:
   - Azure Container Registry, build and push the image;
   - Container Apps environment; authloom app with external ingress, `allowInsecure: false`, custom domain + managed certificate;
   - Postgres Flexible Server B1ms, TLS enforced (`require_secure_transport` on), access only from the Container Apps environment;
   - Redis as an internal container app (TCP ingress, password); note Azure Managed Redis B0 (~$12/month) as the managed upgrade;
   - secrets as Container Apps secrets or Key Vault references, never in plain env;
   - min replicas 1 (avoid cold-start on login), scale rule on HTTP concurrency;
   - the cost table below.
7. **Docs**: a short "Deploy with Docker" section in `README.md` linking the above; `docs/onboarding.md` production checklist points to it.

## Security requirements

- HTTPS only in every path; cookies `Secure`; HSTS.
- TLS on every hop that leaves the host: app → Postgres (`sslmode=require` minimum on Azure), app → Redis when Redis is managed.
- No secret baked into the image or committed. `AUTHLOOM_SECRET` and `AUTHLOOM_PRIVATE_KEY` are required when `NODE_ENV=production` (the server already warns; make it refuse to start in production without them).
- Mail (issue #18): production also refuses to start without a transport, `MAIL_FROM` plus `SMTP_URL` (Amazon SES through its SMTP interface) or `RESEND_API_KEY`; the outbox file is a development fallback only. Credentials never appear in logs, and neither do links.
- Postgres and Redis never reachable from the internet.

## Acceptance checks

- `docker build` succeeds; image runs as non-root (`docker run --rm <img> id -u` is not 0).
- `docker compose -f deploy/docker-compose.yml up` on a laptop: `https://localhost/.well-known/openid-configuration` returns 200 over HTTPS; `http://` redirects; `/healthz` is 200.
- Postgres adapter and Redis limiter paths covered by tests; `npm run lint`, `npm run typecheck`, `npm test` pass at the repo root; the example typechecks.
- Restarting the authloom container keeps users (Postgres volume) and keeps the signing key (from env, not generated).

## Cost (East US, Azure Retail Prices API, 2026-12-17; estimates)

| Scale | App (Container Apps) | Postgres Flexible Server | Redis | ≈ Total / month |
|---|---|---|---|---|
| Personal, ~1k users | ~$10 (1 replica, mostly idle) | ~$16 (B1ms $12.41 + 32 GB) | ~$3 (container) | **~$29** |
| Small, ~10k users | ~$34 (1 replica active) | ~$16 | ~$5 | **~$55** |
| Medium, ~100k users | ~$150 (2 × 1 vCPU / 2 GiB) | ~$107 (B2ms + 64 GB) | ~$12 (Managed B0) | **~$270** |
| Large, ~1M users | ~$315 (4 replicas) | ~$535 (General Purpose 4 vCore + HA) | ~$23 (Managed B1) | **~$875** |

Postgres as a container on Container Apps is not cheaper than B1ms (same compute) and is unsafe there: its only persistent storage is Azure Files (SMB), which Postgres does not support well. Use the Postgres container only in the VM/laptop compose file.

## Out of scope

The real authloom server, hosted login and admin dashboard (frontend BRD), Terraform/Bicep, multi-region.
