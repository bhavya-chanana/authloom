# Deploy on Azure Container Apps

authloom (the `examples/auth-server` image) on Azure Container Apps, with Postgres Flexible Server and Redis. HTTPS comes from the Container Apps ingress and a managed certificate. Nothing but the ingress is reachable from the internet.

```
internet ──HTTPS──▶ Container Apps ingress ──▶ authloom (min 1 replica)
                                                 ├──TLS──▶ Postgres Flexible Server (private, VNet)
                                                 └────────▶ Redis (internal container app, password)
```

These commands were written against the `az` CLI and the Container Apps documentation. Check flags with `az <command> --help` if your CLI version differs, and run the whole thing once in a scratch resource group before relying on it.

## 0. Variables and secrets

Keep secrets in shell variables (or a password manager), never in a file that is committed.

```sh
RG=authloom-rg
LOC=eastus
ACR=authloomacr$RANDOM            # globally unique, letters and digits only
ENV=authloom-env
APP=authloom
DOMAIN=auth.example.com           # a domain you control
PG=authloom-pg-$RANDOM

PG_PASSWORD=$(openssl rand -hex 24)        # Flexible Server admin
APP_DB_PASSWORD=$(openssl rand -hex 24)    # the "authloom" database role
REDIS_PASSWORD=$(openssl rand -hex 24)
AUTHLOOM_SECRET=$(openssl rand -base64 48 | tr -d '\n')
# ES256 signing key on one line with literal \n (build the image first, step 2, then run this):
#   AUTHLOOM_PRIVATE_KEY=$(docker run --rm $ACR.azurecr.io/authloom:1 node -e "import('authloom').then(m=>console.log(m.generateKeyPairPem('ES256').privateKeyPem.replace(/\n/g,'\\\\n')))")
```

Store these four values somewhere safe. Losing `AUTHLOOM_PRIVATE_KEY` invalidates every issued token; changing `AUTHLOOM_SECRET` invalidates sessions and makes stored MFA secrets unreadable.

## 1. Resource group, network, registry

The VNet lets Postgres have no public endpoint: only the Container Apps environment can reach it.

```sh
az group create -n $RG -l $LOC

az network vnet create -g $RG -n authloom-vnet --address-prefix 10.0.0.0/16
az network vnet subnet create -g $RG --vnet-name authloom-vnet -n apps \
  --address-prefixes 10.0.0.0/23 --delegations Microsoft.App/environments
az network vnet subnet create -g $RG --vnet-name authloom-vnet -n postgres \
  --address-prefixes 10.0.2.0/24 --delegations Microsoft.DBforPostgreSQL/flexibleServers

az acr create -g $RG -n $ACR --sku Basic
```

## 2. Build and push the image

From the repo root. `az acr build` builds in Azure, so no local Docker is needed. The Dockerfile's base images come from `public.ecr.aws`, which does not rate-limit.

```sh
az acr build -r $ACR -t authloom:1 .
```

## 3. Postgres Flexible Server (B1ms, TLS enforced, private)

```sh
SUBNET_PG=$(az network vnet subnet show -g $RG --vnet-name authloom-vnet -n postgres --query id -o tsv)

az postgres flexible-server create -g $RG -n $PG -l $LOC \
  --tier Burstable --sku-name Standard_B1ms --storage-size 32 --version 17 \
  --admin-user pgadmin --admin-password "$PG_PASSWORD" \
  --subnet $SUBNET_PG --yes          # private access: a private DNS zone is created and linked for you

az postgres flexible-server parameter set -g $RG -s $PG --name require_secure_transport --value on
az postgres flexible-server db create -g $RG -s $PG -d authloom
```

The Flexible Server admin is for administration only. Connect as it from a host inside the VNet and create a role for the app that owns the `authloom` database and does not hold `azure_pg_admin`:

```sh
psql "host=$PG.postgres.database.azure.com dbname=postgres user=pgadmin sslmode=verify-full" \
  -v pw="$APP_DB_PASSWORD" <<'SQL'
CREATE ROLE authloom LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD :'pw';
GRANT authloom TO pgadmin;
ALTER DATABASE authloom OWNER TO authloom;
SQL
```

Generate `APP_DB_PASSWORD` like the other passwords (`openssl rand -hex 24`); it replaces `PG_PASSWORD` in `DATABASE_URL` below.

`require_secure_transport` is on by default; setting it explicitly documents the intent. The app connects with `sslmode=verify-full` (below; the image's Node trusts the public CAs Azure uses, so no extra certificate file is needed, but check it against the current Azure docs), and authloom creates its tables on first start.

## 4. Container Apps environment and Redis

```sh
SUBNET_APPS=$(az network vnet subnet show -g $RG --vnet-name authloom-vnet -n apps --query id -o tsv)

az containerapp env create -g $RG -n $ENV -l $LOC --infrastructure-subnet-resource-id $SUBNET_APPS \
  --enable-peer-to-peer-encryption
```

Peer-to-peer encryption encrypts traffic between apps in the environment, including authloom to Redis.

Redis runs as an internal container app. Only apps in the same environment can reach it, and it requires a password. It holds rate-limit counters only, so losing its data on a restart is harmless.

```sh
az containerapp create -g $RG -n redis --environment $ENV \
  --image public.ecr.aws/docker/library/redis:7@sha256:6b645a37f49b0546582468706b32e71a8b7fbb5ba4583d0f9e27a8004716b738 \
  --ingress internal --transport tcp --target-port 6379 --exposed-port 6379 \
  --min-replicas 1 --max-replicas 1 --cpu 0.25 --memory 0.5Gi \
  --secrets redis-password="$REDIS_PASSWORD" --env-vars REDIS_PASSWORD=secretref:redis-password \
  --command sh --args -c 'exec redis-server --requirepass "$REDIS_PASSWORD" --save ""'
```

Traffic from authloom to Redis stays inside the environment and is encrypted by the peer-to-peer option above. The fallback, if you create the environment without it, is plain Redis protocol inside the platform network. Alternatively move to **Azure Managed Redis B0 (about $12/month)**: set `REDIS_URL` to its `rediss://:<access-key>@<host>:10000` address (TLS) and delete the `redis` app.

## 5. The authloom app

Secrets are Container Apps secrets, referenced by name from the environment variables. They never appear in plain `--env-vars`.

```sh
az containerapp create -g $RG -n $APP --environment $ENV \
  --image $ACR.azurecr.io/authloom:1 \
  --registry-server $ACR.azurecr.io --registry-identity system \
  --system-assigned \
  --ingress external --target-port 4000 --transport http --allow-insecure false \
  --min-replicas 1 --max-replicas 5 --cpu 0.5 --memory 1Gi \
  --scale-rule-name http --scale-rule-type http --scale-rule-http-concurrency 50 \
  --secrets \
      database-url="postgres://authloom:$APP_DB_PASSWORD@$PG.postgres.database.azure.com:5432/authloom?sslmode=verify-full" \
      redis-url="redis://:$REDIS_PASSWORD@redis:6379" \
      authloom-secret="$AUTHLOOM_SECRET" \
      authloom-private-key="$AUTHLOOM_PRIVATE_KEY" \
      smtp-url="$SMTP_URL" \
  --env-vars NODE_ENV=production ISSUER=https://$DOMAIN TRUST_PROXY=1 \
      DATABASE_URL=secretref:database-url REDIS_URL=secretref:redis-url \
      AUTHLOOM_SECRET=secretref:authloom-secret AUTHLOOM_PRIVATE_KEY=secretref:authloom-private-key \
      SMTP_URL=secretref:smtp-url "MAIL_FROM=$MAIL_FROM"
```

Notes:

- Mail is required: the server refuses to start in production without a transport. `SMTP_URL` is `smtp://user:pass@host:587` (Amazon SES: its SMTP interface, `email-smtp.<region>.amazonaws.com:587` with SES SMTP credentials). For Resend, store `resend-api-key` instead and set `RESEND_API_KEY=secretref:resend-api-key`.

- The app's managed identity needs pull rights on the registry: `az role assignment create --assignee $(az containerapp show -g $RG -n $APP --query identity.principalId -o tsv) --role AcrPull --scope $(az acr show -n $ACR --query id -o tsv)`. If the create command fails to pull before that, run it and create again (or add `--registry-username/--registry-password` from `az acr credential show` after enabling the admin user).
- **Key Vault instead of stored secrets:** create a vault, give the app's identity the `Key Vault Secrets User` role, and declare each secret as `name=keyvaultref:<secret-uri>,identityref:system` in `--secrets`. The `secretref:` env vars stay the same.
- `--min-replicas 1` avoids a cold start on the login page. The HTTP scale rule adds replicas past 50 concurrent requests; the Redis limiter keeps limits correct across replicas.
- Health: the image has a Docker `HEALTHCHECK`, but Container Apps uses its own probes. Add a probe on `GET /healthz` port 4000 with `az containerapp update --yaml` (a `probes` block of type `Liveness` and `Readiness`), or in the portal under Containers.
- `TRUST_PROXY=1`: the ingress is exactly one proxy, so authloom sees the client IP and the `https` scheme.

## 6. Custom domain and managed certificate

```sh
FQDN=$(az containerapp show -g $RG -n $APP --query properties.configuration.ingress.fqdn -o tsv)
VERIFY=$(az containerapp show -g $RG -n $APP --query properties.customDomainVerificationId -o tsv)
echo "CNAME  $DOMAIN -> $FQDN"
echo "TXT    asuid.$DOMAIN -> $VERIFY"
```

Create those two DNS records, wait for them to propagate, then:

```sh
az containerapp hostname add -g $RG -n $APP --hostname $DOMAIN
az containerapp hostname bind -g $RG -n $APP --hostname $DOMAIN --environment $ENV --validation-method CNAME
```

`bind` issues a free managed certificate and attaches it. Check:

```sh
curl -si https://$DOMAIN/healthz | head -1                                   # HTTP/2 200
curl -s  https://$DOMAIN/.well-known/openid-configuration | head -c 120      # issuer is https://$DOMAIN
curl -si http://$DOMAIN/ | head -1                                            # redirected: allowInsecure is false
```

TLS on the ingress is managed by the platform. Hybrid post-quantum key exchange (X25519MLKEM768) is not documented by Azure for Container Apps (verify against current Azure docs). If post-quantum protection in transit is required, put Front Door or Application Gateway in front and check what it offers.

`ISSUER` must equal the public origin exactly, so deploy with the final domain from the start (changing it later changes every token's `iss`).

## 7. Updating

```sh
az acr build -r $ACR -t authloom:2 .
az containerapp update -g $RG -n $APP --image $ACR.azurecr.io/authloom:2
```

If the database ran 0.8.0, its TOTP secrets are refused until they are bound ([what that is](../examples/README.md#binding-totp-secrets-from-080)). So accept them in the same update, bind them once no replica of the old version runs any more, then remove the setting:

```sh
az containerapp update -g $RG -n $APP --image $ACR.azurecr.io/authloom:2 --set-env-vars MFA_UNBOUND_SECRETS=accept   # instead of the update above
az containerapp exec -g $RG -n $APP --command "node dist/server.js bind-totp-secrets"   # repeat until it lists nothing
az containerapp update -g $RG -n $APP --remove-env-vars MFA_UNBOUND_SECRETS
```

## Cost (East US, Azure Retail Prices API, 2026-12-17; estimates)

| Scale | App (Container Apps) | Postgres Flexible Server | Redis | Total / month |
|---|---|---|---|---|
| Personal, ~1k users | ~$10 (1 replica, mostly idle) | ~$16 (B1ms $12.41 + 32 GB) | ~$3 (container) | **~$29** |
| Small, ~10k users | ~$34 (1 replica active) | ~$16 | ~$5 | **~$55** |
| Medium, ~100k users | ~$150 (2 x 1 vCPU / 2 GiB) | ~$107 (B2ms + 64 GB) | ~$12 (Managed B0) | **~$270** |
| Large, ~1M users | ~$315 (4 replicas) | ~$535 (General Purpose 4 vCore + HA) | ~$23 (Managed B1) | **~$875** |

Add the container registry (Basic, about $5/month) to each row. Postgres as a container on Container Apps is not cheaper than B1ms (same compute) and is unsafe there: its only persistent storage is Azure Files (SMB), which Postgres does not support well. Use the Postgres container only in the VM/laptop compose file (`deploy/docker-compose.yml`).

## Not verified

These commands were not run against a live Azure subscription when written. Flag names (notably registry identity, peer-to-peer encryption and probes) change between CLI releases.
