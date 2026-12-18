# authloom auth server (examples/auth-server) as a container. Build from the repo root: docker build -t authloom .
# Pinned by digest. Bump by hand: docker buildx imagetools inspect node:24-slim (automation: issue #40).
# Base images come from the ECR Public mirror: Docker Hub rate-limits anonymous pulls. Node 24: ML-DSA needs 24.7+.

FROM public.ecr.aws/docker/library/node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8 AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsup.config.ts ./
COPY src ./src
COPY migrations ./migrations
RUN npm run build

# Build the example in place so its lockfile's file:../.. resolves to the built library; --install-links copies it in
# instead of symlinking. Runtime deps come from package-lock.json, and no dependency script runs.
WORKDIR /src/examples/auth-server
COPY examples/auth-server/package.json examples/auth-server/package-lock.json ./
COPY examples/auth-server/src ./src
# esbuild comes with tsup. Third-party packages stay external and are installed below, production only.
RUN npm ci --omit=dev --ignore-scripts --install-links \
 && /src/node_modules/.bin/esbuild src/server.ts --bundle --platform=node --format=esm --packages=external --target=node24 --outfile=dist/server.js

FROM public.ecr.aws/docker/library/node:24-slim@sha256:115c0283a4266dd3efe6c0cd3841738842d8fd66fb8b4fd2eebbaee2ff7d27b8
ENV NODE_ENV=production PORT=4000
WORKDIR /app
COPY --from=build --chown=root:root /src/examples/auth-server/node_modules ./node_modules
COPY --from=build --chown=root:root /src/examples/auth-server/dist ./dist
COPY --from=build --chown=root:root /src/examples/auth-server/package.json ./
# No package manager at runtime (the healthcheck and server only need node).
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack
# Non-root, and nothing is written to the file system: it can run with --read-only.
USER node
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||4000)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "dist/server.js"]
