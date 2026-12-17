# authloom auth server (examples/auth-server) as a container. Build from the repo root: docker build -t authloom .
# Base images come from the ECR Public mirror: Docker Hub rate-limits anonymous pulls. Node 24: ML-DSA needs 24.7+.

FROM public.ecr.aws/docker/library/node:24-slim AS build
WORKDIR /src
COPY package.json package-lock.json ./
RUN npm ci
COPY tsconfig.json tsup.config.ts ./
COPY src ./src
COPY migrations ./migrations
# Pack the library so the app installs a real copy of it (the example's file:../.. link would not survive the copy).
RUN npm run build && npm pack --pack-destination /tmp

WORKDIR /app
COPY examples/auth-server/package.json ./
COPY examples/auth-server/src ./src
# esbuild comes with tsup. Third-party packages stay external and are installed below, production only.
RUN npm pkg set dependencies.authloom=file:/tmp/authloom-0.1.0.tgz \
 && npm install --omit=dev \
 && /src/node_modules/.bin/esbuild src/server.ts --bundle --platform=node --format=esm --packages=external --target=node24 --outfile=dist/server.js

FROM public.ecr.aws/docker/library/node:24-slim
ENV NODE_ENV=production PORT=4000
WORKDIR /app
COPY --from=build --chown=root:root /app/node_modules ./node_modules
COPY --from=build --chown=root:root /app/dist ./dist
COPY --from=build --chown=root:root /app/package.json ./
# Non-root, and nothing is written to the file system: it can run with --read-only.
USER node
EXPOSE 4000
HEALTHCHECK --interval=30s --timeout=5s --start-period=20s --retries=3 \
  CMD ["node", "-e", "fetch('http://127.0.0.1:'+(process.env.PORT||4000)+'/healthz').then(r=>process.exit(r.ok?0:1),()=>process.exit(1))"]
CMD ["node", "dist/server.js"]
