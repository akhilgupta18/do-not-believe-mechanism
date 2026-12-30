# Control plane / broker image. Serves the built web console too (single origin).
FROM node:26-alpine@sha256:df75aada7d777a1df91caffb68473c444bd6c9704280d878e6d66b4f638a58d3 AS deps
WORKDIR /app
COPY package.json package-lock.json ./
COPY packages/shared/package.json packages/shared/
COPY packages/policy/package.json packages/policy/
COPY apps/api/package.json apps/api/
COPY apps/web/package.json apps/web/
COPY apps/connector/package.json apps/connector/
RUN npm ci --ignore-scripts --no-fund --no-audit

FROM deps AS webbuild
COPY . .
RUN npm run build -w @dnb/web

# Runtime dependencies only: no test/build tooling (vite, vitest, esbuild...) in the shipped image.
FROM deps AS proddeps
RUN npm ci --omit=dev --ignore-scripts --no-fund --no-audit

FROM node:26-alpine@sha256:df75aada7d777a1df91caffb68473c444bd6c9704280d878e6d66b4f638a58d3
# Pick up Alpine security fixes released after the node base image was built.
RUN apk upgrade --no-cache
ENV NODE_ENV=production HOST=0.0.0.0 PORT=8080 DNB_WEB_DIST=/app/apps/web/dist
WORKDIR /app
COPY --from=proddeps /app/node_modules ./node_modules
COPY package.json ./
COPY packages ./packages
COPY apps/api ./apps/api
COPY --from=webbuild /app/apps/web/dist ./apps/web/dist
# No package manager in the runtime image (the services never use it; it only adds attack surface and CVEs).
RUN rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack \
 && addgroup -S dnb && adduser -S -G dnb -u 10001 dnb && mkdir -p /app/.data && chown 10001 /app/.data
LABEL org.opencontainers.image.title="dnb-api" org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Do Not Believe (DNB), the control plane: portal, admin console, access rules, audit log, and the way to your private apps. Needs PostgreSQL."
USER 10001
EXPOSE 8080
HEALTHCHECK --interval=15s --timeout=3s CMD wget -qO- http://127.0.0.1:8080/healthz || exit 1
# Node runs the TypeScript sources directly (built-in type stripping): no runtime compiler.
CMD ["node", "apps/api/src/server.ts"]
