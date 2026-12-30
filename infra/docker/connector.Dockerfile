FROM node:26-alpine@sha256:df75aada7d777a1df91caffb68473c444bd6c9704280d878e6d66b4f638a58d3
# Pick up Alpine security fixes released after the node base image was built.
RUN apk upgrade --no-cache
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/connector/package.json apps/connector/
COPY packages/shared/package.json packages/shared/
# Install runtime dependencies, then remove the package manager itself (not needed at runtime).
RUN npm ci --omit=dev --ignore-scripts --no-fund --no-audit -w @dnb/connector && rm -rf /usr/local/lib/node_modules/npm /usr/local/lib/node_modules/corepack /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack && mkdir -p /var/lib/dnb-connector && chown 10001 /var/lib/dnb-connector
COPY apps/connector ./apps/connector
COPY packages/shared ./packages/shared
ENV DNB_STATE_DIR=/var/lib/dnb-connector
LABEL org.opencontainers.image.title="dnb-connector" org.opencontainers.image.licenses="Apache-2.0" \
      org.opencontainers.image.description="Do Not Believe (DNB), the connector: runs inside your network and links your private apps to the control plane. It only makes outgoing connections."
USER 10001
# Node runs the TypeScript sources directly (built-in type stripping): no runtime compiler.
CMD ["node", "apps/connector/src/cli.ts"]
