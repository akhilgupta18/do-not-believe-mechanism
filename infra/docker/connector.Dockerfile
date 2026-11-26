FROM node:26-alpine
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/connector/package.json apps/connector/
RUN npm install --no-fund --no-audit --omit=dev && mkdir -p /var/lib/dnb-connector && chown 10001 /var/lib/dnb-connector
COPY apps/connector ./apps/connector
ENV DNB_STATE_DIR=/var/lib/dnb-connector
USER 10001
# Node runs the TypeScript sources directly (built-in type stripping): no runtime compiler.
CMD ["node", "apps/connector/src/cli.ts"]
