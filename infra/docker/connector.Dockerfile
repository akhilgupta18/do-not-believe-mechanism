FROM node:22-alpine
WORKDIR /app
COPY package.json package-lock.json ./
COPY apps/connector/package.json apps/connector/
RUN npm install --no-fund --no-audit --omit=dev tsx@4 && mkdir -p /var/lib/dnb-connector && chown 10001 /var/lib/dnb-connector
COPY apps/connector ./apps/connector
ENV DNB_STATE_DIR=/var/lib/dnb-connector
USER 10001
CMD ["node", "--import", "tsx", "apps/connector/src/cli.ts"]
