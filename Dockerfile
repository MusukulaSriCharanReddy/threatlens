# syntax=docker/dockerfile:1

# ---- build ------------------------------------------------------------------
FROM node:24-alpine AS build
WORKDIR /src
COPY package.json package-lock.json ./
COPY packages/core/package.json packages/core/
COPY packages/server/package.json packages/server/
COPY packages/web/package.json packages/web/
COPY packages/extension/package.json packages/extension/
RUN npm ci --no-audit --no-fund
COPY . .
RUN npm run build -w @threatlens/web && npm run build -w @threatlens/server

# ---- runtime ----------------------------------------------------------------
# The server is a single self-contained bundle; no node_modules needed at runtime.
FROM node:24-alpine
ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    DATA_DIR=/data \
    WEB_DIST_DIR=/app/web
WORKDIR /app
COPY --from=build /src/packages/server/dist ./server
COPY --from=build /src/packages/web/dist ./web
RUN mkdir -p /data && chown node:node /data
USER node
VOLUME ["/data"]
EXPOSE 8787
HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD wget -q -O /dev/null --header="Host: localhost" http://127.0.0.1:8787/api/health || exit 1
CMD ["node", "server/index.js"]
