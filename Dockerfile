# Stage 1: Build UI and bundle standalone Node server
FROM node:22-slim AS builder

WORKDIR /src

COPY package.json package-lock.json tsconfig.base.json ./
COPY shared/package.json shared/
COPY ui/package.json ui/
COPY worker/package.json worker/
COPY cli/package.json cli/

RUN npm ci

COPY shared/ shared/
COPY ui/ ui/
COPY worker/ worker/

RUN npm run build -w @nooops/ui && \
    npm run build:node -w @nooops/worker

# Stage 2: Minimal non-root runtime (zero node_modules, built-in node:sqlite)
FROM node:22-slim AS runtime

WORKDIR /app

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=8787 \
    DATA_DIR=/data \
    MIGRATIONS_DIR=/app/migrations \
    PUBLIC_DIR=/app/public \
    REGISTRATION_MODE=single

COPY --from=builder --chown=root:root /src/worker/dist/server.mjs /app/server.mjs
COPY --from=builder --chown=root:root /src/worker/migrations /app/migrations
COPY --from=builder --chown=root:root /src/ui/dist /app/public

# Keep /app, /app/server.mjs, /app/migrations, and /app/public owned by root:root
# (0755 dirs, 0644 files) so USER node has read-only access to code and UI assets;
# only /data is writable by node:node (0700).
RUN install -d -m 0700 -o node -g node /data && \
    chown -R root:root /app && \
    find /app -type d -exec chmod 0755 {} + && \
    find /app -type f -exec chmod 0644 {} +

USER node

EXPOSE 8787
VOLUME ["/data"]

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:' + (process.env.PORT || 8787) + '/api/health').then(r => process.exit(r.ok ? 0 : 1)).catch(() => process.exit(1))"

CMD ["node", "/app/server.mjs"]
