# Auth server image. Build:  docker build -t oauth-server .
FROM node:24-slim

WORKDIR /app
ENV NODE_ENV=production

# Install dependencies first so this layer is cached until package files change.
# (The Prisma CLI is a devDependency but is needed at start to apply migrations.)
COPY package.json package-lock.json ./
RUN npm ci --include=dev

COPY prisma ./prisma
COPY prisma.config.ts ./
RUN DATABASE_URL=postgresql://build:build@localhost/build npx prisma generate

COPY src ./src
COPY scripts/docker-entrypoint.sh ./scripts/docker-entrypoint.sh

# Run as the unprivileged "node" user, not root.
# .keys exists so a mounted volume inherits node ownership (development key storage)
RUN mkdir -p .keys && chown -R node:node /app
USER node

EXPOSE 3000
ENTRYPOINT ["sh", "scripts/docker-entrypoint.sh"]
