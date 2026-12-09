# pqshift:expect-next config.docker.node-runtime-old
FROM node:iron-slim AS base
WORKDIR /app
COPY package.json pnpm-lock.yaml ./

FROM base AS build
RUN corepack enable && pnpm install --frozen-lockfile && pnpm build

FROM base AS runtime
COPY --from=build /app/dist ./dist
CMD ["node", "dist/main.js"]
