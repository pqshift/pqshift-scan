FROM node:22-bookworm-slim
ENV NODE_ENV=production
WORKDIR /srv
COPY . .
RUN npm ci --omit=dev
CMD ["node", "index.js"]
