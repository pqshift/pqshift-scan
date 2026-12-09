# pqshift:expect-next config.docker.node-runtime-old
FROM node:22.11.0-alpine3.20
WORKDIR /srv
COPY . .
RUN npm ci
CMD ["npm", "start"]
