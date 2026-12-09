# Frontend is built with Node 18 but served by nginx; Node never terminates TLS here.
FROM node:18 AS assets
WORKDIR /web
COPY . .
RUN npm ci && npm run build

FROM nginx:1.27-alpine
COPY --from=assets /web/dist /usr/share/nginx/html
