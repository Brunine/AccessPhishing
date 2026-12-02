# PhishForge web UI — Vite production build served by Caddy (static + SPA
# fallback). The edge (deploy/caddy/Caddyfile) proxies /api/v1/*, /t/* and
# /px/* to the Go API and everything else here.
FROM node:20-alpine AS build

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci
COPY . .
# "build" = tsc --noEmit && vite build (see package.json scripts) — typecheck
# runs as part of the image build, so a type error fails the compose build.
RUN npm run build

FROM caddy:2-alpine
COPY --from=build /app/dist /srv/public
COPY Caddyfile /etc/caddy/Caddyfile
EXPOSE 8080
