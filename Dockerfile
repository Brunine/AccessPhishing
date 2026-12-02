# PhishForge orchestrator image — builds the service binaries (api, worker)
# and the seed tool (first-tenant bootstrap; see deploy/README.md).
# The compose stack runs this image twice: the default CMD starts the API;
# the worker service overrides the command to /usr/local/bin/worker.
FROM golang:1.26-alpine AS build

WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath

# Dependencies first so the module layer caches independently of source.
COPY go.mod go.sum ./
RUN go mod download

COPY cmd ./cmd
COPY internal ./internal
RUN go build -ldflags="-s -w" -o /out/api ./cmd/api \
 && go build -ldflags="-s -w" -o /out/worker ./cmd/worker \
 && go build -ldflags="-s -w" -o /out/seed ./cmd/devtools/seed

FROM alpine:3.20

# ca-certificates: outbound TLS (ACME, Graph, Gmail, Twilio, SMTP STARTTLS,
# LLM, OSINT). wget (busybox) backs the compose healthcheck.
RUN apk add --no-cache ca-certificates \
 && adduser -D -H -u 10001 -s /sbin/nologin pf \
 && install -d -o pf -g pf /app

COPY --from=build --chown=pf:pf /out/api /usr/local/bin/api
COPY --from=build --chown=pf:pf /out/worker /usr/local/bin/worker
COPY --from=build --chown=pf:pf /out/seed /usr/local/bin/seed

WORKDIR /app
USER pf
# Persistent state root: AITMPROXY_CLONE_DIR / AITMPROXY_CERT_DIR /
# ENGINE_DATA_DIR all default under data/ (see .env.example). The compose
# stack mounts a named volume here; VOLUME keeps bare `docker run` sane too.
VOLUME /app/data
EXPOSE 8080
CMD ["/usr/local/bin/api"]
